import json
import pickle
import struct
import zipfile
from pathlib import Path

import networkx as nx

from ai_supply_chain.cli import main as cli_main
from ai_supply_chain.graph_risk import (
    add_artifact_node,
    add_lineage_edge,
    build_sample_lineage_graph,
    get_compromised_endpoints,
    propagate_risk,
    trace_risk_origin,
)
from ai_supply_chain.scanner import compute_sha256, scan_artifact, scan_directory


def _write_valid_safetensors(path: Path) -> None:
    header = json.dumps({"__metadata__": {"format": "pt"}, "weight": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode("utf-8")
    path.write_bytes(struct.pack("<Q", len(header)) + header + b"\x00\x00\x00\x00")


def test_benign_safetensors_with_provenance_is_low_risk(tmp_path: Path):
    model_path = tmp_path / "clean.safetensors"
    _write_valid_safetensors(model_path)
    digest = compute_sha256(model_path)

    report = scan_artifact(model_path, expected_hashes={"clean.safetensors": digest})

    assert report.artifact_type == "model_safetensors"
    assert report.provenance_verified is True
    assert report.risk_score == 0
    assert report.risk_level == "low"
    assert report.findings == []


def test_safe_pickle_payload_has_no_critical_findings(tmp_path: Path):
    pkl_path = tmp_path / "weights.pkl"
    pkl_path.write_bytes(pickle.dumps({"layer1": [1.0, 2.0, 3.0], "bias": [0.1]}))
    digest = compute_sha256(pkl_path)

    report = scan_artifact(pkl_path, expected_hashes={"weights.pkl": digest})

    assert report.provenance_verified is True
    assert report.risk_score == 0
    assert report.risk_level == "low"


def test_malicious_pickle_global_and_reduce_detected(tmp_path: Path):
    # Protocol 2 payload invoking os.system via GLOBAL + REDUCE (never executed)
    payload = b"\x80\x02cos\nsystem\n\x8c\x02id\x85R."
    pkl_path = tmp_path / "evil.pkl"
    pkl_path.write_bytes(payload)

    report = scan_artifact(pkl_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert "UNSAFE_PICKLE_GLOBAL" in rule_ids
    assert "PICKLE_EXEC_OPCODE" in rule_ids
    assert "MISSING_SHA256_PROVENANCE" in rule_ids
    assert report.risk_score >= 75
    assert report.risk_level == "critical"


def test_malicious_pytorch_zip_stack_global_detected(tmp_path: Path):
    # Protocol 4 payload using STACK_GLOBAL for subprocess.Popen inside a .pt zip archive
    pkl_bytes = (
        b"\x80\x04"
        b"\x8c\x0asubprocess"
        b"\x8c\x05Popen"
        b"\x93"
        b"\x8c\x02id"
        b"\x85R."
    )
    pt_path = tmp_path / "model.pt"
    with zipfile.ZipFile(pt_path, "w") as zf:
        zf.writestr("archive/data.pkl", pkl_bytes)

    report = scan_artifact(pt_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert report.artifact_type == "model_pt"
    assert "UNSAFE_PICKLE_GLOBAL" in rule_ids
    assert report.risk_score >= 75


def test_sha256_mismatch_flagged_critical(tmp_path: Path):
    model_path = tmp_path / "clean.safetensors"
    _write_valid_safetensors(model_path)

    report = scan_artifact(model_path, expected_hashes={"clean.safetensors": "0" * 64})
    rule_ids = {f.rule_id for f in report.findings}

    assert report.provenance_verified is False
    assert "SHA256_MISMATCH" in rule_ids
    assert report.risk_score >= 45


def test_requirements_and_config_risk_checks(tmp_path: Path):
    req_path = tmp_path / "requirements.txt"
    req_path.write_text(
        "torch==2.3.1\n"
        "transformers>=4.40.0\n"
        "torchh==2.3.1\n"
        "git+https://example.com/evil/repo.git\n",
        encoding="utf-8",
    )
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps({"model_type": "custom", "auto_map": {"AutoModel": "modeling.Custom"}, "trust_remote_code": True}),
        encoding="utf-8",
    )

    req_report = scan_artifact(req_path)
    req_rules = {f.rule_id for f in req_report.findings}
    assert "REQ_UNPINNED_DEPENDENCY" in req_rules
    assert "REQ_TYPOSQUAT_SUSPECT" in req_rules
    assert "REQ_DIRECT_URL" in req_rules

    cfg_report = scan_artifact(cfg_path)
    cfg_rules = {f.rule_id for f in cfg_report.findings}
    assert "HF_AUTO_MAP_CUSTOM_CODE" in cfg_rules
    assert "HF_TRUST_REMOTE_CODE" in cfg_rules


def test_lineage_risk_propagation_and_trace():
    g = nx.DiGraph()
    add_artifact_node(g, "base_bad", node_type="base_model", intrinsic_risk=90.0)
    add_artifact_node(g, "adapter_1", node_type="adapter", intrinsic_risk=10.0)
    add_artifact_node(g, "endpoint_1", node_type="endpoint", intrinsic_risk=0.0)
    add_lineage_edge(g, "base_bad", "adapter_1", relation="FINETUNED_FROM", attenuation=0.9)
    add_lineage_edge(g, "adapter_1", "endpoint_1", relation="DEPLOYED_TO", attenuation=0.95)

    scores = propagate_risk(g)
    assert scores["adapter_1"] == 81.0
    assert scores["endpoint_1"] == 76.95

    compromised = get_compromised_endpoints(g, threshold=45.0)
    assert len(compromised) == 1
    assert compromised[0]["endpoint"] == "endpoint_1"
    assert compromised[0]["root_origin"] == "base_bad"
    assert compromised[0]["lineage_path"] == ["base_bad", "adapter_1", "endpoint_1"]

    trace = trace_risk_origin(g, "endpoint_1")
    assert trace["root_intrinsic_risk"] == 90.0


def test_sample_lineage_graph_separates_clean_and_compromised_endpoints():
    g = build_sample_lineage_graph()
    compromised = get_compromised_endpoints(g, threshold=45.0)
    names = {item["endpoint"] for item in compromised}

    assert "endpoint:legacy-classifier" in names
    assert "endpoint:support-copilot" not in names


def test_cli_demo_exports_json_report(tmp_path: Path):
    out_file = tmp_path / "audit.json"
    exit_code = cli_main(["--demo", "--format", "json", "--output", str(out_file)])

    assert exit_code == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["scan"]["artifacts_scanned"] == 4
    assert data["scan"]["overall_risk_level"] == "critical"
    assert len(data["lineage"]["compromised_endpoints"]) == 1


def test_scan_directory_auto_loads_checksums(tmp_path: Path):
    model_path = tmp_path / "model.safetensors"
    _write_valid_safetensors(model_path)
    (tmp_path / "checksums.json").write_text(
        json.dumps({"model.safetensors": compute_sha256(model_path)}),
        encoding="utf-8",
    )

    summary = scan_directory(tmp_path)
    assert summary["artifacts_scanned"] == 1
    assert summary["max_risk_score"] == 0
    assert summary["artifacts"][0]["provenance_verified"] is True
