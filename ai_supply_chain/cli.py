"""CLI entrypoint for AI Model Supply Chain Security auditing."""

from __future__ import annotations

import argparse
import json
import struct
import tempfile
from pathlib import Path
from typing import Any

from ai_supply_chain.graph_risk import (
    build_sample_lineage_graph,
    get_compromised_endpoints,
    propagate_risk,
)
from ai_supply_chain.scanner import compute_sha256, load_expected_hashes, scan_directory


def _build_malicious_pickle_bytes(command: str = "echo pwned") -> bytes:
    """Construct a static pickle opcode payload referencing os.system without executing it."""
    cmd_bytes = command.encode("utf-8")
    # Protocol 2: GLOBAL 'os\nsystem\n', SHORT_BINUNICODE <cmd>, TUPLE1, REDUCE, STOP
    return (
        b"\x80\x02"
        b"cos\nsystem\n"
        + b"\x8c"
        + bytes([len(cmd_bytes)])
        + cmd_bytes
        + b"\x85R."
    )


def _build_valid_safetensors_bytes() -> bytes:
    """Create a minimal valid .safetensors file with metadata only."""
    header = json.dumps({"__metadata__": {"format": "pt", "source": "demo"}}).encode("utf-8")
    return struct.pack("<Q", len(header)) + header


def _populate_demo_bundle(bundle_dir: Path) -> None:
    """Populate a synthetic model bundle for --demo audits."""
    safe_model = bundle_dir / "model.safetensors"
    safe_model.write_bytes(_build_valid_safetensors_bytes())

    config_file = bundle_dir / "config.json"
    config_file.write_text(
        json.dumps({"model_type": "llama", "architectures": ["LlamaForCausalLM"]}, indent=2),
        encoding="utf-8",
    )

    bad_pickle = bundle_dir / "legacy_adapter.pkl"
    bad_pickle.write_bytes(_build_malicious_pickle_bytes())

    reqs = bundle_dir / "requirements.txt"
    reqs.write_text("torch==2.3.1\ntransformers>=4.40.0\ntorchh\n", encoding="utf-8")

    checksums = {
        "model.safetensors": compute_sha256(safe_model),
        "config.json": compute_sha256(config_file),
    }
    (bundle_dir / "checksums.json").write_text(json.dumps(checksums, indent=2), encoding="utf-8")


def format_markdown_report(audit: dict[str, Any]) -> str:
    """Render an audit dictionary into a concise Markdown report."""
    scan = audit["scan"]
    lines = [
        "# AI Model Supply Chain Security Audit",
        "",
        f"- **Target:** `{scan['root']}`",
        f"- **Artifacts Scanned:** {scan['artifacts_scanned']}",
        f"- **Max Risk Score:** {scan['max_risk_score']}/100 ({scan['overall_risk_level'].upper()})",
        f"- **Average Risk Score:** {scan['avg_risk_score']}/100",
        "",
        "## Artifact Findings",
        "",
    ]

    for artifact in scan["artifacts"]:
        name = Path(artifact["path"]).name
        lines.append(
            f"### `{name}` ({artifact['artifact_type']}) — "
            f"Score: **{artifact['risk_score']}/100** ({artifact['risk_level'].upper()}), "
            f"Provenance Verified: `{artifact['provenance_verified']}`"
        )
        if not artifact["findings"]:
            lines.append("- No issues detected.")
        else:
            for finding in artifact["findings"]:
                detail = f" ({finding['detail']})" if finding.get("detail") else ""
                lines.append(
                    f"- **[{finding['severity'].upper()}] {finding['rule_id']}**: "
                    f"{finding['message']}{detail}"
                )
        lines.append("")

    lineage = audit.get("lineage")
    if lineage:
        lines.extend(
            [
                "## Lineage Risk Propagation",
                "",
                f"- **Compromised Endpoints (threshold >= 45):** {len(lineage['compromised_endpoints'])}",
            ]
        )
        for ep in lineage["compromised_endpoints"]:
            chain = " -> ".join(ep["lineage_path"])
            lines.append(
                f"- `{ep['endpoint']}`: propagated risk **{ep['propagated_risk']}** "
                f"(origin: `{ep['root_origin']}`, path: `{chain}`)"
            )
        lines.append("")

    return "\n".join(lines)


def run_audit(
    target: str | Path | None = None,
    demo: bool = False,
    checksums: str | Path | None = None,
) -> dict[str, Any]:
    """Execute static artifact scan and optional lineage risk evaluation."""
    if not demo and target is None:
        raise ValueError("Provide --target <dir> or --demo.")

    expected_hashes = load_expected_hashes(checksums) if checksums else None

    if demo:
        with tempfile.TemporaryDirectory() as tmp:
            bundle_dir = Path(tmp)
            _populate_demo_bundle(bundle_dir)
            scan_result = scan_directory(bundle_dir, expected_hashes=expected_hashes)
            scan_result["root"] = "<synthetic-demo-bundle>"
        graph = build_sample_lineage_graph()
        scores = propagate_risk(graph)
        compromised = get_compromised_endpoints(graph, threshold=45.0)
        lineage_result: dict[str, Any] | None = {
            "node_risks": scores,
            "compromised_endpoints": compromised,
        }
    else:
        scan_result = scan_directory(Path(target), expected_hashes=expected_hashes)
        lineage_result = None

    return {"scan": scan_result, "lineage": lineage_result}


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for scanning a directory or synthetic demo bundle."""
    parser = argparse.ArgumentParser(
        description="Static AI model supply chain security auditor and lineage risk analyzer."
    )
    parser.add_argument("--target", type=str, default=None, help="Directory containing model artifacts.")
    parser.add_argument("--demo", action="store_true", help="Run against a synthetic demo bundle.")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    parser.add_argument("--output", type=str, default=None, help="Optional file path to write report.")
    parser.add_argument(
        "--checksums",
        type=str,
        default=None,
        help="Optional JSON or sha256sums.txt provenance manifest.",
    )
    args = parser.parse_args(argv)

    if not args.demo and not args.target:
        parser.error("Either --target or --demo is required.")

    audit = run_audit(target=args.target, demo=args.demo, checksums=args.checksums)
    rendered = (
        json.dumps(audit, indent=2)
        if args.format == "json"
        else format_markdown_report(audit)
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
