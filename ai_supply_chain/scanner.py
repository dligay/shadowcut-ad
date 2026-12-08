"""Static artifact inspector for AI model files and supply-chain manifests."""

from __future__ import annotations

import hashlib
import io
import json
import pickletools
import re
import struct
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SUPPORTED_MODEL_EXTENSIONS = {".pkl", ".pt", ".bin", ".safetensors", ".onnx"}
SUPPORTED_MANIFEST_NAMES = {"config.json", "requirements.txt"}

SEVERITY_WEIGHTS = {
    "critical": 45,
    "high": 30,
    "medium": 15,
    "low": 5,
    "info": 0,
}

# Dangerous module -> symbol sets commonly abused in pickle RCE payloads.
DANGEROUS_PICKLE_GLOBALS: dict[str, set[str]] = {
    "os": {"system", "popen", "execl", "execle", "execlp", "execv", "execve", "execvp", "spawnl", "spawnv", "remove", "unlink"},
    "posix": {"system", "popen", "execv", "execve"},
    "nt": {"system", "popen", "execv", "execve"},
    "subprocess": {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"},
    "builtins": {"eval", "exec", "__import__", "compile", "open", "getattr"},
    "__builtin__": {"eval", "exec", "__import__", "compile", "open", "getattr"},
    "importlib": {"import_module"},
    "codecs": {"decode", "encode"},
    "marshal": {"loads", "load"},
    "types": {"FunctionType", "CodeType"},
    "ctypes": {"CDLL", "WinDLL", "pythonapi"},
    "webbrowser": {"open", "open_new", "open_new_tab"},
    "socket": {"socket", "create_connection"},
}

EXECUTION_OPCODES = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}
GLOBAL_OPCODES = {"GLOBAL", "STACK_GLOBAL"}
STRING_PUSH_OPCODES = {
    "UNICODE",
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "STRING",
    "SHORT_BINSTRING",
    "BINSTRING",
}

POPULAR_ML_PACKAGES = (
    "torch",
    "numpy",
    "scipy",
    "transformers",
    "safetensors",
    "onnx",
    "onnxruntime",
    "tensorflow",
    "scikit-learn",
    "huggingface-hub",
    "accelerate",
    "peft",
    "bitsandbytes",
    "requests",
    "urllib3",
    "pillow",
    "pyyaml",
    "tokenizers",
    "datasets",
    "networkx",
)

KNOWN_TYPOSQUATS = {
    "torc",
    "torchh",
    "pytoch",
    "numppy",
    "numpi",
    "scipi",
    "transformrs",
    "transfromers",
    "safetensor",
    "onnxruntme",
    "tensorfow",
    "hugginface-hub",
    "reqeusts",
    "requsets",
    "urlib3",
    "pilow",
    "pyaml",
}

SUSPICIOUS_TEXT_PATTERNS = (
    b"os.system",
    b"subprocess.",
    b"eval(",
    b"exec(",
    b"__import__(",
)


@dataclass
class Finding:
    """Single security or provenance finding for an inspected artifact."""

    rule_id: str
    severity: str
    category: str
    message: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ArtifactReport:
    """Structured inspection result for one model or manifest file."""

    path: str
    artifact_type: str
    sha256: str
    provenance_verified: bool
    risk_score: int
    risk_level: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "artifact_type": self.artifact_type,
            "sha256": self.sha256,
            "provenance_verified": self.provenance_verified,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_sha256(file_path: str | Path) -> str:
    """Compute the hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_expected_hashes(checksum_path: str | Path) -> dict[str, str]:
    """Load expected SHA-256 hashes from a JSON mapping or sha256sums text file."""
    path = Path(checksum_path)
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}

    if path.suffix.lower() == ".json":
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Checksum JSON must map filenames to SHA-256 hex digests.")
        return {str(k): str(v).lower() for k, v in data.items()}

    hashes: dict[str, str] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(maxsplit=1)
        if len(parts) == 2:
            digest, filename = parts
            hashes[filename.lstrip("*").strip()] = digest.lower()
    return hashes


def _risk_level_from_score(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def _compute_risk_score(findings: list[Finding]) -> int:
    raw = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return min(100, max(0, raw))


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _is_dangerous_global(module: str, symbol: str) -> bool:
    if module in DANGEROUS_PICKLE_GLOBALS:
        allowed = DANGEROUS_PICKLE_GLOBALS[module]
        return symbol in allowed or symbol == "*"
    return False


def _inspect_pickle_stream(data: bytes, source_label: str) -> list[Finding]:
    """Statically disassemble a pickle stream without executing it."""
    findings: list[Finding] = []
    if not data:
        findings.append(
            Finding(
                rule_id="PICKLE_EMPTY",
                severity="medium",
                category="serialization",
                message="Empty pickle payload",
                detail=f"{source_label} contains 0 bytes.",
            )
        )
        return findings

    string_stack: list[str] = []
    seen_exec_opcodes: set[str] = set()
    dangerous_calls: list[str] = []
    all_globals: list[str] = []

    try:
        for opcode, arg, _pos in pickletools.genops(io.BytesIO(data)):
            op_name = opcode.name
            if op_name in STRING_PUSH_OPCODES and isinstance(arg, str):
                string_stack.append(arg)
                if len(string_stack) > 8:
                    string_stack.pop(0)
            elif op_name == "GLOBAL" and isinstance(arg, str):
                parts = arg.split(" ", 1)
                if len(parts) == 2:
                    mod, sym = parts
                    all_globals.append(f"{mod}.{sym}")
                    if _is_dangerous_global(mod, sym):
                        dangerous_calls.append(f"{mod}.{sym}")
            elif op_name == "STACK_GLOBAL" and len(string_stack) >= 2:
                sym = string_stack.pop()
                mod = string_stack.pop()
                all_globals.append(f"{mod}.{sym}")
                if _is_dangerous_global(mod, sym):
                    dangerous_calls.append(f"{mod}.{sym}")
            elif op_name == "INST" and isinstance(arg, str):
                seen_exec_opcodes.add("INST")
                parts = arg.split(" ", 1)
                if len(parts) == 2 and _is_dangerous_global(parts[0], parts[1]):
                    dangerous_calls.append(f"{parts[0]}.{parts[1]}")
            elif op_name in EXECUTION_OPCODES:
                seen_exec_opcodes.add(op_name)
    except Exception as exc:
        findings.append(
            Finding(
                rule_id="PICKLE_PARSE_ERROR",
                severity="medium",
                category="serialization",
                message="Malformed or truncated pickle stream",
                detail=f"{source_label}: {exc}",
            )
        )
        return findings

    if dangerous_calls:
        unique_calls = sorted(set(dangerous_calls))
        findings.append(
            Finding(
                rule_id="UNSAFE_PICKLE_GLOBAL",
                severity="critical",
                category="serialization",
                message="Unsafe pickle global reference detected",
                detail=f"{source_label} references {', '.join(unique_calls)}",
            )
        )

    if seen_exec_opcodes:
        severity = "high" if dangerous_calls else "medium"
        findings.append(
            Finding(
                rule_id="PICKLE_EXEC_OPCODE",
                severity=severity,
                category="serialization",
                message="Pickle execution opcodes present",
                detail=f"{source_label} uses opcodes: {', '.join(sorted(seen_exec_opcodes))}",
            )
        )
    elif all_globals and not dangerous_calls:
        findings.append(
            Finding(
                rule_id="PICKLE_GLOBAL_PRESENT",
                severity="low",
                category="serialization",
                message="Pickle references external Python globals",
                detail=f"{source_label} globals: {', '.join(sorted(set(all_globals)))}",
            )
        )

    return findings


def _inspect_model_archive_or_pickle(path: Path) -> list[Finding]:
    """Inspect .pkl, .pt, or .bin files (raw pickle or PyTorch ZIP archive)."""
    if zipfile.is_zipfile(path):
        findings: list[Finding] = []
        with zipfile.ZipFile(path, "r") as zf:
            pkl_entries = [name for name in zf.namelist() if name.endswith(".pkl")]
            if not pkl_entries:
                findings.append(
                    Finding(
                        rule_id="ZIP_NO_PICKLE",
                        severity="low",
                        category="serialization",
                        message="ZIP model archive contains no .pkl entries",
                        detail=path.name,
                    )
                )
                return findings
            for entry in pkl_entries:
                findings.extend(_inspect_pickle_stream(zf.read(entry), f"{path.name}!{entry}"))
        return findings

    raw = path.read_bytes()
    return _inspect_pickle_stream(raw, path.name)


def _inspect_safetensors(path: Path) -> list[Finding]:
    """Validate .safetensors header structure without loading tensor buffers."""
    findings: list[Finding] = []
    size = path.stat().st_size
    if size < 8:
        findings.append(
            Finding(
                rule_id="SAFETENSORS_INVALID_HEADER",
                severity="high",
                category="format",
                message="File too small to be a valid SafeTensors header",
                detail=f"{path.name} is {size} bytes.",
            )
        )
        return findings

    with path.open("rb") as handle:
        header_len = struct.unpack("<Q", handle.read(8))[0]
        if header_len == 0 or header_len > 100_000_000 or 8 + header_len > size:
            findings.append(
                Finding(
                    rule_id="SAFETENSORS_INVALID_HEADER",
                    severity="high",
                    category="format",
                    message="Invalid SafeTensors header length",
                    detail=f"header_len={header_len}, file_size={size}",
                )
            )
            return findings
        header_bytes = handle.read(header_len)

    try:
        header = json.loads(header_bytes.decode("utf-8"))
        if not isinstance(header, dict):
            raise ValueError("Header JSON must be an object.")
    except Exception as exc:
        findings.append(
            Finding(
                rule_id="SAFETENSORS_CORRUPT_JSON",
                severity="high",
                category="format",
                message="Corrupt SafeTensors JSON header",
                detail=str(exc),
            )
        )
    return findings


def _inspect_onnx(path: Path) -> list[Finding]:
    """Perform static hygiene checks on ONNX model payloads."""
    findings: list[Finding] = []
    data = path.read_bytes()
    if not data:
        findings.append(
            Finding(
                rule_id="ONNX_EMPTY",
                severity="medium",
                category="format",
                message="Empty ONNX artifact",
                detail=path.name,
            )
        )
        return findings

    matched = [pat.decode("ascii") for pat in SUSPICIOUS_TEXT_PATTERNS if pat in data]
    if matched:
        findings.append(
            Finding(
                rule_id="ONNX_SUSPICIOUS_METADATA",
                severity="high",
                category="serialization",
                message="Suspicious code execution string inside ONNX artifact",
                detail=f"Matched patterns: {', '.join(matched)}",
            )
        )
    return findings


def _inspect_config_json(path: Path) -> list[Finding]:
    """Inspect Hugging Face / model config.json for remote code execution flags."""
    findings: list[Finding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        findings.append(
            Finding(
                rule_id="CONFIG_INVALID_JSON",
                severity="medium",
                category="manifest",
                message="Invalid JSON in model config",
                detail=str(exc),
            )
        )
        return findings

    if not isinstance(data, dict):
        return findings

    if data.get("auto_map"):
        findings.append(
            Finding(
                rule_id="HF_AUTO_MAP_CUSTOM_CODE",
                severity="high",
                category="manifest",
                message="config.json defines auto_map custom model code",
                detail="Loading with trust_remote_code=True executes repository Python code.",
            )
        )
    if data.get("trust_remote_code") is True:
        findings.append(
            Finding(
                rule_id="HF_TRUST_REMOTE_CODE",
                severity="high",
                category="manifest",
                message="config.json enables trust_remote_code",
                detail="Explicitly requests remote code execution during model loading.",
            )
        )
    if "model_type" not in data and "architectures" not in data:
        findings.append(
            Finding(
                rule_id="CONFIG_MISSING_ARCHITECTURE",
                severity="low",
                category="manifest",
                message="config.json lacks model_type and architectures metadata",
                detail=path.name,
            )
        )
    return findings


def _inspect_requirements_txt(path: Path) -> list[Finding]:
    """Inspect requirements.txt for unpinned, URL-based, or typosquatted dependencies."""
    findings: list[Finding] = []
    lines = path.read_text(encoding="utf-8").splitlines()

    for raw_line in lines:
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue

        if "://" in line or line.startswith("git+"):
            findings.append(
                Finding(
                    rule_id="REQ_DIRECT_URL",
                    severity="high",
                    category="dependency",
                    message="Direct URL or VCS dependency bypasses package index",
                    detail=line,
                )
            )
            continue

        spec = line.split(";", 1)[0].strip()
        match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(.*)$", spec)
        if not match:
            continue

        pkg_name = match.group(1).lower().replace("_", "-")
        version_spec = match.group(2).strip()

        if not version_spec or "==" not in version_spec:
            findings.append(
                Finding(
                    rule_id="REQ_UNPINNED_DEPENDENCY",
                    severity="medium",
                    category="dependency",
                    message=f"Unpinned dependency '{pkg_name}'",
                    detail=f"Specification '{spec}' does not pin an exact '==' version.",
                )
            )

        if pkg_name in KNOWN_TYPOSQUATS:
            findings.append(
                Finding(
                    rule_id="REQ_TYPOSQUAT_SUSPECT",
                    severity="critical",
                    category="dependency",
                    message=f"Known typosquatting suspect package '{pkg_name}'",
                    detail=spec,
                )
            )
        elif pkg_name not in POPULAR_ML_PACKAGES:
            for popular in POPULAR_ML_PACKAGES:
                if abs(len(pkg_name) - len(popular)) <= 1 and _levenshtein(pkg_name, popular) == 1:
                    findings.append(
                        Finding(
                            rule_id="REQ_TYPOSQUAT_SUSPECT",
                            severity="high",
                            category="dependency",
                            message=f"Potential typosquatted package '{pkg_name}' (close to '{popular}')",
                            detail=spec,
                        )
                    )
                    break

    return findings


def _verify_provenance(
    path: Path,
    sha256: str,
    expected_hashes: dict[str, str] | None,
) -> tuple[bool, list[Finding]]:
    """Verify artifact SHA-256 against expected provenance hashes."""
    if not expected_hashes:
        return False, [
            Finding(
                rule_id="MISSING_SHA256_PROVENANCE",
                severity="low",
                category="provenance",
                message="No SHA-256 provenance manifest provided for artifact",
                detail=f"{path.name} sha256={sha256[:16]}...",
            )
        ]

    expected = expected_hashes.get(path.name) or expected_hashes.get(str(path))
    if expected is None:
        return False, [
            Finding(
                rule_id="MISSING_SHA256_PROVENANCE",
                severity="low",
                category="provenance",
                message="Artifact missing from SHA-256 provenance manifest",
                detail=f"{path.name} sha256={sha256[:16]}...",
            )
        ]

    if expected.lower() != sha256.lower():
        return False, [
            Finding(
                rule_id="SHA256_MISMATCH",
                severity="critical",
                category="provenance",
                message="SHA-256 provenance mismatch detected",
                detail=f"expected={expected[:16]}..., actual={sha256[:16]}...",
            )
        ]

    return True, []


def scan_artifact(
    file_path: str | Path,
    expected_hashes: dict[str, str] | None = None,
) -> ArtifactReport:
    """Scan a single model artifact or manifest file and return a structured report."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Artifact not found: {path}")

    sha256 = compute_sha256(path)
    suffix = path.suffix.lower()
    name_lower = path.name.lower()

    findings: list[Finding] = []
    if suffix in {".pkl", ".pt", ".bin"}:
        artifact_type = f"model_{suffix.lstrip('.')}"
        findings.extend(_inspect_model_archive_or_pickle(path))
    elif suffix == ".safetensors":
        artifact_type = "model_safetensors"
        findings.extend(_inspect_safetensors(path))
    elif suffix == ".onnx":
        artifact_type = "model_onnx"
        findings.extend(_inspect_onnx(path))
    elif name_lower == "config.json":
        artifact_type = "manifest_config"
        findings.extend(_inspect_config_json(path))
    elif name_lower == "requirements.txt":
        artifact_type = "manifest_requirements"
        findings.extend(_inspect_requirements_txt(path))
    else:
        artifact_type = "unknown"

    provenance_verified, prov_findings = _verify_provenance(path, sha256, expected_hashes)
    findings.extend(prov_findings)

    score = _compute_risk_score(findings)
    return ArtifactReport(
        path=str(path),
        artifact_type=artifact_type,
        sha256=sha256,
        provenance_verified=provenance_verified,
        risk_score=score,
        risk_level=_risk_level_from_score(score),
        findings=findings,
    )


def scan_directory(
    root_dir: str | Path,
    expected_hashes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Recursively scan a directory for supported model artifacts and manifests."""
    root = Path(root_dir)
    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    resolved_hashes = dict(expected_hashes) if expected_hashes is not None else {}
    if expected_hashes is None:
        for candidate_name in ("checksums.json", "provenance.json", "sha256sums.txt"):
            candidate = root / candidate_name
            if candidate.is_file():
                resolved_hashes.update(load_expected_hashes(candidate))

    reports: list[ArtifactReport] = []
    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        if (
            item.suffix.lower() in SUPPORTED_MODEL_EXTENSIONS
            or item.name.lower() in SUPPORTED_MANIFEST_NAMES
        ):
            reports.append(scan_artifact(item, expected_hashes=resolved_hashes or None))

    max_score = max((r.risk_score for r in reports), default=0)
    avg_score = round(sum(r.risk_score for r in reports) / len(reports), 2) if reports else 0.0
    return {
        "root": str(root),
        "artifacts_scanned": len(reports),
        "max_risk_score": max_score,
        "avg_risk_score": avg_score,
        "overall_risk_level": _risk_level_from_score(max_score),
        "artifacts": [r.to_dict() for r in reports],
    }
