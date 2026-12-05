import argparse
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import yaml

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub Personal Token", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("OpenAI / Generic Secret Key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("Hardcoded Password/Token", re.compile(r'(?i)(password|api_key|secret_key)\s*=\s*["\'][^"\']{6,}["\']')),
]


def scan_secrets(target_dir: Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for path in target_dir.rglob("*"):
        if path.is_dir() or "venv" in path.parts or ".git" in path.parts:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule_name, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        {
                            "rule": rule_name,
                            "severity": "CRITICAL",
                            "file": str(path),
                            "line": str(line_no),
                        }
                    )
    return findings


def validate_k8s_manifest(manifest_path: Path) -> list[str]:
    violations: list[str] = []
    docs = list(yaml.safe_load_all(manifest_path.read_text(encoding="utf-8")))
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") != "Deployment":
            continue
        containers = (
            doc.get("spec", {})
            .get("template", {})
            .get("spec", {})
            .get("containers", [])
        )
        for c in containers:
            sec_ctx = c.get("securityContext") or {}
            if sec_ctx.get("runAsNonRoot") is not True:
                violations.append(f"Container '{c.get('name')}': missing securityContext.runAsNonRoot: true")
            if sec_ctx.get("allowPrivilegeEscalation") is not False:
                violations.append(f"Container '{c.get('name')}': allowPrivilegeEscalation must be false")
            limits = (c.get("resources") or {}).get("limits") or {}
            if "cpu" not in limits or "memory" not in limits:
                violations.append(f"Container '{c.get('name')}': missing resources.limits (cpu/memory)")
            if "livenessProbe" not in c or "readinessProbe" not in c:
                violations.append(f"Container '{c.get('name')}': missing livenessProbe or readinessProbe")
    return violations


def generate_sbom(requirements_path: Path, out_path: Path) -> dict:
    components = []
    for raw_line in requirements_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        name, _, version = line.partition("==")
        components.append(
            {
                "type": "library",
                "name": name.strip(),
                "version": version.strip() or "unspecified",
                "purl": f"pkg:pypi/{name.strip()}@{version.strip() or 'latest'}",
            }
        )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "standard": "GOST R 56939-2024 SBOM",
        },
        "components": components,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, ensure_ascii=False, indent=2), encoding="utf-8")
    return sbom


def run_security_gate(
    code_dir: Path,
    k8s_manifest: Path,
    requirements_file: Path,
    report_out: Path,
) -> dict:
    secrets = scan_secrets(code_dir)
    k8s_violations = validate_k8s_manifest(k8s_manifest)
    sbom_path = report_out.parent / "sbom.cdx.json"
    sbom = generate_sbom(requirements_file, sbom_path)

    passed = len(secrets) == 0 and len(k8s_violations) == 0
    report = {
        "status": "PASS" if passed else "BLOCK",
        "timestamp": datetime.now(UTC).isoformat(),
        "checks": {
            "secrets_findings": secrets,
            "k8s_policy_violations": k8s_violations,
            "sbom_components_count": len(sbom["components"]),
        },
        "sbom_sha256": hashlib.sha256(sbom_path.read_bytes()).hexdigest(),
    }
    report_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", default="reports/security-audit-report.json")
    args = parser.parse_args()
    res = run_security_gate(
        code_dir=Path("app"),
        k8s_manifest=Path("k8s/deployment.yaml"),
        requirements_file=Path("requirements.txt"),
        report_out=Path(args.report),
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
