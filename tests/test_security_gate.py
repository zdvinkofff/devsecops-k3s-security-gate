import json
from pathlib import Path

from app.gate import (
    generate_sbom,
    run_security_gate,
    scan_secrets,
    validate_k8s_manifest,
)


def test_ac1_secrets_leak_blocks_release(tmp_path: Path):
    leaky_file = tmp_path / "config.py"
    leaky_file.write_text('GITHUB_TOKEN = "ghp_1234567890abcdef1234567890abcdef1234"\n', encoding="utf-8")

    findings = scan_secrets(tmp_path)
    assert len(findings) == 1
    assert findings[0]["severity"] == "CRITICAL"
    assert "config.py" in findings[0]["file"]


def test_ac2_insecure_k8s_manifest_rejected(tmp_path: Path):
    bad_k8s = tmp_path / "deployment.yaml"
    bad_k8s.write_text(
        """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-app
spec:
  template:
    spec:
      containers:
        - name: app
          image: myapp:latest
""",
        encoding="utf-8",
    )
    violations = validate_k8s_manifest(bad_k8s)
    assert len(violations) >= 2
    assert any("runAsNonRoot" in v for v in violations)
    assert any("resources.limits" in v for v in violations)


def test_ac3_sbom_cyclonedx_generation(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text("fastapi==0.115.0\npyyaml==6.0.2\n", encoding="utf-8")
    out_sbom = tmp_path / "sbom.cdx.json"

    sbom = generate_sbom(req, out_sbom)
    assert out_sbom.exists()
    assert sbom["bomFormat"] == "CycloneDX"
    assert len(sbom["components"]) == 2
    assert sbom["components"][0]["name"] == "fastapi"


def test_ac4_clean_project_passes_full_gate(tmp_path: Path):
    report = run_security_gate(
        code_dir=Path("app"),
        k8s_manifest=Path("k8s/deployment.yaml"),
        requirements_file=Path("requirements.txt"),
        report_out=tmp_path / "security-audit-report.json",
    )
    assert report["status"] == "PASS"
    assert (tmp_path / "security-audit-report.json").exists()
    saved = json.loads((tmp_path / "security-audit-report.json").read_text(encoding="utf-8"))
    assert saved["status"] == "PASS"
