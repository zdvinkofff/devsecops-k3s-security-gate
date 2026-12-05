# Shift-Left DevSecOps Security Gate & Kubernetes (k3s) Deployment

Автоматизированный конвейер контроля безопасности и поставки ПО по требованиям **ГОСТ Р 56939-2024** и **CIS Kubernetes Benchmark**: проверка утечек секретов, статический анализ кода, аудит уязвимостей зависимостей (`pip-audit`), генерация `CycloneDX SBOM`, валидация закалённых манифестов `Kubernetes (k3s)` и CI/CD-шлюз в GitHub Actions.

## Архитектура конвейера (10 узлов)

```mermaid
flowchart LR
    Code[Git Push / PR] --> Sec[1. Secrets Leak Guard]
    Sec --> SAST[2. SAST Linter: ruff]
    SAST --> SCA[3. SCA CVE Audit: pip-audit]
    SCA --> SBOM[4. CycloneDX SBOM + SHA-256]
    SBOM --> Test[5. Security Regression: pytest]
    Test --> Docker[6. Hardened Non-Root Container]
    Docker --> K8sLint[7. K3s Manifest Policy Validator]
    K8sLint --> Gate{8. Release Gatekeeper}
    Gate -->|PASS| Deploy[9. Kubernetes k3s Rollout]
    Gate -->|BLOCK| Stop[Block Release & Alert]
    Deploy --> Rollback[10. SLI/SLO Undo Playbook]
```

## Что проверяет Security Gate
* **Утечки секретов (`scan_secrets`):** блокирует попадание в репозиторий ключей `GitHub`, `AWS`, `OpenAI` и открытых паролей.
* **Безопасность `Kubernetes (k3s)` (`validate_k8s_manifest`):** требует `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, лимиты `cpu`/`memory`, `livenessProbe` и `readinessProbe`.
* **Состав ПО (`generate_sbom`):** формирует паспорт `CycloneDX 1.5 JSON` с контрольной суммой `SHA-256`.

## Быстрый старт
```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
./venv/bin/pip-audit -r requirements.txt
./venv/bin/pytest -v
./venv/bin/python -m app.gate
```
