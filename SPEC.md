# SPEC.md — Shift-Left DevSecOps Security Gate & Kubernetes (k3s) Deployment (MVP v1.0)

## 1. Архитектура конвейера (10 инженерных узлов)
1. **Git Pre-Commit & Secrets Guard (`gitleaks` pattern scanner):** блокировка утечек токенов, паролей, AWS/Ozon/WB API-ключей в исходном коде до коммита.
2. **SAST Code Quality & Security Linter (`ruff` / Bandit rules `S`):** статический анализ Python-кода на уязвимости (инъекции, небезопасный `eval`/`subprocess`, жёстко зашитые секреты).
3. **SCA Dependency Vulnerability Audit (`pip-audit`):** проверка зависимостей `requirements.txt` по базе известных уязвимостей (CVE / PyPA Advisory).
4. **SBOM Generator (Software Bill of Materials — CycloneDX JSON):** формирование машиночитаемого паспорта состава ПО по требованиям ГОСТ Р 56939-2024.
5. **Unit & Security Regression Gate (`pytest`):** обязательный прогон модульных и негативных тестов безопасности.
6. **Hardened Container Specification (`Dockerfile` non-root):** сборка минималистичного образа с запуском строго от непривилегированного пользователя (`UID 10001`, `readOnlyRootFilesystem`).
7. **Kubernetes Manifest Security Linter (`k8s/` Policy Validator):** проверка манифестов `Deployment` и `Service` для кластера `k3s` на наличие `resources.limits`, `livenessProbe`, `readinessProbe` и запрет `privileged: true`.
8. **Release Gatekeeper (`Security Gate Decision Engine`):** агрегация всех отчётов в единый вердикт (`PASS` / `BLOCK`) с генерацией подписанного `security-audit-report.json`.
9. **Kubernetes `k3s` Rolling Rollout:** декларативное развёртывание микросервиса в кластер `k3s` (или валидация `--dry-run=client` при отсутствии запущенного демона).
10. **Rollback & Incident Playbook:** автоматизированный сценарий отката (`kubectl rollout undo`) при деградации SLI/SLO.

---

## 2. Границы итерации (Scope & Out of Scope)

### Входит в текущий MVP (In Scope)
* Реализация полноценного Python-движка **DevSecOps Security Gate** (`app/`), который проверяет репозиторий на секреты, уязвимые пакеты, опасные конструкции кода, формирует `SBOM` и валидирует манифесты `Kubernetes (k3s)`.
* Эталонный защищённый микросервис (`app/service.py` на FastAPI с эндпоинтом `/healthz`), `Dockerfile` (non-root) и манифесты развёртывания `k8s/deployment.yaml` + `k8s/service.yaml`.
* Покрытие всех проверок безопасности автотестами (`pytest`) и публикация в портфолио GitHub (`zdvinkofff/devsecops-k3s-security-gate`).

### Исключено из текущей итерации (Out of Scope)
* Развёртывание тяжелого внешнего сервера SonarQube (требует >4 ГБ RAM и Elasticsearch) — заменяется на встроенный статический анализатор безопасности (`ruff` с правилами `S` / Bandit + собственный AST/Regex-сканер).
* Покупка платных облачных лицензий Snyk Enterprise (используется открытая база CVE через `pip-audit` и локальный сканер).

---

## 3. Моделирование угроз и соответствие ГОСТ Р 56939-2024
1. **Угроза компрометации секретов (CWE-798):** сканер обязателен на этапе Gate и отклоняет сборку при обнаружении паттернов `AKIA...`, `ghp_...`, `sk-...` или `API_KEY = "..."`.
2. **Угроза запуска контейнера от `root` (CIS Kubernetes Benchmark):** манифест `k8s/deployment.yaml` обязан содержать `runAsNonRoot: true`, `allowPrivilegeEscalation: false` и лимиты CPU/RAM.
3. **Угроза недетерминированной поставки (Supply Chain):** фиксация версий зависимостей и генерация `SBOM` (`sbom.cdx.json`) с `SHA-256` контрольной суммой.

---

## 4. Критерии приёмки (Acceptance Criteria — Given / When / Then)
1. **AC-1 (Блокировка утечки секретов):** *Дано* файл с захардкоженным токеном `ghp_1234567890abcdef1234567890abcdef1234`; *Когда* запускается `scan_secrets`; *Тогда* сканер находит уязвимость уровня `CRITICAL` и блокирует релиз (`gate_passed == False`).
2. **AC-2 (Валидация безопасности манифеста Kubernetes `k3s`):** *Дано* манифест `k8s/deployment.yaml` без `runAsNonRoot: true` или без `resources.limits`; *Когда* запускается `validate_k8s_manifest`; *Тогда* проверка возвращает список нарушений безопасности.
3. **AC-3 (Генерация SBOM по ГОСТ Р 56939-2024):** *Дано* файл зависимостей `requirements.txt`; *Когда* вызывается `generate_sbom`; *Тогда* создаётся валидный CycloneDX JSON-документ со списком компонентов и версий.
4. **AC-4 (Успешное прохождение Security Gate на чистом проекте):** *Дано* чистый код микросервиса, защищённый `Dockerfile` и валидный манифест `k8s/deployment.yaml`; *Когда* запускается полный конвейер `run_security_gate`; *Тогда* итоговый статус `PASS` и сохраняется `reports/security-audit-report.json`.
