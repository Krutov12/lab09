# lab09 — DevSecOps CI/CD

![macOS](https://img.shields.io/badge/macOS-ARM64-111111?logo=apple&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-2088FF?logo=githubactions&logoColor=white)
![Semgrep](https://img.shields.io/badge/Semgrep-1.172.0-1B2333)
![Trivy](https://img.shields.io/badge/Trivy-action-1904DA)

Пайплайн: `sast` и `sca` параллельно, затем сборка и Trivy, затем ZAP, затем сводный HTML при `if: always()`.

На этой машине порт 8080 занят. Локальная проверка — `docker compose -f docker-compose.yml -f docker-compose.localhost.yml` на `127.0.0.1:18082`. На раннере GitHub слушает `localhost:8080`.

Ключ NVD в репозиторий не клался. Job SCA не роняет конвейер, если Dependency-Check не скачал базу: рядом пишется Trivy fs.

## Обвязка

В корне: `LICENSE` (MIT, 2026, Крутов Алексей), `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`.

## Проверка

```bash
docker compose -f docker-compose.yml -f docker-compose.localhost.yml config
```
