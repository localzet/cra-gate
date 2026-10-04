# cra-gate

`cra-gate` — минимальный **CRA-oriented release gate** для software products.

Он не «сертифицирует CRA compliance». Он делает более узкую и полезную вещь:

1. получает состав конкретного release/artifact;
2. сохраняет SBOM;
3. проверяет известные уязвимости;
4. проверяет наличие обязательного для вашей команды evidence;
5. блокирует release по политике;
6. сохраняет SHA-256 snapshot того, на основании чего release был разрешён/заблокирован.

## Что именно сканируется

### 1. Состав продукта

Инвентаризацию делает [Syft](https://github.com/anchore/syft). Он умеет разбирать package metadata, filesystem и container images и выдавать SBOM.

`cra-gate` сохраняет одновременно:

- `.cra/work/sbom.syft.json` — нативный формат для последующего Grype scan;
- `.cra/work/sbom.cdx.json` — CycloneDX JSON для интероперабельности/evidence.

**Лучше сканировать то, что реально уезжает клиенту**, а не только git repository:

```bash
cra scan --target ghcr.io/acme/foo:1.4.2
# или
cra scan --target ./dist
# fallback: source tree
cra scan --target .
```

Почему: `package-lock.json` показывает dependency intent, а container/binary filesystem показывает deployed composition. Это разные срезы supply chain.

### 2. Известные уязвимости

Grype получает Syft SBOM:

```text
product/image -> Syft -> SBOM -> Grype -> vulnerabilities.json
```

`cra-gate` затем применяет release policy. По умолчанию `high` и `critical` блокируют release:

```json
"gate": {
  "block_at_severity": "high"
}
```

Мы **не пишем собственную CVE database и matchers** — это отдельный огромный security product. CRA-specific value начинается после результатов scanner'а.

### 3. Evidence

В `.cra/controls.json` перечислены локальные readiness controls и файлы, которые команда обязуется поддерживать:

```json
{
  "id": "CRA-UPDATES",
  "title": "Security update process",
  "required": true,
  "evidence": [".cra/evidence/security-updates.md"]
}
```

MVP проверяет наличие и непустое содержимое evidence. Production-версия должна уметь связывать control с CI run, test result, commit, ticket, threat/risk record, approval и VEX decision.

## Быстрый старт

Нужны Go 1.23+, Syft и Grype.

```bash
go build -o cra ./cmd/cra
./cra init
```

Отредактировать:

```text
.cra/product.json
.cra/controls.json
.cra/evidence/*
SECURITY.md
```

Проверить toolchain:

```bash
./cra doctor
```

Сканировать:

```bash
./cra scan --target .
```

Проверить gate:

```bash
./cra check
```

Release snapshot:

```bash
./cra release --version v1.4.2 --target ghcr.io/acme/foo:1.4.2
```

Получится:

```text
.cra/releases/v1.4.2/
├── product.json
├── controls.json
├── sbom.syft.json
├── sbom.cdx.json
├── vulnerabilities.json
├── check.json
├── release.json
└── manifest.json
```

`manifest.json` содержит SHA-256 всех файлов snapshot'а.

## Где заканчивается «сканирование»

Нельзя достоверно вывести из исходников, что:

- threat/risk assessment адекватен реальному intended use;
- authorization model соответствует угрозам;
- update mechanism организационно работает;
- vulnerability report реально будет обработан вовремя;
- support period реалистичен;
- продукт в целом соответствует CRA.

Это не недостаток конкретного scanner'а: эти утверждения требуют **evidence + процесса + решений производителя**.

Поэтому архитектура нормального продукта выглядит так:

```text
                   product/release
                        |
          +-------------+-------------+
          |             |             |
        SBOM          evidence       metadata
          |             |             |
        Grype       CI/tests/docs   support/CVD
          |             |             |
          +-------------+-------------+
                        |
                    policy gate
                        |
                 release snapshot
```

## Что делать следующим слоем

MVP специально маленький. Коммерчески интересный v2:

- VEX / "not affected" decisions с rationale и approvals;
- несколько поддерживаемых release branches и exposure graph;
- import SARIF из SAST/secret/fuzz scanners;
- mapping controls -> commits/tests/build attestations;
- incident clock: awareness timestamp -> 24h/72h/final-report deadlines;
- supplier SBOM ingestion;
- signed attestations (Sigstore/in-toto);
- immutable remote evidence store;
- audit/export pack;
- dashboard по нескольким products;
- GitHub/GitLab checks и approval workflow.

## Юридическая граница

CRA требует от производителя risk assessment, technical documentation, conformity assessment и vulnerability handling. `cra-gate` — инженерный инструмент для сбора и воспроизводимости evidence, а не юридическое заключение и не notified body.
