# Craetive Australia — Centralised Security Workflows & Actions

This repository is the single source of truth for security scanning workflows, composite build/container gates, scanner version pins, and organization defaults across `craetive-australia`.

## Reusable Workflows

### 1. `security-scan.yml` — SAST, IaC, SCA, Secrets, Runtime Audit, Container Scan & SBOM

Single-pass Gitleaks (`git` + `dir` with SARIF and archive scanning), Semgrep OSS (stack auto-detected), Trivy (`fs` -> SARIF + CycloneDX SBOM + `HIGH,CRITICAL` gate via `trivy convert`), Checkov (auto-enabled on Terraform/Dockerfile repositories), deterministic runtime & base-image advisory/EOL audit (`scripts/runtime_audit.py` against OSV, GitHub Advisories, `nodejs.org/dist/index.json`, and `endoflife.date`), and automatic `Dockerfile` container image scanning (`trivy-image-gate@v1`, skipping `workflow_call` so deploy workflows never double-build).

```yaml
name: Security Scan (SAST, IaC, SCA & Secrets)

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 2 * * 1'
  workflow_dispatch:
  workflow_call:

permissions:
  contents: read
  security-events: write
  actions: read

jobs:
  security:
    uses: craetive-australia/.github/.github/workflows/security-scan.yml@v1
```

#### Optional Inputs
- `semgrep_configs`: Space-separated Semgrep configs (empty = automatic stack detection).
- `exclude_paths`: Comma-separated extra paths/globs excluded from Semgrep, Trivy, and Checkov.
- `enable_checkov`: `auto` (default, runs on Terraform/Dockerfile repos), `true`, or `false`.
- `gitleaks_config`: Custom config path (defaults to repo `.gitleaks.toml`, falling back to `config/gitleaks-default.toml`).
- `gitleaks_max_archive_depth`: Archive traversal depth for `gitleaks dir` (default `2`).
- `trivy_ignorefile`: Optional `.trivyignore` path (auto-detected if `.trivyignore` exists).
- `generate_sbom`: `auto` (default: `main`/`live`/tags/schedule/dispatch), `true`, or `false`.
- `sbom_artifact_name`: Artifact name for CycloneDX JSON SBOM (default `sbom-cyclonedx`).
- `upload_code_scanning`: `auto` (default: uploads SARIF to Code Scanning on public repos, skips GHAS 403 on private GitHub Free repos while always keeping 30-day Actions SARIF artifacts), `true`, or `false`.
- `enable_runtime_audit`: `true` (default) or `false`. Gates on High/Critical Node.js CVEs and unpatched `security: true` Node releases; emits non-blocking warnings for EOL cycles, permissive `engines.node` ranges, and unpinned `Dockerfile` digests. Fails open with a warning if upstream feeds are unreachable.
- `scan_container_image`: `auto` (default: builds & scans `dockerfile_path` via `trivy-image-gate@v1` when `Dockerfile` exists and `github.event_name != 'workflow_call'`), `true`, or `false`.
- `dockerfile_path`: Path to Dockerfile for automated container scanning (default `Dockerfile`).
- `docker_context`: Build context directory for automated container scanning (default `.`).
- `enable_crypto_cbom`: Run non-blocking Trivy crypto asset CBOM inventory during automated container scanning (default `true`).

### 2. `reusable-dast-zap.yml` — OWASP ZAP Automation Framework Scan

Parameterised OWASP ZAP Automation Framework DAST workflow powered by `zaproxy/action-af` (defaulting to `ghcr.io/zaproxy/zaproxy:nightly` with `-addoninstall pscanrulesAlpha -addoninstall ascanrulesAlpha` for alpha rule parity). Supports caller-supplied `plan_file` YAML plans (or auto-generates a scoped fallback plan with `spider`, `spiderClient`, `passiveScan-wait`, `activeScan`, False-Positive-filtered HTML/Markdown reports, and `exitStatus`), 90-day Actions artifacts, GitHub step summaries, optional latest-only report commit-back (`none` or `latest`, automatically pruning older `*.html`/`*.md` files so Git commit history archives prior runs), and optional zipped email delivery.

#### Optional Inputs
- `plan_file`: Relative path to a ZAP Automation Framework YAML plan inside the caller repository (auto-generated when omitted).
- `docker_image`: OWASP ZAP container image (default `ghcr.io/zaproxy/zaproxy:nightly`).
- `cmd_options`: Additional ZAP CLI options passed to `zaproxy/action-af` (default `-addoninstall pscanrulesAlpha -addoninstall ascanrulesAlpha`).
- `docker_env_vars`: Optional newline-separated extra environment variable names to forward into the ZAP container (in addition to `ZAP_TARGET_NAME`, `ZAP_TARGET_URL`, `ZAP_REPORT_DIR`, and `ZAP_REPORT_FILE`).
- `commit_report_mode`: `none` (default, artifacts only) or `latest` (updates `full-scan_latest.{html,md}` and prunes any older `*.html`/`*.md` files in `report_dir`).
- `report_dir`: Directory for committed reports (defaults to `targets/<target_name>/reports`).
- `artifact_retention_days`: Retention period in days for uploaded report artifacts (default `90`).
- `fail_action`: Fail the workflow job when ZAP exits non-zero (default `false`).
- `fail_risk_level`: Alert risk threshold (`Informational`, `Low`, `Medium`, `High`) for the auto-generated fallback plan's `exitStatus` when `fail_action` is `true` (default `High`).

## Composite Actions

- `craetive-australia/.github/actions/install-scanners@v1`: Installs SHA-256 verified Gitleaks and/or Trivy binaries from `scanners/versions.env`.
- `craetive-australia/.github/actions/gitleaks-dir-gate@v1`: Scans a built artifact directory (e.g. `dist/`) with Gitleaks, emits SARIF, and blocks on secrets.
- `craetive-australia/.github/actions/trivy-image-gate@v1`: Scans a local Docker image before `docker push` (SARIF + CycloneDX SBOM + blocking `HIGH,CRITICAL` gate + non-blocking Trivy cryptographic asset CBOM inventory).

## Versioning & Releases

Consumer repositories pin to the floating major tag `@v1`. Inside this repository, every third-party GitHub Action is pinned to an immutable 40-character commit SHA, Python scanners are pinned in `scanners/requirements.txt` (updated by Dependabot), and binary scanners are pinned in `scanners/versions.env` (updated weekly by `update-scanners.yml`).

Cutting and pushing a SemVer tag (e.g. `v1.0.1`) automatically advances the floating `v1` tag via `sync-major-tag.yml`.
