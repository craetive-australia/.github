# Craetive Australia — Centralised Security Workflows & Actions

This repository is the single source of truth for security scanning workflows, composite build/container gates, scanner version pins, and organization defaults across `craetive-australia`.

## Reusable Workflows

### 1. `security-scan.yml` — SAST, IaC, SCA, Secrets & SBOM

Single-pass Gitleaks (`git` + `dir` with SARIF and archive scanning), Semgrep OSS (stack auto-detected), Trivy (`fs` -> SARIF + CycloneDX SBOM + `HIGH,CRITICAL` gate via `trivy convert`), and Checkov (auto-enabled on Terraform/Dockerfile repositories).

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

### 2. `reusable-dast-zap.yml` — OWASP ZAP Full Scan

Parameterised OWASP ZAP DAST workflow supporting 90-day Actions artifacts, GitHub step summaries, optional report commit-back (`none`, `latest`, or `timestamped`), and optional zipped email delivery.

## Composite Actions

- `craetive-australia/.github/actions/install-scanners@v1`: Installs SHA-256 verified Gitleaks and/or Trivy binaries from `scanners/versions.env`.
- `craetive-australia/.github/actions/gitleaks-dir-gate@v1`: Scans a built artifact directory (e.g. `dist/`) with Gitleaks, emits SARIF, and blocks on secrets.
- `craetive-australia/.github/actions/trivy-image-gate@v1`: Scans a local Docker image before `docker push` (SARIF + CycloneDX SBOM + blocking `HIGH,CRITICAL` gate + non-blocking Trivy cryptographic asset CBOM inventory).

## Versioning & Releases

Consumer repositories pin to the floating major tag `@v1`. Inside this repository, every third-party GitHub Action is pinned to an immutable 40-character commit SHA, Python scanners are pinned in `scanners/requirements.txt` (updated by Dependabot), and binary scanners are pinned in `scanners/versions.env` (updated weekly by `update-scanners.yml`).

Cutting and pushing a SemVer tag (e.g. `v1.0.1`) automatically advances the floating `v1` tag via `sync-major-tag.yml`.
