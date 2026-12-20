#!/usr/bin/env python3
"""Write a consolidated GitHub Actions step summary for centralised security scans."""

from __future__ import annotations

import json
import os
import pathlib


def count_sarif(path_str: str) -> tuple[int, int]:
    errors = 0
    warnings = 0
    p = pathlib.Path(path_str)
    if not p.exists():
        return errors, warnings
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        for run in data.get("runs", []):
            for res in run.get("results", []):
                lvl = str(res.get("level", "warning")).lower()
                if lvl == "error":
                    errors += 1
                else:
                    warnings += 1
    except Exception:
        pass
    return errors, warnings


def format_badge(outcome: str) -> str:
    if outcome == "success":
        return "✅ PASS"
    if outcome == "skipped":
        return "⏭️ SKIPPED"
    return "❌ FAIL"


def main() -> None:
    rows = [
        ("Gitleaks (Git History)", "results/gitleaks-git.sarif", os.environ.get("OUTCOME_GITLEAKS_GIT", "unknown")),
        ("Gitleaks (Working Tree)", "results/gitleaks-dir.sarif", os.environ.get("OUTCOME_GITLEAKS_DIR", "unknown")),
        ("Semgrep OSS (SAST)", "results/semgrep.sarif", os.environ.get("OUTCOME_SEMGREP", "unknown")),
        ("Trivy (IaC & SCA)", "results/trivy.sarif", os.environ.get("OUTCOME_TRIVY", "unknown")),
        ("Checkov (IaC & GHA)", "results/checkov.sarif", os.environ.get("OUTCOME_CHECKOV", "unknown")),
        ("Runtime & Base-Image Audit", "results/runtime-audit.sarif", os.environ.get("OUTCOME_RUNTIME_AUDIT", "skipped")),
        ("Container Image (Trivy)", "results/image/trivy-image.sarif", os.environ.get("OUTCOME_CONTAINER_SCAN", "skipped")),
    ]

    lines = [
        "## Security Scan Summary",
        "",
        "| Scanner | Status | Blocking Findings (`error`) | Warnings / Notes |",
        "| :--- | :--- | ---: | ---: |",
    ]

    for name, path, outcome in rows:
        errors, warnings = count_sarif(path)
        badge = format_badge(outcome)
        lines.append(f"| {name} | {badge} | {errors} | {warnings} |")

    runtime_json = pathlib.Path("results/runtime-audit.json")
    if runtime_json.exists():
        try:
            rt = json.loads(runtime_json.read_text(encoding="utf-8"))
            runtimes = rt.get("runtimes", [])
            feeds = rt.get("feeds", {})
            degraded = [k for k, v in feeds.items() if v == "degraded"]
            lines.extend(["", "### Runtime & Base-Image Inventory", ""])
            if runtimes:
                lines.append("| Product | Version | Source | Location |")
                lines.append("| :--- | :--- | :--- | :--- |")
                for item in runtimes:
                    loc = f"`{item.get('path', '')}:{item.get('line', 1)}`"
                    lines.append(
                        f"| `{item.get('product', '')}` | `{item.get('version', '')}` | `{item.get('source', '')}` | {loc} |"
                    )
            else:
                lines.append("- No pinned language runtimes or official base images discovered.")
            if degraded:
                lines.append(f"- **Degraded advisory feeds (fail-open):** `{', '.join(degraded)}`")
        except Exception:
            pass

    sbom_path = pathlib.Path("results/sbom.cdx.json")
    if sbom_path.exists():
        try:
            sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
            comp_count = len(sbom.get("components", []))
            artifact_name = os.environ.get("SBOM_ARTIFACT_NAME", "sbom-cyclonedx")
            lines.extend(
                [
                    "",
                    f"**SBOM (CycloneDX JSON):** Generated ({comp_count} components) -> artifact `{artifact_name}`",
                ]
            )
        except Exception:
            pass

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
