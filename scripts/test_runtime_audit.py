#!/usr/bin/env python3
"""Offline unit tests for scripts/runtime_audit.py."""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import runtime_audit  # noqa: E402

GHSA_CVE_2026_143945 = [
    {
        "cve_id": "CVE-2026-143945",
        "ghsa_id": "GHSA-x786-6gw9-p85p",
        "severity": "critical",
        "summary": "Node.js: V8's JSON parser has a use-after-free",
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "node"},
                "vulnerable_version_range": ">= 26.0.0, < 26.15.1",
                "first_patched_version": "26.15.1",
            }
        ],
    }
]

NODE_DIST_SAMPLE = [
    {"version": "v26.15.1", "security": False},
    {"version": "v26.15.0", "security": True},
    {"version": "v26.14.0", "security": False},
    {"version": "v24.24.0", "security": True},
    {"version": "v24.23.0", "security": False},
    {"version": "v24.22.3", "security": True},
    {"version": "v24.22.1", "security": True},
    {"version": "v22.24.0", "security": True},
]

EOL_NODE = [
    {"cycle": "26", "eol": "2029-04-30"},
    {"cycle": "24", "eol": "2028-04-30"},
    {"cycle": "22", "eol": "2027-04-30"},
]

EOL_TERRAFORM = [
    {"cycle": "1.17", "eol": False},
    {"cycle": "1.5", "eol": "2025-06-30"},
]


def make_fetcher(
    *,
    osv_map: dict[str, list[dict]] | None = None,
    ghsa: list[dict] | None = None,
    dist: list[dict] | None = None,
    eol: dict[str, list[dict]] | None = None,
    fail_all: bool = False,
):
    osv_map = osv_map or {}
    ghsa = GHSA_CVE_2026_143945 if ghsa is None else ghsa
    dist = NODE_DIST_SAMPLE if dist is None else dist
    eol = {"nodejs": EOL_NODE, "terraform": EOL_TERRAFORM} if eol is None else eol

    def fake_fetch(url: str, *, method: str = "GET", payload=None, headers=None, timeout: int = 15):
        if fail_all:
            raise RuntimeError("simulated network outage")
        if url == "https://api.osv.dev/v1/query":
            ver = payload["version"]
            return {"vulns": osv_map.get(ver, [])}
        if "api.github.com/advisories" in url:
            return ghsa
        if url == "https://nodejs.org/dist/index.json":
            return dist
        if "endoflife.date/api/" in url:
            prod = url.rsplit("/", 1)[-1].replace(".json", "")
            return eol.get(prod, [])
        raise AssertionError(f"Unexpected URL: {url}")

    return fake_fetch


class RuntimeAuditTests(unittest.TestCase):
    def test_semver_and_range_intersection(self) -> None:
        self.assertIsNone(
            runtime_audit.range_intersects_advisory(
                ">=24.24.0 <26.0.0 || >=26.15.1",
                ">= 26.0.0, < 26.15.1",
            )
        )
        self.assertEqual(
            runtime_audit.range_intersects_advisory(
                ">=22.23.4",
                ">= 26.0.0, < 26.15.1",
            ),
            (26, 0, 0),
        )
        self.assertIsNone(
            runtime_audit.range_intersects_advisory(
                ">=24.23.0 <26.0.0 || >=26.15.1",
                ">= 26.0.0, < 26.15.1",
            )
        )
        self.assertEqual(
            runtime_audit.range_intersects_advisory(
                ">=24.22.1",
                ">= 26.0.0, < 26.15.1",
            ),
            (26, 0, 0),
        )

    def test_discovery_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "Dockerfile").write_text(
                "\n".join(
                    [
                        "FROM node:26.15.1-alpine@sha256:abc123 AS build",
                        "FROM build AS copy_stage",
                        "FROM node:26.14.0-alpine AS runtime",
                        "FROM scratch",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (root / ".nvmrc").write_text("26.15.1\n", encoding="utf-8")
            (root / ".node-version").write_text("24.22.1\n", encoding="utf-8")
            (root / "package.json").write_text(
                json.dumps({"name": "demo", "engines": {"node": ">=22.23.4"}}, indent=2) + "\n",
                encoding="utf-8",
            )
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text(
                "\n".join(
                    [
                        "steps:",
                        "  - uses: actions/setup-node@v4",
                        "    with:",
                        "      node-version: 22",
                        "  - uses: hashicorp/setup-terraform@v3",
                        "    with:",
                        "      terraform_version: 1.5.7",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            refs, init_findings = runtime_audit.discover_runtimes(root)
            self.assertEqual(len(refs), 7)
            self.assertEqual(len(init_findings), 1)
            self.assertEqual(init_findings[0].rule_id, "runtime/dockerfile-unpinned-digest")
            self.assertEqual(init_findings[0].line, 3)

            tf_ref = [r for r in refs if r.product == "terraform"][0]
            self.assertTrue(tf_ref.exact)
            self.assertEqual(tf_ref.version, "1.5.7")

            node_float = [r for r in refs if r.source == "github-workflow" and r.product == "nodejs"][0]
            self.assertFalse(node_float.exact)
            self.assertEqual(node_float.version, "22")

    def test_vulnerable_node_26_14_0_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "Dockerfile").write_text(
                "FROM node:26.14.0-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb\n",
                encoding="utf-8",
            )
            refs, init_findings = runtime_audit.discover_runtimes(root)
            osv_map = {
                "26.14.0": [
                    {
                        "id": "GHSA-x786-6gw9-p85p",
                        "aliases": ["CVE-2026-143945"],
                        "database_specific": {"severity": "CRITICAL"},
                        "summary": "Node.js: V8's JSON parser has a use-after-free",
                        "affected": [
                            {
                                "package": {"name": "node", "ecosystem": "npm"},
                                "ranges": [{"events": [{"introduced": "26.0.0"}, {"fixed": "26.15.1"}]}],
                            }
                        ],
                    }
                ]
            }
            findings, status, _ = runtime_audit.evaluate_runtimes(
                refs,
                init_findings,
                fetcher=make_fetcher(osv_map=osv_map),
                today=dt.date(2026, 12, 20),
            )
            errors = [f for f in findings if f.level == "error"]
            self.assertTrue(any("CVE-2026-143945" in f.message for f in errors))
            self.assertTrue(any(f.rule_id == "runtime/nodejs-security-release" for f in errors))
            self.assertEqual(status["osv"], "ok")
            self.assertEqual(status["ghsa"], "ok")

    def test_outdated_node_24_22_1_blocks_on_security_release(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / ".nvmrc").write_text("24.22.1\n", encoding="utf-8")
            refs, init_findings = runtime_audit.discover_runtimes(root)
            findings, _, _ = runtime_audit.evaluate_runtimes(
                refs,
                init_findings,
                fetcher=make_fetcher(),
                today=dt.date(2026, 12, 20),
            )
            errors = [f for f in findings if f.level == "error"]
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].rule_id, "runtime/nodejs-security-release")
            self.assertIn("24.24.0", errors[0].message)

    def test_patched_node_26_15_1_passes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "Dockerfile").write_text(
                "FROM node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33\n",
                encoding="utf-8",
            )
            (root / ".nvmrc").write_text("26.15.1\n", encoding="utf-8")
            (root / "package.json").write_text(
                json.dumps({"engines": {"node": ">=24.23.0 <26.0.0 || >=26.15.1"}}) + "\n",
                encoding="utf-8",
            )
            refs, init_findings = runtime_audit.discover_runtimes(root)
            findings, _, warnings = runtime_audit.evaluate_runtimes(
                refs,
                init_findings,
                fetcher=make_fetcher(),
                today=dt.date(2026, 12, 20),
            )
            self.assertEqual(findings, [])
            self.assertEqual(warnings, [])

    def test_eol_terraform_and_floating_node_are_non_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text(
                "terraform_version: 1.5.7\nnode-version: 22\n",
                encoding="utf-8",
            )
            refs, init_findings = runtime_audit.discover_runtimes(root)
            findings, _, _ = runtime_audit.evaluate_runtimes(
                refs,
                init_findings,
                fetcher=make_fetcher(),
                today=dt.date(2026, 12, 20),
            )
            self.assertEqual([f for f in findings if f.level == "error"], [])
            eol_warns = [f for f in findings if f.rule_id == "runtime/eol"]
            self.assertEqual(len(eol_warns), 1)
            self.assertIn("terraform 1.5.7", eol_warns[0].message)

    def test_feed_outage_fails_open(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / ".nvmrc").write_text("26.14.0\n", encoding="utf-8")
            refs, init_findings = runtime_audit.discover_runtimes(root)
            findings, status, warnings = runtime_audit.evaluate_runtimes(
                refs,
                init_findings,
                fetcher=make_fetcher(fail_all=True),
                today=dt.date(2026, 12, 20),
            )
            self.assertEqual([f for f in findings if f.level == "error"], [])
            self.assertTrue(len(warnings) >= 3)
            self.assertEqual(status["osv"], "degraded")
            self.assertEqual(status["ghsa"], "degraded")
            self.assertEqual(status["nodejs_dist"], "degraded")
            self.assertEqual(status["endoflife"], "degraded")

    def test_sarif_schema_fields(self) -> None:
        sarif = runtime_audit.build_sarif(
            [
                runtime_audit.Finding(
                    rule_id="runtime/advisory",
                    level="error",
                    message="Sample finding",
                    path="Dockerfile",
                    line=1,
                    fingerprint="fp-1",
                )
            ]
        )
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "craetive-runtime-audit")
        self.assertTrue(len(driver["rules"]) >= 5)
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)


if __name__ == "__main__":
    unittest.main()
