#!/usr/bin/env python3
"""Audit pinned language runtimes and Dockerfile base images for CVEs, security releases, and EOL.

Pure Python 3.12 standard library implementation with zero external dependencies.
Emits SARIF 2.1.0, JSON inventory/findings, and GitHub Actions workflow annotations.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.request
from typing import Any, Callable

SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "dist-ssr",
    "target",
    ".terraform",
    ".firebase",
    ".venv",
    "__pycache__",
    "results",
    ".security-tooling",
}

IMAGE_PRODUCT_MAP = {
    "node": "nodejs",
    "python": "python",
    "golang": "go",
    "rust": "rust",
}

RULES = [
    {
        "id": "runtime/advisory",
        "name": "VulnerablePinnedRuntime",
        "shortDescription": {"text": "Exact pinned runtime is affected by a High/Critical security advisory."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "runtime/nodejs-security-release",
        "name": "OutdatedNodeSecurityRelease",
        "shortDescription": {"text": "Exact pinned Node.js version is behind a newer security release in the same major line."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "runtime/engines-range-vulnerable",
        "name": "PermissiveNodeEnginesRange",
        "shortDescription": {"text": "package.json engines.node range allows a Node.js version affected by a High/Critical advisory."},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "runtime/eol",
        "name": "EndOfLifeRuntime",
        "shortDescription": {"text": "Pinned runtime release cycle has reached end-of-life."},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "runtime/dockerfile-unpinned-digest",
        "name": "DockerfileUnpinnedDigest",
        "shortDescription": {"text": "Dockerfile FROM base image is not pinned by @sha256 digest."},
        "defaultConfiguration": {"level": "warning"},
    },
]

MAX_BOUND = 999_999
SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.\-]+)?$")
PARTIAL_VER_RE = re.compile(r"^[vV]?(\d+)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?(?:[-+][0-9A-Za-z.\-]+)?$")
COMPARATOR_RE = re.compile(
    r"(>=|<=|>|<|==|=|\^|~)?\s*([vV]?[\dxX*]+(?:\.[\dxX*]+){0,2}(?:-[0-9A-Za-z.\-]+)?)"
)
DOCKER_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?",
    re.IGNORECASE,
)
OFFICIAL_IMAGE_RE = re.compile(
    r"^(?:docker\.io/)?(?:library/)?(node|python|golang|rust):(\d+(?:\.\d+){0,2})(?:[-._].*)?$",
    re.IGNORECASE,
)
GHA_RUNTIME_PATTERNS = [
    ("nodejs", re.compile(r"^\s*node-version\s*:\s*['\"]?(\d+(?:\.\d+){0,2}(?:\.[xX*])?)['\"]?(?:\s+#.*)?$")),
    ("python", re.compile(r"^\s*python-version\s*:\s*['\"]?(\d+(?:\.\d+){0,2}(?:\.[xX*])?)['\"]?(?:\s+#.*)?$")),
    ("go", re.compile(r"^\s*go-version\s*:\s*['\"]?(\d+(?:\.\d+){0,2}(?:\.[xX*])?)['\"]?(?:\s+#.*)?$")),
    ("terraform", re.compile(r"^\s*terraform_version\s*:\s*['\"]?(\d+(?:\.\d+){0,2})['\"]?(?:\s+#.*)?$")),
]


@dataclasses.dataclass(frozen=True)
class RuntimeRef:
    product: str
    version: str
    exact: bool
    source: str
    path: str
    line: int
    raw: str
    is_range: bool = False


@dataclasses.dataclass(frozen=True)
class Finding:
    rule_id: str
    level: str  # "error" | "warning"
    message: str
    path: str
    line: int
    fingerprint: str


def parse_semver(text: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.match(text.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def parse_partial_version(text: str) -> tuple[int, int | None, int | None] | None:
    cleaned = text.strip()
    if cleaned in {"*", "x", "X"}:
        return None
    m = PARTIAL_VER_RE.match(cleaned)
    if not m:
        return None
    major = int(m.group(1))
    g2, g3 = m.group(2), m.group(3)
    minor = None if (g2 is None or g2 in {"x", "X", "*"}) else int(g2)
    patch = None if (g3 is None or g3 in {"x", "X", "*"}) else int(g3)
    if minor is None:
        patch = None
    return major, minor, patch


def _tokenize_and_clause(clause: str) -> list[tuple[str, str]]:
    normalized = clause.replace(",", " ").strip()
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(normalized):
        while pos < len(normalized) and normalized[pos].isspace():
            pos += 1
        if pos >= len(normalized):
            break
        m = COMPARATOR_RE.match(normalized, pos)
        if not m:
            return []
        op = m.group(1) or ""
        ver = m.group(2)
        if not ver or ver in {"*", "x", "X"}:
            pos = m.end()
            continue
        tokens.append((op, ver))
        pos = m.end()
    return tokens


def satisfies_comparator(ver: tuple[int, int, int], op: str, raw_target: str) -> bool:
    partial = parse_partial_version(raw_target)
    if partial is None:
        return True
    maj, mn, pt = partial
    low = (maj, mn if mn is not None else 0, pt if pt is not None else 0)
    if op in ("", "=", "=="):
        if mn is None:
            return ver[0] == maj
        if pt is None:
            return ver[0] == maj and ver[1] == mn
        return ver == (maj, mn, pt)
    if op == ">=":
        return ver >= low
    if op == ">":
        if mn is None:
            return ver >= (maj + 1, 0, 0)
        if pt is None:
            return ver >= (maj, mn + 1, 0)
        return ver > (maj, mn, pt)
    if op == "<":
        return ver < low
    if op == "<=":
        if mn is None:
            return ver <= (maj, MAX_BOUND, MAX_BOUND)
        if pt is None:
            return ver <= (maj, mn, MAX_BOUND)
        return ver <= (maj, mn, pt)
    if op == "^":
        if mn is None:
            return (maj, 0, 0) <= ver < (maj + 1, 0, 0)
        if pt is None:
            if maj == 0:
                return (0, mn, 0) <= ver < (0, mn + 1, 0)
            return (maj, mn, 0) <= ver < (maj + 1, 0, 0)
        if maj > 0:
            upper = (maj + 1, 0, 0)
        elif mn > 0:
            upper = (0, mn + 1, 0)
        else:
            upper = (0, 0, pt + 1)
        return (maj, mn, pt) <= ver < upper
    if op == "~":
        if mn is None:
            return (maj, 0, 0) <= ver < (maj + 1, 0, 0)
        if pt is None:
            return (maj, mn, 0) <= ver < (maj, mn + 1, 0)
        return (maj, mn, pt) <= ver < (maj, mn + 1, 0)
    return False


def satisfies_range(ver: tuple[int, int, int], range_expr: str) -> bool:
    clauses = [c.strip() for c in range_expr.split("||") if c.strip()]
    if not clauses:
        return False
    for clause in clauses:
        if clause in {"*", "x", "X"}:
            return True
        tokens = _tokenize_and_clause(clause)
        if not tokens:
            continue
        if all(satisfies_comparator(ver, op, target) for op, target in tokens):
            return True
    return False


def _extract_candidate_versions(*expressions: str) -> list[tuple[int, int, int]]:
    candidates: set[tuple[int, int, int]] = set()
    majors: set[int] = set()
    for expr in expressions:
        for clause in expr.split("||"):
            for _op, raw_target in _tokenize_and_clause(clause):
                parsed = parse_partial_version(raw_target)
                if parsed is None:
                    continue
                maj, mn, pt = parsed
                majors.add(maj)
                mn_val = mn if mn is not None else 0
                pt_val = pt if pt is not None else 0
                for d_maj in (-1, 0, 1):
                    nm = maj + d_maj
                    if nm < 0:
                        continue
                    candidates.add((nm, 0, 0))
                    candidates.add((nm, 0, 1))
                for d_mn in (-1, 0, 1):
                    nmn = mn_val + d_mn
                    if nmn < 0:
                        continue
                    candidates.add((maj, nmn, 0))
                    candidates.add((maj, nmn, 1))
                for d_pt in (-1, 0, 1):
                    npt = pt_val + d_pt
                    if npt < 0:
                        continue
                    candidates.add((maj, mn_val, npt))
                candidates.add((maj, 999, 999))
    for maj in majors:
        candidates.add((maj, 1, 0))
        candidates.add((maj, 7, 0))
    return sorted(candidates)


def range_intersects_advisory(engines_expr: str, vuln_range_expr: str) -> tuple[int, int, int] | None:
    """Return a sample semver that satisfies both engines.node and vuln_range_expr, or None."""
    if not engines_expr or not vuln_range_expr:
        return None
    for cand in _extract_candidate_versions(engines_expr, vuln_range_expr):
        if satisfies_range(cand, engines_expr) and satisfies_range(cand, vuln_range_expr):
            return cand
    return None


def _rel_path(path: pathlib.Path, root: pathlib.Path) -> str:
    return path.relative_to(root).as_posix()


def _iter_files(root: pathlib.Path, max_depth: int) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for current, dirs, files in os.walk(root):
        rel = pathlib.Path(current).relative_to(root)
        depth = 0 if rel == pathlib.Path(".") else len(rel.parts)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        if depth >= max_depth:
            dirs[:] = []
        for fname in sorted(files):
            found.append(pathlib.Path(current) / fname)
    return found


def _parse_dockerfile(path: pathlib.Path, root: pathlib.Path) -> tuple[list[RuntimeRef], list[Finding]]:
    refs: list[RuntimeRef] = []
    findings: list[Finding] = []
    rel = _rel_path(path, root)
    stages: set[str] = set()
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return refs, findings

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = DOCKER_FROM_RE.match(line)
        if not m:
            continue
        image_ref = m.group(1)
        stage_alias = m.group(2)
        if stage_alias:
            stages.add(stage_alias.lower())
        if image_ref.lower() == "scratch" or image_ref.lower() in stages:
            continue
        if "$" in image_ref:
            continue

        if "@sha256:" in image_ref:
            name_and_tag = image_ref.split("@sha256:", 1)[0]
        else:
            name_and_tag = image_ref
            findings.append(
                Finding(
                    rule_id="runtime/dockerfile-unpinned-digest",
                    level="warning",
                    message=f"Base image '{image_ref}' is not pinned by @sha256 digest.",
                    path=rel,
                    line=idx,
                    fingerprint=f"dockerfile-unpinned:{rel}:{idx}:{image_ref}",
                )
            )

        img_m = OFFICIAL_IMAGE_RE.match(name_and_tag)
        if not img_m:
            continue
        img_name = img_m.group(1).lower()
        ver_str = img_m.group(2)
        product = IMAGE_PRODUCT_MAP[img_name]
        refs.append(
            RuntimeRef(
                product=product,
                version=ver_str,
                exact=parse_semver(ver_str) is not None,
                source="dockerfile",
                path=rel,
                line=idx,
                raw=image_ref,
            )
        )
    return refs, findings


def _parse_version_file(path: pathlib.Path, root: pathlib.Path, product: str, source: str) -> list[RuntimeRef]:
    rel = _rel_path(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for idx, line in enumerate(lines, start=1):
        val = line.strip()
        if not val or val.startswith("#"):
            continue
        if val.lower().startswith("lts"):
            return []
        cleaned = val.lstrip("vV")
        if parse_partial_version(cleaned) is None:
            return []
        return [
            RuntimeRef(
                product=product,
                version=cleaned,
                exact=parse_semver(cleaned) is not None,
                source=source,
                path=rel,
                line=idx,
                raw=val,
            )
        ]
    return []


def _parse_rust_toolchain(path: pathlib.Path, root: pathlib.Path) -> list[RuntimeRef]:
    rel = _rel_path(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    channel_re = re.compile(r'channel\s*=\s*["\']([0-9]+(?:\.[0-9]+){1,2})["\']')
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if path.name.endswith(".toml"):
            m = channel_re.search(stripped)
            if m:
                ver = m.group(1)
                return [
                    RuntimeRef(
                        product="rust",
                        version=ver,
                        exact=parse_semver(ver) is not None,
                        source="rust-toolchain",
                        path=rel,
                        line=idx,
                        raw=ver,
                    )
                ]
        elif parse_partial_version(stripped) is not None:
            return [
                RuntimeRef(
                    product="rust",
                    version=stripped,
                    exact=parse_semver(stripped) is not None,
                    source="rust-toolchain",
                    path=rel,
                    line=idx,
                    raw=stripped,
                )
            ]
    return []


def _parse_go_mod(path: pathlib.Path, root: pathlib.Path) -> list[RuntimeRef]:
    rel = _rel_path(path, root)
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    go_re = re.compile(r"^go\s+(\d+\.\d+(?:\.\d+)?)\s*$")
    for idx, line in enumerate(lines, start=1):
        m = go_re.match(line.strip())
        if m:
            ver = m.group(1)
            return [
                RuntimeRef(
                    product="go",
                    version=ver,
                    exact=parse_semver(ver) is not None,
                    source="go.mod",
                    path=rel,
                    line=idx,
                    raw=line.strip(),
                )
            ]
    return []


def _parse_package_json(path: pathlib.Path, root: pathlib.Path) -> list[RuntimeRef]:
    rel = _rel_path(path, root)
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
    except (OSError, json.JSONDecodeError):
        return []
    engines = data.get("engines")
    if not isinstance(engines, dict):
        return []
    node_range = engines.get("node")
    if not isinstance(node_range, str) or not node_range.strip():
        return []

    line_no = 1
    in_engines = False
    for idx, line in enumerate(text.splitlines(), start=1):
        if '"engines"' in line:
            in_engines = True
        if in_engines and '"node"' in line:
            line_no = idx
            break
    return [
        RuntimeRef(
            product="nodejs",
            version=node_range.strip(),
            exact=False,
            source="package.json:engines.node",
            path=rel,
            line=line_no,
            raw=node_range.strip(),
            is_range=True,
        )
    ]


def _parse_workflow(path: pathlib.Path, root: pathlib.Path) -> list[RuntimeRef]:
    rel = _rel_path(path, root)
    refs: list[RuntimeRef] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return refs
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "${{" in line:
            continue
        for product, pattern in GHA_RUNTIME_PATTERNS:
            m = pattern.match(line)
            if m:
                ver = m.group(1)
                refs.append(
                    RuntimeRef(
                        product=product,
                        version=ver,
                        exact=parse_semver(ver) is not None,
                        source="github-workflow",
                        path=rel,
                        line=idx,
                        raw=stripped,
                    )
                )
                break
    return refs


def discover_runtimes(repo_root: pathlib.Path) -> tuple[list[RuntimeRef], list[Finding]]:
    refs: list[RuntimeRef] = []
    findings: list[Finding] = []
    root = repo_root.resolve()

    for path in _iter_files(root, max_depth=3):
        name = path.name
        if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile"):
            d_refs, d_findings = _parse_dockerfile(path, root)
            refs.extend(d_refs)
            findings.extend(d_findings)
        elif name == ".nvmrc":
            refs.extend(_parse_version_file(path, root, "nodejs", ".nvmrc"))
        elif name == ".node-version":
            refs.extend(_parse_version_file(path, root, "nodejs", ".node-version"))
        elif name == ".python-version":
            refs.extend(_parse_version_file(path, root, "python", ".python-version"))
        elif name in ("rust-toolchain", "rust-toolchain.toml"):
            refs.extend(_parse_rust_toolchain(path, root))
        elif name == "go.mod":
            refs.extend(_parse_go_mod(path, root))
        elif name == "package.json":
            refs.extend(_parse_package_json(path, root))

    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        for path in sorted(wf_dir.iterdir()):
            if path.is_file() and path.suffix in (".yml", ".yaml"):
                refs.extend(_parse_workflow(path, root))

    return refs, findings


def http_json_request(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 15,
) -> Any:
    req_headers = {"User-Agent": "craetive-runtime-audit/1.0"}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    last_err: Exception | None = None
    for _attempt in range(2):
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last_err = exc
    raise RuntimeError(f"{url}: {last_err}") from last_err


def _is_high_or_critical(sev: str | None) -> bool:
    if not sev:
        return True
    s = sev.upper()
    if s in ("CRITICAL", "HIGH"):
        return True
    if s in ("MODERATE", "MEDIUM", "LOW", "INFO", "UNKNOWN"):
        return False
    return True


def _normalize_osv_vuln(vuln: dict[str, Any]) -> dict[str, Any]:
    vid = str(vuln.get("id", "UNKNOWN"))
    aliases = [str(a) for a in vuln.get("aliases", [])]
    cve = next((a for a in aliases if a.startswith("CVE-")), vid)
    all_ids = {vid, *aliases}
    db_spec = vuln.get("database_specific") or {}
    severity = str(db_spec.get("severity") or "").upper() or None
    fixed_versions: list[str] = []
    for aff in vuln.get("affected", []):
        pkg = aff.get("package") or {}
        if pkg.get("name") not in ("node", None):
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed_versions.append(str(ev["fixed"]))
    return {
        "id": cve,
        "ghsa_id": vid if vid.startswith("GHSA-") else next((a for a in aliases if a.startswith("GHSA-")), ""),
        "all_ids": all_ids,
        "severity": severity,
        "summary": str(vuln.get("summary") or vuln.get("details") or "").strip().splitlines()[0][:200],
        "fixed": ", ".join(dict.fromkeys(fixed_versions)) or "unknown",
        "source": "OSV",
    }


def _normalize_ghsa(adv: dict[str, Any]) -> list[dict[str, Any]]:
    cve = str(adv.get("cve_id") or adv.get("ghsa_id") or "UNKNOWN")
    ghsa_id = str(adv.get("ghsa_id") or "")
    severity = str(adv.get("severity") or "").upper() or None
    summary = str(adv.get("summary") or "").strip()[:200]
    all_ids = {i for i in (cve, ghsa_id) if i}
    out: list[dict[str, Any]] = []
    for vuln in adv.get("vulnerabilities", []):
        pkg = vuln.get("package") or {}
        if pkg.get("ecosystem") != "npm" or pkg.get("name") != "node":
            continue
        rng = str(vuln.get("vulnerable_version_range") or "").strip()
        fixed = str(vuln.get("first_patched_version") or "unknown").strip()
        if not rng:
            continue
        out.append(
            {
                "id": cve,
                "ghsa_id": ghsa_id,
                "all_ids": all_ids,
                "severity": severity,
                "summary": summary,
                "vulnerable_range": rng,
                "fixed": fixed,
                "source": "GHSA",
            }
        )
    return out


def _cycle_for_eol(product: str, version: str) -> str | None:
    parsed = parse_partial_version(version)
    if parsed is None:
        return None
    maj, mn, _pt = parsed
    if product == "nodejs":
        return str(maj)
    if mn is None:
        return str(maj)
    return f"{maj}.{mn}"


def _is_cycle_eol(eol_value: Any, today: dt.date) -> tuple[bool, str]:
    if eol_value is True:
        return True, "true"
    if isinstance(eol_value, str):
        try:
            eol_date = dt.date.fromisoformat(eol_value[:10])
            return eol_date <= today, eol_value[:10]
        except ValueError:
            return False, eol_value
    return False, "false"


def evaluate_runtimes(
    refs: list[RuntimeRef],
    initial_findings: list[Finding],
    *,
    offline: bool = False,
    fetcher: Callable[..., Any] = http_json_request,
    today: dt.date | None = None,
) -> tuple[list[Finding], dict[str, str], list[str]]:
    findings = list(initial_findings)
    seen_fp = {f.fingerprint for f in findings}
    feed_status: dict[str, str] = {}
    warnings: list[str] = []
    current_date = today or dt.datetime.now(dt.timezone.utc).date()

    def add_finding(f: Finding) -> None:
        if f.fingerprint not in seen_fp:
            seen_fp.add(f.fingerprint)
            findings.append(f)

    if offline:
        return findings, {"osv": "offline", "ghsa": "offline", "nodejs_dist": "offline", "endoflife": "offline"}, warnings

    exact_node_versions = sorted({r.version for r in refs if r.product == "nodejs" and r.exact})
    has_node_refs = any(r.product == "nodejs" for r in refs)
    products = sorted({r.product for r in refs})

    # 1. OSV per exact Node.js version
    osv_by_ver: dict[str, list[dict[str, Any]]] = {}
    if exact_node_versions:
        osv_failed = False
        for ver in exact_node_versions:
            try:
                data = fetcher(
                    "https://api.osv.dev/v1/query",
                    method="POST",
                    payload={"package": {"name": "node", "ecosystem": "npm"}, "version": ver},
                )
                osv_by_ver[ver] = [_normalize_osv_vuln(v) for v in data.get("vulns", [])]
            except Exception as exc:
                osv_failed = True
                warnings.append(f"OSV feed unavailable for node {ver}: {exc}")
        feed_status["osv"] = "degraded" if osv_failed else "ok"
    else:
        feed_status["osv"] = "skipped"

    # 2. GitHub Global Advisories for npm/node
    ghsa_entries: list[dict[str, Any]] = []
    if has_node_refs:
        gh_headers = {"Accept": "application/vnd.github+json"}
        gh_token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if gh_token:
            gh_headers["Authorization"] = f"Bearer {gh_token}"
        try:
            raw_adv = fetcher(
                "https://api.github.com/advisories?ecosystem=npm&affects=node&per_page=30",
                headers=gh_headers,
            )
            if isinstance(raw_adv, list):
                for adv in raw_adv:
                    ghsa_entries.extend(_normalize_ghsa(adv))
            feed_status["ghsa"] = "ok"
        except Exception as exc:
            feed_status["ghsa"] = "degraded"
            warnings.append(f"GitHub Advisories feed unavailable: {exc}")
    else:
        feed_status["ghsa"] = "skipped"

    # 3. Node.js official release index (security: true releases)
    node_releases: list[dict[str, Any]] = []
    if exact_node_versions:
        try:
            raw_dist = fetcher("https://nodejs.org/dist/index.json")
            if isinstance(raw_dist, list):
                node_releases = raw_dist
            feed_status["nodejs_dist"] = "ok"
        except Exception as exc:
            feed_status["nodejs_dist"] = "degraded"
            warnings.append(f"nodejs.org dist index unavailable: {exc}")
    else:
        feed_status["nodejs_dist"] = "skipped"

    # 4. endoflife.date per discovered product
    eol_by_product: dict[str, list[dict[str, Any]]] = {}
    if products:
        eol_failed = False
        for prod in products:
            try:
                raw_eol = fetcher(f"https://endoflife.date/api/{prod}.json")
                if isinstance(raw_eol, list):
                    eol_by_product[prod] = raw_eol
            except Exception as exc:
                eol_failed = True
                warnings.append(f"endoflife.date feed unavailable for {prod}: {exc}")
        feed_status["endoflife"] = "degraded" if eol_failed else "ok"
    else:
        feed_status["endoflife"] = "skipped"

    # Evaluate each runtime reference
    for ref in refs:
        if ref.product == "nodejs" and ref.exact:
            ver_tuple = parse_semver(ref.version)
            if ver_tuple is None:
                continue
            reported_ids: set[str] = set()

            # OSV exact matches
            for adv in osv_by_ver.get(ref.version, []):
                if not _is_high_or_critical(adv["severity"]):
                    continue
                if adv["all_ids"] & reported_ids:
                    continue
                reported_ids |= adv["all_ids"]
                add_finding(
                    Finding(
                        rule_id="runtime/advisory",
                        level="error",
                        message=(
                            f"Node.js {ref.version} ({ref.source}) affected by {adv['id']} "
                            f"[{adv['severity'] or 'HIGH'}]: {adv['summary']} (fixed in {adv['fixed']})"
                        ),
                        path=ref.path,
                        line=ref.line,
                        fingerprint=f"advisory:{ref.path}:{ref.line}:{ref.version}:{adv['id']}",
                    )
                )

            # GHSA exact matches
            for adv in ghsa_entries:
                if not _is_high_or_critical(adv["severity"]):
                    continue
                if not satisfies_range(ver_tuple, adv["vulnerable_range"]):
                    continue
                if adv["all_ids"] & reported_ids:
                    continue
                reported_ids |= adv["all_ids"]
                add_finding(
                    Finding(
                        rule_id="runtime/advisory",
                        level="error",
                        message=(
                            f"Node.js {ref.version} ({ref.source}) affected by {adv['id']} "
                            f"[{adv['severity'] or 'HIGH'}]: {adv['summary']} (fixed in {adv['fixed']})"
                        ),
                        path=ref.path,
                        line=ref.line,
                        fingerprint=f"advisory:{ref.path}:{ref.line}:{ref.version}:{adv['id']}",
                    )
                )

            # nodejs.org security releases newer in same major line
            if node_releases:
                newer_sec: list[tuple[tuple[int, int, int], str]] = []
                for row in node_releases:
                    rv = parse_semver(str(row.get("version", "")))
                    if rv is None or rv[0] != ver_tuple[0]:
                        continue
                    if row.get("security") is True and rv > ver_tuple:
                        newer_sec.append((rv, str(row["version"]).lstrip("vV")))
                if newer_sec:
                    newer_sec.sort()
                    latest_sec = newer_sec[-1][1]
                    sec_list = ", ".join(v for _, v in newer_sec)
                    add_finding(
                        Finding(
                            rule_id="runtime/nodejs-security-release",
                            level="error",
                            message=(
                                f"Node.js {ref.version} ({ref.source}) is behind newer security release(s) "
                                f"in major line {ver_tuple[0]}: {sec_list} (upgrade to >= {latest_sec})."
                            ),
                            path=ref.path,
                            line=ref.line,
                            fingerprint=f"node-sec-release:{ref.path}:{ref.line}:{ref.version}:{latest_sec}",
                        )
                    )

        elif ref.product == "nodejs" and ref.is_range:
            seen_range_ids: set[str] = set()
            for adv in ghsa_entries:
                if not _is_high_or_critical(adv["severity"]):
                    continue
                if adv["all_ids"] & seen_range_ids:
                    continue
                sample = range_intersects_advisory(ref.version, adv["vulnerable_range"])
                if sample is not None:
                    seen_range_ids |= adv["all_ids"]
                    sample_str = f"{sample[0]}.{sample[1]}.{sample[2]}"
                    add_finding(
                        Finding(
                            rule_id="runtime/engines-range-vulnerable",
                            level="warning",
                            message=(
                                f"engines.node '{ref.version}' permits Node.js {sample_str}, affected by "
                                f"{adv['id']} [{adv['severity'] or 'HIGH'}] ({adv['vulnerable_range']}, "
                                f"fixed in {adv['fixed']})."
                            ),
                            path=ref.path,
                            line=ref.line,
                            fingerprint=f"engines-range:{ref.path}:{ref.line}:{adv['id']}",
                        )
                    )

        # EOL check for non-range pins (exact and floating cycles)
        if not ref.is_range and ref.product in eol_by_product:
            cycle = _cycle_for_eol(ref.product, ref.version)
            if cycle is not None:
                for row in eol_by_product[ref.product]:
                    if str(row.get("cycle", "")) == cycle:
                        is_eol, eol_detail = _is_cycle_eol(row.get("eol"), current_date)
                        if is_eol:
                            add_finding(
                                Finding(
                                    rule_id="runtime/eol",
                                    level="warning",
                                    message=(
                                        f"{ref.product} {ref.version} ({ref.source}, cycle {cycle}) "
                                        f"reached end-of-life ({eol_detail})."
                                    ),
                                    path=ref.path,
                                    line=ref.line,
                                    fingerprint=f"eol:{ref.path}:{ref.line}:{ref.product}:{cycle}",
                                )
                            )
                        break

    return findings, feed_status, warnings


def build_sarif(findings: list[Finding]) -> dict[str, Any]:
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "craetive-runtime-audit",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/craetive-australia/.github",
                        "rules": RULES,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit pinned runtimes and container base images.")
    parser.add_argument("--repo-root", default=".", help="Path to repository root")
    parser.add_argument("--output-sarif", default="results/runtime-audit.sarif", help="SARIF output path")
    parser.add_argument("--output-json", default="results/runtime-audit.json", help="JSON summary output path")
    parser.add_argument("--offline", action="store_true", help="Skip network advisory/EOL lookups")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root)
    refs, initial_findings = discover_runtimes(repo_root)
    findings, feed_status, warnings = evaluate_runtimes(refs, initial_findings, offline=args.offline)

    sarif_path = pathlib.Path(args.output_sarif)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(build_sarif(findings), indent=2) + "\n", encoding="utf-8")

    json_payload = {
        "runtimes": [dataclasses.asdict(r) for r in refs],
        "feeds": feed_status,
        "feed_warnings": warnings,
        "findings": [dataclasses.asdict(f) for f in findings],
        "counts": {
            "errors": sum(1 for f in findings if f.level == "error"),
            "warnings": sum(1 for f in findings if f.level == "warning"),
        },
    }
    json_path = pathlib.Path(args.output_json)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")

    print(f"Discovered {len(refs)} runtime/base-image reference(s).")
    for r in refs:
        kind = "range" if r.is_range else ("exact" if r.exact else "floating")
        print(f"  - {r.product} {r.version} ({kind}) [{r.source}] {r.path}:{r.line}")
    print(f"Feeds: {feed_status}")

    for w in warnings:
        print(f"::warning::{w}")

    errors = [f for f in findings if f.level == "error"]
    non_blocking = [f for f in findings if f.level != "error"]
    for f in errors:
        print(f"::error file={f.path},line={f.line}::{f.message}")
    for f in non_blocking:
        print(f"::warning file={f.path},line={f.line}::{f.message}")

    print(f"Runtime audit complete: {len(errors)} blocking error(s), {len(non_blocking)} warning(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
