#!/usr/bin/env python3
"""Package registry (npm, PyPI, Official MCP Registry) and OSV.dev audit helpers.

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from _common import (
    build_candidate_audit_report,
    http_get_json,
    http_post_json,
)

NPM_REGISTRY_API = "https://registry.npmjs.org"
PYPI_API_BASE = "https://pypi.org/pypi"
MCP_REGISTRY_API = "https://registry.modelcontextprotocol.io/v0/servers"
OSV_QUERY_API = "https://api.osv.dev/v1/query"

NPM_URL_RE = re.compile(
    r"^https?://(?:www\.)?npmjs\.com/package/(@?[^/?#]+(?:/[^/?#]+)?)(?:/v/([^/?#]+))?/?$",
    re.IGNORECASE,
)
PYPI_URL_RE = re.compile(
    r"^https?://(?:www\.)?pypi\.org/project/([^/?#]+)(?:/([^/?#]+))?/?$",
    re.IGNORECASE,
)
EXACT_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z._+-]*$")

GetJsonFn = Callable[..., Tuple[Optional[Any], Optional[str]]]
PostJsonFn = Callable[..., Tuple[Optional[Any], Optional[str]]]
AnalyzeManifestsFn = Callable[[Dict[str, str]], Dict[str, Any]]
ClassifyLicenseFn = Callable[[str], Tuple[str, str]]
ClassifyMaintenanceFn = Callable[[str, bool], Tuple[str, str]]
DetectLicenseTextFn = Callable[[str], str]
ParseGitHubDetailsFn = Callable[[str], Optional[Dict[str, Optional[str]]]]


def parse_package_target(target: str) -> Optional[Tuple[str, str, Optional[str]]]:
    """Parse `npm:...`, `pypi:...`, `mcp:...`, or npmjs/pypi URLs into `(ecosystem, name, optional_version)`."""
    cleaned = target.strip()
    if not cleaned:
        return None
    low = cleaned.lower()

    if low.startswith("npm:"):
        spec = cleaned[4:].strip()
        if not spec:
            return None
        if spec.startswith("@"):
            slash_idx = spec.find("/")
            if slash_idx == -1:
                return "npm", spec, None
            at_idx = spec.find("@", slash_idx + 1)
            if at_idx == -1:
                return "npm", spec, None
            return "npm", spec[:at_idx], spec[at_idx + 1 :].strip() or None
        if "@" in spec:
            name, ver = spec.split("@", 1)
            return "npm", name.strip(), ver.strip() or None
        return "npm", spec, None

    if low.startswith("pypi:"):
        spec = cleaned[5:].strip()
        if not spec:
            return None
        if "==" in spec:
            name, ver = spec.split("==", 1)
            return "pypi", name.strip(), ver.strip() or None
        if "@" in spec:
            name, ver = spec.split("@", 1)
            return "pypi", name.strip(), ver.strip() or None
        return "pypi", spec, None

    if low.startswith("mcp:"):
        name = cleaned[4:].strip()
        return ("mcp", name, None) if name else None

    npm_url = NPM_URL_RE.match(cleaned)
    if npm_url:
        return "npm", npm_url.group(1), npm_url.group(2)

    pypi_url = PYPI_URL_RE.match(cleaned)
    if pypi_url:
        return "pypi", pypi_url.group(1), pypi_url.group(2)

    return None


def _is_exact_pinned_version(version: Optional[str]) -> bool:
    if not version:
        return False
    val = version.strip()
    if val.lower() in ("latest", "next", "beta", "alpha", "canary", "main", "master"):
        return False
    if any(ch in val for ch in ("*", "^", "~", ">", "<", "=", "|", " ")):
        return False
    return bool(EXACT_VERSION_RE.match(val))


def _normalize_repo_slug(
    raw_repo: Any,
    parse_github_details_fn: Optional[ParseGitHubDetailsFn] = None,
) -> Optional[str]:
    """Extract lowercase `owner/repo` from a GitHub URL, git+https URL, or dict `{'url': ...}`."""
    raw_url = ""
    if isinstance(raw_repo, dict):
        url_val = raw_repo.get("url")
        if isinstance(url_val, str):
            raw_url = url_val.strip()
    elif isinstance(raw_repo, str):
        raw_url = raw_repo.strip()
    if not raw_url:
        return None
    normalized = raw_url
    for prefix in ("git+", "ssh://git@github.com/", "git@github.com:", "github:"):
        if normalized.lower().startswith(prefix):
            if prefix == "git+":
                normalized = normalized[4:]
            else:
                normalized = "https://github.com/" + normalized[len(prefix):]
    if normalized.lower().startswith("git://github.com/"):
        normalized = "https://github.com/" + normalized[len("git://github.com/"):]
    if parse_github_details_fn is not None:
        details = parse_github_details_fn(normalized)
        if details and details.get("owner") and details.get("repo"):
            return f"{details['owner']}/{details['repo']}".lower()
    m = re.search(
        r"github\.com[:/]([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/([A-Za-z0-9._-]+?)(?:\.git)?(?:[/?#]|$)",
        normalized,
        re.IGNORECASE,
    )
    if m:
        return f"{m.group(1)}/{m.group(2)}".lower()
    return None


def query_osv_vulnerabilities(
    ecosystem: str,
    package_name: str,
    version: str,
    timeout_sec: int,
    *,
    post_json_fn: Optional[PostJsonFn] = None,
) -> Dict[str, Any]:
    """Query OSV.dev for known vulnerabilities affecting a specific package version."""
    post_fn = post_json_fn or http_post_json
    payload = {
        "package": {"name": package_name, "ecosystem": ecosystem},
        "version": version,
    }
    data, err = post_fn(OSV_QUERY_API, payload, timeout_sec=timeout_sec)
    if err or not isinstance(data, dict):
        return {
            "status": "unavailable",
            "vulnerabilities": [],
            "error": err or "Invalid response from OSV.dev",
        }
    raw_vulns = data.get("vulns")
    vulns: List[Dict[str, str]] = []
    if isinstance(raw_vulns, list):
        for item in raw_vulns:
            if not isinstance(item, dict):
                continue
            vuln_id = str(item.get("id") or "").strip()
            if not vuln_id:
                continue
            summary = " ".join(str(item.get("summary") or item.get("details") or "").split())[:120]
            sev = ""
            db_spec = item.get("database_specific")
            if isinstance(db_spec, dict) and isinstance(db_spec.get("severity"), str):
                sev = db_spec["severity"].strip().upper()
            vulns.append({"id": vuln_id, "summary": summary, "severity": sev or "UNKNOWN"})
    return {"status": "ok", "vulnerabilities": vulns, "error": None}


def _check_repo_match(
    declared_repo: Optional[str],
    expected_repo: Optional[str],
    red_flags: List[str],
    label: str,
    parse_github_details_fn: Optional[ParseGitHubDetailsFn] = None,
) -> Optional[bool]:
    if not expected_repo:
        return None
    expected_slug = _normalize_repo_slug(expected_repo, parse_github_details_fn)
    if not expected_slug:
        return None
    if not declared_repo:
        red_flags.append(
            f"BLOCKER: {label} does not declare a repository URL to verify ownership against '{expected_slug}'."
        )
        return False
    if declared_repo != expected_slug:
        red_flags.append(
            f"BLOCKER: {label} repository '{declared_repo}' does not match expected '{expected_slug}'."
        )
        return False
    return True


def _extract_npm_license(meta: Dict[str, Any]) -> str:
    lic = meta.get("license")
    if isinstance(lic, str) and lic.strip():
        return lic.strip()
    if isinstance(lic, dict) and isinstance(lic.get("type"), str):
        return lic["type"].strip()
    return "NONE"


def inspect_npm_package(
    pkg_name: str,
    pinned_version: Optional[str],
    expected_repo: Optional[str],
    timeout_sec: int,
    *,
    analyze_manifests_fn: AnalyzeManifestsFn,
    classify_license_fn: ClassifyLicenseFn,
    classify_maintenance_fn: ClassifyMaintenanceFn,
    parse_github_details_fn: Optional[ParseGitHubDetailsFn] = None,
    get_json_fn: Optional[GetJsonFn] = None,
    post_json_fn: Optional[PostJsonFn] = None,
) -> Dict[str, Any]:
    """Audit an npm package for license, maintenance, install scripts, repo ownership, version pinning, and OSV vulns."""
    get_fn = get_json_fn or http_get_json
    requested_spec = pinned_version.strip() if pinned_version else ""
    is_pinned = _is_exact_pinned_version(requested_spec or None)
    resolved_via_tag: Optional[str] = None

    url = f"{NPM_REGISTRY_API}/{quote(pkg_name, safe='@/')}"
    data, err = get_fn(url, timeout_sec=timeout_sec)
    used_version_endpoint = False

    # Huge npm packuments (e.g. typescript, express) exceed the HTTP byte cap;
    # fall back to the compact `/<pkg>/<version-or-tag>` endpoint when possible.
    if (err and "truncated" in err.lower()) and (
        not requested_spec or is_pinned or re.match(r"^[A-Za-z][A-Za-z0-9._-]*$", requested_spec)
    ):
        ver_seg = requested_spec or "latest"
        ver_url = f"{url}/{quote(ver_seg, safe='')}"
        vdata, verr = get_fn(ver_url, timeout_sec=timeout_sec)
        if not verr and isinstance(vdata, dict) and isinstance(vdata.get("version"), str):
            data = vdata
            err = None
            used_version_endpoint = True
            if requested_spec and not is_pinned:
                resolved_via_tag = requested_spec

    if err or not isinstance(data, dict):
        return {
            "status": "unavailable",
            "candidate": f"npm:{pkg_name}",
            "error": err or "Could not fetch npm package metadata",
        }

    if used_version_endpoint:
        ver_meta = data
        resolved_version = str(ver_meta.get("version") or "").strip()
        time_map: Dict[str, Any] = {}
        pushed_raw = ""
    else:
        dist_tags = data.get("dist-tags") if isinstance(data.get("dist-tags"), dict) else {}
        versions_map = data.get("versions") if isinstance(data.get("versions"), dict) else {}

        if not requested_spec:
            resolved_version = str(dist_tags.get("latest") or "").strip()
        elif is_pinned:
            resolved_version = requested_spec
        elif requested_spec in dist_tags:
            resolved_via_tag = requested_spec
            resolved_version = str(dist_tags.get(requested_spec) or "").strip()
        elif requested_spec in versions_map:
            resolved_version = requested_spec
        else:
            return {
                "status": "unavailable",
                "candidate": f"npm:{pkg_name}@{requested_spec}",
                "error": (
                    f"Requested npm version/range '{requested_spec}' is not an exact version or known dist-tag; "
                    "refusing to silently audit 'latest'."
                ),
            }

        if not resolved_version or resolved_version not in versions_map:
            return {
                "status": "unavailable",
                "candidate": f"npm:{pkg_name}@{resolved_version or requested_spec or 'latest'}",
                "error": f"Version '{resolved_version or requested_spec or 'latest'}' not found on npm.",
            }

        ver_meta = versions_map[resolved_version] if isinstance(versions_map[resolved_version], dict) else {}
        time_map = data.get("time") if isinstance(data.get("time"), dict) else {}
        pushed_raw = str(time_map.get(resolved_version) or time_map.get("modified") or "")

    license_spdx = _extract_npm_license(ver_meta)
    if license_spdx == "NONE":
        license_spdx = _extract_npm_license(data)

    pushed_date = pushed_raw[:10] if len(pushed_raw) >= 10 else pushed_raw

    declared_repo = _normalize_repo_slug(
        ver_meta.get("repository") or data.get("repository"),
        parse_github_details_fn,
    )

    files: Dict[str, str] = {"package.json": json.dumps(ver_meta)}
    manifest_audit = analyze_manifests_fn(files)
    red_flags = list(manifest_audit["red_flags"])
    read_errors: List[str] = []

    if not is_pinned:
        if resolved_via_tag:
            red_flags.append(
                f"CAUTION: npm package '{pkg_name}' uses dist-tag '{resolved_via_tag}' instead of an exact version pin (resolved '{resolved_version}')."
            )
        else:
            red_flags.append(
                f"CAUTION: npm package '{pkg_name}' is not pinned to an exact version (resolved latest '{resolved_version}')."
            )

    repo_matches = _check_repo_match(
        declared_repo,
        expected_repo,
        red_flags,
        f"npm:{pkg_name}",
        parse_github_details_fn,
    )

    osv_res = query_osv_vulnerabilities(
        "npm",
        pkg_name,
        resolved_version,
        timeout_sec=timeout_sec,
        post_json_fn=post_json_fn,
    )
    vulns = osv_res["vulnerabilities"]
    if osv_res["status"] != "ok":
        read_errors.append(f"osv.dev ({osv_res['error']})")
    elif vulns:
        ids = ", ".join(v["id"] for v in vulns[:5])
        more = f" (+{len(vulns) - 5} more)" if len(vulns) > 5 else ""
        red_flags.append(
            f"BLOCKER: OSV.dev reports {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'} in npm:{pkg_name}@{resolved_version}: {ids}{more}"
        )

    if any(f.startswith("BLOCKER:") for f in red_flags):
        manifest_audit["security_signal"] = "blocker"
    elif red_flags:
        manifest_audit["security_signal"] = "caution"
    manifest_audit["red_flags"] = red_flags

    lic_sig, lic_detail = classify_license_fn(license_spdx)
    maint_sig, maint_detail = classify_maintenance_fn(pushed_raw, False)

    return build_candidate_audit_report(
        source="npm",
        candidate=f"npm:{pkg_name}@{resolved_version}",
        license_info={"spdx": license_spdx, "signal": lic_sig, "detail": lic_detail},
        maintenance_info={
            "pushed": pushed_date,
            "archived": False,
            "signal": maint_sig,
            "detail": maint_detail,
        },
        manifest_audit=manifest_audit,
        files=files,
        read_errors=read_errors,
        extra_metadata={
            "url": f"https://www.npmjs.com/package/{pkg_name}/v/{resolved_version}",
            "version": resolved_version,
            "version_pinned": is_pinned,
            "repository": declared_repo or "",
            "repo_matches_expected": repo_matches,
            "osv_vulnerabilities": vulns,
            "description": " ".join(str(ver_meta.get("description") or "").split())[:160],
        },
    )


def _extract_pypi_license(
    info: Dict[str, Any],
    detect_license_text_fn: DetectLicenseTextFn,
) -> str:
    lic_expr = str(info.get("license_expression") or "").strip()
    if lic_expr:
        return lic_expr
    lic = str(info.get("license") or "").strip()
    if lic and len(lic) <= 40 and "\n" not in lic:
        return lic
    classifiers = info.get("classifiers")
    if isinstance(classifiers, list):
        for clf in classifiers:
            if not isinstance(clf, str) or not clf.startswith("License :: "):
                continue
            low = clf.lower()
            if "mit license" in low:
                return "MIT"
            if "apache software license" in low:
                return "Apache-2.0"
            if "bsd license" in low:
                return "BSD-3-Clause"
            if "isc license" in low:
                return "ISC"
            if "mozilla public license 2.0" in low:
                return "MPL-2.0"
            if "lesser general public license" in low:
                return "LGPL-3.0"
            if "affero general public license" in low:
                return "AGPL-3.0"
            if "gnu general public license" in low:
                return "GPL-3.0"
    if lic:
        return detect_license_text_fn(lic)
    return "NONE"


def _extract_pypi_repo(
    info: Dict[str, Any],
    parse_github_details_fn: Optional[ParseGitHubDetailsFn] = None,
) -> Optional[str]:
    project_urls = info.get("project_urls")
    if isinstance(project_urls, dict):
        for key in ("Source", "Source Code", "Repository", "GitHub", "Homepage", "Code"):
            for k, v in project_urls.items():
                if isinstance(k, str) and k.lower() == key.lower() and isinstance(v, str):
                    slug = _normalize_repo_slug(v, parse_github_details_fn)
                    if slug:
                        return slug
        for v in project_urls.values():
            if isinstance(v, str):
                slug = _normalize_repo_slug(v, parse_github_details_fn)
                if slug:
                    return slug
    home_page = info.get("home_page")
    if isinstance(home_page, str):
        return _normalize_repo_slug(home_page, parse_github_details_fn)
    return None


def inspect_pypi_package(
    pkg_name: str,
    pinned_version: Optional[str],
    expected_repo: Optional[str],
    timeout_sec: int,
    *,
    analyze_manifests_fn: AnalyzeManifestsFn,
    classify_license_fn: ClassifyLicenseFn,
    classify_maintenance_fn: ClassifyMaintenanceFn,
    detect_license_text_fn: DetectLicenseTextFn,
    parse_github_details_fn: Optional[ParseGitHubDetailsFn] = None,
    get_json_fn: Optional[GetJsonFn] = None,
    post_json_fn: Optional[PostJsonFn] = None,
) -> Dict[str, Any]:
    """Audit a PyPI package for license, release recency, dependency count, repo ownership, version pinning, and OSV vulns."""
    get_fn = get_json_fn or http_get_json
    is_pinned = _is_exact_pinned_version(pinned_version)
    if is_pinned and pinned_version:
        url = f"{PYPI_API_BASE}/{quote(pkg_name)}/{quote(pinned_version.strip())}/json"
    else:
        url = f"{PYPI_API_BASE}/{quote(pkg_name)}/json"

    data, err = get_fn(url, timeout_sec=timeout_sec)
    if err or not isinstance(data, dict) or not isinstance(data.get("info"), dict):
        return {
            "status": "unavailable",
            "candidate": f"pypi:{pkg_name}",
            "error": err or "Could not fetch PyPI package metadata",
        }

    info = data["info"]
    resolved_version = str(info.get("version") or (pinned_version or "")).strip()
    license_spdx = _extract_pypi_license(info, detect_license_text_fn)
    declared_repo = _extract_pypi_repo(info, parse_github_details_fn)

    pushed_raw = ""
    urls_list = data.get("urls")
    if isinstance(urls_list, list):
        for u in urls_list:
            if isinstance(u, dict) and isinstance(u.get("upload_time_iso_8601"), str):
                pushed_raw = u["upload_time_iso_8601"]
                break
    pushed_date = pushed_raw[:10] if len(pushed_raw) >= 10 else pushed_raw

    requires_dist = info.get("requires_dist")
    direct_deps: List[str] = []
    if isinstance(requires_dist, list):
        for req in requires_dist:
            if not isinstance(req, str):
                continue
            if "extra ==" in req.replace(" ", "").lower().replace("extra==", "extra =="):
                continue
            direct_deps.append(req)
    files: Dict[str, str] = {"requirements.txt": "\n".join(direct_deps)} if direct_deps else {}
    manifest_audit = analyze_manifests_fn(files)
    if not direct_deps:
        manifest_audit["ecosystems"] = ["python"]
    red_flags = list(manifest_audit["red_flags"])
    read_errors: List[str] = []

    if not is_pinned:
        red_flags.append(
            f"CAUTION: PyPI package '{pkg_name}' is not pinned to an exact version (resolved latest '{resolved_version}')."
        )

    repo_matches = _check_repo_match(
        declared_repo,
        expected_repo,
        red_flags,
        f"pypi:{pkg_name}",
        parse_github_details_fn,
    )

    osv_res = query_osv_vulnerabilities(
        "PyPI",
        pkg_name,
        resolved_version,
        timeout_sec=timeout_sec,
        post_json_fn=post_json_fn,
    )
    vulns = osv_res["vulnerabilities"]
    if osv_res["status"] != "ok":
        read_errors.append(f"osv.dev ({osv_res['error']})")
    elif vulns:
        ids = ", ".join(v["id"] for v in vulns[:5])
        more = f" (+{len(vulns) - 5} more)" if len(vulns) > 5 else ""
        red_flags.append(
            f"BLOCKER: OSV.dev reports {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'} in pypi:{pkg_name}=={resolved_version}: {ids}{more}"
        )

    if any(f.startswith("BLOCKER:") for f in red_flags):
        manifest_audit["security_signal"] = "blocker"
    elif red_flags:
        manifest_audit["security_signal"] = "caution"
    manifest_audit["red_flags"] = red_flags

    lic_sig, lic_detail = classify_license_fn(license_spdx)
    maint_sig, maint_detail = classify_maintenance_fn(pushed_raw, False)

    return build_candidate_audit_report(
        source="pypi",
        candidate=f"pypi:{pkg_name}=={resolved_version}",
        license_info={"spdx": license_spdx, "signal": lic_sig, "detail": lic_detail},
        maintenance_info={
            "pushed": pushed_date,
            "archived": False,
            "signal": maint_sig,
            "detail": maint_detail,
        },
        manifest_audit=manifest_audit,
        files=files,
        read_errors=read_errors,
        extra_metadata={
            "url": f"https://pypi.org/project/{pkg_name}/{resolved_version}/",
            "version": resolved_version,
            "version_pinned": is_pinned,
            "repository": declared_repo or "",
            "repo_matches_expected": repo_matches,
            "osv_vulnerabilities": vulns,
            "description": " ".join(str(info.get("summary") or "").split())[:160],
        },
    )


def inspect_mcp_server(
    server_name: str,
    expected_repo: Optional[str],
    timeout_sec: int,
    *,
    analyze_manifests_fn: AnalyzeManifestsFn,
    classify_license_fn: ClassifyLicenseFn,
    classify_maintenance_fn: ClassifyMaintenanceFn,
    detect_license_text_fn: DetectLicenseTextFn,
    parse_github_details_fn: Optional[ParseGitHubDetailsFn] = None,
    get_json_fn: Optional[GetJsonFn] = None,
    post_json_fn: Optional[PostJsonFn] = None,
) -> Dict[str, Any]:
    """Audit an entry from the Official MCP Registry, including its backing npm/PyPI package and OSV vulns."""
    get_fn = get_json_fn or http_get_json
    url = f"{MCP_REGISTRY_API}?{urlencode({'search': server_name, 'version': 'latest', 'limit': '10'})}"
    data, err = get_fn(url, timeout_sec=timeout_sec)
    if err or not isinstance(data, dict):
        return {
            "status": "unavailable",
            "candidate": f"mcp:{server_name}",
            "error": err or "Could not query official MCP Registry",
        }

    raw_servers = data.get("servers")
    matched_srv: Optional[Dict[str, Any]] = None
    if isinstance(raw_servers, list):
        target_low = server_name.strip().lower()
        for item in raw_servers:
            if not isinstance(item, dict):
                continue
            srv = item.get("server") if isinstance(item.get("server"), dict) else item
            if isinstance(srv, dict) and str(srv.get("name") or "").strip().lower() == target_low:
                matched_srv = srv
                break

    if matched_srv is None:
        return {
            "status": "unavailable",
            "candidate": f"mcp:{server_name}",
            "error": f"MCP server '{server_name}' not found in official MCP Registry.",
        }

    srv_version = str(matched_srv.get("version") or "").strip()
    srv_repo = _normalize_repo_slug(matched_srv.get("repository"), parse_github_details_fn)
    repo_to_check = expected_repo or srv_repo
    description = " ".join(str(matched_srv.get("description") or "").split())[:160]

    red_flags: List[str] = []
    read_errors: List[str] = []
    repo_matches = _check_repo_match(
        srv_repo,
        expected_repo,
        red_flags,
        f"mcp:{server_name}",
        parse_github_details_fn,
    )

    audited_packages: List[Dict[str, Any]] = []
    all_vulns: List[Dict[str, str]] = []
    ecosystems: List[str] = []
    total_deps = 0
    license_info: Dict[str, str] = {
        "spdx": "UNKNOWN",
        "signal": "caution",
        "detail": "MCP Registry entry does not declare a backing npm/PyPI package license.",
    }
    maintenance_info: Dict[str, Any] = {
        "pushed": "",
        "archived": False,
        "signal": "caution",
        "detail": "MCP Registry metadata lacks last push timestamp.",
    }
    inspected_files: Dict[str, str] = {}

    skipped_pkg_types: List[str] = []
    raw_pkgs = matched_srv.get("packages")
    if isinstance(raw_pkgs, list):
        for pkg in raw_pkgs[:3]:
            if not isinstance(pkg, dict):
                continue
            reg_type = str(pkg.get("registryType") or pkg.get("registry_name") or "").strip().lower()
            pkg_id = str(pkg.get("identifier") or pkg.get("name") or "").strip()
            pkg_ver = str(pkg.get("version") or "").strip() or None
            if not pkg_id or reg_type not in ("npm", "pypi"):
                if reg_type and reg_type not in skipped_pkg_types:
                    skipped_pkg_types.append(reg_type)
                continue
            if reg_type == "npm":
                pkg_rep = inspect_npm_package(
                    pkg_id,
                    pkg_ver,
                    repo_to_check,
                    timeout_sec=timeout_sec,
                    analyze_manifests_fn=analyze_manifests_fn,
                    classify_license_fn=classify_license_fn,
                    classify_maintenance_fn=classify_maintenance_fn,
                    parse_github_details_fn=parse_github_details_fn,
                    get_json_fn=get_json_fn,
                    post_json_fn=post_json_fn,
                )
            else:
                pkg_rep = inspect_pypi_package(
                    pkg_id,
                    pkg_ver,
                    repo_to_check,
                    timeout_sec=timeout_sec,
                    analyze_manifests_fn=analyze_manifests_fn,
                    classify_license_fn=classify_license_fn,
                    classify_maintenance_fn=classify_maintenance_fn,
                    detect_license_text_fn=detect_license_text_fn,
                    parse_github_details_fn=parse_github_details_fn,
                    get_json_fn=get_json_fn,
                    post_json_fn=post_json_fn,
                )
            audited_packages.append(pkg_rep)
            if pkg_rep.get("status") != "ok":
                read_errors.append(f"{reg_type}:{pkg_id} ({pkg_rep.get('error', 'unavailable')})")
                continue
            red_flags.extend(pkg_rep["security"]["red_flags"])
            read_errors.extend(pkg_rep.get("read_errors", []))
            all_vulns.extend(pkg_rep.get("osv_vulnerabilities", []))
            for eco in pkg_rep["footprint"]["ecosystems"]:
                if eco not in ecosystems and eco != "unknown":
                    ecosystems.append(eco)
            total_deps += int(pkg_rep["footprint"]["direct_dependencies"])
            for fkey in pkg_rep.get("inspected_files", []):
                inspected_files[f"{reg_type}:{pkg_id}/{fkey}"] = ""
            if license_info["spdx"] == "UNKNOWN":
                license_info = pkg_rep["license"]
            if not maintenance_info.get("pushed"):
                maintenance_info = pkg_rep["maintenance"]

    if not audited_packages:
        if skipped_pkg_types:
            types_str = ", ".join(skipped_pkg_types)
            read_errors.append(
                f"No auditable npm/PyPI backing packages found (unsupported registry type(s): {types_str}); manual review required."
            )
        else:
            read_errors.append(
                "MCP Registry entry declares no auditable npm/PyPI backing packages; manual review required."
            )

    sec_signal = "blocker" if any(f.startswith("BLOCKER:") for f in red_flags) else ("caution" if red_flags else "pass")
    manifest_audit = {
        "ecosystems": ecosystems or ["mcp"],
        "direct_dependencies": total_deps,
        "footprint_signal": "pass" if total_deps <= 10 else "caution",
        "footprint_detail": f"Backing package direct runtime dependencies ({total_deps}).",
        "security_signal": sec_signal,
        "red_flags": red_flags,
    }

    return build_candidate_audit_report(
        source="mcp-registry",
        candidate=f"mcp:{server_name}",
        license_info=license_info,
        maintenance_info=maintenance_info,
        manifest_audit=manifest_audit,
        files=inspected_files,
        read_errors=read_errors,
        extra_metadata={
            "url": str((matched_srv.get("repository") or {}).get("url") or "")
            if isinstance(matched_srv.get("repository"), dict)
            else "",
            "version": srv_version,
            "repository": srv_repo or "",
            "repo_matches_expected": repo_matches,
            "osv_vulnerabilities": all_vulns,
            "audited_packages": [p.get("candidate") for p in audited_packages],
            "description": description,
        },
    )
