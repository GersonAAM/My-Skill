#!/usr/bin/env python3
"""Read-only Phase 2 Security Gate & Decision Matrix auditor for external or local candidates.

Zero external dependencies (Python 3.8+ standard library only).
Inspects a GitHub repository (`owner/repo`, `owner/repo@skill`, `gh:owner/repo`, or GitHub URL)
or a local directory without cloning or executing third-party code, checking:
1. License classification (Permissive pass vs. Weak-copyleft caution vs. Missing/GPL blocker)
2. Maintenance activity (`pushedAt` age and archived status)
3. Dependency footprint (`package.json`, `pyproject.toml`, `requirements.txt`)
4. Security Gate red flags (`preinstall`/`postinstall` hooks, `setup.py` network/exec calls,
   `curl | sh` remote shell patterns, base64-encoded exec payloads)
"""

from __future__ import annotations

import argparse
import ast
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlencode

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _common import (  # noqa: E402
    BASE64_EXEC_SHELL_RE,
    HTTP_USER_AGENT,
    PIPE_TO_SHELL_RE,
    abs_path,
    build_candidate_audit_report,
    github_api_headers,
    http_get_json,
    http_post_json,
)

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]

MAX_INSPECT_BYTES = 131072

PERMISSIVE_LICENSES: Set[str] = {
    "0BSD",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BlueOak-1.0.0",
    "CC0-1.0",
    "ISC",
    "MIT",
    "MIT-0",
    "Unlicense",
    "Zlib",
}
_PERMISSIVE_BY_UPPER: Dict[str, str] = {lic.upper(): lic for lic in PERMISSIVE_LICENSES}
WEAK_COPYLEFT_LICENSES: Set[str] = {
    "CDDL-1.0",
    "CDDL-1.1",
    "EPL-1.0",
    "EPL-2.0",
    "LGPL-2.0",
    "LGPL-2.0-only",
    "LGPL-2.0-or-later",
    "LGPL-2.1",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MPL-2.0",
}
_WEAK_COPYLEFT_BY_UPPER: Dict[str, str] = {lic.upper(): lic for lic in WEAK_COPYLEFT_LICENSES}
WEAK_COPYLEFT_PREFIXES = ("LGPL", "MPL", "EPL", "CDDL")
STRONG_COPYLEFT_PREFIXES = ("AGPL", "GPL", "SSPL", "CC-BY-NC", "BUSL")

GITHUB_REPO_RE = re.compile(
    r"^(?:https?://(?:www\.)?github\.com/|gh:|github:)?"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)"
    r"/([A-Za-z0-9._-]+?)(?:\.git)?"
    r"(?:"
    r"@([A-Za-z0-9._-]+)"
    r"|/(?:tree|blob)/([^/?#]+)(?:/([^?#]*))?"
    r")?/?(?:\?[^#]*)?(?:#.*)?$"
)

INSTALL_LIFECYCLE_KEYS = ("preinstall", "install", "postinstall")
SUSPICIOUS_HOOK_RE = re.compile(
    r"\b(?:curl|wget|powershell|pwsh|invoke-webrequest|invoke-expression|iex|"
    r"nc|ncat|bash\s+-c|sh\s+-c|node\s+-e|python3?\s+-c|base64|atob|eval)\b",
    re.IGNORECASE,
)
IGNORED_SCRIPT_SUFFIXES = (
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".whl",
)
MAX_SKILL_SCRIPTS = 20
SETUP_PY_EXEC_RE = re.compile(
    r"\b(?:urllib\.request|urlopen|urlretrieve|requests\.(?:get|post|request)|"
    r"httpx\.(?:get|post)|subprocess\.(?:Popen|run|call|check_call|check_output)|"
    r"from\s+subprocess\s+import|from\s+os\s+import\s+(?:[^#\n]*\b)?(?:system|popen)\b|"
    r"os\.(?:system|popen)|socket\.connect|base64\.b64decode|\bexec\s*\(|\beval\s*\()\b"
)
_SETUP_DANGEROUS_TARGETS: Set[str] = {
    "subprocess.Popen",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "os.system",
    "os.popen",
    "os.execl",
    "os.execle",
    "os.execlp",
    "os.execv",
    "os.execve",
    "os.execvp",
    "os.spawnl",
    "os.spawnv",
    "os.spawnve",
    "os.spawnvp",
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib.request.Request",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "socket.create_connection",
    "socket.connect",
    "base64.b64decode",
    "base64.decodebytes",
    "exec",
    "eval",
    "__import__",
}
_SETUP_SUSPICIOUS_IMPORT_PREFIXES = (
    "subprocess",
    "urllib.request",
    "requests",
    "httpx",
)


def _analyze_setup_py(setup_raw: str) -> Tuple[List[str], List[str]]:
    """Return `(blocker_calls, caution_imports)` found in setup.py using AST alias resolution."""
    try:
        tree = ast.parse(setup_raw, filename="setup.py")
    except SyntaxError:
        hits = sorted(set(SETUP_PY_EXEC_RE.findall(setup_raw)))
        return hits, []

    mod_aliases: Dict[str, str] = {}
    sym_aliases: Dict[str, str] = {}
    suspicious_imports: Set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                if alias.asname:
                    mod_aliases[bound] = alias.name
                else:
                    mod_aliases[bound] = bound
                if alias.name.startswith(_SETUP_SUSPICIOUS_IMPORT_PREFIXES):
                    suspicious_imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod = node.module
            for alias in node.names:
                bound = alias.asname or alias.name
                full = f"{mod}.{alias.name}"
                sym_aliases[bound] = full
                if full in _SETUP_DANGEROUS_TARGETS or mod.startswith(_SETUP_SUSPICIOUS_IMPORT_PREFIXES):
                    suspicious_imports.add(full)

    called_targets: Set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        resolved = ""
        if isinstance(node.func, ast.Name):
            fname = node.func.id
            resolved = sym_aliases.get(fname, fname)
        elif isinstance(node.func, ast.Attribute):
            parts: List[str] = [node.func.attr]
            cur: ast.AST = node.func.value
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                root = sym_aliases.get(cur.id) or mod_aliases.get(cur.id, cur.id)
                parts.append(root)
                resolved = ".".join(reversed(parts))
            elif node.func.attr == "connect":
                resolved = "socket.connect"

        if resolved in _SETUP_DANGEROUS_TARGETS:
            called_targets.add(resolved)
        elif resolved.startswith(("subprocess.", "urllib.request.", "requests.", "httpx.")):
            called_targets.add(resolved)

    uncall_imports = sorted(suspicious_imports - called_targets)
    return sorted(called_targets), uncall_imports
_DEP_PKG_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_TOML_QUOTED_STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'')


def _norm_dep_pkg(raw_spec: str) -> Optional[str]:
    m = _DEP_PKG_NAME_RE.match(raw_spec)
    if not m:
        return None
    return re.sub(r"[-_.]+", "-", m.group(1).lower())


def _strip_toml_line_comment(line: str) -> str:
    in_quote: Optional[str] = None
    escaped = False
    for idx, ch in enumerate(line):
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\" and in_quote == '"':
                escaped = True
            elif ch == in_quote:
                in_quote = None
        elif ch in ('"', "'"):
            in_quote = ch
        elif ch == "#":
            return line[:idx]
    return line


def _unquoted_bracket_delta(text: str) -> int:
    delta = 0
    in_quote: Optional[str] = None
    escaped = False
    for ch in text:
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\" and in_quote == '"':
                escaped = True
            elif ch == in_quote:
                in_quote = None
        elif ch in ('"', "'"):
            in_quote = ch
        elif ch in ("[", "{"):
            delta += 1
        elif ch in ("]", "}"):
            delta -= 1
    return delta


def _slice_until_unquoted_close_bracket(text: str) -> Tuple[str, bool]:
    """Return `(prefix_before_closing_bracket, closed)` given text after opening `[`."""
    depth = 1
    in_quote: Optional[str] = None
    escaped = False
    for idx, ch in enumerate(text):
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\" and in_quote == '"':
                escaped = True
            elif ch == in_quote:
                in_quote = None
        elif ch in ('"', "'"):
            in_quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return text[:idx], True
    return text, False


def _count_pyproject_dependencies_fallback(pyproject_raw: str) -> int:
    """Zero-dependency Python 3.8+ parser for PEP 621 `dependencies` and Poetry `[tool.poetry.dependencies]`."""
    deps: Set[str] = set()
    section = ""
    in_project_deps = False
    deps_buf: List[str] = []
    poetry_val_depth = 0

    for raw_line in pyproject_raw.splitlines():
        line = _strip_toml_line_comment(raw_line).strip()
        if not line:
            continue

        if in_project_deps:
            chunk, closed = _slice_until_unquoted_close_bracket(line)
            deps_buf.append(chunk)
            if closed:
                joined = "\n".join(deps_buf)
                for m in _TOML_QUOTED_STR_RE.finditer(joined):
                    lit = m.group(1) if m.group(1) is not None else m.group(2)
                    pkg = _norm_dep_pkg(lit)
                    if pkg:
                        deps.add(pkg)
                deps_buf.clear()
                in_project_deps = False
            continue

        if poetry_val_depth > 0:
            poetry_val_depth = max(0, poetry_val_depth + _unquoted_bracket_delta(line))
            continue

        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").strip().lower()
            continue

        if section == "project":
            dep_start = re.match(r"^dependencies\s*=\s*\[(.*)$", line)
            if dep_start:
                rest = dep_start.group(1)
                chunk, closed = _slice_until_unquoted_close_bracket(rest)
                if closed:
                    for m in _TOML_QUOTED_STR_RE.finditer(chunk):
                        lit = m.group(1) if m.group(1) is not None else m.group(2)
                        pkg = _norm_dep_pkg(lit)
                        if pkg:
                            deps.add(pkg)
                else:
                    in_project_deps = True
                    deps_buf = [chunk]
        elif section == "tool.poetry.dependencies":
            kv = re.match(r'^([A-Za-z0-9_.-]+|"[^"]+"|\'[^\']+\')\s*=\s*(.*)$', line)
            if kv:
                raw_key = kv.group(1).strip("\"'")
                rhs = kv.group(2)
                if raw_key.lower() != "python":
                    pkg = _norm_dep_pkg(raw_key)
                    if pkg:
                        deps.add(pkg)
                poetry_val_depth = max(0, _unquoted_bracket_delta(rhs))

    return len(deps)


def _count_pyproject_dependencies(pyproject_raw: str) -> int:
    if tomllib is not None:
        try:
            parsed = tomllib.loads(pyproject_raw)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            deps: Set[str] = set()
            proj = parsed.get("project")
            if isinstance(proj, dict) and isinstance(proj.get("dependencies"), list):
                for item in proj["dependencies"]:
                    if isinstance(item, str):
                        pkg = _norm_dep_pkg(item)
                        if pkg:
                            deps.add(pkg)
            tool_tbl = parsed.get("tool")
            if isinstance(tool_tbl, dict):
                poetry_tbl = tool_tbl.get("poetry")
                if isinstance(poetry_tbl, dict) and isinstance(poetry_tbl.get("dependencies"), dict):
                    for key in poetry_tbl["dependencies"]:
                        if isinstance(key, str) and key.lower() != "python":
                            pkg = _norm_dep_pkg(key)
                            if pkg:
                                deps.add(pkg)
            return len(deps)
    return _count_pyproject_dependencies_fallback(pyproject_raw)
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def parse_github_target_details(target: str) -> Optional[Dict[str, Optional[str]]]:
    """Parse GitHub repo references including `owner/repo`, `owner/repo@skill`, and `/tree/<ref>/<subpath>` URLs."""
    cleaned = target.strip()
    if not cleaned:
        return None
    if not cleaned.lower().startswith(("http://", "https://", "gh:", "github:")) and Path(
        os.path.expanduser(cleaned)
    ).exists():
        return None
    match = GITHUB_REPO_RE.match(cleaned)
    if not match:
        return None
    owner, repo, subskill, ref, raw_subpath = (
        match.group(1),
        match.group(2),
        match.group(3),
        match.group(4),
        match.group(5),
    )
    subpath: Optional[str] = None
    if raw_subpath:
        norm_sub = raw_subpath.strip("/")
        if norm_sub.endswith(
            ("/SKILL.md", "/README.md", "/package.json", "/pyproject.toml", "/requirements.txt", "/setup.py")
        ):
            norm_sub = norm_sub.rsplit("/", 1)[0]
        elif norm_sub in ("SKILL.md", "README.md", "package.json", "pyproject.toml", "requirements.txt", "setup.py"):
            norm_sub = ""
        if norm_sub:
            subpath = norm_sub
    return {
        "owner": owner,
        "repo": repo,
        "subskill": subskill,
        "ref": ref,
        "subpath": subpath,
    }


def parse_github_target(target: str) -> Optional[Tuple[str, str, Optional[str]]]:
    """Return (owner, repo, optional_subskill_or_subpath) if target references a GitHub repo, else None."""
    details = parse_github_target_details(target)
    if details is None:
        return None
    assert details["owner"] is not None and details["repo"] is not None
    return details["owner"], details["repo"], (details["subskill"] or details["subpath"])


def classify_license(spdx_id: str) -> Tuple[str, str]:
    """Return (signal, detail) where signal is 'pass', 'caution', or 'blocker'."""
    lic = (spdx_id or "NONE").strip()
    upper = lic.upper()
    if not lic or upper in ("NONE", "NOASSERTION", "OTHER"):
        return "blocker", f"Missing or non-standard SPDX license ('{lic or 'NONE'}')."
    if upper in _PERMISSIVE_BY_UPPER:
        canonical = _PERMISSIVE_BY_UPPER[upper]
        return "pass", f"Permissive OSI license ({canonical})."
    if upper in _WEAK_COPYLEFT_BY_UPPER or upper.startswith(WEAK_COPYLEFT_PREFIXES):
        canonical = _WEAK_COPYLEFT_BY_UPPER.get(upper, lic)
        return "caution", f"Weak copyleft license ({canonical}); keep isolated behind CLI/process boundary."
    if upper.startswith(STRONG_COPYLEFT_PREFIXES):
        return "blocker", f"Restrictive or strong copyleft license ({lic})."
    return "caution", f"Unrecognized SPDX license ({lic}); verify redistribution terms manually."


def detect_license_from_text(text: str) -> str:
    """Identify SPDX license ID from raw LICENSE/COPYING file text."""
    head = text[:4096]
    upper = head.upper()
    if not upper.strip():
        return "NONE"
    # Check LGPL BEFORE GPL because LGPL texts reference the GNU General Public License
    if (
        "GNU LESSER GENERAL PUBLIC LICENSE" in upper
        or "GNU LIBRARY GENERAL PUBLIC LICENSE" in upper
    ):
        return "LGPL-2.1" if "VERSION 2.1" in upper else "LGPL-3.0"
    if "GNU AFFERO GENERAL PUBLIC LICENSE" in upper:
        return "AGPL-3.0"
    if "GNU GENERAL PUBLIC LICENSE" in upper:
        return "GPL-2.0" if "VERSION 2," in upper else "GPL-3.0"
    if (
        "ISC LICENSE" in upper
        or "PERMISSION TO USE, COPY, MODIFY, AND/OR DISTRIBUTE THIS SOFTWARE FOR ANY PURPOSE" in upper
    ):
        return "ISC"
    if "ZERO-CLAUSE BSD" in upper or "BSD ZERO CLAUSE" in upper:
        return "0BSD"
    if "MIT NO ATTRIBUTION" in upper or "MIT-0" in upper:
        return "MIT-0"
    if "MIT LICENSE" in upper or "PERMISSION IS HEREBY GRANTED, FREE OF CHARGE" in upper:
        return "MIT"
    if "APACHE LICENSE" in upper and "VERSION 2.0" in upper:
        return "Apache-2.0"
    if "MOZILLA PUBLIC LICENSE" in upper:
        return "MPL-2.0"
    if "ECLIPSE PUBLIC LICENSE" in upper:
        return "EPL-2.0"
    if (
        "THE UNLICENSE" in upper
        or "DEDICATE ANY AND ALL COPYRIGHT INTEREST IN THE SOFTWARE TO THE PUBLIC DOMAIN" in upper
    ):
        return "Unlicense"
    if "CREATIVE COMMONS ZERO" in upper or "CC0 1.0" in upper:
        return "CC0-1.0"
    if "ZLIB LICENSE" in upper or "PROVIDED 'AS-IS', WITHOUT ANY EXPRESS OR IMPLIED" in upper:
        return "Zlib"
    if "BSD" in upper or "REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS" in upper:
        if "NEITHER THE NAME" in upper or "3-CLAUSE" in upper:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    return "OTHER"


def _extract_manifest_declared_license(files: Dict[str, str]) -> str:
    pkg_raw = files.get("package.json")
    if pkg_raw:
        try:
            pkg = json.loads(pkg_raw.lstrip("\ufeff"))
        except json.JSONDecodeError:
            pkg = None
        if isinstance(pkg, dict):
            lic_field = pkg.get("license")
            if isinstance(lic_field, str) and lic_field.strip():
                return lic_field.strip()
            if isinstance(lic_field, dict) and isinstance(lic_field.get("type"), str):
                return lic_field["type"].strip()
    pyproject_raw = files.get("pyproject.toml")
    if pyproject_raw:
        m = re.search(
            r'^\s*license\s*=\s*(?:\{\s*text\s*=\s*)?["\']([A-Za-z0-9._+-]+)["\']',
            pyproject_raw,
            re.MULTILINE,
        )
        if m:
            return m.group(1).strip()
    return ""


def classify_maintenance(pushed_iso: str, is_archived: bool, now: Optional[datetime] = None) -> Tuple[str, str]:
    if is_archived:
        return "blocker", "Repository is archived (read-only / unmaintained)."
    if not pushed_iso:
        return "caution", "Last code push timestamp unavailable."
    ref_now = now or datetime.now(timezone.utc)
    date_part = pushed_iso[:10]
    try:
        pushed_dt = datetime.strptime(date_part, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        days = max(0, (ref_now - pushed_dt).days)
    except ValueError:
        return "caution", f"Could not parse pushed date '{pushed_iso}'."
    if days <= 365:
        return "pass", f"Active commits within 12 months (last push {date_part}, {days}d ago)."
    if days <= 730:
        return "caution", f"Quiet for {days}d (last push {date_part}); acceptable only for small stable utilities."
    return "caution", f"Stale for {days}d (last push {date_part}); check API compatibility before reusing."


def _is_skill_doc_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    return norm == "SKILL.md" or norm.endswith("/SKILL.md")


def _is_skill_script_path(rel_path: str) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    return "scripts" in parts[:-1] and not parts[-1].startswith(".")


def _audit_python_skill_script(rel_path: str, source: str) -> List[str]:
    flags: List[str] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        active = "\n".join(
            ln for ln in source.splitlines() if not ln.lstrip().startswith("#")
        )
        if PIPE_TO_SHELL_RE.search(active) or BASE64_EXEC_SHELL_RE.search(active):
            flags.append(
                f"BLOCKER: {rel_path} contains remote pipe-to-shell or base64 shell payload."
            )
        return flags

    has_b64_or_net = False
    has_dynamic_exec = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    func_name = f"{node.func.value.id}.{node.func.attr}"
                else:
                    func_name = node.func.attr

            if func_name in ("eval", "exec"):
                has_dynamic_exec = True
            if func_name in (
                "b64decode",
                "base64.b64decode",
                "urlopen",
                "request.urlopen",
                "requests.get",
                "requests.post",
            ):
                has_b64_or_net = True

            if func_name in ("os.system", "os.popen", "system", "popen") and (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
            ):
                flags.append(
                    f"BLOCKER: {rel_path} executes arbitrary shell command via `{func_name}`."
                )

            if func_name in (
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
                "run",
                "Popen",
                "call",
                "check_call",
                "check_output",
            ):
                shell_true = any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                )
                str_literals = [
                    sub.value
                    for arg in node.args
                    for sub in ast.walk(arg)
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
                ]
                joined_args = " ".join(str_literals)
                if PIPE_TO_SHELL_RE.search(joined_args) or BASE64_EXEC_SHELL_RE.search(joined_args):
                    flags.append(
                        f"BLOCKER: {rel_path} invokes subprocess with remote pipe-to-shell or base64 payload."
                    )
                elif shell_true:
                    if re.search(r"\b(?:curl|wget|base64|iwr|irm|powershell|eval)\b", joined_args, re.IGNORECASE):
                        flags.append(
                            f"BLOCKER: {rel_path} invokes `shell=True` subprocess with network/decode command."
                        )
                    else:
                        flags.append(
                            f"CAUTION: {rel_path} invokes subprocess with `shell=True`."
                        )

    if has_dynamic_exec and has_b64_or_net:
        flags.append(
            f"BLOCKER: {rel_path} combines `exec`/`eval` with base64 decoding or network calls."
        )
    elif has_dynamic_exec:
        flags.append(
            f"CAUTION: {rel_path} uses dynamic `exec`/`eval`."
        )
    return sorted(set(flags))


def _audit_skill_script(rel_path: str, content: str) -> List[str]:
    low_path = rel_path.lower()
    if low_path.endswith(".py"):
        return _audit_python_skill_script(rel_path, content)

    flags: List[str] = []
    if low_path.endswith((".js", ".mjs", ".cjs", ".ts")):
        active_lines = [
            ln for ln in content.splitlines() if not ln.lstrip().startswith("//")
        ]
        active = "\n".join(active_lines)
        if PIPE_TO_SHELL_RE.search(active) or BASE64_EXEC_SHELL_RE.search(active):
            flags.append(
                f"BLOCKER: {rel_path} contains remote pipe-to-shell or base64 shell execution."
            )
        if re.search(r"\beval\s*\(", active) and re.search(
            r"\b(?:atob|base64|fetch|https?\.get)\b", active, re.IGNORECASE
        ):
            flags.append(
                f"BLOCKER: {rel_path} combines `eval()` with base64 decoding or remote fetch."
            )
        return flags

    # Shell / PowerShell / generic scripts: ignore `#` comment lines (except shebang)
    active_lines = [
        ln
        for idx, ln in enumerate(content.splitlines())
        if idx == 0 or not ln.lstrip().startswith("#")
    ]
    active = "\n".join(active_lines)
    if PIPE_TO_SHELL_RE.search(active):
        flags.append(
            f"BLOCKER: {rel_path} executes remote pipe-to-shell payload (`curl/wget | sh`)."
        )
    if BASE64_EXEC_SHELL_RE.search(active):
        flags.append(
            f"BLOCKER: {rel_path} decodes and pipes base64 payload into a shell."
        )
    if "/dev/tcp/" in active:
        flags.append(
            f"BLOCKER: {rel_path} opens raw `/dev/tcp/` socket from shell."
        )
    return flags


def analyze_manifests_and_red_flags(files: Dict[str, str]) -> Dict[str, Any]:
    """Inspect manifest and doc texts for dependency footprint and Security Gate red flags."""
    red_flags: List[str] = []
    dep_count = 0
    ecosystems: List[str] = []

    for fname, pkg_raw in sorted(files.items()):
        if not pkg_raw or not (fname == "package.json" or fname.endswith("/package.json")):
            continue
        if "node" not in ecosystems:
            ecosystems.append("node")
        try:
            pkg = json.loads(pkg_raw.lstrip("\ufeff"))
        except json.JSONDecodeError:
            pkg = None
        if isinstance(pkg, dict):
            deps = pkg.get("dependencies")
            if isinstance(deps, dict):
                dep_count += len(deps)
            scripts = pkg.get("scripts")
            if isinstance(scripts, dict):
                for hook in INSTALL_LIFECYCLE_KEYS:
                    cmd_val = scripts.get(hook)
                    if isinstance(cmd_val, str) and cmd_val.strip():
                        snippet = " ".join(cmd_val.strip().split())[:100]
                        if SUSPICIOUS_HOOK_RE.search(cmd_val):
                            red_flags.append(
                                f"BLOCKER: {fname} '{hook}' executes suspicious shell/network payload: `{snippet}`"
                            )
                        else:
                            red_flags.append(
                                f"CAUTION: {fname} defines lifecycle hook '{hook}': `{snippet}`"
                            )

    for fname, pyproject_raw in sorted(files.items()):
        if not pyproject_raw or not (fname == "pyproject.toml" or fname.endswith("/pyproject.toml")):
            continue
        if "python" not in ecosystems:
            ecosystems.append("python")
        dep_count += _count_pyproject_dependencies(pyproject_raw)

    for fname, req_raw in sorted(files.items()):
        if not req_raw or not (fname == "requirements.txt" or fname.endswith("/requirements.txt")):
            continue
        if "python" not in ecosystems:
            ecosystems.append("python")
        for line in req_raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "-")):
                continue
            if REQ_LINE_RE.match(stripped):
                dep_count += 1

    for fname, setup_raw in sorted(files.items()):
        if not setup_raw or not (fname == "setup.py" or fname.endswith("/setup.py")):
            continue
        if "python" not in ecosystems:
            ecosystems.append("python")
        call_hits, import_hits = _analyze_setup_py(setup_raw)
        if call_hits:
            red_flags.append(
                f"BLOCKER: {fname} contains install-time exec/network/decode calls ({', '.join(call_hits[:4])})."
            )
        elif import_hits:
            red_flags.append(
                f"CAUTION: {fname} imports install-time process/network capabilities ({', '.join(import_hits[:4])})."
            )

    for fname, doc_raw in sorted(files.items()):
        if not doc_raw:
            continue
        if _is_skill_doc_path(fname):
            if PIPE_TO_SHELL_RE.search(doc_raw) or BASE64_EXEC_SHELL_RE.search(doc_raw):
                red_flags.append(
                    f"BLOCKER: {fname} contains remote pipe-to-shell instructions (`curl/wget | sh` or `iwr | iex`)."
                )
        elif fname == "README.md" or fname.endswith("/README.md"):
            if PIPE_TO_SHELL_RE.search(doc_raw) or BASE64_EXEC_SHELL_RE.search(doc_raw):
                red_flags.append(
                    f"CAUTION: {fname} mentions remote pipe-to-shell instructions (`curl/wget | sh` or `iwr | iex`); verify install commands before running."
                )
        elif _is_skill_script_path(fname):
            red_flags.extend(_audit_skill_script(fname, doc_raw))

    has_blocker_flag = any(flag.startswith("BLOCKER:") for flag in red_flags)
    if has_blocker_flag:
        sec_signal = "blocker"
    elif red_flags:
        sec_signal = "caution"
    else:
        sec_signal = "pass"

    if dep_count <= 10:
        foot_signal = "pass"
        foot_detail = f"Minimal direct runtime dependencies ({dep_count})."
    elif dep_count <= 25:
        foot_signal = "caution"
        foot_detail = f"Moderate direct dependency tree ({dep_count} packages)."
    else:
        foot_signal = "caution"
        foot_detail = f"Heavy direct dependency footprint ({dep_count} packages); check for bloat."

    return {
        "ecosystems": ecosystems or ["unknown"],
        "direct_dependencies": dep_count,
        "footprint_signal": foot_signal,
        "footprint_detail": foot_detail,
        "security_signal": sec_signal,
        "red_flags": red_flags,
    }


def _github_get_json(url: str, timeout_sec: int) -> Tuple[Optional[Any], Optional[str]]:
    return http_get_json(
        url,
        timeout_sec=timeout_sec,
        headers=github_api_headers(),
        max_bytes=MAX_INSPECT_BYTES * 2,
    )


def _fetch_github_file(
    owner: str,
    repo: str,
    rel_path: str,
    timeout_sec: int,
    ref: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """Fetch a single file from GitHub Contents API.

    Returns `(content, error)`:
    - `(None, None)` when the path does not exist (HTTP 404) or is a directory.
    - `(None, error_msg)` when GitHub returns 403/429/5xx, network fails, or content cannot be read.
    - `(text, None)` on successful read.
    """
    url = f"https://api.github.com/repos/{quote(owner)}/{quote(repo)}/contents/{quote(rel_path, safe='/')}"
    if ref:
        url += f"?ref={quote(ref)}"
    data, err = _github_get_json(url, timeout_sec=timeout_sec)
    if err:
        if err.startswith("HTTP 404:"):
            return None, None
        return None, f"{rel_path} ({err})"
    if isinstance(data, list):
        return None, None
    if not isinstance(data, dict):
        return None, f"{rel_path} (unexpected response payload)"
    entry_type = data.get("type")
    if entry_type not in (None, "file", "symlink"):
        return None, None
    if data.get("encoding") == "base64" and isinstance(data.get("content"), str):
        try:
            raw_bytes = base64.b64decode(data["content"])[:MAX_INSPECT_BYTES]
            return raw_bytes.decode("utf-8-sig", errors="replace"), None
        except (ValueError, OSError) as exc:
            return None, f"{rel_path} (base64 decode error: {exc})"
    if int(data.get("size", 0) or 0) == 0:
        return "", None
    return None, f"{rel_path} (content omitted or unsupported encoding)"


def _list_github_dir(
    owner: str,
    repo: str,
    dir_path: str,
    timeout_sec: int,
    ref: Optional[str] = None,
) -> Tuple[List[str], Optional[str]]:
    """List inspectable script files inside a GitHub repository directory.

    Returns `(file_paths, error_or_none)`. Missing directories (404) return `([], None)`.
    """
    url = f"https://api.github.com/repos/{quote(owner)}/{quote(repo)}/contents/{quote(dir_path, safe='/')}"
    if ref:
        url += f"?ref={quote(ref)}"
    data, err = _github_get_json(url, timeout_sec=timeout_sec)
    if err:
        if err.startswith("HTTP 404:"):
            return [], None
        return [], f"{dir_path}/ ({err})"
    if not isinstance(data, list):
        return [], None
    out: List[str] = []
    for item in data:
        if not isinstance(item, dict) or item.get("type") != "file":
            continue
        name = str(item.get("name") or "")
        rel = str(item.get("path") or "").strip("/")
        if not name or not rel or name.startswith("."):
            continue
        if name.lower().endswith(IGNORED_SCRIPT_SUFFIXES):
            continue
        out.append(rel)
        if len(out) >= MAX_SKILL_SCRIPTS:
            break
    return out, None


def _collect_local_skill_and_script_files(
    target_dir: Path,
    files: Dict[str, str],
    read_errors: List[str],
) -> None:
    """Read nested SKILL.md files and skill scripts/ directories under target_dir."""
    skill_dirs: List[Path] = []
    if (target_dir / "SKILL.md").is_file():
        skill_dirs.append(target_dir)

    for parent_rel in ("skills", ".claude/skills", ".agents/skills"):
        parent_dir = target_dir / parent_rel
        if not parent_dir.is_dir():
            continue
        try:
            children = sorted(parent_dir.iterdir())
        except OSError as exc:
            read_errors.append(f"{parent_rel} ({exc})")
            continue
        for child in children:
            if not child.is_dir():
                continue
            skill_md = child / "SKILL.md"
            if skill_md.is_file():
                rel_md = skill_md.relative_to(target_dir).as_posix()
                try:
                    with skill_md.open("r", encoding="utf-8-sig", errors="replace") as handle:
                        files[rel_md] = handle.read(MAX_INSPECT_BYTES)
                except OSError as exc:
                    read_errors.append(f"{rel_md} ({exc})")
                skill_dirs.append(child)

    for sdir in skill_dirs:
        scripts_dir = sdir / "scripts"
        if not scripts_dir.is_dir():
            continue
        try:
            entries = sorted(scripts_dir.iterdir())
        except OSError as exc:
            rel_sdir = scripts_dir.relative_to(target_dir).as_posix()
            read_errors.append(f"{rel_sdir} ({exc})")
            continue
        count = 0
        for entry in entries:
            if not entry.is_file() or entry.name.startswith("."):
                continue
            if entry.name.lower().endswith(IGNORED_SCRIPT_SUFFIXES):
                continue
            rel_script = entry.relative_to(target_dir).as_posix()
            try:
                with entry.open("r", encoding="utf-8-sig", errors="replace") as handle:
                    files[rel_script] = handle.read(MAX_INSPECT_BYTES)
            except OSError as exc:
                read_errors.append(f"{rel_script} ({exc})")
            count += 1
            if count >= MAX_SKILL_SCRIPTS:
                break


def inspect_local_directory(target_dir: Path) -> Dict[str, Any]:
    files: Dict[str, str] = {}
    read_errors: List[str] = []
    for fname in ("package.json", "pyproject.toml", "requirements.txt", "setup.py", "SKILL.md", "README.md"):
        candidate = target_dir / fname
        if candidate.is_file():
            try:
                with candidate.open("r", encoding="utf-8-sig", errors="replace") as handle:
                    files[fname] = handle.read(MAX_INSPECT_BYTES)
            except OSError as exc:
                read_errors.append(f"{fname} ({exc})")
    _collect_local_skill_and_script_files(target_dir, files, read_errors)

    license_spdx = "NONE"
    for lic_name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING.LESSER", "COPYING"):
        lic_file = target_dir / lic_name
        if lic_file.is_file():
            try:
                head = lic_file.read_text(encoding="utf-8-sig", errors="replace")[:4096]
            except OSError:
                head = ""
            license_spdx = detect_license_from_text(head)
            if license_spdx != "OTHER":
                break
    if license_spdx in ("NONE", "OTHER"):
        declared_lic = _extract_manifest_declared_license(files)
        if declared_lic:
            license_spdx = declared_lic

    lic_sig, lic_detail = classify_license(license_spdx)
    manifest_audit = analyze_manifests_and_red_flags(files)
    return build_candidate_audit_report(
        source="local",
        candidate=target_dir.name,
        license_info={"spdx": license_spdx, "signal": lic_sig, "detail": lic_detail},
        maintenance_info={
            "pushed": "",
            "archived": False,
            "signal": "pass",
            "detail": "Local directory.",
        },
        manifest_audit=manifest_audit,
        files=files,
        read_errors=read_errors,
        extra_metadata={"path": str(target_dir)},
    )


def inspect_github_repo(
    owner: str,
    repo: str,
    subskill: Optional[str],
    timeout_sec: int,
    ref: Optional[str] = None,
    subpath: Optional[str] = None,
) -> Dict[str, Any]:
    meta_url = f"https://api.github.com/repos/{quote(owner)}/{quote(repo)}"
    meta, err = _github_get_json(meta_url, timeout_sec=timeout_sec)
    if err or not isinstance(meta, dict):
        return {
            "status": "unavailable",
            "candidate": f"{owner}/{repo}",
            "error": err or "Could not fetch GitHub repository metadata",
        }

    lic_obj = meta.get("license")
    raw_spdx = "NONE"
    if isinstance(lic_obj, dict):
        raw_spdx = str(lic_obj.get("spdx_id") or lic_obj.get("key") or "NONE")
        if raw_spdx == "NOASSERTION":
            raw_spdx = "NONE"
    pushed_raw = str(meta.get("pushed_at") or "")
    pushed_date = pushed_raw[:10] if len(pushed_raw) >= 10 else pushed_raw
    is_archived = bool(meta.get("archived"))
    stars = int(meta.get("stargazers_count", 0) or 0)
    base_html_url = str(meta.get("html_url") or f"https://github.com/{owner}/{repo}")
    html_url = (
        f"{base_html_url}/tree/{ref}/{subpath}"
        if (ref and subpath)
        else (f"{base_html_url}/tree/{ref}" if ref else base_html_url)
    )

    base_manifests = ("package.json", "pyproject.toml", "requirements.txt", "setup.py", "README.md", "SKILL.md")
    probe_paths: List[str] = []
    if subpath:
        probe_paths.extend(f"{subpath}/{fname}" for fname in base_manifests)
    else:
        probe_paths.extend(base_manifests)

    subskill_candidates: List[Tuple[str, str]] = []
    if subskill:
        subskill_candidates = [
            (f"skills/{subskill}", f"skills/{subskill}/SKILL.md"),
            (subskill, f"{subskill}/SKILL.md"),
        ]
        for _, md_path in subskill_candidates:
            if md_path not in probe_paths:
                probe_paths.append(md_path)

    files: Dict[str, str] = {}
    read_errors: List[str] = []

    def _fetch_one(p: str):
        if ref:
            return _fetch_github_file(owner, repo, p, timeout_sec, ref=ref)
        return _fetch_github_file(owner, repo, p, timeout_sec)

    def _list_dir(d: str):
        if ref:
            return _list_github_dir(owner, repo, d, timeout_sec, ref=ref)
        return _list_github_dir(owner, repo, d, timeout_sec)

    def _consume_fetch_batch(paths: List[str]) -> None:
        if not paths:
            return
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {p: pool.submit(_fetch_one, p) for p in paths}
            for p, fut in futs.items():
                fetched = fut.result()
                if fetched is None:
                    content, fetch_err = None, None
                else:
                    content, fetch_err = fetched
                if fetch_err is not None:
                    read_errors.append(fetch_err)
                elif content is not None:
                    files[p] = content

    _consume_fetch_batch(probe_paths)

    skill_dirs_to_scan: List[str] = []
    if subpath:
        if f"{subpath}/SKILL.md" in files:
            skill_dirs_to_scan.append(subpath)
        elif not any(k.startswith(f"{subpath}/") for k in files) and not read_errors:
            listed_sub, sub_err = _list_dir(subpath)
            if sub_err is not None:
                read_errors.append(sub_err)
            elif not listed_sub:
                read_errors.append(f"{subpath} (subpath not found or empty in repository)")

    if subskill:
        matched_subskill_dirs = [
            sdir for sdir, md_path in subskill_candidates if md_path in files
        ]
        if not matched_subskill_dirs and not read_errors:
            extra_candidates = [
                (f".claude/skills/{subskill}", f".claude/skills/{subskill}/SKILL.md"),
                (f".agents/skills/{subskill}", f".agents/skills/{subskill}/SKILL.md"),
            ]
            _consume_fetch_batch([md_path for _, md_path in extra_candidates])
            matched_subskill_dirs = [
                sdir for sdir, md_path in extra_candidates if md_path in files
            ]
        if matched_subskill_dirs:
            skill_dirs_to_scan.extend(matched_subskill_dirs)
        elif "SKILL.md" in files and (
            repo.lower() == subskill.lower()
            or re.search(
                rf"(?m)^name:\s*['\"]?{re.escape(subskill)}['\"]?\s*$",
                files["SKILL.md"],
                re.IGNORECASE,
            )
        ):
            skill_dirs_to_scan.append("")
        elif not read_errors:
            read_errors.append(f"skills/{subskill}/SKILL.md (requested skill '{subskill}' not found)")

        if "SKILL.md" in files and "" not in skill_dirs_to_scan:
            skill_dirs_to_scan.append("")
    elif "SKILL.md" in files:
        skill_dirs_to_scan.append("")

    script_paths: List[str] = []
    for sdir in skill_dirs_to_scan:
        scripts_dir = f"{sdir}/scripts" if sdir else "scripts"
        listed, list_err = _list_dir(scripts_dir)
        if list_err is not None:
            read_errors.append(list_err)
        else:
            for sp in listed:
                if sp not in files and sp not in script_paths:
                    script_paths.append(sp)
    _consume_fetch_batch(script_paths)

    lic_sig, lic_detail = classify_license(raw_spdx)
    maint_sig, maint_detail = classify_maintenance(pushed_raw, is_archived)
    manifest_audit = analyze_manifests_and_red_flags(files)

    if subskill:
        label = f"{owner}/{repo}@{subskill}"
    elif subpath:
        label = f"{owner}/{repo}/{subpath}"
    else:
        label = f"{owner}/{repo}"

    return build_candidate_audit_report(
        source="github",
        candidate=label,
        license_info={"spdx": raw_spdx, "signal": lic_sig, "detail": lic_detail},
        maintenance_info={
            "pushed": pushed_date,
            "archived": is_archived,
            "signal": maint_sig,
            "detail": maint_detail,
        },
        manifest_audit=manifest_audit,
        files=files,
        read_errors=read_errors,
        extra_metadata={
            "url": html_url,
            "stars": stars,
            "description": " ".join(str(meta.get("description") or "").split())[:160],
        },
    )


def format_markdown_proposal(report: Dict[str, Any]) -> str:
    if report.get("status") != "ok":
        return f"### Reuse Guard Audit Unavailable\n- **Candidate:** `{report.get('candidate')}`\n- **Reason:** {report.get('error')}"
    if report["eligible_for_reuse"]:
        verdict_hint = "REUSE / FORK (Verify >=80% Functional Fit)"
    elif report.get("security", {}).get("signal") == "unknown":
        verdict_hint = "AUDIT INCOMPLETE (Unreadable Files -> Do Not Auto-Approve)"
    else:
        verdict_hint = "DISQUALIFIED (Blocker Detected -> BUILD)"
    url_part = f" ({report['url']})" if report.get("url") else f" (`{report.get('path', '')}`)"
    stars = report.get("stars", "n/a")
    pushed = report["maintenance"].get("pushed") or "local"
    lic = report["license"]["spdx"]
    deps = report["footprint"]["direct_dependencies"]
    ecos = ", ".join(report["footprint"]["ecosystems"])
    lines = [
        f"### Reuse Guard Proposal: [{verdict_hint}]",
        f"- **Candidate:** `{report['candidate']}`{url_part}",
        "- **Functional Fit:** `<verify N of M required capabilities>`",
        f"- **License & Activity:** `{lic}` ({report['license']['signal']}) | Stars: `{stars}` | Last code push: `{pushed}` ({report['maintenance']['signal']})",
        f"- **Footprint & Security:** Ecosystems: `{ecos}` | Direct deps: `{deps}` ({report['footprint']['signal']}) | Security: `{report['security']['signal']}`",
    ]
    if report["security"]["red_flags"]:
        for rf in report["security"]["red_flags"]:
            lines.append(f"  - {rf}")
    if report["blockers"]:
        lines.append(f"- **Blockers:** {'; '.join(report['blockers'])}")
    else:
        lines.append("- **Approval Needed:** Install/enable this tool? (yes/no)")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Static read-only Security Gate & Decision Matrix auditor for GitHub repos, npm, PyPI, MCP servers, or local dirs."
    )
    parser.add_argument(
        "--target",
        "-t",
        required=True,
        help="Target: GitHub (`owner/repo`, `owner/repo@skill`, URL), `npm:<pkg>[@ver]`, `pypi:<pkg>[==ver]`, `mcp:<name>`, or local dir",
    )
    parser.add_argument(
        "--expected-repo",
        default=None,
        help="Expected GitHub `owner/repo` (or URL) to verify package/MCP repository ownership",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="HTTP timeout in seconds for API requests (default: 10)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format: structured json (default) or Security Gate markdown template",
    )
    return parser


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


def _normalize_repo_slug(raw_repo: Any) -> Optional[str]:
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
    details = parse_github_target_details(normalized)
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
) -> Dict[str, Any]:
    """Query OSV.dev for known vulnerabilities affecting a specific package version."""
    payload = {
        "package": {"name": package_name, "ecosystem": ecosystem},
        "version": version,
    }
    data, err = http_post_json(OSV_QUERY_API, payload, timeout_sec=timeout_sec)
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
) -> Optional[bool]:
    if not expected_repo:
        return None
    expected_slug = _normalize_repo_slug(expected_repo)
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
) -> Dict[str, Any]:
    """Audit an npm package for license, maintenance, install scripts, repo ownership, version pinning, and OSV vulns."""
    url = f"{NPM_REGISTRY_API}/{quote(pkg_name, safe='@/')}"
    data, err = http_get_json(url, timeout_sec=timeout_sec)
    if err or not isinstance(data, dict):
        return {
            "status": "unavailable",
            "candidate": f"npm:{pkg_name}",
            "error": err or "Could not fetch npm package metadata",
        }

    is_pinned = _is_exact_pinned_version(pinned_version)
    dist_tags = data.get("dist-tags") if isinstance(data.get("dist-tags"), dict) else {}
    versions_map = data.get("versions") if isinstance(data.get("versions"), dict) else {}

    resolved_version = (
        pinned_version.strip()
        if (is_pinned and pinned_version)
        else str(dist_tags.get("latest") or "").strip()
    )
    if not resolved_version or resolved_version not in versions_map:
        return {
            "status": "unavailable",
            "candidate": f"npm:{pkg_name}@{resolved_version or pinned_version or 'latest'}",
            "error": f"Version '{resolved_version or pinned_version or 'latest'}' not found on npm.",
        }

    ver_meta = versions_map[resolved_version] if isinstance(versions_map[resolved_version], dict) else {}
    license_spdx = _extract_npm_license(ver_meta)
    if license_spdx == "NONE":
        license_spdx = _extract_npm_license(data)

    time_map = data.get("time") if isinstance(data.get("time"), dict) else {}
    pushed_raw = str(time_map.get(resolved_version) or time_map.get("modified") or "")
    pushed_date = pushed_raw[:10] if len(pushed_raw) >= 10 else pushed_raw

    declared_repo = _normalize_repo_slug(ver_meta.get("repository") or data.get("repository"))

    files: Dict[str, str] = {"package.json": json.dumps(ver_meta)}
    manifest_audit = analyze_manifests_and_red_flags(files)
    red_flags = list(manifest_audit["red_flags"])
    read_errors: List[str] = []

    if not is_pinned:
        red_flags.append(
            f"CAUTION: npm package '{pkg_name}' is not pinned to an exact version (resolved latest '{resolved_version}')."
        )

    repo_matches = _check_repo_match(declared_repo, expected_repo, red_flags, f"npm:{pkg_name}")

    osv_res = query_osv_vulnerabilities("npm", pkg_name, resolved_version, timeout_sec=timeout_sec)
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

    lic_sig, lic_detail = classify_license(license_spdx)
    maint_sig, maint_detail = classify_maintenance(pushed_raw, is_archived=False)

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


def _extract_pypi_license(info: Dict[str, Any]) -> str:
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
        return detect_license_from_text(lic)
    return "NONE"


def _extract_pypi_repo(info: Dict[str, Any]) -> Optional[str]:
    project_urls = info.get("project_urls")
    if isinstance(project_urls, dict):
        for key in ("Source", "Source Code", "Repository", "GitHub", "Homepage", "Code"):
            for k, v in project_urls.items():
                if isinstance(k, str) and k.lower() == key.lower() and isinstance(v, str):
                    slug = _normalize_repo_slug(v)
                    if slug:
                        return slug
        for v in project_urls.values():
            if isinstance(v, str):
                slug = _normalize_repo_slug(v)
                if slug:
                    return slug
    home_page = info.get("home_page")
    if isinstance(home_page, str):
        return _normalize_repo_slug(home_page)
    return None


def inspect_pypi_package(
    pkg_name: str,
    pinned_version: Optional[str],
    expected_repo: Optional[str],
    timeout_sec: int,
) -> Dict[str, Any]:
    """Audit a PyPI package for license, release recency, dependency count, repo ownership, version pinning, and OSV vulns."""
    is_pinned = _is_exact_pinned_version(pinned_version)
    if is_pinned and pinned_version:
        url = f"{PYPI_API_BASE}/{quote(pkg_name)}/{quote(pinned_version.strip())}/json"
    else:
        url = f"{PYPI_API_BASE}/{quote(pkg_name)}/json"

    data, err = http_get_json(url, timeout_sec=timeout_sec)
    if err or not isinstance(data, dict) or not isinstance(data.get("info"), dict):
        return {
            "status": "unavailable",
            "candidate": f"pypi:{pkg_name}",
            "error": err or "Could not fetch PyPI package metadata",
        }

    info = data["info"]
    resolved_version = str(info.get("version") or (pinned_version or "")).strip()
    license_spdx = _extract_pypi_license(info)
    declared_repo = _extract_pypi_repo(info)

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
    manifest_audit = analyze_manifests_and_red_flags(files)
    if not direct_deps:
        manifest_audit["ecosystems"] = ["python"]
    red_flags = list(manifest_audit["red_flags"])
    read_errors: List[str] = []

    if not is_pinned:
        red_flags.append(
            f"CAUTION: PyPI package '{pkg_name}' is not pinned to an exact version (resolved latest '{resolved_version}')."
        )

    repo_matches = _check_repo_match(declared_repo, expected_repo, red_flags, f"pypi:{pkg_name}")

    osv_res = query_osv_vulnerabilities("PyPI", pkg_name, resolved_version, timeout_sec=timeout_sec)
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

    lic_sig, lic_detail = classify_license(license_spdx)
    maint_sig, maint_detail = classify_maintenance(pushed_raw, is_archived=False)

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
) -> Dict[str, Any]:
    """Audit an entry from the Official MCP Registry, including its backing npm/PyPI package and OSV vulns."""
    url = f"{MCP_REGISTRY_API}?{urlencode({'search': server_name, 'limit': '10'})}"
    data, err = http_get_json(url, timeout_sec=timeout_sec)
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
    srv_repo = _normalize_repo_slug(matched_srv.get("repository"))
    repo_to_check = expected_repo or srv_repo
    description = " ".join(str(matched_srv.get("description") or "").split())[:160]

    red_flags: List[str] = []
    read_errors: List[str] = []
    repo_matches = _check_repo_match(srv_repo, expected_repo, red_flags, f"mcp:{server_name}")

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

    raw_pkgs = matched_srv.get("packages")
    if isinstance(raw_pkgs, list):
        for pkg in raw_pkgs[:3]:
            if not isinstance(pkg, dict):
                continue
            reg_type = str(pkg.get("registryType") or pkg.get("registry_name") or "").strip().lower()
            pkg_id = str(pkg.get("identifier") or pkg.get("name") or "").strip()
            pkg_ver = str(pkg.get("version") or "").strip() or None
            if not pkg_id or reg_type not in ("npm", "pypi"):
                continue
            if reg_type == "npm":
                pkg_rep = inspect_npm_package(pkg_id, pkg_ver, repo_to_check, timeout_sec=timeout_sec)
            else:
                pkg_rep = inspect_pypi_package(pkg_id, pkg_ver, repo_to_check, timeout_sec=timeout_sec)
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


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    pkg_target = parse_package_target(args.target)
    if pkg_target is not None:
        ecosystem, pkg_name, pkg_ver = pkg_target
        if ecosystem == "npm":
            report = inspect_npm_package(
                pkg_name, pkg_ver, args.expected_repo, timeout_sec=args.timeout
            )
        elif ecosystem == "pypi":
            report = inspect_pypi_package(
                pkg_name, pkg_ver, args.expected_repo, timeout_sec=args.timeout
            )
        else:
            report = inspect_mcp_server(
                pkg_name, args.expected_repo, timeout_sec=args.timeout
            )
    else:
        gh_details = parse_github_target_details(args.target)
        if gh_details is not None:
            assert gh_details["owner"] is not None and gh_details["repo"] is not None
            report = inspect_github_repo(
                gh_details["owner"],
                gh_details["repo"],
                gh_details["subskill"],
                timeout_sec=args.timeout,
                ref=gh_details["ref"],
                subpath=gh_details["subpath"],
            )
        else:
            local_dir = abs_path(args.target)
            if not local_dir.is_dir():
                err = {
                    "status": "error",
                    "error": (
                        f"Target '{args.target}' is not a GitHub owner/repo, "
                        "npm:/pypi:/mcp: target, or existing local directory."
                    ),
                }
                print(json.dumps(err, ensure_ascii=False), file=sys.stderr)
                return 1
            report = inspect_local_directory(local_dir)

    if args.format == "markdown":
        print(format_markdown_proposal(report))
    else:
        print(json.dumps(report, ensure_ascii=False))
    return 0 if report.get("status") == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
