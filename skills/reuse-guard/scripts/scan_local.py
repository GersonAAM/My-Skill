#!/usr/bin/env python3
"""Read-only local scanner for installed skills, MCP servers, and registered tools.

Zero external dependencies (Python 3.8+ standard library only).
Features:
- Scans ~/.agent-registry/tools.json (failing loudly if corrupt) and ~/.agent-registry/tools/*
- Auto-discovers read-only MCP configs across Linux, macOS, and Windows (.mcp.json,
  ~/.claude.json scoped to current project, Claude Code plugins, Claude Desktop,
  Cursor, VS Code / Insiders, Windsurf, Zed, Codex config.toml, and Antigravity/Gemini
  MCP dirs) with strict allowlist sanitization so secrets in env, args, or URLs never leak.
- Auto-discovers SKILL.md files across project, user, and plugin directories; project
  paths are checked from the working directory up to the enclosing git root.
- Supports AGENT_REGISTRY_PATHS env var for custom search folders/files.
- Accent-insensitive, high-precision EN/ES synonym & fuzzy matching.
- Compact LLM-friendly JSON or table output (top 5 matches by default).
"""

from __future__ import annotations

import argparse
import difflib
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import shlex
import sys
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _common import (  # noqa: E402
    CONCEPT_CLUSTERS,
    SECRET_PREFIX_RE,
    VALID_KINDS,
    VALID_ORIGINS,
    RegistryCorruptError,
    abs_path,
    apply_phrase_replacements,
    dedupe_key,
    expand_portable_path,
    find_secret_like,
    fold_accents,
    is_external_ref,
    read_registry_document,
    resolve_registry_path,
    validate_registry_data,
)

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]

# Bounded reads: frontmatter is parsed from the first 120 lines and READMEs only
# contribute their first non-empty line, so never load whole files into memory.
SKILL_HEAD_CHARS = 16384
README_HEAD_CHARS = 4096
MANIFEST_HEAD_CHARS = 4096
MAX_SCHEMA_TOOL_FILES = 256

STOPWORDS: Set[str] = {
    "a",
    "al",
    "an",
    "and",
    "con",
    "create",
    "crear",
    "de",
    "del",
    "el",
    "en",
    "for",
    "from",
    "hacer",
    "in",
    "la",
    "las",
    "los",
    "make",
    "new",
    "nuevo",
    "nueva",
    "of",
    "on",
    "or",
    "para",
    "por",
    "script",
    "server",
    "skill",
    "the",
    "to",
    "tool",
    "un",
    "una",
    "use",
    "using",
    "with",
}

# Generic artifact-category words that add zero capability signal when combined with real domain terms
# (e.g. "mcp postgres" should rank on "postgres", not match "github-mcp" on "mcp").
QUERY_NOISE_TOKENS: Set[str] = {
    "agent",
    "agente",
    "agentes",
    "agents",
    "cli",
    "clis",
    "conector",
    "connector",
    "helper",
    "herramienta",
    "herramientas",
    "integracion",
    "integration",
    "mcp",
    "mcps",
    "modelcontextprotocol",
    "plugin",
    "plugins",
    "script",
    "scripts",
    "server",
    "servers",
    "servidor",
    "servidores",
    "skill",
    "skills",
    "tool",
    "tooling",
    "tools",
    "utilidad",
    "utilities",
    "utility",
    "wrapper",
}

MCP_NOISE_TOKENS: Set[str] = {
    "active",
    "bash",
    "bun",
    "bunx",
    "cjs",
    "cli",
    "client",
    "cmd",
    "configured",
    "deno",
    "docker",
    "endpoint",
    "env",
    "exe",
    "js",
    "mcp",
    "mjs",
    "modelcontextprotocol",
    "node",
    "npx",
    "pipx",
    "plugin",
    "pnpx",
    "podman",
    "powershell",
    "pwsh",
    "py",
    "python",
    "python3",
    "remote",
    "server",
    "servers",
    "sh",
    "ts",
    "uv",
    "uvx",
    "via",
    "wsl",
    "zsh",
}

STEM_EXCEPTIONS: Set[str] = {
    "analysis",
    "aws",
    "axis",
    "basis",
    "chaos",
    "cors",
    "cosmos",
    "davis",
    "docs",
    "dts",
    "gcs",
    "his",
    "https",
    "iris",
    "jenkins",
    "k8s",
    "keras",
    "kubernetes",
    "linux",
    "macos",
    "nestjs",
    "nextjs",
    "nodejs",
    "nuxtjs",
    "pandas",
    "paris",
    "plus",
    "postgis",
    "postgres",
    "prometheus",
    "redis",
    "serverless",
    "status",
    "this",
    "travis",
    "tts",
    "vitejs",
    "whois",
    "windows",
}

# Dotted product names kept as a single token ("Next.js" -> "nextjs").
DOTTED_NAMES: Set[str] = {
    "chartjs",
    "d3js",
    "expressjs",
    "nestjs",
    "nextjs",
    "nodejs",
    "nuxtjs",
    "reactjs",
    "socketio",
    "solidjs",
    "threejs",
    "vitejs",
    "vuejs",
}

SKIP_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "env",
    "node_modules",
    "target",
    "venv",
}

PACKAGE_LAUNCHERS: Set[str] = {"npx", "pnpx", "bunx", "uvx", "pipx", "uv", "pnpm", "yarn"}
SCRIPT_RUNTIMES: Set[str] = {"node", "python", "python3", "deno", "bun", "bash", "sh", "ruby"}
CONTAINER_RUNTIMES: Set[str] = {"docker", "podman"}
WINDOWS_EXE_SUFFIXES = (".exe", ".cmd", ".bat")
# Leading subcommands skipped before the package/script argument.
LAUNCHER_SUBCOMMANDS: Dict[str, Set[str]] = {
    "uv": {"run", "tool"},
    "pipx": {"run"},
    "pnpm": {"dlx", "exec"},
    "yarn": {"dlx", "exec"},
    "deno": {"run"},
    "bun": {"run", "x"},
    "docker": {"run", "container"},
    "podman": {"run", "container"},
}
LAUNCHER_FLAGS_WITH_VALUE: Set[str] = {
    "--from",
    "-p",
    "--package",
    "--python",
    "--with",
    "--directory",
    "--project",
    "--spec",
}
# Flags whose value IS the package to report (e.g. `uvx --from pkg tool`).
LAUNCHER_PACKAGE_FLAGS: Set[str] = {"--from", "-p", "--package", "--spec"}
CONTAINER_FLAGS_WITH_VALUE: Set[str] = {
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "--network",
    "--net",
    "-p",
    "--publish",
    "-w",
    "--workdir",
    "--entrypoint",
    "-u",
    "--user",
    "--platform",
    "--label",
    "-l",
    "--add-host",
    "--memory",
    "-m",
    "--cpus",
    "--pull",
    "-h",
    "--hostname",
}
RUNTIME_SPECIFIER_PREFIXES = ("npm:", "jsr:", "pypi:")
SAFE_PACKAGE_RE = re.compile(r"^(?:@[a-z0-9_.-]+/)?[a-z][a-z0-9_.-]{1,55}$")
SAFE_PY_MODULE_RE = re.compile(r"^[a-z_][a-z0-9_.]{1,55}$")
SAFE_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*){0,3}$")
SAFE_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".rb")

_PATH_SEP_RE = re.compile(r"[/\\]")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_DOTTED_RE = re.compile(r"\b([a-z0-9]+)\.(js|io)\b")
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_VOWEL_RE = re.compile(r"[aeiouy]")
_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
_BLOCK_SCALAR_MARKERS = (">", ">-", "|", "|-", ">+", "|+")


def _finalize_stem(stem: str) -> str:
    """Normalize English silent -e and consonant+y so singular/plural/gerund forms converge."""
    if len(stem) >= 5 and stem.endswith("e"):
        return stem[:-1]
    if len(stem) >= 4 and stem.endswith("y") and stem[-2] not in "aeiou":
        return stem[:-1] + "i"
    return stem


@lru_cache(maxsize=4096)
def stem_token(token: str) -> str:
    """Coherent lightweight stemmer for English & Spanish technical plurals.

    Both the singular and the inflected forms are mapped to the same stem, e.g.
    store/stores, cache/caches/caching, parse/parsing, query/queries, sensor/sensores.
    """
    if len(token) <= 3 or token in STEM_EXCEPTIONS:
        return token
    if token.endswith(("ss", "us", "sis", "xis")):
        return token
    if len(token) > 5 and token.endswith("ciones"):
        return token[:-6] + "cion"
    if len(token) > 4 and token.endswith("ies"):
        return token[:-3] + "i"
    if len(token) > 5 and token.endswith(("ches", "shes", "sses")):
        return _finalize_stem(token[:-2])
    if len(token) > 4 and token.endswith(("xes", "zes")):
        return token[:-2]
    if len(token) > 5 and token.endswith(("ores", "ales", "ones")):
        # Spanish plural (sensores -> sensor) and English -ore/-ale/-one plural
        # (stores -> stor, matching store -> stor) converge on the same stem.
        return token[:-2]
    if len(token) > 5 and token.endswith("ing") and _VOWEL_RE.search(token[:-3]):
        return _finalize_stem(token[:-3])
    if token.endswith("s"):
        return _finalize_stem(token[:-1])
    return _finalize_stem(token)


SYNONYM_MAP: Dict[str, Set[str]] = {}
for _cluster in CONCEPT_CLUSTERS:
    _stemmed_cluster = {stem_token(t) for t in _cluster} | set(_cluster)
    for _term in list(_stemmed_cluster):
        SYNONYM_MAP.setdefault(_term, set()).update(_stemmed_cluster)


def _join_dotted(match: "re.Match[str]") -> str:
    joined = match.group(1) + match.group(2)
    return joined if joined in DOTTED_NAMES else match.group(0)


def tokenize(text: str, drop_stopwords: bool = False) -> List[str]:
    if not text:
        return []
    spaced = _CAMEL_RE.sub(r"\1 \2", text)
    folded = apply_phrase_replacements(fold_accents(spaced.lower()))
    folded = _DOTTED_RE.sub(_join_dotted, folded)
    raw_tokens = _TOKEN_RE.findall(folded)
    if drop_stopwords:
        return [t for t in raw_tokens if t not in STOPWORDS]
    return raw_tokens


def expand_token(token: str) -> Set[str]:
    stemmed = stem_token(token)
    variants = {token, stemmed}
    expanded = set(variants)
    for item in list(variants):
        if item in SYNONYM_MAP:
            expanded.update(SYNONYM_MAP[item])
    return expanded


def resolve_registry_file(explicit_registry: Optional[str] = None) -> Path:
    return resolve_registry_path(explicit_registry)


def _read_head(path: Path, max_chars: int) -> str:
    """Read at most `max_chars` characters of a text file (empty string on error)."""
    try:
        with path.open("r", encoding="utf-8-sig", errors="ignore") as handle:
            return handle.read(max_chars)
    except OSError:
        return ""


def _first_meaningful_line(text: str) -> str:
    for line in text.splitlines():
        clean = line.lstrip("# ").strip()
        if clean and not clean.startswith("---"):
            return clean
    return ""


def parse_frontmatter(markdown_text: str) -> Dict[str, str]:
    """Lightweight zero-dependency YAML frontmatter parser for SKILL.md files.

    Supports inline scalars, plain multi-line scalars, block scalars (| / >), and
    block lists (`tags:` followed by `- item` lines, returned comma-joined).
    Nested mappings under a key (e.g. `metadata:`) are ignored.
    """
    lines = markdown_text.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    end_idx: Optional[int] = None
    for idx in range(1, min(len(lines), 120)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}

    result: Dict[str, str] = {}
    current_key: Optional[str] = None
    mode = ""  # "block" | "plain" | "nested"
    parts: List[str] = []

    def flush() -> None:
        nonlocal current_key, mode, parts
        if current_key and parts:
            joiner = ", " if mode == "nested" else " "
            result[current_key] = joiner.join(parts).strip()
        current_key = None
        mode = ""
        parts = []

    for line in lines[1:end_idx]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        stripped = line.strip()
        if line.startswith((" ", "\t")) and current_key:
            if mode == "block":
                parts.append(stripped)
            elif mode == "nested":
                if stripped.startswith("- "):
                    item = stripped[2:].strip().strip("\"'")
                    if item:
                        parts.append(item)
                elif _FRONTMATTER_KEY_RE.match(stripped):
                    mode = "mapping"
                    parts = []
                elif not parts:
                    # Plain scalar starting on the next line (`description:\n  text`)
                    mode = "plain"
                    parts.append(stripped)
            elif mode == "plain":
                if stripped.startswith("- ") or _FRONTMATTER_KEY_RE.match(stripped):
                    flush()
                else:
                    parts.append(stripped)
            continue

        match = _FRONTMATTER_KEY_RE.match(line)
        if not match:
            flush()
            continue
        flush()
        key = match.group(1).strip().lower()
        val = match.group(2).strip()
        if val in _BLOCK_SCALAR_MARKERS:
            current_key, mode = key, "block"
        elif not val:
            current_key, mode = key, "nested"
        elif (val.startswith('"') and val.endswith('"') and len(val) >= 2) or (
            val.startswith("'") and val.endswith("'") and len(val) >= 2
        ):
            result[key] = val[1:-1]
        else:
            result[key] = val
            current_key, mode, parts = key, "plain", [val]
    flush()
    return result


def infer_unregistered_tool_kind(tool_dir: Path) -> str:
    """Infer kind ('skill', 'mcp', 'cli', or 'script') for folders in ~/.agent-registry/tools/*."""
    if (tool_dir / "SKILL.md").is_file():
        return "skill"
    if (tool_dir / ".mcp.json").is_file() or (tool_dir / "mcp.json").is_file():
        return "mcp"
    dir_tokens = set(tokenize(tool_dir.name))
    if "mcp" in dir_tokens:
        return "mcp"

    for manifest_name in ("pyproject.toml", "package.json", "README.md"):
        manifest = tool_dir / manifest_name
        if not manifest.is_file():
            continue
        snippet = _read_head(manifest, MANIFEST_HEAD_CHARS).lower()
        if any(
            marker in snippet
            for marker in ("@modelcontextprotocol", "fastmcp", "mcp.server", "mcp server")
        ):
            return "mcp"
        if manifest_name == "pyproject.toml" and "[project.scripts]" in snippet:
            return "cli"
        if manifest_name == "package.json" and '"bin"' in snippet:
            return "cli"
    return "script"


def _sorted_subdirs(directory: Path) -> List[Tuple[str, Path, bool]]:
    """List visible child directories via os.scandir as (name, path, is_symlink), sorted by name."""
    found: List[Tuple[str, Path, bool]] = []
    try:
        with os.scandir(directory) as it:
            for entry in it:
                try:
                    if not entry.is_dir():
                        continue
                    is_link = entry.is_symlink()
                except OSError:
                    continue
                found.append((entry.name, Path(entry.path), is_link))
    except OSError:
        return []
    found.sort(key=lambda item: item[0])
    return found


_MCP_CONFIG_DOC_KEYS = (
    "mcpServers",
    "servers",
    "context_servers",
    "mcp",
    "projects",
    "disabledMcpServers",
    "disabledMcpjsonServers",
)


def _is_registered_mcp_still_active_in_config(
    tool_name: str,
    config_file: Path,
    project_dir: Optional[Path],
    home_dir: Optional[Path],
) -> bool:
    """When a registered MCP entry points to a `.json`/`.jsonc`/`.toml` MCP config file,
    verify that the server is still present and enabled in that config.
    """
    suffix = config_file.suffix.lower()
    target_key = dedupe_key(tool_name)
    if suffix == ".toml":
        active_entries = extract_mcp_entries_from_toml(config_file, "user-mcp")
        return any(dedupe_key(e["name"]) == target_key for e in active_entries)

    if suffix in (".json", ".jsonc"):
        doc = _read_json(config_file)
        if not isinstance(doc, dict):
            return True
        if not any(k in doc for k in _MCP_CONFIG_DOC_KEYS):
            # Not an MCP config file (e.g. a package.json manifest) -> treat as active
            return True
        active_entries = extract_mcp_entries_from_data(
            doc, config_file, "user-mcp", project_dir=project_dir
        )
        if home_dir is not None or project_dir is not None:
            dis_all, dis_mcpjson = _load_claude_disabled_mcps(home_dir, project_dir)
            if dis_all or dis_mcpjson:
                active_entries = [
                    e
                    for e in active_entries
                    if not _is_entry_disabled_by_claude_lists(e, dis_all, dis_mcpjson)
                ]
        return any(dedupe_key(e["name"]) == target_key for e in active_entries)

    return True


def load_registered_tools(
    registry_file: Path,
    data: Optional[Dict[str, Any]] = None,
    project_dir: Optional[Path] = None,
    home_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Load persistent tools.json (raising RegistryCorruptError if invalid) + tools/* dirs.

    `data` may carry an already parsed document to avoid re-reading the file.
    """
    items: List[Dict[str, Any]] = []
    document = (
        validate_registry_data(data, registry_file)
        if data is not None
        else read_registry_document(registry_file)
    )
    if document is not None:
        for entry in document["tools"]:
            name = str(entry.get("name", "")).strip()
            if not name:
                continue
            raw_path = str(entry.get("path", "")).strip()
            path_exists = True
            if raw_path and find_secret_like(raw_path):
                if re.match(r"^(?:https?|wss?|sse)://", raw_path, re.IGNORECASE):
                    raw_path = sanitize_mcp_url(raw_path)
                else:
                    raw_path = "[redacted-secret-path]"
            elif raw_path and not is_external_ref(raw_path):
                raw_path = expand_portable_path(raw_path, registry_file)
                path_obj = Path(raw_path)
                path_exists = path_obj.exists()
                entry_kind_check = str(entry.get("kind", "script")).strip().lower()
                if (
                    path_exists
                    and entry_kind_check == "mcp"
                    and path_obj.is_file()
                    and path_obj.suffix.lower() in (".json", ".jsonc", ".toml")
                    and not _is_registered_mcp_still_active_in_config(
                        name, path_obj, project_dir=project_dir, home_dir=home_dir
                    )
                ):
                    continue
            raw_summary = str(entry.get("summary", "")).strip()
            if raw_summary and find_secret_like(raw_summary):
                raw_summary = "[redacted-secret-summary]"
            raw_usage = str(entry.get("usage", "")).strip()
            if raw_usage and find_secret_like(raw_usage):
                raw_usage = ""
            raw_origin = str(entry.get("origin", "")).strip()
            try:
                use_count = max(0, int(entry.get("use_count", 0) or 0))
            except (TypeError, ValueError):
                use_count = 0
            last_used_at = str(entry.get("last_used_at", "")).strip()
            raw_tags = entry.get("tags", [])
            reg_item: Dict[str, Any] = {
                "name": name,
                "kind": str(entry.get("kind", "script")).strip(),
                "path": raw_path,
                "summary": raw_summary,
                "tags": sorted(
                    {
                        t.strip()
                        for t in (raw_tags if isinstance(raw_tags, list) else [])
                        if isinstance(t, str)
                        and t.strip()
                        and not find_secret_like(t.strip())
                        and not SECRET_PREFIX_RE.match(t.strip())
                    }
                ),
                "source": "registry",
                "exists": path_exists,
                "use_count": use_count,
            }
            if raw_usage:
                reg_item["usage"] = raw_usage
            if raw_origin in VALID_ORIGINS:
                reg_item["origin"] = raw_origin
            if last_used_at:
                reg_item["last_used_at"] = last_used_at
            items.append(reg_item)

    tools_dir = registry_file.parent / "tools"
    if tools_dir.is_dir():
        known_names = {
            dedupe_key(item["name"])
            for item in items
            if item.get("exists") is not False
        }
        for child_name, child, _ in _sorted_subdirs(tools_dir):
            if child_name.startswith(".") or dedupe_key(child_name) in known_names:
                continue
            inferred_kind = infer_unregistered_tool_kind(child)
            summary = f"Shared local {inferred_kind} in {tools_dir}"
            readme = child / "README.md"
            if readme.is_file():
                first_line = _first_meaningful_line(_read_head(readme, README_HEAD_CHARS))
                if first_line:
                    summary = first_line[:160]
            items.append(
                {
                    "name": child_name,
                    "kind": inferred_kind,
                    "path": str(child.resolve()),
                    "summary": summary,
                    "tags": sorted(set(tokenize(child_name)) - MCP_NOISE_TOKENS),
                    "source": "registry-dir",
                }
            )
    return items


def sanitize_mcp_url(raw_url: str) -> str:
    """Keep ONLY scheme://hostname[:port]; strip userinfo, path tokens, query, and fragment."""
    try:
        parsed = urlsplit(raw_url.strip())
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        if scheme in ("http", "https", "ws", "wss", "sse") and hostname:
            try:
                port = parsed.port
            except ValueError:
                port = None
            host_display = f"[{hostname}]" if ":" in hostname else hostname
            netloc = f"{host_display}:{port}" if port else host_display
            return f"{scheme}://{netloc}"
    except Exception:
        pass
    return "remote-endpoint"


_PIP_SPECIFIER_RE = re.compile(r"[\[=<>!~]")


def _strip_pkg_version(arg: str) -> str:
    """`@scope/pkg@1.2.3` -> `@scope/pkg`, `pkg@latest` -> `pkg`, `pkg[extra]==1.0` -> `pkg`."""
    if arg.startswith("@"):
        base = "@" + arg[1:].split("@", 1)[0]
    else:
        base = arg.split("@", 1)[0]
    return _PIP_SPECIFIER_RE.split(base, 1)[0]


def _safe_package(candidate: str) -> Optional[str]:
    value = candidate.strip()
    lowered = value.lower()
    for prefix in RUNTIME_SPECIFIER_PREFIXES:
        if lowered.startswith(prefix):
            value = value[len(prefix):]
            break
    base = _strip_pkg_version(value)
    if SAFE_PACKAGE_RE.match(base) and not SECRET_PREFIX_RE.match(base):
        return base
    return None


def _safe_script(arg: str) -> Optional[str]:
    base_file = _PATH_SEP_RE.split(arg)[-1]
    if (
        base_file.lower().endswith(SAFE_SCRIPT_EXTS)
        and len(base_file) <= 64
        and not SECRET_PREFIX_RE.match(base_file)
    ):
        return base_file
    return None


def _safe_image(arg: str) -> Optional[str]:
    """`ghcr.io/org/img:tag@sha256:...` -> `org/img`; registry host, tag, and digest are dropped."""
    image = arg.strip().lower().split("@", 1)[0]
    segments = image.split("/")
    if ":" in segments[-1]:
        segments[-1] = segments[-1].split(":", 1)[0]
    if len(segments) > 1 and (
        "." in segments[0] or ":" in segments[0] or segments[0] == "localhost"
    ):
        segments = segments[1:]
    image = "/".join(segments)
    if (
        len(image) <= 80
        and SAFE_IMAGE_RE.match(image)
        and not any(SECRET_PREFIX_RE.match(seg) for seg in segments)
    ):
        return image
    return None


_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_META_SPLIT_RE = re.compile(r"[;&|]")


def _safe_split_cmd_string(cmd_str: str, posix: bool = True) -> List[str]:
    """Split a shell command string (`npx -y pkg ...`) stopping at shell metacharacters."""
    first_segment = _SHELL_META_SPLIT_RE.split(cmd_str.strip(), 1)[0].strip()
    if not first_segment:
        return []
    try:
        tokens = shlex.split(first_segment, posix=posix)
    except ValueError:
        tokens = first_segment.split()
    return [t.strip("\"'") for t in tokens if t.strip("\"'")]


def _unwrap_command_wrapper(cmd_lower: str, args_list: List[str]) -> Optional[Tuple[str, List[str]]]:
    """Unwrap `/usr/bin/env`, `cmd /c`, `wsl`, or `sh -c` / `powershell -Command` wrappers."""
    if cmd_lower == "env":
        idx = 0
        while idx < len(args_list):
            arg = args_list[idx].strip()
            if not arg:
                idx += 1
                continue
            if arg in ("-u", "--unset", "-C", "--chdir"):
                idx += 2
                continue
            if arg in ("-S", "--split-string"):
                if idx + 1 < len(args_list):
                    split_tokens = _safe_split_cmd_string(args_list[idx + 1], posix=True)
                    split_tokens.extend(args_list[idx + 2 :])
                    return _unwrap_command_wrapper("env", split_tokens) or (
                        (split_tokens[0], split_tokens[1:]) if split_tokens else None
                    )
                return None
            if arg.startswith("--split-string="):
                split_tokens = _safe_split_cmd_string(arg.split("=", 1)[1], posix=True)
                split_tokens.extend(args_list[idx + 1 :])
                return _unwrap_command_wrapper("env", split_tokens) or (
                    (split_tokens[0], split_tokens[1:]) if split_tokens else None
                )
            if arg.startswith("-") or _ENV_ASSIGN_RE.match(arg):
                idx += 1
                continue
            return arg, args_list[idx + 1 :]
        return None

    if cmd_lower == "cmd":
        idx = 0
        while idx < len(args_list):
            arg = args_list[idx].strip()
            low = arg.lower()
            if low in ("/c", "/k"):
                rest = [a for a in args_list[idx + 1 :] if a.strip()]
                if not rest:
                    return None
                if len(rest) == 1 and (" " in rest[0] or "\t" in rest[0]):
                    parts = _safe_split_cmd_string(rest[0], posix=False)
                    return (parts[0], parts[1:]) if parts else None
                return rest[0], rest[1:]
            if low.startswith("/"):
                idx += 1
                continue
            break
        return None

    if cmd_lower == "wsl":
        idx = 0
        while idx < len(args_list):
            arg = args_list[idx].strip()
            if arg in ("-d", "--distribution", "-u", "--user", "--cd"):
                idx += 2
                continue
            if arg in ("-e", "--exec", "--"):
                rest = args_list[idx + 1 :]
                return (rest[0], rest[1:]) if rest else None
            if arg.startswith("-"):
                idx += 1
                continue
            return arg, args_list[idx + 1 :]
        return None

    if cmd_lower in ("sh", "bash", "zsh"):
        for idx, raw_arg in enumerate(args_list):
            arg = raw_arg.strip()
            if arg in ("-c", "-lc", "-ic"):
                if idx + 1 < len(args_list):
                    parts = _safe_split_cmd_string(args_list[idx + 1], posix=True)
                    return (parts[0], parts[1:]) if parts else None
                return None
            if not arg.startswith("-"):
                break
        return None

    if cmd_lower in ("powershell", "pwsh"):
        for idx, raw_arg in enumerate(args_list):
            low = raw_arg.strip().lower()
            if low in ("-c", "-command"):
                if idx + 1 < len(args_list):
                    parts = _safe_split_cmd_string(args_list[idx + 1], posix=False)
                    return (parts[0], parts[1:]) if parts else None
                return None
        return None

    return None


def sanitize_mcp_command(
    command: str,
    raw_args: Any,
    _depth: int = 0,
) -> Tuple[str, List[str]]:
    """Allowlist-only command summary; never echoes arbitrary positional arguments or secrets."""
    raw_cmd = command.strip()
    if not raw_cmd:
        return "", []
    # Normalize both POSIX and Windows path separators and Windows shims (npx.cmd, uvx.exe)
    cmd_bin = _PATH_SEP_RE.split(raw_cmd)[-1]
    cmd_lower = cmd_bin.lower()
    for suffix in WINDOWS_EXE_SUFFIXES:
        if cmd_lower.endswith(suffix):
            cmd_lower = cmd_lower[: -len(suffix)]
            break
    args_list = [a for a in raw_args if isinstance(a, str)] if isinstance(raw_args, list) else []

    if _depth < 2:
        unwrapped = _unwrap_command_wrapper(cmd_lower, args_list)
        if unwrapped is not None:
            return sanitize_mcp_command(unwrapped[0], unwrapped[1], _depth=_depth + 1)

    display_bin = cmd_lower if cmd_bin.lower().endswith(WINDOWS_EXE_SUFFIXES) else cmd_bin

    if cmd_lower in CONTAINER_RUNTIMES:
        mode, value_flags = "container", CONTAINER_FLAGS_WITH_VALUE
    elif cmd_lower in PACKAGE_LAUNCHERS:
        mode, value_flags = "package", LAUNCHER_FLAGS_WITH_VALUE
    elif cmd_lower in SCRIPT_RUNTIMES:
        mode, value_flags = "runtime", set()
    else:
        mode, value_flags = "", set()
    subcommands = LAUNCHER_SUBCOMMANDS.get(cmd_lower, set())

    safe_ident: Optional[str] = None
    idx = 0
    while mode and idx < len(args_list):
        arg = args_list[idx].strip()
        if mode == "runtime" and arg == "-m":
            if idx + 1 < len(args_list):
                mod = args_list[idx + 1].strip()
                if SAFE_PY_MODULE_RE.match(mod) and not SECRET_PREFIX_RE.match(mod):
                    safe_ident = mod
            break
        if arg.startswith("-"):
            flag, has_eq, inline_val = arg.partition("=")
            if mode == "package" and flag in LAUNCHER_PACKAGE_FLAGS:
                # `uvx --from <pkg> <tool>` / `npx --package=@scope/pkg`
                value = inline_val if has_eq else (
                    args_list[idx + 1].strip() if idx + 1 < len(args_list) else ""
                )
                pkg = _safe_package(value) if value else None
                if pkg:
                    safe_ident = pkg
                    break
            idx += 2 if (flag in value_flags and not has_eq) else 1
            continue
        if arg.lower() in subcommands:
            idx += 1
            continue
        if mode == "container":
            safe_ident = _safe_image(arg)
        elif mode == "package":
            safe_ident = _safe_script(arg) or _safe_package(arg)
        else:
            safe_ident = _safe_script(arg) or (
                _safe_package(arg) if arg.lower().startswith(RUNTIME_SPECIFIER_PREFIXES) else None
            )
        # Stop at the first positional argument; never inspect trailing args
        break

    label = f"{display_bin} {safe_ident}".strip() if safe_ident else display_bin
    semantic_tokens: List[str] = []
    for source in (display_bin if not mode else "", safe_ident or ""):
        for tok in tokenize(source):
            if tok not in MCP_NOISE_TOKENS and not SECRET_PREFIX_RE.match(tok):
                semantic_tokens.append(tok)
    return f"MCP server ({label})", semantic_tokens


def _is_mcp_server_disabled(srv_cfg: Any) -> bool:
    if not isinstance(srv_cfg, dict):
        return False
    if srv_cfg.get("disabled") is True:
        return True
    if srv_cfg.get("enabled") is False:
        return True
    return False


def _build_mcp_entry(
    srv_name: str,
    srv_cfg: Any,
    config_path: Path,
    source_label: str,
    plugin_name: Optional[str] = None,
) -> Dict[str, Any]:
    cmd_hint = ""
    extra_tokens: List[str] = []
    if isinstance(srv_cfg, dict):
        remote_url = ""
        for url_key in ("url", "httpUrl", "serverUrl"):
            val = srv_cfg.get(url_key)
            if isinstance(val, str) and val.strip():
                remote_url = val.strip()
                break
        if remote_url:
            safe_origin = sanitize_mcp_url(remote_url)
            cmd_hint = f"Remote MCP ({safe_origin})"
        elif isinstance(srv_cfg.get("command"), str) and srv_cfg["command"].strip():
            cmd_hint, extra_tokens = sanitize_mcp_command(
                srv_cfg["command"], srv_cfg.get("args", [])
            )
        elif isinstance(srv_cfg.get("command"), list) and srv_cfg["command"]:
            # OpenCode `mcp.<name>.command = ["npx", "-y", "pkg", ...]`
            cmd_items = [x for x in srv_cfg["command"] if isinstance(x, str) and x.strip()]
            if cmd_items:
                extra_args = srv_cfg.get("args", [])
                tail_args = cmd_items[1:] + (
                    [a for a in extra_args if isinstance(a, str)]
                    if isinstance(extra_args, list)
                    else []
                )
                cmd_hint, extra_tokens = sanitize_mcp_command(cmd_items[0], tail_args)
        elif isinstance(srv_cfg.get("command"), dict):
            # Zed `context_servers.<name>.command = {"path": ..., "args": [...]}`
            zed_cmd = srv_cfg["command"]
            if isinstance(zed_cmd.get("path"), str) and zed_cmd["path"].strip():
                cmd_hint, extra_tokens = sanitize_mcp_command(
                    zed_cmd["path"], zed_cmd.get("args", [])
                )

    clean_tags = sorted(
        {
            tok
            for tok in (tokenize(srv_name) + extra_tokens)
            if tok not in MCP_NOISE_TOKENS
        }
    )
    summary = cmd_hint or f"Configured MCP server in {config_path.name}"
    entry: Dict[str, Any] = {
        "name": srv_name,
        "kind": "mcp",
        "path": str(config_path.resolve()) if config_path.exists() else str(config_path),
        "summary": summary[:160],
        "tags": clean_tags,
        "source": source_label,
    }
    if plugin_name:
        entry["plugin_name"] = plugin_name
    return entry


def _is_same_or_subpath(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _strip_jsonc(raw: str) -> str:
    """Remove // and /* */ comments plus trailing commas outside of JSON strings."""
    out: List[str] = []
    i, n = 0, len(raw)
    in_str = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif raw.startswith("//", i):
            nl = raw.find("\n", i)
            i = n if nl == -1 else nl
        elif raw.startswith("/*", i):
            end = raw.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _read_json(path: Path, lenient: bool = True) -> Any:
    """Parse a JSON file (UTF-8 BOM and JSONC tolerated when `lenient`); return None on failure."""
    try:
        raw = path.read_text(encoding="utf-8-sig", errors="ignore")
    except OSError:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        if not lenient:
            return None
    try:
        return json.loads(_strip_jsonc(raw))
    except json.JSONDecodeError:
        return None


def _collect_str_list(obj: Any) -> Set[str]:
    if not isinstance(obj, list):
        return set()
    return {x.strip() for x in obj if isinstance(x, str) and x.strip()}


def _resolve_claude_config_dir(
    home_dir: Optional[Path],
    environ: Optional[Mapping[str, str]] = None,
) -> Optional[Path]:
    env = os.environ if environ is None else environ
    raw = env.get("CLAUDE_CONFIG_DIR", "").strip()
    if raw:
        return abs_path(raw)
    if home_dir is not None:
        return home_dir / ".claude"
    return None


def _resolve_codex_home_dir(
    home_dir: Path,
    environ: Optional[Mapping[str, str]] = None,
) -> Path:
    env = os.environ if environ is None else environ
    raw = env.get("CODEX_HOME", "").strip()
    if raw:
        return abs_path(raw)
    return home_dir / ".codex"


def _load_claude_disabled_mcps(
    home_dir: Optional[Path],
    project_dir: Optional[Path],
    environ: Optional[Mapping[str, str]] = None,
) -> Tuple[Set[str], Set[str]]:
    """Collect `(disabledMcpServers, disabledMcpjsonServers)` from `~/.claude.json` and `.claude/settings*.json`."""
    disabled_all: Set[str] = set()
    disabled_mcpjson: Set[str] = set()
    resolved_cwd = project_dir.resolve() if project_dir is not None else None
    claude_dir = _resolve_claude_config_dir(home_dir, environ)

    claude_json_candidates: List[Path] = []
    if claude_dir is not None:
        claude_json_candidates.append(claude_dir / ".claude.json")
    if home_dir is not None:
        home_claude_json = home_dir / ".claude.json"
        if home_claude_json not in claude_json_candidates:
            claude_json_candidates.append(home_claude_json)

    for claude_json in claude_json_candidates:
        if claude_json.is_file():
            data = _read_json(claude_json)
            if isinstance(data, dict):
                disabled_all.update(_collect_str_list(data.get("disabledMcpServers")))
                disabled_mcpjson.update(_collect_str_list(data.get("disabledMcpjsonServers")))
                projects_obj = data.get("projects")
                if isinstance(projects_obj, dict) and resolved_cwd is not None:
                    for proj_key, proj_cfg in projects_obj.items():
                        if not isinstance(proj_key, str) or not isinstance(proj_cfg, dict):
                            continue
                        try:
                            proj_path = Path(os.path.expanduser(proj_key)).resolve()
                        except OSError:
                            continue
                        if _is_same_or_subpath(resolved_cwd, proj_path):
                            disabled_all.update(
                                _collect_str_list(proj_cfg.get("disabledMcpServers"))
                            )
                            disabled_mcpjson.update(
                                _collect_str_list(proj_cfg.get("disabledMcpjsonServers"))
                            )

    settings_candidates: List[Path] = []
    if claude_dir is not None:
        settings_candidates.append(claude_dir / "settings.json")
    if project_dir is not None:
        for root in project_search_roots(project_dir, home_dir):
            settings_candidates.append(root / ".claude" / "settings.json")
            settings_candidates.append(root / ".claude" / "settings.local.json")

    for cfg_file in settings_candidates:
        if not cfg_file.is_file():
            continue
        sdata = _read_json(cfg_file)
        if isinstance(sdata, dict):
            disabled_all.update(_collect_str_list(sdata.get("disabledMcpServers")))
            disabled_mcpjson.update(_collect_str_list(sdata.get("disabledMcpjsonServers")))

    return disabled_all, disabled_mcpjson


def _is_entry_disabled_by_claude_lists(
    entry: Mapping[str, Any],
    disabled_all: Set[str],
    disabled_mcpjson: Set[str],
) -> bool:
    if entry.get("kind") != "mcp":
        return False
    name = str(entry.get("name", "")).strip()
    if not name:
        return False
    if name in disabled_all:
        return True
    plug = entry.get("plugin_name")
    if isinstance(plug, str) and plug:
        for item in disabled_all:
            if item == f"plugin:{plug}:{name}" or item.endswith(f":{name}"):
                return True
    if disabled_mcpjson and name in disabled_mcpjson:
        raw_path = str(entry.get("path", ""))
        if Path(raw_path).name == ".mcp.json":
            return True
    return False


def extract_mcp_entries_from_data(
    data: Any,
    config_path: Path,
    source_label: str,
    project_dir: Optional[Path] = None,
    plugin_name: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Extract MCP server metadata from an already parsed config document."""
    if not isinstance(data, dict):
        return []

    discovered: List[Dict[str, Any]] = []
    seen_local: Set[str] = set()
    disabled_names: Set[str] = (
        _collect_str_list(data.get("disabledMcpServers"))
        | _collect_str_list(data.get("disabledMcpjsonServers"))
    )

    # 1. Project-scoped overrides in ~/.claude.json (`projects.<abs_path>.mcpServers`
    #    plus `disabledMcpServers` / `disabledMcpjsonServers` lists).
    #    Match ONLY entries that apply to `project_dir` (most specific path first).
    projects_obj = data.get("projects")
    if isinstance(projects_obj, dict) and project_dir is not None:
        matching_proj_maps: List[Tuple[int, Dict[str, Any]]] = []
        resolved_cwd = project_dir.resolve()
        for proj_key, proj_cfg in projects_obj.items():
            if not isinstance(proj_key, str) or not isinstance(proj_cfg, dict):
                continue
            try:
                proj_path = Path(os.path.expanduser(proj_key)).resolve()
            except OSError:
                continue
            if _is_same_or_subpath(resolved_cwd, proj_path):
                disabled_names.update(_collect_str_list(proj_cfg.get("disabledMcpServers")))
                disabled_names.update(_collect_str_list(proj_cfg.get("disabledMcpjsonServers")))
                mcp_map = proj_cfg.get("mcpServers")
                if isinstance(mcp_map, dict) and mcp_map:
                    matching_proj_maps.append((len(proj_path.parts), mcp_map))

        seen_local.update(disabled_names)
        matching_proj_maps.sort(key=lambda item: -item[0])
        for _, mcp_map in matching_proj_maps:
            for srv_name, srv_cfg in mcp_map.items():
                if not isinstance(srv_name, str) or not srv_name.strip():
                    continue
                clean_srv = srv_name.strip()
                if clean_srv in seen_local:
                    continue
                seen_local.add(clean_srv)
                if _is_mcp_server_disabled(srv_cfg):
                    continue
                discovered.append(
                    _build_mcp_entry(
                        clean_srv, srv_cfg, config_path, "project-mcp", plugin_name=plugin_name
                    )
                )
    else:
        seen_local.update(disabled_names)

    # 2. Top-level global/file MCP server maps (Zed uses `context_servers`, OpenCode uses `mcp`)
    _MCP_ENTRY_KEYS = ("command", "url", "httpUrl", "serverUrl", "type", "disabled", "enabled")
    for key in ("mcpServers", "servers", "context_servers", "mcp"):
        candidate = data.get(key)
        if not isinstance(candidate, dict):
            continue
        for srv_name, srv_cfg in candidate.items():
            if not isinstance(srv_name, str) or not srv_name.strip():
                continue
            if key == "mcp":
                if not isinstance(srv_cfg, dict) or not any(k in srv_cfg for k in _MCP_ENTRY_KEYS):
                    continue
            clean_srv = srv_name.strip()
            if clean_srv in seen_local:
                continue
            seen_local.add(clean_srv)
            if _is_mcp_server_disabled(srv_cfg):
                continue
            discovered.append(
                _build_mcp_entry(
                    clean_srv, srv_cfg, config_path, source_label, plugin_name=plugin_name
                )
            )

    return discovered


def extract_mcp_entries_from_file(
    config_path: Path,
    source_label: str,
    project_dir: Optional[Path] = None,
    plugin_name: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Extract MCP server metadata safely without leaking secrets or cross-project servers."""
    if not config_path.is_file():
        return []
    return extract_mcp_entries_from_data(
        _read_json(config_path),
        config_path,
        source_label,
        project_dir=project_dir,
        plugin_name=plugin_name,
    )


_TOML_SECTION_RE = re.compile(
    r"^\[\s*(?:mcp_servers|mcpServers)\.([A-Za-z0-9_-]+|\"[^\"]+\"|'[^']+')\s*\]$"
)
_TOML_OTHER_SECTION_RE = re.compile(r"^\[.*\]$")
_TOML_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'')


def _strip_toml_comment(line: str) -> str:
    """Drop a trailing `# comment` while respecting quoted strings (`url = "https://x/#frag"`)."""
    quote: Optional[str] = None
    escaped = False
    for idx, ch in enumerate(line):
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#":
            return line[:idx]
    return line


def _toml_bracket_depth(text: str) -> int:
    depth = 0
    for match in re.finditer(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[\[\]]', text):
        token = match.group(0)
        if token == "[":
            depth += 1
        elif token == "]":
            depth -= 1
    return depth


def _parse_toml_mcp_fallback(raw_toml: str) -> Dict[str, Dict[str, Any]]:
    """Zero-dependency fallback parser for `[mcp_servers.<name>]` in Codex config.toml."""
    servers: Dict[str, Dict[str, Any]] = {}
    current_srv: Optional[str] = None
    pending_args: Optional[str] = None

    for raw_line in raw_toml.splitlines():
        line = _strip_toml_comment(raw_line).strip()
        if pending_args is not None:
            pending_args += " " + line
            if _toml_bracket_depth(pending_args) <= 0:
                if current_srv is not None:
                    servers[current_srv]["args"] = [
                        m.group(1) if m.group(1) is not None else m.group(2)
                        for m in _TOML_STRING_RE.finditer(pending_args)
                    ]
                pending_args = None
            continue
        if not line:
            continue
        sec_match = _TOML_SECTION_RE.match(line)
        if sec_match:
            # Nested sub-tables like `[mcp_servers.foo.env]` fall through to "other section"
            name = sec_match.group(1).strip("\"'")
            current_srv = name
            servers.setdefault(name, {})
            continue
        if _TOML_OTHER_SECTION_RE.match(line):
            current_srv = None
            continue
        if current_srv is None or "=" not in line:
            continue
        key, val = [part.strip() for part in line.split("=", 1)]
        if key in ("command", "url", "httpUrl", "serverUrl"):
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                servers[current_srv][key] = val[1:-1]
        elif key in ("enabled", "disabled") and val.lower() in ("true", "false"):
            servers[current_srv][key] = val.lower() == "true"
        elif key == "args" and val.startswith("["):
            if _toml_bracket_depth(val) > 0:
                pending_args = val
                continue
            servers[current_srv]["args"] = [
                m.group(1) if m.group(1) is not None else m.group(2)
                for m in _TOML_STRING_RE.finditer(val)
            ]
    return servers


def extract_mcp_entries_from_toml(toml_path: Path, source_label: str) -> List[Dict[str, Any]]:
    """Extract MCP servers from OpenAI Codex config.toml safely without leaking env secrets."""
    if not toml_path.is_file():
        return []
    try:
        raw = toml_path.read_text(encoding="utf-8-sig", errors="ignore")
    except OSError:
        return []

    server_map: Dict[str, Any] = {}
    if tomllib is not None:
        try:
            parsed = tomllib.loads(raw)
            if isinstance(parsed, dict):
                for key in ("mcp_servers", "mcpServers"):
                    candidate = parsed.get(key)
                    if isinstance(candidate, dict):
                        server_map.update(candidate)
        except Exception:
            server_map = _parse_toml_mcp_fallback(raw)
    else:  # pragma: no cover - Python 3.8-3.10
        server_map = _parse_toml_mcp_fallback(raw)

    discovered: List[Dict[str, Any]] = []
    for srv_name, srv_cfg in server_map.items():
        if not isinstance(srv_name, str) or not srv_name.strip():
            continue
        if _is_mcp_server_disabled(srv_cfg):
            continue
        discovered.append(_build_mcp_entry(srv_name.strip(), srv_cfg, toml_path, source_label))
    return discovered


PLUGIN_MANIFEST_RELS: Tuple[Path, ...] = (Path(".claude-plugin") / "plugin.json", Path("plugin.json"))


def _plugin_declared_skill_dirs(
    directory: Path,
    preloaded: Optional[Mapping[Path, Any]] = None,
) -> Optional[List[Path]]:
    """If `directory` is a plugin root with plugin.json, return its declared skill dirs.

    `preloaded` maps manifest paths to already parsed JSON to avoid re-reading them.
    """
    for manifest_rel in PLUGIN_MANIFEST_RELS:
        manifest = directory / manifest_rel
        if preloaded is not None and manifest in preloaded:
            data = preloaded[manifest]
        elif manifest.is_file():
            data = _read_json(manifest)
            if data is None:
                data = {}
        else:
            continue
        if not isinstance(data, dict):
            continue
        skills_field = data.get("skills")
        dirs: List[Path] = []
        if isinstance(skills_field, str) and skills_field.strip():
            dirs.append((directory / skills_field.strip()).resolve())
        elif isinstance(skills_field, list):
            for entry in skills_field:
                if isinstance(entry, str) and entry.strip():
                    dirs.append((directory / entry.strip()).resolve())
        else:
            default_skills = directory / "skills"
            if default_skills.is_dir():
                dirs.append(default_skills.resolve())
        return dirs
    return None


def _frontmatter_tags(meta: Mapping[str, str]) -> Set[str]:
    tags: Set[str] = set()
    for key in ("tags", "keywords"):
        raw = meta.get(key, "")
        if raw:
            tags.update(tokenize(raw))
    return tags


def _read_skill_entry(skill_file: Path, source_label: str) -> Dict[str, Any]:
    content = _read_head(skill_file, SKILL_HEAD_CHARS)
    meta = parse_frontmatter(content)
    name = meta.get("name") or skill_file.parent.name
    desc = meta.get("description", "").strip()
    if not desc:
        for line in content.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith(("---", "#")):
                desc = stripped
                break
    tags = (set(tokenize(name)) | _frontmatter_tags(meta)) - MCP_NOISE_TOKENS
    return {
        "name": name,
        "kind": "skill",
        "path": str(skill_file.resolve()),
        "summary": " ".join(desc.split())[:160] or f"Agent skill at {skill_file.parent.name}",
        "tags": sorted(tags),
        "source": source_label,
    }


def discover_skills_in_dir(
    root_dir: Path,
    source_label: str,
    max_depth: int = 3,
) -> List[Dict[str, Any]]:
    if not root_dir.is_dir():
        return []
    results: List[Dict[str, Any]] = []
    visited: Set[Path] = set()

    def walk(current: Path, resolved: Path, depth: int) -> None:
        if depth > max_depth or resolved in visited:
            return
        visited.add(resolved)

        skill_file = current / "SKILL.md"
        if skill_file.is_file():
            results.append(_read_skill_entry(skill_file, source_label))
            return

        declared_dirs = _plugin_declared_skill_dirs(current)
        if declared_dirs is not None:
            for s_dir in declared_dirs:
                if s_dir.is_dir():
                    walk(s_dir, s_dir, depth + 1)
            return

        for name, child, is_link in _sorted_subdirs(current):
            if name.startswith("."):
                continue
            if name in SKIP_DIRS and not (child / "SKILL.md").is_file():
                continue
            # Only symlinks need an extra resolve(); plain children inherit the parent's real path
            try:
                child_resolved = child.resolve() if is_link else resolved / name
            except OSError:
                continue
            walk(child, child_resolved, depth + 1)

    try:
        root_resolved = root_dir.resolve()
    except OSError:
        return []
    walk(root_dir, root_resolved, 0)
    return results


def _load_claude_enabled_plugins(
    home_dir: Optional[Path],
    project_dir: Optional[Path],
    environ: Optional[Mapping[str, str]] = None,
) -> Dict[str, bool]:
    """Merge Claude Code `enabledPlugins` flags (user -> project -> project.local)."""
    merged: Dict[str, bool] = {}
    candidates: List[Path] = []
    claude_dir = _resolve_claude_config_dir(home_dir, environ)
    if claude_dir is not None:
        candidates.append(claude_dir / "settings.json")
    if project_dir is not None:
        candidates.append(project_dir / ".claude" / "settings.json")
        candidates.append(project_dir / ".claude" / "settings.local.json")

    for cfg_file in candidates:
        if not cfg_file.is_file():
            continue
        data = _read_json(cfg_file)
        if not isinstance(data, dict):
            continue
        enabled_obj = data.get("enabledPlugins")
        if isinstance(enabled_obj, dict):
            for plug_id, flag in enabled_obj.items():
                if isinstance(plug_id, str) and isinstance(flag, bool):
                    merged[plug_id] = flag
    return merged


def _load_agy_plugin_overrides(
    home_dir: Optional[Path],
    project_dir: Optional[Path],
) -> Dict[str, bool]:
    """Load Antigravity/Gemini `config.json` plugin enable/disable overrides keyed by dir name."""
    merged: Dict[str, bool] = {}
    candidates: List[Path] = []
    if home_dir is not None:
        candidates.append(home_dir / ".gemini" / "config" / "config.json")
        candidates.append(home_dir / ".gemini" / "antigravity" / "config.json")
        candidates.append(home_dir / ".gemini" / "antigravity-cli" / "config.json")
    if project_dir is not None:
        candidates.append(project_dir / ".agents" / "config.json")

    for cfg_file in candidates:
        if not cfg_file.is_file():
            continue
        data = _read_json(cfg_file)
        if not isinstance(data, dict):
            continue
        plugins_obj = data.get("plugins")
        if isinstance(plugins_obj, dict):
            for plug_dir_name, entry in plugins_obj.items():
                if not isinstance(plug_dir_name, str):
                    continue
                if isinstance(entry, bool):
                    merged[plug_dir_name] = entry
                elif isinstance(entry, dict) and isinstance(entry.get("enabled"), bool):
                    merged[plug_dir_name] = entry["enabled"]
    return merged


def discover_plugin_ecosystem(
    plugins_root: Path,
    skill_label: str = "user-plugin-skill",
    mcp_label: str = "plugin-mcp",
    max_depth: int = 8,
    home_dir: Optional[Path] = None,
    project_dir: Optional[Path] = None,
    known_plugin_names: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    """Discover skills and MCP servers from installed plugins ONLY (never uninstalled marketplace catalogs)."""
    if not plugins_root.is_dir():
        return []

    agy_overrides = _load_agy_plugin_overrides(home_dir, project_dir)
    results: List[Dict[str, Any]] = []
    visited_dirs: Set[Path] = set()
    seen_mcp_files: Set[Path] = set()

    def scan_plugin_root(
        plug_dir: Path,
        depth: int,
        resolved: Optional[Path] = None,
        owner_plugin: Optional[str] = None,
    ) -> None:
        if depth > max_depth:
            return
        if resolved is None:
            if not plug_dir.is_dir():
                return
            try:
                resolved = plug_dir.resolve()
            except OSError:
                return
        if resolved in visited_dirs:
            return
        visited_dirs.add(resolved)

        # Parse plugin manifests first so we can check `"disabled": true` and identify plugin root
        parsed_manifests: Dict[Path, Any] = {}
        is_plugin_manifest_root = False
        manifest_disabled = False
        for manifest_rel in PLUGIN_MANIFEST_RELS:
            manifest = plug_dir / manifest_rel
            if not manifest.is_file():
                continue
            is_plugin_manifest_root = True
            m_data = _read_json(manifest)
            parsed_manifests[manifest] = m_data if m_data is not None else {}
            if isinstance(m_data, dict) and m_data.get("disabled") is True:
                manifest_disabled = True

        active_owner = owner_plugin
        if depth == 1 and resolved.parent == plugins_root.resolve():
            active_owner = plug_dir.name
        elif is_plugin_manifest_root and not active_owner:
            active_owner = plug_dir.name

        if active_owner and known_plugin_names is not None and (is_plugin_manifest_root or depth == 1):
            known_plugin_names.add(active_owner)

        if active_owner:
            override = agy_overrides.get(active_owner)
            if override is False or (override is None and manifest_disabled):
                return

        # Check MCP config files inside this directory
        for mcp_name in (".mcp.json", "mcp.json", "mcp_config.json"):
            mcp_candidate = plug_dir / mcp_name
            if mcp_candidate.is_file():
                mcp_resolved = mcp_candidate.resolve()
                if mcp_resolved not in seen_mcp_files:
                    seen_mcp_files.add(mcp_resolved)
                    results.extend(
                        extract_mcp_entries_from_file(
                            mcp_candidate, mcp_label, plugin_name=active_owner
                        )
                    )

        # Inline or path-referenced mcpServers inside plugin.json / .claude-plugin/plugin.json.
        for manifest_rel in PLUGIN_MANIFEST_RELS:
            manifest = plug_dir / manifest_rel
            if manifest not in parsed_manifests:
                continue
            m_data = parsed_manifests[manifest]
            m_resolved = manifest.resolve()
            if m_resolved in seen_mcp_files:
                continue
            seen_mcp_files.add(m_resolved)
            results.extend(
                extract_mcp_entries_from_data(
                    m_data, manifest, mcp_label, plugin_name=active_owner
                )
            )
            if not isinstance(m_data, dict):
                continue
            mcp_ref = m_data.get("mcpServers")
            ref_list = (
                [mcp_ref]
                if isinstance(mcp_ref, str)
                else (mcp_ref if isinstance(mcp_ref, list) else [])
            )
            for rel_mcp in ref_list:
                if isinstance(rel_mcp, str) and rel_mcp.strip():
                    target_mcp = (plug_dir / rel_mcp.strip()).resolve()
                    if target_mcp.is_file() and target_mcp not in seen_mcp_files:
                        seen_mcp_files.add(target_mcp)
                        results.extend(
                            extract_mcp_entries_from_file(
                                target_mcp, mcp_label, plugin_name=active_owner
                            )
                        )

        # Check SKILL.md
        skill_file = plug_dir / "SKILL.md"
        if skill_file.is_file():
            results.append(_read_skill_entry(skill_file, skill_label))
            return

        # If this is a plugin root with plugin.json, honor its declared skills path(s)
        declared_skill_dirs = _plugin_declared_skill_dirs(plug_dir, preloaded=parsed_manifests)
        if declared_skill_dirs is not None:
            for s_dir in declared_skill_dirs:
                if s_dir.is_dir():
                    results.extend(discover_skills_in_dir(s_dir, skill_label, max_depth=3))
            return

        for name, child, is_link in _sorted_subdirs(plug_dir):
            # Never descend into uninstalled marketplace catalog folders
            if name.startswith(".") or name == "marketplaces":
                continue
            if name in SKIP_DIRS and not (child / "SKILL.md").is_file():
                continue
            try:
                child_resolved = child.resolve() if is_link else resolved / name
            except OSError:
                continue
            scan_plugin_root(child, depth + 1, child_resolved, active_owner)

    # If installed_plugins.json exists (Claude Code), scan EXCLUSIVELY its active installPaths.
    # Do NOT fall through to walking plugins_root (which would expose uninstalled marketplaces/ or old cache/).
    installed_manifest = plugins_root / "installed_plugins.json"
    if installed_manifest.is_file():
        enabled_flags = _load_claude_enabled_plugins(home_dir, project_dir)
        resolved_cwd = project_dir.resolve() if project_dir is not None else None
        inst_data = _read_json(installed_manifest)
        if not isinstance(inst_data, dict):
            return []
        plugins_map = inst_data.get("plugins", inst_data)
        if not isinstance(plugins_map, dict):
            return []

        for plug_id, val in plugins_map.items():
            if isinstance(plug_id, str) and enabled_flags.get(plug_id) is False:
                continue
            entries = val if isinstance(val, list) else [val]
            for item in entries:
                if not isinstance(item, dict):
                    continue
                if item.get("enabled") is False:
                    continue
                # Respect project/local plugin scope when projectPath is set
                scope = str(item.get("scope", "user")).lower()
                proj_path_raw = item.get("projectPath")
                if (
                    scope in ("project", "local")
                    and isinstance(proj_path_raw, str)
                    and proj_path_raw.strip()
                    and resolved_cwd is not None
                ):
                    try:
                        if not _is_same_or_subpath(resolved_cwd, abs_path(proj_path_raw)):
                            continue
                    except OSError:
                        continue

                install_path_raw = item.get("installPath")
                if isinstance(install_path_raw, str) and install_path_raw.strip():
                    ip = Path(os.path.expanduser(install_path_raw.strip()))
                    if ip.is_dir():
                        scan_plugin_root(ip, 0)
        return results

    # Direct plugin directories without an installed_plugins.json manifest (e.g., ~/.gemini/config/plugins)
    scan_plugin_root(plugins_root, 0)
    return results


def discover_mcp_schema_dirs(mcp_root: Path, source_label: str) -> List[Dict[str, Any]]:
    """Discover active MCP servers from schema cache dirs (e.g., Antigravity mcp/<server>/*.json)."""
    if not mcp_root.is_dir():
        return []
    discovered: List[Dict[str, Any]] = []
    for srv_name, srv_dir, _ in _sorted_subdirs(mcp_root):
        if srv_name.startswith("."):
            continue
        tool_files: List[str] = []
        try:
            with os.scandir(srv_dir) as it:
                for entry in it:
                    if entry.name.lower().endswith(".json") and entry.is_file():
                        tool_files.append(entry.name[:-5])
        except OSError:
            pass
        tool_files.sort()
        instructions = ""
        instructions_file = srv_dir / "instructions.md"
        if instructions_file.is_file():
            instructions = _first_meaningful_line(_read_head(instructions_file, README_HEAD_CHARS))

        preview = ", ".join(tool_files[:6])
        more = f" (+{len(tool_files) - 6} more)" if len(tool_files) > 6 else ""
        if instructions and preview:
            summary = f"{instructions} | tools: {preview}{more}"
        elif instructions:
            summary = instructions
        elif preview:
            summary = f"Active MCP server exposing tools: {preview}{more}"
        else:
            summary = f"Active MCP server ({srv_name})"
        # Index every exposed tool name (not just the alphabetically first few)
        tags = set(tokenize(srv_name))
        for tf in tool_files[:MAX_SCHEMA_TOOL_FILES]:
            tags.update(tokenize(tf))
        tags -= MCP_NOISE_TOKENS
        discovered.append(
            {
                "name": srv_name,
                "kind": "mcp",
                "path": str(srv_dir.resolve()),
                "summary": summary[:160],
                "tags": sorted(tags),
                "source": source_label,
            }
        )
    return discovered


def _platform_config_base(
    home_dir: Path,
    sys_platform: str,
    env: Mapping[str, str],
) -> Path:
    if sys_platform.startswith("win"):
        appdata_raw = env.get("APPDATA", "").strip()
        return Path(appdata_raw) if appdata_raw else (home_dir / "AppData" / "Roaming")
    if sys_platform == "darwin":
        return home_dir / "Library" / "Application Support"
    xdg_raw = env.get("XDG_CONFIG_HOME", "").strip()
    return Path(xdg_raw) if xdg_raw else (home_dir / ".config")


def platform_app_config_paths(
    home_dir: Path,
    sys_platform: str = sys.platform,
    environ: Optional[Mapping[str, str]] = None,
) -> Tuple[Path, Path]:
    """Return OS-native (claude_desktop_config, vscode_user_mcp_config) paths."""
    env = os.environ if environ is None else environ
    base = _platform_config_base(home_dir, sys_platform, env)
    return base / "Claude" / "claude_desktop_config.json", base / "Code" / "User" / "mcp.json"


VALID_CLIENTS: Tuple[str, ...] = (
    "auto",
    "all",
    "antigravity",
    "claude",
    "cline",
    "codex",
    "copilot",
    "cursor",
    "gemini",
    "opencode",
    "vscode",
    "windsurf",
    "zed",
)


def detect_active_client(environ: Optional[Mapping[str, str]] = None) -> str:
    """Best-effort detection of the host coding agent from runtime environment variables."""
    env = os.environ if environ is None else environ
    if env.get("CLAUDECODE") or env.get("CLAUDE_CODE_ENTRYPOINT") or env.get("CLAUDE_CONFIG_DIR"):
        return "claude"
    if env.get("CURSOR_TRACE_ID") or env.get("CURSOR_SESSION_ID"):
        return "cursor"
    if env.get("OPENCODE") or env.get("OPENCODE_CONFIG"):
        return "opencode"
    if env.get("CODEX_SANDBOX") or env.get("CODEX_HOME"):
        return "codex"
    if env.get("WINDSURF_SESSION") or env.get("CODEIUM_API_KEY"):
        return "windsurf"
    if env.get("COPILOT_AGENT") or env.get("GITHUB_COPILOT_TOKEN"):
        return "copilot"
    if env.get("ANTIGRAVITY_CLI") or "antigravity" in env.get("PATH", "").lower():
        return "antigravity"
    if env.get("GEMINI_CLI"):
        return "gemini"
    if env.get("ZED_TERM"):
        return "zed"
    if env.get("TERM_PROGRAM", "").lower() == "vscode":
        return "vscode"
    return "unknown"


def platform_extra_mcp_configs(
    home_dir: Path,
    sys_platform: str = sys.platform,
    environ: Optional[Mapping[str, str]] = None,
) -> List[Path]:
    """VS Code Insiders, Zed, OpenCode, and Cline/Roo globalStorage MCP configs."""
    env = os.environ if environ is None else environ
    base = _platform_config_base(home_dir, sys_platform, env)
    paths = [
        base / "Code - Insiders" / "User" / "mcp.json",
        base / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
        base / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json",
    ]
    if sys_platform.startswith("win"):
        paths.append(base / "Zed" / "settings.json")
        paths.append(base / "opencode" / "opencode.json")
        paths.append(base / "opencode" / "opencode.jsonc")
        paths.append(home_dir / ".config" / "opencode" / "opencode.json")
        paths.append(home_dir / ".config" / "opencode" / "opencode.jsonc")
    else:
        # Zed and OpenCode use ~/.config/<app> on both Linux (XDG) and macOS
        xdg_raw = env.get("XDG_CONFIG_HOME", "").strip()
        xdg_base = Path(xdg_raw) if (xdg_raw and sys_platform != "darwin") else home_dir / ".config"
        paths.append(xdg_base / "zed" / "settings.json")
        paths.append(xdg_base / "opencode" / "opencode.json")
        paths.append(xdg_base / "opencode" / "opencode.jsonc")
    return paths


def _resolve_manifest_target_path(
    raw_entry_path: str,
    manifest_file: Path,
    repo_root: Path,
    home_dir: Path,
) -> Path:
    val = raw_entry_path.strip()
    if val == "~":
        return home_dir
    if val.startswith(("~/", "~\\")):
        return (home_dir / val[2:]).resolve()
    p = Path(val)
    if p.is_absolute():
        return p.resolve()
    # Relative to directory containing `.agents` (parent of `.agents/skills.json`), falling back to repo_root
    anchor = manifest_file.parent.parent if manifest_file.parent.name in (
        ".agents", ".agent", "_agents", "_agent", "config"
    ) else manifest_file.parent
    candidate = anchor / val
    if candidate.exists():
        return candidate.resolve()
    return (repo_root / val).resolve()


def _matches_manifest_filter(item_dir: Path, patterns: Sequence[str], base_dir: Optional[Path] = None) -> bool:
    dir_name = item_dir.name
    posix_full = item_dir.as_posix()
    rel_posix = ""
    if base_dir is not None:
        try:
            rel_posix = item_dir.relative_to(base_dir).as_posix()
        except ValueError:
            rel_posix = ""
    for pat in patterns:
        if not isinstance(pat, str) or not pat.strip():
            continue
        clean = pat.strip()
        if "/" not in clean:
            if dir_name == clean:
                return True
        elif clean.startswith("/"):
            if posix_full.endswith(clean):
                return True
        else:
            if (rel_posix and rel_posix == clean) or posix_full.endswith(clean):
                return True
    return False


def resolve_json_manifest_dirs(
    manifest_path: Path,
    repo_root: Path,
    home_dir: Path,
    _visited: Optional[Set[Path]] = None,
) -> List[Path]:
    """Resolve child customization directories declared in skills.json or plugins.json."""
    if not manifest_path.is_file():
        return []
    visited = _visited if _visited is not None else set()
    try:
        resolved_manifest = manifest_path.resolve()
    except OSError:
        return []
    if resolved_manifest in visited:
        return []
    visited.add(resolved_manifest)

    data = _read_json(manifest_path)
    if not isinstance(data, dict):
        return []

    collected: List[Path] = []
    seen_dirs: Set[Path] = set()

    inherits = data.get("inherits")
    if isinstance(inherits, list):
        for inh in inherits:
            if not isinstance(inh, dict) or not isinstance(inh.get("path"), str):
                continue
            inh_file = _resolve_manifest_target_path(
                inh["path"], manifest_path, repo_root, home_dir
            )
            inc = inh.get("include_only") if isinstance(inh.get("include_only"), list) else []
            exc = inh.get("exclude") if isinstance(inh.get("exclude"), list) else []
            for child_dir in resolve_json_manifest_dirs(inh_file, repo_root, home_dir, visited):
                if inc and not _matches_manifest_filter(child_dir, inc):
                    continue
                if exc and _matches_manifest_filter(child_dir, exc):
                    continue
                if child_dir not in seen_dirs:
                    seen_dirs.add(child_dir)
                    collected.append(child_dir)

    entries = data.get("entries")
    if isinstance(entries, list):
        for ent in entries:
            if not isinstance(ent, dict) or not isinstance(ent.get("path"), str):
                continue
            base_dir = _resolve_manifest_target_path(
                ent["path"], manifest_path, repo_root, home_dir
            )
            if not base_dir.is_dir():
                continue
            inc = ent.get("include_only") if isinstance(ent.get("include_only"), list) else []
            exc = ent.get("exclude") if isinstance(ent.get("exclude"), list) else []
            for _, child_dir, is_link in _sorted_subdirs(base_dir):
                if child_dir.name.startswith("."):
                    continue
                try:
                    c_res = child_dir.resolve() if is_link else (base_dir / child_dir.name)
                except OSError:
                    continue
                if inc and not _matches_manifest_filter(c_res, inc, base_dir=base_dir):
                    continue
                if exc and _matches_manifest_filter(c_res, exc, base_dir=base_dir):
                    continue
                if c_res not in seen_dirs:
                    seen_dirs.add(c_res)
                    collected.append(c_res)

    return collected


def project_search_roots(project_dir: Path, home_dir: Optional[Path] = None) -> List[Path]:
    """Return [project_dir, ..., repo_root] when project_dir sits inside a git repository.

    Lets a scan started from `apps/web/` still see the repo root's `.mcp.json` and
    `.agents/skills`. The walk never climbs into (or past) the home directory.
    """
    roots: List[Path] = [project_dir]
    current = project_dir
    while True:
        if (current / ".git").exists():
            return roots
        parent = current.parent
        if parent == current or (home_dir is not None and parent == home_dir):
            break
        current = parent
        roots.append(current)
    return [project_dir]


PROJECT_MCP_JSON_RELS: Tuple[Tuple[str, ...], ...] = (
    (".mcp.json",),
    ("mcp_config.json",),
    ("opencode.json",),
    ("opencode.jsonc",),
    (".cursor", "mcp.json"),
    (".vscode", "mcp.json"),
    (".roo", "mcp.json"),
    (".github", "copilot-mcp.json"),
    (".gemini", "settings.json"),
    (".zed", "settings.json"),
)

PROJECT_SKILL_RELS: Tuple[Tuple[str, ...], ...] = (
    (".agents", "skills"),
    (".agent", "skills"),
    ("_agents", "skills"),
    ("_agent", "skills"),
    (".claude", "skills"),
    (".cursor", "skills"),
    (".codex", "skills"),
    (".gemini", "skills"),
    (".github", "skills"),
    (".opencode", "skills"),
    (".opencode", "skill"),
    (".roo", "skills"),
    (".cline", "skills"),
    (".windsurf", "skills"),
    ("skills",),
)

PROJECT_SKILL_MANIFEST_RELS: Tuple[Tuple[str, ...], ...] = (
    (".agents", "skills.json"),
    (".agent", "skills.json"),
    ("_agents", "skills.json"),
    ("_agent", "skills.json"),
)

PROJECT_PLUGIN_MANIFEST_RELS: Tuple[Tuple[str, ...], ...] = (
    (".agents", "plugins.json"),
    (".agent", "plugins.json"),
    ("_agents", "plugins.json"),
    ("_agent", "plugins.json"),
)


def default_discovery_targets(
    project_dir: Path,
    home_dir: Path,
    sys_platform: str = sys.platform,
    environ: Optional[Mapping[str, str]] = None,
    client: str = "auto",
) -> Dict[str, List[Tuple[Path, str]]]:
    env = os.environ if environ is None else environ
    active_client = detect_active_client(env) if client == "auto" else client
    include_agy_builtins = active_client in ("all", "antigravity", "unknown")

    claude_dir = _resolve_claude_config_dir(home_dir, env)
    assert claude_dir is not None
    codex_dir = _resolve_codex_home_dir(home_dir, env)

    claude_desktop_cfg, vscode_user_mcp = platform_app_config_paths(
        home_dir, sys_platform=sys_platform, environ=env
    )
    roots = project_search_roots(project_dir, home_dir)
    repo_root = roots[-1]

    mcp_json_files: List[Tuple[Path, str]] = [
        (root.joinpath(*rel), "project-mcp") for root in roots for rel in PROJECT_MCP_JSON_RELS
    ]
    if env.get("CLAUDE_CONFIG_DIR", "").strip():
        mcp_json_files.append((claude_dir / ".claude.json", "user-mcp"))
    opencode_cfg_env = env.get("OPENCODE_CONFIG", "").strip()
    if opencode_cfg_env:
        mcp_json_files.append((abs_path(opencode_cfg_env), "user-mcp"))
    mcp_json_files.extend(
        [
            (home_dir / ".claude.json", "user-mcp"),
            (claude_desktop_cfg, "user-mcp"),
            (home_dir / ".cursor" / "mcp.json", "user-mcp"),
            (home_dir / ".codeium" / "windsurf" / "mcp_config.json", "user-mcp"),
            (home_dir / ".copilot" / "mcp-config.json", "user-mcp"),
            (home_dir / ".gemini" / "config" / "mcp_config.json", "user-mcp"),
            (home_dir / ".gemini" / "antigravity" / "mcp_config.json", "user-mcp"),
            (home_dir / ".gemini" / "antigravity-cli" / "mcp_config.json", "user-mcp"),
            (home_dir / ".gemini" / "settings.json", "user-mcp"),
            (vscode_user_mcp, "user-mcp"),
        ]
    )
    mcp_json_files.extend(
        (path, "user-mcp")
        for path in platform_extra_mcp_configs(home_dir, sys_platform=sys_platform, environ=env)
    )

    mcp_toml_files: List[Tuple[Path, str]] = [
        (root / ".codex" / "config.toml", "project-mcp") for root in roots
    ]
    mcp_toml_files.append((codex_dir / "config.toml", "user-mcp"))

    skill_dirs: List[Tuple[Path, str]] = [
        (root.joinpath(*rel), "project-skill") for root in roots for rel in PROJECT_SKILL_RELS
    ]
    # Expand workspace skills.json manifests
    for root in roots:
        for m_rel in PROJECT_SKILL_MANIFEST_RELS:
            m_file = root.joinpath(*m_rel)
            for s_dir in resolve_json_manifest_dirs(m_file, repo_root, home_dir):
                skill_dirs.append((s_dir, "project-skill"))

    xdg_raw = env.get("XDG_CONFIG_HOME", "").strip()
    opencode_cfg_base = (
        Path(xdg_raw)
        if (xdg_raw and not sys_platform.startswith("win") and sys_platform != "darwin")
        else (home_dir / ".config")
    )
    skill_dirs.extend(
        [
            (home_dir / ".agents" / "skills", "user-skill"),
            (claude_dir / "skills", "user-skill"),
            (home_dir / ".cursor" / "skills", "user-skill"),
            (codex_dir / "skills", "user-skill"),
            (home_dir / ".copilot" / "skills", "user-skill"),
            (home_dir / ".gemini" / "skills", "user-skill"),
            (home_dir / ".gemini" / "config" / "skills", "user-skill"),
            (opencode_cfg_base / "opencode" / "skills", "user-skill"),
            (opencode_cfg_base / "opencode" / "skill", "user-skill"),
            (home_dir / ".roo" / "skills", "user-skill"),
            (home_dir / ".cline" / "skills", "user-skill"),
            (home_dir / ".windsurf" / "skills", "user-skill"),
        ]
    )
    # Expand global ~/.gemini/config/skills.json
    for s_dir in resolve_json_manifest_dirs(
        home_dir / ".gemini" / "config" / "skills.json", repo_root, home_dir
    ):
        skill_dirs.append((s_dir, "user-skill"))

    if include_agy_builtins:
        skill_dirs.append(
            (home_dir / ".gemini" / "antigravity-cli" / "builtin" / "skills", "builtin-skill")
        )

    plugin_roots: List[Tuple[Path, str]] = [
        (root / ".agents" / "plugins", "project-skill") for root in roots
    ]
    for root in roots:
        for pm_rel in PROJECT_PLUGIN_MANIFEST_RELS:
            pm_file = root.joinpath(*pm_rel)
            for p_dir in resolve_json_manifest_dirs(pm_file, repo_root, home_dir):
                plugin_roots.append((p_dir, "project-skill"))
    plugin_roots.extend(
        [
            (claude_dir / "plugins", "user-plugin-skill"),
            (home_dir / ".gemini" / "config" / "plugins", "user-plugin-skill"),
        ]
    )
    for p_dir in resolve_json_manifest_dirs(
        home_dir / ".gemini" / "config" / "plugins.json", repo_root, home_dir
    ):
        plugin_roots.append((p_dir, "user-plugin-skill"))

    mcp_schema_dirs: List[Tuple[Path, str]] = [
        (home_dir / ".gemini" / "antigravity-cli" / "mcp", "active-mcp"),
        (home_dir / ".gemini" / "antigravity" / "mcp", "active-mcp"),
    ]

    return {
        "mcp_json": mcp_json_files,
        "mcp_toml": mcp_toml_files,
        "skills": skill_dirs,
        "plugins": plugin_roots,
        "mcp_schemas": mcp_schema_dirs,
    }


def _collect_custom_json(target: Path, project_dir: Optional[Path]) -> List[Dict[str, Any]]:
    """Parse a custom .json path once and route it as tools.json or as an MCP config."""
    is_registry_name = target.name == "tools.json"
    try:
        raw = target.read_text(encoding="utf-8-sig", errors="ignore")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        if is_registry_name:
            raise RegistryCorruptError(f"Corrupt custom registry at '{target}': {exc}") from exc
        data = _read_json(target)
        if data is None:
            return []
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        reg_items = load_registered_tools(target, data=data)
        for item in reg_items:
            item["source"] = "custom-path"
        return reg_items
    return extract_mcp_entries_from_data(data, target, "custom-mcp", project_dir=project_dir)


def collect_custom_paths(
    extra_paths: Sequence[str],
    project_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    env_raw = os.environ.get("AGENT_REGISTRY_PATHS", "").strip()
    raw_list: List[str] = []
    if env_raw:
        raw_list.extend(p for p in env_raw.split(os.pathsep) if p.strip())
    raw_list.extend(p for p in extra_paths if p.strip())

    discovered: List[Dict[str, Any]] = []
    for raw in raw_list:
        target = Path(os.path.expanduser(raw.strip()))
        if target.is_file():
            suffix = target.suffix.lower()
            if suffix == ".toml":
                discovered.extend(extract_mcp_entries_from_toml(target, "custom-mcp"))
            elif suffix == ".json":
                discovered.extend(_collect_custom_json(target, project_dir))
        elif target.is_dir():
            discovered.extend(
                discover_plugin_ecosystem(
                    target,
                    skill_label="custom-skill",
                    mcp_label="custom-mcp",
                    max_depth=5,
                    project_dir=project_dir,
                )
            )
            tools_json = target / "tools.json"
            if tools_json.is_file():
                discovered.extend(load_registered_tools(tools_json))
            codex_toml = target / "config.toml"
            if codex_toml.is_file():
                discovered.extend(extract_mcp_entries_from_toml(codex_toml, "custom-mcp"))
    return discovered


SOURCE_PRIORITY: Dict[str, int] = {
    "registry": 0,
    "registry-dir": 1,
    "project-mcp": 2,
    "project-skill": 2,
    "custom-path": 3,
    "custom-mcp": 3,
    "custom-skill": 3,
    "active-mcp": 4,
    "user-mcp": 5,
    "user-skill": 5,
    "plugin-mcp": 6,
    "user-plugin-skill": 6,
    "builtin-skill": 7,
}


def _entry_dedupe_rank(entry: Mapping[str, Any]) -> Tuple[int, int]:
    """Rank entries for deduplication: live paths beat broken (`exists: False`) paths first."""
    missing_penalty = 1 if entry.get("exists") is False else 0
    source_rank = SOURCE_PRIORITY.get(str(entry.get("source", "")), 9)
    return (missing_penalty, source_rank)


def deduplicate_tools(
    entries: Iterable[Dict[str, Any]],
    include_self: bool = False,
) -> List[Dict[str, Any]]:
    """Merge duplicate discoveries, preferring live paths and explicit registry/project entries.

    Identity is separator-insensitive, so `yt-transcript` and `yt_transcript` merge.
    An entry with `exists: False` loses priority to any live discovery of the same tool.
    """
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for item in entries:
        name = item.get("name", "").strip()
        kind = item.get("kind", "script").strip().lower()
        if not name:
            continue
        name_key = dedupe_key(name)
        if not include_self and name_key == "reuse-guard" and kind == "skill":
            continue
        key = (kind, name_key)
        if key not in merged:
            merged[key] = dict(item)
        else:
            existing = merged[key]
            existing_rank = _entry_dedupe_rank(existing)
            incoming_rank = _entry_dedupe_rank(item)
            combined_tags = sorted(
                (set(existing.get("tags", [])) | set(item.get("tags", [])))
                - MCP_NOISE_TOKENS
            )
            if incoming_rank < existing_rank:
                replacement = dict(item)
                replacement["tags"] = combined_tags
                merged[key] = replacement
            else:
                existing["tags"] = combined_tags
                if (
                    len(item.get("summary", "")) > len(existing.get("summary", ""))
                    and existing_rank[1] > 2
                    and incoming_rank[0] <= existing_rank[0]
                ):
                    existing["summary"] = item["summary"]
    return list(merged.values())


class PreparedToken:
    """Query token with its stem, synonym expansion, and a reusable fuzzy matcher."""

    __slots__ = ("token", "stem", "synonyms", "synonym_stems", "matcher")

    def __init__(self, token: str) -> None:
        self.token = token
        self.stem = stem_token(token)
        self.synonyms = expand_token(token)
        self.synonym_stems = {stem_token(s) for s in self.synonyms}
        self.matcher: Optional[difflib.SequenceMatcher] = None
        if len(token) >= 5:
            # seq2 is the side difflib caches; set it once per query token
            self.matcher = difflib.SequenceMatcher(None, autojunk=False)
            self.matcher.set_seq2(token)


_QUERY_NOISE_STEMS: Set[str] = {stem_token(t) for t in QUERY_NOISE_TOKENS}


def filter_query_noise(tokens: Sequence[str]) -> List[str]:
    """Drop generic category noise tokens (like `mcp`, `cli`, `skill`) when domain tokens remain."""
    if len(tokens) <= 1:
        return list(tokens)
    specific = [
        t for t in tokens if t not in QUERY_NOISE_TOKENS and stem_token(t) not in _QUERY_NOISE_STEMS
    ]
    return specific if specific else list(tokens)


def prepare_query(query_tokens: Sequence[str]) -> List[PreparedToken]:
    return [PreparedToken(tok) for tok in filter_query_noise(query_tokens)]


FUZZY_MIN_RATIO = 0.80


def _fuzzy_ratio(prepared: PreparedToken, candidate: str) -> float:
    """difflib ratio with O(1) length pruning and quick upper bounds before the O(n*m) pass."""
    matcher = prepared.matcher
    q_len, c_len = len(prepared.token), len(candidate)
    if matcher is None or c_len < 5 or prepared.token[0] != candidate[0]:
        return 0.0
    # ratio = 2*M/(L1+L2) and M <= min(L1, L2)
    if 2.0 * min(q_len, c_len) / (q_len + c_len) < FUZZY_MIN_RATIO:
        return 0.0
    matcher.set_seq1(candidate)
    if matcher.quick_ratio() < FUZZY_MIN_RATIO:
        return 0.0
    return matcher.ratio()


def _aggregate_scores(per_token_scores: Sequence[float]) -> float:
    """Mean score; long (4+ token) queries weight their best-matching terms more heavily."""
    count = len(per_token_scores)
    mean = sum(per_token_scores) / count
    if count < 4:
        return mean
    ranked = sorted(per_token_scores, reverse=True)
    head_size = max(2, (count + 1) // 2)
    head_mean = sum(ranked[:head_size]) / head_size
    return 0.6 * head_mean + 0.4 * mean


def score_tool(
    query_tokens: Sequence[str],
    tool: Dict[str, Any],
    prepared: Optional[Sequence[PreparedToken]] = None,
) -> float:
    """Compute lexical retrieval score (0.0-1.0) for candidate ranking."""
    if not query_tokens:
        return 0.0
    prepared_tokens = list(prepared) if prepared is not None else prepare_query(query_tokens)
    if not prepared_tokens:
        return 0.0

    name_tokens = set(tokenize(tool.get("name", "")))
    tag_tokens: Set[str] = set()
    for tag in tool.get("tags", []):
        tag_tokens.update(tokenize(tag))
    tag_tokens -= MCP_NOISE_TOKENS
    summary_tokens = set(tokenize(tool.get("summary", ""))) - MCP_NOISE_TOKENS

    name_stems = {stem_token(t) for t in name_tokens}
    tag_stems = {stem_token(t) for t in tag_tokens}
    summary_stems = {stem_token(t) for t in summary_tokens}
    strong_tokens = name_tokens | tag_tokens
    all_tool_tokens = strong_tokens | summary_tokens

    if not all_tool_tokens:
        return 0.0

    per_token_scores: List[float] = []
    matched_count = 0

    for pq in prepared_tokens:
        q_tok, q_stem = pq.token, pq.stem
        synonyms, synonym_stems = pq.synonyms, pq.synonym_stems

        best = 0.0
        # 1. Exact or stemmed match
        if q_tok in name_tokens or q_stem in name_stems:
            best = 1.0
        elif q_tok in tag_tokens or q_stem in tag_stems:
            best = 0.92
        elif q_tok in summary_tokens or q_stem in summary_stems:
            best = 0.74
        # 2. High-precision concept / bilingual synonym match
        elif (synonyms & name_tokens) or (synonym_stems & name_stems):
            best = 0.90
        elif (synonyms & tag_tokens) or (synonym_stems & tag_stems):
            best = 0.85
        elif (synonyms & summary_tokens) or (synonym_stems & summary_stems):
            best = 0.68
        elif len(q_tok) >= 5:
            # 3. Prefix/substring (>= 5 chars) or strict difflib typo tolerance
            for candidate in all_tool_tokens:
                if len(candidate) < 5:
                    continue
                if candidate.startswith(q_tok) or q_tok.startswith(candidate):
                    best = max(best, 0.78 if candidate in strong_tokens else 0.58)
                    continue
                ratio = _fuzzy_ratio(pq, candidate)
                if ratio >= FUZZY_MIN_RATIO:
                    weight = 0.76 if candidate in strong_tokens else 0.56
                    best = max(best, round(ratio * weight, 3))

        if best >= 0.55:
            matched_count += 1
        per_token_scores.append(best)

    avg_score = _aggregate_scores(per_token_scores)
    if len(prepared_tokens) == 1:
        # Preserve exact/synonym hits in name or tags (>= 0.85); damp summary-only/fuzzy single-word hits
        single = avg_score if avg_score >= 0.85 else (avg_score * 0.80)
        return round(min(1.0, single), 3)

    coverage = matched_count / len(prepared_tokens)
    final_score = (avg_score * 0.75) + (coverage * 0.25)
    return round(min(1.0, final_score), 3)


def format_table(
    matches: Sequence[Dict[str, Any]],
    scanned: int,
    query: str,
    warnings: Optional[Sequence[str]] = None,
) -> str:
    lines: List[str] = []
    if warnings:
        for warn in warnings:
            lines.append(f"WARNING: {warn}")
    if not matches:
        lines.append(
            f"No local matches for '{query}' (scanned {scanned} local tools/skills/MCPs)."
        )
        return "\n".join(lines)
    lines.extend(
        [
            f"Local candidates for '{query}' (top {len(matches)} of {scanned} scanned — lexical score, verify functional fit):",
            f"{'SCORE':<6} {'KIND':<7} {'NAME':<26} {'SOURCE':<15} SUMMARY",
            "-" * 90,
        ]
    )
    for item in matches:
        summary = item.get("summary", "")
        if len(summary) > 48:
            summary = summary[:45] + "..."
        missing_tag = " [MISSING PATH]" if item.get("exists") is False else ""
        lines.append(
            f"{item['score']:<6.2f} {item['kind']:<7} {item['name'][:25]:<26} "
            f"{item['source'][:14]:<15} {summary}{missing_tag}"
        )
        lines.append(f"       path: {item['path']}")
        if item.get("usage"):
            lines.append(f"       usage: {item['usage']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan local agent registry, installed skills, and MCP configs before building new tools."
    )
    parser.add_argument(
        "--query",
        "-q",
        default="",
        help="Capability, concept, or keywords to search (supports EN/ES synonyms & typo tolerance)",
    )
    parser.add_argument(
        "--kind",
        choices=VALID_KINDS,
        help="Filter results by tool kind",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum results to return (default: 5 for --query, unlimited for --list-all)",
    )
    parser.add_argument(
        "--min-score",
        type=float,
        default=0.35,
        help="Minimum lexical retrieval threshold between 0.0 and 1.0 (default: 0.35)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: compact json)",
    )
    parser.add_argument(
        "--list-all",
        action="store_true",
        help="List discovered local tools even when --query is omitted",
    )
    parser.add_argument(
        "--project-dir",
        default=os.getcwd(),
        help="Project directory to inspect for workspace .mcp.json and skills (default: CWD)",
    )
    parser.add_argument(
        "--registry",
        help="Override path to persistent tools.json",
    )
    parser.add_argument(
        "--extra-path",
        action="append",
        default=[],
        help="Additional directory or config file to scan (repeatable)",
    )
    parser.add_argument(
        "--no-default-paths",
        action="store_true",
        help="Scan only --registry and --extra-path / AGENT_REGISTRY_PATHS (useful for isolated tests)",
    )
    parser.add_argument(
        "--allow-corrupt-registry",
        action="store_true",
        help="Continue scanning other local paths with a warning instead of exiting non-zero if tools.json is corrupt",
    )
    parser.add_argument(
        "--include-self",
        action="store_true",
        help="Include reuse-guard itself in skill discovery results",
    )
    parser.add_argument(
        "--client",
        choices=VALID_CLIENTS,
        default="auto",
        help="Active coding agent client for scoping proprietary built-in skills (default: auto)",
    )
    return parser


def _registry_error_exit(exc: RegistryCorruptError, output_format: str) -> int:
    """Report a corrupt registry consistently (stdout payload + stderr) and return exit code 2."""
    if output_format == "table":
        print(f"ERROR: {exc}", file=sys.stdout)
    else:
        err_payload = {
            "status": "error",
            "registry_error": str(exc),
            "hint": "Fix or restore tools.json (or pass --allow-corrupt-registry to scan other sources anyway).",
            "matches": [],
        }
        print(json.dumps(err_payload, ensure_ascii=False))
    print(f"ERROR: {exc}", file=sys.stderr)
    return 2


def reconcile_mcp_schema_entries(
    schema_entries: Sequence[Dict[str, Any]],
    configured_entries: Sequence[Dict[str, Any]],
    known_plugin_names: Set[str],
) -> List[Dict[str, Any]]:
    """Filter stale plugin MCP schema caches and normalize `<plugin>_<server>` names for merging.

    Antigravity caches MCP tool schemas under `mcp/<plugin>_<server>/` and retains those folders
    even after a plugin removes or disables servers from `mcp_config.json`. When `<plugin>` is a
    known installed plugin directory, we keep `<plugin>_<server>` ONLY if `<server>` is currently
    configured in that plugin, and normalize its name to `<server>` so it merges cleanly with the
    plugin's MCP config entry instead of duplicating it.
    """
    if not schema_entries or not known_plugin_names:
        return list(schema_entries)

    active_by_plugin: Dict[str, Dict[str, str]] = {p: {} for p in known_plugin_names}
    for entry in configured_entries:
        if entry.get("kind") != "mcp":
            continue
        plug = entry.get("plugin_name")
        srv_name = str(entry.get("name", "")).strip()
        if isinstance(plug, str) and plug in active_by_plugin and srv_name:
            active_by_plugin[plug][dedupe_key(srv_name)] = srv_name

    # Match longest plugin names first so `foo-bar` wins over `foo`
    ordered_plugins = sorted(known_plugin_names, key=len, reverse=True)
    reconciled: List[Dict[str, Any]] = []

    for item in schema_entries:
        raw_name = str(item.get("name", "")).strip()
        matched_plugin: Optional[str] = None
        remainder = ""
        for plug in ordered_plugins:
            prefix = plug + "_"
            if raw_name.startswith(prefix) and len(raw_name) > len(prefix):
                matched_plugin = plug
                remainder = raw_name[len(prefix):]
                break

        if matched_plugin is None:
            reconciled.append(item)
            continue

        canonical = active_by_plugin.get(matched_plugin, {}).get(dedupe_key(remainder))
        if not canonical:
            # Stale cached schema from a server no longer enabled in this plugin
            continue
        normalized = dict(item)
        normalized["name"] = canonical
        reconciled.append(normalized)

    return reconciled


def scan_default_targets(
    project_dir: Path,
    home_dir: Path,
    client: str = "auto",
) -> List[Dict[str, Any]]:
    """Run every default discovery target once (deduplicated by resolved path)."""
    targets = default_discovery_targets(project_dir, home_dir, client=client)
    known_plugin_names: Set[str] = set()
    handlers: Dict[str, Callable[[Path, str], List[Dict[str, Any]]]] = {
        "mcp_json": lambda path, label: extract_mcp_entries_from_file(
            path, label, project_dir=project_dir
        ),
        "mcp_toml": extract_mcp_entries_from_toml,
        "skills": discover_skills_in_dir,
        "plugins": lambda path, label: discover_plugin_ecosystem(
            path,
            skill_label=label,
            mcp_label="plugin-mcp",
            home_dir=home_dir,
            project_dir=project_dir,
            known_plugin_names=known_plugin_names,
        ),
    }
    entries: List[Dict[str, Any]] = []
    seen_paths: Set[Path] = set()
    for group in ("mcp_json", "mcp_toml", "skills", "plugins"):
        handler = handlers[group]
        for target_path, label in targets[group]:
            if not target_path.exists():
                continue
            resolved = target_path.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            entries.extend(handler(target_path, label))

    disabled_all, disabled_mcpjson = _load_claude_disabled_mcps(home_dir, project_dir)
    if disabled_all or disabled_mcpjson:
        entries = [
            e
            for e in entries
            if not _is_entry_disabled_by_claude_lists(e, disabled_all, disabled_mcpjson)
        ]

    schema_entries: List[Dict[str, Any]] = []
    for target_path, label in targets["mcp_schemas"]:
        if not target_path.exists():
            continue
        resolved = target_path.resolve()
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)
        schema_entries.extend(discover_mcp_schema_dirs(target_path, label))

    entries.extend(reconcile_mcp_schema_entries(schema_entries, entries, known_plugin_names))
    return entries


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.query.strip() and not args.list_all:
        parser.error("Provide --query '<keywords>' or pass --list-all.")

    registry_file = resolve_registry_file(args.registry)
    project_dir = abs_path(args.project_dir)
    raw_entries: List[Dict[str, Any]] = []
    warnings: List[str] = []

    try:
        raw_entries.extend(
            load_registered_tools(
                registry_file, project_dir=project_dir, home_dir=Path.home()
            )
        )
    except RegistryCorruptError as exc:
        if not args.allow_corrupt_registry:
            return _registry_error_exit(exc, args.format)
        warnings.append(str(exc))

    if not args.no_default_paths:
        raw_entries.extend(scan_default_targets(project_dir, Path.home(), client=args.client))

    try:
        raw_entries.extend(collect_custom_paths(args.extra_path, project_dir=project_dir))
    except RegistryCorruptError as exc:
        if not args.allow_corrupt_registry:
            return _registry_error_exit(exc, args.format)
        warnings.append(str(exc))

    query_lower = args.query.strip().lower()
    include_self = args.include_self or ("reuse-guard" in query_lower)
    catalog = deduplicate_tools(raw_entries, include_self=include_self)
    for item in catalog:
        if item.get("source") == "registry" and item.get("exists") is False:
            warnings.append(
                f"Registered tool '{item['name']}' points to missing path '{item['path']}' "
                "(run register_tool.py --doctor or --prune)."
            )

    if args.kind:
        catalog = [item for item in catalog if item.get("kind") == args.kind]

    has_raw_query = bool(args.query.strip())
    query_tokens = tokenize(args.query, drop_stopwords=True) if has_raw_query else []
    scored: List[Dict[str, Any]] = []

    if has_raw_query and not query_tokens:
        warnings.append(
            f"Query '{args.query}' produced no usable search tokens (need 2+ ASCII alphanumeric characters); "
            "returning no matches instead of listing everything."
        )
    else:
        prepared = prepare_query(query_tokens)
        for item in catalog:
            score = score_tool(query_tokens, item, prepared=prepared) if query_tokens else 1.0
            if query_tokens and score < args.min_score:
                continue
            compact_entry: Dict[str, Any] = {
                "name": item["name"],
                "kind": item["kind"],
                "score": score,
                "source": item["source"],
                "path": item["path"],
                "summary": item["summary"][:140],
            }
            if item.get("tags"):
                compact_entry["tags"] = item["tags"][:8]
            if item.get("usage"):
                compact_entry["usage"] = str(item["usage"])[:160]
            if item.get("origin"):
                compact_entry["origin"] = item["origin"]
            if item.get("use_count"):
                compact_entry["use_count"] = item["use_count"]
            if item.get("exists") is False:
                compact_entry["exists"] = False
            scored.append(compact_entry)

    scored.sort(
        key=lambda x: (
            -x["score"],
            1 if x.get("exists") is False else 0,
            0 if x["source"] in ("registry", "project-mcp", "project-skill") else 1,
            -int(x.get("use_count", 0) or 0),
            x["name"].lower(),
        )
    )
    if args.limit is not None:
        limit = max(1, args.limit)
    elif args.list_all:
        limit = max(1, len(scored))
    else:
        limit = 5
    top_matches = scored[:limit]

    if args.format == "table":
        print(format_table(top_matches, len(catalog), args.query or "*", warnings=warnings))
    else:
        payload: Dict[str, Any] = {
            "query": args.query,
            "scanned": len(catalog),
            "matches": top_matches,
        }
        if warnings:
            payload["warnings"] = warnings
        print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
