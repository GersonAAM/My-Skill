"""Cross-platform read-only discovery for local registries, MCP configs, skills, and plugins.

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from _common import (
    SECRET_PREFIX_RE,
    VALID_ORIGINS,
    RegistryCorruptError,
    abs_path,
    dedupe_key,
    expand_portable_path,
    find_secret_like,
    is_external_ref,
    read_registry_document,
    resolve_registry_path,
    validate_registry_data,
)
from _sanitize import sanitize_mcp_command, sanitize_mcp_url
from _scoring import MCP_NOISE_TOKENS, tokenize

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]

SKILL_HEAD_CHARS = 16384
README_HEAD_CHARS = 4096
MANIFEST_HEAD_CHARS = 4096
MAX_SCHEMA_TOOL_FILES = 256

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

_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
_BLOCK_SCALAR_MARKERS = (">", ">-", "|", "|-", ">+", "|+")

_MCP_CONFIG_DOC_KEYS = (
    "mcpServers",
    "servers",
    "context_servers",
    "mcp",
    "projects",
    "disabledMcpServers",
    "disabledMcpjsonServers",
)

_SCAN_LOCAL_NAMESPACES: List[Dict[str, Any]] = []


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
    """Lightweight zero-dependency YAML frontmatter parser for SKILL.md files."""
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
    mode = ""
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


def _call_read_json(path: Path) -> Any:
    for ns in _SCAN_LOCAL_NAMESPACES:
        fn = ns.get("_read_json")
        if fn is not None and fn is not _read_json:
            return fn(path)
    return _read_json(path)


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
        doc = _call_read_json(config_file)
        if not isinstance(doc, dict):
            return True
        if not any(k in doc for k in _MCP_CONFIG_DOC_KEYS):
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
    """Load persistent tools.json (raising RegistryCorruptError if invalid) + tools/* dirs."""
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
            data = _call_read_json(claude_json)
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
        sdata = _call_read_json(cfg_file)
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
        _call_read_json(config_path),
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
    """If `directory` is a plugin root with plugin.json, return its declared skill dirs."""
    for manifest_rel in PLUGIN_MANIFEST_RELS:
        manifest = directory / manifest_rel
        if preloaded is not None and manifest in preloaded:
            data = preloaded[manifest]
        elif manifest.is_file():
            data = _call_read_json(manifest)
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
        data = _call_read_json(cfg_file)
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
        data = _call_read_json(cfg_file)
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

        parsed_manifests: Dict[Path, Any] = {}
        is_plugin_manifest_root = False
        manifest_disabled = False
        for manifest_rel in PLUGIN_MANIFEST_RELS:
            manifest = plug_dir / manifest_rel
            if not manifest.is_file():
                continue
            is_plugin_manifest_root = True
            m_data = _call_read_json(manifest)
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

        skill_file = plug_dir / "SKILL.md"
        if skill_file.is_file():
            results.append(_read_skill_entry(skill_file, skill_label))
            return

        declared_skill_dirs = _plugin_declared_skill_dirs(plug_dir, preloaded=parsed_manifests)
        if declared_skill_dirs is not None:
            for s_dir in declared_skill_dirs:
                if s_dir.is_dir():
                    results.extend(discover_skills_in_dir(s_dir, skill_label, max_depth=3))
            return

        for name, child, is_link in _sorted_subdirs(plug_dir):
            if name.startswith(".") or name == "marketplaces":
                continue
            if name in SKIP_DIRS and not (child / "SKILL.md").is_file():
                continue
            try:
                child_resolved = child.resolve() if is_link else resolved / name
            except OSError:
                continue
            scan_plugin_root(child, depth + 1, child_resolved, active_owner)

    installed_manifest = plugins_root / "installed_plugins.json"
    if installed_manifest.is_file():
        enabled_flags = _load_claude_enabled_plugins(home_dir, project_dir)
        resolved_cwd = project_dir.resolve() if project_dir is not None else None
        inst_data = _call_read_json(installed_manifest)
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

    data = _call_read_json(manifest_path)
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
    """Return [project_dir, ..., repo_root] when project_dir sits inside a git repository."""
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
        data = _call_read_json(target)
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
    """Merge duplicate discoveries, preferring live paths and explicit registry/project entries."""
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


def reconcile_mcp_schema_entries(
    schema_entries: Sequence[Dict[str, Any]],
    configured_entries: Sequence[Dict[str, Any]],
    known_plugin_names: Set[str],
) -> List[Dict[str, Any]]:
    """Filter stale plugin MCP schema caches and normalize `<plugin>_<server>` names for merging."""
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
