"""MCP config extraction (JSON/JSONC and TOML) for cross-platform local discovery.

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from _common import abs_path
from _sanitize import sanitize_mcp_command, sanitize_mcp_url
from _scoring import MCP_NOISE_TOKENS, tokenize

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]

ReadJsonFn = Callable[[Path], Any]
ProjectSearchRootsFn = Callable[[Path, Optional[Path]], List[Path]]

_TOML_SECTION_RE = re.compile(
    r"^\[\s*(?:mcp_servers|mcpServers)\.([A-Za-z0-9_-]+|\"[^\"]+\"|'[^']+')\s*\]$"
)
_TOML_OTHER_SECTION_RE = re.compile(r"^\[.*\]$")
_TOML_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'')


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
    *,
    read_json_fn: ReadJsonFn,
    project_search_roots_fn: ProjectSearchRootsFn,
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
            data = read_json_fn(claude_json)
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
        for root in project_search_roots_fn(project_dir, home_dir):
            settings_candidates.append(root / ".claude" / "settings.json")
            settings_candidates.append(root / ".claude" / "settings.local.json")

    for cfg_file in settings_candidates:
        if not cfg_file.is_file():
            continue
        sdata = read_json_fn(cfg_file)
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
    *,
    read_json_fn: ReadJsonFn,
) -> List[Dict[str, Any]]:
    """Extract MCP server metadata safely without leaking secrets or cross-project servers."""
    if not config_path.is_file():
        return []
    return extract_mcp_entries_from_data(
        read_json_fn(config_path),
        config_path,
        source_label,
        project_dir=project_dir,
        plugin_name=plugin_name,
    )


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
