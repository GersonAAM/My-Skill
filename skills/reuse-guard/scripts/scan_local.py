#!/usr/bin/env python3
"""Read-only local scanner for installed skills, MCP servers, and registered tools.

Zero external dependencies (Python 3.8+ standard library only).
Features:
- Scans ~/.agent-registry/tools.json (failing loudly if corrupt) and ~/.agent-registry/tools/*
- Auto-discovers read-only MCP configs across Linux, macOS, and Windows (.mcp.json,
  ~/.claude.json scoped to current project, Claude Code plugins, Claude Desktop,
  Cursor, VS Code, Windsurf, Codex config.toml, and Antigravity/Gemini MCP dirs)
  with strict allowlist sanitization so secrets in env, args, or URLs never leak.
- Auto-discovers SKILL.md files across project, user, and plugin directories.
- Supports AGENT_REGISTRY_PATHS env var for custom search folders/files.
- Accent-insensitive, high-precision EN/ES synonym & fuzzy matching.
- Compact LLM-friendly JSON or table output (top 5 matches by default).
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
import unicodedata
from urllib.parse import urlsplit

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]


class RegistryCorruptError(RuntimeError):
    """Raised when ~/.agent-registry/tools.json exists but is unreadable or invalid."""


# High-precision bilingual & technical synonym clusters (true translations and
# canonical abbreviations only — avoids broad terms like "media", "web", or "model").
CONCEPT_CLUSTERS: Tuple[Set[str], ...] = (
    {"youtube", "yt"},
    {
        "transcript",
        "transcription",
        "transcripcion",
        "transcribir",
        "subtitle",
        "subtitulo",
        "caption",
        "srt",
        "vtt",
    },
    {"database", "db", "bbdd"},
    {"postgres", "postgresql", "psql"},
    {"browser", "navegador"},
    {"scrape", "scraping", "scraper", "webscraping"},
    {"email", "mail", "correo"},
    {"notification", "notificacion"},
    {"document", "documento"},
    {"image", "imagen"},
    {"repository", "repositorio", "repo"},
    {"auth", "authentication", "autenticacion"},
    {"container", "contenedor"},
    {"kubernetes", "k8s"},
    {"deploy", "deployment", "despliegue"},
    {"test", "testing", "prueba"},
    {"calendar", "calendario"},
    {"spreadsheet", "planilla", "excel"},
    {"voice", "voz", "speech"},
    {"notebook", "jupyter", "ipynb"},
)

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

MCP_NOISE_TOKENS: Set[str] = {
    "active",
    "bash",
    "bun",
    "bunx",
    "cjs",
    "cli",
    "client",
    "configured",
    "deno",
    "endpoint",
    "js",
    "mcp",
    "mjs",
    "modelcontextprotocol",
    "node",
    "npx",
    "pipx",
    "plugin",
    "pnpx",
    "py",
    "python",
    "python3",
    "remote",
    "server",
    "servers",
    "sh",
    "ts",
    "uvx",
    "via",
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
    "https",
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
    "plus",
    "postgres",
    "prometheus",
    "redis",
    "serverless",
    "status",
    "tts",
    "vitejs",
    "windows",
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

PACKAGE_LAUNCHERS: Set[str] = {"npx", "pnpx", "bunx", "uvx", "pipx"}
SCRIPT_RUNTIMES: Set[str] = {
    "node",
    "python",
    "python3",
    "python.exe",
    "deno",
    "bun",
    "bash",
    "sh",
    "ruby",
}
LAUNCHER_FLAGS_WITH_VALUE: Set[str] = {"--from", "-p", "--package", "--python"}
SAFE_PACKAGE_RE = re.compile(r"^(?:@[a-z0-9_.-]+/)?[a-z][a-z0-9_.-]{1,55}$")
SAFE_PY_MODULE_RE = re.compile(r"^[a-z_][a-z0-9_.]{1,55}$")
SAFE_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".rb")
SECRET_PREFIX_RE = re.compile(
    r"^(?:sk-|pk-|rk-|ghp_|gho_|ghu_|ghs_|github_pat_|xox[abprs]-|aiza|akia|asia|eyj|tok_|sec_|bearer\b)",
    re.IGNORECASE,
)


def fold_accents(text: str) -> str:
    normalized = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def stem_token(token: str) -> str:
    """Coherent lightweight stemmer for English & Spanish technical plurals."""
    if len(token) <= 3 or token in STEM_EXCEPTIONS:
        return token
    if token.endswith(("ss", "us", "is")):
        return token
    if len(token) > 5 and token.endswith("ciones"):
        return token[:-6] + "cion"
    if len(token) > 4 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 5 and token.endswith(("ches", "shes", "sses")):
        return token[:-2]
    if len(token) > 4 and token.endswith(("xes", "zes")):
        return token[:-2]
    if len(token) > 5 and token.endswith(("ores", "ales", "ones")):
        return token[:-2]
    if len(token) > 5 and token.endswith("ing"):
        return token[:-3]
    if token.endswith("s"):
        return token[:-1]
    return token


SYNONYM_MAP: Dict[str, Set[str]] = {}
for _cluster in CONCEPT_CLUSTERS:
    _stemmed_cluster = {stem_token(t) for t in _cluster} | set(_cluster)
    for _term in list(_stemmed_cluster):
        SYNONYM_MAP.setdefault(_term, set()).update(_stemmed_cluster)


def tokenize(text: str, drop_stopwords: bool = False) -> List[str]:
    if not text:
        return []
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    folded = fold_accents(spaced.lower())
    folded = re.sub(r"\bbases?\s+de\s+datos\b", "database", folded)
    folded = re.sub(r"\bhojas?\s+de\s+calculo\b", "spreadsheet", folded)
    raw_tokens = re.findall(r"[a-z0-9]{2,}", folded)
    if drop_stopwords:
        filtered = [t for t in raw_tokens if t not in STOPWORDS]
        return filtered if filtered else raw_tokens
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
    if explicit_registry:
        return Path(os.path.abspath(os.path.expanduser(explicit_registry))).resolve()
    env_file = os.environ.get("AGENT_REGISTRY_FILE", "").strip()
    if env_file:
        return Path(os.path.abspath(os.path.expanduser(env_file))).resolve()
    env_home = os.environ.get("AGENT_REGISTRY_HOME", "").strip()
    base = (
        Path(os.path.abspath(os.path.expanduser(env_home)))
        if env_home
        else Path.home() / ".agent-registry"
    )
    return Path(os.path.abspath(str(base / "tools.json"))).resolve()


def parse_frontmatter(markdown_text: str) -> Dict[str, str]:
    """Lightweight zero-dependency YAML frontmatter parser for SKILL.md files."""
    lines = markdown_text.splitlines()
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
    multiline_parts: List[str] = []

    def flush() -> None:
        nonlocal current_key, multiline_parts
        if current_key and multiline_parts:
            result[current_key] = " ".join(multiline_parts).strip()
        current_key = None
        multiline_parts = []

    for line in lines[1:end_idx]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith((" ", "\t")) and current_key:
            multiline_parts.append(line.strip())
            continue

        match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if match:
            flush()
            key = match.group(1).strip().lower()
            val = match.group(2).strip()
            if val in (">", ">-", "|", "|-", ">+", "|+"):
                current_key = key
            else:
                if (val.startswith('"') and val.endswith('"')) or (
                    val.startswith("'") and val.endswith("'")
                ):
                    val = val[1:-1]
                result[key] = val
                current_key = key
                multiline_parts = [val] if val else []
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
        try:
            snippet = manifest.read_text(encoding="utf-8", errors="ignore")[:4096].lower()
        except OSError:
            continue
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


def load_registered_tools(registry_file: Path) -> List[Dict[str, Any]]:
    """Load persistent tools.json (raising RegistryCorruptError if invalid) + tools/* dirs."""
    items: List[Dict[str, Any]] = []
    if registry_file.exists():
        if not registry_file.is_file():
            raise RegistryCorruptError(
                f"Registry path '{registry_file}' exists but is not a regular file."
            )
        try:
            raw = registry_file.read_text(encoding="utf-8")
            if not raw.strip():
                raise RegistryCorruptError(f"Registry file '{registry_file}' is empty.")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise RegistryCorruptError(
                f"Corrupt or unreadable registry at '{registry_file}': {exc}"
            ) from exc

        if not isinstance(data, dict) or not isinstance(data.get("tools"), list):
            raise RegistryCorruptError(
                f"Invalid schema in '{registry_file}': expected JSON object with 'tools' list."
            )

        for entry in data["tools"]:
            if not isinstance(entry, dict):
                raise RegistryCorruptError(
                    f"Invalid tool entry in '{registry_file}': expected JSON object."
                )
            name = str(entry.get("name", "")).strip()
            if not name:
                continue
            items.append(
                {
                    "name": name,
                    "kind": str(entry.get("kind", "script")).strip(),
                    "path": str(entry.get("path", "")).strip(),
                    "summary": str(entry.get("summary", "")).strip(),
                    "tags": sorted(
                        {
                            str(t).strip()
                            for t in entry.get("tags", [])
                            if isinstance(t, str) and str(t).strip()
                        }
                    ),
                    "source": "registry",
                }
            )

    tools_dir = registry_file.parent / "tools"
    if tools_dir.is_dir():
        known_names = {item["name"].lower() for item in items}
        try:
            children = sorted(tools_dir.iterdir())
        except OSError:
            children = []
        for child in children:
            if not child.is_dir() or child.name.startswith("."):
                continue
            if child.name.lower() in known_names:
                continue
            inferred_kind = infer_unregistered_tool_kind(child)
            summary = f"Shared local {inferred_kind} in {tools_dir}"
            readme = child / "README.md"
            if readme.is_file():
                try:
                    for line in readme.read_text(encoding="utf-8", errors="ignore").splitlines():
                        clean = line.lstrip("# ").strip()
                        if clean:
                            summary = clean[:160]
                            break
                except OSError:
                    pass
            items.append(
                {
                    "name": child.name,
                    "kind": inferred_kind,
                    "path": str(child.resolve()),
                    "summary": summary,
                    "tags": sorted(set(tokenize(child.name)) - MCP_NOISE_TOKENS),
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


def sanitize_mcp_command(command: str, raw_args: Any) -> Tuple[str, List[str]]:
    """Allowlist-only command summary; never echoes arbitrary positional arguments or secrets."""
    raw_cmd = command.strip()
    if not raw_cmd:
        return "", []
    # Normalize both POSIX and Windows path separators for binary basename
    cmd_bin = re.split(r"[/\\]", raw_cmd)[-1]
    cmd_lower = cmd_bin.lower()
    args_list = [a for a in raw_args if isinstance(a, str)] if isinstance(raw_args, list) else []

    safe_ident: Optional[str] = None
    if cmd_lower in PACKAGE_LAUNCHERS:
        idx = 0
        while idx < len(args_list):
            arg = args_list[idx].strip()
            if arg in LAUNCHER_FLAGS_WITH_VALUE:
                # For `uvx --from <pkg> <tool>`, inspect the package value safely
                if idx + 1 < len(args_list):
                    candidate = args_list[idx + 1].strip()
                    base_pkg = candidate.split("@", 1)[0] if not candidate.startswith("@") else (
                        "@" + candidate[1:].split("@", 1)[0]
                    )
                    if SAFE_PACKAGE_RE.match(base_pkg) and not SECRET_PREFIX_RE.match(base_pkg):
                        safe_ident = base_pkg
                        break
                idx += 2
                continue
            if arg.startswith("-"):
                idx += 1
                continue
            # Strip version specifier (e.g. `@scope/pkg@1.2.3` or `pkg@latest`)
            if arg.startswith("@"):
                parts = arg[1:].split("@", 1)
                base_pkg = "@" + parts[0]
            else:
                base_pkg = arg.split("@", 1)[0]
            if SAFE_PACKAGE_RE.match(base_pkg) and not SECRET_PREFIX_RE.match(base_pkg):
                safe_ident = base_pkg
            break
    elif cmd_lower in SCRIPT_RUNTIMES:
        for idx, raw_arg in enumerate(args_list):
            arg = raw_arg.strip()
            if arg == "-m" and idx + 1 < len(args_list):
                mod = args_list[idx + 1].strip()
                if SAFE_PY_MODULE_RE.match(mod) and not SECRET_PREFIX_RE.match(mod):
                    safe_ident = mod
                break
            if arg.startswith("-"):
                continue
            base_file = re.split(r"[/\\]", arg)[-1]
            if (
                base_file.lower().endswith(SAFE_SCRIPT_EXTS)
                and len(base_file) <= 64
                and not SECRET_PREFIX_RE.match(base_file)
            ):
                safe_ident = base_file
            # Stop at the first positional argument; never inspect trailing args
            break

    label = f"{cmd_bin} {safe_ident}".strip() if safe_ident else cmd_bin
    semantic_tokens: List[str] = []
    for source in (cmd_bin if cmd_lower not in (PACKAGE_LAUNCHERS | SCRIPT_RUNTIMES) else "", safe_ident or ""):
        for tok in tokenize(source):
            if tok not in MCP_NOISE_TOKENS and not SECRET_PREFIX_RE.match(tok):
                semantic_tokens.append(tok)
    return f"MCP server ({label})", semantic_tokens


def _build_mcp_entry(
    srv_name: str,
    srv_cfg: Any,
    config_path: Path,
    source_label: str,
) -> Dict[str, Any]:
    cmd_hint = ""
    extra_tokens: List[str] = []
    if isinstance(srv_cfg, dict):
        if isinstance(srv_cfg.get("url"), str) and srv_cfg["url"].strip():
            safe_origin = sanitize_mcp_url(srv_cfg["url"])
            cmd_hint = f"Remote MCP ({safe_origin})"
        elif isinstance(srv_cfg.get("httpUrl"), str) and srv_cfg["httpUrl"].strip():
            safe_origin = sanitize_mcp_url(srv_cfg["httpUrl"])
            cmd_hint = f"Remote MCP ({safe_origin})"
        elif isinstance(srv_cfg.get("command"), str) and srv_cfg["command"].strip():
            cmd_hint, extra_tokens = sanitize_mcp_command(
                srv_cfg["command"], srv_cfg.get("args", [])
            )

    clean_tags = sorted(
        {
            tok
            for tok in (tokenize(srv_name) + extra_tokens)
            if tok not in MCP_NOISE_TOKENS
        }
    )
    summary = cmd_hint or f"Configured MCP server in {config_path.name}"
    return {
        "name": srv_name,
        "kind": "mcp",
        "path": str(config_path.resolve()) if config_path.exists() else str(config_path),
        "summary": summary[:160],
        "tags": clean_tags,
        "source": source_label,
    }


def _is_same_or_subpath(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def extract_mcp_entries_from_file(
    config_path: Path,
    source_label: str,
    project_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Extract MCP server metadata safely without leaking secrets or cross-project servers."""
    if not config_path.is_file():
        return []
    try:
        raw = config_path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []

    discovered: List[Dict[str, Any]] = []
    seen_local: Set[str] = set()

    # 1. Project-scoped overrides in ~/.claude.json (`projects.<abs_path>.mcpServers`)
    #    Match ONLY entries that apply to `project_dir` (most specific path first).
    projects_obj = data.get("projects")
    if isinstance(projects_obj, dict) and project_dir is not None:
        matching_proj_maps: List[Tuple[int, Dict[str, Any]]] = []
        resolved_cwd = project_dir.resolve()
        for proj_key, proj_cfg in projects_obj.items():
            if not isinstance(proj_key, str) or not isinstance(proj_cfg, dict):
                continue
            mcp_map = proj_cfg.get("mcpServers")
            if not isinstance(mcp_map, dict) or not mcp_map:
                continue
            try:
                proj_path = Path(os.path.expanduser(proj_key)).resolve()
            except OSError:
                continue
            if _is_same_or_subpath(resolved_cwd, proj_path):
                matching_proj_maps.append((len(proj_path.parts), mcp_map))

        matching_proj_maps.sort(key=lambda item: -item[0])
        for _, mcp_map in matching_proj_maps:
            for srv_name, srv_cfg in mcp_map.items():
                if not isinstance(srv_name, str) or not srv_name.strip() or srv_name in seen_local:
                    continue
                seen_local.add(srv_name)
                discovered.append(
                    _build_mcp_entry(srv_name.strip(), srv_cfg, config_path, "project-mcp")
                )

    # 2. Top-level global/file MCP server maps
    for key in ("mcpServers", "servers", "context_servers"):
        candidate = data.get(key)
        if not isinstance(candidate, dict):
            continue
        for srv_name, srv_cfg in candidate.items():
            if not isinstance(srv_name, str) or not srv_name.strip() or srv_name in seen_local:
                continue
            seen_local.add(srv_name)
            discovered.append(
                _build_mcp_entry(srv_name.strip(), srv_cfg, config_path, source_label)
            )

    return discovered


def _parse_toml_mcp_fallback(raw_toml: str) -> Dict[str, Dict[str, Any]]:
    """Zero-dependency fallback parser for `[mcp_servers.<name>]` in Codex config.toml."""
    servers: Dict[str, Dict[str, Any]] = {}
    current_srv: Optional[str] = None
    section_re = re.compile(
        r"^\[\s*(?:mcp_servers|mcpServers)\.([A-Za-z0-9_-]+|\"[^\"]+\"|'[^']+')\s*\]\s*$"
    )
    other_section_re = re.compile(r"^\[.*\]\s*$")

    for raw_line in raw_toml.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        sec_match = section_re.match(line)
        if sec_match:
            name = sec_match.group(1).strip("\"'")
            # Ignore nested sub-tables like `[mcp_servers.foo.env]`
            current_srv = name
            servers.setdefault(name, {})
            continue
        if other_section_re.match(line):
            current_srv = None
            continue
        if current_srv is None or "=" not in line:
            continue
        key, val = [part.strip() for part in line.split("=", 1)]
        if key in ("command", "url", "httpUrl"):
            if (val.startswith('"') and val.endswith('"')) or (
                val.startswith("'") and val.endswith("'")
            ):
                servers[current_srv][key] = val[1:-1]
        elif key == "args" and val.startswith("[") and val.endswith("]"):
            parsed_args = [
                m.group(1) or m.group(2)
                for m in re.finditer(r'"([^"]*)"|\'([^\']*)\'', val[1:-1])
            ]
            servers[current_srv]["args"] = parsed_args
    return servers


def extract_mcp_entries_from_toml(toml_path: Path, source_label: str) -> List[Dict[str, Any]]:
    """Extract MCP servers from OpenAI Codex config.toml safely without leaking env secrets."""
    if not toml_path.is_file():
        return []
    try:
        raw = toml_path.read_text(encoding="utf-8", errors="ignore")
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
        discovered.append(_build_mcp_entry(srv_name.strip(), srv_cfg, toml_path, source_label))
    return discovered


def _plugin_declared_skill_dirs(directory: Path) -> Optional[List[Path]]:
    """If `directory` is a plugin root with plugin.json, return its declared skill dirs."""
    manifest_candidates = (
        directory / ".claude-plugin" / "plugin.json",
        directory / "plugin.json",
    )
    for manifest in manifest_candidates:
        if not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            data = {}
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


def _read_skill_entry(skill_file: Path, source_label: str) -> Dict[str, Any]:
    try:
        content = skill_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        content = ""
    meta = parse_frontmatter(content)
    name = meta.get("name") or skill_file.parent.name
    desc = meta.get("description", "").strip()
    if not desc:
        for line in content.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith(("---", "#")):
                desc = stripped
                break
    return {
        "name": name,
        "kind": "skill",
        "path": str(skill_file.resolve()),
        "summary": " ".join(desc.split())[:160] or f"Agent skill at {skill_file.parent.name}",
        "tags": sorted(set(tokenize(name))),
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

    def walk(current: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            resolved = current.resolve()
        except OSError:
            return
        if resolved in visited:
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
                    walk(s_dir, depth + 1)
            return

        try:
            entries = sorted(current.iterdir())
        except OSError:
            return
        for entry in entries:
            if not entry.is_dir():
                continue
            if entry.name.startswith(".") or entry.name in SKIP_DIRS:
                continue
            walk(entry, depth + 1)

    walk(root_dir, 0)
    return results


def _load_claude_enabled_plugins(
    home_dir: Optional[Path],
    project_dir: Optional[Path],
) -> Dict[str, bool]:
    """Merge Claude Code `enabledPlugins` flags (user -> project -> project.local)."""
    merged: Dict[str, bool] = {}
    candidates: List[Path] = []
    if home_dir is not None:
        candidates.append(home_dir / ".claude" / "settings.json")
    if project_dir is not None:
        candidates.append(project_dir / ".claude" / "settings.json")
        candidates.append(project_dir / ".claude" / "settings.local.json")

    for cfg_file in candidates:
        if not cfg_file.is_file():
            continue
        try:
            data = json.loads(cfg_file.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        enabled_obj = data.get("enabledPlugins")
        if isinstance(enabled_obj, dict):
            for plug_id, flag in enabled_obj.items():
                if isinstance(plug_id, str) and isinstance(flag, bool):
                    merged[plug_id] = flag
    return merged


def discover_plugin_ecosystem(
    plugins_root: Path,
    skill_label: str = "user-plugin-skill",
    mcp_label: str = "plugin-mcp",
    max_depth: int = 8,
    home_dir: Optional[Path] = None,
    project_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Discover skills and MCP servers from installed plugins ONLY (never uninstalled marketplace catalogs)."""
    if not plugins_root.is_dir():
        return []

    results: List[Dict[str, Any]] = []
    visited_dirs: Set[Path] = set()
    seen_mcp_files: Set[Path] = set()

    def scan_plugin_root(plug_dir: Path, depth: int) -> None:
        if depth > max_depth or not plug_dir.is_dir():
            return
        try:
            resolved = plug_dir.resolve()
        except OSError:
            return
        if resolved in visited_dirs:
            return
        visited_dirs.add(resolved)

        # Check MCP config files inside this directory
        for mcp_name in (".mcp.json", "mcp.json", "mcp_config.json"):
            mcp_candidate = plug_dir / mcp_name
            if mcp_candidate.is_file():
                mcp_resolved = mcp_candidate.resolve()
                if mcp_resolved not in seen_mcp_files:
                    seen_mcp_files.add(mcp_resolved)
                    results.extend(extract_mcp_entries_from_file(mcp_candidate, mcp_label))

        # Check inline or path-referenced mcpServers inside plugin.json / .claude-plugin/plugin.json
        for manifest_rel in (Path(".claude-plugin") / "plugin.json", Path("plugin.json")):
            manifest = plug_dir / manifest_rel
            if manifest.is_file():
                m_resolved = manifest.resolve()
                if m_resolved not in seen_mcp_files:
                    seen_mcp_files.add(m_resolved)
                    results.extend(extract_mcp_entries_from_file(manifest, mcp_label))
                    try:
                        m_data = json.loads(manifest.read_text(encoding="utf-8", errors="ignore"))
                    except (OSError, json.JSONDecodeError):
                        m_data = {}
                    if isinstance(m_data, dict):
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
                                        extract_mcp_entries_from_file(target_mcp, mcp_label)
                                    )

        # Check SKILL.md
        skill_file = plug_dir / "SKILL.md"
        if skill_file.is_file():
            results.append(_read_skill_entry(skill_file, skill_label))
            return

        # If this is a plugin root with plugin.json, honor its declared skills path(s)
        declared_skill_dirs = _plugin_declared_skill_dirs(plug_dir)
        if declared_skill_dirs is not None:
            for s_dir in declared_skill_dirs:
                if s_dir.is_dir():
                    results.extend(discover_skills_in_dir(s_dir, skill_label, max_depth=3))
            return

        try:
            children = sorted(plug_dir.iterdir())
        except OSError:
            return
        for child in children:
            if not child.is_dir():
                continue
            # Never descend into uninstalled marketplace catalog folders
            if child.name.startswith(".") or child.name in SKIP_DIRS or child.name == "marketplaces":
                continue
            scan_plugin_root(child, depth + 1)

    # If installed_plugins.json exists (Claude Code), scan EXCLUSIVELY its active installPaths.
    # Do NOT fall through to walking plugins_root (which would expose uninstalled marketplaces/ or old cache/).
    installed_manifest = plugins_root / "installed_plugins.json"
    if installed_manifest.is_file():
        enabled_flags = _load_claude_enabled_plugins(home_dir, project_dir)
        resolved_cwd = project_dir.resolve() if project_dir is not None else None
        try:
            inst_data = json.loads(
                installed_manifest.read_text(encoding="utf-8", errors="ignore")
            )
        except (OSError, json.JSONDecodeError):
            return []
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
                        scoped_proj = Path(
                            os.path.abspath(os.path.expanduser(proj_path_raw))
                        ).resolve()
                        if not _is_same_or_subpath(resolved_cwd, scoped_proj):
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
    try:
        server_dirs = sorted(mcp_root.iterdir())
    except OSError:
        return []
    for srv_dir in server_dirs:
        if not srv_dir.is_dir() or srv_dir.name.startswith("."):
            continue
        try:
            tool_files = sorted(p.stem for p in srv_dir.glob("*.json") if p.is_file())
        except OSError:
            tool_files = []
        preview = ", ".join(tool_files[:6])
        more = f" (+{len(tool_files) - 6} more)" if len(tool_files) > 6 else ""
        summary = (
            f"Active MCP server exposing tools: {preview}{more}"
            if preview
            else f"Active MCP server ({srv_dir.name})"
        )
        tags = set(tokenize(srv_dir.name))
        for tf in tool_files[:12]:
            tags.update(tokenize(tf))
        tags -= MCP_NOISE_TOKENS
        discovered.append(
            {
                "name": srv_dir.name,
                "kind": "mcp",
                "path": str(srv_dir.resolve()),
                "summary": summary[:160],
                "tags": sorted(tags),
                "source": source_label,
            }
        )
    return discovered


def platform_app_config_paths(
    home_dir: Path,
    sys_platform: str = sys.platform,
    environ: Optional[Mapping[str, str]] = None,
) -> Tuple[Path, Path]:
    """Return OS-native (claude_desktop_config, vscode_user_mcp_config) paths."""
    env = os.environ if environ is None else environ
    if sys_platform.startswith("win"):
        appdata_raw = env.get("APPDATA", "").strip()
        base = Path(appdata_raw) if appdata_raw else (home_dir / "AppData" / "Roaming")
    elif sys_platform == "darwin":
        base = home_dir / "Library" / "Application Support"
    else:
        xdg_raw = env.get("XDG_CONFIG_HOME", "").strip()
        base = Path(xdg_raw) if xdg_raw else (home_dir / ".config")

    claude_desktop = base / "Claude" / "claude_desktop_config.json"
    vscode_mcp = base / "Code" / "User" / "mcp.json"
    return claude_desktop, vscode_mcp


def default_discovery_targets(
    project_dir: Path,
    home_dir: Path,
    sys_platform: str = sys.platform,
    environ: Optional[Mapping[str, str]] = None,
) -> Dict[str, List[Tuple[Path, str]]]:
    claude_desktop_cfg, vscode_user_mcp = platform_app_config_paths(
        home_dir, sys_platform=sys_platform, environ=environ
    )

    mcp_json_files: List[Tuple[Path, str]] = [
        (project_dir / ".mcp.json", "project-mcp"),
        (project_dir / "mcp_config.json", "project-mcp"),
        (project_dir / ".cursor" / "mcp.json", "project-mcp"),
        (project_dir / ".vscode" / "mcp.json", "project-mcp"),
        (project_dir / ".gemini" / "settings.json", "project-mcp"),
        (home_dir / ".claude.json", "user-mcp"),
        (claude_desktop_cfg, "user-mcp"),
        (home_dir / ".cursor" / "mcp.json", "user-mcp"),
        (home_dir / ".codeium" / "windsurf" / "mcp_config.json", "user-mcp"),
        (home_dir / ".gemini" / "config" / "mcp_config.json", "user-mcp"),
        (home_dir / ".gemini" / "antigravity" / "mcp_config.json", "user-mcp"),
        (home_dir / ".gemini" / "antigravity-cli" / "mcp_config.json", "user-mcp"),
        (home_dir / ".gemini" / "settings.json", "user-mcp"),
        (vscode_user_mcp, "user-mcp"),
    ]

    mcp_toml_files: List[Tuple[Path, str]] = [
        (project_dir / ".codex" / "config.toml", "project-mcp"),
        (home_dir / ".codex" / "config.toml", "user-mcp"),
    ]

    skill_dirs: List[Tuple[Path, str]] = [
        (project_dir / ".agents" / "skills", "project-skill"),
        (project_dir / ".agent" / "skills", "project-skill"),
        (project_dir / ".claude" / "skills", "project-skill"),
        (project_dir / ".cursor" / "skills", "project-skill"),
        (project_dir / ".codex" / "skills", "project-skill"),
        (project_dir / ".github" / "skills", "project-skill"),
        (project_dir / ".windsurf" / "skills", "project-skill"),
        (project_dir / "skills", "project-skill"),
        (home_dir / ".agents" / "skills", "user-skill"),
        (home_dir / ".claude" / "skills", "user-skill"),
        (home_dir / ".cursor" / "skills", "user-skill"),
        (home_dir / ".codex" / "skills", "user-skill"),
        (home_dir / ".gemini" / "config" / "skills", "user-skill"),
        (home_dir / ".gemini" / "antigravity-cli" / "builtin" / "skills", "builtin-skill"),
    ]

    plugin_roots: List[Tuple[Path, str]] = [
        (home_dir / ".claude" / "plugins", "user-plugin-skill"),
        (home_dir / ".gemini" / "config" / "plugins", "user-plugin-skill"),
    ]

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
                # Peek top-level keys to decide whether it's tools.json vs MCP config
                try:
                    peek = json.loads(target.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    if target.name == "tools.json":
                        raise RegistryCorruptError(
                            f"Corrupt custom registry at '{target}': {exc}"
                        ) from exc
                    continue
                if isinstance(peek, dict) and isinstance(peek.get("tools"), list):
                    reg_items = load_registered_tools(target)
                    for item in reg_items:
                        item["source"] = "custom-path"
                    discovered.extend(reg_items)
                else:
                    discovered.extend(
                        extract_mcp_entries_from_file(target, "custom-mcp", project_dir=project_dir)
                    )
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


def deduplicate_tools(
    entries: Iterable[Dict[str, Any]],
    include_self: bool = False,
) -> List[Dict[str, Any]]:
    """Merge duplicate discoveries, preferring explicit registry & project-scoped entries."""
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for item in entries:
        name = item.get("name", "").strip()
        kind = item.get("kind", "script").strip().lower()
        if not name:
            continue
        if not include_self and name.lower() == "reuse-guard" and kind == "skill":
            continue
        key = (kind, name.lower())
        if key not in merged:
            merged[key] = dict(item)
        else:
            existing = merged[key]
            existing_prio = SOURCE_PRIORITY.get(str(existing.get("source", "")), 9)
            incoming_prio = SOURCE_PRIORITY.get(str(item.get("source", "")), 9)
            combined_tags = sorted(
                (set(existing.get("tags", [])) | set(item.get("tags", [])))
                - MCP_NOISE_TOKENS
            )
            if incoming_prio < existing_prio:
                replacement = dict(item)
                replacement["tags"] = combined_tags
                merged[key] = replacement
            else:
                existing["tags"] = combined_tags
                if (
                    len(item.get("summary", "")) > len(existing.get("summary", ""))
                    and existing_prio > 2
                ):
                    existing["summary"] = item["summary"]
    return list(merged.values())


def score_tool(query_tokens: Sequence[str], tool: Dict[str, Any]) -> float:
    """Compute lexical retrieval score (0.0-1.0) for candidate ranking."""
    if not query_tokens:
        return 1.0

    name_tokens = set(tokenize(tool.get("name", "")))
    tag_tokens: Set[str] = set()
    for tag in tool.get("tags", []):
        tag_tokens.update(tokenize(tag))
    tag_tokens -= MCP_NOISE_TOKENS
    summary_tokens = set(tokenize(tool.get("summary", ""))) - MCP_NOISE_TOKENS

    name_stems = {stem_token(t) for t in name_tokens}
    tag_stems = {stem_token(t) for t in tag_tokens}
    summary_stems = {stem_token(t) for t in summary_tokens}
    all_tool_tokens = name_tokens | tag_tokens | summary_tokens

    if not all_tool_tokens:
        return 0.0

    per_token_scores: List[float] = []
    matched_count = 0

    for q_tok in query_tokens:
        q_stem = stem_token(q_tok)
        synonyms = expand_token(q_tok)
        synonym_stems = {stem_token(s) for s in synonyms}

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
        else:
            # 3. Prefix/substring (>= 5 chars) or strict difflib typo tolerance
            for candidate in all_tool_tokens:
                if len(q_tok) >= 5 and len(candidate) >= 5 and (
                    candidate.startswith(q_tok) or q_tok.startswith(candidate)
                ):
                    weight = 0.78 if candidate in (name_tokens | tag_tokens) else 0.58
                    best = max(best, weight)
                    continue
                if (
                    len(q_tok) >= 5
                    and len(candidate) >= 5
                    and q_tok[0] == candidate[0]
                ):
                    ratio = difflib.SequenceMatcher(None, q_tok, candidate).ratio()
                    if ratio >= 0.80:
                        weight = 0.76 if candidate in (name_tokens | tag_tokens) else 0.56
                        best = max(best, round(ratio * weight, 3))

        if best >= 0.55:
            matched_count += 1
        per_token_scores.append(best)

    avg_score = sum(per_token_scores) / len(query_tokens)
    if len(query_tokens) == 1:
        # Preserve exact/synonym hits in name or tags (>= 0.85); damp summary-only/fuzzy single-word hits
        single = avg_score if avg_score >= 0.85 else (avg_score * 0.80)
        return round(min(1.0, single), 3)

    coverage = matched_count / len(query_tokens)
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
        lines.append(
            f"{item['score']:<6.2f} {item['kind']:<7} {item['name'][:25]:<26} "
            f"{item['source'][:14]:<15} {summary}"
        )
        lines.append(f"       path: {item['path']}")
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
        choices=("mcp", "skill", "script", "cli", "workflow"),
        help="Filter results by tool kind",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=5,
        help="Maximum results to return (default: 5 to keep LLM context compact)",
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
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.query.strip() and not args.list_all:
        parser.error("Provide --query '<keywords>' or pass --list-all.")

    registry_file = resolve_registry_file(args.registry)
    project_dir = Path(os.path.abspath(os.path.expanduser(args.project_dir))).resolve()
    raw_entries: List[Dict[str, Any]] = []
    warnings: List[str] = []

    try:
        raw_entries.extend(load_registered_tools(registry_file))
    except RegistryCorruptError as exc:
        if not args.allow_corrupt_registry:
            err_payload = {
                "status": "error",
                "registry_error": str(exc),
                "hint": "Fix or restore tools.json (or pass --allow-corrupt-registry to scan other sources anyway).",
                "matches": [],
            }
            if args.format == "table":
                print(f"ERROR: {exc}", file=sys.stdout)
            else:
                print(json.dumps(err_payload, ensure_ascii=False))
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        warnings.append(str(exc))

    if not args.no_default_paths:
        home_dir = Path.home()
        targets = default_discovery_targets(project_dir, home_dir)
        seen_paths: Set[Path] = set()

        for cfg_path, label in targets["mcp_json"]:
            resolved = cfg_path.resolve() if cfg_path.exists() else cfg_path
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_entries.extend(
                extract_mcp_entries_from_file(cfg_path, label, project_dir=project_dir)
            )

        for toml_path, label in targets["mcp_toml"]:
            resolved = toml_path.resolve() if toml_path.exists() else toml_path
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_entries.extend(extract_mcp_entries_from_toml(toml_path, label))

        for s_dir, label in targets["skills"]:
            resolved = s_dir.resolve() if s_dir.exists() else s_dir
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_entries.extend(discover_skills_in_dir(s_dir, label))

        for p_root, label in targets["plugins"]:
            resolved = p_root.resolve() if p_root.exists() else p_root
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_entries.extend(
                discover_plugin_ecosystem(
                    p_root,
                    skill_label=label,
                    mcp_label="plugin-mcp",
                    home_dir=home_dir,
                    project_dir=project_dir,
                )
            )

        for schema_dir, label in targets["mcp_schemas"]:
            resolved = schema_dir.resolve() if schema_dir.exists() else schema_dir
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_entries.extend(discover_mcp_schema_dirs(schema_dir, label))

    try:
        raw_entries.extend(collect_custom_paths(args.extra_path, project_dir=project_dir))
    except RegistryCorruptError as exc:
        if not args.allow_corrupt_registry:
            err_payload = {
                "status": "error",
                "registry_error": str(exc),
                "matches": [],
            }
            print(json.dumps(err_payload, ensure_ascii=False))
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        warnings.append(str(exc))

    query_lower = args.query.strip().lower()
    include_self = args.include_self or ("reuse-guard" in query_lower)
    catalog = deduplicate_tools(raw_entries, include_self=include_self)

    if args.kind:
        catalog = [item for item in catalog if item.get("kind") == args.kind]

    query_tokens = tokenize(args.query, drop_stopwords=True)
    scored: List[Dict[str, Any]] = []

    for item in catalog:
        score = score_tool(query_tokens, item) if query_tokens else 1.0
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
        scored.append(compact_entry)

    scored.sort(
        key=lambda x: (
            -x["score"],
            0 if x["source"] in ("registry", "project-mcp", "project-skill") else 1,
            x["name"].lower(),
        )
    )
    limit = max(1, args.limit) if not args.list_all else max(args.limit, len(scored) or 1)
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
