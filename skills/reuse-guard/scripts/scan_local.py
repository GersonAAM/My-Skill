#!/usr/bin/env python3
"""Read-only local scanner for installed skills, MCP servers, and registered tools.

Zero external dependencies (Python 3.8+ standard library only).
Features:
- Scans ~/.agent-registry/tools.json and ~/.agent-registry/tools/*
- Auto-discovers read-only MCP configs (.mcp.json, ~/.claude.json, ~/.cursor/mcp.json, etc.)
  without ever reading or outputting secret env/header values.
- Auto-discovers SKILL.md files across project & user agent directories.
- Supports AGENT_REGISTRY_PATHS env var for custom search folders/files.
- Accent-insensitive, bilingual synonym-aware, fuzzy keyword matching (difflib).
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
from typing import Any, Dict, Iterable, List, Sequence, Set, Tuple
import unicodedata

# Bilingual & technical concept clusters so searches like "subtitulos youtube"
# match tools named "yt-transcript" without embeddings or external vector DBs.
CONCEPT_CLUSTERS: Tuple[Set[str], ...] = (
    {"youtube", "yt", "video", "videos", "vimeo", "media"},
    {
        "transcript",
        "transcripts",
        "transcription",
        "transcripcion",
        "transcribir",
        "subtitle",
        "subtitles",
        "subtitulo",
        "subtitulos",
        "caption",
        "captions",
        "srt",
        "vtt",
    },
    {
        "database",
        "databases",
        "db",
        "sql",
        "query",
        "sqlite",
        "postgres",
        "postgresql",
        "mysql",
        "bigquery",
        "spanner",
        "supabase",
        "datos",
    },
    {
        "browser",
        "navegador",
        "web",
        "scrape",
        "scraping",
        "scraper",
        "crawl",
        "crawler",
        "playwright",
        "puppeteer",
        "selenium",
    },
    {"search", "buscar", "busqueda", "find", "lookup", "discover", "index"},
    {"email", "emails", "mail", "correo", "correos", "smtp", "imap", "gmail"},
    {
        "notify",
        "notification",
        "notifications",
        "notificacion",
        "notificaciones",
        "alert",
        "alerta",
        "slack",
        "discord",
        "telegram",
        "webhook",
    },
    {
        "pdf",
        "ocr",
        "document",
        "documents",
        "documento",
        "documentos",
        "docx",
        "markdown",
    },
    {
        "image",
        "images",
        "imagen",
        "imagenes",
        "photo",
        "svg",
        "png",
        "screenshot",
        "captura",
    },
    {
        "git",
        "github",
        "gitlab",
        "repo",
        "repository",
        "repositorio",
        "commit",
        "pr",
        "pullrequest",
        "issue",
        "issues",
    },
    {"auth", "authentication", "autenticacion", "oauth", "jwt", "login", "sso"},
    {
        "docker",
        "container",
        "containers",
        "contenedor",
        "kubernetes",
        "k8s",
        "deploy",
        "despliegue",
    },
    {"test", "tests", "testing", "prueba", "pruebas", "lint", "linter", "qa"},
    {"calendar", "calendario", "schedule", "agenda", "cron", "reminder"},
    {"sheet", "sheets", "spreadsheet", "excel", "csv", "tabla", "parquet"},
    {"audio", "voice", "voz", "speech", "tts", "stt", "whisper"},
    {"notebook", "notebooks", "jupyter", "ipynb", "colab"},
    {"3d", "blender", "mesh", "model", "render", "scene", "asset"},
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

SYNONYM_MAP: Dict[str, Set[str]] = {}
for _cluster in CONCEPT_CLUSTERS:
    for _term in _cluster:
        SYNONYM_MAP.setdefault(_term, set()).update(_cluster)


def fold_accents(text: str) -> str:
    normalized = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def stem_token(token: str) -> str:
    if len(token) > 5 and token.endswith("ciones"):
        return token[:-6] + "cion"
    if len(token) > 5 and token.endswith("ing"):
        return token[:-3]
    if len(token) > 4 and token.endswith("es") and not token.endswith("tes"):
        return token[:-2]
    if len(token) > 3 and token.endswith("s"):
        return token[:-1]
    return token


def tokenize(text: str, drop_stopwords: bool = False) -> List[str]:
    if not text:
        return []
    # Split camelCase before lowercasing
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    folded = fold_accents(spaced.lower())
    # Normalize common Spanish multi-word technical phrases
    folded = re.sub(r"\bbases?\s+de\s+datos\b", "database", folded)
    raw_tokens = re.findall(r"[a-z0-9]{2,}", folded)
    if drop_stopwords:
        filtered = [t for t in raw_tokens if t not in STOPWORDS]
        return filtered if filtered else raw_tokens
    return raw_tokens


def expand_token(token: str) -> Set[str]:
    variants = {token, stem_token(token)}
    expanded = set(variants)
    for item in list(variants):
        if item in SYNONYM_MAP:
            expanded.update(SYNONYM_MAP[item])
    return expanded


def resolve_registry_file(explicit_registry: str | None = None) -> Path:
    if explicit_registry:
        return Path(os.path.expanduser(explicit_registry)).resolve()
    env_file = os.environ.get("AGENT_REGISTRY_FILE", "").strip()
    if env_file:
        return Path(os.path.expanduser(env_file)).resolve()
    env_home = os.environ.get("AGENT_REGISTRY_HOME", "").strip()
    base = (
        Path(os.path.expanduser(env_home))
        if env_home
        else Path.home() / ".agent-registry"
    )
    return (base / "tools.json").resolve()


def parse_frontmatter(markdown_text: str) -> Dict[str, str]:
    """Lightweight zero-dependency YAML frontmatter parser for SKILL.md files."""
    lines = markdown_text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    end_idx = None
    for idx in range(1, min(len(lines), 120)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}

    result: Dict[str, str] = {}
    current_key: str | None = None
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
        is_indented = line.startswith((" ", "\t"))
        if is_indented and current_key:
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


def load_registered_tools(registry_file: Path) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    if registry_file.is_file():
        try:
            data = json.loads(registry_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("tools"), list):
                for entry in data["tools"]:
                    if not isinstance(entry, dict) or not entry.get("name"):
                        continue
                    items.append(
                        {
                            "name": str(entry.get("name", "")).strip(),
                            "kind": str(entry.get("kind", "script")).strip(),
                            "path": str(entry.get("path", "")).strip(),
                            "summary": str(entry.get("summary", "")).strip(),
                            "tags": [
                                str(t)
                                for t in entry.get("tags", [])
                                if isinstance(t, str)
                            ],
                            "source": "registry",
                        }
                    )
        except (OSError, json.JSONDecodeError):
            pass

    # Also auto-discover folders inside ~/.agent-registry/tools/*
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
            summary = f"Shared local tool in {tools_dir}"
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
                    "kind": "script",
                    "path": str(child.resolve()),
                    "summary": summary,
                    "tags": tokenize(child.name),
                    "source": "registry-dir",
                }
            )
    return items


def extract_mcp_entries_from_file(config_path: Path, source_label: str) -> List[Dict[str, Any]]:
    """Extract MCP server metadata safely without reading env or header secrets."""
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
    server_maps: List[Dict[str, Any]] = []

    for key in ("mcpServers", "servers", "context_servers"):
        candidate = data.get(key)
        if isinstance(candidate, dict):
            server_maps.append(candidate)

    # ~/.claude.json may also define per-project mcpServers under projects.<path>.mcpServers
    projects_obj = data.get("projects")
    if isinstance(projects_obj, dict):
        for proj_cfg in projects_obj.values():
            if isinstance(proj_cfg, dict) and isinstance(proj_cfg.get("mcpServers"), dict):
                server_maps.append(proj_cfg["mcpServers"])

    seen_local: Set[str] = set()
    for mapping in server_maps:
        for srv_name, srv_cfg in mapping.items():
            if not isinstance(srv_name, str) or srv_name in seen_local:
                continue
            seen_local.add(srv_name)
            cmd_hint = ""
            if isinstance(srv_cfg, dict):
                if isinstance(srv_cfg.get("url"), str):
                    # Strip query parameters from URLs to avoid leaking tokens
                    clean_url = srv_cfg["url"].split("?", 1)[0]
                    cmd_hint = f"Remote MCP ({clean_url})"
                elif isinstance(srv_cfg.get("command"), str):
                    cmd_bin = Path(srv_cfg["command"]).name
                    raw_args = srv_cfg.get("args", [])
                    safe_args: List[str] = []
                    if isinstance(raw_args, list):
                        for arg in raw_args[:4]:
                            if isinstance(arg, str) and not arg.startswith("-") and "=" not in arg:
                                safe_args.append(Path(arg).name if "/" in arg or "\\" in arg else arg)
                    joined = " ".join([cmd_bin] + safe_args[:2]).strip()
                    cmd_hint = f"MCP server via `{joined}`"
            summary = cmd_hint or f"Configured MCP server in {config_path.name}"
            discovered.append(
                {
                    "name": srv_name,
                    "kind": "mcp",
                    "path": str(config_path.resolve()),
                    "summary": summary,
                    "tags": tokenize(f"{srv_name} {cmd_hint}"),
                    "source": source_label,
                }
            )
    return discovered


def discover_skills_in_dir(root_dir: Path, source_label: str, max_depth: int = 3) -> List[Dict[str, Any]]:
    if not root_dir.is_dir():
        return []
    results: List[Dict[str, Any]] = []

    def walk(current: Path, depth: int) -> None:
        if depth > max_depth:
            return
        skill_file = current / "SKILL.md"
        if skill_file.is_file():
            try:
                content = skill_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                content = ""
            meta = parse_frontmatter(content)
            name = meta.get("name") or current.name
            desc = meta.get("description", "").strip()
            if not desc:
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped and not stripped.startswith(("---", "#")):
                        desc = stripped
                        break
            results.append(
                {
                    "name": name,
                    "kind": "skill",
                    "path": str(skill_file.resolve()),
                    "summary": " ".join(desc.split())[:160] or f"Agent skill at {current.name}",
                    "tags": tokenize(name),
                    "source": source_label,
                }
            )
            return

        try:
            entries = sorted(current.iterdir())
        except OSError:
            return
        for entry in entries:
            if not entry.is_dir():
                continue
            if entry.name.startswith((".", "node_modules", "__pycache__", "venv")):
                continue
            if entry.name.endswith((".all", ".disabled", ".bak")):
                continue
            walk(entry, depth + 1)

    walk(root_dir, 0)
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
            tool_files = sorted(
                p.stem for p in srv_dir.glob("*.json") if p.is_file()
            )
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


def default_discovery_targets(project_dir: Path, home_dir: Path) -> Tuple[List[Tuple[Path, str]], List[Tuple[Path, str]], List[Tuple[Path, str]]]:
    mcp_files: List[Tuple[Path, str]] = [
        (project_dir / ".mcp.json", "project-mcp"),
        (project_dir / "mcp_config.json", "project-mcp"),
        (project_dir / ".cursor" / "mcp.json", "project-mcp"),
        (project_dir / ".vscode" / "mcp.json", "project-mcp"),
        (project_dir / ".gemini" / "settings.json", "project-mcp"),
        (project_dir / ".claude" / "settings.local.json", "project-mcp"),
        (home_dir / ".claude.json", "user-mcp"),
        (home_dir / ".claude" / "claude_desktop_config.json", "user-mcp"),
        (home_dir / ".cursor" / "mcp.json", "user-mcp"),
        (home_dir / ".codeium" / "windsurf" / "mcp_config.json", "user-mcp"),
        (home_dir / ".gemini" / "config" / "mcp_config.json", "user-mcp"),
        (home_dir / ".gemini" / "antigravity" / "mcp_config.json", "user-mcp"),
        (home_dir / ".gemini" / "antigravity-cli" / "mcp_config.json", "user-mcp"),
        (home_dir / ".gemini" / "settings.json", "user-mcp"),
        (home_dir / ".config" / "Code" / "User" / "mcp.json", "user-mcp"),
    ]
    # Include plugin-bundled MCP config files if present
    for plugin_root in (
        home_dir / ".gemini" / "config" / "plugins",
        home_dir / ".claude" / "plugins",
    ):
        if plugin_root.is_dir():
            for pattern in ("*/mcp_config.json", "*/.mcp.json", "*/mcp.json"):
                for cfg in sorted(plugin_root.glob(pattern)):
                    mcp_files.append((cfg, "plugin-mcp"))

    mcp_schema_dirs: List[Tuple[Path, str]] = [
        (home_dir / ".gemini" / "antigravity-cli" / "mcp", "active-mcp"),
        (home_dir / ".gemini" / "antigravity" / "mcp", "active-mcp"),
    ]

    skill_dirs: List[Tuple[Path, str]] = [
        (project_dir / ".agents" / "skills", "project-skill"),
        (project_dir / ".agent" / "skills", "project-skill"),
        (project_dir / ".claude" / "skills", "project-skill"),
        (project_dir / ".cursor" / "skills", "project-skill"),
        (project_dir / ".github" / "skills", "project-skill"),
        (project_dir / ".windsurf" / "skills", "project-skill"),
        (project_dir / "skills", "project-skill"),
        (home_dir / ".agents" / "skills", "user-skill"),
        (home_dir / ".claude" / "skills", "user-skill"),
        (home_dir / ".cursor" / "skills", "user-skill"),
        (home_dir / ".codex" / "skills", "user-skill"),
        (home_dir / ".gemini" / "config" / "skills", "user-skill"),
        (home_dir / ".gemini" / "config" / "plugins", "user-plugin-skill"),
        (home_dir / ".gemini" / "antigravity-cli" / "builtin" / "skills", "builtin-skill"),
    ]
    return mcp_files, skill_dirs, mcp_schema_dirs


def collect_custom_paths(extra_paths: Sequence[str]) -> List[Dict[str, Any]]:
    env_raw = os.environ.get("AGENT_REGISTRY_PATHS", "").strip()
    raw_list: List[str] = []
    if env_raw:
        raw_list.extend(p for p in env_raw.split(os.pathsep) if p.strip())
    raw_list.extend(p for p in extra_paths if p.strip())

    discovered: List[Dict[str, Any]] = []
    for raw in raw_list:
        target = Path(os.path.expanduser(raw.strip()))
        if target.is_file() and target.suffix.lower() == ".json":
            # Could be either a tools.json-formatted file or an MCP config
            reg_items = load_registered_tools(target)
            if reg_items:
                for item in reg_items:
                    item["source"] = "custom-path"
                discovered.extend(reg_items)
            else:
                discovered.extend(extract_mcp_entries_from_file(target, "custom-mcp"))
        elif target.is_dir():
            skills = discover_skills_in_dir(target, "custom-skill", max_depth=3)
            discovered.extend(skills)
            for json_candidate in (target / ".mcp.json", target / "mcp_config.json", target / "tools.json"):
                if json_candidate.name == "tools.json":
                    discovered.extend(load_registered_tools(json_candidate))
                else:
                    discovered.extend(extract_mcp_entries_from_file(json_candidate, "custom-mcp"))
    return discovered


def deduplicate_tools(entries: Iterable[Dict[str, Any]], include_self: bool = False) -> List[Dict[str, Any]]:
    """Merge duplicate discoveries, preferring explicit registry entries first."""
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
            existing_tags = set(existing.get("tags", []))
            existing_tags.update(item.get("tags", []))
            existing["tags"] = sorted(existing_tags)
            if len(item.get("summary", "")) > len(existing.get("summary", "")) and existing.get("source") != "registry":
                existing["summary"] = item["summary"]
    return list(merged.values())


def score_tool(query_tokens: Sequence[str], tool: Dict[str, Any]) -> float:
    if not query_tokens:
        return 1.0

    name_tokens = set(tokenize(tool.get("name", "")))
    tag_tokens: Set[str] = set()
    for tag in tool.get("tags", []):
        tag_tokens.update(tokenize(tag))
    summary_tokens = set(tokenize(tool.get("summary", "")))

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
        # 1. Direct or stem match
        if q_tok in name_tokens or q_stem in name_stems:
            best = 1.0
        elif q_tok in tag_tokens or q_stem in tag_stems:
            best = 0.92
        elif q_tok in summary_tokens or q_stem in summary_stems:
            best = 0.78
        # 2. Concept / bilingual synonym match
        elif (synonyms & name_tokens) or (synonym_stems & name_stems):
            best = 0.88
        elif (synonyms & tag_tokens) or (synonym_stems & tag_stems):
            best = 0.84
        elif (synonyms & summary_tokens) or (synonym_stems & summary_stems):
            best = 0.70
        else:
            # 3. Substring or fuzzy difflib match
            for candidate in all_tool_tokens:
                if len(q_tok) >= 4 and (q_tok in candidate or candidate in q_tok):
                    weight = 0.80 if candidate in (name_tokens | tag_tokens) else 0.62
                    best = max(best, weight)
                    continue
                ratio = difflib.SequenceMatcher(None, q_tok, candidate).ratio()
                if ratio >= 0.76:
                    weight = 0.75 if candidate in (name_tokens | tag_tokens) else 0.58
                    best = max(best, round(ratio * weight, 3))

        if best >= 0.55:
            matched_count += 1
        per_token_scores.append(best)

    avg_score = sum(per_token_scores) / len(query_tokens)
    coverage = matched_count / len(query_tokens)
    final_score = (avg_score * 0.75) + (coverage * 0.25)
    return round(min(1.0, final_score), 3)


def format_table(matches: Sequence[Dict[str, Any]], scanned: int, query: str) -> str:
    if not matches:
        return f"No local matches for '{query}' (scanned {scanned} local tools/skills/MCPs)."
    lines = [
        f"Local matches for '{query}' (top {len(matches)} of {scanned} scanned):",
        f"{'SCORE':<6} {'KIND':<7} {'NAME':<26} {'SOURCE':<14} SUMMARY",
        "-" * 88,
    ]
    for item in matches:
        summary = item.get("summary", "")
        if len(summary) > 48:
            summary = summary[:45] + "..."
        lines.append(
            f"{item['score']:<6.2f} {item['kind']:<7} {item['name'][:25]:<26} "
            f"{item['source'][:13]:<14} {summary}"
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
        help="Capability, concept, or keywords to search (supports EN/ES synonyms & fuzzy match)",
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
        default=0.28,
        help="Minimum similarity threshold between 0.0 and 1.0 (default: 0.28)",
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
        "--include-self",
        action="store_true",
        help="Include reuse-guard itself in skill discovery results",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.query.strip() and not args.list_all:
        parser.error("Provide --query '<keywords>' or pass --list-all.")

    registry_file = resolve_registry_file(args.registry)
    raw_entries: List[Dict[str, Any]] = []
    raw_entries.extend(load_registered_tools(registry_file))

    if not args.no_default_paths:
        project_dir = Path(os.path.expanduser(args.project_dir)).resolve()
        home_dir = Path.home()
        mcp_targets, skill_targets, mcp_schema_targets = default_discovery_targets(
            project_dir, home_dir
        )
        seen_paths: Set[Path] = set()

        for cfg_path, label in mcp_targets:
            resolved = cfg_path.resolve() if cfg_path.exists() else cfg_path
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_entries.extend(extract_mcp_entries_from_file(cfg_path, label))

        for schema_dir, label in mcp_schema_targets:
            resolved = schema_dir.resolve() if schema_dir.exists() else schema_dir
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_entries.extend(discover_mcp_schema_dirs(schema_dir, label))

        for s_dir, label in skill_targets:
            resolved = s_dir.resolve() if s_dir.exists() else s_dir
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_entries.extend(discover_skills_in_dir(s_dir, label))

    raw_entries.extend(collect_custom_paths(args.extra_path))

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
            0 if x["source"] == "registry" else 1,
            x["name"].lower(),
        )
    )
    limit = max(1, args.limit) if not args.list_all else max(args.limit, len(scored) or 1)
    top_matches = scored[:limit]

    if args.format == "table":
        print(format_table(top_matches, len(catalog), args.query or "*"))
    else:
        payload = {
            "query": args.query,
            "scanned": len(catalog),
            "matches": top_matches,
        }
        print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
