#!/usr/bin/env python3
"""Read-only local scanner CLI for installed skills, MCP servers, and registered tools.

Zero external dependencies (Python 3.8+ standard library only).
Orchestrates three cohesive submodules:
- `_discovery.py`: Cross-platform registry, MCP config, plugin, and SKILL.md discovery
- `_sanitize.py`: Allowlist URL and MCP command wrapper unwrapping & secret redaction
- `_scoring.py`: Bilingual EN/ES stemming, synonym expansion, noise filtering & fuzzy scoring
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _common import (  # noqa: E402
    CONCEPT_CLUSTERS,
    SECRET_PREFIX_RE,
    STOPWORDS,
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
import _discovery  # noqa: E402
from _discovery import (  # noqa: E402
    MANIFEST_HEAD_CHARS,
    MAX_SCHEMA_TOOL_FILES,
    PLUGIN_MANIFEST_RELS,
    PROJECT_MCP_JSON_RELS,
    PROJECT_PLUGIN_MANIFEST_RELS,
    PROJECT_SKILL_MANIFEST_RELS,
    PROJECT_SKILL_RELS,
    README_HEAD_CHARS,
    SKILL_HEAD_CHARS,
    SKIP_DIRS,
    SOURCE_PRIORITY,
    VALID_CLIENTS,
    _build_mcp_entry,
    _parse_toml_mcp_fallback,
    _read_json,
    collect_custom_paths,
    deduplicate_tools,
    default_discovery_targets,
    detect_active_client,
    discover_mcp_schema_dirs,
    discover_plugin_ecosystem,
    discover_skills_in_dir,
    extract_mcp_entries_from_data,
    extract_mcp_entries_from_file,
    extract_mcp_entries_from_toml,
    infer_unregistered_tool_kind,
    load_registered_tools,
    parse_frontmatter,
    platform_app_config_paths,
    platform_extra_mcp_configs,
    project_search_roots,
    reconcile_mcp_schema_entries,
    resolve_json_manifest_dirs,
    resolve_registry_file,
    scan_default_targets,
)
from _sanitize import (  # noqa: E402
    sanitize_mcp_command,
    sanitize_mcp_url,
)
from _scoring import (  # noqa: E402
    DOTTED_NAMES,
    FUZZY_MIN_RATIO,
    MCP_NOISE_TOKENS,
    QUERY_NOISE_TOKENS,
    STEM_EXCEPTIONS,
    SYNONYM_MAP,
    PreparedToken,
    _fuzzy_ratio,
    expand_token,
    filter_query_noise,
    prepare_query,
    score_tool,
    stem_token,
    tokenize,
)

# Bind module namespace so unit tests patching `scan_local._read_json` intercept discovery reads.
_discovery._SCAN_LOCAL_NAMESPACES.append(globals())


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
