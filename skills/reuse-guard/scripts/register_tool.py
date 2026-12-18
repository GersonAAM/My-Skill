#!/usr/bin/env python3
"""Register, update, list, or remove reusable tools in ~/.agent-registry/tools.json.

Zero external dependencies (Python 3.8+ standard library only).
Uses atomic file replacement so concurrent agent sessions never corrupt the registry.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Dict, List
import unicodedata

SCHEMA_VERSION = 1
VALID_KINDS = ("mcp", "skill", "script", "cli", "workflow")
VALID_ORIGINS = ("built", "installed", "forked")
SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fold_accents(text: str) -> str:
    normalized = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def normalize_slug(raw_name: str) -> str:
    folded = fold_accents(raw_name.strip().lower())
    slug = re.sub(r"[^a-z0-9._-]+", "-", folded).strip("-._")
    if not slug or not SLUG_PATTERN.match(slug):
        raise ValueError(
            f"Invalid tool name '{raw_name}'. Must contain alphanumeric characters."
        )
    return slug


def normalize_tags(raw_tags: str) -> List[str]:
    if not raw_tags:
        return []
    tags = set()
    for part in re.split(r"[,;]+", raw_tags):
        cleaned = re.sub(r"\s+", "-", fold_accents(part.strip().lower()))
        cleaned = re.sub(r"[^a-z0-9._+-]", "", cleaned).strip("-._")
        if cleaned:
            tags.add(cleaned)
    return sorted(tags)


def normalize_path_or_ref(raw_path: str) -> str:
    value = raw_path.strip()
    if not value:
        raise ValueError("Path or repository identifier cannot be empty.")
    # Preserve URLs or GitHub owner/repo identifiers untouched if not local paths
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        return value
    expanded = Path(os.path.expanduser(value))
    if expanded.exists() or value.startswith(("~", "/", "./", "../", ".\\", "..\\")) or (
        len(value) >= 2 and value[1] == ":"
    ):
        return str(expanded.resolve())
    return value


def resolve_registry_path(explicit_path: str | None = None) -> Path:
    if explicit_path:
        return Path(os.path.expanduser(explicit_path)).resolve()
    env_file = os.environ.get("AGENT_REGISTRY_FILE", "").strip()
    if env_file:
        return Path(os.path.expanduser(env_file)).resolve()
    env_home = os.environ.get("AGENT_REGISTRY_HOME", "").strip()
    base_dir = (
        Path(os.path.expanduser(env_home))
        if env_home
        else Path.home() / ".agent-registry"
    )
    return (base_dir / "tools.json").resolve()


def load_registry(registry_path: Path) -> Dict[str, Any]:
    if not registry_path.exists():
        return {
            "schema_version": SCHEMA_VERSION,
            "updated_at": utc_now_iso(),
            "tools": [],
        }
    try:
        raw = registry_path.read_text(encoding="utf-8")
        data = json.loads(raw) if raw.strip() else {}
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"Failed to read registry at '{registry_path}': {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise RuntimeError(f"Registry at '{registry_path}' must be a JSON object.")
    tools = data.get("tools", [])
    if not isinstance(tools, list):
        raise RuntimeError(f"Registry field 'tools' at '{registry_path}' must be a list.")
    return {
        "schema_version": int(data.get("schema_version", SCHEMA_VERSION)),
        "updated_at": str(data.get("updated_at", utc_now_iso())),
        "tools": [t for t in tools if isinstance(t, dict)],
    }


def save_registry_atomic(registry_path: Path, payload: Dict[str, Any]) -> None:
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    payload["schema_version"] = SCHEMA_VERSION
    payload["updated_at"] = utc_now_iso()
    payload["tools"] = sorted(
        payload.get("tools", []), key=lambda item: str(item.get("name", ""))
    )

    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=".tools.", suffix=".tmp", dir=str(registry_path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, registry_path)
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def upsert_tool(
    registry_path: Path,
    *,
    name: str,
    kind: str,
    path: str,
    summary: str,
    tags: str = "",
    origin: str = "built",
    usage: str = "",
    merge_tags: bool = True,
) -> Dict[str, Any]:
    slug = normalize_slug(name)
    clean_summary = " ".join(summary.strip().split())
    if not clean_summary:
        raise ValueError("Summary cannot be empty.")

    normalized_path = normalize_path_or_ref(path)
    tag_list = normalize_tags(tags)
    now = utc_now_iso()

    registry = load_registry(registry_path)
    tools: List[Dict[str, Any]] = registry["tools"]

    action = "created"
    existing_index = next(
        (idx for idx, item in enumerate(tools) if item.get("name") == slug), None
    )

    if existing_index is not None:
        action = "updated"
        prev = tools[existing_index]
        created_at = str(prev.get("created_at", now))
        if merge_tags and isinstance(prev.get("tags"), list):
            combined = set(tag_list)
            for old_tag in prev["tags"]:
                if isinstance(old_tag, str):
                    combined.update(normalize_tags(old_tag))
            tag_list = sorted(combined)
    else:
        created_at = now

    entry: Dict[str, Any] = {
        "name": slug,
        "kind": kind,
        "path": normalized_path,
        "summary": clean_summary[:200],
        "tags": tag_list,
        "origin": origin,
        "created_at": created_at,
        "updated_at": now,
    }
    clean_usage = " ".join(usage.strip().split())
    if clean_usage:
        entry["usage"] = clean_usage
    elif existing_index is not None and tools[existing_index].get("usage"):
        entry["usage"] = tools[existing_index]["usage"]

    if existing_index is not None:
        tools[existing_index] = entry
    else:
        tools.append(entry)

    save_registry_atomic(registry_path, registry)
    return {
        "status": "ok",
        "action": action,
        "registry": str(registry_path),
        "tool": entry,
    }


def remove_tool(registry_path: Path, name: str) -> Dict[str, Any]:
    slug = normalize_slug(name)
    registry = load_registry(registry_path)
    before = len(registry["tools"])
    registry["tools"] = [t for t in registry["tools"] if t.get("name") != slug]
    removed = len(registry["tools"]) < before
    if removed:
        save_registry_atomic(registry_path, registry)
    return {
        "status": "ok" if removed else "not_found",
        "action": "removed" if removed else "none",
        "name": slug,
        "registry": str(registry_path),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Persist or manage reusable tools/MCPs in the global agent registry."
    )
    parser.add_argument("--name", help="Unique tool identifier (e.g., yt-transcript)")
    parser.add_argument(
        "--kind",
        choices=VALID_KINDS,
        help="Tool category: mcp, skill, script, cli, or workflow",
    )
    parser.add_argument(
        "--path",
        help="Absolute local path or canonical repo/package identifier",
    )
    parser.add_argument(
        "--tags",
        default="",
        help="Comma-separated keywords/synonyms (e.g., 'youtube,transcript,subtitles')",
    )
    parser.add_argument(
        "--summary",
        help="One-line description of what problem the tool solves",
    )
    parser.add_argument(
        "--origin",
        choices=VALID_ORIGINS,
        default="built",
        help="How the tool entered your environment (default: built)",
    )
    parser.add_argument(
        "--usage",
        default="",
        help="Optional quick invocation command or config hint (no secrets!)",
    )
    parser.add_argument(
        "--replace-tags",
        action="store_true",
        help="Replace existing tags instead of merging when updating an entry",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        dest="list_tools",
        help="List all tools currently stored in tools.json",
    )
    parser.add_argument(
        "--remove",
        metavar="NAME",
        help="Remove a registered tool by name",
    )
    parser.add_argument(
        "--registry",
        help="Override path to tools.json (defaults to ~/.agent-registry/tools.json)",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    registry_path = resolve_registry_path(args.registry)

    try:
        if args.list_tools:
            data = load_registry(registry_path)
            out = {
                "registry": str(registry_path),
                "count": len(data["tools"]),
                "tools": data["tools"],
            }
            print(json.dumps(out, ensure_ascii=False))
            return 0

        if args.remove:
            result = remove_tool(registry_path, args.remove)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result["status"] == "ok" else 1

        missing = [
            flag
            for flag, val in (
                ("--name", args.name),
                ("--kind", args.kind),
                ("--path", args.path),
                ("--summary", args.summary),
            )
            if not val
        ]
        if missing:
            parser.error(
                f"Missing required arguments for registration: {', '.join(missing)}"
            )

        result = upsert_tool(
            registry_path,
            name=args.name,
            kind=args.kind,
            path=args.path,
            summary=args.summary,
            tags=args.tags,
            origin=args.origin,
            usage=args.usage,
            merge_tags=not args.replace_tags,
        )
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
