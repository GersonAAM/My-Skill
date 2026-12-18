#!/usr/bin/env python3
"""Register, update, list, or remove reusable tools in ~/.agent-registry/tools.json.

Zero external dependencies (Python 3.8+ standard library only).
Uses cross-process file locking plus atomic file replacement so concurrent
agent sessions never lose writes or corrupt the registry.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any, Dict, Iterator, List, Optional
import unicodedata

try:
    import fcntl  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

SCHEMA_VERSION = 1
VALID_KINDS = ("mcp", "skill", "script", "cli", "workflow")
VALID_ORIGINS = ("built", "installed", "forked")
SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
EXTERNAL_REF_PATTERN = re.compile(
    r"^(?:https?://|[a-zA-Z][a-zA-Z0-9+.-]*://|(?:gh|github|npm|pypi|cargo):)",
    re.IGNORECASE,
)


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


def safe_slug(raw_name: str) -> str:
    try:
        return normalize_slug(raw_name)
    except ValueError:
        return raw_name.strip().lower()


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
    """Resolve local relative/tilde paths to absolute paths; preserve explicit URIs."""
    value = raw_path.strip()
    if not value:
        raise ValueError("Path or external reference cannot be empty.")
    if EXTERNAL_REF_PATTERN.match(value):
        return value
    abs_expanded = os.path.abspath(os.path.expanduser(value))
    return str(Path(abs_expanded).resolve())


def resolve_registry_path(explicit_path: Optional[str] = None) -> Path:
    if explicit_path:
        return Path(os.path.abspath(os.path.expanduser(explicit_path))).resolve()
    env_file = os.environ.get("AGENT_REGISTRY_FILE", "").strip()
    if env_file:
        return Path(os.path.abspath(os.path.expanduser(env_file))).resolve()
    env_home = os.environ.get("AGENT_REGISTRY_HOME", "").strip()
    base_dir = (
        Path(os.path.abspath(os.path.expanduser(env_home)))
        if env_home
        else Path.home() / ".agent-registry"
    )
    return Path(os.path.abspath(str(base_dir / "tools.json"))).resolve()


@contextmanager
def registry_lock(registry_path: Path, timeout_sec: float = 10.0) -> Iterator[None]:
    """Cross-platform exclusive file lock protecting read-modify-write cycles."""
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = registry_path.parent / f".{registry_path.name}.lock"
    deadline = time.monotonic() + timeout_sec

    if fcntl is not None:
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out waiting for registry lock '{lock_file}'."
                        )
                    time.sleep(0.02)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
        return

    if msvcrt is not None:  # pragma: no cover - Windows
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out waiting for registry lock '{lock_file}'."
                        )
                    time.sleep(0.02)
            yield
        finally:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            os.close(fd)
        return

    # Fallback atomic lockfile creation
    acquired_fd: Optional[int] = None
    try:
        while True:
            try:
                acquired_fd = os.open(
                    str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
                )
                break
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out waiting for registry lock '{lock_file}'."
                    )
                time.sleep(0.02)
        yield
    finally:
        if acquired_fd is not None:
            os.close(acquired_fd)
            try:
                os.unlink(lock_file)
            except OSError:
                pass


def load_registry(registry_path: Path) -> Dict[str, Any]:
    if not registry_path.exists():
        return {
            "schema_version": SCHEMA_VERSION,
            "updated_at": utc_now_iso(),
            "tools": [],
        }
    try:
        raw = registry_path.read_text(encoding="utf-8")
        if not raw.strip():
            raise RuntimeError(f"Registry file '{registry_path}' is empty.")
        data = json.loads(raw)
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


def _save_registry_atomic_unlocked(registry_path: Path, payload: Dict[str, Any]) -> None:
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    payload["schema_version"] = SCHEMA_VERSION
    payload["updated_at"] = utc_now_iso()
    payload["tools"] = sorted(
        payload.get("tools", []), key=lambda item: safe_slug(str(item.get("name", "")))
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
        # Retry os.replace briefly for Windows NTFS / Defender transient handle locks (WinError 5/32)
        last_err: Optional[OSError] = None
        for attempt in range(30):
            try:
                os.replace(tmp_name, registry_path)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.015 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def _matches_name(entry_name: Any, raw_target: str, slug_target: str) -> bool:
    if not isinstance(entry_name, str) or not entry_name.strip():
        return False
    if entry_name.strip().lower() == raw_target.strip().lower():
        return True
    return safe_slug(entry_name) == slug_target


def upsert_tool(
    registry_path: Path,
    *,
    name: str,
    kind: Optional[str] = None,
    path: Optional[str] = None,
    summary: Optional[str] = None,
    tags: str = "",
    origin: Optional[str] = None,
    usage: str = "",
    merge_tags: bool = True,
) -> Dict[str, Any]:
    slug = normalize_slug(name)
    tag_list = normalize_tags(tags)
    warnings: List[str] = []

    with registry_lock(registry_path):
        registry = load_registry(registry_path)
        tools: List[Dict[str, Any]] = registry["tools"]
        now = utc_now_iso()

        existing_index = next(
            (
                idx
                for idx, item in enumerate(tools)
                if _matches_name(item.get("name"), name, slug)
            ),
            None,
        )

        if existing_index is not None:
            action = "updated"
            prev = tools[existing_index]
            created_at = str(prev.get("created_at", now))

            prev_kind = str(prev.get("kind", "script"))
            if kind is not None:
                if kind not in VALID_KINDS:
                    raise ValueError(f"Invalid kind '{kind}'.")
                if kind != prev_kind:
                    warnings.append(f"Changed kind from '{prev_kind}' to '{kind}'.")
                final_kind = kind
            else:
                final_kind = prev_kind

            prev_path = str(prev.get("path", ""))
            if path is not None and path.strip():
                final_path = normalize_path_or_ref(path)
                if prev_path and final_path != prev_path:
                    warnings.append(f"Changed path from '{prev_path}' to '{final_path}'.")
            else:
                if not prev_path:
                    raise ValueError("Path is required when existing entry has no path.")
                final_path = prev_path

            if summary is not None and summary.strip():
                final_summary = " ".join(summary.strip().split())[:200]
            else:
                final_summary = str(prev.get("summary", "")).strip()
                if not final_summary:
                    raise ValueError("Summary cannot be empty.")

            prev_origin = str(prev.get("origin", "built"))
            if origin is not None:
                if origin not in VALID_ORIGINS:
                    raise ValueError(f"Invalid origin '{origin}'.")
                final_origin = origin
            else:
                final_origin = prev_origin if prev_origin in VALID_ORIGINS else "built"

            if merge_tags and isinstance(prev.get("tags"), list):
                combined = set(tag_list)
                for old_tag in prev["tags"]:
                    if isinstance(old_tag, str):
                        combined.update(normalize_tags(old_tag))
                tag_list = sorted(combined)
        else:
            action = "created"
            created_at = now
            missing = [
                label
                for label, val in (
                    ("--kind", kind),
                    ("--path", path),
                    ("--summary", summary),
                )
                if not val or not str(val).strip()
            ]
            if missing:
                raise ValueError(
                    f"Missing required fields for new tool '{slug}': {', '.join(missing)}"
                )
            assert kind is not None and path is not None and summary is not None
            if kind not in VALID_KINDS:
                raise ValueError(f"Invalid kind '{kind}'.")
            final_kind = kind
            final_path = normalize_path_or_ref(path)
            final_summary = " ".join(summary.strip().split())[:200]
            if not final_summary:
                raise ValueError("Summary cannot be empty.")
            final_origin = origin if origin is not None else "built"
            if final_origin not in VALID_ORIGINS:
                raise ValueError(f"Invalid origin '{final_origin}'.")

        entry: Dict[str, Any] = {
            "name": slug,
            "kind": final_kind,
            "path": final_path,
            "summary": final_summary,
            "tags": tag_list,
            "origin": final_origin,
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

        _save_registry_atomic_unlocked(registry_path, registry)

    result: Dict[str, Any] = {
        "status": "ok",
        "action": action,
        "registry": str(registry_path),
        "tool": entry,
    }
    if warnings:
        result["warnings"] = warnings
    return result


def remove_tool(registry_path: Path, name: str) -> Dict[str, Any]:
    slug = normalize_slug(name)
    with registry_lock(registry_path):
        registry = load_registry(registry_path)
        before = len(registry["tools"])
        registry["tools"] = [
            t
            for t in registry["tools"]
            if not _matches_name(t.get("name"), name, slug)
        ]
        removed = len(registry["tools"]) < before
        if removed:
            _save_registry_atomic_unlocked(registry_path, registry)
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
        default=None,
        help="Tool category: mcp, skill, script, cli, or workflow (required on create)",
    )
    parser.add_argument(
        "--path",
        default=None,
        help="Local path (resolved to absolute) or prefixed URI (https://..., gh:owner/repo, npm:pkg)",
    )
    parser.add_argument(
        "--tags",
        default="",
        help="Comma-separated keywords/synonyms (e.g., 'youtube,transcript,subtitles')",
    )
    parser.add_argument(
        "--summary",
        default=None,
        help="One-line description of what problem the tool solves (required on create)",
    )
    parser.add_argument(
        "--origin",
        choices=VALID_ORIGINS,
        default=None,
        help="How the tool entered your environment (defaults to 'built' on create, preserved on update)",
    )
    parser.add_argument(
        "--usage",
        default="",
        help="Optional quick invocation command or config hint (never include secrets!)",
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
        help="Remove a registered tool by name (case-insensitive)",
    )
    parser.add_argument(
        "--registry",
        help="Override path to tools.json (defaults to ~/.agent-registry/tools.json)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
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

        if not args.name:
            parser.error("Provide --name (or use --list / --remove).")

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
    except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
        print(
            json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
