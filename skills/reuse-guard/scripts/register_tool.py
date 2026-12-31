#!/usr/bin/env python3
"""Register, update, list, or remove reusable tools in ~/.agent-registry/tools.json.

Zero external dependencies (Python 3.8+ standard library only).
Uses cross-process file locking plus atomic file replacement so concurrent
agent sessions never lose writes or corrupt the registry.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any, Dict, Iterator, List, Optional

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _common import (  # noqa: E402
    SCHEMA_VERSION,
    VALID_KINDS,
    VALID_ORIGINS,
    RegistryCorruptError,
    abs_path,
    dedupe_key,
    expand_portable_path,
    find_secret_like,
    is_external_ref,
    normalize_slug,
    normalize_tags,
    read_registry_document,
    resolve_registry_path,
    safe_slug,
    to_portable_path,
)
import _registry_ops  # noqa: E402

try:
    import fcntl  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_path_or_ref(raw_path: str, registry_path: Optional[Path] = None) -> str:
    """Resolve local relative/tilde/portable paths to absolute paths; preserve explicit URIs."""
    value = raw_path.strip()
    if not value:
        raise ValueError("Path or external reference cannot be empty.")
    if is_external_ref(value):
        return value
    return expand_portable_path(value, registry_path)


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
    """Load tools.json, failing loudly (RegistryCorruptError) on any schema violation.

    Invalid entries are never dropped silently: rewriting the file would destroy them.
    """
    data = read_registry_document(registry_path)
    if data is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "updated_at": utc_now_iso(),
            "tools": [],
        }
    schema_version = int(data.get("schema_version", SCHEMA_VERSION))
    preserved = dict(data)
    preserved["schema_version"] = schema_version
    preserved["updated_at"] = str(data.get("updated_at", utc_now_iso()))
    preserved["tools"] = [dict(item) for item in data["tools"]]
    return preserved


def _reject_secrets(field: str, value: str) -> None:
    leaked = find_secret_like(value)
    if leaked:
        preview = leaked[:6] + "..."
        raise ValueError(
            f"Refusing to store {field}: it appears to contain a credential ('{preview}'). "
            "Reference an environment variable name instead."
        )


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
    if safe_slug(entry_name) == slug_target:
        return True
    target_key = dedupe_key(raw_target)
    return bool(target_key and dedupe_key(entry_name) == target_key)


def upsert_tool(
    registry_path: Path,
    *,
    name: str,
    kind: Optional[str] = None,
    path: Optional[str] = None,
    summary: Optional[str] = None,
    tags: str = "",
    origin: Optional[str] = None,
    usage: Optional[str] = None,
    merge_tags: bool = True,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Create or partially update an entry.

    `usage=None` preserves the stored usage; `usage=""` clears it.
    """
    _reject_secrets("name", name)
    if tags:
        _reject_secrets("tags", tags)
    slug = normalize_slug(name)
    tag_list = normalize_tags(tags)
    warnings: List[str] = []
    if path is not None:
        _reject_secrets("path", path)
    if summary is not None:
        _reject_secrets("summary", summary)
    if usage is not None:
        _reject_secrets("usage", usage)

    lock_ctx = nullcontext() if dry_run else registry_lock(registry_path)
    with lock_ctx:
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
            prev_slug = safe_slug(str(prev.get("name", "")))
            if prev_slug and prev_slug != slug:
                warnings.append(
                    f"Matched existing tool '{prev_slug}' via separator-insensitive key '{dedupe_key(slug)}'."
                )
                slug = prev_slug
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
                final_path = normalize_path_or_ref(path, registry_path)
                if prev_path and final_path != prev_path:
                    warnings.append(f"Changed path from '{prev_path}' to '{final_path}'.")
                if not is_external_ref(final_path) and not Path(final_path).exists():
                    warnings.append(f"Local path '{final_path}' does not exist.")
            else:
                if not prev_path:
                    raise ValueError("Path is required when existing entry has no path.")
                final_path = normalize_path_or_ref(prev_path, registry_path)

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
            final_path = normalize_path_or_ref(path, registry_path)
            if not is_external_ref(final_path) and not Path(final_path).exists():
                warnings.append(f"Local path '{final_path}' does not exist.")
            final_summary = " ".join(summary.strip().split())[:200]
            if not final_summary:
                raise ValueError("Summary cannot be empty.")
            final_origin = origin if origin is not None else "built"
            if final_origin not in VALID_ORIGINS:
                raise ValueError(f"Invalid origin '{final_origin}'.")

        entry: Dict[str, Any] = dict(tools[existing_index]) if existing_index is not None else {}
        entry.update(
            {
                "name": slug,
                "kind": final_kind,
                "path": final_path,
                "summary": final_summary,
                "tags": tag_list,
                "origin": final_origin,
                "created_at": created_at,
                "updated_at": now,
            }
        )
        if usage is not None:
            clean_usage = " ".join(usage.strip().split())
            if clean_usage:
                entry["usage"] = clean_usage
            else:
                if existing_index is not None and tools[existing_index].get("usage"):
                    warnings.append("Cleared usage.")
                entry.pop("usage", None)

        if existing_index is not None:
            tools[existing_index] = entry
        else:
            tools.append(entry)

        if not dry_run:
            _save_registry_atomic_unlocked(registry_path, registry)

    result: Dict[str, Any] = {
        "status": "ok",
        "action": action,
        "registry": str(registry_path),
        "tool": entry,
    }
    if dry_run:
        result["dry_run"] = True
    if warnings:
        result["warnings"] = warnings
    return result


def touch_tool(registry_path: Path, name: str, dry_run: bool = False) -> Dict[str, Any]:
    """Increment reuse telemetry (`use_count` and `last_used_at`) for a registered tool."""
    slug = normalize_slug(name)
    lock_ctx = nullcontext() if dry_run else registry_lock(registry_path)
    with lock_ctx:
        registry = load_registry(registry_path)
        tools: List[Dict[str, Any]] = registry["tools"]
        idx = next(
            (i for i, item in enumerate(tools) if _matches_name(item.get("name"), name, slug)),
            None,
        )
        if idx is None:
            res_nf: Dict[str, Any] = {
                "status": "not_found",
                "action": "none",
                "name": slug,
                "registry": str(registry_path),
            }
            if dry_run:
                res_nf["dry_run"] = True
            return res_nf
        now = utc_now_iso()
        target = dict(tools[idx])
        try:
            prev_count = max(0, int(target.get("use_count", 0) or 0))
        except (TypeError, ValueError):
            prev_count = 0
        target["use_count"] = prev_count + 1
        target["last_used_at"] = now
        tools[idx] = target
        if not dry_run:
            _save_registry_atomic_unlocked(registry_path, registry)
    res_ok: Dict[str, Any] = {
        "status": "ok",
        "action": "touched",
        "registry": str(registry_path),
        "tool": target,
    }
    if dry_run:
        res_ok["dry_run"] = True
    return res_ok


def doctor_registry(registry_path: Path) -> Dict[str, Any]:
    return _registry_ops.doctor_registry(
        registry_path,
        load_registry_fn=load_registry,
    )


def prune_registry(registry_path: Path, dry_run: bool = False) -> Dict[str, Any]:
    return _registry_ops.prune_registry(
        registry_path,
        dry_run=dry_run,
        load_registry_fn=load_registry,
        save_registry_fn=_save_registry_atomic_unlocked,
        registry_lock_fn=registry_lock,
    )


def export_portable_registry(registry_path: Path) -> Dict[str, Any]:
    return _registry_ops.export_portable_registry(
        registry_path,
        load_registry_fn=load_registry,
    )


def import_portable_registry(
    registry_path: Path, import_file: Path, dry_run: bool = False
) -> Dict[str, Any]:
    return _registry_ops.import_portable_registry(
        registry_path,
        import_file,
        dry_run=dry_run,
        load_registry_fn=load_registry,
        save_registry_fn=_save_registry_atomic_unlocked,
        registry_lock_fn=registry_lock,
        reject_secrets_fn=_reject_secrets,
        normalize_path_fn=normalize_path_or_ref,
        matches_name_fn=_matches_name,
        utc_now_fn=utc_now_iso,
    )


def import_discovered_tools(
    registry_path: Path,
    project_dir: Optional[str] = None,
    kind_filter: Optional[str] = None,
    dry_run: bool = False,
    include_project: bool = False,
) -> Dict[str, Any]:
    return _registry_ops.import_discovered_tools(
        registry_path,
        project_dir=project_dir,
        kind_filter=kind_filter,
        dry_run=dry_run,
        include_project=include_project,
        load_registry_fn=load_registry,
        upsert_tool_fn=upsert_tool,
    )


def remove_tool(registry_path: Path, name: str, dry_run: bool = False) -> Dict[str, Any]:
    slug = normalize_slug(name)
    lock_ctx = nullcontext() if dry_run else registry_lock(registry_path)
    with lock_ctx:
        registry = load_registry(registry_path)
        before = len(registry["tools"])
        registry["tools"] = [
            t
            for t in registry["tools"]
            if not _matches_name(t.get("name"), name, slug)
        ]
        removed = len(registry["tools"]) < before
        if removed and not dry_run:
            _save_registry_atomic_unlocked(registry_path, registry)
    out: Dict[str, Any] = {
        "status": "ok" if removed else "not_found",
        "action": "removed" if removed else "none",
        "name": slug,
        "registry": str(registry_path),
    }
    if dry_run:
        out["dry_run"] = True
    return out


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
        default=None,
        help="Optional quick invocation command or config hint (never include secrets!). "
        "Pass an empty string (--usage \"\") to clear a stored usage.",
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
        "--touch",
        metavar="NAME",
        help="Record a reuse hit (`use_count` + `last_used_at`) for a registered tool",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="Audit tools.json for corruption, broken local paths, duplicate slugs, or secrets",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Remove entries whose local filesystem path no longer exists",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview registry mutations without writing to tools.json",
    )
    parser.add_argument(
        "--export",
        action="store_true",
        dest="export_portable",
        help="Export tools.json with portable $AGENT_REGISTRY_HOME and ~ paths",
    )
    parser.add_argument(
        "--import-file",
        metavar="FILE",
        help="Merge entries from a portable exported JSON file into tools.json",
    )
    parser.add_argument(
        "--import-discovered",
        action="store_true",
        help="Bootstrap tools.json by importing discovered local MCPs, user skills, and tools/* dirs",
    )
    parser.add_argument(
        "--include-project",
        action="store_true",
        help="Include project-scoped MCPs/skills when running --import-discovered (excluded by default)",
    )
    parser.add_argument(
        "--project-dir",
        default=None,
        help="Workspace directory for --import-discovered (defaults to CWD)",
    )
    parser.add_argument(
        "--registry",
        help="Override path to tools.json (defaults to ~/.agent-registry/tools.json)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.dry_run and (args.doctor or args.list_tools or args.export_portable):
        parser.error("--dry-run cannot be combined with read-only flags (--doctor, --list, --export).")
    registry_path = resolve_registry_path(args.registry)

    try:
        if args.doctor:
            report = doctor_registry(registry_path)
            print(json.dumps(report, ensure_ascii=False))
            return 0 if report["healthy"] else 1

        if args.prune:
            result = prune_registry(registry_path, dry_run=args.dry_run)
            print(json.dumps(result, ensure_ascii=False))
            return 0

        if args.export_portable:
            exported = export_portable_registry(registry_path)
            print(json.dumps(exported, indent=2, ensure_ascii=False))
            return 0

        if args.import_file:
            result = import_portable_registry(
                registry_path, abs_path(args.import_file), dry_run=args.dry_run
            )
            print(json.dumps(result, ensure_ascii=False))
            return 0

        if args.import_discovered:
            result = import_discovered_tools(
                registry_path,
                project_dir=args.project_dir,
                kind_filter=args.kind,
                dry_run=args.dry_run,
                include_project=args.include_project,
            )
            print(json.dumps(result, ensure_ascii=False))
            return 0

        if args.touch:
            result = touch_tool(registry_path, args.touch, dry_run=args.dry_run)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result["status"] == "ok" else 1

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
            result = remove_tool(registry_path, args.remove, dry_run=args.dry_run)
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
            dry_run=args.dry_run,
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
