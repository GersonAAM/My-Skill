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
    """Audit tools.json for corruption, broken local paths, duplicate slugs, or leaked secrets."""
    if not registry_path.exists():
        return {
            "status": "ok",
            "healthy": True,
            "exists": False,
            "registry": str(registry_path),
            "total": 0,
            "missing_paths": [],
            "issues": [],
        }
    try:
        registry = load_registry(registry_path)
    except RegistryCorruptError as exc:
        return {
            "status": "issues_found",
            "healthy": False,
            "exists": True,
            "registry": str(registry_path),
            "total": 0,
            "missing_paths": [],
            "issues": [{"type": "corrupt_registry", "detail": str(exc)}],
        }

    missing_paths: List[Dict[str, str]] = []
    issues: List[Dict[str, str]] = []
    seen_slugs: Dict[str, str] = {}

    for idx, entry in enumerate(registry["tools"]):
        raw_name = str(entry.get("name", "")).strip()
        if not raw_name:
            issues.append({"type": "missing_name", "detail": f"Entry #{idx} has empty name."})
            continue
        dkey = dedupe_key(raw_name) or safe_slug(raw_name)
        if dkey in seen_slugs:
            issues.append(
                {
                    "type": "duplicate_slug",
                    "name": raw_name,
                    "detail": f"Collides with '{seen_slugs[dkey]}' under dedupe key '{dkey}'.",
                }
            )
        else:
            seen_slugs[dkey] = raw_name

        kind = str(entry.get("kind", "")).strip()
        if kind not in VALID_KINDS:
            issues.append(
                {"type": "invalid_kind", "name": raw_name, "detail": f"Invalid kind '{kind}'."}
            )
        raw_path = str(entry.get("path", "")).strip()
        if not raw_path:
            issues.append({"type": "missing_path_field", "name": raw_name, "detail": "Empty path."})
        elif not is_external_ref(raw_path):
            resolved = expand_portable_path(raw_path, registry_path)
            if not Path(resolved).exists():
                missing_paths.append({"name": raw_name, "path": resolved})

        for field in ("path", "summary", "usage"):
            val = str(entry.get(field, "")).strip()
            if val and find_secret_like(val):
                issues.append(
                    {
                        "type": "secret_detected",
                        "name": raw_name,
                        "detail": f"Field '{field}' appears to contain a credential.",
                    }
                )
        raw_tags = entry.get("tags")
        if isinstance(raw_tags, list):
            for tag_val in raw_tags:
                if isinstance(tag_val, str) and find_secret_like(tag_val):
                    issues.append(
                        {
                            "type": "secret_detected",
                            "name": raw_name,
                            "detail": "Field 'tags' appears to contain a credential.",
                        }
                    )
                    break

    healthy = not missing_paths and not issues
    return {
        "status": "ok" if healthy else "issues_found",
        "healthy": healthy,
        "exists": True,
        "registry": str(registry_path),
        "total": len(registry["tools"]),
        "missing_paths": missing_paths,
        "issues": issues,
    }


def prune_registry(registry_path: Path, dry_run: bool = False) -> Dict[str, Any]:
    """Remove registered tools whose local filesystem path no longer exists."""
    removed_entries: List[Dict[str, str]] = []
    lock_ctx = nullcontext() if dry_run else registry_lock(registry_path)
    with lock_ctx:
        registry = load_registry(registry_path)
        kept: List[Dict[str, Any]] = []
        for entry in registry["tools"]:
            raw_path = str(entry.get("path", "")).strip()
            if raw_path and not is_external_ref(raw_path):
                resolved = expand_portable_path(raw_path, registry_path)
                if not Path(resolved).exists():
                    removed_entries.append(
                        {"name": str(entry.get("name", "")), "path": resolved}
                    )
                    continue
            kept.append(entry)
        if removed_entries and not dry_run:
            registry["tools"] = kept
            _save_registry_atomic_unlocked(registry_path, registry)
    return {
        "status": "ok",
        "action": "dry_run" if dry_run else "pruned",
        "dry_run": dry_run,
        "registry": str(registry_path),
        "removed_count": len(removed_entries),
        "removed": removed_entries,
    }


def export_portable_registry(registry_path: Path) -> Dict[str, Any]:
    """Export tools.json with portable `$AGENT_REGISTRY_HOME` and `~` path prefixes."""
    registry = load_registry(registry_path)
    portable_tools: List[Dict[str, Any]] = []
    for entry in registry["tools"]:
        copied = dict(entry)
        raw_path = str(copied.get("path", "")).strip()
        if raw_path:
            copied["path"] = to_portable_path(raw_path, registry_path)
        portable_tools.append(copied)
    exported = dict(registry)
    exported["schema_version"] = registry.get("schema_version", SCHEMA_VERSION)
    exported["updated_at"] = registry["updated_at"]
    exported["tools"] = portable_tools
    return exported


def import_portable_registry(
    registry_path: Path, import_file: Path, dry_run: bool = False
) -> Dict[str, Any]:
    """Atomically validate and merge all entries from a portable JSON registry file in one write."""
    incoming = read_registry_document(import_file)
    if incoming is None:
        raise ValueError(f"Import file '{import_file}' does not exist.")

    now = utc_now_iso()
    prepared_entries: List[Dict[str, Any]] = []

    # Phase 1: Validate EVERY entry before touching tools.json so partial imports can never happen
    for idx, entry in enumerate(incoming["tools"]):
        raw_name = str(entry.get("name", "")).strip()
        raw_kind = str(entry.get("kind", "")).strip()
        raw_path = str(entry.get("path", "")).strip()
        raw_summary = " ".join(str(entry.get("summary", "")).strip().split())[:200]
        missing = [
            fname
            for fname, val in (
                ("name", raw_name),
                ("kind", raw_kind),
                ("path", raw_path),
                ("summary", raw_summary),
            )
            if not val
        ]
        if missing:
            raise ValueError(
                f"Invalid entry #{idx} in '{import_file}': missing required field(s) {', '.join(missing)}."
            )
        if raw_kind not in VALID_KINDS:
            raise ValueError(
                f"Invalid entry #{idx} ('{raw_name}') in '{import_file}': invalid kind '{raw_kind}'."
            )
        raw_origin = entry.get("origin")
        if raw_origin is None or str(raw_origin).strip() == "":
            origin_val = "installed"
        else:
            origin_val = str(raw_origin).strip()
            if origin_val not in VALID_ORIGINS:
                raise ValueError(
                    f"Invalid entry #{idx} ('{raw_name}') in '{import_file}': invalid origin '{origin_val}'."
                )

        raw_tags = entry.get("tags", [])
        if not isinstance(raw_tags, list):
            raise ValueError(
                f"Invalid entry #{idx} ('{raw_name}') in '{import_file}': 'tags' must be a list."
            )
        tags_csv = ",".join(t for t in raw_tags if isinstance(t, str))

        usage_raw = entry.get("usage")
        usage_val = " ".join(usage_raw.strip().split()) if isinstance(usage_raw, str) else None

        _reject_secrets("name", raw_name)
        _reject_secrets("path", raw_path)
        _reject_secrets("summary", raw_summary)
        if tags_csv:
            _reject_secrets("tags", tags_csv)
        if usage_val:
            _reject_secrets("usage", usage_val)

        slug = normalize_slug(raw_name)
        norm_tags = normalize_tags(tags_csv)
        norm_path = normalize_path_or_ref(raw_path, registry_path)

        raw_created = entry.get("created_at")
        created_at = (
            str(raw_created).strip()
            if isinstance(raw_created, str) and raw_created.strip()
            else now
        )
        raw_use_count = entry.get("use_count", 0)
        try:
            use_count = max(0, int(raw_use_count or 0))
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Invalid entry #{idx} ('{raw_name}') in '{import_file}': invalid 'use_count'."
            ) from exc
        raw_last_used = entry.get("last_used_at")
        last_used_at = (
            str(raw_last_used).strip()
            if isinstance(raw_last_used, str) and raw_last_used.strip()
            else ""
        )

        known_entry_keys = {
            "name",
            "kind",
            "path",
            "summary",
            "tags",
            "origin",
            "usage",
            "created_at",
            "updated_at",
            "use_count",
            "last_used_at",
        }
        extra_fields: Dict[str, Any] = {}
        for extra_k, extra_v in entry.items():
            if extra_k not in known_entry_keys:
                if isinstance(extra_v, str):
                    _reject_secrets(extra_k, extra_v)
                extra_fields[extra_k] = extra_v

        prepared_entries.append(
            {
                "raw_name": raw_name,
                "slug": slug,
                "kind": raw_kind,
                "path": norm_path,
                "summary": raw_summary,
                "tags": norm_tags,
                "origin": origin_val,
                "usage": usage_val,
                "created_at": created_at,
                "use_count": use_count,
                "last_used_at": last_used_at,
                "extra_fields": extra_fields,
            }
        )

    # Phase 2: Merge all validated entries in memory and write tools.json once
    imported_names: List[str] = []
    lock_ctx = nullcontext() if dry_run else registry_lock(registry_path)
    with lock_ctx:
        registry = load_registry(registry_path)
        tools: List[Dict[str, Any]] = registry["tools"]

        for item in prepared_entries:
            existing_index = next(
                (
                    i
                    for i, existing in enumerate(tools)
                    if _matches_name(existing.get("name"), item["raw_name"], item["slug"])
                ),
                None,
            )
            if existing_index is not None:
                prev = tools[existing_index]
                final_slug = safe_slug(str(prev.get("name", ""))) or item["slug"]
                merged_tags = set(item["tags"])
                if isinstance(prev.get("tags"), list):
                    for old_tag in prev["tags"]:
                        if isinstance(old_tag, str):
                            merged_tags.update(normalize_tags(old_tag))
                prev_created = str(prev.get("created_at", "")).strip()
                final_created = (
                    min(prev_created, item["created_at"])
                    if prev_created and item["created_at"]
                    else (prev_created or item["created_at"] or now)
                )
                try:
                    prev_count = max(0, int(prev.get("use_count", 0) or 0))
                except (TypeError, ValueError):
                    prev_count = 0
                final_count = max(prev_count, item["use_count"])
                prev_last = str(prev.get("last_used_at", "")).strip()
                final_last = max(prev_last, item["last_used_at"])
                final_usage = (
                    item["usage"]
                    if item["usage"] is not None
                    else (str(prev["usage"]).strip() if isinstance(prev.get("usage"), str) else "")
                )
                new_entry: Dict[str, Any] = dict(prev)
            else:
                final_slug = item["slug"]
                merged_tags = set(item["tags"])
                final_created = item["created_at"]
                final_count = item["use_count"]
                final_last = item["last_used_at"]
                final_usage = item["usage"] or ""
                new_entry = {}

            new_entry.update(item["extra_fields"])
            new_entry.update(
                {
                    "name": final_slug,
                    "kind": item["kind"],
                    "path": item["path"],
                    "summary": item["summary"],
                    "tags": sorted(merged_tags),
                    "origin": item["origin"],
                    "created_at": final_created,
                    "updated_at": now,
                }
            )
            if final_usage:
                new_entry["usage"] = final_usage
            else:
                new_entry.pop("usage", None)
            if final_count > 0:
                new_entry["use_count"] = final_count
            if final_last:
                new_entry["last_used_at"] = final_last

            if existing_index is not None:
                tools[existing_index] = new_entry
            else:
                tools.append(new_entry)
            imported_names.append(final_slug)

        if prepared_entries and not dry_run:
            _save_registry_atomic_unlocked(registry_path, registry)

    out: Dict[str, Any] = {
        "status": "ok",
        "action": "dry_run" if dry_run else "imported_file",
        "registry": str(registry_path),
        "imported_count": len(imported_names),
        "imported": imported_names,
    }
    if dry_run:
        out["dry_run"] = True
    return out


def import_discovered_tools(
    registry_path: Path,
    project_dir: Optional[str] = None,
    kind_filter: Optional[str] = None,
    dry_run: bool = False,
    include_project: bool = False,
) -> Dict[str, Any]:
    """Bootstrap tools.json from local unregistered tools, user skills, and user MCP configs.

    Project-scoped MCP configs and workspace skills (`project-mcp`, `project-skill`) are
    excluded by default so ephemeral repo configs do not pollute global tools.json.
    """
    import scan_local as _scan_local

    proj = abs_path(project_dir or os.getcwd())
    raw_entries = _scan_local.load_registered_tools(registry_path)
    discovered_entries = _scan_local.scan_default_targets(proj, Path.home())
    discovered_entries.extend(_scan_local.collect_custom_paths([], project_dir=proj))
    excluded_sources = {"registry", "builtin-skill"}
    if not include_project:
        excluded_sources.update({"project-mcp", "project-skill"})
    filtered_entries = [
        e for e in (raw_entries + discovered_entries)
        if str(e.get("source", "")) not in ({"builtin-skill"} if include_project else {"builtin-skill", "project-mcp", "project-skill"})
    ]
    catalog = _scan_local.deduplicate_tools(filtered_entries, include_self=False)

    existing_doc = load_registry(registry_path)
    existing_keys = {dedupe_key(str(t.get("name", ""))) for t in existing_doc["tools"]}
    imported: List[str] = []

    for item in catalog:
        src = str(item.get("source", ""))
        if src in excluded_sources:
            continue
        kind = str(item.get("kind", "script")).strip()
        if kind not in VALID_KINDS or (kind_filter and kind != kind_filter):
            continue
        try:
            slug = normalize_slug(str(item.get("name", "")))
        except ValueError:
            continue
        dkey = dedupe_key(slug)
        if dkey in existing_keys:
            continue
        tags_csv = ",".join(item.get("tags", []))
        origin = "built" if src == "registry-dir" else "installed"
        upsert_tool(
            registry_path,
            name=slug,
            kind=kind,
            path=str(item.get("path", "")),
            summary=str(item.get("summary", "")) or f"Discovered {kind} ({slug})",
            tags=tags_csv,
            origin=origin,
            dry_run=dry_run,
        )
        existing_keys.add(dkey)
        imported.append(slug)

    out: Dict[str, Any] = {
        "status": "ok",
        "action": "dry_run" if dry_run else "imported_discovered",
        "registry": str(registry_path),
        "imported_count": len(imported),
        "imported": sorted(imported),
    }
    if dry_run:
        out["dry_run"] = True
    return out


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
