"""Maintenance and portable sync operations for Reuse Guard's global registry (`tools.json`).

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

from contextlib import nullcontext
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from _common import (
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
    safe_slug,
    to_portable_path,
)

LoadRegistryFn = Callable[[Path], Dict[str, Any]]
SaveRegistryFn = Callable[[Path, Dict[str, Any]], None]
RegistryLockFn = Callable[..., Any]
RejectSecretsFn = Callable[[str, str], None]
NormalizePathFn = Callable[[str, Optional[Path]], str]
MatchesNameFn = Callable[[Any, str, str], bool]
UtcNowFn = Callable[[], str]
UpsertToolFn = Callable[..., Dict[str, Any]]


def doctor_registry(
    registry_path: Path,
    *,
    load_registry_fn: LoadRegistryFn,
) -> Dict[str, Any]:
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
        registry = load_registry_fn(registry_path)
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


def prune_registry(
    registry_path: Path,
    dry_run: bool = False,
    *,
    load_registry_fn: LoadRegistryFn,
    save_registry_fn: SaveRegistryFn,
    registry_lock_fn: RegistryLockFn,
) -> Dict[str, Any]:
    """Remove registered tools whose local filesystem path no longer exists."""
    removed_entries: List[Dict[str, str]] = []
    lock_ctx = nullcontext() if dry_run else registry_lock_fn(registry_path)
    with lock_ctx:
        registry = load_registry_fn(registry_path)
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
            save_registry_fn(registry_path, registry)
    return {
        "status": "ok",
        "action": "dry_run" if dry_run else "pruned",
        "dry_run": dry_run,
        "registry": str(registry_path),
        "removed_count": len(removed_entries),
        "removed": removed_entries,
    }


def export_portable_registry(
    registry_path: Path,
    *,
    load_registry_fn: LoadRegistryFn,
) -> Dict[str, Any]:
    """Export tools.json with portable `$AGENT_REGISTRY_HOME` and `~` path prefixes."""
    registry = load_registry_fn(registry_path)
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
    registry_path: Path,
    import_file: Path,
    dry_run: bool = False,
    *,
    load_registry_fn: LoadRegistryFn,
    save_registry_fn: SaveRegistryFn,
    registry_lock_fn: RegistryLockFn,
    reject_secrets_fn: RejectSecretsFn,
    normalize_path_fn: NormalizePathFn,
    matches_name_fn: MatchesNameFn,
    utc_now_fn: UtcNowFn,
) -> Dict[str, Any]:
    """Atomically validate and merge all entries from a portable JSON registry file in one write."""
    incoming = read_registry_document(import_file)
    if incoming is None:
        raise ValueError(f"Import file '{import_file}' does not exist.")

    now = utc_now_fn()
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

        reject_secrets_fn("name", raw_name)
        reject_secrets_fn("path", raw_path)
        reject_secrets_fn("summary", raw_summary)
        if tags_csv:
            reject_secrets_fn("tags", tags_csv)
        if usage_val:
            reject_secrets_fn("usage", usage_val)

        slug = normalize_slug(raw_name)
        norm_tags = normalize_tags(tags_csv)
        norm_path = normalize_path_fn(raw_path, registry_path)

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
                    reject_secrets_fn(extra_k, extra_v)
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
    lock_ctx = nullcontext() if dry_run else registry_lock_fn(registry_path)
    with lock_ctx:
        registry = load_registry_fn(registry_path)
        tools: List[Dict[str, Any]] = registry["tools"]

        for item in prepared_entries:
            existing_index = next(
                (
                    i
                    for i, existing in enumerate(tools)
                    if matches_name_fn(existing.get("name"), item["raw_name"], item["slug"])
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
            save_registry_fn(registry_path, registry)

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
    *,
    load_registry_fn: LoadRegistryFn,
    upsert_tool_fn: UpsertToolFn,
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

    existing_doc = load_registry_fn(registry_path)
    existing_keys = {dedupe_key(str(t.get("name", ""))) for t in existing_doc["tools"]}
    imported: List[str] = []
    skipped: List[Dict[str, str]] = []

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
        try:
            upsert_tool_fn(
                registry_path,
                name=slug,
                kind=kind,
                path=str(item.get("path", "")),
                summary=str(item.get("summary", "")) or f"Discovered {kind} ({slug})",
                tags=tags_csv,
                origin=origin,
                dry_run=dry_run,
            )
        except ValueError as exc:
            skipped.append({"name": slug, "reason": str(exc)})
            continue
        existing_keys.add(dkey)
        imported.append(slug)

    out: Dict[str, Any] = {
        "status": "ok",
        "action": "dry_run" if dry_run else "imported_discovered",
        "registry": str(registry_path),
        "imported_count": len(imported),
        "imported": sorted(imported),
    }
    if skipped:
        out["skipped_count"] = len(skipped)
        out["skipped"] = skipped
    if dry_run:
        out["dry_run"] = True
    return out
