# Global Tool Registry Schema (`tools.json`)

`reuse-guard` persists reusable scripts, skills, CLI wrappers, and MCP servers in a local JSON file so any AI coding agent can discover previously built or approved tools across projects.

## File Locations

- **Default Registry File:** `~/.agent-registry/tools.json`
  - Override via environment variable `AGENT_REGISTRY_FILE` or CLI flag `--registry <path>`.
- **Lock File:** `~/.agent-registry/.tools.json.lock`
  - Used automatically by `register_tool.py` for cross-process exclusive locking (`fcntl` on Unix/macOS, `msvcrt` on Windows).
- **Recommended Shared Tool Directory:** `~/.agent-registry/tools/<tool-name>/`
  - Override base directory via `AGENT_REGISTRY_HOME` (defaults to `~/.agent-registry`).
- **Additional Auto-Discovery Paths:** Set `AGENT_REGISTRY_PATHS` to an OS-delimited list of directories or config files (`:` on Linux/macOS, `;` on Windows).

---

## JSON Structure (`schema_version: 1`)

```json
{
  "schema_version": 1,
  "updated_at": "2026-12-26T17:30:00Z",
  "tools": [
    {
      "name": "yt-transcript",
      "kind": "mcp",
      "path": "/home/user/.agent-registry/tools/yt-transcript",
      "summary": "Fetches and cleans YouTube video transcripts and subtitles with timestamps",
      "tags": [
        "captions",
        "subtitles",
        "subtitulos",
        "transcript",
        "youtube"
      ],
      "origin": "built",
      "usage": "uvx --from ~/.agent-registry/tools/yt-transcript yt-transcript-mcp",
      "use_count": 4,
      "last_used_at": "2026-12-26T17:30:00Z",
      "created_at": "2026-12-18T16:00:00Z",
      "updated_at": "2026-12-26T17:00:00Z"
    }
  ]
}
```

## Field Reference

### Root Object

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | `integer` | Yes | Always `1` for this specification. |
| `updated_at` | `string` | Yes | ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) of the last write. |
| `tools` | `array<Tool>` | Yes | Sorted list of registered tool entries, keyed uniquely by normalized `name`. |

### `Tool` Entry Object

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `name` | `string` | Yes | Normalized lowercase slug (`^[a-z0-9][a-z0-9._-]*$`), matched case-insensitively on update/remove/touch. |
| `kind` | `string` | On create | One of: `mcp`, `skill`, `script`, `cli`, `workflow`. Optional on partial update (preserved). |
| `path` | `string` | On create | Local path (resolved to absolute; portable `$AGENT_REGISTRY_HOME/...` supported) or clean URI (`https://...`, `gh:owner/repo`, `npm:pkg`). |
| `summary` | `string` | On create | Concise single-line description (max 200 chars) of **what problem it solves**. Optional on partial update. |
| `tags` | `array<string>` | Yes | Deduplicated, sorted, accent-folded lowercase keywords (merged on update unless `--replace-tags` is set). |
| `origin` | `string` | No | `"built"` (default on create), `"installed"`, or `"forked"`. Returned by `scan_local.py` and preserved on updates. |
| `usage` | `string` | No | Optional invocation command or config hint (returned directly by `scan_local.py`; must never contain secrets). Pass `--usage ""` to clear it. |
| `use_count` | `integer` | No | Optional reuse counter incremented via `register_tool.py --touch <name>` and used to tie-break equal lexical scores. |
| `last_used_at` | `string` | No | Optional ISO-8601 UTC timestamp updated by `--touch <name>`. |
| `created_at` | `string` | Yes | ISO-8601 UTC timestamp when first registered. |
| `updated_at` | `string` | Yes | ISO-8601 UTC timestamp when last updated. |

---

## Lifecycle & Maintenance Operations (`register_tool.py`)

- **Telemetry (`--touch <name>`):** Increments `use_count` and stamps `last_used_at` so frequently reused tools sort ahead of ties in `scan_local.py`.
- **Health Audit (`--doctor`):** Checks `tools.json` for schema corruption, broken local filesystem paths, duplicate slugs, or accidental secrets (exits `0` if healthy, `1` if issues exist).
- **Cleanup (`--prune [--dry-run]`):** Removes registered entries whose local filesystem path no longer exists on disk.
- **Portable Sync (`--export` / `--import-file <file>`):** Exports paths under `AGENT_REGISTRY_HOME` as `$AGENT_REGISTRY_HOME/...` and user home paths as `~/...` for cross-machine dotfiles sharing, re-expanding them on import.
- **Bootstrap (`--import-discovered`):** Populates `tools.json` from existing local MCP configs, user skills, and `~/.agent-registry/tools/*` folders.

---

## Integrity, Concurrency & Security Guarantees

1. **Cross-Process Lock + Atomic Replace:** `register_tool.py` acquires an exclusive lock on `.tools.json.lock` across the entire **read → modify → write** cycle, then writes to a sibling temporary file with `os.fsync()` + `os.replace()` (with Windows NTFS transient lock retries).
2. **Safe Partial Upserts:** Updating an existing tool preserves `origin`, `kind`, `path`, `summary`, `usage`, `use_count`, and `last_used_at` unless explicitly changed, and emits `"warnings"` if `kind` or `path` is mutated.
3. **Fail-Loud Corruption & Missing-Path Detection:** If `tools.json` is unreadable or broken (UTF-8 BOM tolerated), `scan_local.py` exits with code `2` and `register_tool.py` refuses to overwrite it. Missing local paths are flagged with `"exists": false` and `"warnings"` during scans.
4. **Zero Secret Exposure:** `register_tool.py` rejects `path`, `summary`, and `usage` values containing credential tokens (`sk-…`, `ghp_…`, `glpat-…`, `npm_…`, `pypi-…`, `hf_…`, `AIza…`, `xoxb-…`, `Bearer …`), Slack/Discord webhook URLs, credentialed URIs (`scheme://user:pass@host` or `?api_key=…`), and `--api-key=…` assignments (while permitting `$ENV_VAR` placeholders). `scan_local.py` also applies defense-in-depth redaction on read.
