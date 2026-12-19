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
  "updated_at": "2026-12-18T17:30:00Z",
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
      "created_at": "2026-12-18T16:00:00Z",
      "updated_at": "2026-12-18T17:30:00Z"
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
| `name` | `string` | Yes | Normalized lowercase slug (`^[a-z0-9][a-z0-9._-]*$`), matched case-insensitively on update/remove. |
| `kind` | `string` | On create | One of: `mcp`, `skill`, `script`, `cli`, `workflow`. Optional on partial update (preserved). |
| `path` | `string` | On create | Local path (automatically resolved to absolute) or explicit URI (`https://...`, `gh:owner/repo`, `npm:pkg`). |
| `summary` | `string` | On create | Concise single-line description (max 200 chars) of **what problem it solves**. Optional on partial update. |
| `tags` | `array<string>` | Yes | Deduplicated, sorted, accent-folded lowercase keywords (merged on update unless `--replace-tags` is set). |
| `origin` | `string` | No | `"built"` (default on create), `"installed"`, or `"forked"`. Preserved automatically on partial updates. |
| `usage` | `string` | No | Optional short invocation command or config hint (must never contain secrets). Pass `--usage ""` to clear it. |
| `created_at` | `string` | Yes | ISO-8601 UTC timestamp when first registered. |
| `updated_at` | `string` | Yes | ISO-8601 UTC timestamp when last updated. |

---

## Integrity, Concurrency & Security Guarantees

1. **Cross-Process Lock + Atomic Replace:** `register_tool.py` acquires an exclusive lock on `.tools.json.lock` across the entire **read → modify → write** cycle, then writes to a sibling temporary file with `os.fsync()` + `os.replace()`. Concurrent agents never overwrite each other's registrations.
2. **Safe Partial Upserts:** Updating an existing tool (e.g., adding tags via `--name yt-transcript --tags "chapters"`) preserves `origin`, `kind`, `path`, `summary`, and `usage` unless explicitly changed (an explicit `--usage ""` clears `usage`), and emits `"warnings"` if `kind` or `path` is mutated.
3. **Fail-Loud Corruption Detection:** If `tools.json` exists on disk but contains invalid JSON or a broken schema (including any `tools` element that is not a JSON object), `scan_local.py` exits with code `2` and emits `registry_error`, and `register_tool.py` refuses to write instead of silently dropping the invalid entries.
4. **Zero Secret Exposure:** Never store API keys, tokens, or credentials in `tools.json`; `register_tool.py` rejects `summary`/`usage` values containing credential-like tokens (`sk-…`, `ghp_…`, `xoxb-…`, `Bearer <token>`, …). During read-only auto-discovery of external MCP configs, `scan_local.py` never reads `env` or `headers`, strips `userinfo`/`path`/`query`/`fragment` from URLs (keeping only `scheme://host[:port]`), and uses a strict package/script allowlist for command arguments so positional tokens cannot leak.
