# Global Tool Registry Schema (`tools.json`)

`reuse-guard` persists reusable scripts, skills, CLI wrappers, and MCP servers in a local JSON file so any AI coding agent can discover previously built or approved tools across projects.

## File Locations

- **Default Registry File:** `~/.agent-registry/tools.json`
  - Override via environment variable `AGENT_REGISTRY_FILE` or CLI flag `--registry <path>`.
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
        "transcript",
        "video",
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
| `tools` | `array<Tool>` | Yes | Sorted list of registered tool entries, keyed uniquely by `name`. |

### `Tool` Entry Object

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `name` | `string` | Yes | Normalized lowercase slug (`^[a-z0-9][a-z0-9._-]*$`), unique across the registry. |
| `kind` | `string` | Yes | One of: `mcp`, `skill`, `script`, `cli`, `workflow`. |
| `path` | `string` | Yes | Absolute local path (expanded from `~` if local) or canonical repository/package identifier (`owner/repo`). |
| `summary` | `string` | Yes | Concise single-line description (max ~160 chars) focused on **what capability or problem it solves**. |
| `tags` | `array<string>` | Yes | Deduplicated, sorted, accent-folded lowercase keywords describing domain, inputs, and synonyms. |
| `origin` | `string` | No | `"built"` (authored locally, default), `"installed"` (third-party), or `"forked"` (adapted from upstream). |
| `usage` | `string` | No | Optional short invocation command or config snippet. |
| `created_at` | `string` | Yes | ISO-8601 UTC timestamp when first registered. |
| `updated_at` | `string` | Yes | ISO-8601 UTC timestamp when last updated. |

---

## Integrity & Security Rules

1. **Atomic Updates:** Writers (`register_tool.py`) MUST write to a sibling temporary file in the same directory and use `os.replace()` so concurrent agent sessions cannot corrupt `tools.json`.
2. **No Secrets:** Never store API keys, bearer tokens, passwords, or raw environment variable values in `tools.json` or `usage`.
3. **Read-Only Auto-Discovery:** `scan_local.py` merges entries from `tools.json` in memory with read-only discoveries from local MCP configurations (`.mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json`, etc.) and local `SKILL.md` directories without modifying external config files or exposing MCP `env` values.
