---
name: reuse-guard
description: >-
  Use ONLY before creating a new reusable CLI tool, cross-project utility script
  (30+ lines), custom MCP server, or new Agent Skill. Scans local registries,
  MCP configs, and installed skills first to prevent duplicate tooling, searches
  external ecosystems behind a user-approval security gate, and registers new
  reusable tools globally. Do NOT use when starting regular application projects,
  writing app-specific business logic, fixing bugs, refactoring existing code,
  or writing one-off helpers under 30 lines.
---

# Reuse Guard

Follow a structured **"check local -> search external -> build & register"** protocol backed by zero-dependency CLI scripts before creating non-trivial reusable scripts, integrations, skills, or MCP servers.

> **Script Path Rule:** Resolve all `./scripts/...` and `./references/...` paths relative to the directory containing this `SKILL.md` file (`<SKILL_DIR>`), NOT the user's current working directory.

## Scope & Cloud Connectors Note

- **Skip immediately** if this skill was loaded for app-specific domain logic, edits/bugfixes inside an existing repo, or small one-off helpers (`< ~30` lines).
- **Cloud-hosted connectors:** Account-level SaaS connectors (such as `claude.ai` remote connectors for Gmail, Google Drive, or Notion) do not live in local disk files. Check the tools already injected in your active runtime context alongside Phase 1 disk results.

---

## Phase 1: Local Deduplication (Mandatory First Step)

Run the local scanner [scripts/scan_local.py](./scripts/scan_local.py):

```bash
python3 "<SKILL_DIR>/scripts/scan_local.py" --query "<capability or keywords>"
```

What it checks (read-only, allowlist-sanitized so secrets in `env`, `args`, or URLs never leak):
1. Persistent global registry (`~/.agent-registry/tools.json` and `~/.agent-registry/tools/*`).
   - *Note:* If `tools.json` is corrupt, `scan_local.py` exits with code `2` and reports `registry_error` instead of silently returning zero matches—alert the user rather than assuming nothing is registered.
2. OS-native workspace and user MCP configs (`.mcp.json`, `~/.claude.json` scoped to the current project, Claude Code plugins, Claude Desktop, Cursor, VS Code, Windsurf, Codex `config.toml`, and Antigravity/Gemini MCP dirs).
3. Installed `SKILL.md` directories across project, user, and plugin trees, plus `AGENT_REGISTRY_PATHS`.

**How to interpret Phase 1 results (Lexical Score vs. Functional Fit):**
- The `score` field (`0.00 - 1.00`, default threshold `0.35`) is a **lexical retrieval ranking** to shortlist candidates—it is **not** functional coverage.
- For promising candidates returned by `scan_local.py`, inspect their `summary`, `SKILL.md`, or `--help` against your concrete required inputs/outputs:
  - If an existing local tool satisfies **>= 80% of the required capabilities** (e.g., 4 of 5 needed operations), **reuse or extend it** and stop here.

---

## Phase 2: External Discovery (Reuse Before Build)

Only when Phase 1 (and active runtime connectors) provide no viable local match, query external ecosystems via [scripts/search_external.py](./scripts/search_external.py):

```bash
python3 "<SKILL_DIR>/scripts/search_external.py" --query "<concept keywords>" --limit 6
```

Under the hood (zero auto-installs):
1. **Agent Skills:** Runs locally installed `skills find` (`npx --no-install skills find`), never downloading unpinned npm packages automatically.
2. **GitHub:** Runs `gh search repos` sorted by relevance (`best-match`), reporting `pushedAt` (actual code commit date), SPDX license, and stars while excluding archived repos.

Evaluate candidates with the rubric in [references/decision-matrix.md](./references/decision-matrix.md) and present a structured verdict:
- **`REUSE`**: Permissively licensed, maintained, safe candidate satisfies `>= 80%` of required capabilities.
- **`FORK / ADAPT`**: Permissively licensed (`MIT`/`Apache-2.0`/`BSD`), small codebase satisfies `50% - 79%` and needs minor local adaptation.
- **`BUILD`**: Neither Phase 1 nor Phase 2 produced a viable `REUSE` or `FORK` candidate (all candidates had `< 50%` functional fit or failed a License, Maintenance, Footprint, or Security blocker).

### Security Gate (Mandatory)

**NEVER** auto-install third-party skills (`npx skills add`), MCP servers, npm/pip packages, or cloned repositories without **explicit user approval**.
Present:
1. Source repository URL and star count.
2. SPDX license and last code push date (`pushed`).
3. Exact command/runtime that will execute and permissions/env vars required.

Wait for explicit user confirmation before installing or enabling external code.

---

## Phase 3: Build for Reuse (Only if Verdict = `BUILD` or `FORK`)

When building or adapting a reusable MCP server, CLI utility, skill, or script:
- Place general-purpose tools in `~/.agent-registry/tools/<tool-name>/` rather than burying them inside one app repository (unless the user prefers repo-local).
- Keep dependencies minimal and pinned, and document inputs/outputs in a concise `README.md` or `--help`.

---

## Phase 4: Persist to Global Registry

After creating, forking, or installing an approved reusable tool, register it with [scripts/register_tool.py](./scripts/register_tool.py) (schema in [references/registry-schema.md](./references/registry-schema.md)):

```bash
python3 "<SKILL_DIR>/scripts/register_tool.py" \
  --name "<tool-name>" \
  --kind "<mcp|skill|script|cli|workflow>" \
  --path "<local-path-or-prefixed-uri>" \
  --tags "tag1,tag2,synonym1" \
  --summary "<one-line description of the problem it solves>"
```

- `--path` resolves local relative or `~` paths to absolute filesystem paths; for remote references without a local clone, use an explicit URI such as `https://github.com/owner/repo` or `gh:owner/repo`.
- Include English/Spanish or domain synonyms in `--tags` to maximize recall in future sessions.
