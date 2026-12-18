---
name: reuse-guard
description: >-
  Use before starting a new project, building a custom utility script, creating
  an MCP server, or adding a new workflow or integration. Checks local installed
  skills, MCP servers, and reusable tools first to prevent duplication; searches
  GitHub and skill registries before writing custom code; and registers newly
  created reusable tools and MCPs globally for future projects.
---

# Reuse Guard

Enforce a deterministic **"check local -> search external -> build & register"** loop before creating non-trivial scripts, integrations, skills, or MCP servers.

> **Script Path Rule:** Resolve all `./scripts/...` and `./references/...` paths relative to the directory containing this `SKILL.md` file (referred to below as `<SKILL_DIR>`), NOT the user's current working directory.

## When NOT to Trigger

Skip this workflow and proceed normally for:
- Core business logic unique to the current application or domain model.
- Trivial one-off helpers (under ~30 lines) or local refactors.
- Bug fixes, tests, or edits inside existing project files.

---

## Phase 1: Local Deduplication (Mandatory First Step)

Before proposing or coding new tooling, run the zero-dependency local scanner [scripts/scan_local.py](./scripts/scan_local.py):

```bash
python3 "<SKILL_DIR>/scripts/scan_local.py" --query "<capability or keywords>"
```

What this checks (read-only, zero secrets exposed):
1. Persistent global tool registry (`~/.agent-registry/tools.json` and `~/.agent-registry/tools/*`).
2. Workspace and user MCP configs (`.mcp.json`, `mcp_config.json`, `~/.claude.json`, `~/.cursor/mcp.json`, Antigravity/Gemini MCP dirs, etc.).
3. Installed agent skills across project and user directories, plus custom paths in `AGENT_REGISTRY_PATHS`.

**Decision after Phase 1:**
- If an existing local skill, MCP server, or script covers **>= 80%** of the need, **reuse or extend it** instead of creating a duplicate. Stop the discovery loop here.

---

## Phase 2: External Discovery (Reuse Before Build)

Only when Phase 1 finds no suitable local match, search external ecosystems before writing from scratch.

Run the read-only wrapper [scripts/search_external.py](./scripts/search_external.py) (or invoke `npx` / `gh` directly):

```bash
python3 "<SKILL_DIR>/scripts/search_external.py" --query "<concept keywords>" --limit 6
```

Under the hood, if available:
1. **Agent Skills:** Queries `npx --yes skills find "<keywords>"`.
2. **GitHub:** Queries `gh search repos "<concept>" --sort stars --limit 8 --json fullName,description,updatedAt,licenseInfo,stargazersCount,url,isArchived` (filtering out archived repos).

Read [references/decision-matrix.md](./references/decision-matrix.md) and present a concise verdict to the user:
- **`REUSE`**: Mature, permissively licensed repo, skill, or MCP fits `>= 80%` directly.
- **`FORK / ADAPT`**: Clean `50% - 79%` match (`MIT`/`Apache-2.0`/`BSD`) needing minor local adaptation.
- **`BUILD`**: No active, safe, or lightweight alternative fits the requirements.

### Security Gate (Mandatory)

**NEVER** auto-install third-party skills (`npx skills add`), MCP servers, npm/pip packages, or cloned repositories without **explicit user approval**.
Always present:
1. Source repository URL and star count.
2. SPDX license and last update date.
3. Exact command/runtime that will execute and permissions/env vars required.

Wait for the user's confirmation before installing or wiring any external code.

---

## Phase 3: Build for Reuse (Only if Verdict = `BUILD` or `FORK`)

When building a custom MCP server, CLI utility, skill, or reusable script:
- Store general-purpose tools in `~/.agent-registry/tools/<tool-name>/` instead of burying them inside a single app repository (unless the user explicitly wants it repo-local).
- Prefer standard library or minimal, pinned dependencies so the tool works reliably across environments.
- Include a concise `README.md` or `--help` entrypoint explaining inputs, outputs, and setup.

---

## Phase 4: Persist to Global Registry

After creating, forking, or installing an approved reusable tool/MCP/skill, register it with [scripts/register_tool.py](./scripts/register_tool.py) (schema documented in [references/registry-schema.md](./references/registry-schema.md)) so future sessions discover it immediately in Phase 1:

```bash
python3 "<SKILL_DIR>/scripts/register_tool.py" \
  --name "<tool-name>" \
  --kind "<mcp|skill|script|cli|workflow>" \
  --path "<absolute-path-or-owner/repo>" \
  --tags "tag1,tag2,synonym1" \
  --summary "<one-line description of the problem it solves>"
```

Include bilingual or domain synonyms in `--tags` (e.g., `"youtube,transcript,subtitles,subtitulos"`) to maximize future recall across sessions.
