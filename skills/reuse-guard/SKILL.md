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

What it checks (read-only, allowlist-sanitized so secrets in `env`, `args`, wrappers, or URLs never leak):
1. Persistent global registry (`~/.agent-registry/tools.json` and `~/.agent-registry/tools/*`), returning stored `usage` hints and flagging stale entries (`"exists": false`).
   - *Note:* If `tools.json` is corrupt, `scan_local.py` exits with code `2` and reports `registry_error`—alert the user rather than assuming nothing is registered.
2. Enabled workspace and user MCP configs across Claude Code/Desktop, Cursor, VS Code/Insiders, Antigravity, Gemini CLI, Codex `config.toml`, Windsurf, Zed, OpenCode, GitHub Copilot, and Cline/Roo (ignoring disabled entries and stale plugin schema caches).
3. Installed `SKILL.md` directories and `.agents/skills.json` / `plugins.json` manifests across workspace, user, and plugin trees, plus `AGENT_REGISTRY_PATHS`.

**How to interpret Phase 1 results (Lexical Score vs. Functional Fit):**
- `score` (`0.00 - 1.00`, default threshold `0.35`) is a **lexical retrieval ranking**, not functional coverage.
- Inspect shortlisted candidates (`usage`, `summary`, `SKILL.md`, or `--help`) against your required inputs/outputs:
  - If an existing local tool satisfies **>= 80% of the required capabilities**, **reuse or extend it**, record reuse via `python3 "<SKILL_DIR>/scripts/register_tool.py" --touch "<tool-name>"` (if registered), and stop here.

---

## Phase 2: External Discovery (Reuse Before Build)

Only when Phase 1 (and active runtime connectors) yield no viable local match, query external ecosystems via [scripts/search_external.py](./scripts/search_external.py):

```bash
python3 "<SKILL_DIR>/scripts/search_external.py" --query "<concept keywords>" --limit 6
```

Under the hood (zero auto-installs, concurrent lookups):
1. **Agent Skills:** Runs locally installed/cached `skills find` (`--no-install`), never downloading unpinned npm packages automatically.
2. **GitHub:** Runs `gh search repos` (falling back automatically to Python `urllib.request` against GitHub's public REST API when `gh` is missing or unauthenticated), reporting `pushedAt`, SPDX license, and stars while excluding archived repos.
3. **Official MCP Registry:** Queries `registry.modelcontextprotocol.io` read-only via `urllib.request`.

Audit shortlisted external candidates before recommending `REUSE` or `FORK` using [scripts/inspect_candidate.py](./scripts/inspect_candidate.py) and [references/decision-matrix.md](./references/decision-matrix.md):

```bash
python3 "<SKILL_DIR>/scripts/inspect_candidate.py" --target "<owner/repo|npm:pkg@ver|pypi:pkg==ver|mcp:name>" --format markdown
```

Pass `--expected-repo <owner/repo>` when auditing `npm:`, `pypi:`, or `mcp:` targets to verify repository ownership; OSV.dev is queried for known vulnerabilities on pinned package versions.

### Security Gate (Mandatory)

**NEVER** auto-install third-party skills (`npx skills add`), MCP servers, npm/pip packages, or cloned repositories without **explicit user approval**. Present the proposal template from `inspect_candidate.py` / [references/decision-matrix.md](./references/decision-matrix.md) (§3) and wait for confirmation.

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
  --path "<local-path-or-clean-uri>" \
  --origin "<built|installed|forked>" \
  --tags "tag1,tag2,synonym1" \
  --summary "<one-line description of the problem it solves>" \
  --usage "<optional invocation hint without secrets>"
```

- Pass `--origin installed` for approved third-party tools, `--origin forked` for adapted forks, or `--origin built` for newly authored tools.
- `--path`, `--tags`, `--summary`, and `--usage` reject credential-like tokens, webhooks, and URIs with embedded passwords/API keys; reference environment variable names (`$API_KEY`) instead.
- Use `--doctor` to audit broken paths or `--prune` to clean deleted local tools.
