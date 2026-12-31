# Reuse Guard (`reuse-guard`)

[![CI](https://github.com/GersonAAM/My-Skill/actions/workflows/ci.yml/badge.svg)](https://github.com/GersonAAM/My-Skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B%20(stdlib%20only)-3776AB.svg)](https://www.python.org/)
[![Agent Skills Standard](https://img.shields.io/badge/Agent%20Skills-Compatible-10B981.svg)](https://agentskills.io)

**Stop your AI coding agents from reinventing reusable tools, scripts, skills, and MCP servers across projects.**

`reuse-guard` is an open-standard **Agent Skill & Plugin** that guides coding agents through a structured **"Check Local → Search External → Audit & Gate → Build & Register"** protocol before creating a new reusable CLI tool, cross-project utility script (`30+` lines), custom MCP server, or Agent Skill.

Instead of inflating the prompt with a massive instruction file, `reuse-guard` delegates local discovery, external registry queries, static Security Gate audits, lifecycle hooks, and persistent registration to fast, **zero-dependency Python 3.8+ standard-library scripts**.

---

## Quick Install

Install across **Claude Code, Cursor, Antigravity, Gemini CLI, Codex, Windsurf, GitHub Copilot, Zed, Cline/Roo, and OpenCode** using the open `skills` CLI:

```bash
npx skills add GersonAAM/My-Skill
```

Or install globally for your user profile:

```bash
npx skills add GersonAAM/My-Skill -g
```

<details>
<summary><strong>Manual Skill Installation (Per Agent)</strong></summary>

Clone the repository and copy (or symlink) `skills/reuse-guard` into your agent's skills directory:

```bash
git clone https://github.com/GersonAAM/My-Skill.git

# Google Antigravity (Global)
mkdir -p ~/.gemini/config/skills && cp -R My-Skill/skills/reuse-guard ~/.gemini/config/skills/reuse-guard

# Gemini CLI (Global)
mkdir -p ~/.gemini/skills && cp -R My-Skill/skills/reuse-guard ~/.gemini/skills/reuse-guard

# Claude Code
mkdir -p ~/.claude/skills && cp -R My-Skill/skills/reuse-guard ~/.claude/skills/reuse-guard

# Cursor
mkdir -p ~/.cursor/skills && cp -R My-Skill/skills/reuse-guard ~/.cursor/skills/reuse-guard

# OpenAI Codex CLI
mkdir -p ~/.codex/skills && cp -R My-Skill/skills/reuse-guard ~/.codex/skills/reuse-guard

# OpenCode
mkdir -p ~/.config/opencode/skills && cp -R My-Skill/skills/reuse-guard ~/.config/opencode/skills/reuse-guard

# GitHub Copilot / Windsurf / Universal .agents (Workspace or Global)
mkdir -p ~/.agents/skills && cp -R My-Skill/skills/reuse-guard ~/.agents/skills/reuse-guard
```
</details>

<details>
<summary><strong>Plugin Installation (Includes Optional Lifecycle Hooks)</strong></summary>

`reuse-guard` also ships dual plugin manifests (`plugin.json` + `.claude-plugin/plugin.json`) with optional `hooks.json` lifecycle handlers (`SessionStart` cross-project registry summary + `PreToolUse` Security Gate for unpinned `npx -y`, `skills add`, and `curl | sh`):

```bash
# Google Antigravity Plugin (Global)
mkdir -p ~/.gemini/config/plugins && cp -R My-Skill ~/.gemini/config/plugins/reuse-guard
```
</details>

---

## Why `reuse-guard`?

AI coding assistants lack persistent cross-project memory of the scripts, skills, and MCP servers you already built or configured:
1. **Silent Duplication:** You ask for a YouTube transcript utility in Project B, forgetting you already built `yt-transcript` in Project A.
2. **Missed Ecosystem Tools:** Agents write fragile 400-line integrations from scratch when a permissively licensed MCP server or skill already exists.
3. **Token Waste, Stale Caches & Secret Risk:** Broad skills trigger on trivial edits, stale/disabled MCP entries cause false matches, and naive config scanners leak tokens stored in MCP `args`, wrappers, URLs, or `env` blocks.

### Technical Design Highlights

- **Cross-Platform Read-Only Auto-Discovery (`scan_local.py`):** Scans `~/.agent-registry/tools.json` (surfacing `usage`, checking missing local paths, and failing loudly with `exit 2` if corrupt) alongside real OS-native configs on **Linux, macOS, and Windows** (UTF-8 BOM & JSONC safe):
  - **Enabled MCP configs:** `.mcp.json`, `~/.claude.json` (strictly scoped to the active project path, honoring per-project disablement), Claude Code plugins (`installed_plugins.json`), Claude Desktop, Cursor, VS Code / Insiders, Cline & Roo Code, Windsurf, Zed (`context_servers`), OpenCode (`opencode.json` / `opencode.jsonc`), GitHub Copilot (`~/.copilot/mcp-config.json`), OpenAI Codex (`config.toml`), and Antigravity/Gemini MCP configs (automatically pruning stale plugin schema caches and merging `<plugin>_<server>` namespaces).
  - **Command Wrapper Unwrapping & Allowlist Redaction:** Unwraps `/usr/bin/env`, `cmd /c`, `wsl`, `bash -c`, and `powershell -Command` while **never** reading `env`/`headers`, stripping credentials/query/fragments from URLs, and only recording verified package/script basenames so positional API keys can never leak.
  - **Installed Skills & Manifests:** Discovers `SKILL.md` directories plus `.agents/skills.json` and `plugins.json` manifests (supporting `entries`, `inherits`, `include_only`, and `exclude`), scoping proprietary IDE built-in skills via `--client`.
- **Zero External Dependencies (True Python 3.8+):** Pure standard library across all scripts (`scan_local.py`, `search_external.py`, `inspect_candidate.py`, `register_tool.py`, `hook_handler.py`).
- **Resilient External Search (`search_external.py`):** Discovers locally cached `skills` binaries without 15-second `npx` hangs, queries `gh search repos` with automatic **stdlib `urllib.request` fallback to GitHub's REST API** when `gh` is absent or unauthenticated, queries the **Official MCP Registry** (`registry.modelcontextprotocol.io`), and translates Spanish queries to English automatically.
- **Static Security Gate Auditor (`inspect_candidate.py`):** Audits external GitHub repositories, local directories, and **npm, PyPI, or Official MCP Registry packages** without cloning or running code—checking SPDX license compatibility, `pushedAt` recency, repository ownership, exact version pinning, OSV.dev CVEs, direct dependency counts, and `preinstall`/`postinstall`, `setup.py`, or `curl | sh` red flags.
- **Full Registry Lifecycle (`register_tool.py`):** Cross-process locked atomic upserts, `--touch` reuse telemetry, `--doctor` health checks, `--prune` broken-path cleanup, `--import-discovered` bootstrap, and `--export` / `--import-file` portable `$AGENT_REGISTRY_HOME` dotfiles sync.

---

## How the 4-Phase Protocol Works

```text
User requests a new reusable CLI / script (30+ LOC) / skill / MCP server
                      │
                      ▼
     ┌────────────────────────────────┐
     │ Phase 1: Local Deduplication   │──── Functional fit >= 80% ──▶ Reuse / Extend + --touch
     │ (scan_local.py + runtime tools)│
     └───────────────┬────────────────┘
                     │ No viable local match
                     ▼
     ┌────────────────────────────────┐
     │ Phase 2: External Discovery    │──── REUSE / FORK ───▶ inspect_candidate.py + Security Gate
     │ (search_external.py + Matrix)  │                                      │
     └───────────────┬────────────────┘                                      │ User Approved
                     │ Verdict = BUILD                                       │
                     ▼                                                       │
     ┌────────────────────────────────┐                                      │
     │ Phase 3: Build for Reuse       │                                      │
     │ (~/.agent-registry/tools/<id>) │                                      │
     └───────────────┬────────────────┘                                      │
                     │                                                       │
                     ▼                                                       ▼
     ┌─────────────────────────────────────────────────────────────────────────┐
     │ Phase 4: Persist & Maintain Global Registry (register_tool.py)          │
     │ Locked atomic upsert + --doctor / --prune / portable --export           │
     └─────────────────────────────────────────────────────────────────────────┘
```

---

## Repository Structure

```text
My-Skill/
├── README.md                              # Overview, installation, and CLI reference
├── LICENSE                                # MIT License
├── plugin.json                            # Native Antigravity / Gemini plugin manifest
├── hooks.json                             # Antigravity SessionStart & PreToolUse Security Gate hooks
├── hooks/
│   └── hooks.json                         # Claude Code plugin lifecycle hooks (${CLAUDE_PLUGIN_ROOT})
├── .claude-plugin/
│   └── plugin.json                        # Claude Code plugin manifest
├── .agents/
│   └── skills.json                        # Workspace skill discovery manifest
├── skills/
│   └── reuse-guard/
│       ├── SKILL.md                       # Narrow frontmatter trigger + 4-phase protocol
│       ├── references/
│       │   ├── registry-schema.md         # JSON schema v1, locking, doctor/prune & portable sync
│       │   └── decision-matrix.md         # Functional fit rubric & Security Gate checklist
│       └── scripts/
│           ├── _common.py                 # Shared slug/tag/HTTP/secret/EN-ES helpers
│           ├── _discovery.py              # Cross-OS registry, skill & plugin discovery
│           ├── _discovery_mcp.py          # MCP JSON/JSONC and TOML config extraction
│           ├── _hook_shell.py             # Shell pipeline lexing & npm spec helpers
│           ├── _inspect_packages.py       # npm, PyPI, MCP Registry & OSV.dev audits
│           ├── _registry_ops.py           # doctor/prune/export/import registry ops
│           ├── _sanitize.py               # Allowlist URL & MCP command wrapper sanitization
│           ├── _scoring.py                # Bilingual stemming, noise filtering & fuzzy scoring
│           ├── scan_local.py              # Local Phase 1 scanner CLI entrypoint
│           ├── search_external.py         # Concurrent `skills`, GitHub (gh + REST) & MCP Registry search
│           ├── inspect_candidate.py       # Read-only static auditor for license, deps & install hooks
│           ├── register_tool.py           # Locked atomic upsert/touch/doctor/prune/export/import
│           └── hook_handler.py            # Fast SessionStart inventory & PreToolUse Security Gate hook
└── tests/
    ├── _helpers.py                        # Shared module loader and repo constants
    ├── test_core.py                       # Core discovery, security, AST & CLI tests
    └── test_regressions.py                # Regression, package audit & lifecycle hook tests (56 total)
```

---

## CLI Scripts Reference

### 1. Scan Local Environment (`scan_local.py`)

```bash
# Compact JSON output (default for LLMs, top 5 lexical candidates including `usage` hints)
python3 skills/reuse-guard/scripts/scan_local.py --query "youtube subtitles"

# Human-readable table output (bilingual query example)
python3 skills/reuse-guard/scripts/scan_local.py --query "subtítulos youtube" --format table

# Audit every active discovered tool, skill, and MCP server (scoped to a specific client)
python3 skills/reuse-guard/scripts/scan_local.py --list-all --client claude --format table
```

### 2. Search External Ecosystems (`search_external.py`)

```bash
# Concurrent read-only lookup across local `skills`, GitHub (gh or REST fallback), and MCP Registry
python3 skills/reuse-guard/scripts/search_external.py --query "mcp postgres" --format table
```

### 3. Audit an External Candidate Before User Approval (`inspect_candidate.py`)

```bash
# Static check of SPDX license, pushedAt age, dependency count, and install-hook red flags
python3 skills/reuse-guard/scripts/inspect_candidate.py --target "modelcontextprotocol/servers" --format markdown

# Audit npm, PyPI, or official MCP Registry packages (repo ownership, version pin, OSV.dev CVEs)
python3 skills/reuse-guard/scripts/inspect_candidate.py --target "npm:@modelcontextprotocol/server-postgres@0.6.2" --expected-repo "modelcontextprotocol/servers" --format markdown
python3 skills/reuse-guard/scripts/inspect_candidate.py --target "pypi:fastmcp==0.4.1" --format markdown
python3 skills/reuse-guard/scripts/inspect_candidate.py --target "mcp:io.github.acme/postgres-mcp" --format markdown
```

### 4. Register, Audit, Sync, or Prune Tools (`register_tool.py`)

```bash
# Register a reusable tool (rejects embedded secrets in --path, --summary, and --usage)
python3 skills/reuse-guard/scripts/register_tool.py \
  --name "yt-transcript" \
  --kind "mcp" \
  --path "~/.agent-registry/tools/yt-transcript" \
  --origin "built" \
  --tags "youtube,transcript,subtitles,subtitulos" \
  --summary "Fetches and cleans YouTube video transcripts with timestamps" \
  --usage "uvx --from ~/.agent-registry/tools/yt-transcript yt-transcript-mcp"

# Record a reuse hit (`use_count` + `last_used_at`)
python3 skills/reuse-guard/scripts/register_tool.py --touch "yt-transcript"

# Audit registry health or prune deleted local tool paths
python3 skills/reuse-guard/scripts/register_tool.py --doctor
python3 skills/reuse-guard/scripts/register_tool.py --prune --dry-run

# Bootstrap tools.json from existing local discoveries or export portable paths for dotfiles
python3 skills/reuse-guard/scripts/register_tool.py --import-discovered
python3 skills/reuse-guard/scripts/register_tool.py --export > portable-tools.json
```

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AGENT_REGISTRY_HOME` | `~/.agent-registry` | Base folder for `tools.json` and shared `tools/<name>/` directories. |
| `AGENT_REGISTRY_FILE` | `~/.agent-registry/tools.json` | Override exact path to the JSON registry file. |
| `AGENT_REGISTRY_PATHS` | *(unset)* | Extra directories, JSON configs, or TOML files to scan (`:` on Unix, `;` on Windows). |
| `GITHUB_TOKEN` / `GH_TOKEN` | *(unset)* | Optional token used by stdlib GitHub REST fallbacks for higher rate limits. |
| `REUSE_GUARD_HOOKS` | `1` | Set to `0` to disable `SessionStart` and `PreToolUse` plugin hooks at runtime. |

---

## Resumen en Español

`reuse-guard` evita que tus agentes de IA reescriban desde cero herramientas CLI, scripts reutilizables (`30+` líneas), skills o servidores MCP que ya tienes configurados localmente o que ya existen en la comunidad:

1. **Activación acotada + Modo Plugin opcional:** `SKILL.md` excluye lógica de negocio normal y helpers `< 30` líneas; además, `plugin.json` y `hooks.json` aportan memoria instantánea al iniciar sesión (`SessionStart`) y protección del Security Gate (`PreToolUse`).
2. **Fase 1 (`scan_local.py`):** Descubre `tools.json` (incluyendo `usage` y avisos de rutas faltantes), configs MCP activas en Claude, Cursor, VS Code, Antigravity, Gemini CLI, Codex, Windsurf, Zed, OpenCode, Copilot y Cline/Roo (filtrando servidores deshabilitados, cachés huérfanas de plugins, wrappers `cmd /c` o `env`, y BOM UTF-8) con **sanitización estricta por lista blanca**.
3. **Fase 2 (`search_external.py` + `inspect_candidate.py`):** Busca en paralelo en `skills` local (sin cuelgues de `npx`), GitHub (`gh` o fallback HTTP nativo con `urllib.request`) y el Registro Oficial de MCP, traduciendo consultas en español y auditando licencias SPDX, dependencias y hooks peligrosos (`postinstall`, `setup.py`, `curl | sh`) antes de pedir confirmación en el **Security Gate**.
4. **Fases 3 y 4 (`register_tool.py`):** Escritura atómica con bloqueo entre procesos, rechazo de secretos en `--path`/`--summary`/`--usage`, telemetría de uso (`--touch`), diagnóstico (`--doctor`), limpieza (`--prune`) y sincronización portable (`--export` / `--import-file`).

### Ejecutar pruebas

```bash
python3 -m unittest discover -s tests -v
```

---

## License

Released under the [MIT License](./LICENSE).
