# Reuse Guard (`reuse-guard`)

[![CI](https://github.com/GersonAAM/My-Skill/actions/workflows/ci.yml/badge.svg)](https://github.com/GersonAAM/My-Skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B%20(stdlib%20only)-3776AB.svg)](https://www.python.org/)
[![Agent Skills Standard](https://img.shields.io/badge/Agent%20Skills-Compatible-10B981.svg)](https://agentskills.io)

**Stop your AI coding agents from reinventing reusable tools and MCP servers across projects.**

`reuse-guard` is an open-standard **Agent Skill** that guides coding agents through a structured **"Check Local → Search External → Build & Register"** protocol before creating a new reusable CLI tool, cross-project utility script (`30+` lines), custom MCP server, or Agent Skill.

Instead of inflating the prompt with a massive instruction file, `reuse-guard` delegates local discovery, external registry queries, and persistent registration to fast, **zero-dependency Python 3.8+ standard-library scripts**.

---

## Quick Install

Install across **Claude Code, Cursor, Antigravity, Gemini CLI, Codex, Windsurf, GitHub Copilot, and OpenCode** using the open `skills` CLI:

```bash
npx skills add GersonAAM/My-Skill
```

Or install globally for your user profile:

```bash
npx skills add GersonAAM/My-Skill -g
```

<details>
<summary><strong>Manual Installation (Per Agent)</strong></summary>

Clone the repository and copy (or symlink) `skills/reuse-guard` into your agent's skills directory:

```bash
git clone https://github.com/GersonAAM/My-Skill.git

# Claude Code
mkdir -p ~/.claude/skills && cp -R My-Skill/skills/reuse-guard ~/.claude/skills/reuse-guard

# Cursor
mkdir -p ~/.cursor/skills && cp -R My-Skill/skills/reuse-guard ~/.cursor/skills/reuse-guard

# OpenAI Codex CLI
mkdir -p ~/.codex/skills && cp -R My-Skill/skills/reuse-guard ~/.codex/skills/reuse-guard

# Google Antigravity / Gemini CLI / Windsurf / Universal .agents
mkdir -p ~/.agents/skills && cp -R My-Skill/skills/reuse-guard ~/.agents/skills/reuse-guard
```
</details>

---

## Why `reuse-guard`?

AI coding assistants lack persistent cross-project memory of the scripts, skills, and MCP servers you already built or configured:
1. **Silent Duplication:** You ask for a YouTube transcript utility in Project B, forgetting you already built `yt-transcript` in Project A.
2. **Missed Ecosystem Tools:** Agents write fragile 400-line integrations from scratch when a permissively licensed MCP server or skill already exists.
3. **Token Waste & Secret Risk:** Broad skills trigger on trivial edits, and naive config scanners leak tokens stored in MCP `args`, URLs, or `env` blocks.

### Technical Design Highlights

- **Cross-Platform Read-Only Auto-Discovery (`scan_local.py`):** Scans `~/.agent-registry/tools.json` (failing loudly with `exit 2` if corrupt so duplicates aren't built by mistake) alongside real OS-native configs on **Linux, macOS, and Windows**:
  - Workspace & global MCP configs: `.mcp.json`, `~/.claude.json` (strictly scoped to the active project path), Claude Code plugins (`~/.claude/plugins`), Claude Desktop, Cursor, VS Code / VS Code Insiders (`mcp.json`), Windsurf, Zed (`context_servers`), OpenAI Codex (`config.toml`), and Antigravity/Gemini MCP directories.
  - Installed `SKILL.md` directories across workspace, user, and plugin trees, plus custom `AGENT_REGISTRY_PATHS`.
- **Allowlist Secret Redaction:** Never reads `env` or `headers`. Strips `userinfo` (`user:pass@`), path tokens, `?query`, and `#fragment` from remote MCP URLs (keeping only `scheme://host[:port]`), and only records verified package/script basenames from `args` so positional API keys (`node server.js sk-live-...`) can never leak.
- **Zero External Dependencies (True Python 3.8+):** Pure standard library (`argparse`, `difflib`, `json`, `pathlib`, `subprocess`, `tempfile`, `unicodedata`, `urllib.parse`, plus `fcntl`/`msvcrt` file locking). No `venv` or `pip install`.
- **High-Precision Bilingual & Typo-Tolerant Retrieval:** Coherent English/Spanish stemming, curated synonym clusters, and `difflib` typo tolerance match `"subtítulos youtube"` to `yt-transcript` without false positives on broad terms like `"media server"`.
- **No Unpinned `npx -y` Execution:** `search_external.py` invokes locally installed `skills` (`npx --no-install skills find`) by default and queries `gh search repos` by relevance using actual commit dates (`pushedAt`). Third-party installation always requires explicit user approval via the **Security Gate**.
- **Concurrency-Safe Registry (`register_tool.py`):** Protects the full read-modify-write cycle with an exclusive cross-process file lock + atomic `os.replace()`, supports partial tag/metadata updates without clobbering `origin` or `kind`, and resolves relative local paths unambiguously.

---

## How the 4-Phase Protocol Works

```text
User requests a new reusable CLI / script (30+ LOC) / skill / MCP server
                      │
                      ▼
     ┌────────────────────────────────┐
     │ Phase 1: Local Deduplication   │──── Functional fit >= 80% ──▶ Reuse / Extend Local Tool
     │ (scan_local.py + runtime tools)│
     └───────────────┬────────────────┘
                     │ No viable local match
                     ▼
     ┌────────────────────────────────┐
     │ Phase 2: External Discovery    │──── REUSE / FORK ───▶ Security Gate (User Approval)
     │ (search_external.py + Matrix)  │                             │
     └───────────────┬────────────────┘                             │ Approved
                     │ Verdict = BUILD                              │
                     ▼                                              │
     ┌────────────────────────────────┐                             │
     │ Phase 3: Build for Reuse       │                             │
     │ (~/.agent-registry/tools/<id>) │                             │
     └───────────────┬────────────────┘                             │
                     │                                              │
                     ▼                                              ▼
     ┌────────────────────────────────────────────────────────────────┐
     │ Phase 4: Persist to Global Registry (register_tool.py)         │
     │ Locked + atomic update to ~/.agent-registry/tools.json         │
     └────────────────────────────────────────────────────────────────┘
```

### Known Scope & Limitations
- **Trigger Guardrails:** Embedded directly in `SKILL.md`'s frontmatter `description` so agents do **not** activate `reuse-guard` when starting normal app projects, writing business logic, fixing bugs, or writing small `< 30`-line helpers.
- **Cloud-Hosted SaaS Connectors:** Remote account-level connectors (e.g., `claude.ai` web connectors for Gmail, Google Drive, or Notion) are managed server-side and do not exist in local files on disk; `SKILL.md` instructs the agent to check its active runtime tool declarations alongside `scan_local.py`.

---

## Repository Structure

```text
My-Skill/
├── README.md                              # Overview, installation, and CLI reference
├── LICENSE                                # MIT License
├── skills/
│   └── reuse-guard/
│       ├── SKILL.md                       # Narrow frontmatter trigger + 4-phase protocol
│       ├── references/
│       │   ├── registry-schema.md         # JSON schema v1, locking & partial upsert rules
│       │   └── decision-matrix.md         # Functional fit rubric & Security Gate checklist
│       └── scripts/
│           ├── _common.py                 # Shared slug/tag/registry/secret helpers
│           ├── scan_local.py              # Cross-OS read-only local registry/MCP/skill scanner
│           ├── search_external.py         # Read-only wrapper over local `skills` & `gh` CLIs
│           └── register_tool.py           # Locked atomic upsert/list/remove for tools.json
└── tests/
    └── test_reuse_guard.py                # Zero-dependency unittest suite
```

---

## CLI Scripts Reference

### 1. Scan Local Environment (`scan_local.py`)

```bash
# Compact JSON output (default for LLMs, top 5 lexical candidates)
python3 skills/reuse-guard/scripts/scan_local.py --query "youtube subtitles"

# Human-readable table output (bilingual query example)
python3 skills/reuse-guard/scripts/scan_local.py --query "subtítulos youtube" --format table

# Audit every discovered tool, skill, and MCP server on your machine
python3 skills/reuse-guard/scripts/scan_local.py --list-all --format table
```

### 2. Search External Ecosystems (`search_external.py`)

```bash
# Queries local `skills` CLI (--no-install) and `gh search repos` (relevance + pushedAt)
python3 skills/reuse-guard/scripts/search_external.py --query "mcp postgres" --format table
```

### 3. Register or Update a Reusable Tool (`register_tool.py`)

```bash
# Create a new entry (relative local paths resolve to absolute; use gh:owner/repo or https:// for remote)
python3 skills/reuse-guard/scripts/register_tool.py \
  --name "yt-transcript" \
  --kind "mcp" \
  --path "~/.agent-registry/tools/yt-transcript" \
  --tags "youtube,transcript,subtitles,subtitulos" \
  --summary "Fetches and cleans YouTube video transcripts with timestamps"

# Partial update: append new tags without repeating --kind, --path, or --summary
python3 skills/reuse-guard/scripts/register_tool.py \
  --name "yt-transcript" \
  --tags "chapters,captions"
```

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AGENT_REGISTRY_HOME` | `~/.agent-registry` | Base folder for `tools.json` and shared `tools/<name>/` directories. |
| `AGENT_REGISTRY_FILE` | `~/.agent-registry/tools.json` | Override exact path to the JSON registry file. |
| `AGENT_REGISTRY_PATHS` | *(unset)* | Extra directories, JSON configs, or TOML files to scan (`:` on Unix, `;` on Windows). |

---

## Resumen en Español

`reuse-guard` evita que tus agentes de IA reescriban desde cero herramientas CLI, scripts reutilizables (`30+` líneas), skills o servidores MCP que ya tienes configurados localmente o que ya existen en la comunidad:

1. **Activación acotada desde el frontmatter:** La `description` excluye explícitamente inicio de proyectos normales, lógica de negocio propia de la app, corrección de bugs y helpers menores a 30 líneas para no gastar tokens innecesarios.
2. **Fase 1 (`scan_local.py`):** Descubre en modo solo-lectura `~/.agent-registry/tools.json` (fallando explícitamente si el JSON está corrupto), servidores MCP multiplataforma (`.mcp.json`, `~/.claude.json` filtrado al proyecto actual, plugins de Claude Code, Claude Desktop, Cursor, VS Code / Insiders, Windsurf, Zed, `config.toml` de Codex y Antigravity/Gemini) y directorios `SKILL.md`—con **sanitización por lista blanca** para jamás filtrar secretos en `env`, argumentos posicionales ni URLs.
3. **Fase 2 (`search_external.py` + `decision-matrix.md`):** Consulta `skills` local (`--no-install`, sin descargas `npx -y` sin fijar) y `gh search repos` (usando relevancia y `pushedAt` real), evaluando cobertura funcional y bloqueadores antes de pedir confirmación explícita en el **Security Gate**.
4. **Fases 3 y 4 (`register_tool.py`):** Registra herramientas en `~/.agent-registry/tools.json` con bloqueo exclusivo entre procesos (`.tools.json.lock`) + escritura atómica (`os.replace`) y soporte de actualizaciones parciales seguras.

### Ejecutar pruebas

```bash
python3 -m unittest discover -s tests -v
```

---

## License

Released under the [MIT License](./LICENSE).
