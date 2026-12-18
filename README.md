# Reuse Guard (`reuse-guard`)

[![CI](https://github.com/GersonAAM/My-Skill/actions/workflows/ci.yml/badge.svg)](https://github.com/GersonAAM/My-Skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B%20(stdlib%20only)-3776AB.svg)](https://www.python.org/)
[![Agent Skills Standard](https://img.shields.io/badge/Agent%20Skills-Compatible-10B981.svg)](https://agentskills.io)

**Stop your AI coding agents from reinventing the wheel across projects.**

`reuse-guard` is an open-standard **Agent Skill** that enforces a deterministic **"Check Local → Search External → Build & Register"** workflow before an AI agent writes a new utility script, CLI wrapper, workflow, or MCP server.

Instead of bloating the LLM context window with a massive prompt, `reuse-guard` delegates local discovery, external registry lookups, and tool persistence to fast, **zero-dependency Python standard-library scripts**.

---

## Quick Install

Install across **Claude Code, Cursor, Antigravity, Gemini CLI, Codex, Windsurf, GitHub Copilot, and OpenCode** with the open `skills` CLI:

```bash
npx skills add GersonAAM/My-Skill
```

Or install globally for your user profile:

```bash
npx skills add GersonAAM/My-Skill -g
```

<details>
<summary><strong>Manual Installation (Git Clone / Symlink)</strong></summary>

Clone the repository and copy (or symlink) `skills/reuse-guard` into your agent's skills folder:

```bash
git clone https://github.com/GersonAAM/My-Skill.git
mkdir -p ~/.agents/skills
cp -R My-Skill/skills/reuse-guard ~/.agents/skills/reuse-guard
```
</details>

---

## Why `reuse-guard`?

AI coding assistants have zero cross-project memory of the scripts and MCP servers you already built or configured two months ago:
1. **Silent Duplication:** You ask for a YouTube transcript helper in Project B, forgetting you already built `yt-transcript` in Project A.
2. **Missed Ecosystem Tools:** Agents write fragile 400-line scrapers from scratch when a mature, MIT-licensed MCP server or skill already exists.
3. **Context Bloat:** Dumping full MCP configs or verbose search logs into the prompt wastes tokens and risks leaking `env` secrets.

### Key Technical Highlights

- **Real Read-Only Auto-Discovery (`scan_local.py`):** Doesn't rely solely on `~/.agent-registry/tools.json`. Automatically inspects workspace and user MCP configs (`.mcp.json`, `mcp_config.json`, `~/.claude.json`, `~/.cursor/mcp.json`, Windsurf, Antigravity/Gemini MCP directories) and installed `SKILL.md` directories—**without ever reading or exposing `env` API keys or URL tokens**.
- **Zero External Dependencies:** Pure Python 3.8+ standard library (`json`, `pathlib`, `argparse`, `subprocess`, `difflib`, `unicodedata`, `tempfile`). Works out of the box on Linux, macOS, and Windows with no `venv` or `pip install`.
- **Tolerant Bilingual & Fuzzy Search:** Built-in accent folding, English/Spanish technical concept clusters, and `difflib` fuzzy matching. A query for `"subtítulos youtube"` automatically matches a tool registered as `yt-transcript` (`score >= 0.85`) without embeddings or vector databases.
- **Compact LLM Output:** Returns only the top 5 matches in minimal JSON (or a compact table) to keep token consumption minimal.
- **Mandatory Security Gate:** Never auto-installs third-party packages, skills, or MCP servers. Presents license, activity, and permissions via a deterministic rubric (`REUSE` / `FORK` / `BUILD`) and waits for explicit user confirmation.

---

## How the 4-Phase Protocol Works

```text
User asks for a new script / integration / MCP server
                      │
                      ▼
     ┌────────────────────────────────┐
     │ Phase 1: Local Deduplication   │──── Match >= 80% ───▶ Reuse / Extend Local Tool
     │ (scan_local.py)                │
     └───────────────┬────────────────┘
                     │ No match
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
     │ Atomic update to ~/.agent-registry/tools.json for next time    │
     └────────────────────────────────────────────────────────────────┘
```

> **Smart Guardrails:** `reuse-guard` explicitly skips app-specific business logic, quick bug fixes, and trivial one-off helpers (`< ~30` lines) so it never slows down everyday coding.

---

## Repository Structure

```text
My-Skill/
├── README.md                              # Overview, installation, and CLI reference
├── LICENSE                                # MIT License
├── skills/
│   └── reuse-guard/
│       ├── SKILL.md                       # Activation trigger + 4-phase protocol
│       ├── references/
│       │   ├── registry-schema.md         # JSON schema v1 for ~/.agent-registry/tools.json
│       │   └── decision-matrix.md         # REUSE / FORK / BUILD rubric & Security Gate
│       └── scripts/
│           ├── scan_local.py              # Read-only local registry, MCP, and skill scanner
│           ├── search_external.py         # Wrapper over `npx skills find` & `gh search repos`
│           └── register_tool.py           # Atomic upsert/list/remove for tools.json
└── tests/
    └── test_reuse_guard.py                # Zero-dependency unittest suite
```

---

## CLI Scripts Reference

You (or your agent) can also run the scripts directly from the terminal:

### 1. Scan Local Environment (`scan_local.py`)

```bash
# Compact JSON output (default for LLMs, top 5 matches)
python3 skills/reuse-guard/scripts/scan_local.py --query "youtube subtitles"

# Human-readable table output
python3 skills/reuse-guard/scripts/scan_local.py --query "subtítulos youtube" --format table

# Audit every discovered tool, skill, and MCP server on your machine
python3 skills/reuse-guard/scripts/scan_local.py --list-all --format table
```

### 2. Search External Registries (`search_external.py`)

```bash
# Searches `npx skills find` and `gh search repos` (excludes archived repos)
python3 skills/reuse-guard/scripts/search_external.py --query "mcp postgres" --format table
```

### 3. Register a Reusable Tool (`register_tool.py`)

```bash
python3 skills/reuse-guard/scripts/register_tool.py \
  --name "yt-transcript" \
  --kind "mcp" \
  --path "~/.agent-registry/tools/yt-transcript" \
  --tags "youtube,transcript,subtitles,subtitulos" \
  --summary "Fetches and cleans YouTube video transcripts with timestamps"
```

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AGENT_REGISTRY_HOME` | `~/.agent-registry` | Base folder for `tools.json` and shared `tools/<name>/` directories. |
| `AGENT_REGISTRY_FILE` | `~/.agent-registry/tools.json` | Override exact path to the JSON registry file. |
| `AGENT_REGISTRY_PATHS` | *(unset)* | Extra directories or JSON config files to scan (`:`-separated on Unix, `;` on Windows). |

---

## Compatibility

Follows the open [Agent Skills](https://agentskills.io) `skills/<skill-name>/SKILL.md` directory convention and works with:

- **Claude Code** (`.claude/skills/` & `~/.claude.json`)
- **Cursor** (`.cursor/skills/` & `.cursor/mcp.json`)
- **Google Antigravity & Gemini CLI** (`.agents/skills/` & `~/.gemini/`)
- **OpenAI Codex CLI** (`~/.codex/skills/`)
- **Windsurf / GitHub Copilot / Cline / OpenCode** (`.agents/skills/`)

---

## Resumen en Español

`reuse-guard` evita que tus agentes de IA reescriban desde cero scripts, integraciones o servidores MCP que ya tienes instalados localmente o que ya existen en la comunidad:

1. **Fase 1 (`scan_local.py`):** Auto-descubre en modo solo-lectura tus herramientas en `~/.agent-registry/tools.json`, tus servidores MCP locales (`.mcp.json`, `~/.claude.json`, Cursor, Antigravity, etc., **sin leer ni exponer tokens o variables `env`**) y tus `SKILL.md` instaladas. Incluye búsqueda tolerante a acentos, errores tipográficos (`difflib`) y sinónimos técnicos inglés/español.
2. **Fase 2 (`search_external.py` + `decision-matrix.md`):** Busca en `npx skills find` y `gh search repos`, evaluando licencia, mantenimiento y seguridad para recomendar **REUSE**, **FORK** o **BUILD**, exigiendo aprobación explícita del usuario antes de instalar código externo.
3. **Fase 3 y 4 (`register_tool.py`):** Si se construye o instala una herramienta reutilizable, se guarda en `~/.agent-registry/tools/<nombre>/` y se registra de forma atómica en `~/.agent-registry/tools.json` para futuros proyectos.

### Ejecutar pruebas locales

```bash
python3 -m unittest discover -s tests -v
```

---

## License

Released under the [MIT License](./LICENSE).
