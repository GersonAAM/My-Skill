# Reuse vs. Fork vs. Build Decision Matrix

Use this rubric during **Phase 2 (External Discovery)** to choose deterministically between **REUSE**, **FORK / ADAPT**, and **BUILD**, and to enforce the **Security Gate** before running third-party code.

---

## 1. Evaluation Dimensions

Evaluate every candidate repository, package, skill, or MCP server across five criteria:

| Criterion | Healthy Signal (Pass) | Warning Signal (Caution) | Blocker (Disqualify) |
| :--- | :--- | :--- | :--- |
| **1. Functional Fit** | Covers `>= 80%` of required inputs, outputs, and workflow. | Covers `50% - 79%`; clean extension point exists. | Covers `< 50%` or solves a fundamentally different problem. |
| **2. License** | Permissive OSI license (`MIT`, `Apache-2.0`, `BSD-2/3`, `ISC`). | Weak copyleft (`MPL-2.0`, `LGPL`) compatible with CLI/process boundary. | No license ("All rights reserved"), `AGPL`/`GPL` incompatible with project policy, or proprietary terms. |
| **3. Maintenance** | Commits within 12 months, responsive issues, tagged releases, or feature-complete zero-dep tool. | Stale (`12 - 24` months) but small, dependency-light codebase. | Archived/broken against current APIs, unresolved critical bugs, or abandoned heavy framework. |
| **4. Dependency & Footprint** | Minimal dependencies, standard runtime (`python3`, `node`, single binary). | Moderate dependency tree (`< 25` packages), standard lockfile present. | Bloated dependency tree, requires Docker/DB/daemon for a simple task, or native build failures. |
| **5. Security Posture** | Clear readable source, scoped permissions, no telemetry traps. | Broad filesystem/network flags that need scoping down before run. | Obfuscated code, remote shell execution (`curl \| sh`), shady `postinstall` scripts, or credential exfiltration risk. |

---

## 2. Verdict Thresholds

### Verdict: `REUSE`
Choose **REUSE** when ALL of the following hold:
- Functional fit is **>= 80%** (local tool from Phase 1 or external candidate from Phase 2).
- License is permissive/compatible (or internal/local).
- Zero security blockers.
- Setup time is `< 15%` of the effort to build and test from scratch.

### Verdict: `FORK / ADAPT`
Choose **FORK / ADAPT** when:
- Functional fit is **50% - 79%**, OR the tool needs minor changes (e.g., custom auth header, compact LLM output, stripping unused bloat).
- Codebase is small enough (`< ~1,500 LOC`) to audit and maintain locally inside `~/.agent-registry/tools/<name>/`.
- License explicitly permits modification (`MIT`, `Apache-2.0`, `BSD`, `ISC`).

### Verdict: `BUILD`
Choose **BUILD** ONLY when:
- Phase 1 (local) and Phase 2 (external) yielded **no candidate with >= 50% fit**, OR
- Every external candidate failed on **License**, **Security**, or **Dependency Bloat**, OR
- Writing a clean, zero/low-dependency tool takes `< 100` lines of standard library code and avoids pulling a risky third-party supply chain.

---

## 3. Mandatory Security Gate (Before Installing External Code)

NEVER execute `npx skills add`, `pip install`, `npm install`, `git clone` + run, or wire an external MCP server into config without **explicit user confirmation**.

Before asking the user for approval, verify and report this compact summary:

```markdown
### Reuse Guard Proposal: [REUSE | FORK | BUILD]
- **Candidate:** `<owner/repo or package>` (<URL>)
- **Fit:** `<estimated %>` — <what it covers and any gap>
- **License & Activity:** `<SPDX license>` | Stars: `<N>` | Last updated: `<YYYY-MM-DD>`
- **Execution & Permissions:** <runtime command, network/filesystem/env vars required>
- **Approval Needed:** Install/enable this tool? (yes/no)
```

### Red Flags to Inspect Before Recommending `REUSE` or `FORK`
1. `package.json` lifecycle hooks (`preinstall`, `install`, `postinstall`) downloading arbitrary binaries or running encoded payloads.
2. Python `setup.py` executing network calls at install time, or minified/base64-encoded strings in source files.
3. MCP servers demanding full `$HOME` access or broad cloud credentials when only a narrow read-only token is needed.
4. Unpinned `npx -y <unknown-pkg>` executions in production configs without verifying package ownership matching the GitHub repository.
