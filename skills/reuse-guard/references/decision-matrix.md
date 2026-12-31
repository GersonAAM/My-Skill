# Reuse vs. Fork vs. Build Decision Matrix

Use this structured checklist rubric after **Phase 1 (Local Deduplication)** and during **Phase 2 (External Discovery)** to choose consistently between **REUSE**, **FORK / ADAPT**, and **BUILD**, and to enforce the **Security Gate** before running third-party code.

---

## 0. Translating Lexical Score to Functional Fit

`scan_local.py` outputs a **lexical similarity `score` (`0.00 - 1.00`)** solely to rank local candidates by keyword/synonym overlap. Do **not** treat `score: 0.85` as `85%` functional fit—and do **not** discard a `score: 0.42` candidate without reading its summary.

To evaluate **Functional Fit** on shortlisted local or external candidates:
1. List the **3 to 5 concrete capabilities** required (inputs, core transformation/API, output format, runtime constraints).
2. Inspect the candidate's `SKILL.md`, `README.md`, or `--help` and count how many of those required capabilities it actually satisfies:
   - **High Fit (`>= 80%`)**: Satisfies at least 4 out of 5 required capabilities directly.
   - **Partial Fit (`50% - 79%`)**: Satisfies roughly half to three-quarters with a clean extension point.
   - **Low Fit (`< 50%`)**: Solves less than half of the requirement or targets a different workflow.

---

## 1. Five Evaluation Dimensions

Evaluate shortlisted candidates across all five dimensions:

| Dimension | Healthy Signal (Pass) | Warning Signal (Caution) | Blocker (Disqualify Candidate) |
| :--- | :--- | :--- | :--- |
| **1. Functional Fit** | Covers `>= 80%` of required capabilities, inputs, and outputs. | Covers `50% - 79%` with straightforward local adaptation. | Covers `< 50%` or solves a fundamentally different problem. |
| **2. License** | Permissive OSI license (`MIT`, `Apache-2.0`, `BSD-2/3`, `ISC`). | Weak copyleft (`MPL-2.0`, `LGPL`) isolated behind a CLI/process boundary. | No license ("All rights reserved"), incompatible `AGPL`/`GPL`, or proprietary terms. |
| **3. Maintenance (`pushedAt`)** | Code commits (`pushed`) within 12 months, responsive issues, or feature-complete zero-dep utility. | Quiet (`12 - 24` months since last code push) on a small, stable codebase. | Archived, broken against current APIs, unresolved critical bugs, or abandoned heavy framework. |
| **4. Dependency & Footprint** | Minimal dependencies, standard runtime (`python3`, `node`, single binary) proportionate to task size. | Moderate dependency tree (`< 25` packages) with lockfile present. | Disproportionate bloat (e.g., pulling dozens of packages, Docker, or a DB for a task solvable in ~50–100 lines of stdlib) or native build failures. |
| **5. Security Posture** | Readable source, scoped permissions, no telemetry traps. | Broad filesystem/network flags that must be scoped down before running. | Obfuscated code, remote shell execution (`curl \| sh`), suspicious install hooks, or credential exfiltration risk. |

> **Why `pushedAt` instead of `updatedAt`?** GitHub's `updatedAt` changes whenever someone stars a repo or edits metadata. Always judge maintenance using `pushed` (`pushedAt`), which reflects actual code commits.

---

## 2. Verdict Rules (Mutually Exclusive Order)

Evaluate verdicts strictly in order (`1 -> 2 -> 3`):

### 1. Verdict: `REUSE`
Select **REUSE** when at least one local (Phase 1) or external (Phase 2) candidate has:
- Functional Fit **>= 80%**, AND
- **Zero Blockers** across License, Maintenance, Footprint, and Security, AND
- Integration/setup effort is clearly lower than building and maintaining custom code.

### 2. Verdict: `FORK / ADAPT`
If no candidate qualifies for `REUSE`, select **FORK / ADAPT** when a candidate has:
- Functional Fit **50% - 79%** (or needs minor adjustments such as custom auth headers, compact LLM output, or trimming unused dependencies), AND
- Permissive license explicitly allowing modification (`MIT`, `Apache-2.0`, `BSD`, `ISC`), AND
- **Zero Security Blockers** and a small, auditable codebase (`< ~1,500 LOC`) maintainable in `~/.agent-registry/tools/<name>/`.

### 3. Verdict: `BUILD`
Select **BUILD** **ONLY** when neither `REUSE` nor `FORK / ADAPT` is viable—specifically when:
- Phase 1 and Phase 2 yielded **no candidate with >= 50% Functional Fit**, **OR**
- Every candidate with `>= 50%` fit was **disqualified by a Blocker** in Dimension 2 (License), Dimension 3 (Maintenance), Dimension 4 (Disproportionate Footprint/Bloat vs. a small stdlib implementation), or Dimension 5 (Security).

*(Note: One-off helpers under ~30 lines do not trigger `reuse-guard` at all.)*

---

## 3. Mandatory Security Gate (Before Installing External Code)

NEVER execute `npx skills add`, `npx -y <pkg>`, `pip install`, `npm install`, `git clone` + run, or wire an external MCP server into config without **explicit user confirmation**.

Run the static read-only candidate auditor first to check SPDX license classification, `pushedAt` activity, direct dependency count, repository ownership, version pinning, OSV.dev CVEs (for pinned package versions), and install-hook red flags without executing third-party code:

```bash
python3 "<SKILL_DIR>/scripts/inspect_candidate.py" --target "<owner/repo|npm:pkg@ver|pypi:pkg==ver|mcp:name>" --format markdown
```

When auditing `npm:`, `pypi:`, or `mcp:` targets, pass `--expected-repo <owner/repo>` to verify that the published package points to the expected GitHub repository.

Before asking for approval, present this concise summary:

```markdown
### Reuse Guard Proposal: [REUSE | FORK | BUILD]
- **Candidate:** `<owner/repo or package>` (<URL>)
- **Functional Fit:** `<N of M required capabilities>` — <what it covers and any gap>
- **License & Activity:** `<SPDX license>` | Stars: `<N>` | Last code push: `<YYYY-MM-DD>`
- **Execution & Permissions:** <runtime command, network/filesystem/env vars required>
- **Approval Needed:** Install/enable this tool? (yes/no)
```

### Red Flags to Audit Before Recommending `REUSE` or `FORK`
1. `package.json` lifecycle hooks (`preinstall`, `install`, `postinstall`) downloading external binaries or executing encoded payloads.
2. Python `setup.py` performing network calls at install time, or minified/base64-encoded blobs in source files.
3. MCP servers demanding full `$HOME` access or broad cloud admin credentials when only a narrow read-only scope is needed.
4. Unpinned `npx -y <unknown-pkg>` executions without verifying npm package ownership matches the audited GitHub repository and pinning an exact version.
