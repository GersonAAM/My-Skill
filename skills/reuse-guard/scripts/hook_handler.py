#!/usr/bin/env python3
"""Lightweight lifecycle hook handler for Reuse Guard plugin installations.

Zero external dependencies (Python 3.8+ standard library only).
Supports two fast (<30ms, zero-network) lifecycle hooks:
1. SessionStart: When ~/.agent-registry/tools.json contains registered tools, injects a
   compact single-line inventory reminder so the agent has cross-project memory immediately.
2. PreToolUse: Enforces the Mandatory Security Gate by returning `decision: "ask"` when a
   shell command attempts unpinned `npx -y` / `npx --yes`, `npx skills add`, or remote
   `curl/wget | sh` execution.

Conforms strictly to Antigravity's protojson camelCase hook output contract (and gracefully
supports Claude Code's `hookSpecificOutput` format when `tool_name` is present in stdin).
Set `REUSE_GUARD_HOOKS=0` to disable at runtime.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _common import (  # noqa: E402
    PIPE_TO_SHELL_RE,
    VALID_KINDS,
    RegistryCorruptError,
    read_registry_document,
    resolve_registry_path,
    safe_slug,
)

MAX_SESSION_SUMMARY_TOOLS = 15
MAX_RECURSION_DEPTH = 5

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
PINNED_SEMVER_RE = re.compile(
    r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
PROC_SUB_TOKEN_RE = re.compile(r"^__RG_PROCSUB_(\d+)__$")
DOWNLOADER_CMD_SUB_RE = re.compile(
    r"(?:\$\(|`)\s*(?:sudo\s+|env\s+)*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b",
    re.IGNORECASE,
)

DOWNLOADER_BINS: Set[str] = {
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
}
SHELL_WRAPPER_BINS: Set[str] = {
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "csh",
    "tcsh",
    "fish",
    "pwsh",
    "powershell",
    "cmd",
}
INTERPRETER_BINS: Set[str] = SHELL_WRAPPER_BINS | {
    "python",
    "python2",
    "python3",
    "node",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "iex",
    "invoke-expression",
    "eval",
    "source",
}
NPM_INSTALL_SUBCMDS: Set[str] = {
    "i",
    "install",
    "add",
    "in",
    "ins",
    "inst",
    "insta",
    "instal",
}


def build_session_start_response(
    payload: Dict[str, Any],
    registry_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Return protojson-compatible SessionStart output (or `{}` when registry is empty)."""
    if os.environ.get("REUSE_GUARD_HOOKS", "1").strip() == "0":
        return {}
    reg_path = resolve_registry_path(registry_override)
    try:
        doc = read_registry_document(reg_path)
    except RegistryCorruptError:
        return {}
    if not doc or not doc.get("tools"):
        return {}

    compact_items: List[str] = []
    for entry in doc["tools"]:
        raw_name = str(entry.get("name", "")).strip()
        if not raw_name:
            continue
        slug = safe_slug(raw_name)
        kind = str(entry.get("kind", "script")).strip().lower()
        if kind not in VALID_KINDS:
            kind = "tool"
        compact_items.append(f"{slug} [{kind}]")
        if len(compact_items) >= MAX_SESSION_SUMMARY_TOOLS:
            break

    if not compact_items:
        return {}

    total = len(doc["tools"])
    extra = f" (+{total - len(compact_items)} more)" if total > len(compact_items) else ""
    msg = (
        f"Reuse Guard global registry ({total} reusable tools): "
        f"{', '.join(compact_items)}{extra}. "
        "Activate reuse-guard before building new reusable CLI tools, skills, or MCP servers."
    )

    # Claude Code SessionStart hook format vs Antigravity protojson SessionStartHookResult
    if "session_id" in payload and "conversationId" not in payload:
        return {
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": msg,
            }
        }
    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": msg,
                }
            }
        ]
    }


def _bin_name(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if base.endswith(suffix) and len(base) > len(suffix):
            base = base[: -len(suffix)]
            break
    return base


def _is_interpreter_bin(name: str) -> bool:
    if name in INTERPRETER_BINS:
        return True
    return bool(re.match(r"^python\d+(?:\.\d+)?$", name))


def _is_python_bin(name: str) -> bool:
    return name in ("python", "python2", "python3") or bool(
        re.match(r"^python\d+(?:\.\d+)?$", name)
    )


def _is_pip_bin(name: str) -> bool:
    return name in ("pip", "pip2", "pip3") or bool(
        re.match(r"^pip\d+(?:\.\d+)?$", name)
    )


def _extract_balanced_parens(text: str, open_paren_idx: int) -> Tuple[str, int]:
    """Given `text[open_paren_idx] == '('`, return `(inner_text, closing_idx_plus_1)`."""
    depth = 1
    i = open_paren_idx + 1
    n = len(text)
    in_single = False
    in_double = False
    while i < n and depth > 0:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_paren_idx + 1 : i], i + 1
        i += 1
    return text[open_paren_idx + 1 :], n


def _split_shell_pipelines(
    command_line: str,
) -> Tuple[List[List[str]], List[str], List[str]]:
    """Split a shell command string into pipelines of segment strings using quote-aware parsing.

    Returns `(pipelines, process_substitutions, command_substitutions)` where:
    - `pipelines` is a list of pipelines, each pipeline being a list of raw segment strings
      connected by unquoted `|` (or `|&`).
    - `process_substitutions` holds inner commands of `<(...)` / `>(...)` replaced by
      `__RG_PROCSUB_<idx>__` tokens in the segment string.
    - `command_substitutions` holds inner commands of unescaped `$(...)` outside single quotes.
    """
    pipelines: List[List[str]] = []
    current_pipeline: List[str] = []
    buf: List[str] = []
    proc_subs: List[str] = []
    cmd_subs: List[str] = []

    def flush_segment(end_pipeline: bool) -> None:
        seg = "".join(buf).strip()
        buf.clear()
        if seg:
            current_pipeline.append(seg)
        if end_pipeline and current_pipeline:
            pipelines.append(list(current_pipeline))
            current_pipeline.clear()

    in_single = False
    in_double = False
    i = 0
    n = len(command_line)

    while i < n:
        ch = command_line[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            if ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(command_line[i + 1])
                i += 2
                continue
            if ch == "$" and i + 1 < n and command_line[i + 1] == "(":
                inner, next_i = _extract_balanced_parens(command_line, i + 1)
                cmd_subs.append(inner)
                buf.append(command_line[i:next_i])
                i = next_i
                continue
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue

        # Unquoted context
        if ch == "\\" and i + 1 < n:
            if command_line[i + 1] == "\n":
                buf.append(" ")
            else:
                buf.append(ch)
                buf.append(command_line[i + 1])
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "#":
            # Unquoted `#` starts a comment only at token boundary
            if not buf or buf[-1].isspace():
                newline_idx = command_line.find("\n", i)
                if newline_idx == -1:
                    break
                flush_segment(end_pipeline=True)
                i = newline_idx + 1
                continue
        if ch in ("<", ">") and i + 1 < n and command_line[i + 1] == "(":
            inner, next_i = _extract_balanced_parens(command_line, i + 1)
            placeholder = f"__RG_PROCSUB_{len(proc_subs)}__"
            proc_subs.append(inner)
            buf.append(f" {placeholder} ")
            i = next_i
            continue
        if ch == "$" and i + 1 < n and command_line[i + 1] == "(":
            inner, next_i = _extract_balanced_parens(command_line, i + 1)
            cmd_subs.append(inner)
            buf.append(command_line[i:next_i])
            i = next_i
            continue
        if ch in (";", "\n"):
            flush_segment(end_pipeline=True)
            i += 1
            continue
        if ch in ("(", ")"):
            flush_segment(end_pipeline=True)
            i += 1
            continue
        if ch == "&":
            if i + 1 < n and command_line[i + 1] == "&":
                flush_segment(end_pipeline=True)
                i += 2
            elif i + 1 < n and command_line[i + 1] == ">":
                # `&>` stdout+stderr redirect, not background operator
                buf.append("&>")
                i += 2
            else:
                flush_segment(end_pipeline=True)
                i += 1
            continue
        if ch == "|":
            if i + 1 < n and command_line[i + 1] == "|":
                flush_segment(end_pipeline=True)
                i += 2
            elif i + 1 < n and command_line[i + 1] == "&":
                flush_segment(end_pipeline=False)
                i += 2
            else:
                flush_segment(end_pipeline=False)
                i += 1
            continue

        buf.append(ch)
        i += 1

    flush_segment(end_pipeline=True)
    return pipelines, proc_subs, cmd_subs


def _shlex_tokens(segment: str) -> List[str]:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def _unwrap_segment(tokens: List[str]) -> Tuple[List[str], Optional[str]]:
    """Strip leading env assignments and command wrappers (`sudo`, `env`, `command`, `nohup`).

    Returns `(unwrapped_tokens, optional_nested_env_S_string)`.
    """
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        bname = _bin_name(tok)
        if bname == "sudo":
            idx += 1
            while idx < n:
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if flag in ("-u", "-g", "-C", "-D", "-R", "-T", "-h", "-p"):
                    idx += 2
                    continue
                if flag.startswith("-"):
                    idx += 1
                    continue
                break
            continue
        if bname == "env":
            idx += 1
            while idx < n:
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if ENV_ASSIGN_RE.match(flag):
                    idx += 1
                    continue
                if flag in ("-S", "--split-string") and idx + 1 < n:
                    return [], tokens[idx + 1]
                if flag.startswith("--split-string="):
                    return [], flag.split("=", 1)[1]
                if flag in ("-u", "--unset", "-C", "--chdir"):
                    idx += 2
                    continue
                if flag.startswith("-"):
                    idx += 1
                    continue
                break
            continue
        if bname in ("command", "nohup", "time", "builtin"):
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                if tokens[idx] == "--":
                    idx += 1
                    break
                idx += 1
            continue
        if bname == "nice":
            idx += 1
            if idx < n and tokens[idx] == "-n":
                idx += 2
            elif idx < n and tokens[idx].startswith("-"):
                idx += 1
            continue
        break
    return tokens[idx:], None


def _npm_pkg_name_and_version(spec: str) -> Tuple[str, str]:
    """Split an npm package specifier into `(package_name, version_or_empty)`."""
    cleaned = spec.strip()
    if not cleaned:
        return "", ""
    if cleaned.startswith("@"):
        slash_idx = cleaned.find("/")
        if slash_idx == -1:
            return cleaned, ""
        at_idx = cleaned.find("@", slash_idx + 1)
        if at_idx == -1:
            return cleaned, ""
        return cleaned[:at_idx], cleaned[at_idx + 1 :]
    at_idx = cleaned.find("@")
    if at_idx <= 0:
        return cleaned, ""
    return cleaned[:at_idx], cleaned[at_idx + 1 :]


def _is_pinned_npm_spec(spec: str) -> bool:
    """Return True only when `spec` pins an exact `X.Y.Z` semver version (not `latest` or ranges)."""
    low = spec.strip().lower()
    if not low or "://" in low or low.startswith(("git+", "github:", "file:", ".")):
        return False
    pkg_name, version = _npm_pkg_name_and_version(spec)
    if not pkg_name:
        return False
    if not pkg_name.startswith("@") and "/" in pkg_name:
        # GitHub owner/repo shorthand in npx
        return False
    return bool(version and PINNED_SEMVER_RE.match(version))


def _is_skills_pkg(pkg_name: str) -> bool:
    low = pkg_name.lower()
    return low in ("skills", "@vercel/skills", "vercel-labs/skills")


def _check_npx_like_invocation(
    args: List[str], depth: int
) -> Optional[str]:
    """Evaluate `npx <args>` (or `bunx`, `pnpx`, `pnpm dlx`, `npm exec`)."""
    no_install = False
    pkg_specs: List[str] = []
    positional: List[str] = []
    idx = 0
    n = len(args)
    after_double_dash = False

    while idx < n:
        tok = args[idx]
        if after_double_dash:
            positional.append(tok)
            idx += 1
            continue
        if tok == "--":
            after_double_dash = True
            idx += 1
            continue
        if tok in ("--no-install", "--no", "--offline"):
            no_install = True
            idx += 1
            continue
        if tok.startswith("--no-install="):
            if tok.split("=", 1)[1].strip().lower() not in ("false", "0"):
                no_install = True
            idx += 1
            continue
        if tok in ("-p", "--package") and idx + 1 < n:
            pkg_specs.append(args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--package="):
            pkg_specs.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok.startswith("-p=") and len(tok) > 3:
            pkg_specs.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok in ("-c", "--call") and idx + 1 < n:
            nested = _detect_security_gate_trigger(args[idx + 1], depth + 1)
            if nested:
                return nested
            idx += 2
            continue
        if tok.startswith("--call="):
            nested = _detect_security_gate_trigger(tok.split("=", 1)[1], depth + 1)
            if nested:
                return nested
            idx += 1
            continue
        if tok in ("--cache", "--userconfig", "--registry", "--shell", "--workspace", "-w") and idx + 1 < n:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        positional.append(tok)
        after_double_dash = True
        idx += 1

    # Always gate `skills add` (even `npx skills@latest add` or `npx skills@1.0.0 add`)
    if positional:
        first_pkg_name, _ = _npm_pkg_name_and_version(positional[0])
        has_skills_pkg = _is_skills_pkg(first_pkg_name) or any(
            _is_skills_pkg(_npm_pkg_name_and_version(sp)[0]) for sp in pkg_specs
        )
        if has_skills_pkg:
            subcmd_idx = 1 if _is_skills_pkg(first_pkg_name) else 0
            if len(positional) > subcmd_idx and positional[subcmd_idx].lower() in (
                "add",
                "install",
                "i",
            ):
                return (
                    "Reuse Guard Security Gate: Installing external Agent Skills (`skills add`) "
                    "requires explicit user approval."
                )

    if no_install:
        return None

    if pkg_specs:
        if all(_is_pinned_npm_spec(sp) for sp in pkg_specs):
            return None
        return (
            "Reuse Guard Security Gate: Unpinned `npx` package download/execution "
            "requires explicit user approval."
        )

    if not positional:
        return None

    if _is_pinned_npm_spec(positional[0]):
        return None

    return (
        "Reuse Guard Security Gate: Unpinned `npx` package download/execution "
        "requires explicit user approval."
    )


def _segment_invokes_downloader(segment_str: str) -> bool:
    sub_pipelines, _, _ = _split_shell_pipelines(segment_str)
    for pipe in sub_pipelines:
        for seg in pipe:
            toks, _ = _unwrap_segment(_shlex_tokens(seg))
            if toks and _bin_name(toks[0]) in DOWNLOADER_BINS:
                return True
    return False


def _evaluate_segment(
    tokens: List[str],
    proc_subs: List[str],
    depth: int,
) -> Optional[str]:
    if not tokens:
        return None
    unwrapped, env_s_cmd = _unwrap_segment(tokens)
    if env_s_cmd:
        return _detect_security_gate_trigger(env_s_cmd, depth + 1)
    if not unwrapped:
        return None

    head = unwrapped[0]
    if DOWNLOADER_CMD_SUB_RE.search(head):
        return (
            "Reuse Guard Security Gate: Executing remote command substitution "
            "requires explicit user approval."
        )

    bname = _bin_name(head)
    rest = unwrapped[1:]

    # 1. Process substitution into shell/interpreter: `bash <(curl ...)` or `. <(curl ...)`
    if _is_interpreter_bin(bname) or bname == ".":
        for arg in rest:
            m = PROC_SUB_TOKEN_RE.match(arg)
            if m:
                ps_idx = int(m.group(1))
                if 0 <= ps_idx < len(proc_subs) and _segment_invokes_downloader(proc_subs[ps_idx]):
                    return (
                        "Reuse Guard Security Gate: Remote process-substitution execution "
                        "(`bash <(curl ...)`) requires explicit user approval."
                    )

    # 2. Shell wrappers with `-c` / `/c` / `-Command`: `bash -c "$(curl ...)"` or nested risky commands
    if bname in SHELL_WRAPPER_BINS:
        for idx, arg in enumerate(rest):
            low_arg = arg.lower()
            if low_arg in ("-encodedcommand", "-enc", "/encodedcommand"):
                return (
                    "Reuse Guard Security Gate: Encoded shell command execution "
                    "requires explicit user approval."
                )
            is_c_flag = (
                arg in ("-c", "/c", "/C")
                or low_arg in ("-command", "--command")
                or bool(re.match(r"^-[A-Za-z]+c$", arg))
            )
            if is_c_flag and idx + 1 < len(rest):
                sub_cmd = rest[idx + 1]
                if DOWNLOADER_CMD_SUB_RE.search(sub_cmd):
                    return (
                        "Reuse Guard Security Gate: Executing remote command substitution "
                        "(`bash -c \"$(curl ...)\"`) requires explicit user approval."
                    )
                nested = _detect_security_gate_trigger(sub_cmd, depth + 1)
                if nested:
                    return nested
                break

    # 3. `eval` / `source` / `.` with command substitution
    if bname in ("eval", "source", "."):
        joined = " ".join(rest)
        if DOWNLOADER_CMD_SUB_RE.search(joined):
            return (
                "Reuse Guard Security Gate: Evaluating remote command substitution "
                "requires explicit user approval."
            )
        if bname == "eval" and joined.strip():
            nested = _detect_security_gate_trigger(joined, depth + 1)
            if nested:
                return nested

    # 4. Direct `skills add`
    if bname == "skills":
        non_flags = [t.lower() for t in rest if not t.startswith("-")]
        if non_flags and non_flags[0] in ("add", "install", "i"):
            return (
                "Reuse Guard Security Gate: Installing external Agent Skills (`skills add`) "
                "requires explicit user approval."
            )

    # 5. `npx` / `pnpx` / `bunx`
    if bname in ("npx", "pnpx", "bunx"):
        return _check_npx_like_invocation(rest, depth)

    # 6. `npm` / `pnpm` / `bun` / `yarn` (global installs `npm i -g` and `dlx`/`exec`)
    if bname in ("npm", "pnpm", "bun"):
        non_flags = [t for t in rest if not t.startswith("-")]
        subcmd = non_flags[0].lower() if non_flags else ""
        if (bname in ("npm", "pnpm") and subcmd == "exec") or (
            bname == "pnpm" and subcmd == "dlx"
        ) or (bname == "bun" and subcmd == "x"):
            sub_idx = rest.index(non_flags[0]) + 1
            return _check_npx_like_invocation(rest[sub_idx:], depth)
        has_global_flag = any(
            t in ("-g", "--global", "--location=global")
            or bool(re.match(r"^-[A-Za-z]*g[A-Za-z]*$", t))
            for t in rest
            if t.startswith("-")
        )
        if has_global_flag and subcmd in NPM_INSTALL_SUBCMDS:
            return (
                "Reuse Guard Security Gate: Global package installation (`npm i -g`) "
                "requires explicit user approval."
            )

    if bname == "yarn":
        non_flags = [t for t in rest if not t.startswith("-")]
        if non_flags and non_flags[0].lower() == "dlx":
            sub_idx = rest.index(non_flags[0]) + 1
            return _check_npx_like_invocation(rest[sub_idx:], depth)
        if len(non_flags) >= 2 and non_flags[0].lower() == "global" and non_flags[1].lower() == "add":
            return (
                "Reuse Guard Security Gate: Global package installation (`yarn global add`) "
                "requires explicit user approval."
            )

    # 7. `pip install`, `python -m pip install`, `pipx`, `uvx`, `uv pip install` / `uv tool`
    if _is_pip_bin(bname):
        non_flags = [t.lower() for t in rest if not t.startswith("-")]
        if non_flags and non_flags[0] == "install":
            return (
                "Reuse Guard Security Gate: Installing Python packages (`pip install`) "
                "requires explicit user approval."
            )

    if _is_python_bin(bname):
        for idx, arg in enumerate(rest):
            if arg == "-m" and idx + 1 < len(rest):
                mod = rest[idx + 1].lower()
                tail = [t.lower() for t in rest[idx + 2 :] if not t.startswith("-")]
                if mod == "pip" and tail and tail[0] == "install":
                    return (
                        "Reuse Guard Security Gate: Installing Python packages (`pip install`) "
                        "requires explicit user approval."
                    )
                if mod == "pipx" and tail and tail[0] in ("install", "run"):
                    return (
                        "Reuse Guard Security Gate: Installing/running packages via `pipx` "
                        "requires explicit user approval."
                    )
                break

    if bname == "pipx":
        non_flags = [t.lower() for t in rest if not t.startswith("-")]
        if non_flags and non_flags[0] in ("install", "run"):
            return (
                "Reuse Guard Security Gate: Installing/running packages via `pipx` "
                "requires explicit user approval."
            )

    if bname == "uvx":
        if any(t in ("--offline", "--no-index", "-h", "--help", "-V", "--version") for t in rest):
            return None
        if any(not t.startswith("-") for t in rest):
            return (
                "Reuse Guard Security Gate: Downloading/executing packages via `uvx` "
                "requires explicit user approval."
            )

    if bname == "uv":
        if not any(t in ("--offline", "--no-index") for t in rest):
            non_flags = [t.lower() for t in rest if not t.startswith("-")]
            if len(non_flags) >= 2 and non_flags[0] == "pip" and non_flags[1] == "install":
                return (
                    "Reuse Guard Security Gate: Installing Python packages (`uv pip install`) "
                    "requires explicit user approval."
                )
            if len(non_flags) >= 2 and non_flags[0] == "tool" and non_flags[1] in ("run", "install"):
                return (
                    "Reuse Guard Security Gate: Downloading/executing tools via `uv tool` "
                    "requires explicit user approval."
                )

    # 8. `claude mcp add` (and `gemini mcp add`, `codex mcp add`, `claude plugin install`)
    if bname in ("claude", "gemini", "codex"):
        pre_dash: List[str] = []
        for t in rest:
            if t == "--":
                break
            if not t.startswith("-"):
                pre_dash.append(t.lower())
        if "mcp" in pre_dash:
            mcp_idx = pre_dash.index("mcp")
            if any(sub in ("add", "add-json") for sub in pre_dash[mcp_idx + 1 :]):
                return (
                    "Reuse Guard Security Gate: Adding an MCP server (`mcp add`) "
                    "requires explicit user approval."
                )
        for plug_kw in ("plugin", "plugins", "extensions"):
            if plug_kw in pre_dash:
                p_idx = pre_dash.index(plug_kw)
                if any(sub in ("install", "add") for sub in pre_dash[p_idx + 1 :]):
                    return (
                        "Reuse Guard Security Gate: Installing an external plugin "
                        "requires explicit user approval."
                    )

    return None


def _is_safe_json_tool_filter(unwrapped_tokens: List[str]) -> bool:
    if len(unwrapped_tokens) < 3:
        return False
    return (
        _is_python_bin(_bin_name(unwrapped_tokens[0]))
        and unwrapped_tokens[1] == "-m"
        and unwrapped_tokens[2] == "json.tool"
    )


def _detect_security_gate_trigger(command_line: str, depth: int = 0) -> Optional[str]:
    if depth > MAX_RECURSION_DEPTH or not command_line or not command_line.strip():
        return None

    pipelines, proc_subs, cmd_subs = _split_shell_pipelines(command_line)

    for pipeline in pipelines:
        tokenized_segs = [_shlex_tokens(seg) for seg in pipeline]
        unwrapped_segs = [_unwrap_segment(toks)[0] for toks in tokenized_segs]

        # Check pipeline remote pipe-to-interpreter (`curl ... | bash`, `curl ... | python3`, `curl ... | sudo -E bash`)
        saw_remote_or_b64_source = False
        for u_toks in unwrapped_segs:
            if not u_toks:
                continue
            bname = _bin_name(u_toks[0])
            if saw_remote_or_b64_source and _is_interpreter_bin(bname):
                if not _is_safe_json_tool_filter(u_toks):
                    return (
                        "Reuse Guard Security Gate: Remote pipe-to-shell/interpreter execution "
                        "(`curl/wget | sh/python`) requires explicit user approval."
                    )
            if bname in DOWNLOADER_BINS:
                saw_remote_or_b64_source = True
            elif bname == "base64" and any(
                t in ("-d", "--decode", "-D") for t in u_toks[1:]
            ):
                saw_remote_or_b64_source = True

        # Check each segment independently
        for toks in tokenized_segs:
            reason = _evaluate_segment(toks, proc_subs, depth)
            if reason:
                return reason

    # Recursively inspect inner process substitutions and unescaped `$(...)` command substitutions
    for sub in proc_subs:
        reason = _detect_security_gate_trigger(sub, depth + 1)
        if reason:
            return reason
    for sub in cmd_subs:
        reason = _detect_security_gate_trigger(sub, depth + 1)
        if reason:
            return reason

    return None


def detect_security_gate_trigger(command_line: str) -> Optional[str]:
    """Return a human-readable Security Gate reason if command_line installs unapproved code."""
    return _detect_security_gate_trigger(command_line, depth=0)


def _extract_command_from_payload(payload: Dict[str, Any]) -> Tuple[str, bool]:
    """Return (command_string, is_claude_code_format)."""
    # Antigravity protojson format: `toolCall.args.CommandLine`
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            for key in ("CommandLine", "command", "cmd"):
                val = args.get(key)
                if isinstance(val, str):
                    return val, False
    # Claude Code format: `tool_name` + `tool_input.command`
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        val = tool_input.get("command")
        if isinstance(val, str):
            return val, True
    return "", ("tool_name" in payload and "toolCall" not in payload)


def build_pre_tool_use_response(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return protojson-compatible PreToolUse output enforcing the Security Gate."""
    if os.environ.get("REUSE_GUARD_HOOKS", "1").strip() == "0":
        return {}
    cmd_str, is_claude = _extract_command_from_payload(payload)
    reason = detect_security_gate_trigger(cmd_str)
    if not reason:
        return {}
    if is_claude:
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason,
            }
        }
    return {
        "decision": "ask",
        "reason": reason,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Reuse Guard lifecycle hook handler.")
    parser.add_argument(
        "--event",
        choices=("SessionStart", "PreToolUse"),
        default=None,
        help="Hook event type (auto-detected from stdin hookEventName if omitted)",
    )
    parser.add_argument(
        "--registry",
        default=None,
        help="Optional override path to tools.json",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    raw_stdin = ""
    if not sys.stdin.isatty():
        try:
            raw_stdin = sys.stdin.read()
        except OSError:
            raw_stdin = ""

    payload: Dict[str, Any] = {}
    if raw_stdin.strip():
        try:
            parsed = json.loads(raw_stdin.lstrip("\ufeff"))
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            print("{}")
            return 0

    event = args.event or str(
        payload.get("hookEventName") or payload.get("hook_event_name") or ""
    )
    if event == "SessionStart":
        out = build_session_start_response(payload, registry_override=args.registry)
    elif event == "PreToolUse":
        out = build_pre_tool_use_response(payload)
    else:
        out = {}

    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
