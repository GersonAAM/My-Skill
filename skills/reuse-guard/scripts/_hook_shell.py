"""Shell pipeline lexing, wrapper unwrapping, and npm spec helpers for Reuse Guard hooks.

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import re
import shlex
from typing import List, Optional, Set, Tuple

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
            if ch == "`":
                inner_chars: List[str] = []
                j = i + 1
                while j < n and command_line[j] != "`":
                    if command_line[j] == "\\" and j + 1 < n:
                        inner_chars.append(command_line[j + 1])
                        j += 2
                    else:
                        inner_chars.append(command_line[j])
                        j += 1
                cmd_subs.append("".join(inner_chars))
                end_j = j + 1 if j < n else n
                buf.append(command_line[i:end_j])
                i = end_j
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
        if ch == "`":
            inner_chars = []
            j = i + 1
            while j < n and command_line[j] != "`":
                if command_line[j] == "\\" and j + 1 < n:
                    inner_chars.append(command_line[j + 1])
                    j += 2
                else:
                    inner_chars.append(command_line[j])
                    j += 1
            cmd_subs.append("".join(inner_chars))
            end_j = j + 1 if j < n else n
            buf.append(command_line[i:end_j])
            i = end_j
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
            elif buf and buf[-1] in (">", "<"):
                # fd duplication redirect (`2>&1`, `>&2`, `>&-`, `0<&3`), not background operator
                buf.append(ch)
                i += 1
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
    """Strip leading shell keywords, env assignments, and command wrappers.

    Returns `(unwrapped_tokens, optional_nested_env_S_string)`.
    """
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in ("!", "{", "then", "else", "elif", "if", "while", "until", "do"):
            idx += 1
            continue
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
        if bname == "doas":
            idx += 1
            while idx < n:
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if flag in ("-u", "-C", "-a"):
                    idx += 2
                    continue
                if flag.startswith("-"):
                    idx += 1
                    continue
                break
            continue
        if bname == "exec":
            idx += 1
            while idx < n:
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if flag == "-a":
                    idx += 2
                    continue
                if flag.startswith("-"):
                    idx += 1
                    continue
                break
            continue
        if bname == "timeout":
            idx += 1
            while idx < n:
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if flag in ("-k", "--kill-after", "-s", "--signal"):
                    idx += 2
                    continue
                if flag.startswith("-"):
                    idx += 1
                    continue
                break
            if idx < n:
                # Skip duration positional argument (e.g. `30`, `5s`, `1m`)
                idx += 1
            continue
        if bname == "stdbuf":
            idx += 1
            while idx < n:
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if flag in ("-i", "-o", "-e", "--input", "--output", "--error"):
                    idx += 2
                    continue
                if flag.startswith("-"):
                    idx += 1
                    continue
                break
            continue
        if bname == "xargs":
            idx += 1
            while idx < n:
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if flag in (
                    "-a",
                    "--arg-file",
                    "-d",
                    "--delimiter",
                    "-E",
                    "-e",
                    "-I",
                    "-i",
                    "-L",
                    "-l",
                    "-n",
                    "--max-args",
                    "-P",
                    "--max-procs",
                    "-s",
                    "--max-chars",
                    "--process-slot-var",
                ):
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
