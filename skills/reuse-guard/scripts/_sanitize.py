"""Allowlist-only URL and MCP command wrapper sanitization.

Zero external dependencies (Python 3.8+ standard library only).
Unwraps `/usr/bin/env`, `cmd /c`, `wsl`, `sh -c`, and `powershell -Command`
wrappers while stripping positional arguments, URL userinfo, query strings,
and fragments so credentials never leak into scan output.
"""

from __future__ import annotations

import re
import shlex
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from _common import SECRET_PREFIX_RE
from _scoring import MCP_NOISE_TOKENS, tokenize

PACKAGE_LAUNCHERS: Set[str] = {"npx", "pnpx", "bunx", "uvx", "pipx", "uv", "pnpm", "yarn"}
SCRIPT_RUNTIMES: Set[str] = {"node", "python", "python3", "deno", "bun", "bash", "sh", "ruby"}
CONTAINER_RUNTIMES: Set[str] = {"docker", "podman"}
WINDOWS_EXE_SUFFIXES = (".exe", ".cmd", ".bat")

LAUNCHER_SUBCOMMANDS: Dict[str, Set[str]] = {
    "uv": {"run", "tool"},
    "pipx": {"run"},
    "pnpm": {"dlx", "exec"},
    "yarn": {"dlx", "exec"},
    "deno": {"run"},
    "bun": {"run", "x"},
    "docker": {"run", "container"},
    "podman": {"run", "container"},
}
LAUNCHER_FLAGS_WITH_VALUE: Set[str] = {
    "--from",
    "-p",
    "--package",
    "--python",
    "--with",
    "--directory",
    "--project",
    "--spec",
}
LAUNCHER_PACKAGE_FLAGS: Set[str] = {"--from", "-p", "--package", "--spec"}
CONTAINER_FLAGS_WITH_VALUE: Set[str] = {
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "--network",
    "--net",
    "-p",
    "--publish",
    "-w",
    "--workdir",
    "--entrypoint",
    "-u",
    "--user",
    "--platform",
    "--label",
    "-l",
    "--add-host",
    "--memory",
    "-m",
    "--cpus",
    "--pull",
    "-h",
    "--hostname",
}
RUNTIME_SPECIFIER_PREFIXES = ("npm:", "jsr:", "pypi:")
SAFE_PACKAGE_RE = re.compile(r"^(?:@[a-z0-9_.-]+/)?[a-z][a-z0-9_.-]{1,55}$")
SAFE_PY_MODULE_RE = re.compile(r"^[a-z_][a-z0-9_.]{1,55}$")
SAFE_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*){0,3}$")
SAFE_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".rb")

_PATH_SEP_RE = re.compile(r"[/\\]")
_PIP_SPECIFIER_RE = re.compile(r"[\[=<>!~]")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_META_SPLIT_RE = re.compile(r"[;&|]")


def sanitize_mcp_url(raw_url: str) -> str:
    """Keep ONLY scheme://hostname[:port]; strip userinfo, path tokens, query, and fragment."""
    try:
        parsed = urlsplit(raw_url.strip())
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        if scheme in ("http", "https", "ws", "wss", "sse") and hostname:
            try:
                port = parsed.port
            except ValueError:
                port = None
            host_display = f"[{hostname}]" if ":" in hostname else hostname
            netloc = f"{host_display}:{port}" if port else host_display
            return f"{scheme}://{netloc}"
    except Exception:
        pass
    return "remote-endpoint"


def _strip_pkg_version(arg: str) -> str:
    """`@scope/pkg@1.2.3` -> `@scope/pkg`, `pkg@latest` -> `pkg`, `pkg[extra]==1.0` -> `pkg`."""
    if arg.startswith("@"):
        base = "@" + arg[1:].split("@", 1)[0]
    else:
        base = arg.split("@", 1)[0]
    return _PIP_SPECIFIER_RE.split(base, 1)[0]


def _safe_package(candidate: str) -> Optional[str]:
    value = candidate.strip()
    lowered = value.lower()
    for prefix in RUNTIME_SPECIFIER_PREFIXES:
        if lowered.startswith(prefix):
            value = value[len(prefix):]
            break
    base = _strip_pkg_version(value)
    if SAFE_PACKAGE_RE.match(base) and not SECRET_PREFIX_RE.match(base):
        return base
    return None


def _safe_script(arg: str) -> Optional[str]:
    base_file = _PATH_SEP_RE.split(arg)[-1]
    if (
        base_file.lower().endswith(SAFE_SCRIPT_EXTS)
        and len(base_file) <= 64
        and not SECRET_PREFIX_RE.match(base_file)
    ):
        return base_file
    return None


def _safe_image(arg: str) -> Optional[str]:
    """`ghcr.io/org/img:tag@sha256:...` -> `org/img`; registry host, tag, and digest are dropped."""
    image = arg.strip().lower().split("@", 1)[0]
    segments = image.split("/")
    if ":" in segments[-1]:
        segments[-1] = segments[-1].split(":", 1)[0]
    if len(segments) > 1 and (
        "." in segments[0] or ":" in segments[0] or segments[0] == "localhost"
    ):
        segments = segments[1:]
    image = "/".join(segments)
    if (
        len(image) <= 80
        and SAFE_IMAGE_RE.match(image)
        and not any(SECRET_PREFIX_RE.match(seg) for seg in segments)
    ):
        return image
    return None


def _safe_split_cmd_string(cmd_str: str, posix: bool = True) -> List[str]:
    """Split a shell command string (`npx -y pkg ...`) stopping at shell metacharacters."""
    first_segment = _SHELL_META_SPLIT_RE.split(cmd_str.strip(), 1)[0].strip()
    if not first_segment:
        return []
    try:
        tokens = shlex.split(first_segment, posix=posix)
    except ValueError:
        tokens = first_segment.split()
    return [t.strip("\"'") for t in tokens if t.strip("\"'")]


def _unwrap_command_wrapper(cmd_lower: str, args_list: List[str]) -> Optional[Tuple[str, List[str]]]:
    """Unwrap `/usr/bin/env`, `cmd /c`, `wsl`, or `sh -c` / `powershell -Command` wrappers."""
    if cmd_lower == "env":
        idx = 0
        while idx < len(args_list):
            arg = args_list[idx].strip()
            if not arg:
                idx += 1
                continue
            if arg in ("-u", "--unset", "-C", "--chdir"):
                idx += 2
                continue
            if arg in ("-S", "--split-string"):
                if idx + 1 < len(args_list):
                    split_tokens = _safe_split_cmd_string(args_list[idx + 1], posix=True)
                    split_tokens.extend(args_list[idx + 2 :])
                    return _unwrap_command_wrapper("env", split_tokens) or (
                        (split_tokens[0], split_tokens[1:]) if split_tokens else None
                    )
                return None
            if arg.startswith("--split-string="):
                split_tokens = _safe_split_cmd_string(arg.split("=", 1)[1], posix=True)
                split_tokens.extend(args_list[idx + 1 :])
                return _unwrap_command_wrapper("env", split_tokens) or (
                    (split_tokens[0], split_tokens[1:]) if split_tokens else None
                )
            if arg.startswith("-") or _ENV_ASSIGN_RE.match(arg):
                idx += 1
                continue
            return arg, args_list[idx + 1 :]
        return None

    if cmd_lower == "cmd":
        idx = 0
        while idx < len(args_list):
            arg = args_list[idx].strip()
            low = arg.lower()
            if low in ("/c", "/k"):
                rest = [a for a in args_list[idx + 1 :] if a.strip()]
                if not rest:
                    return None
                if len(rest) == 1 and (" " in rest[0] or "\t" in rest[0]):
                    parts = _safe_split_cmd_string(rest[0], posix=False)
                    return (parts[0], parts[1:]) if parts else None
                return rest[0], rest[1:]
            if low.startswith("/"):
                idx += 1
                continue
            break
        return None

    if cmd_lower == "wsl":
        idx = 0
        while idx < len(args_list):
            arg = args_list[idx].strip()
            if arg in ("-d", "--distribution", "-u", "--user", "--cd"):
                idx += 2
                continue
            if arg in ("-e", "--exec", "--"):
                rest = args_list[idx + 1 :]
                return (rest[0], rest[1:]) if rest else None
            if arg.startswith("-"):
                idx += 1
                continue
            return arg, args_list[idx + 1 :]
        return None

    if cmd_lower in ("sh", "bash", "zsh"):
        for idx, raw_arg in enumerate(args_list):
            arg = raw_arg.strip()
            if arg in ("-c", "-lc", "-ic"):
                if idx + 1 < len(args_list):
                    parts = _safe_split_cmd_string(args_list[idx + 1], posix=True)
                    return (parts[0], parts[1:]) if parts else None
                return None
            if not arg.startswith("-"):
                break
        return None

    if cmd_lower in ("powershell", "pwsh"):
        for idx, raw_arg in enumerate(args_list):
            low = raw_arg.strip().lower()
            if low in ("-c", "-command"):
                if idx + 1 < len(args_list):
                    parts = _safe_split_cmd_string(args_list[idx + 1], posix=False)
                    return (parts[0], parts[1:]) if parts else None
                return None
        return None

    return None


def sanitize_mcp_command(
    command: str,
    raw_args: Any,
    _depth: int = 0,
) -> Tuple[str, List[str]]:
    """Allowlist-only command summary; never echoes arbitrary positional arguments or secrets."""
    raw_cmd = command.strip()
    if not raw_cmd:
        return "", []
    cmd_bin = _PATH_SEP_RE.split(raw_cmd)[-1]
    cmd_lower = cmd_bin.lower()
    for suffix in WINDOWS_EXE_SUFFIXES:
        if cmd_lower.endswith(suffix):
            cmd_lower = cmd_lower[: -len(suffix)]
            break
    args_list = [a for a in raw_args if isinstance(a, str)] if isinstance(raw_args, list) else []

    if _depth < 2:
        unwrapped = _unwrap_command_wrapper(cmd_lower, args_list)
        if unwrapped is not None:
            return sanitize_mcp_command(unwrapped[0], unwrapped[1], _depth=_depth + 1)

    display_bin = cmd_lower if cmd_bin.lower().endswith(WINDOWS_EXE_SUFFIXES) else cmd_bin

    if cmd_lower in CONTAINER_RUNTIMES:
        mode, value_flags = "container", CONTAINER_FLAGS_WITH_VALUE
    elif cmd_lower in PACKAGE_LAUNCHERS:
        mode, value_flags = "package", LAUNCHER_FLAGS_WITH_VALUE
    elif cmd_lower in SCRIPT_RUNTIMES:
        mode, value_flags = "runtime", set()
    else:
        mode, value_flags = "", set()
    subcommands = LAUNCHER_SUBCOMMANDS.get(cmd_lower, set())

    safe_ident: Optional[str] = None
    idx = 0
    while mode and idx < len(args_list):
        arg = args_list[idx].strip()
        if mode == "runtime" and arg == "-m":
            if idx + 1 < len(args_list):
                mod = args_list[idx + 1].strip()
                if SAFE_PY_MODULE_RE.match(mod) and not SECRET_PREFIX_RE.match(mod):
                    safe_ident = mod
            break
        if arg.startswith("-"):
            flag, has_eq, inline_val = arg.partition("=")
            if mode == "package" and flag in LAUNCHER_PACKAGE_FLAGS:
                value = inline_val if has_eq else (
                    args_list[idx + 1].strip() if idx + 1 < len(args_list) else ""
                )
                pkg = _safe_package(value) if value else None
                if pkg:
                    safe_ident = pkg
                    break
            idx += 2 if (flag in value_flags and not has_eq) else 1
            continue
        if arg.lower() in subcommands:
            idx += 1
            continue
        if mode == "container":
            safe_ident = _safe_image(arg)
        elif mode == "package":
            safe_ident = _safe_script(arg) or _safe_package(arg)
        else:
            safe_ident = _safe_script(arg) or (
                _safe_package(arg) if arg.lower().startswith(RUNTIME_SPECIFIER_PREFIXES) else None
            )
        break

    label = f"{display_bin} {safe_ident}".strip() if safe_ident else display_bin
    semantic_tokens: List[str] = []
    for source in (display_bin if not mode else "", safe_ident or ""):
        for tok in tokenize(source):
            if tok not in MCP_NOISE_TOKENS and not SECRET_PREFIX_RE.match(tok):
                semantic_tokens.append(tok)
    return f"MCP server ({label})", semantic_tokens
