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
import sys
from typing import Any, Dict, List, Optional, Tuple

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _common import (  # noqa: E402
    VALID_KINDS,
    RegistryCorruptError,
    read_registry_document,
    resolve_registry_path,
    safe_slug,
)

MAX_SESSION_SUMMARY_TOOLS = 15

UNPINNED_NPX_RE = re.compile(
    r"(?:^|[;&|()\s])npx(?:\.cmd|\.exe)?\s+(?:[^;&|\n]*\s+)?(?:-y|--yes)\b",
    re.IGNORECASE,
)
SKILLS_ADD_RE = re.compile(
    r"(?:^|[;&|()\s])(?:npx(?:\.cmd|\.exe)?\s+(?:--yes\s+|-y\s+)?)?skills(?:\.cmd|\.exe)?\s+add\b",
    re.IGNORECASE,
)
PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba)?sh\b|"
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,160}\|\s*(?:iex|invoke-expression)\b",
    re.IGNORECASE,
)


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


def detect_security_gate_trigger(command_line: str) -> Optional[str]:
    """Return a human-readable Security Gate reason if command_line installs unapproved code."""
    if not command_line or not command_line.strip():
        return None
    if PIPE_TO_SHELL_RE.search(command_line):
        return (
            "Reuse Guard Security Gate: Remote pipe-to-shell execution (`curl/wget | sh`) "
            "requires explicit user approval."
        )
    if SKILLS_ADD_RE.search(command_line):
        return (
            "Reuse Guard Security Gate: Installing external Agent Skills (`skills add`) "
            "requires explicit user approval."
        )
    if UNPINNED_NPX_RE.search(command_line):
        return (
            "Reuse Guard Security Gate: Unpinned `npx -y` package download/execution "
            "requires explicit user approval."
        )
    return None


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
