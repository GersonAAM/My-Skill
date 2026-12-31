"""Shared test helpers and preloaded reuse-guard script modules."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "reuse-guard" / "scripts"


def load_script_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


register_tool = load_script_module("register_tool", "register_tool.py")
scan_local = load_script_module("scan_local", "scan_local.py")
search_external = load_script_module("search_external", "search_external.py")
inspect_candidate = load_script_module("inspect_candidate", "inspect_candidate.py")
hook_handler = load_script_module("hook_handler", "hook_handler.py")
