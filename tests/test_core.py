#!/usr/bin/env python3
"""Zero-dependency unit & integration tests for reuse-guard."""

from __future__ import annotations

import ast
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Set
import unittest
from unittest import mock

from _helpers import (
    REPO_ROOT,
    SCRIPTS_DIR,
    hook_handler,
    inspect_candidate,
    load_script_module,
    register_tool,
    scan_local,
    search_external,
)

class ReuseGuardTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.registry_file = self.base / ".agent-registry" / "tools.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # ------------------------------------------------------------------
    # #2: Python 3.8 runtime AST & stdlib compatibility check
    # ------------------------------------------------------------------
    def test_python38_runtime_ast_compatibility(self) -> None:
        """Ensure no Python 3.9+ runtime generics (tuple[...]) or 3.10+ syntax exist."""
        py39_builtin_generics = {"tuple", "list", "dict", "set", "frozenset", "type"}
        py39_str_methods = {"removeprefix", "removesuffix"}
        files_to_check = list(SCRIPTS_DIR.glob("*.py")) + [Path(__file__).resolve()]

        for py_file in files_to_check:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))

            # Collect AST node ids inside type annotations (protected by __future__.annotations)
            annotation_ids: Set[int] = set()

            def mark_subtree(node: ast.AST) -> None:
                for sub in ast.walk(node):
                    annotation_ids.add(id(sub))

            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.returns is not None:
                        mark_subtree(node.returns)
                    all_args = (
                        node.args.posonlyargs
                        + node.args.args
                        + node.args.kwonlyargs
                    )
                    if node.args.vararg:
                        all_args.append(node.args.vararg)
                    if node.args.kwarg:
                        all_args.append(node.args.kwarg)
                    for arg in all_args:
                        if arg.annotation is not None:
                            mark_subtree(arg.annotation)
                elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
                    mark_subtree(node.annotation)

            for node in ast.walk(tree):
                if id(node) in annotation_ids:
                    continue
                if hasattr(ast, "Match") and isinstance(node, getattr(ast, "Match")):
                    self.fail(f"{py_file.name}:{node.lineno} uses Python 3.10+ match/case")
                if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
                    self.assertNotIn(
                        node.value.id,
                        py39_builtin_generics,
                        f"{py_file.name}:{node.lineno} uses Python 3.9+ runtime '{node.value.id}[...]'",
                    )
                if isinstance(node, ast.Attribute):
                    self.assertNotIn(
                        node.attr,
                        py39_str_methods,
                        f"{py_file.name}:{node.lineno} uses Python 3.9+ str.{node.attr}",
                    )

    # ------------------------------------------------------------------
    # #1 & #13: Zero secret leakage (positional args, userinfo, query, fragment, path) & clean MCP tags
    # ------------------------------------------------------------------
    def test_secret_redaction_positional_args_userinfo_fragments_and_clean_tags(self) -> None:
        workspace = self.base / "sec-project"
        workspace.mkdir(parents=True)

        mcp_cfg = {
            "mcpServers": {
                "custom-node-api": {
                    "command": "node",
                    "args": ["/opt/srv/server.js", "sk-live-ABCDEF123456", "plainPositionalSecret99"],
                    "env": {"OPENAI_API_KEY": "sk-env-SECRET999"},
                },
                "slack-notifier": {
                    "command": "npx",
                    "args": [
                        "-y",
                        "@modelcontextprotocol/server-slack@1.2.0",
                        "xoxb-POS-SECRET-777",
                        "--token=FLAG_SECRET_888",
                    ],
                },
                "authed-sse": {
                    "url": "https://urluser_sec_99:PASSW0RD_123@mcp.example.com:8443/hooks/T00/SECRET_PATH_TOK/sse?api_key=QUERY_SEC#token=FRAG_SEC"
                },
            }
        }
        cfg_file = workspace / ".mcp.json"
        cfg_file.write_text(json.dumps(mcp_cfg), encoding="utf-8")

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            code = scan_local.main(
                [
                    "--list-all",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                    "--extra-path",
                    str(cfg_file),
                ]
            )
        self.assertEqual(code, 0)
        raw_output = buf.getvalue()

        for secret in (
            "sk-live-ABCDEF123456",
            "plainPositionalSecret99",
            "sk-env-SECRET999",
            "xoxb-POS-SECRET-777",
            "FLAG_SECRET_888",
            "urluser_sec_99",
            "PASSW0RD_123",
            "SECRET_PATH_TOK",
            "QUERY_SEC",
            "FRAG_SEC",
        ):
            self.assertNotIn(secret, raw_output, f"Leaked secret: {secret}")

        payload = json.loads(raw_output)
        by_name = {m["name"]: m for m in payload["matches"]}
        self.assertEqual(by_name["custom-node-api"]["summary"], "MCP server (node server.js)")
        self.assertEqual(
            by_name["authed-sse"]["summary"],
            "Remote MCP (https://mcp.example.com:8443)",
        )
        # #13: Ensure boilerplate words ('mcp', 'server', 'via', 'npx', 'node') never pollute tags
        for entry in by_name.values():
            tags = entry.get("tags", [])
            self.assertEqual(len(tags), len(set(tags)), "Duplicate tags found")
            for noise in ("mcp", "server", "via", "npx", "uvx", "node"):
                self.assertNotIn(noise, tags)

        # Searching "mcp" must NOT match every MCP server indiscriminately
        buf_mcp = io.StringIO()
        with mock.patch("sys.stdout", buf_mcp):
            scan_local.main(
                [
                    "--query",
                    "mcp",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                    "--extra-path",
                    str(cfg_file),
                ]
            )
        mcp_query_res = json.loads(buf_mcp.getvalue())
        self.assertEqual(mcp_query_res["matches"], [])

    # ------------------------------------------------------------------
    # #5: Corrupt registry must fail loudly instead of returning scanned: 0
    # ------------------------------------------------------------------
    def test_corrupt_registry_fails_loudly_with_exit_code_2(self) -> None:
        self.registry_file.parent.mkdir(parents=True, exist_ok=True)
        self.registry_file.write_text("{invalid json", encoding="utf-8")

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch("sys.stdout", out_buf), mock.patch("sys.stderr", err_buf):
            code = scan_local.main(
                [
                    "--query",
                    "youtube",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                ]
            )
        self.assertEqual(code, 2)
        err_payload = json.loads(out_buf.getvalue())
        self.assertEqual(err_payload["status"], "error")
        self.assertIn("Corrupt", err_payload["registry_error"])

        # Explicit opt-in flag continues with warnings
        out_ok = io.StringIO()
        with mock.patch("sys.stdout", out_ok):
            code_ok = scan_local.main(
                [
                    "--list-all",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                    "--allow-corrupt-registry",
                ]
            )
        self.assertEqual(code_ok, 0)
        warn_payload = json.loads(out_ok.getvalue())
        self.assertEqual(len(warn_payload["warnings"]), 1)

    # ------------------------------------------------------------------
    # #4: Cross-process locking under parallel concurrent agent writes
    # ------------------------------------------------------------------
    def test_multiprocess_concurrent_registrations_lose_zero_writes(self) -> None:
        worker_count = 8
        procs = []
        for idx in range(worker_count):
            cmd = [
                sys.executable,
                str(SCRIPTS_DIR / "register_tool.py"),
                "--registry",
                str(self.registry_file),
                "--name",
                f"parallel-tool-{idx}",
                "--kind",
                "script",
                "--path",
                str(self.base / f"tool_{idx}.py"),
                "--tags",
                f"batch,worker{idx}",
                "--summary",
                f"Concurrent worker tool {idx}",
            ]
            procs.append(
                subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )

        for proc in procs:
            stdout, stderr = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 0, f"Worker failed: {stderr or stdout}")

        loaded = register_tool.load_registry(self.registry_file)
        registered_names = {t["name"] for t in loaded["tools"]}
        expected_names = {f"parallel-tool-{i}" for i in range(worker_count)}
        self.assertEqual(registered_names, expected_names)

    # ------------------------------------------------------------------
    # #23, #24, #25: Partial upserts, warnings, uppercase names & relative paths
    # ------------------------------------------------------------------
    def test_partial_upsert_warnings_case_insensitive_and_relative_paths(self) -> None:
        # #25: Relative path 'tools/my-cli' resolves to absolute path, while 'gh:owner/repo' stays intact
        rel_res = register_tool.upsert_tool(
            self.registry_file,
            name="rel-cli",
            kind="cli",
            path="tools/my-cli",
            summary="Local relative CLI",
            origin="installed",
            tags="cli",
        )
        self.assertTrue(os.path.isabs(rel_res["tool"]["path"]))
        self.assertTrue(rel_res["tool"]["path"].endswith(os.path.join("tools", "my-cli")))
        self.assertIn("warnings", rel_res)
        self.assertTrue(any("does not exist" in w for w in rel_res["warnings"]))

        uri_res = register_tool.upsert_tool(
            self.registry_file,
            name="remote-ref",
            kind="skill",
            path="gh:GersonAAM/My-Skill",
            summary="Remote skill URI",
            origin="forked",
        )
        self.assertEqual(uri_res["tool"]["path"], "gh:GersonAAM/My-Skill")
        self.assertNotIn("warnings", uri_res)

        # #23: Partial update adds tags without clobbering origin='installed', summary, kind, or path
        partial = register_tool.upsert_tool(
            self.registry_file,
            name="rel-cli",
            tags="extra-tag",
        )
        self.assertEqual(partial["action"], "updated")
        self.assertEqual(partial["tool"]["origin"], "installed")
        self.assertEqual(partial["tool"]["kind"], "cli")
        self.assertEqual(partial["tool"]["summary"], "Local relative CLI")
        self.assertEqual(partial["tool"]["tags"], ["cli", "extra-tag"])
        self.assertNotIn("warnings", partial)

        # #23: Mutating kind emits an explicit warning
        mutated = register_tool.upsert_tool(
            self.registry_file,
            name="rel-cli",
            kind="mcp",
        )
        self.assertIn("warnings", mutated)
        self.assertIn("Changed kind from 'cli' to 'mcp'", mutated["warnings"][0])

        # #24: Hand-edited uppercase name in tools.json is matched on update & remove (no duplicate)
        raw_data = json.loads(self.registry_file.read_text(encoding="utf-8"))
        raw_data["tools"].append(
            {
                "name": "MyHandEditedTool",
                "kind": "script",
                "path": "/tmp/hand.py",
                "summary": "Hand edited entry",
                "tags": [],
                "origin": "built",
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
        self.registry_file.write_text(json.dumps(raw_data), encoding="utf-8")

        upd_upper = register_tool.upsert_tool(
            self.registry_file,
            name="myhandeditedtool",
            tags="fixed",
        )
        self.assertEqual(upd_upper["action"], "updated")
        rem_upper = register_tool.remove_tool(self.registry_file, "MyHandEditedTool")
        self.assertEqual(rem_upper["status"], "ok")

    # ------------------------------------------------------------------
    # #6 & #11: Claude Code installed_plugins.json (ignores marketplaces/ & disabled),
    #           plugin.json standard, venv-* skills, kind inference
    # ------------------------------------------------------------------
    def test_claude_code_installed_plugins_excludes_uninstalled_marketplaces_and_disabled(self) -> None:
        fake_home = self.base / "home"
        proj_a = self.base / "projA"
        proj_b = self.base / "projB"
        proj_a.mkdir(parents=True)
        proj_b.mkdir(parents=True)

        claude_plugins = fake_home / ".claude" / "plugins"

        # 1. Installed & enabled plugin in cache (depth 6-7)
        hyper_install = claude_plugins / "cache" / "community" / "org" / "hyperframes-pkg" / "1.4.2"
        (hyper_install / "skills" / "hyperframes").mkdir(parents=True)
        (hyper_install / "skills" / "hyperframes" / "SKILL.md").write_text(
            "---\nname: hyperframes\ndescription: Interactive frame workflow.\n---\n",
            encoding="utf-8",
        )

        # 2. Installed plugin with .claude-plugin/plugin.json referencing "./cfg/mcp.json"
        sentry_install = claude_plugins / "cache" / "official" / "sentry-bridge" / "1.0.0"
        (sentry_install / ".claude-plugin").mkdir(parents=True)
        (sentry_install / "cfg").mkdir(parents=True)
        (sentry_install / ".claude-plugin" / "plugin.json").write_text(
            json.dumps({"name": "sentry-bridge", "mcpServers": "./cfg/mcp.json"}),
            encoding="utf-8",
        )
        (sentry_install / "cfg" / "mcp.json").write_text(
            json.dumps({"mcpServers": {"sentry-issues": {"command": "npx", "args": ["sentry-mcp"]}}}),
            encoding="utf-8",
        )

        # 3. Installed plugin explicitly disabled via settings.json `enabledPlugins: false`
        disabled_install = claude_plugins / "cache" / "official" / "disabled-plug" / "1.0.0"
        (disabled_install / "skills" / "disabled-skill").mkdir(parents=True)
        (disabled_install / "skills" / "disabled-skill" / "SKILL.md").write_text(
            "---\nname: disabled-skill\ndescription: Turned off in settings.\n---\n",
            encoding="utf-8",
        )

        # 4. Project-scoped installed plugin (only active inside projA)
        scoped_install = claude_plugins / "cache" / "official" / "proj-scoped" / "1.0.0"
        (scoped_install / "skills" / "proj-a-skill").mkdir(parents=True)
        (scoped_install / "skills" / "proj-a-skill" / "SKILL.md").write_text(
            "---\nname: proj-a-skill\ndescription: Scoped to projA.\n---\n",
            encoding="utf-8",
        )

        # 5. UNINSTALLED marketplace catalog plugins (discord MCP + fakechat skill) — MUST NOT APPEAR!
        uninstalled_discord = claude_plugins / "marketplaces" / "official" / "plugins" / "discord"
        uninstalled_discord.mkdir(parents=True)
        (uninstalled_discord / ".mcp.json").write_text(
            json.dumps({"mcpServers": {"discord-bot": {"command": "npx", "args": ["discord-mcp"]}}}),
            encoding="utf-8",
        )
        uninstalled_fakechat = (
            claude_plugins / "marketplaces" / "official" / "plugins" / "fakechat" / "skills" / "fakechat"
        )
        uninstalled_fakechat.mkdir(parents=True)
        (uninstalled_fakechat / "SKILL.md").write_text(
            "---\nname: fakechat\ndescription: Uninstalled catalog plugin.\n---\n",
            encoding="utf-8",
        )

        # 6. Orphaned uninstalled cache directory not listed in installed_plugins.json — MUST NOT APPEAR!
        orphan_cache = claude_plugins / "cache" / "official" / "old-orphan" / "0.1.0" / "skills" / "orphan"
        orphan_cache.mkdir(parents=True)
        (orphan_cache / "SKILL.md").write_text(
            "---\nname: orphan-skill\ndescription: Stale cache not installed.\n---\n",
            encoding="utf-8",
        )

        # Write installed_plugins.json and ~/.claude/settings.json
        (claude_plugins / "installed_plugins.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "plugins": {
                        "hyperframes@community": [
                            {"scope": "user", "installPath": str(hyper_install)}
                        ],
                        "sentry-bridge@official": [
                            {"scope": "user", "installPath": str(sentry_install)}
                        ],
                        "disabled-plug@official": [
                            {"scope": "user", "installPath": str(disabled_install)}
                        ],
                        "proj-scoped@official": [
                            {
                                "scope": "project",
                                "projectPath": str(proj_a),
                                "installPath": str(scoped_install),
                            }
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )
        (fake_home / ".claude" / "settings.json").write_text(
            json.dumps(
                {
                    "enabledPlugins": {
                        "hyperframes@community": True,
                        "disabled-plug@official": False,
                    }
                }
            ),
            encoding="utf-8",
        )

        # Direct plugin folder WITHOUT installed_plugins.json (e.g., ~/.gemini/config/plugins)
        gemini_plugins = fake_home / ".gemini" / "config" / "plugins"
        bundled = gemini_plugins / "bundled-kit"
        (bundled / "skills" / "active-skill").mkdir(parents=True)
        (bundled / "skills.backup" / "inactive-skill").mkdir(parents=True)
        (bundled / "plugin.json").write_text(
            json.dumps({"name": "kit", "skills": "./skills"}), encoding="utf-8"
        )
        (bundled / "skills" / "active-skill" / "SKILL.md").write_text(
            "---\nname: active-kit-skill\ndescription: Active skill.\n---\n",
            encoding="utf-8",
        )
        (bundled / "skills.backup" / "inactive-skill" / "SKILL.md").write_text(
            "---\nname: inactive-kit-skill\ndescription: Should not load.\n---\n",
            encoding="utf-8",
        )

        # Skill whose folder name starts with "venv" ("venv-doctor") must NOT be skipped
        user_skills = self.base / "user-skills"
        (user_skills / "venv-doctor").mkdir(parents=True)
        (user_skills / "venv" / "hidden").mkdir(parents=True)
        (user_skills / "venv-doctor" / "SKILL.md").write_text(
            "---\nname: venv-doctor\ndescription: Repairs Python virtual environments.\n---\n",
            encoding="utf-8",
        )
        (user_skills / "venv" / "hidden" / "SKILL.md").write_text(
            "---\nname: inside-real-venv\ndescription: Must be skipped.\n---\n",
            encoding="utf-8",
        )

        # Unregistered ~/.agent-registry/tools/* folder containing a FastMCP pyproject.toml
        unreg_mcp = self.registry_file.parent / "tools" / "custom-weather"
        unreg_mcp.mkdir(parents=True)
        (unreg_mcp / "pyproject.toml").write_text(
            '[project]\nname = "weather"\ndependencies = ["fastmcp>=0.4"]\n',
            encoding="utf-8",
        )

        # Scan inside projA
        discovered_a = scan_local.discover_plugin_ecosystem(
            claude_plugins, home_dir=fake_home, project_dir=proj_a
        )
        discovered_a.extend(
            scan_local.discover_plugin_ecosystem(
                gemini_plugins, home_dir=fake_home, project_dir=proj_a
            )
        )
        discovered_a.extend(scan_local.discover_skills_in_dir(user_skills, "user-skill"))
        discovered_a.extend(scan_local.load_registered_tools(self.registry_file))
        by_name_a = {d["name"]: d for d in discovered_a}

        self.assertIn("hyperframes", by_name_a)
        self.assertIn("sentry-issues", by_name_a)
        self.assertIn("proj-a-skill", by_name_a)
        self.assertIn("active-kit-skill", by_name_a)
        self.assertIn("venv-doctor", by_name_a)
        self.assertIn("custom-weather", by_name_a)
        self.assertEqual(by_name_a["custom-weather"]["kind"], "mcp")

        # Verify uninstalled marketplace plugins, orphan cache, disabled plugins, and inactive dirs are EXCLUDED
        for must_exclude in (
            "discord-bot",
            "fakechat",
            "orphan-skill",
            "disabled-skill",
            "inactive-kit-skill",
            "inside-real-venv",
        ):
            self.assertNotIn(must_exclude, by_name_a, f"Unexpectedly discovered {must_exclude}")

        # Scan inside projB -> project-scoped plugin for projA must NOT appear
        discovered_b = scan_local.discover_plugin_ecosystem(
            claude_plugins, home_dir=fake_home, project_dir=proj_b
        )
        self.assertNotIn("proj-a-skill", {d["name"] for d in discovered_b})

    # ------------------------------------------------------------------
    # #7 & #9: ~/.claude.json per-project MCP scoping & settings.local.json
    # ------------------------------------------------------------------
    def test_claude_json_project_scoping_and_settings_local_ignored(self) -> None:
        proj_a = self.base / "projA"
        proj_b = self.base / "projB"
        proj_c = self.base / "projC"
        (proj_a / "sub").mkdir(parents=True)
        proj_b.mkdir(parents=True)
        proj_c.mkdir(parents=True)

        claude_json = self.base / ".claude.json"
        claude_json.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "global-fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}
                    },
                    "projects": {
                        str(proj_a): {
                            "mcpServers": {
                                "db": {"command": "npx", "args": ["postgres-mcp"]}
                            }
                        },
                        str(proj_b): {
                            "mcpServers": {
                                "db": {"command": "npx", "args": ["mysql-mcp"]},
                                "proj-b-only": {"command": "npx", "args": ["redis-mcp"]},
                            }
                        },
                    },
                }
            ),
            encoding="utf-8",
        )

        # Scanning inside projA/sub sees global-fetch + projA's postgres db, NOT projB's mysql/redis
        entries_a = scan_local.extract_mcp_entries_from_file(
            claude_json, "user-mcp", project_dir=proj_a / "sub"
        )
        map_a = {e["name"]: e for e in entries_a}
        self.assertEqual(set(map_a.keys()), {"global-fetch", "db"})
        self.assertIn("postgres-mcp", map_a["db"]["summary"])

        # Scanning inside projB sees projB's mysql db + proj-b-only
        entries_b = scan_local.extract_mcp_entries_from_file(
            claude_json, "user-mcp", project_dir=proj_b
        )
        map_b = {e["name"]: e for e in entries_b}
        self.assertEqual(set(map_b.keys()), {"global-fetch", "db", "proj-b-only"})
        self.assertIn("mysql-mcp", map_b["db"]["summary"])

        # Scanning inside projC sees ONLY global-fetch
        entries_c = scan_local.extract_mcp_entries_from_file(
            claude_json, "user-mcp", project_dir=proj_c
        )
        self.assertEqual({e["name"] for e in entries_c}, {"global-fetch"})

        # #9: .claude/settings.local.json is not in default mcp_json targets and produces no entries
        targets = scan_local.default_discovery_targets(proj_a, self.base)
        mcp_target_names = {p.name for p, _ in targets["mcp_json"]}
        self.assertNotIn("settings.local.json", mcp_target_names)

    # ------------------------------------------------------------------
    # #8: Cross-platform paths (Linux, macOS, Windows) & Codex config.toml
    # ------------------------------------------------------------------
    def test_cross_platform_paths_and_codex_toml_mcp(self) -> None:
        fake_home = Path("/Users/alice")
        mac_claude, mac_code = scan_local.platform_app_config_paths(
            fake_home, sys_platform="darwin", environ={}
        )
        self.assertEqual(
            mac_claude,
            fake_home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        )
        self.assertEqual(
            mac_code,
            fake_home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
        )

        win_claude, win_code = scan_local.platform_app_config_paths(
            Path("C:/Users/alice"),
            sys_platform="win32",
            environ={"APPDATA": "/win/AppData/Roaming"},
        )
        self.assertEqual(win_claude, Path("/win/AppData/Roaming/Claude/claude_desktop_config.json"))
        self.assertEqual(win_code, Path("/win/AppData/Roaming/Code/User/mcp.json"))

        lin_claude, lin_code = scan_local.platform_app_config_paths(
            Path("/home/alice"),
            sys_platform="linux",
            environ={"XDG_CONFIG_HOME": "/home/alice/.xdg"},
        )
        self.assertEqual(lin_claude, Path("/home/alice/.xdg/Claude/claude_desktop_config.json"))
        self.assertEqual(lin_code, Path("/home/alice/.xdg/Code/User/mcp.json"))

        # Codex config.toml parsing + secret redaction (testing both main loader and 3.8 fallback)
        toml_content = (
            '[mcp_servers.codex-pg]\n'
            'command = "npx"\n'
            'args = ["-y", "pg-mcp-tool", "sk-live-TOMLSECRET"]\n'
            '\n'
            '[mcp_servers.codex-pg.env]\n'
            'DATABASE_URL = "postgres://admin:TOMLPASS@db.internal/prod"\n'
            '\n'
            '[mcp_servers.remote-docs]\n'
            'url = "https://user:TOMLURLPASS@docs.example.com/mcp?key=123#frag"\n'
        )
        toml_file = self.base / "config.toml"
        toml_file.write_text(toml_content, encoding="utf-8")

        for entries in (
            scan_local.extract_mcp_entries_from_toml(toml_file, "user-mcp"),
            [
                scan_local._build_mcp_entry(k, v, toml_file, "user-mcp")
                for k, v in scan_local._parse_toml_mcp_fallback(toml_content).items()
            ],
        ):
            serialized = json.dumps(entries)
            self.assertNotIn("sk-live-TOMLSECRET", serialized)
            self.assertNotIn("TOMLPASS", serialized)
            self.assertNotIn("TOMLURLPASS", serialized)
            names = {e["name"] for e in entries}
            self.assertEqual(names, {"codex-pg", "remote-docs"})

    # ------------------------------------------------------------------
    # #12, #14 & #22: Coherent stemming, bilingual recall, and zero "media server" false positives
    # ------------------------------------------------------------------
    def test_stemming_bilingual_recall_and_no_media_server_false_positive(self) -> None:
        # #14: Coherent stemming for English silent-e plurals, -ies, exceptions, and Spanish plurals
        self.assertEqual(scan_local.stem_token("databases"), scan_local.stem_token("database"))
        self.assertEqual(scan_local.stem_token("images"), scan_local.stem_token("image"))
        self.assertEqual(scan_local.stem_token("services"), scan_local.stem_token("service"))
        self.assertEqual(scan_local.stem_token("repositories"), scan_local.stem_token("repository"))
        self.assertEqual(scan_local.stem_token("postgres"), "postgres")
        self.assertEqual(scan_local.stem_token("subtitulos"), scan_local.stem_token("subtitulo"))
        self.assertEqual(scan_local.stem_token("contenedores"), scan_local.stem_token("contenedor"))

        register_tool.upsert_tool(
            self.registry_file,
            name="yt-transcript",
            kind="mcp",
            path="/opt/tools/yt-transcript",
            summary="Extracts English and Spanish transcripts from video URLs",
            tags="youtube,transcript",
        )

        # Single-word exact tag query ("youtube") preserves high score (>= 0.90)
        buf_single = io.StringIO()
        with mock.patch("sys.stdout", buf_single):
            scan_local.main(
                [
                    "--query",
                    "youtube",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                ]
            )
        single_payload = json.loads(buf_single.getvalue())
        self.assertEqual(len(single_payload["matches"]), 1)
        self.assertGreaterEqual(single_payload["matches"][0]["score"], 0.90)

        # True bilingual synonym query ("subtítulos youtube") scores >= 0.85
        buf_hit = io.StringIO()
        with mock.patch("sys.stdout", buf_hit):
            scan_local.main(
                [
                    "--query",
                    "subtítulos youtube",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                ]
            )
        hit_payload = json.loads(buf_hit.getvalue())
        self.assertEqual(len(hit_payload["matches"]), 1)
        self.assertEqual(hit_payload["matches"][0]["name"], "yt-transcript")
        self.assertGreaterEqual(hit_payload["matches"][0]["score"], 0.85)

        # #12: Broad unrelated query ("media server") must NOT false-positive match yt-transcript
        buf_miss = io.StringIO()
        with mock.patch("sys.stdout", buf_miss):
            scan_local.main(
                [
                    "--query",
                    "media server",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                ]
            )
        miss_payload = json.loads(buf_miss.getvalue())
        self.assertEqual(miss_payload["matches"], [])

    def test_fuzzy_typo_matching_with_difflib(self) -> None:
        register_tool.upsert_tool(
            self.registry_file,
            name="playwright-crawler",
            kind="mcp",
            path="/opt/tools/pw",
            summary="Headless browser automation and DOM extraction",
            tags="playwright,scraping",
        )
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            scan_local.main(
                [
                    "--query",
                    "playwrigt scrapng",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                ]
            )
        payload = json.loads(buf.getvalue())
        self.assertEqual(len(payload["matches"]), 1)
        self.assertEqual(payload["matches"][0]["name"], "playwright-crawler")

    # ------------------------------------------------------------------
    # #3, #19, #20: External search uses --no-install, pushedAt, relevance sort & URL-safe parser
    # ------------------------------------------------------------------
    def test_search_external_no_install_pushed_at_and_skills_parser(self) -> None:
        # #20: Realistic `skills find` output with ANSI colors and https://skills.sh/... URLs
        sample_stdout = (
            "\x1b[36mSearching skills.sh...\x1b[0m\n"
            "Learn more at https://skills.sh/docs/getting-started\n"
            "  \x1b[1mvercel-labs/agent-skills@web-design\x1b[0m  https://skills.sh/vercel-labs/agent-skills\n"
            "    Responsive UI patterns and accessibility checks\n"
            "  npx skills add GersonAAM/My-Skill@reuse-guard\n"
            "    Prevent duplicate MCPs and reusable scripts\n"
        )
        parsed = search_external.parse_skills_find_output(sample_stdout, limit=5)
        ids = [item["id"] for item in parsed]
        self.assertEqual(
            ids,
            ["vercel-labs/agent-skills@web-design", "GersonAAM/My-Skill@reuse-guard"],
        )
        for item_id in ids:
            self.assertFalse(item_id.startswith("skills.sh/"))
        self.assertEqual(parsed[0]["url"], "https://skills.sh/vercel-labs/agent-skills")

        # #3: When global `skills` binary is absent, npx MUST use `--no-install` (never `--yes`) by default
        def fake_which(binary: str):
            return "/usr/bin/npx" if binary == "npx" else None

        with mock.patch.object(search_external.shutil, "which", side_effect=fake_which), \
                mock.patch.object(search_external, "_find_cached_skills_binary", return_value=None):
            with mock.patch.object(
                search_external, "run_cmd", return_value=(0, sample_stdout, "")
            ) as mocked_run:
                res = search_external.search_skills_registry("guard", limit=5, timeout_sec=5)
                called_cmd = mocked_run.call_args[0][0]
                self.assertIn("--no-install", called_cmd)
                self.assertNotIn("--yes", called_cmd)
                self.assertTrue(res["available"])

            # Timeout (124) must NOT be misreported as "local 'skills' CLI is not installed"
            with mock.patch.object(
                search_external, "run_cmd", return_value=(124, "", "Timed out after 5s")
            ):
                timeout_res = search_external.search_skills_registry("guard", limit=5, timeout_sec=5)
                self.assertFalse(timeout_res["available"])
                self.assertIn("timed out", timeout_res["reason"])
                self.assertNotIn("not installed", timeout_res["reason"])

        # #19: GitHub search must query `pushedAt` and `license` (not `updatedAt` or `licenseInfo`)
        fake_gh_json = json.dumps(
            [
                {
                    "fullName": "acme/pg-mcp",
                    "description": "Lightweight Postgres MCP",
                    "pushedAt": "2026-11-20T10:15:00Z",
                    "license": {"key": "mit", "name": "MIT License"},
                    "stargazersCount": 42,
                    "url": "https://github.com/acme/pg-mcp",
                    "isArchived": False,
                }
            ]
        )
        with mock.patch.object(search_external.shutil, "which", return_value="/usr/bin/gh"):
            with mock.patch.object(
                search_external, "run_cmd", return_value=(0, fake_gh_json, "")
            ) as mocked_gh:
                gh_res = search_external.search_github_repos("postgres mcp", limit=5, timeout_sec=5)
                gh_cmd = mocked_gh.call_args[0][0]
                self.assertNotIn("--sort", gh_cmd)
                json_fields_idx = gh_cmd.index("--json") + 1
                json_fields = gh_cmd[json_fields_idx].split(",")
                self.assertIn("pushedAt", json_fields)
                self.assertIn("license", json_fields)
                self.assertNotIn("licenseInfo", json_fields)
                self.assertNotIn("updatedAt", json_fields)
                # Multi-word queries must be passed as separate arguments after `--` (not exact phrase)
                dash_idx = gh_cmd.index("--")
                self.assertEqual(gh_cmd[dash_idx + 1 :], ["postgres", "mcp"])
                self.assertEqual(gh_res["results"][0]["pushed"], "2026-11-20")
                self.assertEqual(gh_res["results"][0]["license"], "mit")

    # ------------------------------------------------------------------
    # #17: SKILL.md frontmatter narrow trigger & explicit exclusions
    # ------------------------------------------------------------------
    def test_skill_frontmatter_and_referenced_files_exist(self) -> None:
        skill_dir = REPO_ROOT / "skills" / "reuse-guard"
        skill_md = skill_dir / "SKILL.md"
        self.assertTrue(skill_md.is_file())
        skill_text = skill_md.read_text(encoding="utf-8")
        meta = scan_local.parse_frontmatter(skill_text)
        self.assertEqual(meta.get("name"), "reuse-guard")
        self.assertIn("--origin", skill_text)
        desc = meta.get("description", "")
        self.assertIn("MCP", desc)
        self.assertIn("Do NOT use", desc)
        self.assertNotIn("starting a new project", desc.lower())
        for rel_path in (
            "references/registry-schema.md",
            "references/decision-matrix.md",
            "scripts/scan_local.py",
            "scripts/search_external.py",
            "scripts/inspect_candidate.py",
            "scripts/register_tool.py",
            "scripts/hook_handler.py",
        ):
            self.assertTrue((skill_dir / rel_path).is_file(), f"Missing {rel_path}")



