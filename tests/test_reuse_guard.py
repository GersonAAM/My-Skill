#!/usr/bin/env python3
"""Zero-dependency unit & integration tests for reuse-guard scripts."""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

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


class ReuseGuardTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.registry_file = self.base / ".agent-registry" / "tools.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_register_upsert_list_and_remove(self) -> None:
        res1 = register_tool.upsert_tool(
            self.registry_file,
            name="yt-transcript",
            kind="mcp",
            path=str(self.base / "tools" / "yt-transcript"),
            summary="Fetches YouTube transcripts and video captions",
            tags="youtube, transcript",
        )
        self.assertEqual(res1["action"], "created")
        self.assertEqual(res1["tool"]["tags"], ["transcript", "youtube"])

        # Upsert merges tags and updates summary while preserving created_at
        res2 = register_tool.upsert_tool(
            self.registry_file,
            name="yt-transcript",
            kind="mcp",
            path=str(self.base / "tools" / "yt-transcript"),
            summary="Fetches YouTube transcripts, chapters, and video captions",
            tags="captions, subtítulos",
        )
        self.assertEqual(res2["action"], "updated")
        self.assertEqual(
            res2["tool"]["tags"],
            ["captions", "subtitulos", "transcript", "youtube"],
        )

        loaded = register_tool.load_registry(self.registry_file)
        self.assertEqual(len(loaded["tools"]), 1)

        rem = register_tool.remove_tool(self.registry_file, "yt-transcript")
        self.assertEqual(rem["action"], "removed")
        self.assertEqual(len(register_tool.load_registry(self.registry_file)["tools"]), 0)

    def test_bilingual_synonym_search_matches_yt_transcript(self) -> None:
        """Searching 'subtítulos youtube' in Spanish must find 'yt-transcript' registered in English."""
        register_tool.upsert_tool(
            self.registry_file,
            name="yt-transcript",
            kind="mcp",
            path="/opt/tools/yt-transcript",
            summary="Extracts English/Spanish transcripts from video URLs",
            tags="youtube,transcript",
        )
        register_tool.upsert_tool(
            self.registry_file,
            name="pg-backup",
            kind="script",
            path="/opt/tools/pg-backup.py",
            summary="Automated PostgreSQL snapshot uploader",
            tags="postgres,backup,sql",
        )

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            code = scan_local.main(
                [
                    "--query",
                    "subtítulos youtube",
                    "--registry",
                    str(self.registry_file),
                    "--no-default-paths",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["scanned"], 2)
        self.assertGreaterEqual(len(payload["matches"]), 1)
        top = payload["matches"][0]
        self.assertEqual(top["name"], "yt-transcript")
        self.assertGreaterEqual(top["score"], 0.8)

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

    def test_mcp_and_skill_autodiscovery_redacts_secrets(self) -> None:
        workspace = self.base / "demo-project"
        workspace.mkdir(parents=True)

        # Create a .mcp.json containing sensitive env secrets and URL query tokens
        mcp_cfg = {
            "mcpServers": {
                "slack-notifier": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-slack", "--token=SECRET123"],
                    "env": {"SLACK_BOT_TOKEN": "xoxb-SUPER-SECRET-TOKEN"},
                },
                "remote-analytics": {
                    "url": "https://mcp.example.com/sse?api_key=TOP_SECRET_999"
                },
            }
        }
        (workspace / ".mcp.json").write_text(json.dumps(mcp_cfg), encoding="utf-8")

        # Create a local skill inside .agents/skills/pdf-invoice/SKILL.md
        skill_dir = workspace / ".agents" / "skills" / "pdf-invoice"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            "---\n"
            "name: pdf-invoice-parser\n"
            "description: >\n"
            "  Extracts structured line items and totals from PDF invoices via OCR.\n"
            "---\n\n# PDF Invoice Parser\n",
            encoding="utf-8",
        )

        # Scan via AGENT_REGISTRY_PATHS
        env_paths = os.pathsep.join([str(workspace / ".mcp.json"), str(workspace / ".agents" / "skills")])
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"AGENT_REGISTRY_PATHS": env_paths}, clear=False):
            with mock.patch("sys.stdout", buf):
                scan_local.main(
                    [
                        "--list-all",
                        "--registry",
                        str(self.registry_file),
                        "--no-default-paths",
                    ]
                )

        raw_output = buf.getvalue()
        # Secrets must NEVER leak into scan output
        self.assertNotIn("xoxb-SUPER-SECRET-TOKEN", raw_output)
        self.assertNotIn("SECRET123", raw_output)
        self.assertNotIn("TOP_SECRET_999", raw_output)

        payload = json.loads(raw_output)
        names = {m["name"] for m in payload["matches"]}
        self.assertIn("slack-notifier", names)
        self.assertIn("remote-analytics", names)
        self.assertIn("pdf-invoice-parser", names)

    def test_search_external_strips_ansi_and_respects_skip_flags(self) -> None:
        colored = "\x1b[32mowner/cool-skill@v1\x1b[0m"
        self.assertEqual(search_external.strip_ansi(colored), "owner/cool-skill@v1")

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            code = search_external.main(
                ["--query", "bigquery", "--skip-skills", "--skip-github"]
            )
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertIn("NEVER auto-install", payload["security_gate"])
        self.assertFalse(payload["skills"]["available"])
        self.assertFalse(payload["github"]["available"])


    def test_skill_frontmatter_and_referenced_files_exist(self) -> None:
        skill_dir = REPO_ROOT / "skills" / "reuse-guard"
        skill_md = skill_dir / "SKILL.md"
        self.assertTrue(skill_md.is_file())
        meta = scan_local.parse_frontmatter(skill_md.read_text(encoding="utf-8"))
        self.assertEqual(meta.get("name"), "reuse-guard")
        self.assertIn("MCP", meta.get("description", ""))
        for rel_path in (
            "references/registry-schema.md",
            "references/decision-matrix.md",
            "scripts/scan_local.py",
            "scripts/search_external.py",
            "scripts/register_tool.py",
        ):
            self.assertTrue((skill_dir / rel_path).is_file(), f"Missing {rel_path}")


if __name__ == "__main__":
    unittest.main()
