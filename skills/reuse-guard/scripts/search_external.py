#!/usr/bin/env python3
"""Optional Phase 2 wrapper over `npx skills find` and `gh search repos`.

Zero external dependencies (Python 3.8+ standard library only).
Strips ANSI escape codes, filters archived repositories, never auto-installs anything,
and emits a compact LLM-ready summary for the Phase 2 Decision Matrix & Security Gate.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


def run_cmd(cmd: List[str], timeout_sec: int) -> TupleResult:
    try:
        env = dict(os.environ)
        env["NO_COLOR"] = "1"
        env["CI"] = "1"
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            shell=False,
            env=env,
        )
        return proc.returncode, strip_ansi(proc.stdout), strip_ansi(proc.stderr)
    except subprocess.TimeoutExpired:
        return 124, "", f"Timed out after {timeout_sec}s"
    except OSError as exc:
        return 127, "", str(exc)


TupleResult = tuple[int, str, str]


def search_npx_skills(query: str, limit: int, timeout_sec: int) -> Dict[str, Any]:
    npx_bin = shutil.which("npx")
    if not npx_bin:
        return {"available": False, "reason": "npx not found in PATH", "results": []}

    code, stdout, stderr = run_cmd(
        [npx_bin, "--yes", "skills", "find", query], timeout_sec=timeout_sec
    )
    if code != 0:
        msg = " ".join(stderr.strip().split())[:160] or f"exit code {code}"
        return {"available": True, "error": msg, "results": []}

    results: List[Dict[str, str]] = []
    seen = set()
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    for idx, line in enumerate(lines):
        # Match patterns like `owner/repo@skill` or `npx skills add owner/repo` or URLs
        repo_match = re.search(
            r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:@[A-Za-z0-9_.-]+)?)", line
        )
        if not repo_match:
            continue
        identifier = repo_match.group(1)
        if identifier.lower() in ("skills.sh/docs", "github.com/vercel-labs") or identifier in seen:
            continue
        if identifier.startswith(("http/", "https/")):
            continue
        seen.add(identifier)
        context = line
        if idx + 1 < len(lines) and not re.search(r"https?://|npx skills", lines[idx + 1]):
            context = f"{line} — {lines[idx + 1]}"
        results.append(
            {
                "id": identifier,
                "summary": " ".join(context.split())[:160],
            }
        )
        if len(results) >= limit:
            break

    return {"available": True, "results": results}


def search_github_repos(
    query: str,
    limit: int,
    timeout_sec: int,
    include_archived: bool = False,
) -> Dict[str, Any]:
    gh_bin = shutil.which("gh")
    if not gh_bin:
        return {"available": False, "reason": "gh CLI not found in PATH", "results": []}

    fetch_limit = min(max(limit + 3, 5), 20)
    cmd = [
        gh_bin,
        "search",
        "repos",
        query,
        "--sort",
        "stars",
        "--limit",
        str(fetch_limit),
        "--json",
        "fullName,description,updatedAt,licenseInfo,stargazersCount,url,isArchived",
    ]
    code, stdout, stderr = run_cmd(cmd, timeout_sec=timeout_sec)
    if code != 0:
        msg = " ".join(stderr.strip().split())[:180] or f"exit code {code}"
        return {"available": True, "error": msg, "results": []}

    try:
        raw_items = json.loads(stdout) if stdout.strip() else []
    except json.JSONDecodeError as exc:
        return {"available": True, "error": f"Invalid JSON from gh: {exc}", "results": []}

    repos: List[Dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        if item.get("isArchived") and not include_archived:
            continue
        lic_obj = item.get("licenseInfo")
        license_key = "NONE"
        if isinstance(lic_obj, dict):
            license_key = str(
                lic_obj.get("spdxId") or lic_obj.get("key") or lic_obj.get("name") or "NONE"
            )
        updated_raw = str(item.get("updatedAt", ""))
        updated_date = updated_raw[:10] if len(updated_raw) >= 10 else updated_raw
        repos.append(
            {
                "repo": item.get("fullName", ""),
                "stars": int(item.get("stargazersCount", 0) or 0),
                "license": license_key,
                "updated": updated_date,
                "url": item.get("url", ""),
                "description": " ".join(str(item.get("description") or "").split())[:140],
            }
        )
        if len(repos) >= limit:
            break

    return {"available": True, "results": repos}


def format_table(payload: Dict[str, Any]) -> str:
    lines: List[str] = [f"External discovery for '{payload['query']}':"]
    skills_block = payload.get("skills", {})
    gh_block = payload.get("github", {})

    lines.append("\n[1] Agent Skills Registry (npx skills find)")
    if not skills_block.get("available"):
        lines.append(f"  Skipped: {skills_block.get('reason', 'unavailable')}")
    elif skills_block.get("error"):
        lines.append(f"  Unavailable: {skills_block['error']}")
    elif not skills_block.get("results"):
        lines.append("  No matching skills found.")
    else:
        for item in skills_block["results"]:
            lines.append(f"  - {item['id']}: {item['summary']}")

    lines.append("\n[2] GitHub Repositories (gh search repos)")
    if not gh_block.get("available"):
        lines.append(f"  Skipped: {gh_block.get('reason', 'unavailable')}")
    elif gh_block.get("error"):
        lines.append(f"  Unavailable: {gh_block['error']}")
    elif not gh_block.get("results"):
        lines.append("  No matching repositories found.")
    else:
        lines.append(f"  {'STARS':<7} {'LICENSE':<12} {'UPDATED':<11} {'REPO':<30} DESCRIPTION")
        lines.append("  " + "-" * 86)
        for repo in gh_block["results"]:
            lines.append(
                f"  {repo['stars']:<7} {repo['license'][:11]:<12} {repo['updated']:<11} "
                f"{repo['repo'][:29]:<30} {repo['description'][:42]}"
            )

    lines.append(
        "\nSECURITY GATE: Do NOT auto-install any external result without explicit user approval."
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Search external skill registries and GitHub repositories (read-only)."
    )
    parser.add_argument(
        "--query",
        "-q",
        required=True,
        help="Concept or capability keywords to search externally",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=6,
        help="Maximum results per ecosystem (default: 6)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="Subprocess timeout in seconds per tool (default: 15)",
    )
    parser.add_argument(
        "--skip-skills",
        action="store_true",
        help="Skip `npx skills find` query",
    )
    parser.add_argument(
        "--skip-github",
        action="store_true",
        help="Skip `gh search repos` query",
    )
    parser.add_argument(
        "--include-archived",
        action="store_true",
        help="Include archived GitHub repositories",
    )
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: compact json)",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    limit = max(1, min(args.limit, 15))

    skills_res = (
        {"available": False, "reason": "skipped by flag", "results": []}
        if args.skip_skills
        else search_npx_skills(args.query, limit=limit, timeout_sec=args.timeout)
    )
    gh_res = (
        {"available": False, "reason": "skipped by flag", "results": []}
        if args.skip_github
        else search_github_repos(
            args.query,
            limit=limit,
            timeout_sec=args.timeout,
            include_archived=args.include_archived,
        )
    )

    payload = {
        "query": args.query,
        "security_gate": "NEVER auto-install third-party code without explicit user approval.",
        "skills": skills_res,
        "github": gh_res,
    }
    if args.format == "table":
        print(format_table(payload))
    else:
        print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
