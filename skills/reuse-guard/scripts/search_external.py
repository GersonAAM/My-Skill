#!/usr/bin/env python3
"""Optional Phase 2 wrapper over local `skills` CLI and `gh search repos`.

Zero external dependencies (Python 3.8+ standard library only).
By default, NEVER downloads or executes unpinned npm packages (`npx --no-install`).
Uses GitHub `pushedAt` (actual commit activity) and relevance ranking by default,
filters archived repositories, strips ANSI codes, and emits compact JSON or tables.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _common import ES_TO_EN, apply_phrase_replacements, fold_accents  # noqa: E402

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
# GitHub owners cannot contain dots or underscores: alphanumeric + internal hyphens only.
SKILL_ID_RE = re.compile(
    r"(?:^|[\s`\"'(])"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
    r"/[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
    r"(?:@[A-Za-z0-9][A-Za-z0-9._-]{0,63})?)"
    r"(?=$|[\s`\"'),:;])"
)

# Decorations that may precede a skill identifier at the start of a `skills find` line.
LINE_DECORATION_RE = re.compile(r"^[\s\-─│└├•*>]*(?:\d+[.)]\s*)?(?:npx\s+skills\s+add\s+)?")
NPX_SKILLS_ADD_RE = re.compile(r"\bnpx\s+skills\s+add\b")
QUERY_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9.+#-]*")
SPANISH_STOPWORDS = {
    "a", "al", "con", "crear", "de", "del", "el", "en", "hacer", "la", "las", "los",
    "para", "por", "que", "un", "una", "unos", "unas", "y",
}

TupleResult = Tuple[int, str, str]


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
        # stdout is cleaned by its consumer (the skills parser); gh emits plain JSON
        return proc.returncode, proc.stdout, strip_ansi(proc.stderr)
    except subprocess.TimeoutExpired:
        return 124, "", f"Timed out after {timeout_sec}s"
    except OSError as exc:
        return 127, "", str(exc)


def _skill_id_at_line_start(line_without_urls: str) -> Optional[str]:
    """Return the identifier only when it opens the line (after list/tree decorations).

    Description lines that merely mention `owner/repo` mid-sentence are not skill rows.
    """
    prefix = LINE_DECORATION_RE.match(line_without_urls)
    rest = line_without_urls[prefix.end():] if prefix else line_without_urls
    match = SKILL_ID_RE.search(rest)
    if not match:
        return None
    if rest[: match.start(1)].strip(" `\"'("):
        return None
    return match.group(1).rstrip(".")


def parse_skills_find_output(stdout: str, limit: int) -> List[Dict[str, str]]:
    """Extract `<owner>/<repo>(@<skill>)?` entries without misparsing URLs like https://skills.sh/..."""
    results: List[Dict[str, str]] = []
    seen = set()
    clean_lines = [ln.strip() for ln in strip_ansi(stdout).splitlines() if ln.strip()]
    consumed: set = set()

    for idx, line in enumerate(clean_lines):
        if idx in consumed:
            continue
        urls_in_line = URL_RE.findall(line)
        line_without_urls = URL_RE.sub(" ", line)
        identifier = _skill_id_at_line_start(line_without_urls)
        if not identifier:
            continue
        owner = identifier.split("/", 1)[0].lower()
        if owner in ("http", "https", "npx", "npm", "pnpm", "yarn"):
            continue
        if identifier.lower() == "vercel-labs/skills" or identifier in seen:
            continue
        seen.add(identifier)

        summary_parts: List[str] = []
        remainder = line_without_urls.replace(identifier, " ").strip(" -─│└├•*>:")
        remainder = NPX_SKILLS_ADD_RE.sub("", remainder).strip()
        if remainder:
            summary_parts.append(remainder)

        if idx + 1 < len(clean_lines):
            next_line = clean_lines[idx + 1]
            next_no_urls = URL_RE.sub(" ", next_line).strip()
            if (
                next_no_urls
                and not _skill_id_at_line_start(next_no_urls)
                and "npx skills" not in next_no_urls.lower()
            ):
                summary_parts.append(next_no_urls.strip(" -─│└├•"))
                consumed.add(idx + 1)
                if not urls_in_line:
                    urls_in_line = URL_RE.findall(next_line)
            elif not urls_in_line:
                urls_in_line = URL_RE.findall(next_line)

        entry: Dict[str, str] = {
            "id": identifier,
            "summary": " ".join(" — ".join(summary_parts).split())[:160]
            or f"Agent skill package {identifier}",
        }
        if urls_in_line:
            entry["url"] = urls_in_line[0].rstrip(".,;)")
        results.append(entry)
        if len(results) >= limit:
            break

    return results


def translate_query(query: str) -> str:
    """Rewrite Spanish capability keywords to English so GitHub/skills.sh recall does not collapse.

    "subtítulos de youtube" -> "subtitles youtube". Returns the input unchanged when
    nothing needs translating.
    """
    folded = fold_accents(query.lower())
    replaced = apply_phrase_replacements(folded)
    translated_any = replaced != folded
    out: List[str] = []
    for tok in QUERY_TOKEN_RE.findall(replaced):
        if tok in ES_TO_EN:
            translated_any = True
            tok = ES_TO_EN[tok]
        if tok not in out:
            out.append(tok)
    if not translated_any:
        return query
    kept = [tok for tok in out if tok not in SPANISH_STOPWORDS]
    return " ".join(kept) if kept else query


def search_skills_registry(
    query: str,
    limit: int,
    timeout_sec: int,
    allow_npx_dl: bool = False,
) -> Dict[str, Any]:
    skills_bin = shutil.which("skills")
    if skills_bin:
        cmd = [skills_bin, "find", query]
    else:
        npx_bin = shutil.which("npx")
        if not npx_bin:
            return {
                "available": False,
                "reason": "neither 'skills' nor 'npx' found in PATH",
                "results": [],
            }
        if allow_npx_dl:
            cmd = [npx_bin, "--yes", "skills", "find", query]
        else:
            cmd = [npx_bin, "--no-install", "skills", "find", query]

    code, stdout, stderr = run_cmd(cmd, timeout_sec=timeout_sec)
    if code != 0:
        if not skills_bin and not allow_npx_dl:
            return {
                "available": False,
                "reason": (
                    "local 'skills' CLI is not installed (run 'npm i -g skills' "
                    "or pass --allow-npx-dl after user approval)"
                ),
                "results": [],
            }
        msg = " ".join(stderr.strip().split())[:160] or f"exit code {code}"
        return {"available": True, "error": msg, "results": []}

    return {
        "available": True,
        "results": parse_skills_find_output(stdout, limit=limit),
    }


def search_github_repos(
    query: str,
    limit: int,
    timeout_sec: int,
    sort_by: str = "best-match",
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
        "--limit",
        str(fetch_limit),
        "--json",
        "fullName,description,pushedAt,licenseInfo,stargazersCount,url,isArchived",
    ]
    if sort_by in ("stars", "updated"):
        cmd.extend(["--sort", sort_by])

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
        pushed_raw = str(item.get("pushedAt", ""))
        pushed_date = pushed_raw[:10] if len(pushed_raw) >= 10 else pushed_raw
        repos.append(
            {
                "repo": item.get("fullName", ""),
                "stars": int(item.get("stargazersCount", 0) or 0),
                "license": license_key,
                "pushed": pushed_date,
                "url": item.get("url", ""),
                "description": " ".join(str(item.get("description") or "").split())[:140],
            }
        )
        if len(repos) >= limit:
            break

    return {"available": True, "sort": sort_by, "results": repos}


def format_table(payload: Dict[str, Any]) -> str:
    header = f"External discovery for '{payload['query']}'"
    if payload.get("effective_query"):
        header += f" (searched as '{payload['effective_query']}')"
    lines: List[str] = [header + ":"]
    skills_block = payload.get("skills", {})
    gh_block = payload.get("github", {})

    lines.append("\n[1] Agent Skills Registry (local skills CLI)")
    if not skills_block.get("available"):
        lines.append(f"  Skipped: {skills_block.get('reason', 'unavailable')}")
    elif skills_block.get("error"):
        lines.append(f"  Unavailable: {skills_block['error']}")
    elif not skills_block.get("results"):
        lines.append("  No matching skills found.")
    else:
        for item in skills_block["results"]:
            url_hint = f" ({item['url']})" if item.get("url") else ""
            lines.append(f"  - {item['id']}{url_hint}: {item['summary']}")

    lines.append("\n[2] GitHub Repositories (gh search repos)")
    if not gh_block.get("available"):
        lines.append(f"  Skipped: {gh_block.get('reason', 'unavailable')}")
    elif gh_block.get("error"):
        lines.append(f"  Unavailable: {gh_block['error']}")
    elif not gh_block.get("results"):
        lines.append("  No matching repositories found.")
    else:
        lines.append(f"  {'STARS':<7} {'LICENSE':<12} {'LAST_PUSH':<11} {'REPO':<30} DESCRIPTION")
        lines.append("  " + "-" * 86)
        for repo in gh_block["results"]:
            lines.append(
                f"  {repo['stars']:<7} {repo['license'][:11]:<12} {repo['pushed']:<11} "
                f"{repo['repo'][:29]:<30} {repo['description'][:42]}"
            )

    lines.append(
        "\nSECURITY GATE: Do NOT auto-install any external result without explicit user approval."
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Query external skill registries and GitHub repositories without installing packages."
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
        "--sort",
        choices=("best-match", "updated", "stars"),
        default="best-match",
        help="GitHub repository sort order (default: best-match relevance)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="Subprocess timeout in seconds per tool (default: 15)",
    )
    parser.add_argument(
        "--allow-npx-dl",
        action="store_true",
        help="Allow `npx --yes skills` network download if `skills` is not installed locally (requires user approval)",
    )
    parser.add_argument(
        "--skip-skills",
        action="store_true",
        help="Skip `skills find` query",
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
        "--no-translate",
        action="store_true",
        help="Send the query verbatim (by default Spanish keywords are translated to English)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: compact json)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    limit = max(1, min(args.limit, 15))
    effective_query = args.query if args.no_translate else translate_query(args.query)

    skipped = {"available": False, "reason": "skipped by flag", "results": []}
    jobs: Dict[str, Callable[[], Dict[str, Any]]] = {}
    if not args.skip_skills:
        jobs["skills"] = lambda: search_skills_registry(
            effective_query,
            limit=limit,
            timeout_sec=args.timeout,
            allow_npx_dl=args.allow_npx_dl,
        )
    if not args.skip_github:
        jobs["github"] = lambda: search_github_repos(
            effective_query,
            limit=limit,
            timeout_sec=args.timeout,
            sort_by=args.sort,
            include_archived=args.include_archived,
        )

    # Both lookups are network-bound: run them concurrently so latency is max(), not sum()
    results: Dict[str, Dict[str, Any]] = {}
    if jobs:
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            futures = {name: pool.submit(job) for name, job in jobs.items()}
            results = {name: fut.result() for name, fut in futures.items()}

    payload: Dict[str, Any] = {
        "query": args.query,
        "security_gate": "NEVER auto-install third-party code without explicit user approval.",
        "skills": results.get("skills", skipped),
        "github": results.get("github", skipped),
    }
    if effective_query != args.query:
        payload["effective_query"] = effective_query
    if args.format == "table":
        print(format_table(payload))
    else:
        print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
