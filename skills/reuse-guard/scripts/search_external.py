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
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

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
    "a", "al", "como", "con", "crear", "de", "del", "desde", "el", "en", "entre",
    "hacer", "hacia", "herramienta", "herramientas", "la", "las", "los", "mediante",
    "nueva", "nuevo", "o", "para", "por", "que", "servidor", "sin", "sobre", "un",
    "una", "unas", "unos", "usar", "utilidad", "y",
}
SPANISH_ONLY_INDICATORS = {
    "como", "crear", "del", "desde", "hacer", "hacia", "herramienta", "herramientas",
    "las", "los", "mediante", "nueva", "nuevo", "para", "por", "que", "servidor",
    "sobre", "una", "unas", "unos", "usar", "utilidad",
}

MCP_QUERY_NOISE = {
    "a", "an", "and", "cli", "for", "from", "helper", "in", "integration",
    "mcp", "mcps", "modelcontextprotocol", "of", "on", "or", "plugin",
    "plugins", "script", "server", "servers", "skill", "skills", "the",
    "to", "tool", "tools", "utility", "with",
}
MAX_MCP_QUERY_TERMS = 4
GITHUB_SEARCH_API = "https://api.github.com/search/repositories"
MCP_REGISTRY_API = "https://registry.modelcontextprotocol.io/v0/servers"
HTTP_USER_AGENT = "reuse-guard/1.1 (stdlib-only; +https://github.com/GersonAAM/My-Skill)"

TupleResult = Tuple[int, str, str]


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


def run_cmd(
    cmd: List[str],
    timeout_sec: int,
    extra_env: Optional[Dict[str, str]] = None,
) -> TupleResult:
    try:
        env = dict(os.environ)
        env["NO_COLOR"] = "1"
        env["GH_PROMPT_DISABLED"] = "1"
        env["NPM_CONFIG_UPDATE_NOTIFIER"] = "false"
        env["NPM_CONFIG_FUND"] = "false"
        env["NPM_CONFIG_AUDIT"] = "false"
        if extra_env:
            env.update(extra_env)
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


def http_get_json(
    url: str,
    timeout_sec: int,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[Any], Optional[str]]:
    """Zero-dependency stdlib HTTPS JSON reader; returns (parsed_json, error_message)."""
    req_headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if headers:
        req_headers.update(headers)
    req = Request(url, headers=req_headers, method="GET")
    try:
        with urlopen(req, timeout=max(1, timeout_sec)) as resp:
            raw = resp.read(524288).decode("utf-8", errors="replace")
        return json.loads(raw), None
    except HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except URLError as exc:
        return None, f"Network unavailable: {exc.reason}"
    except (OSError, ValueError) as exc:
        return None, str(exc)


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
    raw_tokens = QUERY_TOKEN_RE.findall(replaced)
    has_spanish_indicator = any(tok in SPANISH_ONLY_INDICATORS for tok in raw_tokens)
    translated_any = (replaced != folded) or has_spanish_indicator
    out: List[str] = []
    for tok in raw_tokens:
        if tok in ES_TO_EN:
            translated_any = True
            tok = ES_TO_EN[tok]
        if tok not in out:
            out.append(tok)
    if not translated_any:
        return query
    kept = [tok for tok in out if tok not in SPANISH_STOPWORDS]
    return " ".join(kept) if kept else query


def _find_cached_skills_binary() -> Optional[str]:
    """Locate a locally cached `skills` binary without spawning `npx` or hitting the network."""
    exe_names = ("skills.cmd", "skills.exe", "skills") if os.name == "nt" else ("skills",)
    local_bin = Path.cwd() / "node_modules" / ".bin"
    for name in exe_names:
        cand = local_bin / name
        if cand.is_file() and os.access(str(cand), os.X_OK):
            return str(cand)
    npx_cache = Path.home() / ".npm" / "_npx"
    if npx_cache.is_dir():
        try:
            for child in npx_cache.iterdir():
                bin_dir = child / "node_modules" / ".bin"
                for name in exe_names:
                    cand = bin_dir / name
                    if cand.is_file() and os.access(str(cand), os.X_OK):
                        return str(cand)
        except OSError:
            pass
    return None


def search_skills_registry(
    query: str,
    limit: int,
    timeout_sec: int,
    allow_npx_dl: bool = False,
) -> Dict[str, Any]:
    skills_bin = shutil.which("skills") or _find_cached_skills_binary()
    extra_env: Dict[str, str] = {"CI": "1"}
    if skills_bin:
        cmd = [skills_bin, "find", query]
        effective_timeout = timeout_sec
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
            effective_timeout = timeout_sec
        else:
            cmd = [npx_bin, "--no-install", "skills", "find", query]
            extra_env["NPM_CONFIG_OFFLINE"] = "true"
            extra_env["NPM_CONFIG_PREFER_OFFLINE"] = "true"
            # Cap uncached npx --no-install probing so offline/sandbox runs never stall 15s
            effective_timeout = min(timeout_sec, 5)

    code, stdout, stderr = run_cmd(cmd, timeout_sec=effective_timeout, extra_env=extra_env)
    if code != 0:
        clean_err = " ".join(stderr.strip().split())[:160]
        if code == 124:
            return {
                "available": False,
                "reason": f"skills lookup timed out ({clean_err or 'network/sandbox blocked'})",
                "results": [],
            }
        lower_err = clean_err.lower()
        if any(
            net_marker in lower_err
            for net_marker in ("eai_again", "enotfound", "econnrefused", "etimedout", "enetunreach")
        ):
            return {
                "available": False,
                "reason": f"network unavailable for skills registry ({clean_err})",
                "results": [],
            }
        if not skills_bin and not allow_npx_dl:
            return {
                "available": False,
                "reason": (
                    "local 'skills' CLI is not installed (run 'npm i -g skills' "
                    "or pass --allow-npx-dl after user approval)"
                ),
                "results": [],
            }
        return {"available": True, "error": clean_err or f"exit code {code}", "results": []}

    return {
        "available": True,
        "results": parse_skills_find_output(stdout, limit=limit),
    }


def _search_github_rest_fallback(
    query: str,
    limit: int,
    timeout_sec: int,
    sort_by: str = "best-match",
    include_archived: bool = False,
) -> Dict[str, Any]:
    """Zero-dependency GitHub REST API fallback when `gh` is missing or unauthenticated."""
    fetch_limit = min(max(limit + 3, 5), 20)
    gh_q = query if include_archived else f"{query} archived:false"
    params: Dict[str, str] = {"q": gh_q, "per_page": str(fetch_limit)}
    if sort_by in ("stars", "updated"):
        params["sort"] = sort_by
    url = f"{GITHUB_SEARCH_API}?{urlencode(params)}"

    headers: Dict[str, str] = {"Accept": "application/vnd.github+json"}
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    data, err = http_get_json(url, timeout_sec=timeout_sec, headers=headers)
    if err or not isinstance(data, dict):
        return {
            "available": False,
            "reason": f"GitHub REST fallback unavailable ({err or 'invalid response'})",
            "results": [],
        }

    raw_items = data.get("items")
    if not isinstance(raw_items, list):
        return {"available": True, "sort": sort_by, "via": "github-rest-api", "results": []}

    repos: List[Dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        if item.get("archived") and not include_archived:
            continue
        lic_obj = item.get("license")
        license_key = "NONE"
        if isinstance(lic_obj, dict):
            raw_spdx = str(lic_obj.get("spdx_id") or lic_obj.get("key") or "NONE")
            license_key = "NONE" if raw_spdx == "NOASSERTION" else raw_spdx
        pushed_raw = str(item.get("pushed_at") or "")
        pushed_date = pushed_raw[:10] if len(pushed_raw) >= 10 else pushed_raw
        repos.append(
            {
                "repo": str(item.get("full_name") or ""),
                "stars": int(item.get("stargazers_count", 0) or 0),
                "license": license_key,
                "pushed": pushed_date,
                "url": str(item.get("html_url") or ""),
                "description": " ".join(str(item.get("description") or "").split())[:140],
            }
        )
        if len(repos) >= limit:
            break

    return {"available": True, "sort": sort_by, "via": "github-rest-api", "results": repos}


def _fallback_after_gh_error(
    gh_error_msg: str,
    query: str,
    limit: int,
    timeout_sec: int,
    sort_by: str,
    include_archived: bool,
) -> Dict[str, Any]:
    fallback = _search_github_rest_fallback(
        query,
        limit=limit,
        timeout_sec=timeout_sec,
        sort_by=sort_by,
        include_archived=include_archived,
    )
    if fallback.get("available"):
        return fallback
    return {
        "available": False,
        "reason": f"gh search failed ({gh_error_msg}) and {fallback.get('reason', 'REST fallback unavailable')}",
        "results": [],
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
        return _search_github_rest_fallback(
            query,
            limit=limit,
            timeout_sec=timeout_sec,
            sort_by=sort_by,
            include_archived=include_archived,
        )

    fetch_limit = min(max(limit + 3, 5), 20)
    query_terms = [part for part in query.split() if part]
    if not query_terms:
        query_terms = [query]
    cmd = [
        gh_bin,
        "search",
        "repos",
        "--limit",
        str(fetch_limit),
        "--json",
        "fullName,description,pushedAt,license,stargazersCount,url,isArchived",
    ]
    if sort_by in ("stars", "updated"):
        cmd.extend(["--sort", sort_by])
    cmd.append("--")
    cmd.extend(query_terms)

    code, stdout, stderr = run_cmd(cmd, timeout_sec=timeout_sec)
    if code != 0:
        msg = " ".join(stderr.strip().split())[:180] or f"exit code {code}"
        return _fallback_after_gh_error(
            msg,
            query=query,
            limit=limit,
            timeout_sec=timeout_sec,
            sort_by=sort_by,
            include_archived=include_archived,
        )

    try:
        raw_items = json.loads(stdout) if stdout.strip() else []
    except json.JSONDecodeError as exc:
        return _fallback_after_gh_error(
            f"Invalid JSON from gh: {exc}",
            query=query,
            limit=limit,
            timeout_sec=timeout_sec,
            sort_by=sort_by,
            include_archived=include_archived,
        )

    repos: List[Dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        if item.get("isArchived") and not include_archived:
            continue
        lic_obj = item.get("license")
        license_key = "NONE"
        if isinstance(lic_obj, dict):
            raw_lic = str(lic_obj.get("key") or lic_obj.get("name") or "").strip()
            if raw_lic and raw_lic.upper() not in ("NONE", "NOASSERTION"):
                license_key = raw_lic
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


def _extract_mcp_search_terms(query: str) -> List[str]:
    folded = fold_accents(query.lower())
    raw_terms: List[str] = []
    for tok in QUERY_TOKEN_RE.findall(folded):
        clean = tok.strip(".-")
        if len(clean) >= 2 and clean not in raw_terms:
            raw_terms.append(clean)
    if not raw_terms:
        stripped = query.strip()
        return [stripped] if stripped else []
    specific = [t for t in raw_terms if t not in MCP_QUERY_NOISE]
    chosen = specific if specific else raw_terms
    return chosen[:MAX_MCP_QUERY_TERMS]


def _parse_mcp_server_items(raw_servers: Any) -> List[Dict[str, str]]:
    if not isinstance(raw_servers, list):
        return []
    parsed: List[Dict[str, str]] = []
    for item in raw_servers:
        if not isinstance(item, dict):
            continue
        srv = item.get("server") if isinstance(item.get("server"), dict) else item
        if not isinstance(srv, dict):
            continue
        name = str(srv.get("name") or "").strip()
        if not name:
            continue
        desc = " ".join(str(srv.get("description") or "").split())[:140]
        repo_url = ""
        repo_obj = srv.get("repository")
        if isinstance(repo_obj, dict) and isinstance(repo_obj.get("url"), str):
            repo_url = repo_obj["url"].strip()
        entry: Dict[str, str] = {"name": name, "description": desc}
        if srv.get("version"):
            entry["version"] = str(srv["version"])
        if repo_url:
            entry["repository"] = repo_url
        parsed.append(entry)
    return parsed


def search_mcp_registry(
    query: str,
    limit: int,
    timeout_sec: int,
) -> Dict[str, Any]:
    """Read-only search against the official Model Context Protocol Registry API.

    Because the MCP Registry API filters server names by literal substring, multi-word
    queries (like 'postgres database') are queried per term and combined by term coverage.
    """
    terms = _extract_mcp_search_terms(query)
    if not terms:
        return {"available": True, "results": []}

    per_term_limit = str(min(max(limit * 2, 6), 20))
    per_req_timeout = min(timeout_sec, 8)

    def _fetch_term(term: str) -> Tuple[str, Optional[Any], Optional[str]]:
        url = f"{MCP_REGISTRY_API}?{urlencode({'search': term, 'limit': per_term_limit})}"
        data, err = http_get_json(url, timeout_sec=per_req_timeout)
        return term, data, err

    if len(terms) == 1:
        term_responses = [_fetch_term(terms[0])]
    else:
        with ThreadPoolExecutor(max_workers=len(terms)) as pool:
            term_responses = list(pool.map(_fetch_term, terms))

    candidates_by_name: Dict[str, Dict[str, str]] = {}
    discovery_order: Dict[str, int] = {}
    term_hits: Dict[str, Set[str]] = {}
    any_ok = False
    first_err: Optional[str] = None

    for term, data, err in term_responses:
        if err or not isinstance(data, dict):
            if first_err is None:
                first_err = err or "invalid response"
            continue
        any_ok = True
        for entry in _parse_mcp_server_items(data.get("servers")):
            name = entry["name"]
            if name not in candidates_by_name:
                candidates_by_name[name] = entry
                discovery_order[name] = len(discovery_order)
                term_hits[name] = set()
            term_hits[name].add(term)

    if not any_ok:
        return {
            "available": False,
            "reason": f"MCP registry unavailable ({first_err or 'invalid response'})",
            "results": [],
        }

    def _rank_key(name: str) -> Tuple[int, int, int]:
        entry = candidates_by_name[name]
        haystack = fold_accents(
            f"{entry['name']} {entry.get('description', '')} {entry.get('repository', '')}".lower()
        )
        text_matches = sum(1 for t in terms if t in haystack)
        api_matches = len(term_hits.get(name, set()))
        return (-text_matches, -api_matches, discovery_order[name])

    ranked_names = sorted(candidates_by_name.keys(), key=_rank_key)[:limit]
    return {
        "available": True,
        "results": [candidates_by_name[n] for n in ranked_names],
    }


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

    mcp_block = payload.get("mcp_registry")
    if isinstance(mcp_block, dict):
        lines.append("\n[3] Official MCP Registry (registry.modelcontextprotocol.io)")
        if not mcp_block.get("available"):
            lines.append(f"  Skipped: {mcp_block.get('reason', 'unavailable')}")
        elif not mcp_block.get("results"):
            lines.append("  No matching MCP servers found.")
        else:
            for srv in mcp_block["results"]:
                repo_hint = f" ({srv['repository']})" if srv.get("repository") else ""
                lines.append(f"  - {srv['name']}{repo_hint}: {srv.get('description', '')}")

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
        help="Skip `gh search repos` / GitHub REST query",
    )
    parser.add_argument(
        "--skip-mcp-registry",
        action="store_true",
        help="Skip official MCP Registry API query",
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
    if not args.skip_mcp_registry:
        jobs["mcp_registry"] = lambda: search_mcp_registry(
            effective_query,
            limit=limit,
            timeout_sec=args.timeout,
        )

    # All lookups are network-bound: run them concurrently so latency is max(), not sum()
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
        "mcp_registry": results.get("mcp_registry", skipped),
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
