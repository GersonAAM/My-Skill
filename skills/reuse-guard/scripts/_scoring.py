"""Lexical tokenization, EN/ES stemming, query noise filtering, and candidate scoring.

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import difflib
from functools import lru_cache
import re
from typing import Any, Dict, List, Optional, Sequence, Set

from _common import (
    CONCEPT_CLUSTERS,
    STOPWORDS,
    apply_phrase_replacements,
    fold_accents,
)

# Generic artifact-category words that add zero capability signal when combined with real domain terms
# (e.g. "mcp postgres" should rank on "postgres", not match "github-mcp" on "mcp").
QUERY_NOISE_TOKENS: Set[str] = {
    "agent",
    "agente",
    "agentes",
    "agents",
    "cli",
    "clis",
    "conector",
    "connector",
    "helper",
    "herramienta",
    "herramientas",
    "integracion",
    "integration",
    "mcp",
    "mcps",
    "modelcontextprotocol",
    "plugin",
    "plugins",
    "script",
    "scripts",
    "server",
    "servers",
    "servidor",
    "servidores",
    "skill",
    "skills",
    "tool",
    "tooling",
    "tools",
    "utilidad",
    "utilities",
    "utility",
    "wrapper",
}

MCP_NOISE_TOKENS: Set[str] = {
    "active",
    "bash",
    "bun",
    "bunx",
    "cjs",
    "cli",
    "client",
    "cmd",
    "configured",
    "deno",
    "docker",
    "endpoint",
    "env",
    "exe",
    "js",
    "mcp",
    "mjs",
    "modelcontextprotocol",
    "node",
    "npx",
    "pipx",
    "plugin",
    "pnpx",
    "podman",
    "powershell",
    "pwsh",
    "py",
    "python",
    "python3",
    "remote",
    "server",
    "servers",
    "sh",
    "ts",
    "uv",
    "uvx",
    "via",
    "wsl",
    "zsh",
}

STEM_EXCEPTIONS: Set[str] = {
    "analysis",
    "aws",
    "axis",
    "basis",
    "chaos",
    "cors",
    "cosmos",
    "davis",
    "docs",
    "dts",
    "gcs",
    "his",
    "https",
    "iris",
    "jenkins",
    "k8s",
    "keras",
    "kubernetes",
    "linux",
    "macos",
    "nestjs",
    "nextjs",
    "nodejs",
    "nuxtjs",
    "pandas",
    "paris",
    "plus",
    "postgis",
    "postgres",
    "prometheus",
    "redis",
    "serverless",
    "status",
    "this",
    "travis",
    "tts",
    "vitejs",
    "whois",
    "windows",
}

# Dotted product names kept as a single token ("Next.js" -> "nextjs").
DOTTED_NAMES: Set[str] = {
    "chartjs",
    "d3js",
    "expressjs",
    "nestjs",
    "nextjs",
    "nodejs",
    "nuxtjs",
    "reactjs",
    "socketio",
    "solidjs",
    "threejs",
    "vitejs",
    "vuejs",
}

_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_DOTTED_RE = re.compile(r"\b([a-z0-9]+)\.(js|io)\b")
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_VOWEL_RE = re.compile(r"[aeiouy]")


def _finalize_stem(stem: str) -> str:
    """Normalize English silent -e and consonant+y so singular/plural/gerund forms converge."""
    if len(stem) >= 5 and stem.endswith("e"):
        return stem[:-1]
    if len(stem) >= 4 and stem.endswith("y") and stem[-2] not in "aeiou":
        return stem[:-1] + "i"
    return stem


@lru_cache(maxsize=4096)
def stem_token(token: str) -> str:
    """Coherent lightweight stemmer for English & Spanish technical plurals."""
    if len(token) <= 3 or token in STEM_EXCEPTIONS:
        return token
    if token.endswith(("ss", "us", "sis", "xis")):
        return token
    if len(token) > 5 and token.endswith("ciones"):
        return token[:-6] + "cion"
    if len(token) > 4 and token.endswith("ies"):
        return token[:-3] + "i"
    if len(token) > 5 and token.endswith(("ches", "shes", "sses")):
        return _finalize_stem(token[:-2])
    if len(token) > 4 and token.endswith(("xes", "zes")):
        return token[:-2]
    if len(token) > 5 and token.endswith(("ores", "ales", "ones")):
        return token[:-2]
    if len(token) > 5 and token.endswith("ing") and _VOWEL_RE.search(token[:-3]):
        return _finalize_stem(token[:-3])
    if token.endswith("s"):
        return _finalize_stem(token[:-1])
    return _finalize_stem(token)


SYNONYM_MAP: Dict[str, Set[str]] = {}
for _cluster in CONCEPT_CLUSTERS:
    _stemmed_cluster = {stem_token(t) for t in _cluster} | set(_cluster)
    for _term in list(_stemmed_cluster):
        SYNONYM_MAP.setdefault(_term, set()).update(_stemmed_cluster)


def _join_dotted(match: "re.Match[str]") -> str:
    joined = match.group(1) + match.group(2)
    return joined if joined in DOTTED_NAMES else match.group(0)


def tokenize(text: str, drop_stopwords: bool = False) -> List[str]:
    if not text:
        return []
    spaced = _CAMEL_RE.sub(r"\1 \2", text)
    folded = apply_phrase_replacements(fold_accents(spaced.lower()))
    folded = _DOTTED_RE.sub(_join_dotted, folded)
    raw_tokens = _TOKEN_RE.findall(folded)
    if drop_stopwords:
        return [t for t in raw_tokens if t not in STOPWORDS]
    return raw_tokens


def expand_token(token: str) -> Set[str]:
    stemmed = stem_token(token)
    variants = {token, stemmed}
    expanded = set(variants)
    for item in list(variants):
        if item in SYNONYM_MAP:
            expanded.update(SYNONYM_MAP[item])
    return expanded


class PreparedToken:
    """Query token with its stem, synonym expansion, and a reusable fuzzy matcher."""

    __slots__ = ("token", "stem", "synonyms", "synonym_stems", "matcher")

    def __init__(self, token: str) -> None:
        self.token = token
        self.stem = stem_token(token)
        self.synonyms = expand_token(token)
        self.synonym_stems = {stem_token(s) for s in self.synonyms}
        self.matcher: Optional[difflib.SequenceMatcher] = None
        if len(token) >= 5:
            self.matcher = difflib.SequenceMatcher(None, autojunk=False)
            self.matcher.set_seq2(token)


_QUERY_NOISE_STEMS: Set[str] = {stem_token(t) for t in QUERY_NOISE_TOKENS}


def filter_query_noise(tokens: Sequence[str]) -> List[str]:
    """Drop generic category noise tokens (like `mcp`, `cli`, `skill`) when domain tokens remain."""
    if len(tokens) <= 1:
        return list(tokens)
    specific = [
        t for t in tokens if t not in QUERY_NOISE_TOKENS and stem_token(t) not in _QUERY_NOISE_STEMS
    ]
    return specific if specific else list(tokens)


def prepare_query(query_tokens: Sequence[str]) -> List[PreparedToken]:
    return [PreparedToken(tok) for tok in filter_query_noise(query_tokens)]


FUZZY_MIN_RATIO = 0.80


def _fuzzy_ratio(prepared: PreparedToken, candidate: str) -> float:
    """difflib ratio with O(1) length pruning and quick upper bounds before the O(n*m) pass."""
    matcher = prepared.matcher
    q_len, c_len = len(prepared.token), len(candidate)
    if matcher is None or c_len < 5 or prepared.token[0] != candidate[0]:
        return 0.0
    if 2.0 * min(q_len, c_len) / (q_len + c_len) < FUZZY_MIN_RATIO:
        return 0.0
    matcher.set_seq1(candidate)
    if matcher.quick_ratio() < FUZZY_MIN_RATIO:
        return 0.0
    return matcher.ratio()


def _aggregate_scores(per_token_scores: Sequence[float]) -> float:
    """Mean score; long (4+ token) queries weight their best-matching terms more heavily."""
    count = len(per_token_scores)
    mean = sum(per_token_scores) / count
    if count < 4:
        return mean
    ranked = sorted(per_token_scores, reverse=True)
    head_size = max(2, (count + 1) // 2)
    head_mean = sum(ranked[:head_size]) / head_size
    return 0.6 * head_mean + 0.4 * mean


def score_tool(
    query_tokens: Sequence[str],
    tool: Dict[str, Any],
    prepared: Optional[Sequence[PreparedToken]] = None,
) -> float:
    """Compute lexical retrieval score (0.0-1.0) for candidate ranking."""
    if not query_tokens:
        return 0.0
    prepared_tokens = list(prepared) if prepared is not None else prepare_query(query_tokens)
    if not prepared_tokens:
        return 0.0

    name_tokens = set(tokenize(tool.get("name", "")))
    tag_tokens: Set[str] = set()
    for tag in tool.get("tags", []):
        tag_tokens.update(tokenize(tag))
    tag_tokens -= MCP_NOISE_TOKENS
    summary_tokens = set(tokenize(tool.get("summary", ""))) - MCP_NOISE_TOKENS

    name_stems = {stem_token(t) for t in name_tokens}
    tag_stems = {stem_token(t) for t in tag_tokens}
    summary_stems = {stem_token(t) for t in summary_tokens}
    strong_tokens = name_tokens | tag_tokens
    all_tool_tokens = strong_tokens | summary_tokens

    if not all_tool_tokens:
        return 0.0

    per_token_scores: List[float] = []
    matched_count = 0

    for pq in prepared_tokens:
        q_tok, q_stem = pq.token, pq.stem
        synonyms, synonym_stems = pq.synonyms, pq.synonym_stems

        best = 0.0
        if q_tok in name_tokens or q_stem in name_stems:
            best = 1.0
        elif q_tok in tag_tokens or q_stem in tag_stems:
            best = 0.92
        elif q_tok in summary_tokens or q_stem in summary_stems:
            best = 0.74
        elif (synonyms & name_tokens) or (synonym_stems & name_stems):
            best = 0.90
        elif (synonyms & tag_tokens) or (synonym_stems & tag_stems):
            best = 0.85
        elif (synonyms & summary_tokens) or (synonym_stems & summary_stems):
            best = 0.68
        elif len(q_tok) >= 5:
            for candidate in all_tool_tokens:
                if len(candidate) < 5:
                    continue
                if candidate.startswith(q_tok) or q_tok.startswith(candidate):
                    best = max(best, 0.78 if candidate in strong_tokens else 0.58)
                    continue
                ratio = _fuzzy_ratio(pq, candidate)
                if ratio >= FUZZY_MIN_RATIO:
                    weight = 0.76 if candidate in strong_tokens else 0.56
                    best = max(best, round(ratio * weight, 3))

        if best >= 0.55:
            matched_count += 1
        per_token_scores.append(best)

    avg_score = _aggregate_scores(per_token_scores)
    if len(prepared_tokens) == 1:
        single = avg_score if avg_score >= 0.85 else (avg_score * 0.80)
        return round(min(1.0, single), 3)

    coverage = matched_count / len(prepared_tokens)
    final_score = (avg_score * 0.75) + (coverage * 0.25)
    return round(min(1.0, final_score), 3)
