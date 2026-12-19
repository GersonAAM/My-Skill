"""Shared helpers for the reuse-guard scripts (Python 3.8+ standard library only).

Centralizes slug/tag normalization, registry path resolution, tools.json schema
validation, secret detection, and the bilingual concept vocabulary so that
scan_local.py, register_tool.py, and search_external.py stay consistent.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple
import unicodedata

SCHEMA_VERSION = 1
VALID_KINDS: Tuple[str, ...] = ("mcp", "skill", "script", "cli", "workflow")
VALID_ORIGINS: Tuple[str, ...] = ("built", "installed", "forked")

SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_SLUG_INVALID_RE = re.compile(r"[^a-z0-9._-]+")
_TAG_SPLIT_RE = re.compile(r"[,;]+")
_WHITESPACE_RE = re.compile(r"\s+")
_TAG_INVALID_RE = re.compile(r"[^a-z0-9._+-]")
_DEDUPE_SEP_RE = re.compile(r"[\s._-]+")

SECRET_PREFIX_RE = re.compile(
    r"^(?:sk-|pk-|rk-|ghp_|gho_|ghu_|ghs_|github_pat_|xox[abprs]-|aiza|akia|asia|eyj|tok_|sec_|bearer\b)",
    re.IGNORECASE,
)
_SECRET_TOKEN_SPLIT_RE = re.compile(r"[\s=:,;'\"`()<>\[\]{}]+")
_BEARER_RE = re.compile(r"\bbearer\s+[A-Za-z0-9._~+/-]{16,}=*", re.IGNORECASE)
_DIGIT_RE = re.compile(r"\d")


class RegistryCorruptError(RuntimeError):
    """Raised when tools.json exists but is unreadable or violates the schema."""


def fold_accents(text: str) -> str:
    normalized = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def normalize_slug(raw_name: str) -> str:
    folded = fold_accents(raw_name.strip().lower())
    slug = _SLUG_INVALID_RE.sub("-", folded).strip("-._")
    if not slug or not SLUG_PATTERN.match(slug):
        raise ValueError(
            f"Invalid tool name '{raw_name}'. Must contain alphanumeric characters."
        )
    return slug


def safe_slug(raw_name: str) -> str:
    try:
        return normalize_slug(raw_name)
    except ValueError:
        return raw_name.strip().lower()


def dedupe_key(raw_name: str) -> str:
    """Separator-insensitive identity key: `yt-transcript` == `yt_transcript` == `YT Transcript`."""
    folded = fold_accents(raw_name.strip().lower())
    return _DEDUPE_SEP_RE.sub("-", folded).strip("-")


def normalize_tags(raw_tags: str) -> List[str]:
    if not raw_tags:
        return []
    tags = set()
    for part in _TAG_SPLIT_RE.split(raw_tags):
        cleaned = _WHITESPACE_RE.sub("-", fold_accents(part.strip().lower()))
        cleaned = _TAG_INVALID_RE.sub("", cleaned).strip("-._")
        if cleaned:
            tags.add(cleaned)
    return sorted(tags)


def find_secret_like(text: str) -> Optional[str]:
    """Return the first token that looks like a credential (prefix + length + digit), else None."""
    if not text:
        return None
    bearer = _BEARER_RE.search(text)
    if bearer:
        return bearer.group(0)
    for token in _SECRET_TOKEN_SPLIT_RE.split(text):
        if (
            len(token) >= 16
            and SECRET_PREFIX_RE.match(token)
            and not token.lower().startswith("bearer")
            and _DIGIT_RE.search(token)
        ):
            return token
    return None


def abs_path(raw: str) -> Path:
    """Expand `~` and resolve to an absolute path.

    `os.path.abspath` is kept on purpose: on Windows with Python <= 3.9,
    `Path.resolve()` returns relative paths unchanged when they do not exist.
    """
    return Path(os.path.abspath(os.path.expanduser(raw))).resolve()


def resolve_registry_path(explicit_path: Optional[str] = None) -> Path:
    if explicit_path:
        return abs_path(explicit_path)
    env_file = os.environ.get("AGENT_REGISTRY_FILE", "").strip()
    if env_file:
        return abs_path(env_file)
    env_home = os.environ.get("AGENT_REGISTRY_HOME", "").strip()
    base_dir = abs_path(env_home) if env_home else Path.home() / ".agent-registry"
    return abs_path(str(base_dir / "tools.json"))


def validate_registry_data(data: Any, registry_path: Path) -> Dict[str, Any]:
    """Validate a parsed tools.json document; every `tools` element must be an object."""
    if not isinstance(data, dict) or not isinstance(data.get("tools"), list):
        raise RegistryCorruptError(
            f"Invalid schema in '{registry_path}': expected JSON object with 'tools' list."
        )
    for idx, entry in enumerate(data["tools"]):
        if not isinstance(entry, dict):
            raise RegistryCorruptError(
                f"Invalid tool entry #{idx} in '{registry_path}': expected JSON object."
            )
    return data


def read_registry_document(registry_path: Path) -> Optional[Dict[str, Any]]:
    """Read and validate tools.json. Returns None when the file does not exist."""
    if not registry_path.exists():
        return None
    if not registry_path.is_file():
        raise RegistryCorruptError(
            f"Registry path '{registry_path}' exists but is not a regular file."
        )
    try:
        raw = registry_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RegistryCorruptError(
            f"Corrupt or unreadable registry at '{registry_path}': {exc}"
        ) from exc
    if not raw.strip():
        raise RegistryCorruptError(f"Registry file '{registry_path}' is empty.")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RegistryCorruptError(
            f"Corrupt or unreadable registry at '{registry_path}': {exc}"
        ) from exc
    return validate_registry_data(data, registry_path)


# High-precision bilingual & technical synonym clusters (true translations and
# canonical abbreviations only — avoids broad terms like "media", "web", or "model").
CONCEPT_CLUSTERS: Tuple[Tuple[str, ...], ...] = (
    ("youtube", "yt"),
    (
        "transcript",
        "transcription",
        "transcripcion",
        "transcribir",
        "subtitle",
        "subtitulo",
        "caption",
        "srt",
        "vtt",
    ),
    ("database", "db", "bbdd"),
    ("postgres", "postgresql", "psql"),
    ("browser", "navegador"),
    ("scrape", "scraping", "scraper", "webscraping"),
    ("email", "mail", "correo"),
    ("notification", "notificacion"),
    ("document", "documento"),
    ("image", "imagen"),
    ("repository", "repositorio", "repo"),
    ("auth", "authentication", "autenticacion"),
    ("container", "contenedor"),
    ("kubernetes", "k8s"),
    ("deploy", "deployment", "despliegue"),
    ("test", "testing", "prueba"),
    ("calendar", "calendario"),
    ("spreadsheet", "planilla", "excel"),
    ("voice", "voz", "speech"),
    ("notebook", "jupyter", "ipynb"),
)

# Spanish -> English keyword translations used to widen external (GitHub/skills) recall.
ES_TO_EN: Dict[str, str] = {
    "autenticacion": "authentication",
    "bbdd": "database",
    "calendario": "calendar",
    "contenedor": "container",
    "contenedores": "containers",
    "correo": "email",
    "correos": "email",
    "despliegue": "deployment",
    "documento": "document",
    "documentos": "documents",
    "imagen": "image",
    "imagenes": "images",
    "navegador": "browser",
    "notificacion": "notification",
    "notificaciones": "notifications",
    "planilla": "spreadsheet",
    "planillas": "spreadsheets",
    "prueba": "testing",
    "pruebas": "testing",
    "repositorio": "repository",
    "repositorios": "repositories",
    "subtitulo": "subtitles",
    "subtitulos": "subtitles",
    "transcribir": "transcribe",
    "transcripcion": "transcription",
    "transcripciones": "transcriptions",
    "voz": "voice",
}

# Multi-word Spanish phrases folded into a single English concept before tokenizing.
PHRASE_REPLACEMENTS: Tuple[Tuple["re.Pattern[str]", str], ...] = (
    (re.compile(r"\bbases?\s+de\s+datos\b"), "database"),
    (re.compile(r"\bhojas?\s+de\s+calculo\b"), "spreadsheet"),
)


def apply_phrase_replacements(folded_lower: str) -> str:
    for pattern, replacement in PHRASE_REPLACEMENTS:
        folded_lower = pattern.sub(replacement, folded_lower)
    return folded_lower
