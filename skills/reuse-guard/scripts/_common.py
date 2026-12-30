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
from urllib.parse import parse_qsl, urlsplit

SCHEMA_VERSION = 1
VALID_KINDS: Tuple[str, ...] = ("mcp", "skill", "script", "cli", "workflow")
VALID_ORIGINS: Tuple[str, ...] = ("built", "installed", "forked")

EXTERNAL_REF_PATTERN = re.compile(
    r"^(?:https?://|[a-zA-Z][a-zA-Z0-9+.-]*://|(?:gh|github|npm|pypi|cargo):)",
    re.IGNORECASE,
)
PORTABLE_HOME_TOKEN = "$AGENT_REGISTRY_HOME"

SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_SLUG_INVALID_RE = re.compile(r"[^a-z0-9._-]+")
_TAG_SPLIT_RE = re.compile(r"[,;]+")
_WHITESPACE_RE = re.compile(r"\s+")
_TAG_INVALID_RE = re.compile(r"[^a-z0-9._+-]")
_DEDUPE_SEP_RE = re.compile(r"[\s._-]+")

SECRET_PREFIX_RE = re.compile(
    r"^(?:sk-|pk-|rk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[abprs]-|"
    r"aiza|akia|asia|eyj|tok_|sec_|whsec_|npm_|pypi-|hf_|dckr_pat_|shpat_|sg\.|bearer\b)",
    re.IGNORECASE,
)
_SECRET_TOKEN_SPLIT_RE = re.compile(r"[\s=:,;'\"`()<>\[\]{}]+")
_BEARER_RE = re.compile(r"\bbearer\s+[A-Za-z0-9._~+/-]{16,}=*", re.IGNORECASE)
_SLACK_WEBHOOK_RE = re.compile(
    r"https?://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{16,}",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}",
    re.IGNORECASE,
)
_EXPLICIT_TOKEN_RES: Tuple["re.Pattern[str]", ...] = (
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{16,}$"),
    re.compile(r"^github_pat_[A-Za-z0-9_]{16,}$"),
    re.compile(r"^glpat-[A-Za-z0-9_-]{16,}$"),
    re.compile(r"^xox[abprs]-[A-Za-z0-9-]{12,}$"),
    re.compile(r"^AIza[A-Za-z0-9_-]{20,}$"),
    re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{12,}$"),
    re.compile(r"^eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})+$"),
    re.compile(r"^npm_[A-Za-z0-9]{20,}$"),
    re.compile(r"^hf_[A-Za-z0-9]{20,}$"),
    re.compile(r"^whsec_[A-Za-z0-9]{16,}$"),
    re.compile(r"^(?:dckr_pat|shpat)_[A-Za-z0-9_-]{16,}$"),
    re.compile(r"^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$"),
)
_MIXED_TOKEN_PREFIX_RE = re.compile(
    r"^(?:(?:sk|pk|rk)-(?:proj-|ant-[a-z0-9]+-|live-|test-)?|pypi-|tok_|sec_)[A-Za-z0-9_-]{12,}$",
    re.IGNORECASE,
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"--(?:api[-_]?key|auth[-_]?token|access[-_]?token|bearer[-_]?token|"
    r"refresh[-_]?token|session[-_]?token|token|client[-_]?secret|"
    r"private[-_]?key|secret[-_]?key|secret|password|passwd|access[-_]?key|pat|jwt)\b"
    r"(?:\s*[=:]\s*|\s+)['\"]?(?!--?)([^\s'\";,]{4,})",
    re.IGNORECASE,
)
_ENV_SECRET_ASSIGN_RE = re.compile(
    r"\b(?:[A-Za-z0-9_]*?(?:api[_-]?key|auth[_-]?token|access[_-]?token|"
    r"bearer[_-]?token|refresh[_-]?token|session[_-]?token|client[_-]?secret|"
    r"private[_-]?key|secret[_-]?key|access[_-]?key)|"
    r"(?:[A-Za-z0-9_]+_)?(?:token|secret|password|passwd))\s*=\s*['\"]?([^\s'\";,]{4,})",
    re.IGNORECASE,
)
_URI_TOKEN_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://\S+")
_SECRET_QUERY_KEYS = frozenset(
    {
        "apikey",
        "token",
        "accesstoken",
        "authtoken",
        "secret",
        "secretkey",
        "password",
        "passwd",
        "clientsecret",
        "privatekey",
        "sessiontoken",
        "jwt",
    }
)
_DIGIT_OR_UPPER_RE = re.compile(r"[\dA-Z]")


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


def _is_placeholder_value(val: str) -> bool:
    stripped = val.strip().strip("'\"")
    if not stripped:
        return True
    if stripped.startswith(("$", "%", "<", "{")) or stripped.endswith((">", "}", "%")):
        return True
    upper = stripped.upper()
    if upper.startswith(
        (
            "YOUR_",
            "YOUR-",
            "REPLACE_",
            "REPLACE-",
            "CHANGE_ME",
            "CHANGEME",
            "EXAMPLE",
            "XXX",
            "***",
            "REDACTED",
            "PLACEHOLDER",
            "DUMMY",
            "INSERT_",
            "TODO",
        )
    ):
        return True
    if upper in ("NONE", "NULL", "TBD", "TOKEN", "SECRET", "PASSWORD", "API_KEY"):
        return True
    # Pure uppercase symbolic reference with underscores and ZERO digits (e.g. OPENAI_API_KEY, TOKEN_HERE)
    if re.match(
        r"^[A-Z]+(?:_[A-Z]+)*_(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|VAR|NAME|HERE)$",
        stripped,
    ):
        return True
    return False


def _find_uri_secret(uri_candidate: str) -> Optional[str]:
    cleaned = uri_candidate.rstrip(".,;)'\"`]>")
    if _SLACK_WEBHOOK_RE.match(cleaned) or _DISCORD_WEBHOOK_RE.match(cleaned):
        return cleaned
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return None
    if not parsed.scheme or not parsed.netloc:
        return None
    if parsed.password and not _is_placeholder_value(parsed.password):
        return f"{parsed.scheme}://{parsed.username or ''}:{parsed.password[:4]}...@"
    if parsed.username and not _is_placeholder_value(parsed.username):
        user_tok = find_token_secret(parsed.username)
        if user_tok:
            return user_tok
    if parsed.query:
        for k, v in parse_qsl(parsed.query, keep_blank_values=False):
            norm_key = re.sub(r"[^a-z0-9]", "", k.lower())
            if norm_key in _SECRET_QUERY_KEYS and len(v) >= 6 and not _is_placeholder_value(v):
                return f"{k}={v}"
            val_tok = find_token_secret(v)
            if val_tok:
                return val_tok
    return None


def find_token_secret(token: str) -> Optional[str]:
    if len(token) < 16 or token.lower().startswith("bearer"):
        return None
    for pat in _EXPLICIT_TOKEN_RES:
        if pat.match(token):
            return token
    if _MIXED_TOKEN_PREFIX_RE.match(token) and _DIGIT_OR_UPPER_RE.search(token[4:]):
        return token
    return None


def find_secret_like(text: str) -> Optional[str]:
    """Return the first substring that looks like a credential, webhook, or secret URI."""
    if not text:
        return None
    bearer = _BEARER_RE.search(text)
    if bearer:
        return bearer.group(0)
    for uri_match in _URI_TOKEN_RE.finditer(text):
        uri_sec = _find_uri_secret(uri_match.group(0))
        if uri_sec:
            return uri_sec
    for pat in (_CLI_SECRET_FLAG_RE, _ENV_SECRET_ASSIGN_RE):
        for assign_match in pat.finditer(text):
            assigned_val = assign_match.group(1)
            if not _is_placeholder_value(assigned_val):
                return assign_match.group(0)
    for token in _SECRET_TOKEN_SPLIT_RE.split(text):
        tok_sec = find_token_secret(token)
        if tok_sec:
            return tok_sec
    return None


def abs_path(raw: str) -> Path:
    """Expand `~` and resolve to an absolute path.

    `os.path.abspath` is kept on purpose: on Windows with Python <= 3.9,
    `Path.resolve()` returns relative paths unchanged when they do not exist.
    """
    return Path(os.path.abspath(os.path.expanduser(raw))).resolve()


def is_external_ref(raw_path: str) -> bool:
    return bool(EXTERNAL_REF_PATTERN.match(raw_path.strip()))


def expand_portable_path(raw_path: str, registry_path: Optional[Path] = None) -> str:
    """Expand `$AGENT_REGISTRY_HOME` and `~` in local paths while leaving external URIs intact."""
    value = raw_path.strip()
    if not value or is_external_ref(value):
        return value
    reg_home = (
        registry_path.parent
        if registry_path is not None
        else resolve_registry_path(None).parent
    )
    if value == PORTABLE_HOME_TOKEN:
        return str(abs_path(str(reg_home)))
    for prefix in (PORTABLE_HOME_TOKEN + "/", PORTABLE_HOME_TOKEN + "\\"):
        if value.startswith(prefix):
            rel = value[len(prefix):]
            return str(abs_path(str(reg_home / rel)))
    return str(abs_path(value))


def to_portable_path(raw_path: str, registry_path: Optional[Path] = None) -> str:
    """Rewrite local paths under registry home or user home into portable prefixes."""
    value = raw_path.strip()
    if not value or is_external_ref(value):
        return value
    resolved = abs_path(value)
    reg_home = (
        abs_path(str(registry_path.parent))
        if registry_path is not None
        else abs_path(str(resolve_registry_path(None).parent))
    )
    try:
        rel_reg = resolved.relative_to(reg_home)
        rel_posix = rel_reg.as_posix()
        return PORTABLE_HOME_TOKEN if rel_posix == "." else f"{PORTABLE_HOME_TOKEN}/{rel_posix}"
    except ValueError:
        pass
    home_resolved = abs_path(str(Path.home()))
    try:
        rel_home = resolved.relative_to(home_resolved)
        rel_posix = rel_home.as_posix()
        return "~" if rel_posix == "." else f"~/{rel_posix}"
    except ValueError:
        return str(resolved)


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
    raw_version = data.get("schema_version", SCHEMA_VERSION)
    if isinstance(raw_version, bool):
        raise RegistryCorruptError(
            f"Invalid 'schema_version' in '{registry_path}': expected integer, got boolean."
        )
    try:
        schema_version = int(raw_version)
    except (TypeError, ValueError) as exc:
        raise RegistryCorruptError(
            f"Invalid 'schema_version' in '{registry_path}': {exc}"
        ) from exc
    if schema_version < 1 or schema_version > SCHEMA_VERSION:
        raise RegistryCorruptError(
            f"Unsupported 'schema_version' {schema_version} in '{registry_path}' "
            f"(supported version: <= {SCHEMA_VERSION}). Upgrade reuse-guard before modifying this registry."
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
        raw = registry_path.read_text(encoding="utf-8-sig")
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
    ("file", "archivo", "fichero"),
    ("search", "buscar", "busqueda"),
    ("download", "descargar", "descarga"),
    ("extract", "extraer", "extraccion"),
    ("message", "mensaje"),
    ("invoice", "factura"),
    ("payment", "pago"),
    ("security", "seguridad"),
    ("cloud", "nube"),
    ("storage", "almacenamiento"),
    ("automation", "automatizacion", "automatizar", "automatizado"),
    ("translate", "traducir", "traduccion"),
    ("chart", "grafico", "grafica"),
)

# Spanish -> English keyword translations used to widen external (GitHub/skills) recall.
ES_TO_EN: Dict[str, str] = {
    "almacenamiento": "storage",
    "archivo": "files",
    "archivos": "files",
    "autenticacion": "authentication",
    "automatizacion": "automation",
    "automatizada": "automation",
    "automatizado": "automation",
    "automatizar": "automate",
    "bbdd": "database",
    "buscar": "search",
    "busqueda": "search",
    "calendario": "calendar",
    "carpeta": "folder",
    "carpetas": "folders",
    "codigo": "code",
    "contenedor": "container",
    "contenedores": "containers",
    "correo": "email",
    "correos": "email",
    "descarga": "download",
    "descargar": "download",
    "descargas": "downloads",
    "despliegue": "deployment",
    "documento": "document",
    "documentos": "documents",
    "enviar": "send",
    "extraccion": "extraction",
    "extraer": "extract",
    "factura": "invoices",
    "facturas": "invoices",
    "fichero": "files",
    "ficheros": "files",
    "grafica": "charts",
    "graficas": "charts",
    "grafico": "charts",
    "graficos": "charts",
    "imagen": "image",
    "imagenes": "images",
    "leer": "read",
    "mensaje": "messages",
    "mensajes": "messages",
    "navegador": "browser",
    "notificacion": "notification",
    "notificaciones": "notifications",
    "nube": "cloud",
    "pagina": "webpage",
    "paginas": "webpages",
    "pago": "payments",
    "pagos": "payments",
    "planilla": "spreadsheet",
    "planillas": "spreadsheets",
    "prueba": "testing",
    "pruebas": "testing",
    "repositorio": "repository",
    "repositorios": "repositories",
    "seguridad": "security",
    "subtitulo": "subtitles",
    "subtitulos": "subtitles",
    "tabla": "tables",
    "tablas": "tables",
    "texto": "text",
    "traduccion": "translation",
    "traducir": "translate",
    "transcribir": "transcribe",
    "transcripcion": "transcription",
    "transcripciones": "transcriptions",
    "usuario": "users",
    "usuarios": "users",
    "voz": "voice",
}

# Multi-word Spanish phrases folded into a single English concept before tokenizing.
PHRASE_REPLACEMENTS: Tuple[Tuple["re.Pattern[str]", str], ...] = (
    (re.compile(r"\bbases?\s+de\s+datos\b"), "database"),
    (re.compile(r"\bhojas?\s+de\s+calculo\b"), "spreadsheet"),
    (re.compile(r"\bpaginas?\s+web\b"), "web"),
    (re.compile(r"\blinea\s+de\s+comandos\b"), "cli"),
)


def apply_phrase_replacements(folded_lower: str) -> str:
    for pattern, replacement in PHRASE_REPLACEMENTS:
        folded_lower = pattern.sub(replacement, folded_lower)
    return folded_lower
