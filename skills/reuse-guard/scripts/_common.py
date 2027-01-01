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
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlsplit
from urllib.request import Request, urlopen

VERSION = "1.1.0"
SCHEMA_VERSION = 1
HTTP_USER_AGENT = f"reuse-guard/{VERSION} (stdlib-only; +https://github.com/GersonAAM/My-Skill)"
PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+(?:-[A-Za-z]+\s+)*)?(?:(?:ba|z|da|k|a)?sh|python3?|node|perl|ruby)\b|"
    r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|"
    r"\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b|"
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,160}\|\s*(?:iex|invoke-expression)\b",
    re.IGNORECASE,
)
BASE64_EXEC_SHELL_RE = re.compile(
    r"\bbase64\s+(?:-d|--decode|-D)\b[^\n|]{0,120}\|\s*(?:sudo\s+(?:-[A-Za-z]+\s+)*)?(?:(?:ba|z|da|k|a)?sh|python3?|node|perl|ruby|eval)\b",
    re.IGNORECASE,
)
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


def resolve_registry_home(registry_path: Optional[Path] = None) -> Path:
    """Resolve logical `$AGENT_REGISTRY_HOME` without following a symlinked tools.json."""
    env_home = os.environ.get("AGENT_REGISTRY_HOME", "").strip()
    if env_home and (
        registry_path is None
        or os.path.normpath(str(registry_path)) == os.path.normpath(str(resolve_registry_path(None)))
    ):
        return abs_path(env_home)
    if registry_path is not None:
        return Path(os.path.abspath(os.path.expanduser(str(registry_path)))).parent
    return resolve_registry_path(None).parent


def expand_portable_path(raw_path: str, registry_path: Optional[Path] = None) -> str:
    """Expand `$AGENT_REGISTRY_HOME` and `~` in local paths while leaving external URIs intact."""
    value = raw_path.strip()
    if not value or is_external_ref(value):
        return value
    reg_home = resolve_registry_home(registry_path)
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
    reg_home = abs_path(str(resolve_registry_home(registry_path)))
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
    """Resolve tools.json path while preserving its logical directory when symlinked."""
    if explicit_path:
        return Path(os.path.abspath(os.path.expanduser(explicit_path)))
    env_file = os.environ.get("AGENT_REGISTRY_FILE", "").strip()
    if env_file:
        return Path(os.path.abspath(os.path.expanduser(env_file)))
    env_home = os.environ.get("AGENT_REGISTRY_HOME", "").strip()
    base_dir = Path(os.path.abspath(os.path.expanduser(env_home))) if env_home else Path(os.path.abspath(str(Path.home() / ".agent-registry")))
    return base_dir / "tools.json"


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
    except (OSError, UnicodeDecodeError) as exc:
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


# Single source of truth for bilingual (EN <-> ES) & technical concept clusters.
# Both `CONCEPT_CLUSTERS` (used by local search) and `ES_TO_EN` (used by external search)
# are derived automatically from `BILINGUAL_CONCEPTS` so they can never drift apart.
BILINGUAL_CONCEPTS: Tuple[Tuple[Tuple[str, ...], Dict[str, str]], ...] = (
    (("youtube", "yt"), {}),
    (
        ("transcript", "transcription", "transcribe", "subtitle", "subtitles", "caption", "srt", "vtt"),
        {
            "subtitulo": "subtitles",
            "subtitulos": "subtitles",
            "transcribir": "transcribe",
            "transcripcion": "transcription",
            "transcripciones": "transcriptions",
        },
    ),
    (("database", "db"), {"bbdd": "database"}),
    (("postgres", "postgresql", "psql"), {}),
    (("browser",), {"navegador": "browser"}),
    (("scrape", "scraping", "scraper", "webscraping"), {}),
    (("email", "mail"), {"correo": "email", "correos": "email"}),
    (("notification", "notifications"), {"notificacion": "notification", "notificaciones": "notifications"}),
    (("document", "documents"), {"documento": "document", "documentos": "documents"}),
    (("image", "images"), {"imagen": "image", "imagenes": "images"}),
    (("repository", "repositories", "repo"), {"repositorio": "repository", "repositorios": "repositories"}),
    (("auth", "authentication"), {"autenticacion": "authentication"}),
    (("container", "containers"), {"contenedor": "container", "contenedores": "containers"}),
    (("kubernetes", "k8s"), {}),
    (("deploy", "deployment"), {"despliegue": "deployment"}),
    (("test", "testing"), {"prueba": "testing", "pruebas": "testing"}),
    (("calendar",), {"calendario": "calendar"}),
    (("spreadsheet", "spreadsheets", "excel"), {"planilla": "spreadsheet", "planillas": "spreadsheets"}),
    (("voice", "speech"), {"voz": "voice"}),
    (("notebook", "jupyter", "ipynb"), {}),
    (
        ("file", "files"),
        {"archivo": "files", "archivos": "files", "fichero": "files", "ficheros": "files"},
    ),
    (
        ("folder", "folders", "directory", "directories"),
        {
            "carpeta": "folder",
            "carpetas": "folders",
            "directorio": "directory",
            "directorios": "directories",
        },
    ),
    (("search",), {"buscar": "search", "busqueda": "search"}),
    (("download", "downloads"), {"descarga": "download", "descargar": "download", "descargas": "downloads"}),
    (("extract", "extraction"), {"extraer": "extract", "extraccion": "extraction"}),
    (("message", "messages"), {"mensaje": "messages", "mensajes": "messages"}),
    (("invoice", "invoices"), {"factura": "invoices", "facturas": "invoices"}),
    (("payment", "payments"), {"pago": "payments", "pagos": "payments"}),
    (("security",), {"seguridad": "security"}),
    (("cloud",), {"nube": "cloud"}),
    (("storage",), {"almacenamiento": "storage"}),
    (
        ("automation", "automate"),
        {
            "automatizacion": "automation",
            "automatizada": "automation",
            "automatizado": "automation",
            "automatizar": "automate",
        },
    ),
    (("translate", "translation"), {"traducir": "translate", "traduccion": "translation"}),
    (("chart", "charts"), {"grafica": "charts", "graficas": "charts", "grafico": "charts", "graficos": "charts"}),
    (("code",), {"codigo": "code"}),
    (("send",), {"enviar": "send"}),
    (("read",), {"leer": "read"}),
    (("webpage", "webpages"), {"pagina": "webpage", "paginas": "webpages"}),
    (("table", "tables"), {"tabla": "tables", "tablas": "tables"}),
    (("text",), {"texto": "text"}),
    (("user", "users"), {"usuario": "users", "usuarios": "users"}),
)

CONCEPT_CLUSTERS: Tuple[Tuple[str, ...], ...] = tuple(
    tuple(dict.fromkeys(list(en_terms) + list(es_map.keys()) + list(es_map.values())))
    for en_terms, es_map in BILINGUAL_CONCEPTS
)

ES_TO_EN: Dict[str, str] = {
    es_word: en_word
    for _, es_map in BILINGUAL_CONCEPTS
    for es_word, en_word in es_map.items()
}

# Single shared EN + ES stopword sets used across local scanning and external query translation.
EN_STOPWORDS = frozenset(
    {
        "a", "an", "and", "create", "for", "from", "in", "make", "new",
        "of", "on", "or", "script", "server", "skill", "the", "to",
        "tool", "use", "using", "with",
    }
)
ES_STOPWORDS = frozenset(
    {
        "a", "al", "como", "con", "crear", "de", "del", "desde", "el", "en",
        "entre", "hacer", "hacia", "herramienta", "herramientas", "la", "las",
        "los", "mediante", "nueva", "nuevo", "o", "para", "por", "que",
        "servidor", "sin", "sobre", "un", "una", "unas", "unos", "usar",
        "utilidad", "y",
    }
)
ES_ONLY_STOPWORDS = ES_STOPWORDS - EN_STOPWORDS - frozenset({"o", "y"})
STOPWORDS = EN_STOPWORDS | ES_STOPWORDS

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


def http_get_json(
    url: str,
    timeout_sec: int,
    headers: Optional[Dict[str, str]] = None,
    max_bytes: int = 4 * 1024 * 1024,
) -> Tuple[Optional[Any], Optional[str]]:
    """Zero-dependency stdlib HTTPS JSON reader; returns `(parsed_json, error_message)`."""
    req_headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if headers:
        req_headers.update(headers)
    req = Request(url, headers=req_headers, method="GET")
    try:
        with urlopen(req, timeout=max(1, timeout_sec)) as resp:
            raw_bytes = resp.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            return None, f"Response truncated (exceeded {max_bytes} bytes)"
        return json.loads(raw_bytes.decode("utf-8", errors="replace")), None
    except HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except URLError as exc:
        return None, f"Network unavailable: {exc.reason}"
    except (OSError, ValueError) as exc:
        return None, str(exc)


def http_post_json(
    url: str,
    payload: Any,
    timeout_sec: int,
    headers: Optional[Dict[str, str]] = None,
    max_bytes: int = 4 * 1024 * 1024,
) -> Tuple[Optional[Any], Optional[str]]:
    """Zero-dependency stdlib HTTPS JSON POST helper; returns `(parsed_json, error_message)`."""
    body = json.dumps(payload).encode("utf-8")
    req_headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if headers:
        req_headers.update(headers)
    req = Request(url, data=body, headers=req_headers, method="POST")
    try:
        with urlopen(req, timeout=max(1, timeout_sec)) as resp:
            raw_bytes = resp.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            return None, f"Response truncated (exceeded {max_bytes} bytes)"
        return json.loads(raw_bytes.decode("utf-8", errors="replace")), None
    except HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except URLError as exc:
        return None, f"Network unavailable: {exc.reason}"
    except (OSError, ValueError) as exc:
        return None, str(exc)


def github_api_headers() -> Dict[str, str]:
    headers: Dict[str, str] = {"Accept": "application/vnd.github+json"}
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def normalize_github_repo_item(
    item: Any,
    include_archived: bool = False,
) -> Optional[Dict[str, Any]]:
    """Normalize a GitHub repo object from either REST API (snake_case) or `gh search repos` (camelCase)."""
    if not isinstance(item, dict):
        return None
    is_archived = bool(item.get("archived") or item.get("isArchived"))
    if is_archived and not include_archived:
        return None
    lic_obj = item.get("license")
    license_key = "NONE"
    if isinstance(lic_obj, dict):
        raw_lic = str(
            lic_obj.get("spdx_id")
            or lic_obj.get("spdxId")
            or lic_obj.get("key")
            or lic_obj.get("name")
            or ""
        ).strip()
        if raw_lic and raw_lic.upper() not in ("NONE", "NOASSERTION"):
            license_key = raw_lic
    pushed_raw = str(item.get("pushed_at") or item.get("pushedAt") or "")
    pushed_date = pushed_raw[:10] if len(pushed_raw) >= 10 else pushed_raw
    full_name = str(item.get("full_name") or item.get("fullName") or "")
    stars = int(item.get("stargazers_count") or item.get("stargazersCount") or 0)
    html_url = str(item.get("html_url") or item.get("url") or "")
    desc = " ".join(str(item.get("description") or "").split())[:140]
    return {
        "repo": full_name,
        "stars": stars,
        "license": license_key,
        "pushed": pushed_date,
        "url": html_url,
        "description": desc,
    }


def build_candidate_audit_report(
    *,
    source: str,
    candidate: str,
    license_info: Dict[str, str],
    maintenance_info: Dict[str, Any],
    manifest_audit: Dict[str, Any],
    files: Dict[str, str],
    read_errors: List[str],
    extra_metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Assemble the unified Security Gate audit payload for local, GitHub, or package targets."""
    sec_signal = str(manifest_audit["security_signal"])
    red_flags = list(manifest_audit["red_flags"])
    blockers: List[str] = []

    if license_info.get("signal") == "blocker":
        blockers.append(license_info["detail"])
    if maintenance_info.get("signal") == "blocker":
        blockers.append(str(maintenance_info["detail"]))
    blockers.extend(f for f in red_flags if f.startswith("BLOCKER:"))

    if read_errors:
        if sec_signal != "blocker":
            sec_signal = "unknown"
        err_summary = f"Incomplete audit: failed to read {', '.join(read_errors[:3])}"
        if len(read_errors) > 3:
            err_summary += f" (+{len(read_errors) - 3} more)"
        red_flags.append(f"UNKNOWN: {err_summary}")
        blockers.append(err_summary)

    report: Dict[str, Any] = {
        "status": "ok",
        "source": source,
        "candidate": candidate,
    }
    if extra_metadata:
        report.update(extra_metadata)
    report.update(
        {
            "license": license_info,
            "maintenance": maintenance_info,
            "footprint": {
                "ecosystems": manifest_audit["ecosystems"],
                "direct_dependencies": manifest_audit["direct_dependencies"],
                "signal": "unknown"
                if (read_errors and not files)
                else manifest_audit["footprint_signal"],
                "detail": manifest_audit["footprint_detail"],
            },
            "security": {
                "signal": sec_signal,
                "red_flags": red_flags,
            },
            "inspected_files": sorted(files.keys()),
            "eligible_for_reuse": len(blockers) == 0 and not read_errors,
            "blockers": blockers,
        }
    )
    if read_errors:
        report["read_errors"] = read_errors
    return report
