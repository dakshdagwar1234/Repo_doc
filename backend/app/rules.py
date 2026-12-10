import os
import re

MAX_LINE_LENGTH = 1000
MAX_AVG_LINE_LENGTH = 300
MAX_MINIFIED_FILE_BYTES = 50 * 1024

SECRET_RULE_IDS = {
    "hardcoded-aws-key",
    "hardcoded-github-token",
    "private-key-header",
    "hardcoded-secret",
}

CONFIG_EXTENSIONS = {".env", ".yml", ".yaml", ".ini", ".properties", ".toml"}
TEMPLATE_FILE_SUFFIXES = (".example", ".sample", ".template")

AUTH_KEYWORDS_RE = re.compile(
    r"\b(login|auth|token|depends|jwt|login_required|requires?_?auth|ensure_?auth\w*|verify_?token|isloggedin|isadmin|authenticated|authorize|session|passport|middleware|guard|permission|protect)\b",
    re.IGNORECASE,
)

CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php"}
TEST_DIRS = {"test", "tests", "spec", "fixtures", "mocks", "__tests__"}
_LOW_PRIO_DIRS = {"docs", "doc", "views", "view", "tutorial", "tutorials", "example", "examples"}
_LOW_PRIO_EXTS = {".html", ".htm", ".md", ".rst", ".txt"}
_CONFIG_DIRS = {"config", "configs", "conf", "settings", "env"}
_STATIC_DOC_WRITE_RE = re.compile(
    r"""\bdocument\.write\s*\(\s*(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`$\\\n])*`)\s*\)"""
)

AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GITHUB_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
# Two-tier secret patterns: strong names allow spaces/symbols (6+ chars);
# password/token names require 8+ chars with no spaces. All patterns start at the keyword (linear).
STRONG_QUOTED_SECRET_RES = (
    re.compile(
        r"""(?i)((?:secret|api_?key|private_key|client_secret)[A-Za-z0-9_]*["']?\s*\]?\s*[:=]\s*")([^"\n]{6,})(")"""
    ),
    re.compile(
        r"""(?i)((?:secret|api_?key|private_key|client_secret)[A-Za-z0-9_]*["']?\s*\]?\s*[:=]\s*')([^'\n]{6,})(')"""
    ),
)
WEAK_QUOTED_SECRET_RES = (
    re.compile(
        r"""(?i)((?:password|passwd|token)[A-Za-z0-9_]*["']?\s*\]?\s*[:=]\s*")([^"\s]{8,})(")"""
    ),
    re.compile(
        r"""(?i)((?:password|passwd|token)[A-Za-z0-9_]*["']?\s*\]?\s*[:=]\s*')([^'\s]{8,})(')"""
    ),
)
QUOTED_SECRET_RES = STRONG_QUOTED_SECRET_RES + WEAK_QUOTED_SECRET_RES
UNQUOTED_SECRET_RES = (
    re.compile(
        r"""(?i)((?:secret|api_?key|private_key|client_secret)[A-Za-z0-9_]*\s*[:=]\s*)([^\s"'#]{6,})"""
    ),
    re.compile(
        r"""(?i)((?:password|passwd|token)[A-Za-z0-9_]*\s*[:=]\s*)([^\s"'#]{8,})"""
    ),
)
_KEY_NAME_RE = re.compile(r"[A-Za-z0-9_]+")
_UI_LABEL_KEY_RE = re.compile(
    r"(?i)(?:_field|_label|_placeholder|_hint|_caption|_title|field|label|placeholder|hint|caption)$"
)
_STRING_LITERAL_RE = re.compile(r'"((?:\\.|[^"\\\n])*)"|\'((?:\\.|[^\'\\\n])*)\'')
USED_FOR_SECURITY_FALSE_RE = re.compile(r"(?i)\busedforsecurity\s*=\s*False\b")

RULES = [
    {
        "id": "hardcoded-aws-key",
        "severity": "high",
        "title": "Hardcoded AWS access key",
        "regex": AWS_KEY_RE,
        "file_types": None,
    },
    {
        "id": "hardcoded-github-token",
        "severity": "high",
        "title": "Hardcoded GitHub token",
        "regex": GITHUB_TOKEN_RE,
        "file_types": None,
    },
    {
        "id": "private-key-header",
        "severity": "high",
        "title": "Hardcoded private key header",
        "regex": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        ),
        "file_types": None,
    },
    {
        "id": "hardcoded-secret",
        "severity": "high",
        "title": "Hardcoded secret or credential",
        "regex": QUOTED_SECRET_RES[0],
        "file_types": None,
    },
    {
        "id": "unsafe-eval-exec",
        "severity": "high",
        "title": "Dynamic eval/exec call",
        # Exclude method calls like obj.exec(...) and literal string arguments
        "regex": re.compile(r"""(?:^|[^.])\b(?:eval|exec)\s*\(\s*[^"'`\s)]"""),
        "file_types": {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".rb"},
    },
    {
        "id": "shell-command-exec",
        "severity": "high",
        "title": "Shell command execution",
        "regex": re.compile(
            r"(?:subprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.system\s*\()"
        ),
        "file_types": {".py"},
    },
    {
        "id": "sql-string-formatting",
        "severity": "high",
        "title": "SQL built via string concatenation or f-string",
        "regex": re.compile(
            r"""(?i)(?:\.\s*(?:execute|executemany|query|raw)\s*\(\s*(?:f["']|[^)\n]{0,200}\+)|"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\n]{0,300}"\s*(?:%|\.format\s*\(|\+)|'(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\n]{0,300}'\s*(?:%|\.format\s*\(|\+)|\bf(?:"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\n{]{0,200}\{[^"\n]*"|'(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\n{]{0,200}\{[^'\n]*'))"""
        ),
        "file_types": CODE_EXTENSIONS,
    },
    {
        "id": "debug-mode-enabled",
        "severity": "medium",
        "title": "Debug mode enabled",
        "regex": re.compile(r"(?i)\bdebug\s*=\s*True\b"),
        "file_types": {".py"},
    },
    {
        "id": "cors-allow-all",
        "severity": "medium",
        "title": "CORS allows all origins (*)",
        "regex": re.compile(
            r"""(?i)(?:(?:allow_origins|origins|Access-Control-Allow-Origin)\s*[:=]\s*\[?\s*["']\*["']|setHeader\s*\(\s*["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']\s*\)|\bCORS\s*\(\s*[A-Za-z_]\w*\s*\)|\bcors\s*\(\s*\))"""
        ),
        "file_types": None,
    },
    {
        "id": "jwt-in-localstorage",
        "severity": "medium",
        "title": "Token or JWT stored in localStorage",
        "regex": re.compile(
            r"(?i)localStorage\.setItem\s*\([^)]*(?:token|jwt|auth|session)"
        ),
        "file_types": {".js", ".ts", ".jsx", ".tsx", ".vue", ".svelte"},
    },
    {
        "id": "weak-crypto-hash",
        "severity": "medium",
        "title": "Weak hash algorithm (MD5/SHA1)",
        "regex": re.compile(
            r"""(?i)\b(?:hashlib\.(?:md5|sha1)|crypto\.createHash\s*\(\s*["'](?:md5|sha1)["'])"""
        ),
        "file_types": CODE_EXTENSIONS,
    },
    {
        "id": "unsafe-deserialization",
        "severity": "high",
        "title": "Unsafe deserialization",
        "regex": re.compile(
            r"(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)[^)]*\)|node-serialize)"
        ),
        "file_types": {".py", ".js", ".ts"},
    },
    {
        "id": "missing-auth-hint",
        "severity": "low",
        "title": "Possible missing auth (needs review)",
        "regex": re.compile(
            r"^\s*(?:@[A-Za-z_]\w*\.(?:route|get|post|put|patch|delete)\b|(?:app|router)\.(?:get|post|put|patch|delete)\s*\()"
        ),
        "file_types": {".py", ".js", ".ts", ".jsx", ".tsx"},
    },
    {
        "id": "nosql-where-injection",
        "severity": "high",
        "title": "NoSQL $where operator",
        "regex": re.compile(r"\$where\b"),
        "file_types": CODE_EXTENSIONS,
    },
    {
        "id": "unsafe-html",
        "severity": "medium",
        "title": "Unsafe HTML injection sink",
        "regex": re.compile(
            r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()"
        ),
        "file_types": {".js", ".ts", ".jsx", ".tsx", ".html", ".vue", ".svelte"},
    },
    {
        "id": "tls-verification-disabled",
        "severity": "medium",
        "title": "TLS certificate verification disabled",
        "regex": re.compile(
            r"(?i)(?:\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b)"
        ),
        "file_types": CODE_EXTENSIONS,
    },
    {
        "id": "jwt-signature-not-verified",
        "severity": "high",
        "title": "JWT signature verification disabled",
        "regex": re.compile(
            r"""(?i)(?:jwt\.decode\s*\([^)\n]{0,200}\bverify\s*=\s*False\b|["']verify_signature["']\s*:\s*False\b|\balgorithms?\s*[:=]\s*\[?\s*["']none["'])"""
        ),
        "file_types": CODE_EXTENSIONS,
    },
    {
        "id": "render-template-string",
        "severity": "medium",
        "title": "Possible template injection (needs review)",
        "regex": re.compile(r"\brender_template_string\s*\("),
        "file_types": {".py"},
    },
    {
        "id": "open-redirect",
        "severity": "medium",
        "title": "Open redirect from request parameter",
        "regex": re.compile(
            r"\bredirect\s*\(\s*(?:req\.(?:query|body|params)|request\.args)\b"
        ),
        "file_types": CODE_EXTENSIONS,
    },
    {
        "id": "path-from-request",
        "severity": "medium",
        "title": "File path derived from request input",
        "regex": re.compile(
            r"\b(?:readFile|readFileSync|sendFile|open)\s*\([^)]*\b(?:req|request)\."
        ),
        "file_types": CODE_EXTENSIONS,
    },
    {
        "id": "node-exec-variable",
        "severity": "high",
        "title": "Node exec() with dynamic command string",
        "regex": re.compile(
            r"(?:child_process\.exec|exec)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)"
        ),
        "file_types": {".js", ".ts", ".jsx", ".tsx"},
    },
]


def split_lines(text: str) -> list[str]:
    # Split only on LF/CRLF so form feeds (\x0c) do not shift line numbers
    return text.replace("\r\n", "\n").split("\n")


def _is_template_placeholder(value: str) -> bool:
    lower = value.lower()
    if any(marker in lower for marker in ("${", "{{", "changeme", "your-", "your_", "xxxx")):
        return True
    if "<" in value and ">" in value:
        return True
    if lower.startswith(("os.getenv", "process.env")):
        return True
    return False


def _is_config_file(path: str) -> bool:
    filename = path.rsplit("/", 1)[-1].lower()
    _, ext = os.path.splitext(filename)
    return filename == ".env" or filename.startswith(".env.") or ext in CONFIG_EXTENSIONS


def is_test_path(path: str) -> bool:
    parts = path.lower().split("/")
    filename = parts[-1]
    stem, _ = os.path.splitext(filename)
    if any(part in TEST_DIRS for part in parts[:-1]):
        return True
    return (
        filename == "conftest.py"
        or stem.startswith("test_")
        or stem.endswith("_test")
        or ".test." in filename
        or ".spec." in filename
    )


def path_priority(path: str) -> int:
    """Rank config and non-doc code paths ahead of html/md/views/tutorial paths."""
    parts = path.lower().split("/")
    dirs = set(parts[:-1])
    filename = parts[-1]
    _, ext = os.path.splitext(filename)
    if (dirs & _LOW_PRIO_DIRS) or ext in _LOW_PRIO_EXTS:
        return 3
    if (
        (dirs & _CONFIG_DIRS)
        or _is_config_file(path)
        or filename.startswith(("config", "settings", ".env"))
    ):
        return 0
    if ext in CODE_EXTENSIONS:
        return 1
    return 2


def _is_ui_label_key(prefix: str) -> bool:
    m = _KEY_NAME_RE.match(prefix)
    return bool(m and _UI_LABEL_KEY_RE.search(m.group(0)))


def _is_ignored_secret_match(match: re.Match[str]) -> bool:
    val = match.group(2)
    if val.startswith("****") or val == "AKIA****":
        return True
    return _is_ui_label_key(match.group(1)) or _is_template_placeholder(val)


def _find_hardcoded_secret_match(line: str, is_config: bool) -> re.Match[str] | None:
    patterns = QUOTED_SECRET_RES + (UNQUOTED_SECRET_RES if is_config else ())
    for pat in patterns:
        for match in pat.finditer(line):
            if not _is_ignored_secret_match(match):
                return match
    return None


def mask_secrets(text: str) -> str:
    masked = AWS_KEY_RE.sub("AKIA****", text)
    masked = GITHUB_TOKEN_RE.sub(
        lambda m: f"****({len(m.group(0))} chars)", masked
    )

    def _mask_kv(match: re.Match[str]) -> str:
        val = match.group(2)
        if _is_ignored_secret_match(match):
            return match.group(0)
        suffix = match.group(3) if match.lastindex and match.lastindex >= 3 else ""
        return f"{match.group(1)}****({len(val)} chars){suffix}"

    for pat in QUOTED_SECRET_RES + UNQUOTED_SECRET_RES:
        masked = pat.sub(_mask_kv, masked)
    return masked


def mask_literals(line: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            quote, val = '"', match.group(1)
        else:
            quote, val = "'", match.group(2)
        if len(val) < 6 or val.startswith("****") or val == "AKIA****":
            return match.group(0)
        # Keep subscript/dict key names readable while masking secret values
        trailing = line[match.end() :].lstrip()
        if trailing.startswith(("]", ":")):
            return match.group(0)
        return f"{quote}****({len(val)} chars){quote}"

    return _STRING_LITERAL_RE.sub(_replace, line)


def scan_text(path: str, text: str) -> list[dict[str, object]]:
    if not text:
        return []

    lines = split_lines(text)
    if (
        len(text.encode("utf-8")) > MAX_MINIFIED_FILE_BYTES
        and lines
        and (len(text) / len(lines)) > MAX_AVG_LINE_LENGTH
    ):
        return []

    filename = path.rsplit("/", 1)[-1].lower()
    _, ext = os.path.splitext(filename)
    is_template_file = filename.endswith(TEMPLATE_FILE_SUFFIXES)
    is_config = _is_config_file(path)
    hits: list[dict[str, object]] = []

    for idx, raw_line in enumerate(lines):
        line = raw_line[:MAX_LINE_LENGTH]
        stripped = line.strip()
        if not stripped:
            continue

        is_comment = stripped.startswith("#") or stripped.startswith("//")

        for rule in RULES:
            rule_id = rule["id"]
            allowed_exts = rule["file_types"]
            if allowed_exts is not None and ext not in allowed_exts:
                continue

            is_secret = rule_id in SECRET_RULE_IDS
            if is_comment and not is_secret:
                continue

            if rule_id == "hardcoded-secret":
                if is_template_file:
                    continue
                match = _find_hardcoded_secret_match(line, is_config)
            else:
                match = rule["regex"].search(line)
            if not match:
                continue

            if rule_id == "tls-verification-disabled" and "jwt" in line.lower():
                continue

            if rule_id == "unsafe-html" and "document.write" in match.group(0):
                if (
                    ".innerHTML" not in line
                    and "dangerouslySetInnerHTML" not in line
                    and _STATIC_DOC_WRITE_RE.search(line)
                ):
                    continue

            if rule_id == "weak-crypto-hash" and USED_FOR_SECURITY_FALSE_RE.search(line):
                continue

            if rule_id == "missing-auth-hint":
                # Look at the route line and next 5 lines for any auth-related keyword
                window = "\n".join(lines[idx : idx + 6])
                if AUTH_KEYWORDS_RE.search(window):
                    continue

            snippet = line if rule_id == "private-key-header" else mask_secrets(line)
            hits.append(
                {
                    "file": path,
                    "line": idx + 1,
                    "rule_id": rule_id,
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "snippet": snippet.strip()[:200],
                    "in_comment": is_comment,
                }
            )

    return hits
