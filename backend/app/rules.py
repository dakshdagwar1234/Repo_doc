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

AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GITHUB_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
QUOTED_SECRET_RE = re.compile(
    r"""(?i)([A-Za-z0-9_]*?(?:secret|password|passwd|token|api_?key|private_key|client_secret)[A-Za-z0-9_]*["']?\s*[:=]\s*["'])([^"'\s]{12,})(["'])"""
)
UNQUOTED_SECRET_RE = re.compile(
    r"""(?i)([A-Za-z0-9_]*?(?:secret|password|passwd|token|api_?key|private_key|client_secret)[A-Za-z0-9_]*\s*[:=]\s*)([^\s"'#]{12,})"""
)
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
        "regex": QUOTED_SECRET_RE,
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
            r"""\.\s*(?:execute|executemany|query|raw)\s*\(\s*(?:f["']|[^)]*\+)"""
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


def mask_secrets(text: str) -> str:
    masked = AWS_KEY_RE.sub("AKIA****", text)
    masked = GITHUB_TOKEN_RE.sub(
        lambda m: f"****({len(m.group(0))} chars)", masked
    )

    def _mask_kv(match: re.Match[str]) -> str:
        val = match.group(2)
        if _is_template_placeholder(val):
            return match.group(0)
        suffix = match.group(3) if match.lastindex and match.lastindex >= 3 else ""
        return f"{match.group(1)}****({len(val)} chars){suffix}"

    masked = QUOTED_SECRET_RE.sub(_mask_kv, masked)
    masked = UNQUOTED_SECRET_RE.sub(_mask_kv, masked)
    return masked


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

            if rule_id == "hardcoded-secret" and is_template_file:
                continue

            match = rule["regex"].search(line)
            if not match and rule_id == "hardcoded-secret" and is_config:
                match = UNQUOTED_SECRET_RE.search(line)
            if not match:
                continue

            if rule_id == "hardcoded-secret" and _is_template_placeholder(match.group(2)):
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
