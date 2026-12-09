import os
import re

SECRET_RULE_IDS = {
    "hardcoded-aws-key",
    "hardcoded-github-token",
    "private-key-header",
    "hardcoded-secret",
}

AUTH_KEYWORDS_RE = re.compile(
    r"\b(login|auth|token|depends|jwt|require|isloggedin|isadmin|authenticated|authorize|session|passport|middleware|guard|permission|protect)\b",
    re.IGNORECASE,
)

CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php"}

RULES = [
    {
        "id": "hardcoded-aws-key",
        "severity": "high",
        "title": "Hardcoded AWS access key",
        "regex": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "file_types": None,
    },
    {
        "id": "hardcoded-github-token",
        "severity": "high",
        "title": "Hardcoded GitHub token",
        "regex": re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
        ),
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
        "regex": re.compile(
            r"""(?i)\b(?:api_?key|secret|password|passwd|auth_?token|access_?token)\b\s*[:=]\s*["']([^"'\s]{12,})["']"""
        ),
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
            r"""(?i)(?:allow_origins|origins|Access-Control-Allow-Origin)\s*[:=]\s*\[?\s*["']\*["']"""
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
            r"^\s*(?:@(?:app|router)\.(?:route|get|post|put|patch|delete)|(?:app|router)\.(?:get|post|put|patch|delete)\s*\()"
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


def _mask_secret(line: str, match: re.Match[str]) -> str:
    # Mask captured secret group if present, otherwise mask the full match
    group_idx = 1 if match.lastindex else 0
    secret_val = match.group(group_idx)
    masked = f"{secret_val[:4]}****"
    start, end = match.span(group_idx)
    return line[:start] + masked + line[end:]


def scan_text(path: str, text: str) -> list[dict[str, object]]:
    if not text:
        return []

    _, ext = os.path.splitext(path.lower())
    lines = text.splitlines()
    hits: list[dict[str, object]] = []

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue

        is_comment = stripped.startswith("#") or stripped.startswith("//")

        for rule in RULES:
            allowed_exts = rule["file_types"]
            if allowed_exts is not None and ext not in allowed_exts:
                continue

            is_secret = rule["id"] in SECRET_RULE_IDS
            if is_comment and not is_secret:
                continue

            match = rule["regex"].search(line)
            if not match:
                continue

            if rule["id"] == "missing-auth-hint":
                # Look at the route line and next 5 lines for any auth-related keyword
                window = "\n".join(lines[idx : idx + 6])
                if AUTH_KEYWORDS_RE.search(window):
                    continue

            snippet_source = _mask_secret(line, match) if is_secret else line
            hits.append(
                {
                    "file": path,
                    "line": idx + 1,
                    "rule_id": rule["id"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "snippet": snippet_source.strip()[:200],
                }
            )

    return hits
