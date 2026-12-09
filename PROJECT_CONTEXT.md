# Project Context: Repo Doctor

## Purpose
Repo Doctor is a web application where a user pastes a public GitHub repository URL and receives an automated security report.

## Stack
- **Backend**: Python 3.10, FastAPI, Uvicorn, HTTPX, python-dotenv, pytest (`<9` for Python 3.10.0 compatibility)
- **Frontend**: Planned (not yet scaffolded)
- **LLM / Database**: Planned (`DATABASE_URL`, `GROQ_API_KEY`, `GEMINI_API_KEY` placeholders prepared in `.env.example`)

## Folder Layout
```text
repo_doc/
├── .env.example
├── .gitignore
├── PROJECT_CONTEXT.md
├── README.md
└── backend/
    ├── requirements.txt
    ├── app/
    │   ├── __init__.py
    │   ├── github.py
    │   ├── main.py
    │   ├── ranker.py
    │   └── rules.py
    └── tests/
        ├── test_github.py
        ├── test_main.py
        ├── test_ranker.py
        ├── test_regressions.py
        └── test_rules.py
```

## Current Status
- All Step 3b bug fixes are complete, verified by 51 passing pytest tests (`91%` total coverage), and live-checked against `pallets/click` and `OWASP/NodeGoat`.
- `rules.py` catches real secret names (`SECRET_KEY`, `DB_PASSWORD`, `cookieSecret`, `zapApiKey`), supports unquoted config secrets while ignoring template placeholders and `.example`/`.sample`/`.template` files, masks all secret patterns in every rule's snippet (`AKIA****` or `****(N chars)`), splits lines on `\n`/`\r\n` only, truncates lines at 1000 chars, and skips minified files (avg line > 300 chars).
- `github.py` reuses a shared `httpx.Client`, scopes `GITHUB_TOKEN` strictly to `api.github.com`, verifies response host is `api.github.com` or `raw.githubusercontent.com`, quotes raw paths, skips symlinks (`120000`), returns up to 3000 tree candidates, and maps `403`/`451`/`429`/`5xx`/invalid JSON cleanly.
- `ranker.py` pre-selects top 400 candidates via `select_files` (with `+3` for security non-source files), caps test-path hit points at `1` per file, enforces the scan deadline via `executor.shutdown(wait=False, cancel_futures=True)`, fails loudly if `scanned == 0` or `failed > attempted / 2`, and returns a single deterministic result dict.
- `main.py` parses URLs before error mapping, maps `400`/`403`/`404`/`409`/`429`/`502`/`504`/`500` cleanly, sets `allow_credentials=False`, and exposes `files_scanned`, `files_unreadable`, `files_failed`, and `timed_out`.

## Decisions Made
- Use plain functions with `httpx` in `backend/app/github.py` rather than heavy GitHub SDKs or unnecessary classes, keeping the code simple and readable.
- Pin `pytest<9` in `backend/requirements.txt` because pytest 9.2.0 fails on Python 3.10.0 (`NodeId._str_cache` `slots=True` dataclass bug fixed in newer CPython patch releases).
- Enforce a 15-second timeout on all outbound GitHub HTTP requests, plus a 50-second deadline on `fetch_and_scan` so `/api/scan-preview` stays within ~60 seconds.
- Send `GITHUB_TOKEN` as a `Bearer` header only when configured in the environment.
- Cap fetched tree entries at 400 filtered code/config files (under 100 KB each, skipping dependencies, build artifacts, `.venv`/`venv`/`.next`/`target`/`coverage`, lock files, `.map`, binaries, images, fonts, and minified assets) while returning `files_total` and `truncated`.
- Return full text via `get_file_text` (returning `""` if >100 KB, binary/null-byte, or non-UTF-8) while keeping `read_file` (100-line cap) intact for future agent use.
- Restrict CORS in `main.py` to `ALLOWED_ORIGINS` (default `http://localhost:5173`).
- Represent rules as plain dicts in `RULES` with one compiled regex per rule, masking secret values in snippets (`val[:4] + "****"`).
- Split lowercase file paths on non-alphanumeric boundaries (`re.split(r"[^a-z0-9]+", ...)`) and apply path/entry-file bonuses only to `CODE_EXTENSIONS` so dotfiles and YAML configs do not outrank source code.
- Cap `low`-severity rule points at `3` per file so noisy hint rules cannot outweigh high/medium findings.
- Store scanned file text in a 20 MB bounded in-memory `snapshot` dict during `fetch_and_scan` so future agent reads (`read_snapshot_lines`) never re-hit the network.
- Reuse one module-level `httpx.Client` in `github.py` for connection pooling, and scope `GITHUB_TOKEN` strictly to `api.github.com` while rejecting redirects to untrusted hosts.
- Cap regex input at 1000 chars/line and skip minified files (avg line length > 300) to prevent regex backtracking stalls.
- Pre-rank up to 3000 tree candidates down to 400 with `select_files` before downloading, and cap test-path hit points at `1` per file so test files do not crowd out `src/` files.
- Set `allow_credentials=False` on CORS and never return raw internal exception text in HTTP `500` responses.

## Step 3b (2026-12-09)

### 1. Files Created or Modified
- Modified `backend/app/rules.py`: substring-based secret name matching, unquoted config secrets, placeholder filtering, `.example`/`.sample`/`.template` skip, `mask_secrets`, `split_lines`, 1000-char line truncation, >300 avg-line minified skip, updated `cors-allow-all`, `missing-auth-hint`, and `weak-crypto-hash`.
- Modified `backend/app/github.py`: shared `httpx.Client`, `api.github.com`-scoped token, response host allowlist, `quote(path, safe="/")`, symlink skip, 3000-candidate tree cap, `AccessDeniedError` (`403`/`451`), `_parse_json`, removed `read_file` and `RepoTooLargeError`.
- Modified `backend/app/ranker.py`: `select_files(files, limit=400)`, `+3` for security non-source files, expanded test filename penalties + 1-pt test-path hit cap, dict return from `fetch_and_scan`, `executor.shutdown(wait=False, cancel_futures=True)` deadline enforcement, failure-ratio error, and deterministic hit sorting.
- Modified `backend/app/main.py`: `parse_repo_url` outside `_handle_github_call`, `400`/`403`/`404`/`409`/`429`/`502`/`504`/`500` status mapping, `allow_credentials=False`, `select_files` integration, and scan-quality fields (`files_scanned`, `files_unreadable`, `files_failed`, `timed_out`).
- Modified `backend/requirements.txt`: added `pytest-cov`.
- Created `backend/tests/test_regressions.py` and `backend/tests/test_main.py`; expanded `backend/tests/test_github.py`, `backend/tests/test_rules.py`, and `backend/tests/test_ranker.py`.

### 2. Code Changes
- `rules.py`:
  - Replaced `_mask_secret` with `mask_secrets(text)` using `AWS_KEY_RE`, `GITHUB_TOKEN_RE`, `QUOTED_SECRET_RE`, and `UNQUOTED_SECRET_RE`, preserving `private-key-header` lines unmasked.
  - Added `split_lines(text)` (`text.replace("\r\n", "\n").split("\n")`) so `\x0c` does not shift line numbers.
  - Updated `scan_text` to skip minified files (`avg > 300`), truncate lines at `1000` chars, skip `hardcoded-secret` on template files/placeholders, and ignore `usedforsecurity=False` on `weak-crypto-hash`.
- `github.py`:
  - Added module-level `_client = httpx.Client(...)` and `_parse_json(response)`.
  - Deleted `read_file` and `RepoTooLargeError`; added `AccessDeniedError`.
  - Updated `_request_get` to verify `response.url.host` and distinguish rate-limit `403` from access-denied `403`/`451`.
- `ranker.py`:
  - Added `_is_security_config_file`, `_is_test_path`, `_is_penalty_path`, and `select_files`.
  - Refactored `fetch_and_scan` to use `try/finally` with `executor.shutdown(wait=False, cancel_futures=True)`, track `unreadable`/`failed`/`skipped_timeout`/`timed_out`, sort `hits`, and raise on `scanned == 0` or `failed > attempted / 2`.
- `main.py`:
  - Moved `parse_repo_url` before `_handle_github_call`, set `allow_credentials=False`, and updated `/api/scan-preview` response fields.

### 3. Design Decisions
- Used a module-level `httpx.Client` instead of per-request `httpx.get`: cuts live scan time roughly in half (`18.6s` -> `10.2s` on `pallets/click`, `11.6s` -> `5.9s` on `OWASP/NodeGoat`) and makes `MockTransport` injection trivial.
- Capped test-path hit points at `1` per file rather than `0`: still surfaces test files if a repo has nothing else, while keeping `src/` files ahead.
- Used `executor.shutdown(wait=False, cancel_futures=True)` instead of `with ThreadPoolExecutor`: `with` blocks until sleeping threads exit, defeating deadline enforcement.

### 4. Assumptions
- `httpx.Client` is thread-safe for concurrent `GET` calls across the 8 worker threads.
- Files with average line length > 300 chars are minified/generated and not useful for line-based regex scanning.

### 5. Known Limits or Shortcuts
- `fetch_and_scan` raises `GitHubError` if `scanned == 0` when `not timed_out` and `files` is non-empty, which also triggers if every file in a repo is binary/unreadable.
- Stuck worker threads after a deadline are detached (`wait=False`) rather than forcibly killed (Python threads cannot be killed mid-blocking-I/O).

### 6. Commands Run and Results
- Pre-fix `pytest tests/test_regressions.py -v` -> 5 failed (`SECRET_KEY`/`DB_PASSWORD` missed, unmasked token in TLS snippet, line 4 instead of 3 on `\x0c`, 60.016s on 2s deadline, `RateLimitError` swallowed).
- Pre-fix regex timing: `exec(` * 20000 = `3.125s`, `.execute(` * 11000 = `1.688s`; post-fix = `0.000000s` for both.
- Post-fix `.\.venv\Scripts\python.exe -m pytest --cov=app --cov-report=term-missing -v` -> `51 passed in 8.08s`, `TOTAL 91%` (`github.py` 96%, `main.py` 62%, `ranker.py` 99%, `rules.py` 96%).
- Live `/api/scan-preview` (`pallets/click`): `200`, `10.234s` total (vs `18.578s` prior), `hits: {high: 2, medium: 0, low: 0, total: 2}`, `files_scanned: 165`, `files_unreadable: 6`, `files_failed: 0`, `timed_out: false`, all top 10 in `src/click/`.
- Live `/api/scan-preview` (`OWASP/NodeGoat`): `200`, `5.891s` total (vs `11.625s` prior), `hits: {high: 9, medium: 2, low: 4, total: 15}`, `files_scanned: 92`, `files_unreadable: 0`, `files_failed: 0`, `timed_out: false`.
- Concurrent `/health` during live scan: `200 {'status': 'ok'}` in `0.0320s`.

## Step 3 (2026-12-09)

### 1. Files Created or Modified
- Modified `backend/app/ranker.py`: whole-word path keyword matching, source-only bonuses, 3-point low-hit cap, expanded `PENALTY_DIRS`, 20 MB in-memory `snapshot` + `snapshot_truncated` in `fetch_and_scan`, and `read_snapshot_lines`.
- Modified `backend/app/rules.py`: expanded `AUTH_KEYWORDS_RE`, tightened `unsafe-eval-exec` to exclude method calls (`obj.exec(...)`) and backtick literals, and added 6 new rules (`nosql-where-injection`, `unsafe-html`, `tls-verification-disabled`, `open-redirect`, `path-from-request`, `node-exec-variable`).
- Modified `backend/app/main.py`: added `snapshot_truncated` and `timings` (`tree_fetch_seconds`, `download_and_scan_seconds`, `total_seconds`) to `/api/scan-preview`.
- Modified `backend/tests/test_ranker.py`: updated ranking tests (non-source config vs source routes, 3-point low-hit cap, `fixtures`/`mocks`/`__tests__` penalties) and added tests for `read_snapshot_lines` and the 20 MB snapshot cap.
- Modified `backend/tests/test_rules.py`: added positive/negative tests for all 6 new rules and expanded `missing-auth-hint` keywords.
- Modified `PROJECT_CONTEXT.md`: updated Current Status, Decisions Made, and added Step 3 log.

### 2. Code Changes
- `ranker.py`:
  - Added `MAX_LOW_POINTS_PER_FILE = 3`, `MAX_SNAPSHOT_BYTES = 20 * 1024 * 1024`, `MAX_SNAPSHOT_LINES = 100`, plural keywords (`configs`, `secrets`, `uploads`, `setting`), and `fixtures`, `mocks`, `__tests__` to `PENALTY_DIRS`.
  - Updated `_score_path` to cap `low` hit points at 3, split paths with `re.split(r"[^a-z0-9]+", lower_path)`, and gate keyword/entry/extension bonuses behind `if ext in CODE_EXTENSIONS:`.
  - Updated `fetch_and_scan` to store `{path: text}` in `snapshot` up to `max_snapshot_bytes`, setting `snapshot_truncated = True` once full while continuing rule scanning.
  - Added `read_snapshot_lines(snapshot, path, start=1, end=None)` returning 1-based numbered lines (max 100 per call) or a not-found message without touching the network.
- `rules.py`:
  - Expanded `AUTH_KEYWORDS_RE` with `isloggedin|isadmin|authenticated|authorize|session|passport|middleware|guard|permission|protect`.
  - Updated `unsafe-eval-exec` regex to `(?:^|[^.])\b(?:eval|exec)\s*\(\s*[^"'`\s)]` so `child_process.exec(...)` is not double-counted.
  - Added `nosql-where-injection`, `unsafe-html`, `tls-verification-disabled`, `open-redirect`, `path-from-request`, and `node-exec-variable`.
- `main.py`:
  - Timed tree fetch, download+scan, and total duration using `time.monotonic()` and included `timings` and `snapshot_truncated` in `/api/scan-preview`.

### 3. Design Decisions
- Put `read_snapshot_lines` in `ranker.py` rather than a separate `snapshot.py` file to keep the codebase compact and avoid unnecessary module sprawl.
- Excluded `.exec(` method calls from `unsafe-eval-exec` rather than allowing duplicate hits alongside `node-exec-variable`, keeping hit counts accurate.
- Tracked `snapshot` byte size via `len(text.encode("utf-8"))` so the 20 MB cap reflects actual UTF-8 byte size.

### 4. Assumptions
- Files downloaded during `fetch_and_scan` remain valid UTF-8 strings as returned by `get_file_text`.
- `timings` in `/api/scan-preview` uses wall-clock `time.monotonic()` rounded to 3 decimal places.

### 5. Known Limits or Shortcuts
- `open-redirect` and `path-from-request` target direct request property usage (`req.query`, `req.body`, `req.params`, `request.args`, `req.*`, `request.*`); indirect variable assignments are not tracked without dataflow analysis.
- `snapshot` is built in memory per `/api/scan-preview` request and discarded after the HTTP response (persistence/agent reading comes in a later step).

### 6. Commands Run and Results
- `git init -b main` + `git remote add origin https://github.com/dakshdagwar1234/Repo_doc.git` + `git fetch origin` -> empty remote, baseline 3 commits pushed to `origin/main` (`a1e9de1`, `6986ef6`, `dbf245c`).
- `.\.venv\Scripts\python.exe -m pytest -v` (in `backend`) -> `28 passed in 0.32s`.
- Live `GET /api/scan-preview?url=https://github.com/pallets/click&depth=quick` -> `200`, `hits: {high: 2, medium: 0, low: 0, total: 2}`, top 10 all Python source files, `timings: {tree_fetch_seconds: 0.687, download_and_scan_seconds: 16.047, total_seconds: 18.578}`.
- Live `GET /api/scan-preview?url=https://github.com/OWASP/NodeGoat&depth=quick` -> `200`, `hits: {high: 6, medium: 2, low: 4, total: 12}`, `timings: {tree_fetch_seconds: 0.735, download_and_scan_seconds: 9.172, total_seconds: 11.625}`.

## Step 2 (2026-12-09)

### 1. Files Created or Modified
- Modified `.gitignore`: added `*.log`, `*.jsonl`, `exports/`, `chat_exports/`.
- Modified `.env.example`: added `ALLOWED_ORIGINS=http://localhost:5173`.
- Modified `backend/app/github.py`: updated `parse_repo_url`, added `has_branch_in_url`, added `EmptyRepoError` (`409` handling), raised `MAX_FILES` to `400`, expanded `SKIP_DIRS` and `SKIP_EXTENSIONS`, returned `truncated` from `get_file_tree`, and added `get_file_text`.
- Created `backend/app/rules.py`: regex rule list (`RULES`), `_mask_secret`, and `scan_text`.
- Created `backend/app/ranker.py`: `fetch_and_scan`, `_score_path`, `score_files`, `rank_files`, and `DEPTH_LIMITS`.
- Modified `backend/app/main.py`: switched CORS to `ALLOWED_ORIGINS`, added `_handle_github_call` with `409` mapping, updated `/api/repo-check`, and added `GET /api/scan-preview`.
- Modified `backend/tests/test_github.py`: added `/tree/<branch>` and bad-host/invalid-path tests.
- Created `backend/tests/test_rules.py`: 11 tests covering 10+ rules, secret masking, and comment skipping.
- Created `backend/tests/test_ranker.py`: 2 tests covering ranking priority and `quick`/`standard` depth limits.

### 2. Code Changes
- `github.py`:
  - `EmptyRepoError` + `409` check in `_request_get`, plus empty `sha` check in `get_latest_commit_sha`.
  - `parse_repo_url`: accepts `/owner/repo` and `/owner/repo/tree/<branch>[/...]` while still rejecting non-`https`, non-`github.com`, queries, fragments, and other subpaths. Added `has_branch_in_url`.
  - `get_file_tree`: `MAX_FILES` changed from `60` to `400`; added `.venv`, `venv`, `.next`, `target`, `coverage` to `SKIP_DIRS` and `.map` to `SKIP_EXTENSIONS`; removed the `RepoTooLargeError` raise on `truncated=True` and now returns `(files, files_total, truncated)`.
  - `get_file_text`: downloads raw bytes via `_request_get`, returns `""` if `> 100 KB`, contains `\x00`, or fails UTF-8 decoding.
- `rules.py`:
  - `RULES`: 13 dict rules (`hardcoded-aws-key`, `hardcoded-github-token`, `private-key-header`, `hardcoded-secret`, `unsafe-eval-exec`, `shell-command-exec`, `sql-string-formatting`, `debug-mode-enabled`, `cors-allow-all`, `jwt-in-localstorage`, `weak-crypto-hash`, `unsafe-deserialization`, `missing-auth-hint`).
  - `scan_text`: skips `#`/`//` comment-only lines except for secret rules, checks 5-line lookahead for `missing-auth-hint`, masks secrets with `_mask_secret`, and caps snippets at 200 chars.
- `ranker.py`:
  - `fetch_and_scan`: downloads and scans files concurrently using `ThreadPoolExecutor(max_workers=8)` with a 50s timeout, skipping failed downloads and counting `scanned` / `failed`.
  - `score_files` / `rank_files`: scores by hit severity (`5`/`3`/`1`), path keywords (`+3`), entry filenames (`+2`), code extensions (`+1`), and test/docs penalties (`-5`), sorting by `(-score, path)`.
- `main.py`:
  - Reads `ALLOWED_ORIGINS` env var (default `http://localhost:5173`) for `CORSMiddleware`.
  - Extracted `_handle_github_call` to map `ValueError`/`RepoTooLargeError`/`GitHubTimeoutError`/`GitHubError` -> `400`, `RepoNotFoundError` -> `404`, `EmptyRepoError` -> `409`, `RateLimitError` -> `429`.
  - Added `/api/scan-preview` returning `repo`, `branch`, short `sha`, `files_total`, `truncated`, `files_scanned_by_rules`, `hits`, `ranked_files`, and `note`.

### 3. Design Decisions
- Kept rules as plain dicts + compiled regexes instead of AST parsing or classes so each rule is easy to read and explain; AST parsing was rejected as overkill for multi-language preview scanning.
- Used `ThreadPoolExecutor(max_workers=8)` with synchronous `httpx.get` instead of refactoring `github.py` to `async`/`httpx.AsyncClient` so existing sync functions stay simple and usable directly.
- Set `fetch_and_scan` deadline to `50.0` seconds (plus up to 15s for initial metadata/tree) to keep `/api/scan-preview` bounded near 60s rather than letting slow downloads hang indefinitely.
- Separated `score_files` (returns `[{"path", "score"}]` for `/api/scan-preview`) and `rank_files` (returns `list[str]` paths) to avoid duplicating scoring logic.

### 4. Assumptions
- Files scanned by rules are UTF-8 encoded text; non-UTF-8 or null-byte files are treated as binary and skipped (`""`).
- Keyword matching in `_score_path` uses substring check on the lowercase path for `HIGH_VALUE_KEYWORDS`, so paths like `.editorconfig` match `"config"`.

### 5. Known Limits or Shortcuts
- Regex-based rules can produce false positives on test fixtures (e.g., `pickle.loads` in `pallets/click` tests) or Express middleware names not matching `AUTH_KEYWORDS_RE` (e.g., `isLoggedIn` in `NodeGoat` did not match `login|auth|token|depends|jwt|require`).
- Repositories with more than 400 filtered files only have the first 400 files scanned by rules.
- Workspace is not yet initialized as a Git repository (`git status` returned `not a git repository`).

### 6. Commands Run and Results
- `git status` -> `fatal: not a git repository (or any of the parent directories): .git`.
- `.\.venv\Scripts\python.exe -m pytest -v` (in `backend`) -> `17 passed in 3.09s`.
- Live `GET /api/scan-preview?url=https://github.com/pallets/click&depth=quick` -> `200`, `files_total: 171`, `files_scanned_by_rules: 171`, `hits: {high: 2, medium: 0, low: 0, total: 2}`.
- Live `GET /api/scan-preview?url=https://github.com/OWASP/NodeGoat&depth=quick` -> `200`, `files_total: 92`, `files_scanned_by_rules: 92`, `hits: {high: 4, medium: 0, low: 19, total: 23}`.
