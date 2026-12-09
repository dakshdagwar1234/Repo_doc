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
        ├── test_ranker.py
        └── test_rules.py
```

## Current Status
- Project is under Git (`main` branch) and pushed to `https://github.com/dakshdagwar1234/Repo_doc.git`.
- Rule scanner (`backend/app/rules.py`) now has 19 regex-based security rules (including NoSQL `$where`, unsafe HTML sinks, TLS verification disabled, open redirect, path from request, and Node `exec()` with dynamic strings) and expanded `missing-auth-hint` auth keywords (`isloggedin`, `isadmin`, `authenticated`, `authorize`, `session`, `passport`, `middleware`, `guard`, `permission`, `protect`).
- File ranker (`backend/app/ranker.py`) uses whole-word path keyword matching (`re.split(r"[^a-z0-9]+", ...)`), restricts keyword/entry-file bonuses to source extensions (`CODE_EXTENSIONS`), caps `low`-severity hit contributions at 3 points per file, penalizes `fixtures/`, `mocks/`, and `__tests__/`, and retains downloaded file text in an in-memory `snapshot` capped at 20 MB (`snapshot_truncated` flag) with `read_snapshot_lines`.
- `GET /api/scan-preview` returns `snapshot_truncated` and `timings` (`tree_fetch_seconds`, `download_and_scan_seconds`, `total_seconds`).
- All 28 pytest unit tests pass (no network), and live `/api/scan-preview` checks passed on `pallets/click` and `OWASP/NodeGoat`.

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
