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
- GitHub fetcher gaps fixed: `/tree/<branch>` URLs accepted (with default-branch note), empty repos return `EmptyRepoError` (`409`), file tree cap raised to `400` with `truncated` flag returned instead of failing, `get_file_text` added, and CORS reads `ALLOWED_ORIGINS`.
- Rule scanner (`backend/app/rules.py`) implemented with 13 regex-based security rules, comment skipping (except secrets), and secret masking (`first 4 chars + ****`).
- File ranker (`backend/app/ranker.py`) implemented with `ThreadPoolExecutor(max_workers=8)` bounded by a 50s scan timeout, severity + path keyword + entry-file scoring, test/docs penalties, and `quick` (10) / `standard` (20) depth limits.
- `GET /api/scan-preview?url=...&depth=quick|standard` implemented and verified against `pallets/click` and `OWASP/NodeGoat`.
- All 17 pytest unit tests pass (no network).

## Decisions Made
- Use plain functions with `httpx` in `backend/app/github.py` rather than heavy GitHub SDKs or unnecessary classes, keeping the code simple and readable.
- Pin `pytest<9` in `backend/requirements.txt` because pytest 9.2.0 fails on Python 3.10.0 (`NodeId._str_cache` `slots=True` dataclass bug fixed in newer CPython patch releases).
- Enforce a 15-second timeout on all outbound GitHub HTTP requests, plus a 50-second deadline on `fetch_and_scan` so `/api/scan-preview` stays within ~60 seconds.
- Send `GITHUB_TOKEN` as a `Bearer` header only when configured in the environment.
- Cap fetched tree entries at 400 filtered code/config files (under 100 KB each, skipping dependencies, build artifacts, `.venv`/`venv`/`.next`/`target`/`coverage`, lock files, `.map`, binaries, images, fonts, and minified assets) while returning `files_total` and `truncated`.
- Return full text via `get_file_text` (returning `""` if >100 KB, binary/null-byte, or non-UTF-8) while keeping `read_file` (100-line cap) intact for future agent use.
- Restrict CORS in `main.py` to `ALLOWED_ORIGINS` (default `http://localhost:5173`).
- Represent rules as plain dicts in `RULES` with one compiled regex per rule, masking secret values in snippets (`val[:4] + "****"`).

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
