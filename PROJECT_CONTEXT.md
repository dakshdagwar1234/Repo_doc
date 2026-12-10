# Project Context: Repo Doctor

## Purpose
Repo Doctor is a web application where a user pastes a public GitHub repository URL and receives an automated security report.

## Stack
- **Backend**: Python 3.10, FastAPI, Uvicorn, HTTPX, psycopg[binary] (v3), python-dotenv, pytest (`<9` for Python 3.10.0 compatibility)
- **Frontend**: React 18, Vite 5, react-router-dom v6, plain CSS (`styles.css`), Vitest + `@testing-library/react`
- **LLM / Database**: Groq / Gemini REST APIs + PostgreSQL (`DATABASE_URL`, `GROQ_API_KEY`, `GEMINI_API_KEY` in `.env.example`)

## Folder Layout
```text
repo_doc/
├── .env.example
├── .gitignore
├── PROJECT_CONTEXT.md
├── README.md
├── docs/
│   └── screenshots/
│       └── .gitkeep
└── backend/
    ├── requirements.txt
    ├── app/
    │   ├── __init__.py
    │   ├── agent.py
    │   ├── db.py
    │   ├── github.py
    │   ├── llm.py
    │   ├── main.py
    │   ├── pipeline.py
    │   ├── ranker.py
    │   ├── rules.py
    │   └── verifier.py
    ├── scripts/
    │   ├── llm_smoke.py
    │   ├── run_scan.py
    │   └── seed_examples.py
    └── tests/
        ├── test_accuracy.py
        ├── test_agent.py
        ├── test_db.py
        ├── test_eval_score.py
        ├── test_github.py
        ├── test_hardening.py
        ├── test_limits.py
        ├── test_llm.py
        ├── test_main.py
        ├── test_pipeline.py
        ├── test_ranker.py
        ├── test_regressions.py
        ├── test_rules.py
        ├── test_scans_api.py
        ├── test_step5d.py
        ├── test_step5e.py
        ├── test_step5f.py
        └── test_verifier.py
└── frontend/
    ├── .env.example
    ├── index.html
    ├── package.json
    ├── vite.config.js
    └── src/
        ├── App.jsx
        ├── App.test.jsx
        ├── api.js
        ├── main.jsx
        ├── session.js
        ├── styles.css
        ├── testSetup.js
        ├── components/
        │   ├── Layout.jsx
        │   └── StatusBox.jsx
        └── pages/
            ├── History.jsx
            ├── Home.jsx
            ├── Report.jsx
            └── Scan.jsx
└── eval/
    ├── README.md
    ├── ground_truth.json
    ├── score.py
    └── vulnerable-demo/
        ├── .env.example
        ├── DEPLOYMENT.md
        ├── README.md
        ├── app/
        │   ├── __init__.py
        │   ├── auth.py
        │   ├── config.py
        │   ├── routes.py
        │   └── utils.py
        └── static/
            └── app.js
```

## Current Status
- Step 9 (limits and UI polish) complete: raised default daily scan limits to `MAX_SCANS_PER_IP_PER_DAY=20` and `MAX_SCANS_PER_DAY=50` with `get_limits()` clamping (`global >= per-IP`), capped `scans_left_today_for_you` by global remaining scans, and polished the React UI styling, typography, spacing, and components (`StatusBox.jsx`, segmented severity filter with counts, `Copy path` on findings, calm zero-findings empty state, shared error/skeleton states, `404` page, GitHub repo link in footer). Zero scanner changes (`rules.py`, `agent.py`, `verifier.py`, `pipeline.py`, `llm.py`) and zero new npm dependencies.
- Backend: **129 passed, 1 skipped** (`test_postgres_roundtrip_if_test_db_configured` skipped since `DATABASE_URL_TEST` is unset) in `7.24s`.
- Frontend: **6 passed** Vitest tests (`App.test.jsx`) in `11.58s`, and `npm run build` succeeded (`dist/` built in `1.32s`).

## API Endpoints
- `GET /health` — liveness check (`{"status": "ok"}`)
- `GET /api/repo-check?url=...` — validates repo URL and previews first 10 filtered paths
- `GET /api/debug/ip` — gated by `ENABLE_DEBUG_ENDPOINTS=1`, returns `xff`, `chosen`, `client_host`, and `hops`
- `GET /api/scan-preview?url=...&depth=quick|standard` — synchronous rule scan + file ranking preview
- `POST /api/scans` — validates `X-Session-Id` + body (`<= 2 KB`), checks cache (`200`), checks per-IP/global limits (`429`), queues background scan (`202`)
- `GET /api/scans/{id}` — shareable scan status, live `events`, and `report` when done (never returns `session_id`)
- `GET /api/scans` — session scan history (`X-Session-Id`, newest first, summary fields)
- `GET /api/examples` — pre-seeded example reports (`is_example=true`)
- `GET /api/limits` — remaining daily scans for caller IP and global pool plus `resets_at`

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
- Require explicit `GROQ_MODEL` (`openai/gpt-oss-120b` in `.env.example`, fallback `openai/gpt-oss-20b`) and `GEMINI_MODEL` env vars via `load_dotenv(override=True)` instead of hardcoded defaults, skipping Gemini fallback if `GEMINI_MODEL` or `GEMINI_API_KEY` is unset.
- For Groq `gpt-oss` reasoning models, send `"reasoning_effort": "low"` (retrying once without it on HTTP `400`) and enforce a `800`-token floor (`max_tokens=1500` in agent, `800` in verifier), ignoring any `"reasoning"` field and treating empty replies as failed links.
- Keep `agent.py` tools strictly read-only against the in-memory `snapshot` dict (`list_files`, `read_file`, literal `search_code`), reserving 10 LLM calls for `verifier.py`, and cap agent reports at 10 findings (one per `(file, rule)`).
- Group agent seed hits by `(file, rule_id)` with at most 3 groups per `rule_id` and 15 groups total, skipping non-secret comment hits and labeling secret comment hits `(in a comment)` so repeated hits in one file do not crowd out other issues.
- Warn `verifier.py` explicitly on comment-only cited lines and reject seed/demo/sample data in `VERIFIER_SYSTEM_PROMPT`.
- Expose `agent_tool_calls` and `dropped_findings` (`[{file, line, reason}]`) at the top level of the `run_scan` report without logging them.
- Verify up to 10 candidate findings sequentially (`verify_with_llm`, temperature `0.0`) after deterministic `check_finding` validation and `(file, line)` deduplication.
- Accept masked `****` evidence in `check_finding` by comparing against `mask_secrets` of the `+-2` line window while always storing `mask_secrets(evidence)` so raw secrets never enter reports.
- Reject comment-only cited lines (`#` / `//`) in `check_finding` with `"commented line"` while keeping inline trailing comments on code lines.
- Use `psycopg[binary]` (v3) with one new connection per call (`connect_timeout=10`) and plain parameterized SQL in `db.py` instead of a connection pool or ORM, keeping connection lifecycle simple for a single-process MVP.
- Run background scans under `threading.Semaphore(2)` with a 240s timeout, mark stale `queued`/`running` scans failed on startup, cache only `mode="full"` scans, and extract client IP from `TRUSTED_PROXY_HOPS` from the right of `X-Forwarded-For`.
- Gate `/api/repo-check` and `/api/scan-preview` behind `ENABLE_DEBUG_ENDPOINTS=1` (returning `404` by default), register `CORSMiddleware` outermost so `413` responses include CORS headers, and neutralize `</file_content` tags across all agent/verifier data blocks.
- Share one module-level `httpx.Client` in `llm.py` (`_shared_client`) instead of opening a new client per scan so TLS connections are reused without leaking sockets.
- Verify up to `12` findings in `verifier.py` (`MAX_VERIFY_FINDINGS = 12`).
- Use plain React 18 + `react-router-dom` + one `styles.css` (no TypeScript, no UI/state library) with `api.js` as the single `fetch` wrapper and `session.js` storing a `crypto.randomUUID()` session id in `localStorage` with an in-memory fallback.
- Share `is_test_path` from `rules.py` between `ranker.py` and `verifier.py` so non-secret findings in test files are rejected while secret findings remain allowed.
- Version cached scan reports with `SCANNER_VERSION = "3"` (`report->>'scanner_version'`) so stale reports from older rule/prompt versions are ignored automatically.
- Share `path_priority` from `rules.py` between `agent.py` (seed ordering) and `pipeline.py` (merge representative ordering) so config files (`0`) and source files (`1`) outrank `.html`/`.md`/`docs/`/`views/`/`tutorial/` paths (`3`).
- Seed the first 80 lines of the top 3 ranked files directly when there are zero rule hits, forbid built-in tool calls, cap `gpt-oss` tool loops at 4 steps, and skip Gemini fallback unless `GEMINI_VERIFIED=1`.
- Enforce `global >= per-IP` in `main.get_limits()` (falling back to defaults `(20, 50)` for non-integer/zero/negative env values and clamping `per_ip` down with a warning when needed), and return `scans_left_today_for_you = min(ip_left, global_left)`.

## Step 9 (limits and UI polish) (2026-12-10)

### 1. Files Created or Modified
- Modified `backend/app/main.py`: added `DEFAULT_PER_IP_LIMIT = 20`, `DEFAULT_GLOBAL_LIMIT = 50`, `_parse_positive_limit`, and `get_limits()`; updated `create_scan_endpoint` and `get_limits_endpoint` to use `get_limits()` and compute `scans_left_today_for_you = min(ip_left, global_left)`.
- Modified `.env.example`: updated defaults to `MAX_SCANS_PER_IP_PER_DAY=20` and `MAX_SCANS_PER_DAY=50`.
- Created `backend/tests/test_limits.py`: offline unit + FastAPI TestClient regression tests for default `(20, 50)` limits, invalid/zero/negative env fallback, `per_ip > global` clamping + warning log, `scans_left_today_for_you` capping, and `429` when global limit is reached (including with `EVAL_KEY`).
- Created `frontend/src/components/StatusBox.jsx`: shared `LoadingSkeleton`, `LoadingCard`, and `ErrorBox` components.
- Modified `frontend/src/styles.css`, `frontend/src/components/Layout.jsx`, `frontend/src/App.jsx`, `frontend/src/pages/Home.jsx`, `frontend/src/pages/Scan.jsx`, `frontend/src/pages/Report.jsx`, `frontend/src/pages/History.jsx`: CSS design polish (8px spacing scale, `70ch` readable prose width, `tabular-nums`, sticky blurred header, light/dark CSS variables, reduced motion, 360px responsive safety), Home 3-step row + helper text + API-only limits pill + optional severity mini-counts, Scan timeline + wait hint, Report segmented filter with counts + `Copy path` + `Evidence` code header + zero-findings empty state, History shared empty/loading/error UI, footer repo link, and `404` page.
- Modified `frontend/src/App.test.jsx`: updated severity filter button assertions for counts (`All 2`, `High 1`, `Medium 0`, `Low 1`) and added tests for zero-findings empty state (`"No verified issues in the files reviewed"` + `"AI reviewed 4 file(s)."`) and Home limits pill (`10` and `20`).

### 2. Code Changes
- `backend/app/main.py`: centralized env parsing in `_parse_positive_limit` and `get_limits()` (logging a warning when clamping `per_ip > global_max`); replaced direct `os.getenv` limit reads in `create_scan_endpoint` and `get_limits_endpoint`, and capped `scans_left_today_for_you` with `min(ip_left, global_left)`.
- `frontend/src/components/StatusBox.jsx`: extracted repeated loading skeletons and alert/retry blocks into reusable components without adding dependencies.
- `frontend/src/pages/Report.jsx`: added `sevCounts`, segmented filter labels (`All <N>`, `High <N>`, `Medium <N>`, `Low <N>`), per-finding `copiedLocation` feedback (`Copy path`), `.code-wrap`/`.code-header`, and an explicit empty state when `sortedFindings.length === 0`.
- `frontend/src/pages/Home.jsx`, `Scan.jsx`, `History.jsx`, `Layout.jsx`, `App.jsx`: small JSX updates keeping all routes and API contracts unchanged.

### 3. Design Decisions
- Clamped `per_ip` down to `global_max` with a warning in `get_limits()` instead of raising an error at startup: avoids crashing deployments on a misconfigured env override while guaranteeing the global limit invariant.
- Kept all styling in `frontend/src/styles.css` with custom properties and extracted only `StatusBox.jsx` rather than adding Tailwind or a component library: keeps zero extra dependencies and stays straightforward to explain line by line.

### 4. Assumptions
- Pre-seeded `/api/examples` summaries may optionally omit `severity_counts`; `Home.jsx` renders severity mini-counts only when provided.

### 5. Known Limits or Shortcuts
- Live visual browser verification (Chrome DevTools screenshots / live DOM check) could not run in this environment because Chrome DevTools (`DevToolsActivePort`) was unavailable; UI correctness is verified via Vitest + Testing Library unit tests and production Vite build (`dist/`).

### 6. Commands Run and Results
- Pre-fix `.\.venv\Scripts\python.exe -m pytest tests/test_limits.py -v` (in `backend/`) -> `2 failed` (confirmed default `(10, 20)` and missing clamping/capping before fix).
- Post-fix `.\.venv\Scripts\python.exe -m pytest -v` (in `backend/`) -> `129 passed, 1 skipped` in `7.24s` (`test_postgres_roundtrip_if_test_db_configured` skipped since `DATABASE_URL_TEST` is unset).
- `npm test` (in `frontend/`) -> `6 passed` (Vitest v2.1.9) in `11.58s`.
- `npm run build` (in `frontend/`) -> `dist/` built cleanly (`42 modules transformed`, `1.32s`).

## Step 8b (eval results) (2026-12-10)
- Modified `eval/README.md` (`Results` section only): populated the 9-bug table, 3-run table (`20261210T110541Z.json`, `20261210T110634Z.json`, `20261210T110705Z.json`; `elapsed_seconds` noted as `not saved in JSON`), `BUG-09` miss explanation (`backend/app/rules.py` `path-from-request`), and 3 caveats directly from `eval/results/*.json` and `eval/ground_truth.json`.

## Step 8 (README) (2026-12-10)

### 1. Files Created or Modified
- Modified `README.md` (112 lines): replaced the 3-line placeholder with full concise project documentation covering problem statement, links, screenshot placeholders, 8-step workflow + Mermaid diagram, why the agent loop was hand-written, tech stack, live eval results & caveats, limitations, PowerShell local commands, deployment summary, and build process.
- Created `docs/screenshots/.gitkeep`: placeholder directory for `report.png` and `home.png`.

### 2. Fact Sources
- Architecture, limits, API endpoints, and build history: `PROJECT_CONTEXT.md` and `backend/app/main.py`.
- Environment variable names: `.env.example` and `frontend/.env.example`.
- Eval ground truth and scorecard metrics: `eval/README.md`, `eval/results/20261210T110541Z.json`, `eval/results/20261210T110634Z.json`, `eval/results/20261210T110705Z.json`, and `backend/app/rules.py` (`path-from-request` camelCase `sendFile` vs Python `send_file`).

### 3. Placeholders Left
- `<LIVE_URL>` and `<DEMO_VIDEO_URL>` in `README.md` Links.
- `docs/screenshots/report.png` and `docs/screenshots/home.png` (directory placeholder `.gitkeep` created; user to add actual screenshots).

### 4. Verification Results
- `README.md` line count: `112` lines.
- Credential/key regex scan: `[]` (none found).
- Local paths verified (`eval/vulnerable-demo`, `eval/results/`, `backend/app/rules.py`, `.env.example`, `frontend/.env.example`, `frontend/vercel.json`, `PROJECT_CONTEXT.md`).

## Step 7 (eval) (2026-12-10)

### 1. Files Created or Modified
- Created `eval/vulnerable-demo/` (9 files: `README.md`, `DEPLOYMENT.md`, `.env.example`, `app/__init__.py`, `app/config.py`, `app/utils.py`, `app/auth.py`, `app/routes.py`, `static/app.js`) with 9 planted bugs, 3 safe decoys, and fake secrets only.
- Created `eval/ground_truth.json`: ground truth list of 9 bugs (exact `line`, `category`, `type`, `acceptable_lines`) and 3 decoys.
- Created `eval/score.py` & modified `.gitignore` (`eval/results/`): CLI evaluator invoking `run_scan(..., focus="all", depth="standard")` or loading `--local-report`, saving debug-stripped raw reports, matching findings once per bug, detecting decoy hits, and printing recall/precision scorecard.
- Created `backend/tests/test_eval_score.py`: 6 offline unit tests covering exact line, neighbouring line, wrong file, duplicate match, decoy hit, empty report, and `debug` stripping.
- Created `eval/README.md`: evaluation methodology, ground-truth table, usage instructions, and empty Results placeholders.

### 2. Code Changes
- Zero changes to any scanner code (`rules.py`, `agent.py`, `verifier.py`, `pipeline.py`, `llm.py`).
- `eval/score.py`: added `load_ground_truth`, `score_report`, `save_raw_report`, `print_scorecard`, and `main`.
- `backend/tests/test_eval_score.py`: imported `eval/score.py` via `importlib` to test all matching rules offline.

### 3. Design Decisions
- Kept `eval/vulnerable-demo` inside `eval/` as plain files (no `.git` folder inside it) so it stays tracked in `Repo_doc` while letting the user initialize and push it cleanly as a separate public GitHub repo root (`repo-doctor-eval-demo`).
- Ignored `eval/results/` in `.gitignore` so saving live scan outputs does not dirty the git working tree.

### 4. Assumptions
- Ground truth `acceptable_lines` includes +/- 1 neighbouring lines for multi-line statements without overlapping adjacent distinct bugs (`app/config.py:4`, `:5`, `:6` kept strictly disjoint).

### 5. Known Limits or Shortcuts
- Live 3-run evaluation against `https://github.com/dakshdagwar1234/repo-doctor-eval-demo` awaits user creation/push of the standalone public repo.

### 6. Commands Run and Results
- Line-number verification script against `eval/vulnerable-demo/` -> all 9 bugs and 3 decoys matched expected lines.
- `.\backend\.venv\Scripts\python.exe -m pytest -v` (inside `backend/`) -> `127 passed, 1 skipped` in `5.21s`.

## Step 5f (2026-12-10)

### 1. Files Created or Modified
- Modified `backend/app/agent.py`: seeded top 3 ranked files (first 80 lines, masked, tag-neutralized) when no rule hits exist, updated `SYSTEM_PROMPT` to forbid built-in tools and request immediate `report` when code is present, and capped tool calls at 4 for `gpt-oss` models.
- Modified `backend/app/verifier.py`: added plain-JSON / no-built-in-tools instruction to `VERIFIER_SYSTEM_PROMPT`, and stripped optional `N: ` line-number prefixes in `check_finding` only when raw evidence fails to match directly.
- Modified `backend/app/llm.py` & `.env.example`: retried Groq `tool_calls` replies and HTTP 400 `"Tool choice is none"` / `"Parsing failed"` once on the same model (`single_retry`), added optional `GROQ_FALLBACK_MODEL_2`, and gated Gemini behind `GEMINI_VERIFIED=1`.
- Modified `backend/app/pipeline.py`: returned `mode="full"`, `findings=[]`, and `"AI review failed and no rule matches were found."` when all LLM links fail on a repo with zero rule hits.
- Created `backend/tests/test_step5f.py`; updated `backend/tests/test_llm.py` (`GEMINI_VERIFIED=1` in `_set_default_env`).

### 2. Code Changes
- `agent.py`: replaced `"No static rule hits found. Use list_files..."` with top-3 file `<file_content>` seeding (`start=1, end=80`), added `MAX_TOOL_STEPS_GPT_OSS = 4` and `_is_gpt_oss_llm`, updated `SYSTEM_PROMPT`.
- `verifier.py`: updated `VERIFIER_SYSTEM_PROMPT`; added fallback regex `r"^\s*\d+:\s*"` stripping in `check_finding` when model copies line prefixes from `<file_content>`.
- `llm.py`: added `GROQ_FALLBACK_MODEL_2` and `GEMINI_VERIFIED=1` check in `_build_chain`; handled `tool_calls`, `"Tool choice is none"`, and `"Parsing failed"` with `single_retry` (`retried_soft`) in `_send_once` and `_call_link_with_retry`.
- `pipeline.py`: handled `llm_error_msg is not None and not rule_hits and scan_res["scanned"] > 0` as `mode = "full"`.

### 3. Design Decisions
- Kept existing tool handlers (`list_files`, `read_file`, `search_code`) active even when the seed already contains code, capping at 4 steps only for `gpt-oss`: preserves agent exploration if truly needed while preventing runaway loops.
- Gated Gemini fallback behind `GEMINI_VERIFIED=1` rather than removing Gemini support entirely: stops failing noise on unverified keys while remaining reversible via one env flag.

### 4. Assumptions
- `GROQ_FALLBACK_MODEL_2` is unset by default in `.env.example` and `.env`.

### 5. Known Limits or Shortcuts
- `_is_gpt_oss_llm` checks `last_trace` and `_get_model("groq")`; custom mock LLMs without those attributes are not artificially capped at 4 tool steps.

### 6. Commands Run and Results
- Pre-fix diagnostic on `TunnelIt` (`0` hits) and `Canteen-Management` (`33` low hits, `"No static rule hits"` seed) showed `openai/gpt-oss-120b` and `openai/gpt-oss-20b` failing with `200 empty=True`, `400 Tool choice is none, but model called a tool`, `400 Parsing failed`, and `429`/`503` retries.
- Pre-fix `pytest tests/test_step5f.py -v` -> `7 failed` in `0.63s`.
- Post-fix `pytest -v` -> `121 passed, 1 skipped` in `5.28s`.
- Post-fix `scripts/run_scan.py https://github.com/dakshdagwar1234/TunnelIt all quick` -> `mode: full`, `counts: {'candidates': 0, 'rejected_by_checks': 0, 'rejected_by_verifier': 0, 'verified': 0, 'not_checked': 0}`, `llm_calls: 1`, `2.92s`.
- Post-fix `scripts/run_scan.py https://github.com/dakshdagwar1234/Canteen-Management all quick` -> `mode: full`, `counts: {'candidates': 1, 'rejected_by_checks': 1, 'rejected_by_verifier': 0, 'verified': 0, 'not_checked': 0}`, `llm_calls: 1`, `3.94s`.
- Post-fix `scripts/run_scan.py https://github.com/OWASP/NodeGoat all quick` -> `mode: full`, `counts: {'candidates': 9, 'rejected_by_checks': 0, 'rejected_by_verifier': 1, 'verified': 8, 'not_checked': 0}`, `llm_calls: 10`, `10.98s`.

## Step 5e (2026-12-10)

### 1. Files Created or Modified
- Modified `backend/app/rules.py`: added `path_priority(path)` ranking helper and `_STATIC_DOC_WRITE_RE` guard skipping static string-literal `document.write(...)` calls in `unsafe-html`.
- Modified `backend/app/agent.py` & `backend/app/pipeline.py`: sorted `group_list` in `_build_seed_message` and `deduped` before merging in `run_scan` using `path_priority`.
- Created `backend/tests/test_step5e.py`: reproduction/regression tests for config-first seed ordering, highest-priority merge representative, and static `document.write` exclusion.

### 2. Code Changes
- `rules.py`: added `path_priority(path)` (`0` config, `1` source code, `2` other non-doc, `3` `.html`/`.md`/`docs/`/`views/`/`tutorial/`) and skipped `unsafe-html` when matching `_STATIC_DOC_WRITE_RE` without `.innerHTML`/`dangerouslySetInnerHTML`.
- `agent.py`: updated `group_list.sort` key to `(severity, path_priority(path), path, line)`.
- `pipeline.py`: updated `deduped.sort` key to `(severity, path_priority(file), file, line)` so the merge step always keeps the highest-priority path as the representative.

### 3. Design Decisions
- Put `path_priority` in `rules.py` and sorted `deduped` before the single-pass merge loop instead of comparing priorities mid-loop: keeps both seed and merge ordering driven by one deterministic helper with zero extra imports.

### 4. Assumptions
- Paths under `docs/`, `views/`, `tutorial/`, or ending in `.html`/`.md` are lower-priority demonstration/template files compared to `config/` or source code.

### 5. Known Limits or Shortcuts
- `_STATIC_DOC_WRITE_RE` checks a single line; multiline `document.write(...)` arguments are still evaluated by line.

### 6. Commands Run and Results
- Pre-fix `pytest tests/test_step5e.py -v` -> `3 failed` in `0.44s`.
- Post-fix `pytest -v` -> `113 passed, 1 skipped` in `5.15s`.
- Live `scripts/run_scan.py https://github.com/OWASP/NodeGoat all quick` (run 1) -> `mode: full`, `verified: 7`, `dropped_findings: []`, `llm_calls: 9`, `15.28s` (`config/env/all.js:8` `cookieSecret`, `config/env/development.js:6` `zapApiKey`, `config/env/test.js:6` `zapApiKey`).
- Live `scripts/run_scan.py https://github.com/OWASP/NodeGoat all quick` (run 2) -> `mode: full`, `verified: 7`, `dropped_findings: []`, `llm_calls: 9`, `19.19s` (same 7 findings).

## Step 5d (2026-12-10)

### 1. Files Created or Modified
- Modified `backend/app/main.py`: updated `_get_client_ip` with `_is_internal_or_unusable_ip` (`ipaddress` filtering of RFC 1918/loopback/link-local/CGNAT/unparseable entries from the right while preserving RFC 5737/3849 test IPs), and added gated `GET /api/debug/ip`.
- Modified `backend/app/llm.py`: added one same-model retry (`empty_reply`, max 1s sleep) in `_call_link_with_retry`, and raised `gpt-oss` `max_tokens` floor to `2500` when caller requests `>= 1500` (`800` floor preserved for verifier).
- Modified `backend/app/rules.py`: updated `mask_literals` to preserve subscript/dict key names (followed by `]` or `:`).
- Modified `backend/app/agent.py` & `backend/app/pipeline.py`: tracked `files_reviewed_by_ai` (seed context files + `read_file` calls, `0` in `rules_only`), merged identical findings across files (`also in: ...`, max 5 paths), and bumped `SCANNER_VERSION = "3"`.
- Modified `frontend/src/pages/Report.jsx` & `frontend/src/styles.css`: updated `"Files scanned"` tile to show `Rules: X of Y` and `AI reviewed: N` (defaulting missing to `0`).
- Created `backend/tests/test_step5d.py`; updated `backend/tests/test_accuracy.py` and `backend/tests/test_hardening.py` for `SCANNER_VERSION = "3"`.

### 2. Code Changes
- `main.py`: added `_INTERNAL_IP_NETS`, `_is_internal_or_unusable_ip`, updated `_get_client_ip`, and added `debug_ip`.
- `llm.py`: raised `effective_max` floor to `2500` for `gpt-oss` when `max_tokens >= 1500`; flagged empty replies with `err.empty_reply = True` and retried once per link before fallback.
- `rules.py`: checked `line[match.end():].lstrip().startswith(("]", ":"))` in `mask_literals` to keep key names readable.
- `agent.py` & `pipeline.py`: collected `reviewed_files` across `_build_seed_message` and `read_file` into `stats_out["files_reviewed"]`, merged identical `(title, stripped_line)` findings across files, set `files_reviewed_by_ai`, and bumped `SCANNER_VERSION` to `"3"`.
- `Report.jsx` & `styles.css`: added `Rules: X of Y` and `.stat-sub` `AI reviewed: N`.

### 3. Design Decisions
- Used explicit `_INTERNAL_IP_NETS` + `is_loopback`/`is_link_local` in `_is_internal_or_unusable_ip` instead of `addr.is_private` alone: Python 3.10's `is_private` marks RFC 5737/3849 documentation IPs (`203.0.113.7`, `2001:db8::1`) as private, which would drop them.
- Merged identical findings in `pipeline.py` right before `MAX_VERIFY_FINDINGS` instead of after verification: saves verifier LLM calls while keeping `candidates == rejected_by_checks + rejected_by_verifier + verified + not_checked`.

### 4. Assumptions
- `TRUSTED_PROXY_HOPS` counts non-internal public hops from the right of `X-Forwarded-For`.

### 5. Known Limits or Shortcuts
- `files_reviewed_by_ai` counts distinct files whose `<file_content>` appeared in the seed or was fetched via `read_file`; `search_code` snippets alone do not add to the count.

### 6. Commands Run and Results
- Pre-fix `pytest tests/test_step5d.py -v` -> `5 failed` in `4.26s`.
- Post-fix `pytest -v` -> `110 passed, 1 skipped` in `7.48s`.
- Post-fix `npm test; npm run build` (in `frontend/`) -> `4 passed (4)` in `14.25s`; `dist/` built in `1.78s`.
- Live `/api/debug/ip` with `ENABLE_DEBUG_ENDPOINTS=1` and `X-Forwarded-For: 203.0.113.7, 10.24.225.13` -> `{"xff":"203.0.113.7, 10.24.225.13","chosen":"203.0.113.7","client_host":"10.24.225.13","hops":1}`.
- Live `scripts/run_scan.py https://github.com/OWASP/NodeGoat all quick` -> `mode: full`, `verified: 6`, `dropped_findings: [{'file': 'app/views/tutorial/a3.html', 'line': 176, 'reason': 'duplicate'}]`, `llm_calls: 8`, `15.17s`.

## Step 5c (2026-12-10)

### 1. Files Created or Modified
- Modified `backend/app/rules.py` & `backend/app/ranker.py`: added two-tier `hardcoded-secret` regexes (`6+` chars with spaces/symbols for strong keys, `8+` chars without spaces for `password`/`passwd`/`token`), `['KEY']`/`obj.attr` support, UI label suffix filter, `mask_literals`, `jwt-signature-not-verified`, SQL assignment formatting, `render-template-string`, and shared `is_test_path`.
- Modified `backend/app/agent.py`: excluded `low`-severity hints from `_build_seed_message`, added `"category"` (`"secret"` / `"vulnerability"`) to `SYSTEM_PROMPT`, and documented focus rules.
- Modified `backend/app/verifier.py`: imported `is_test_path` to drop non-secret test-file findings (`"test file"`), added `classify_finding_category`, and applied valid `corrected_title` (<=80 chars) and `corrected_severity` from `verify_with_llm`.
- Modified `backend/app/pipeline.py`, `backend/app/db.py`, `backend/app/main.py`: added `SCANNER_VERSION = "2"` + `db.find_cached` version check, post-check `focus` filtering (`"out of focus"`), and `mask_literals` masking on secret evidence in reports.
- Created `backend/tests/test_accuracy.py`; updated `backend/tests/test_hardening.py` and `backend/tests/test_scans_api.py`.

### 2. Code Changes
- `rules.py`: replaced `QUOTED_SECRET_RE`/`UNQUOTED_SECRET_RE` with `STRONG_QUOTED_SECRET_RES`, `WEAK_QUOTED_SECRET_RES`, and `UNQUOTED_SECRET_RES`; added `_is_ui_label_key`, `_is_ignored_secret_match` (also skipping already-masked `****` strings), `mask_literals`, `is_test_path`, `jwt-signature-not-verified`, `render-template-string`, expanded `sql-string-formatting`, and JWT guard on `tls-verification-disabled`.
- `ranker.py`: imported `TEST_DIRS` and `is_test_path as _is_test_path` from `app.rules`.
- `agent.py`: skipped `severity == "low"` hits in `_build_seed_message`; added `category` and focus rules to `SYSTEM_PROMPT`.
- `verifier.py`: added `classify_finding_category`, rejected `is_test_path(path) and category != "secret"`, updated `VERIFIER_SYSTEM_PROMPT`, and applied `corrected_title` / `corrected_severity` in `verify_with_llm`.
- `pipeline.py`, `db.py`, `main.py`: added `SCANNER_VERSION = "2"`, focus filter after `check_finding`, `mask_literals` for secret report evidence, and `COALESCE(report->>'scanner_version', '') = %s` in `find_cached`.

### 3. Design Decisions
- Kept `rules.py` free of local app imports and hosted `is_test_path` there instead of creating a new utility module: avoids circular imports between `ranker.py` and `verifier.py` with zero new files.
- Mutated `finding["title"]`/`finding["severity"]` in `verify_with_llm` while keeping the `(verdict, why)` return tuple instead of changing the signature to a 3-tuple: preserves backwards compatibility with callers and tests.
- Passed `SCANNER_VERSION` as a parameterized SQL argument to `db.find_cached` instead of dropping/truncating DB rows on deploy: automatically invalidates old caches while preserving existing report history URLs.

### 4. Assumptions
- Agent reports may omit `"category"`, so `classify_finding_category` infers `"secret"` from `SECRET_RULE_IDS` or secret-related keywords in `title`/`rule_id`.

### 5. Known Limits or Shortcuts
- `sql-string-formatting` matches SQL strings starting with `SELECT`/`INSERT`/`UPDATE`/`DELETE`; queries built across multiple statements or lowercase concatenation without an SQL verb prefix rely on the LLM agent.

### 6. Commands Run and Results
- Pre-fix `pytest tests/test_accuracy.py -v` -> `11 failed` in `1.25s`.
- Post-fix `pytest -v` -> `105 passed, 1 skipped` in `4.01s`.
- Post-fix timing check -> `a*900*55: 0.0215s`, `x_*450*55: 0.0238s`.
- Live `scripts/run_scan.py https://github.com/we45/Vulnerable-Flask-App all standard` -> `mode: full`, `verified: 7`, `dropped_findings: [{'file': 'tests/e2e_zap.py', 'line': 18, 'reason': 'test file'}]`, `llm_calls: 8`, `agent_tool_calls: 0`, `11.14s`.
- Live `scripts/run_scan.py https://github.com/we45/Vulnerable-Flask-App secrets standard` -> `mode: full`, `verified: 1`, `rejected_by_verifier: 1`, `llm_calls: 3`, `agent_tool_calls: 0`, `5.19s`.

## Step 6b (2026-12-10)

### 1. Files Created or Modified
- Modified `frontend/src/styles.css`: added `:root` design tokens (colours, spacing, radii, shadows, system font stack), `@media (prefers-color-scheme: dark)` dark theme, `@media (prefers-reduced-motion: reduce)`, severity/status badges, timeline, stat tiles, and responsive 360px rules.
- Modified `frontend/index.html`: updated title, meta description, theme-color, and inline SVG data-URI favicon.
- Modified `frontend/src/components/Layout.jsx` & `frontend/src/App.jsx`: sticky header with inline SVG shield logo, active nav states, and `*` 404 route.
- Modified `frontend/src/pages/Home.jsx`, `frontend/src/pages/Scan.jsx`, `frontend/src/pages/History.jsx`: hero "Scan · Verify · Fix" pill, limits pill, example empty-state card, vertical event timeline with pulsing `running` dot, elapsed badge, and loading skeletons.
- Modified `frontend/src/pages/Report.jsx` & `frontend/src/App.test.jsx`: 4 stat tiles (keeping screen-reader summary), client-side severity filter (`All`, `High`, `Medium`, `Low`), coloured left borders, amber `alert-warn` icon, muted limitations card, and severity filter test.

### 2. Code Changes
- `styles.css`: defined light/dark CSS custom properties with >=4.5:1 contrast, button/input focus rings, `.timeline`, `.stats-grid`, `.filter-row`, `.finding-card.border-*`, `.skeleton`, and 680px/reduced-motion media queries.
- `Layout.jsx` & `App.jsx`: added 6-line inline SVG shield icon in the sticky header and `NotFound` fallback route.
- `Home.jsx`, `Scan.jsx`, `History.jsx`: replaced plain loading text with `.skeleton` blocks, turned limits into `.limits-pill`, and rendered scan events as a `.timeline` with `.latest` emphasis.
- `Report.jsx` & `App.test.jsx`: added `severityFilter` state and filter buttons, 4 `.stat-tile` cards + `.sr-only` summary, and unit test verifying `High`/`All` filtering.

### 3. Design Decisions
- Native CSS custom properties + `@media (prefers-color-scheme: dark)` instead of a JS theme toggle or CSS-in-JS: zero extra dependencies and automatic OS theme matching.
- Client-side `severityFilter` state on `Report.jsx` instead of re-fetching: instant filtering on already-loaded findings in under 20 lines.

### 4. Assumptions
- Browser supports CSS custom properties, CSS Grid, and `prefers-color-scheme`.

### 5. Known Limits or Shortcuts
- Visual browser check was not run because Chrome DevTools (`DevToolsActivePort`) was unavailable in this environment; verified via Vitest (`4 passed`) and Vite production build (`npm run build`).

### 6. Commands Run and Results
- `npm test` (in `frontend/`) -> `4 passed (4)` (`App.test.jsx`) in `9.58s`.
- `npm run build` (in `frontend/`) -> `dist/index.html` (`1.01 kB`), `dist/assets/index-BC70GJMv.css` (`15.20 kB`), `dist/assets/index-DnIh2Sc-.js` (`182.38 kB`) built in `1.71s`.

## Step 6 (2026-12-10)

### 1. Files Created or Modified
- Modified `backend/app/verifier.py` (and `backend/tests/test_verifier.py`): raised `MAX_VERIFY_FINDINGS` from `10` to `12`.
- Created `frontend/package.json`, `frontend/package-lock.json`, `frontend/vite.config.js`, `frontend/index.html`, `frontend/.env.example`: Vite + React 18 setup with `react-router-dom` and Vitest/`@testing-library/react`.
- Created `frontend/src/session.js` & `frontend/src/api.js`: browser session UUID helper and centralized `fetch` client for `/api/scans`, `/api/scans/{id}`, `/api/examples`, `/api/limits`.
- Created `frontend/src/components/Layout.jsx`, `frontend/src/App.jsx`, `frontend/src/main.jsx`, `frontend/src/styles.css`: app shell, routing (`/`, `/scan/:id`, `/report/:id`, `/history`), responsive styling down to 360px.
- Created `frontend/src/pages/Home.jsx`, `frontend/src/pages/Scan.jsx`, `frontend/src/pages/Report.jsx`, `frontend/src/pages/History.jsx`: all 4 pages with loading/error/retry states and >5s wake-up notice.
- Created `frontend/src/testSetup.js` & `frontend/src/App.test.jsx`: offline tests for URL validation, Report severity sorting + `rules_only` banner, and 429 reset time display.

### 2. Code Changes
- `backend/app/verifier.py`: updated `MAX_VERIFY_FINDINGS = 12` so up to 12 findings are LLM-verified per scan.
- `frontend/src/session.js`: `getSessionId()` reads/writes `localStorage` under `try/catch` and falls back to a module-level UUID if storage is blocked.
- `frontend/src/api.js`: `request()` attaches `X-Session-Id`, handles non-OK JSON errors (`.status`, `.message`, `.data`), and maps network failures to the wake-up message; exports `createScan`, `getScan`, `getHistory`, `getExamples`, `getLimits`.
- `frontend/src/components/Layout.jsx`: renders header (`Home`, `History`), `<main>`, and footer disclaimer.
- `frontend/src/pages/Home.jsx`: URL form (`https://github.com/` check), Focus/Depth selects, `getLimits` counter, `getExamples` cards, 429 reset-time notice + highlighted examples, >5s wake-up banner, and Retry on network error.
- `frontend/src/pages/Scan.jsx`: polls `getScan` every 2s (stops on `done`/`failed`, unmount, or 6-minute timeout), renders live `events` trace, status badge, elapsed timer, and 404/error handling.
- `frontend/src/pages/Report.jsx`: fetches `getScan` once, sorts findings `high -> medium -> low`, renders evidence/reason/fix blocks as plain text, shows `rules_only` banner + `rule_matches` + `hidden_low_note`, `not_checked` count, `limitations`, and `Copy link` button (never renders `debug`).
- `frontend/src/pages/History.jsx`: loads `getHistory`, links `done` items to `/report/:id` and active items to `/scan/:id`, and displays browser-tied history note.

### 3. Design Decisions
- Plain CSS (`styles.css`) + React hooks instead of Tailwind/Redux/TypeScript: keeps the frontend dependency footprint minimal and easy to read.
- Single `api.js` module instead of per-page `fetch` calls: guarantees `X-Session-Id` header injection and consistent error/network-failure handling everywhere.

### 4. Assumptions
- `VITE_API_URL` points to the running FastAPI backend (default `http://localhost:8000`).
- `ALLOWED_ORIGINS` on the backend includes the frontend dev/deploy origin.

### 5. Known Limits or Shortcuts
- Visual browser verification could not run in this environment because Chrome DevTools (`DevToolsActivePort`) was not active; verified via Vitest + React Testing Library (`3 passed`) and Vite production build (`npm run build`).

### 6. Commands Run and Results
- `backend\.venv\Scripts\python.exe -m pytest -v` (after `MAX_VERIFY_FINDINGS=12`) -> `93 passed, 1 skipped` in `4.11s`.
- `npm install` (in `frontend/`) -> `added 174 packages, and audited 175 packages in 26s`.
- `npm test` (in `frontend/`) -> `3 passed (3)` (`App.test.jsx`) in `4.19s`.
- `npm run build` (in `frontend/`) -> `dist/index.html` (`0.42 kB`), `dist/assets/index-DHqx8qF4.css` (`5.15 kB`), `dist/assets/index-DS0NiWzk.js` (`179.13 kB`) built in `872ms`.

## Step 5b (2026-12-10)

### 1. Files Created or Modified
- Modified `backend/app/rules.py`: removed lazy `[A-Za-z0-9_]*?` prefix from `QUOTED_SECRET_RE` and `UNQUOTED_SECRET_RE` (reducing worst-case scan time from `3.688s` to `0.031s`).
- Modified `backend/app/agent.py`: added `neutralize_tags`, masked `read_file` output, excluded `SECRET_RULE_IDS` for `focus="security"`, and caught `(ValueError, TypeError)` on tool args.
- Modified `backend/app/verifier.py`: coerced digit-string `line` to `int`, required `>= 8`-char normalized evidence, masked `title`/`reason`/`fix`, and applied `neutralize_tags` in `verify_with_llm`.
- Modified `backend/app/db.py`: made `find_cached` case-insensitive on `owner`/`repo` and excluded reports with `message` or `timed_out=True`; added 3x retry with 2s sleep in `init_db`.
- Modified `backend/app/main.py` & `.env.example`: added `HEAD /health`, gated `/api/repo-check` & `/api/scan-preview` with `ENABLE_DEBUG_ENDPOINTS=1`, moved `CORSMiddleware` outermost for `413`, and hardened `_run_scan_background`.
- Modified `backend/app/llm.py`: shared module-level `_shared_client`.
- Created `backend/tests/test_hardening.py`; updated `backend/tests/test_main.py` and `backend/tests/test_scans_api.py`.

### 2. Code Changes
- `rules.py`: anchored `QUOTED_SECRET_RE` and `UNQUOTED_SECRET_RE` at the secret keyword instead of `[A-Za-z0-9_]*?`.
- `agent.py`: added `neutralize_tags`, masked `read_file`, added `focus="security"` filter, wrapped tool calls in `try/except (ValueError, TypeError)`.
- `verifier.py`: coerced numeric string `line`, enforced `len(evidence_norm) >= 8`, applied `mask_secrets` to `title`/`reason`/`fix`, applied `neutralize_tags` in `verify_with_llm`.
- `db.py`: updated `find_cached` SQL and added `OperationalError` retry loop in `init_db`.
- `main.py` & `llm.py`: gated debug endpoints, added `HEAD /health`, reordered `CORSMiddleware` after `limit_request_body`, wrapped `set_status` and `append_event` in `_run_scan_background`, and shared `_shared_client`.

### 3. Design Decisions
- Shared one module-level `httpx.Client` in `llm.py` instead of creating/closing per scan: reuses TLS connections across scans without socket leaks while still accepting `transport` in tests.
- Reordered `CORSMiddleware` after `limit_request_body` instead of manually injecting CORS headers into `413` responses: keeps CORS origin matching in one place.

### 4. Assumptions
- `httpx.Client` is safe for sequential/pooled reuse across scan threads.

### 5. Known Limits or Shortcuts
- In the live `NodeGoat` scan, `config/env/development.js:6` (`zapApiKey`) was the 11th/12th candidate and fell into `not_checked: 1` due to the 10-item verifier cap.

### 6. Commands Run and Results
- Part A pre-fix regex timing: `a*900*55` = `1.672s`, `x_*450*55` = `1.953s`; post-fix = `0.0160s` and `0.0150s`.
- Part A pre-fix `pytest tests/test_hardening.py -v` -> 9 failed.
- Part C `pytest -v` -> `93 passed, 1 skipped` in `4.06s`.
- Part D `HEAD /health` -> `200`, `/api/scan-preview` (default) -> `404`, live `NodeGoat` -> `9` verified (`cookieSecret` present), `1` dropped (`db-reset.js:19` `commented line`), `16.72s`.

## Step 5 (2026-12-10)

### 1. Files Created or Modified
- Modified `backend/app/verifier.py` & `backend/tests/test_verifier.py`: rejected comment-only lines in `check_finding` with `"commented line"` while preserving inline trailing comments.
- Modified `backend/requirements.txt` & `.env.example`: added `psycopg[binary]` and rate-limit/proxy env placeholders.
- Created `backend/app/db.py`: Postgres schema (`scans`, `findings`, `rate_limits`, indexes) and parameterized CRUD/cache/limit helpers.
- Modified `backend/app/main.py`: added lifespan (`init_db`, `mark_stale_scans_failed`), 2 KB body limit (`413`), CORS header allowlist, background scan runner (`Semaphore(2)`, 240s timeout), and `/api/scans`, `/api/scans/{id}`, `/api/examples`, `/api/limits`.
- Created `backend/scripts/seed_examples.py`: CLI script to seed `is_example=true` full-mode reports.
- Created `backend/tests/test_db.py` & `backend/tests/test_scans_api.py`: offline unit tests for DB error handling, scan API, cache, rate limits, `X-Forwarded-For`, and background concurrency.

### 2. Code Changes
- `verifier.py`: added `lines[line - 1].lstrip().startswith(("#", "//"))` check in `check_finding` returning `(False, "commented line")`.
- `db.py`: added `init_db`, `create_scan`, `set_status`, `append_event` (200-event cap), `save_report`, `fail_scan`, `get_scan` (omits `session_id`), `list_scans_for_session`, `list_examples`, `find_cached`, `copy_cached_scan`, `delete_examples_for_repo`, `count_fresh_scans_today`, `bump_ip_count`, `get_ip_count`, `mark_stale_scans_failed`.
- `main.py`: added `limit_request_body` middleware (`413`), `CreateScanRequest` (`extra="forbid"`), `_require_session_id`, `_get_client_ip`, `_has_valid_eval_key`, `_run_scan_background`, and the 5 new scan/example/limits endpoints.

### 3. Design Decisions
- One connection per DB call (`psycopg.connect(..., connect_timeout=10)`) instead of a connection pool: avoids pool lifecycle/thread-safety complexity while `Semaphore(2)` bounds concurrent scans.
- In-process `threading.Thread` + `threading.Semaphore(2)` instead of Celery/Redis: zero extra infrastructure for a single-instance deployment, with `mark_stale_scans_failed()` handling restarts cleanly.

### 4. Assumptions
- `DATABASE_URL` points to a reachable PostgreSQL instance when running the server or `seed_examples.py`.
- `TRUSTED_PROXY_HOPS` defaults to `1` (single reverse proxy appending the real client IP on the right of `X-Forwarded-For`).

### 5. Known Limits or Shortcuts
- Postgres roundtrip test in `test_db.py` is skipped unless `DATABASE_URL_TEST` is set.
- `GET /api/examples` returned `[]` during live proof because `scripts/seed_examples.py` has not been run yet.

### 6. Commands Run and Results
- Part A pre-fix `pytest tests/test_verifier.py -k test_check_finding_rejects_comment_only_lines -v` -> 1 failed (`(True, 'ok')`).
- Part E `pytest -v` -> `83 passed, 1 skipped` (`DATABASE_URL_TEST` not set).
- Part F live `uvicorn` + `Invoke-RestMethod` on `OWASP/NodeGoat`: `POST` -> `queued`, polled `done` in `52.39s` (`10` verified, `1` rejected_by_checks), 2nd `POST` -> `cached: true`, history -> 2 rows, `$env:MAX_SCANS_PER_IP_PER_DAY="1"` -> `429`, `findings` table -> `20` rows.

## Step 4d (2026-12-09)

### 1. Files Created or Modified
- Modified `backend/app/verifier.py`: updated `check_finding` to compare `"****"` evidence against `mask_secrets` of the `+-2` line window and store `mask_secrets(evidence)`.
- Modified `backend/app/agent.py`: added instruction in `SYSTEM_PROMPT` to copy masked secret values (`****(30 chars)`) as shown.
- Modified `backend/tests/test_verifier.py` & `backend/tests/test_pipeline.py`: added regression tests for masked secret evidence, wrong key name rejection, non-secret `****` rejection, unmasked raw matching, and verifying raw secrets never appear in serialized reports.

### 2. Code Changes
- `verifier.py` (`check_finding`): branched window normalization on `"****" in evidence_norm` to apply `mask_secrets(l)` before whitespace normalization, and normalized `finding["evidence"] = mask_secrets(str(finding["evidence"]))`.
- `agent.py` (`SYSTEM_PROMPT`): added `"Secret values are shown masked like ****(30 chars). Copy the line exactly as shown, masked value included."`.

### 3. Design Decisions
- Compared `"****"` evidence against `mask_secrets(window_line)` in `check_finding` rather than stripping secret values before comparison; rejected stripping because key-name mismatches (e.g. `otherKey` vs `cookieSecret`) and non-secret lines with fake `"****"` must still be rejected.

### 4. Assumptions
- Masked secret evidence produced by the agent uses the same `"****"` marker generated by `rules.mask_secrets`.

### 5. Known Limits or Shortcuts
- In the live `NodeGoat` scan, `artifacts/db-reset.js:19` (a commented-out password) was still confirmed by the verifier LLM despite the comment warning.

### 6. Commands Run and Results
- Part A pre-fix `pytest tests/test_verifier.py -k test_check_finding_accepts_masked_evidence_for_secret -v` -> 1 failed (`evidence mismatch`).
- Part C post-fix `pytest -v` -> `77 passed in 3.80s`.
- Part D live `scripts/run_scan.py https://github.com/OWASP/NodeGoat all quick` -> `Mode: full`, `LLM calls: 11`, `Agent tool calls: 0`, `Elapsed: 14.67s`, `Counts: {'candidates': 12, 'rejected_by_checks': 0, 'rejected_by_verifier': 0, 'verified': 10, 'not_checked': 2}`, `cookieSecret` and `zapApiKey` verified with masked evidence.

## Step 4c (2026-12-09)

### 1. Files Created or Modified
- Modified `backend/app/agent.py`: grouped seed hits by `(file, rule_id)` with `MAX_GROUPS_PER_RULE = 3`, skipped non-secret comment hits, marked secret comment hits `(in a comment)`, updated report cap to 10 (one per `(file, rule)`), tracked `tool_calls` in `on_event` and `stats_out`.
- Modified `backend/app/verifier.py`: added `"Reject seed, demo and sample data."` to `VERIFIER_SYSTEM_PROMPT`, added comment-line warning in `verify_with_llm`, and standardized `check_finding` drop reasons (`file missing`, `line out of range`, `evidence mismatch`, `bad severity`).
- Modified `backend/app/pipeline.py` & `backend/scripts/run_scan.py`: recorded `dropped_findings` (including `"duplicate"`) and `agent_tool_calls` in the report and CLI summary.
- Modified `backend/tests/test_agent.py`, `backend/tests/test_verifier.py`, `backend/tests/test_pipeline.py`: added regression tests for seed grouping, per-rule cap, comment handling, `agent_tool_calls` (`0` and `2`), and `dropped_findings` reasons.

### 2. Code Changes
- `agent.py`: `_build_seed_message` now filters out non-secret `in_comment` hits, groups by `(file, rule_id)`, sorts by `(severity, file, first_line)`, caps at `3` groups per `rule_id` and `15` total, and appends `also at lines: ...` for extra hits; `run_agent` tracks `tool_calls` in tool events and `stats_out`.
- `verifier.py`: `verify_with_llm` checks if the cited line in `snapshot` starts with `#` or `//` and prepends the comment warning; `check_finding` returns concise short drop reasons.
- `pipeline.py`: collects `agent_stats["tool_calls"]` and `dropped_findings` from `check_finding` and `deduplicate_findings`.

### 3. Design Decisions
- Used `stats_out: dict[str, int] | None` in `run_agent` instead of changing its return value from `list` to a tuple so existing callers/tests stay untouched; rejected changing the return type as unnecessarily disruptive.
- Capped `MAX_GROUPS_PER_RULE` at `3` in `_build_seed_message` rather than allowing unlimited groups per rule so one noisy rule cannot crowd out other vulnerability classes.

### 4. Assumptions
- Hits passed to `_build_seed_message` include `in_comment` (set by `rules.scan_text`).

### 5. Known Limits or Shortcuts
- Because secret values in the seed context are masked (`****(N chars)`), the agent copies the masked string as `evidence`, which causes `check_finding` to drop those secret findings with `evidence mismatch` against the unmasked snapshot (`config/env/all.js:8` and `config/env/development.js:6` in `NodeGoat`).

### 6. Commands Run and Results
- Part A pre-fix `pytest -k "..."` -> 3 failed (seed grouping, verifier comment warning, `agent_tool_calls`/`dropped_findings`).
- Part C post-fix `pytest -v` -> `75 passed in 3.50s`.
- Part D live `scripts/run_scan.py https://github.com/OWASP/NodeGoat all quick` -> `Mode: full`, `LLM calls: 9`, `Agent tool calls: 0`, `Elapsed: 29.11s`, `Counts: {'candidates': 10, 'rejected_by_checks': 2, 'rejected_by_verifier': 0, 'verified': 8, 'not_checked': 0}`.

## Step 4b (2026-12-09)

### 1. Files Created or Modified
- Modified `.gitignore`: added `scripts/_*.py` so local scratch scripts are never tracked.
- Modified `.env.example`: updated `GROQ_MODEL=openai/gpt-oss-120b` and added `GROQ_FALLBACK_MODEL=openai/gpt-oss-20b`.
- Modified `backend/app/llm.py`: added `load_dotenv(override=True)`, removed hardcoded model defaults (requiring `GROQ_MODEL`/`GEMINI_MODEL`), added `gpt-oss` reasoning handling (`reasoning_effort: "low"` + `800`-token floor + `400` retry), empty-reply failure, full fallback chain (`GROQ_MODEL` -> `GROQ_FALLBACK_MODEL` -> `GEMINI_MODEL`), per-link masked error messages, and `last_trace`/`last_error`.
- Modified `backend/scripts/llm_smoke.py`: prints provider, `repr(model)`, request path, reply + length, or clean category lines per failed link with non-zero exit on error/empty reply.
- Modified `backend/app/agent.py`: uses `max_tokens=1500`, asks for <= 8 concise findings, accepts `{"findings": [...]}` reports even if `"action"` is omitted, and records masked 300-char `debug` samples on parse failure.
- Modified `backend/app/verifier.py`: uses `max_tokens=800`, distinguishes `LLM error:` vs parse errors, and records masked 300-char `debug` samples.
- Modified `backend/app/rules.py`: added `"in_comment"` boolean to hit dicts.
- Modified `backend/app/pipeline.py` & `backend/scripts/run_scan.py`: stage-aware failure messages naming all failed links, `rules_only` filtering (`low` excluded with `hidden_low_note`, `" (in a comment)"` title suffix, 15-hit cap), fallback on agent JSON parse failure, and `debug` field output.
- Modified `backend/tests/test_llm.py` & `backend/tests/test_pipeline.py`: added offline tests for all fallback paths, reasoning-model `max_tokens`/`400` retry, missing model config, key masking, `rules_only` filtering, and `debug` parse samples.

### 2. Code Changes
- `llm.py`: replaced static `DEFAULT_GROQ_MODEL`/`DEFAULT_GEMINI_MODEL` with `_build_chain()` checking env vars; updated `_send_once` with `is_gpt_oss` floor/effort/400-retry, empty-reply check, `_extract_provider_message` (trimmed 150 chars + secret scrubbing), and `last_trace`; updated `complete` to iterate the entire chain and join all link reasons on total failure.
- `agent.py` & `verifier.py`: raised `max_tokens` to `1500` and `800`, added `debug_log` parameter, and tightened `agent.py` system prompt to <= 8 concise findings so `gpt-oss-120b` does not truncate mid-JSON.
- `pipeline.py`: added `_format_rule_matches` (excludes `low`, counts hidden low hits, suffixes comment hits, caps at 15) and stage-specific error messages (`Stage 'agent' failed:` / `Stage 'verifier' failed:`).

### 3. Design Decisions
- Kept `agent.py` at `max_tokens=1500` and capped reported findings at 8 concise items rather than raising `max_tokens` indefinitely, preventing truncation on `gpt-oss-120b` while staying within free-tier TPM limits.
- Treated missing `GROQ_MODEL` / `GEMINI_MODEL` as `LLMNotConfigured` instead of hardcoding model strings in code, avoiding stale 404s when provider catalogs change.
- Accepted `{"findings": [...]}` without `"action": "report"` in `agent.py` because reasoning models occasionally omit the wrapper key when returning final findings.

### 4. Assumptions
- `backend/.env` sets `GROQ_MODEL` (and `GROQ_FALLBACK_MODEL` / `GEMINI_MODEL` as desired) and is loaded with `override=True`.
- Groq's `gpt-oss` models support `"reasoning_effort": "low"` (with automatic retry without it if a 400 occurs).

### 5. Known Limits or Shortcuts
- Capping agent reports at 8 findings caused `OWASP/NodeGoat`'s `open-redirect` (`app/routes/index.js`) and `cookieSecret` (`config/env/all.js`) to be omitted in `full` mode because 8 `high` items filled the report first.
- `GEMINI_MODEL` in `.env.example` is a placeholder (`gemini-2.5-flash`) that may return 404 depending on key eligibility.

### 6. Commands Run and Results
- `scripts/llm_smoke.py` (Part A, pre-fix) -> `Provider: groq`, empty `Reply:` due to `max_tokens=20` on reasoning model.
- `pytest -v` (post-fix) -> `70 passed in 3.57s`.
- `scripts/llm_smoke.py` (Part E, live) -> `Provider: groq`, `Model: 'openai/gpt-oss-120b'`, `Request path: /openai/v1/chat/completions`, `Reply (2 chars): ok`.
- `scripts/run_scan.py https://github.com/OWASP/NodeGoat all quick` (Part E, live #2) -> `Mode: full`, `LLM calls: 8`, `Elapsed: 25.11s`, `Counts: {'candidates': 8, 'rejected_by_checks': 1, 'rejected_by_verifier': 1, 'verified': 6, 'not_checked': 0}`.

## Step 4 (2026-12-09)

### 1. Files Created or Modified
- Modified `.gitignore`: added `.coverage` and `htmlcov/`.
- Modified `.env.example`: added `LLM_PROVIDER`, `GROQ_MODEL`, `GEMINI_MODEL`, and `MAX_LLM_CALLS_PER_SCAN`.
- Modified `backend/app/rules.py`: added `MAX_MINIFIED_FILE_BYTES = 50 * 1024` so minified skip only triggers when avg line length > 300 AND file > 50 KB; allowed optional quote before `:` in `QUOTED_SECRET_RE` for JSON keys.
- Modified `backend/app/ranker.py`: avoided raising `GitHubError` when `scanned == 0` and `failed == 0` (all files unreadable).
- Created `backend/app/llm.py`: `LLMClient`, `parse_json_reply`, `LLMError`, `LLMNotConfigured`, `LLMRateLimitError`, `LLMBudgetExceeded`.
- Created `backend/scripts/llm_smoke.py`: minimal smoke script for `LLMClient`.
- Created `backend/app/agent.py`: `list_files`, `read_file`, `search_code`, `_build_seed_message`, and `run_agent`.
- Created `backend/app/verifier.py`: `check_finding`, `deduplicate_findings`, and `verify_with_llm`.
- Created `backend/app/pipeline.py`: `run_scan` orchestrating fetch, rules, ranking, agent, checks, verifier, and `rules_only` fallback.
- Created `backend/scripts/run_scan.py`: CLI runner for `run_scan`.
- Created `backend/tests/test_llm.py`, `backend/tests/test_agent.py`, `backend/tests/test_verifier.py`, `backend/tests/test_pipeline.py`; updated `backend/tests/test_rules.py` and `backend/tests/test_ranker.py`.

### 2. Code Changes
- `rules.py` & `ranker.py`: tightened minified skip to `> 50 KB` + `avg > 300`; allowed JSON `"api_key": "..."` in `QUOTED_SECRET_RE`; returned empty hits cleanly when all files are unreadable (`failed == 0`).
- `llm.py`: implemented `LLMClient.complete` with Groq OpenAI-compatible chat completions and Gemini `generateContent` REST endpoints, `Retry-After` / exponential backoff (`1s, 2s, 4s`, max `20s` total wait), single fallback attempt to the other provider, `MAX_LLM_CALLS_PER_SCAN` budget tracking (`calls_used`, `calls_left`), and `parse_json_reply`.
- `agent.py`: implemented snapshot-only tools (`list_files`, `read_file` capped at 6000 chars, literal `search_code` with `mask_secrets`), seed builder (`MAX_SEED_HITS = 15`, `+-5` line context in `<file_content>` tags, `SECRET_RULE_IDS` filter when `focus="secrets"`), and `run_agent` loop (`max_steps=12`, `RESERVE_CALLS=10`, 2-bad-JSON exit, last 6 history messages, `on_event` trace).
- `verifier.py`: implemented `check_finding` (file, line bounds, severity, string fields, truncation, `+-2` line whitespace-normalized evidence check), `deduplicate_findings`, and `verify_with_llm` (`+-4` line masked window, temperature `0.0`, parse/LLM errors rejected).
- `pipeline.py` & `scripts/run_scan.py`: implemented `run_scan` returning the full report dict with `mode` (`full`/`rules_only`), `counts`, `llm_calls`, `rule_matches`, `limitations`, `note`, and `message`, plus CLI runner.

### 3. Design Decisions
- Used plain `httpx` in `llm.py` instead of `groq` or `google-genai` SDKs to keep dependencies minimal and retry/fallback behaviour transparent.
- Chose `openai/gpt-oss-120b` (Groq) and `gemini-2.5-flash` (Gemini) initially in `.env.example`, overridable via `GROQ_MODEL` and `GEMINI_MODEL`.
- Passed Gemini API key in `x-goog-api-key` header instead of `?key=` URL query parameter so keys never appear in URLs or logs.
- Verified findings sequentially rather than in parallel to stay within free-tier RPM limits.

### 4. Assumptions
- Model names configured in `.env` (`GROQ_MODEL`, `GEMINI_MODEL`) are valid for the user's API keys.
- `run_scan` is called with `focus` in `{"all", "security", "secrets"}` and `depth` in `{"quick", "standard"}`.

### 5. Known Limits or Shortcuts
- During the live `OWASP/NodeGoat` CLI run, the configured LLM returned `Gemini returned HTTP 404.` (causing graceful `rules_only` fallback); `GEMINI_MODEL` in `.env` may need adjustment for the active AI Studio key.
- `run_scan` is currently invoked via CLI (`scripts/run_scan.py`); wiring it to a FastAPI endpoint is left for a later step.

### 6. Commands Run and Results
- Regex proof timing: `exec*2000` = `0.015s`, `execute*2000` = `0.0s`, `parens*1000` = `0.0s`.
- `.\.venv\Scripts\python.exe -m pytest -v` (in `backend`) -> `65 passed in 3.56s`.
- `.\.venv\Scripts\python.exe scripts\run_scan.py https://github.com/OWASP/NodeGoat all quick` -> `Mode: rules_only`, `LLM calls: 1`, `Elapsed: 7.05s`, `Message: Gemini returned HTTP 404.`, 18 rule matches printed.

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
