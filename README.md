# Repo Doctor

Web app where you paste a public GitHub repository URL and get an AI-verified security report.

## Links
- Live demo: https://repo-doc-one.vercel.app/
- Demo video: https://drive.google.com/file/d/1Uy-MBYfN9GpgIwVIYukXjS8wrGt4_NjQ/view?usp=drive_link
- Repository: https://github.com/dakshdagwar1234/Repo_doc
- Held-out eval repo: https://github.com/dakshdagwar1234/repo-doctor-eval-demo

## The Problem
AI code reviewers often invent bugs, hallucinate line numbers, or flag safe helper code. Repo Doctor only reports findings that pass deterministic code checks (file exists, line in range, exact evidence present, non-test/non-comment filters) and a second, isolated AI verification call.

## Screenshots
![Report](docs/screenshots/report.png)

![Home](docs/screenshots/home.png)

## How It Works
1. Paste a public GitHub repo URL and pick focus (`all`, `security`, `secrets`) and depth (`quick`, `standard`).
2. Backend checks Postgres (`scans`) for a cached `full` report matching the repo, latest commit SHA, focus, depth, and `SCANNER_VERSION`.
3. Fetches the tree and downloads up to 400 non-binary files under 100 KB into a 20 MB in-memory snapshot.
4. Scans files with regex rules (`backend/app/rules.py`) and masks secret values before anything is sent to an LLM.
5. Ranks files by rule hits and path risk, picking the top 10 (`quick`) or 20 (`standard`).
6. Runs a hand-written AI agent seeded with grouped rule hits (or the top 3 ranked files when there are 0 hits).
7. Validates each candidate with code checks (`check_finding`), deduplicates across files, and verifies up to 12 findings one by one with a second AI prompt.
8. Saves the verified report to Postgres and renders severity badges, masked evidence, reasons, and suggested fixes.

```mermaid
flowchart LR
  UI["React Frontend (Vercel)"] --> API["FastAPI Backend (Render)"]
  API --> DB["Neon Postgres"]
  API --> GH["GitHub API / Raw"]
  API --> LLM["Groq API"]
```

## Why I Wrote the Agent Loop by Hand
No LangChain, no agent framework, and no MCP server. Keeping the agent loop, read-only snapshot tools, budget reserve, and prompt-injection guards in plain Python (`backend/app/agent.py`, `backend/app/llm.py`) means every line is easy to inspect and explain.

## Tech Stack
| Layer | Stack |
| --- | --- |
| Frontend | React 18, Vite 5, react-router-dom, plain CSS, Vitest |
| Backend | Python 3.10, FastAPI, Uvicorn, HTTPX, Pydantic, pytest |
| Database | PostgreSQL (`psycopg` v3, plain parameterized SQL) |
| AI / External | Groq REST API (`openai/gpt-oss-120b` / `openai/gpt-oss-20b`), GitHub REST API |

## Results
Measured on a held-out 9-file demo repo ([eval/vulnerable-demo](eval/vulnerable-demo), `repo-doctor-eval-demo`) across 3 consecutive live runs (`scanner_version: "3"`, [eval/results/](eval/results/)):
- **Planted bugs**: 9 (plus 3 safe decoys) | **Found**: 8 of 9 in all 3 runs (`88.9%` recall)
- **Verified findings**: 8 of 8 correct in all 3 runs (`100.0%` precision, `0` false alarms, `0` decoy hits)
- **LLM calls / Time**: `9` LLM calls per run; `8.52s` to `12.11s` (`12.11s`, `9.64s`, `8.52s`)

| Bug ID | Type | File | Found |
| --- | --- | --- | --- |
| BUG-01 | hardcoded-secret-key | `app/config.py` | yes |
| BUG-02 | hardcoded-db-password | `app/config.py` | yes |
| BUG-03 | sql-injection | `app/routes.py` | yes |
| BUG-04 | command-injection | `app/routes.py` | yes |
| BUG-05 | unsafe-deserialization | `app/routes.py` | yes |
| BUG-06 | weak-password-hash | `app/auth.py` | yes |
| BUG-07 | open-redirect | `app/routes.py` | yes |
| BUG-08 | eval-user-input | `static/app.js` | yes |
| BUG-09 | path-traversal | `app/routes.py` | no |

Why `BUG-09` was missed: in [backend/app/rules.py](backend/app/rules.py), `path-from-request` matches `readFile`, `readFileSync`, `sendFile`, and `open`, not Flask's snake_case `send_file`, so line 56 produced no rule hit and the AI did not pick it up.

Caveats:
- The held-out demo repo is small (9 files, 4 reviewed by AI).
- The scanner rules were tuned earlier against other repos (`OWASP/NodeGoat`, `we45/Vulnerable-Flask-App`, and `vulpy` were used for tuning, not evaluation).
- Three repeated runs on the same repo are not independent trials.

## Limitations
- The agent is mostly driven by rule-hit seeds and rarely uses its `list_files`/`read_file`/`search_code` tools (`agent_tool_calls: 0` in all 3 eval runs).
- AI only reviews the riskiest files (`10` in `quick`, `20` in `standard`).
- At most `12` candidate findings are LLM-verified per scan.
- Cannot find business-logic bugs or multi-file authorization flaws.
- Scans the default branch of public GitHub repositories only.
- Gemini fallback is unverified and disabled unless `GEMINI_VERIFIED=1` is set.
- Free Groq quota is small, so scans fall back to `rules_only` on LLM failures and the Home page serves pre-seeded example reports.
- Scan history is tied to a browser session UUID (`localStorage`), not user accounts.

## Run Locally (PowerShell)
Copy [.env.example](.env.example) to `backend/.env` and [frontend/.env.example](frontend/.env.example) to `frontend/.env`. Backend uses `DATABASE_URL`, `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_FALLBACK_MODEL`, `GROQ_FALLBACK_MODEL_2`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `GEMINI_VERIFIED`, `GITHUB_TOKEN`, `ALLOWED_ORIGINS`, `LLM_PROVIDER`, `MAX_LLM_CALLS_PER_SCAN`, `MAX_SCANS_PER_IP_PER_DAY`, `MAX_SCANS_PER_DAY`, `TRUSTED_PROXY_HOPS`, `EVAL_KEY`, and `ENABLE_DEBUG_ENDPOINTS`. Frontend uses `VITE_API_URL`.

```powershell
# Backend
Set-Location backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload

# Frontend (in another terminal)
Set-Location frontend
npm install
npm run dev

# Tests, example seeding, and held-out eval
Set-Location backend; .\.venv\Scripts\python.exe -m pytest -v
Set-Location frontend; npm test; npm run build
.\backend\.venv\Scripts\python.exe backend\scripts\seed_examples.py https://github.com/OWASP/NodeGoat
.\backend\.venv\Scripts\python.exe eval\score.py https://github.com/dakshdagwar1234/repo-doctor-eval-demo
```

## Deploy
- **Render**: FastAPI web service (`backend` root, `uvicorn app.main:app --host 0.0.0.0 --port $PORT`) using `DATABASE_URL`, `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_FALLBACK_MODEL`, `GITHUB_TOKEN`, `ALLOWED_ORIGINS`, `TRUSTED_PROXY_HOPS`, `MAX_SCANS_PER_IP_PER_DAY`, and `MAX_SCANS_PER_DAY`.
- **Vercel**: Static React + Vite site (`frontend` root with [frontend/vercel.json](frontend/vercel.json) SPA rewrites and `VITE_API_URL`).
- **Neon**: Serverless PostgreSQL for `DATABASE_URL`; `init_db()` creates `scans`, `findings`, and `rate_limits` on startup.
- **UptimeRobot**: Pings `GET /health` (or `HEAD /health`) periodically so Render's free instance stays warm.

## How I Built It
I planned the system design with Claude and built it step by step using Google Antigravity. Each step has its own automated tests, a change log entry in [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md), and separate git commits.
