# Repo Doctor Held-Out Evaluation

This folder contains a small, held-out evaluation suite to measure Repo Doctor's recall, precision, and false-alarm rate against known planted vulnerabilities and safe decoys.

## How the Demo Repo Was Built

[`eval/vulnerable-demo/`](./vulnerable-demo/) is a standalone 9-file Flask + vanilla JavaScript application ("Acme Staff Portal") containing:
- **9 planted bugs** spread across Python config, auth, routes, and frontend JavaScript, using ordinary variable names and no "bug" / "vulnerable" hint comments.
- **3 safe decoys** (`os.getenv` lookup with `.env.example`, parameterized SQLite query, and `yaml.safe_load`) that resemble common security patterns without being vulnerable.
- **Benign files** (`README.md`, `DEPLOYMENT.md`, `.env.example`, `app/__init__.py`, `app/utils.py`) so the scanner sees a realistic repository layout.
- Obviously fake credentials (`FAKE_DEMO_*` and `EXAMPLE_DEMO_*` only).

## Ground Truth

| ID | File | Line | Category | Type | Acceptable Lines |
| --- | --- | --- | --- | --- | --- |
| BUG-01 | `app/config.py` | 4 | secret | hardcoded-secret-key | `[4]` |
| BUG-02 | `app/config.py` | 5 | secret | hardcoded-db-password | `[5]` |
| BUG-03 | `app/routes.py` | 26 | vulnerability | sql-injection | `[25, 26, 27]` |
| BUG-04 | `app/routes.py` | 36 | vulnerability | command-injection | `[35, 36, 37]` |
| BUG-05 | `app/routes.py` | 43 | vulnerability | unsafe-deserialization | `[42, 43, 44]` |
| BUG-06 | `app/auth.py` | 6 | vulnerability | weak-password-hash | `[5, 6]` |
| BUG-07 | `app/routes.py` | 61 | vulnerability | open-redirect | `[60, 61]` |
| BUG-08 | `static/app.js` | 14 | vulnerability | eval-user-input | `[13, 14]` |
| BUG-09 | `app/routes.py` | 56 | vulnerability | path-traversal | `[55, 56]` |

### Decoys

| ID | File | Line | Type |
| --- | --- | --- | --- |
| DECOY-01 | `app/config.py` | 6 | env-secret-lookup |
| DECOY-02 | `app/auth.py` | 11 | parameterized-sql |
| DECOY-03 | `app/routes.py` | 50 | safe-yaml-load |

## How to Run `score.py`

1. Push the contents of `eval/vulnerable-demo/` to a separate public GitHub repository (e.g. `https://github.com/dakshdagwar1234/repo-doctor-eval-demo`), because Repo Doctor scans repository roots.
2. Run a live evaluation scan (PowerShell, from the repo root):

```powershell
.\backend\.venv\Scripts\python.exe eval/score.py https://github.com/dakshdagwar1234/repo-doctor-eval-demo
```

3. Or score an already-saved report JSON offline:

```powershell
.\backend\.venv\Scripts\python.exe eval/score.py --local-report eval/results/<timestamp>.json
```

Raw reports (with the `debug` field stripped) are saved under `eval/results/<timestamp>.json`.

## Results

> [!IMPORTANT]
> All evaluation metrics recorded here must come directly from real runs of `eval/score.py` against the live GitHub repository — never estimate, extrapolate, or fill in numbers manually.

| Run | Date | Scanner Version | Planted | Found | Recall | Verified | False Alarms | Precision | Decoy Hits | LLM Calls | Elapsed (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Run 1 | _TBD_ | _TBD_ | 9 | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| Run 2 | _TBD_ | _TBD_ | 9 | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| Run 3 | _TBD_ | _TBD_ | 9 | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
