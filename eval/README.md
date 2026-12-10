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

Across 3 runs (`scanner_version: "3"`): **9** planted bugs, **8** found (**88.9%** recall), **8** verified findings (**8** correct, **100.0%** precision), **0** false alarms, and **0** decoy hits.

### Planted Bugs

| ID | Type | File | Found |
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

### Runs

| Run File | Elapsed (s) | LLM Calls | Found | False Alarms |
| --- | --- | --- | --- | --- |
| `eval/results/20261210T110541Z.json` | not saved in JSON | 9 | 8 | 0 |
| `eval/results/20261210T110634Z.json` | not saved in JSON | 9 | 8 | 0 |
| `eval/results/20261210T110705Z.json` | not saved in JSON | 9 | 8 | 0 |

### Miss Analysis
- **BUG-09 (`path-traversal` in `app/routes.py` line 56 with Flask `send_file`)**: in `backend/app/rules.py`, the `path-from-request` rule only looks for `readFile`, `readFileSync`, `sendFile`, and `open`, so Flask's `send_file` is not matched.

### Caveats
- The demo repo is small (9 bugs), so this is not a general accuracy number.
- The three runs are not independent samples, because the rules are deterministic and the AI only confirms them.
- The rules were tuned earlier on other repos (`NodeGoat`, `Vulnerable-Flask-App`, `vulpy`) before this repo was written. The scanner was not changed after the ground truth was committed.

Misses are reported as misses; the scanner was not tuned to this repo.
