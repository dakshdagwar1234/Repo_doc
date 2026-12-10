import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
EVAL_DIR = Path(__file__).resolve().parent
DEFAULT_GROUND_TRUTH = EVAL_DIR / "ground_truth.json"
RESULTS_DIR = EVAL_DIR / "results"


def load_ground_truth(path: Path = DEFAULT_GROUND_TRUTH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def score_report(report: dict, ground_truth: dict) -> dict:
    bugs = ground_truth.get("bugs", [])
    decoys = ground_truth.get("decoys", [])
    findings = report.get("findings") or []

    matched_bugs: dict[str, dict] = {}
    false_alarms: list[dict] = []
    decoy_hits: list[dict] = []

    for finding in findings:
        f_file = str(finding.get("file", ""))
        f_line = finding.get("line")

        matched_bug = None
        for bug in bugs:
            if bug["id"] in matched_bugs:
                continue
            if bug["file"] == f_file and f_line in bug.get("acceptable_lines", [bug["line"]]):
                matched_bug = bug
                break

        if matched_bug is not None:
            matched_bugs[matched_bug["id"]] = finding
            continue

        false_alarms.append(finding)
        for decoy in decoys:
            if decoy["file"] == f_file and f_line in decoy.get("acceptable_lines", [decoy["line"]]):
                decoy_hits.append(
                    {
                        "decoy_id": decoy.get("id", "DECOY"),
                        "file": f_file,
                        "line": f_line,
                        "title": str(finding.get("title", "")),
                    }
                )
                break

    rows = []
    for bug in bugs:
        hit = matched_bugs.get(bug["id"])
        rows.append(
            {
                "id": bug["id"],
                "type": bug["type"],
                "found": hit is not None,
                "matched_title": str(hit.get("title", "")) if hit else "-",
            }
        )

    planted = len(bugs)
    found = len(matched_bugs)
    verified_total = len(findings)
    false_alarms_count = len(false_alarms)

    return {
        "rows": rows,
        "planted": planted,
        "found": found,
        "recall": (found / planted) if planted else 0.0,
        "verified": verified_total,
        "false_alarms": false_alarms_count,
        "precision": (found / verified_total) if verified_total else 0.0,
        "decoy_hits": decoy_hits,
        "false_alarm_items": false_alarms,
        "llm_calls": report.get("llm_calls", 0),
        "scanner_version": report.get("scanner_version", "unknown"),
    }


def save_raw_report(report: dict, results_dir: Path = RESULTS_DIR) -> Path:
    results_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = results_dir / f"{ts}.json"
    # Ensure unique filename for fast consecutive runs
    counter = 1
    while out_path.exists():
        out_path = results_dir / f"{ts}_{counter}.json"
        counter += 1
    sanitized = {k: v for k, v in report.items() if k != "debug"}
    out_path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")
    return out_path


def print_scorecard(result: dict, elapsed: float) -> None:
    print(f"{'Bug ID':<8} {'Type':<24} {'Found':<6} Matched Finding Title")
    print("-" * 76)
    for row in result["rows"]:
        found_str = "yes" if row["found"] else "no"
        print(f"{row['id']:<8} {row['type']:<24} {found_str:<6} {row['matched_title']}")

    if result["decoy_hits"]:
        print("\nDecoy hits:")
        for d in result["decoy_hits"]:
            print(f"  - {d['decoy_id']} ({d['file']}:{d['line']}): {d['title']}")

    if result["false_alarm_items"]:
        print("\nFalse alarms:")
        for fa in result["false_alarm_items"]:
            print(f"  - {fa.get('file')}:{fa.get('line')}: {fa.get('title')}")

    print(
        f"\nplanted {result['planted']}, found {result['found']} "
        f"(recall = {result['recall']:.1%}), verified findings total {result['verified']}, "
        f"false alarms {result['false_alarms']} (precision = {result['precision']:.1%}), "
        f"decoy hits {len(result['decoy_hits'])}, llm_calls {result['llm_calls']}, "
        f"elapsed seconds {elapsed:.2f}, scanner_version {result['scanner_version']}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Score Repo Doctor against eval/ground_truth.json")
    parser.add_argument("url", nargs="?", help="Public GitHub repository URL of the demo repo")
    parser.add_argument("--local-report", help="Path to a saved report JSON file instead of scanning live")
    args = parser.parse_args()

    if not args.url and not args.local_report:
        parser.error("Provide a GitHub URL or --local-report path.")

    if str(BACKEND_DIR) not in sys.path:
        sys.path.insert(0, str(BACKEND_DIR))

    if args.local_report:
        report = json.loads(Path(args.local_report).read_text(encoding="utf-8"))
        elapsed = float(report.get("elapsed_seconds", 0.0))
    else:
        from dotenv import load_dotenv

        load_dotenv(BACKEND_DIR / ".env", override=True)
        from app.llm import LLMClient
        from app.pipeline import run_scan

        t0 = time.monotonic()
        report = run_scan(args.url, focus="all", depth="standard", llm=LLMClient())
        elapsed = time.monotonic() - t0

    saved_path = save_raw_report(report)
    gt = load_ground_truth()
    result = score_report(report, gt)
    print_scorecard(result, elapsed)
    print(f"Saved raw report (without debug) to: {saved_path}")


if __name__ == "__main__":
    main()
