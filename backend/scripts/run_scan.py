import os
import sys
import time

from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.pipeline import run_scan  # noqa: E402


def _print_event(event: dict[str, object]) -> None:
    etype = event.get("type")
    if etype == "status":
        print(f"[status] {event.get('message')}")
    elif etype == "tool":
        print(f"[tool] {event.get('name')}: {event.get('detail')}")
    elif etype == "report":
        print(f"[report] agent proposed {event.get('count')} candidate(s)")


def main() -> None:
    load_dotenv(override=True)
    if len(sys.argv) < 2:
        print("Usage: python scripts/run_scan.py <github_url> [focus] [depth]")
        sys.exit(1)

    url = sys.argv[1]
    focus = sys.argv[2] if len(sys.argv) >= 3 else "all"
    depth = sys.argv[3] if len(sys.argv) >= 4 else "quick"

    t0 = time.monotonic()
    report = run_scan(url, focus=focus, depth=depth, on_event=_print_event)
    elapsed = round(time.monotonic() - t0, 2)

    print("\n=== Repo Doctor Scan Report ===")
    print(f"Repo: {report['repo']} ({report['branch']} @ {report['sha']})")
    print(
        f"Files: total={report['files_total']}, scanned={report['files_scanned']}, "
        f"unreadable={report['files_unreadable']}, failed={report['files_failed']}, "
        f"timed_out={report['timed_out']}"
    )
    print(
        f"Mode: {report['mode']} | LLM calls: {report['llm_calls']} "
        f"| Agent tool calls: {report['agent_tool_calls']} | Elapsed: {elapsed}s"
    )
    if report.get("note"):
        print(f"Note: {report['note']}")
    if report.get("message"):
        print(f"Message: {report['message']}")

    print(f"Counts: {report['counts']}")
    if report.get("dropped_findings"):
        print(f"Dropped findings ({len(report['dropped_findings'])}): {report['dropped_findings']}")

    findings = report["findings"]
    if findings:
        print(f"\nVerified Findings ({len(findings)}):")
        for i, f in enumerate(findings, start=1):
            print(f"  {i}. [{f['severity'].upper()}] {f['title']} ({f['file']}:{f['line']})")
            print(f"     Reason: {f['reason']}")
            print(f"     Fix: {f['fix']}")
            print(f"     Evidence: {f['evidence']}")
    else:
        print("\nVerified Findings: None")

    if report["rule_matches"]:
        print(f"\nRule Matches (not LLM-verified, showing {len(report['rule_matches'])}):")
        for m in report["rule_matches"]:
            print(f"  - [{m['severity']}] {m['title']} ({m['rule_id']}) at {m['file']}:{m['line']}: {m['snippet']}")
        if report.get("hidden_low_note"):
            print(f"  ({report['hidden_low_note']})")

    if report.get("debug"):
        print(f"\nDebug parse failures ({len(report['debug'])}):")
        for entry in report["debug"]:
            print(f"  - [{entry['stage']}] {entry['category']}: {entry['sample']}")

    print(f"\nLimitations: {report['limitations']}")


if __name__ == "__main__":
    main()
