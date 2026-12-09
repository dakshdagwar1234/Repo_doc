import os
import sys

from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import db  # noqa: E402
from app.github import get_latest_commit_sha, parse_repo_url  # noqa: E402
from app.llm import LLMClient  # noqa: E402
from app.pipeline import run_scan  # noqa: E402


def main() -> None:
    load_dotenv(override=True)
    if len(sys.argv) < 2:
        print("Usage: python scripts/seed_examples.py <github_url> [<github_url> ...]")
        sys.exit(1)

    db.init_db()

    for url in sys.argv[1:]:
        owner, repo = parse_repo_url(url)
        sha, branch = get_latest_commit_sha(owner, repo)
        print(f"Scanning example {owner}/{repo} ({branch} @ {sha[:7]})...")
        report = run_scan(url, focus="all", depth="quick", llm=LLMClient())

        if report.get("mode") != "full":
            print(
                f"WARNING: skipping {owner}/{repo} because mode is {report.get('mode')!r} "
                f"({report.get('message')})"
            )
            continue

        deleted = db.delete_examples_for_repo(owner, repo)
        if deleted:
            print(f"Removed {deleted} old example(s) for {owner}/{repo}.")

        scan_id = db.create_scan(
            session_id=None,
            repo_url=url,
            owner=owner,
            repo=repo,
            branch=branch,
            commit_sha=sha,
            focus="all",
            depth="quick",
            is_example=True,
        )
        db.save_report(scan_id, report)
        print(
            f"Saved example {owner}/{repo} (id={scan_id}, "
            f"verified={report['counts']['verified']})"
        )


if __name__ == "__main__":
    main()
