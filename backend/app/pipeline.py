from app.agent import run_agent
from app.github import (
    get_file_tree,
    get_latest_commit_sha,
    has_branch_in_url,
    parse_repo_url,
)
from app.llm import (
    LLMBudgetExceeded,
    LLMClient,
    LLMError,
    LLMNotConfigured,
    LLMRateLimitError,
)
from app.ranker import DEPTH_LIMITS, fetch_and_scan, rank_files, select_files
from app.rules import mask_secrets
from app.verifier import (
    MAX_VERIFY_FINDINGS,
    check_finding,
    deduplicate_findings,
    verify_with_llm,
)

VALID_FOCUS = {"all", "security", "secrets"}
LIMITATIONS_TEXT = (
    "Cannot find business-logic bugs, scans the default branch only, "
    "and only the most risky files are read by the AI."
)
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def _emit(on_event, event: dict[str, object]) -> None:
    if on_event is not None:
        on_event(event)


def run_scan(
    url: str,
    focus: str = "all",
    depth: str = "quick",
    llm=None,
    on_event=None,
) -> dict[str, object]:
    if focus not in VALID_FOCUS:
        raise ValueError("Focus must be 'all', 'security', or 'secrets'.")
    if depth not in DEPTH_LIMITS:
        raise ValueError("Depth must be 'quick' or 'standard'.")

    owner, repo = parse_repo_url(url)
    sha, branch = get_latest_commit_sha(owner, repo)

    _emit(on_event, {"type": "status", "message": "fetching tree"})
    files, files_total, _ = get_file_tree(owner, repo, sha)
    candidates = select_files(files, limit=400)

    _emit(on_event, {"type": "status", "message": f"scanning {len(candidates)} files"})
    scan_res = fetch_and_scan(owner, repo, sha, candidates)
    snapshot: dict[str, str] = scan_res["snapshot"]  # type: ignore[assignment]
    rule_hits: list[dict[str, object]] = scan_res["hits"]  # type: ignore[assignment]

    ranked = rank_files(candidates, rule_hits, DEPTH_LIMITS[depth])
    _emit(on_event, {"type": "status", "message": "ranked"})

    if llm is None:
        llm = LLMClient()

    raw_candidates: list[dict[str, object]] = []
    verified_findings: list[dict[str, object]] = []
    rejected_by_checks = 0
    rejected_by_verifier = 0
    not_checked = 0
    llm_error_msg: str | None = None

    if scan_res["scanned"] == 0:
        llm_error_msg = "No readable source files found."
    else:
        try:
            raw_candidates = run_agent(
                llm,
                snapshot,
                ranked,
                rule_hits,
                focus=focus,
                on_event=on_event,
            )
            passed_checks: list[dict[str, object]] = []
            for item in raw_candidates:
                ok, _ = check_finding(snapshot, item)
                if ok:
                    passed_checks.append(item)
                else:
                    rejected_by_checks += 1

            deduped = deduplicate_findings(passed_checks)
            # Duplicate findings dropped during deduplication count under rejected_by_checks
            rejected_by_checks += len(passed_checks) - len(deduped)

            deduped.sort(
                key=lambda f: (
                    SEVERITY_ORDER.get(str(f.get("severity")), 9),
                    str(f.get("file", "")),
                    int(f.get("line", 0)),  # type: ignore[arg-type]
                )
            )

            to_verify = deduped[:MAX_VERIFY_FINDINGS]
            not_checked = max(0, len(deduped) - len(to_verify))

            for idx, item in enumerate(to_verify, start=1):
                if llm.calls_left <= 0:
                    not_checked += len(to_verify) - idx + 1
                    llm_error_msg = "LLM call budget exhausted during verification."
                    break

                _emit(
                    on_event,
                    {
                        "type": "status",
                        "message": f"verifying finding {idx} of {len(to_verify)}",
                    },
                )
                verdict, _ = verify_with_llm(llm, snapshot, item)
                if verdict == "confirmed":
                    verified_findings.append(
                        {
                            "file": item["file"],
                            "line": item["line"],
                            "severity": item["severity"],
                            "title": item["title"],
                            "reason": item["reason"],
                            "fix": item["fix"],
                            "evidence": mask_secrets(str(item["evidence"])),
                        }
                    )
                else:
                    rejected_by_verifier += 1
        except (LLMNotConfigured, LLMRateLimitError, LLMBudgetExceeded, LLMError) as exc:
            llm_error_msg = str(exc)

    if verified_findings:
        mode = "full"
    elif llm_error_msg is not None:
        mode = "rules_only"
    else:
        mode = "full"

    rule_matches = (
        [{**h, "label": "not LLM-verified"} for h in rule_hits[:20]]
        if mode == "rules_only"
        else []
    )

    return {
        "repo": f"{owner}/{repo}",
        "branch": branch,
        "sha": sha[:7],
        "files_total": files_total,
        "files_scanned": scan_res["scanned"],
        "files_unreadable": scan_res["unreadable"],
        "files_failed": scan_res["failed"],
        "timed_out": scan_res["timed_out"],
        "mode": mode,
        "findings": verified_findings,
        "counts": {
            "candidates": len(raw_candidates),
            "rejected_by_checks": rejected_by_checks,
            "rejected_by_verifier": rejected_by_verifier,
            "verified": len(verified_findings),
            "not_checked": not_checked,
        },
        "llm_calls": llm.calls_used,
        "rule_matches": rule_matches,
        "limitations": LIMITATIONS_TEXT,
        "note": (
            "Branch selection is not supported; scanning the default branch."
            if has_branch_in_url(url)
            else None
        ),
        "message": llm_error_msg,
    }
