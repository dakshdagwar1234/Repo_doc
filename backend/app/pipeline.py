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
from app.rules import mask_literals, mask_secrets, path_priority, split_lines
from app.verifier import (
    MAX_VERIFY_FINDINGS,
    check_finding,
    deduplicate_findings,
    verify_with_llm,
)

SCANNER_VERSION = "3"
VALID_FOCUS = {"all", "security", "secrets"}
LIMITATIONS_TEXT = (
    "Cannot find business-logic bugs, scans the default branch only, "
    "and only the most risky files are read by the AI."
)
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
MAX_RULE_MATCHES = 15


def _emit(on_event, event: dict[str, object]) -> None:
    if on_event is not None:
        on_event(event)


def _format_rule_matches(
    rule_hits: list[dict[str, object]],
) -> tuple[list[dict[str, object]], str]:
    non_low = [h for h in rule_hits if h.get("severity") != "low"]
    low_hidden = len(rule_hits) - len(non_low)
    non_low.sort(
        key=lambda h: (
            SEVERITY_ORDER.get(str(h.get("severity")), 9),
            str(h.get("file", "")),
            int(h.get("line", 0)),  # type: ignore[arg-type]
        )
    )

    formatted: list[dict[str, object]] = []
    for hit in non_low[:MAX_RULE_MATCHES]:
        entry = {**hit, "label": "not LLM-verified"}
        snippet = str(entry.get("snippet", "")).lstrip()
        if entry.get("in_comment") or snippet.startswith(("#", "//")):
            title = str(entry.get("title", ""))
            if not title.endswith(" (in a comment)"):
                entry["title"] = f"{title} (in a comment)"
        formatted.append(entry)

    note = f"{low_hidden} low-severity hints hidden"
    return formatted, note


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
    dropped_findings: list[dict[str, object]] = []
    debug_log: list[dict[str, str]] = []
    agent_stats: dict[str, int] = {"tool_calls": 0, "files_reviewed": 0}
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
                debug_log=debug_log,
                stats_out=agent_stats,
            )
        except (LLMNotConfigured, LLMRateLimitError, LLMBudgetExceeded, LLMError) as exc:
            llm_error_msg = f"Stage 'agent' failed: {exc}"

        if llm_error_msg is None:
            passed_checks: list[dict[str, object]] = []
            for item in raw_candidates:
                ok, reason = check_finding(snapshot, item)
                if not ok:
                    rejected_by_checks += 1
                    dropped_findings.append(
                        {
                            "file": item.get("file") if isinstance(item, dict) else "",
                            "line": item.get("line") if isinstance(item, dict) else 0,
                            "reason": reason,
                        }
                    )
                    continue

                cat = item.get("category")
                if (focus == "secrets" and cat != "secret") or (
                    focus == "security" and cat == "secret"
                ):
                    rejected_by_checks += 1
                    dropped_findings.append(
                        {
                            "file": item.get("file"),
                            "line": item.get("line"),
                            "reason": "out of focus",
                        }
                    )
                    continue

                passed_checks.append(item)

            deduped = deduplicate_findings(passed_checks)
            deduped_ids = {id(d) for d in deduped}
            for item in passed_checks:
                if id(item) not in deduped_ids:
                    rejected_by_checks += 1
                    dropped_findings.append(
                        {
                            "file": item.get("file"),
                            "line": item.get("line"),
                            "reason": "duplicate",
                        }
                    )

            deduped.sort(
                key=lambda f: (
                    SEVERITY_ORDER.get(str(f.get("severity")), 9),
                    path_priority(str(f.get("file", ""))),
                    str(f.get("file", "")),
                    int(f.get("line", 0)),  # type: ignore[arg-type]
                )
            )

            # Merge identical findings (same title and stripped source line) across different files
            merged: list[dict[str, object]] = []
            seen_identical: dict[tuple[str, str], dict[str, object]] = {}
            also_in_paths: dict[int, list[str]] = {}
            for item in deduped:
                path = str(item.get("file", ""))
                line_no = int(item.get("line", 0))  # type: ignore[arg-type]
                file_lines = split_lines(snapshot.get(path, ""))
                line_txt = (
                    file_lines[line_no - 1].strip()
                    if 1 <= line_no <= len(file_lines)
                    else str(item.get("evidence", "")).strip()
                )
                key = (str(item.get("title", "")).strip().lower(), line_txt)
                primary = seen_identical.get(key)
                if primary is None:
                    seen_identical[key] = item
                    also_in_paths[id(item)] = []
                    merged.append(item)
                else:
                    rejected_by_checks += 1
                    dropped_findings.append(
                        {"file": item.get("file"), "line": item.get("line"), "reason": "duplicate"}
                    )
                    if path != primary.get("file") and path not in also_in_paths[id(primary)]:
                        also_in_paths[id(primary)].append(path)

            for primary in merged:
                extras = also_in_paths.get(id(primary), [])[:5]
                if extras:
                    primary["reason"] = f"{str(primary['reason']).rstrip()} also in: {', '.join(extras)}"

            to_verify = merged[:MAX_VERIFY_FINDINGS]
            not_checked = max(0, len(merged) - len(to_verify))

            for idx, item in enumerate(to_verify, start=1):
                if llm.calls_left <= 0:
                    not_checked += len(to_verify) - idx + 1
                    llm_error_msg = "Stage 'verifier' failed: LLM call budget exhausted."
                    break

                _emit(
                    on_event,
                    {
                        "type": "status",
                        "message": f"verifying finding {idx} of {len(to_verify)}",
                    },
                )
                verdict, why = verify_with_llm(
                    llm, snapshot, item, debug_log=debug_log
                )
                if verdict == "confirmed":
                    evidence = mask_secrets(str(item["evidence"]))
                    if item.get("category") == "secret":
                        evidence = mask_literals(evidence)
                    verified_findings.append(
                        {
                            "file": item["file"],
                            "line": item["line"],
                            "severity": item["severity"],
                            "category": item["category"],
                            "title": item["title"],
                            "reason": item["reason"],
                            "fix": item["fix"],
                            "evidence": evidence,
                        }
                    )
                elif why.startswith("LLM error:"):
                    llm_error_msg = f"Stage 'verifier' failed: {why.removeprefix('LLM error: ').strip()}"
                    rejected_by_verifier += 1
                    not_checked += len(to_verify) - idx
                    break
                else:
                    rejected_by_verifier += 1

    if (
        llm_error_msg is None
        and not raw_candidates
        and any(d.get("stage") == "agent" for d in debug_log)
    ):
        llm_error_msg = "Stage 'agent' failed: model reply was invalid or truncated JSON."

    if verified_findings:
        mode = "full"
    elif llm_error_msg is not None and not rule_hits and scan_res["scanned"] > 0:
        mode = "full"
        llm_error_msg = "AI review failed and no rule matches were found."
    elif llm_error_msg is not None:
        mode = "rules_only"
    else:
        mode = "full"

    if mode == "rules_only":
        rule_matches, hidden_low_note = _format_rule_matches(rule_hits)
    else:
        rule_matches, hidden_low_note = [], None

    return {
        "scanner_version": SCANNER_VERSION,
        "repo": f"{owner}/{repo}",
        "branch": branch,
        "sha": sha[:7],
        "files_total": files_total,
        "files_scanned": scan_res["scanned"],
        "files_reviewed_by_ai": 0 if mode == "rules_only" else agent_stats.get("files_reviewed", 0),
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
        "agent_tool_calls": agent_stats["tool_calls"],
        "dropped_findings": dropped_findings,
        "rule_matches": rule_matches,
        "hidden_low_note": hidden_low_note,
        "debug": debug_log,
        "limitations": LIMITATIONS_TEXT,
        "note": (
            "Branch selection is not supported; scanning the default branch."
            if has_branch_in_url(url)
            else None
        ),
        "message": llm_error_msg,
    }
