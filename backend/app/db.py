import json
import os
import time
import uuid

from dotenv import load_dotenv
import psycopg
from psycopg.rows import dict_row

load_dotenv(override=True)

MAX_EVENTS_PER_SCAN = 200


class DatabaseNotConfiguredError(RuntimeError):
    """Raised when DATABASE_URL is not configured."""


def _get_database_url() -> str:
    url = os.getenv("DATABASE_URL", "").strip()
    if not url:
        raise DatabaseNotConfiguredError("DATABASE_URL is not set.")
    return url


def _connect():
    # One new connection per call keeps connection handling simple with no pool leaks
    return psycopg.connect(_get_database_url(), connect_timeout=10, row_factory=dict_row)


def init_db() -> None:
    ddl = """
    CREATE TABLE IF NOT EXISTS scans (
        id uuid PRIMARY KEY,
        session_id uuid NULL,
        repo_url text NOT NULL,
        owner text NOT NULL,
        repo text NOT NULL,
        branch text NOT NULL,
        commit_sha text NOT NULL,
        focus text NOT NULL,
        depth text NOT NULL,
        status text NOT NULL,
        mode text NULL,
        files_scanned int NOT NULL DEFAULT 0,
        files_total int NOT NULL DEFAULT 0,
        report jsonb NULL,
        events jsonb NOT NULL DEFAULT '[]'::jsonb,
        error text NULL,
        cached boolean NOT NULL DEFAULT false,
        is_example boolean NOT NULL DEFAULT false,
        created_at timestamptz NOT NULL DEFAULT now()
    );

    CREATE TABLE IF NOT EXISTS findings (
        id serial PRIMARY KEY,
        scan_id uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        file text NOT NULL,
        line int NOT NULL,
        severity text NOT NULL,
        title text NOT NULL,
        reason text NOT NULL,
        fix text NOT NULL,
        verified boolean NOT NULL DEFAULT true
    );

    CREATE TABLE IF NOT EXISTS rate_limits (
        ip text NOT NULL,
        day date NOT NULL,
        count int NOT NULL,
        PRIMARY KEY (ip, day)
    );

    CREATE INDEX IF NOT EXISTS idx_scans_session_created
        ON scans (session_id, created_at DESC);

    CREATE INDEX IF NOT EXISTS idx_scans_cache_lookup
        ON scans (owner, repo, commit_sha, focus, depth);
    """
    for attempt in range(3):
        try:
            with _connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(ddl)
                conn.commit()
            return
        except psycopg.OperationalError:
            if attempt == 2:
                raise
            time.sleep(2)


def create_scan(
    session_id: str | None,
    repo_url: str,
    owner: str,
    repo: str,
    branch: str,
    commit_sha: str,
    focus: str,
    depth: str,
    is_example: bool = False,
) -> str:
    scan_id = str(uuid.uuid4())
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO scans (
                    id, session_id, repo_url, owner, repo, branch, commit_sha,
                    focus, depth, status, is_example
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'queued', %s)
                """,
                (
                    scan_id,
                    session_id,
                    repo_url,
                    owner,
                    repo,
                    branch,
                    commit_sha,
                    focus,
                    depth,
                    is_example,
                ),
            )
        conn.commit()
    return scan_id


def set_status(scan_id: str, status: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE scans SET status = %s WHERE id = %s", (status, scan_id))
        conn.commit()


def append_event(scan_id: str, event: dict[str, object]) -> None:
    payload = json.dumps([event])
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE scans
                SET events = CASE
                    WHEN jsonb_array_length(events) < %s THEN events || %s::jsonb
                    ELSE events
                END
                WHERE id = %s
                """,
                (MAX_EVENTS_PER_SCAN, payload, scan_id),
            )
        conn.commit()


def save_report(scan_id: str, report: dict[str, object]) -> None:
    report_json = json.dumps(report)
    mode = str(report.get("mode", "full"))
    files_scanned = int(report.get("files_scanned", 0))  # type: ignore[arg-type]
    files_total = int(report.get("files_total", 0))  # type: ignore[arg-type]
    findings = report.get("findings") or []

    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE scans
                SET status = 'done',
                    mode = %s,
                    files_scanned = %s,
                    files_total = %s,
                    report = %s::jsonb,
                    error = NULL
                WHERE id = %s
                """,
                (mode, files_scanned, files_total, report_json, scan_id),
            )
            cur.execute("DELETE FROM findings WHERE scan_id = %s", (scan_id,))
            for item in findings:  # type: ignore[attr-defined]
                cur.execute(
                    """
                    INSERT INTO findings (
                        scan_id, file, line, severity, title, reason, fix, verified
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        scan_id,
                        str(item["file"]),
                        int(item["line"]),
                        str(item["severity"]),
                        str(item["title"]),
                        str(item["reason"]),
                        str(item["fix"]),
                        True,
                    ),
                )
        conn.commit()


def fail_scan(scan_id: str, message: str) -> None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE scans SET status = 'failed', error = %s WHERE id = %s",
                (message, scan_id),
            )
        conn.commit()


def get_scan(scan_id: str) -> dict[str, object] | None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text AS id, repo_url, owner, repo, branch, commit_sha,
                       focus, depth, status, mode, files_scanned, files_total,
                       report, events, error, cached, is_example, created_at
                FROM scans
                WHERE id = %s
                """,
                (scan_id,),
            )
            return cur.fetchone()


def list_scans_for_session(session_id: str, limit: int = 50) -> list[dict[str, object]]:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text AS id,
                       (owner || '/' || repo) AS repo,
                       branch,
                       left(commit_sha, 7) AS sha,
                       status,
                       mode,
                       jsonb_array_length(COALESCE(report->'findings', '[]'::jsonb)) AS verified_count,
                       created_at
                FROM scans
                WHERE session_id = %s
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (session_id, limit),
            )
            return list(cur.fetchall())


def list_examples() -> list[dict[str, object]]:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text AS id,
                       (owner || '/' || repo) AS repo,
                       branch,
                       left(commit_sha, 7) AS sha,
                       status,
                       mode,
                       jsonb_array_length(COALESCE(report->'findings', '[]'::jsonb)) AS verified_count,
                       created_at
                FROM scans
                WHERE is_example = true AND status = 'done'
                ORDER BY created_at DESC
                """,
            )
            return list(cur.fetchall())


def find_cached(
    owner: str,
    repo: str,
    sha: str,
    focus: str,
    depth: str,
    scanner_version: str = "",
) -> dict[str, object] | None:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text AS id, owner, repo, branch, commit_sha,
                       focus, depth, mode, files_scanned, files_total, report
                FROM scans
                WHERE lower(owner) = lower(%s)
                  AND lower(repo) = lower(%s)
                  AND commit_sha = %s
                  AND focus = %s
                  AND depth = %s
                  AND status = 'done'
                  AND mode = 'full'
                  AND COALESCE(report->>'message', '') = ''
                  AND COALESCE(report->>'timed_out', 'false') = 'false'
                  AND COALESCE(report->>'scanner_version', '') = %s
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (owner, repo, sha, focus, depth, scanner_version),
            )
            return cur.fetchone()


def copy_cached_scan(
    cached_id: str, session_id: str | None, repo_url: str
) -> dict[str, object]:
    new_id = str(uuid.uuid4())
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT owner, repo, branch, commit_sha, focus, depth,
                       mode, files_scanned, files_total, report
                FROM scans
                WHERE id = %s
                """,
                (cached_id,),
            )
            src = cur.fetchone()
            if src is None:
                raise ValueError(f"Cached scan {cached_id} not found.")

            cur.execute(
                """
                INSERT INTO scans (
                    id, session_id, repo_url, owner, repo, branch, commit_sha,
                    focus, depth, status, mode, files_scanned, files_total,
                    report, cached, is_example
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, 'done', %s, %s, %s,
                    %s::jsonb, true, false
                )
                """,
                (
                    new_id,
                    session_id,
                    repo_url,
                    src["owner"],
                    src["repo"],
                    src["branch"],
                    src["commit_sha"],
                    src["focus"],
                    src["depth"],
                    src["mode"],
                    src["files_scanned"],
                    src["files_total"],
                    json.dumps(src["report"]),
                ),
            )
            cur.execute(
                """
                INSERT INTO findings (scan_id, file, line, severity, title, reason, fix, verified)
                SELECT %s, file, line, severity, title, reason, fix, verified
                FROM findings
                WHERE scan_id = %s
                """,
                (new_id, cached_id),
            )
        conn.commit()
    return {"id": new_id, "status": "done", "cached": True}


def delete_examples_for_repo(owner: str, repo: str) -> int:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM scans WHERE is_example = true AND owner = %s AND repo = %s",
                (owner, repo),
            )
            deleted = cur.rowcount or 0
        conn.commit()
    return deleted


def count_fresh_scans_today() -> int:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT count(*) AS total
                FROM scans
                WHERE cached = false
                  AND is_example = false
                  AND (created_at AT TIME ZONE 'UTC')::date = (now() AT TIME ZONE 'UTC')::date
                """
            )
            row = cur.fetchone()
            return int(row["total"]) if row else 0


def bump_ip_count(ip: str) -> int:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO rate_limits (ip, day, count)
                VALUES (%s, (now() AT TIME ZONE 'UTC')::date, 1)
                ON CONFLICT (ip, day)
                DO UPDATE SET count = rate_limits.count + 1
                RETURNING count
                """,
                (ip,),
            )
            row = cur.fetchone()
        conn.commit()
    return int(row["count"]) if row else 1


def get_ip_count(ip: str) -> int:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT count
                FROM rate_limits
                WHERE ip = %s AND day = (now() AT TIME ZONE 'UTC')::date
                """,
                (ip,),
            )
            row = cur.fetchone()
            return int(row["count"]) if row else 0


def mark_stale_scans_failed() -> int:
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE scans
                SET status = 'failed',
                    error = 'Server restarted, please scan again'
                WHERE status IN ('queued', 'running')
                """
            )
            updated = cur.rowcount or 0
        conn.commit()
    return updated
