import importlib.util
from pathlib import Path

SCORE_PATH = Path(__file__).resolve().parents[2] / "eval" / "score.py"
spec = importlib.util.spec_from_file_location("eval_score", SCORE_PATH)
eval_score = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(eval_score)

SAMPLE_GT = {
    "bugs": [
        {
            "id": "BUG-01",
            "file": "app/config.py",
            "line": 4,
            "category": "secret",
            "type": "hardcoded-secret-key",
            "acceptable_lines": [4],
        },
        {
            "id": "BUG-02",
            "file": "app/routes.py",
            "line": 26,
            "category": "vulnerability",
            "type": "sql-injection",
            "acceptable_lines": [25, 26, 27],
        },
    ],
    "decoys": [
        {"id": "DECOY-01", "file": "app/auth.py", "line": 11, "type": "parameterized-sql"}
    ],
}


def test_exact_line_and_neighbouring_line_match():
    report = {
        "llm_calls": 3,
        "scanner_version": "3",
        "findings": [
            {"file": "app/config.py", "line": 4, "title": "Hardcoded Flask secret"},
            {"file": "app/routes.py", "line": 27, "title": "SQL injection"},
        ],
    }
    res = eval_score.score_report(report, SAMPLE_GT)
    assert res["planted"] == 2
    assert res["found"] == 2
    assert res["recall"] == 1.0
    assert res["precision"] == 1.0
    assert res["false_alarms"] == 0
    assert res["decoy_hits"] == []


def test_wrong_file_is_not_matched_and_counts_as_false_alarm():
    report = {
        "findings": [
            {"file": "other.py", "line": 4, "title": "Hardcoded secret"},
        ]
    }
    res = eval_score.score_report(report, SAMPLE_GT)
    assert res["found"] == 0
    assert res["false_alarms"] == 1
    assert res["recall"] == 0.0
    assert res["precision"] == 0.0


def test_duplicate_match_counts_bug_once_and_second_as_false_alarm():
    report = {
        "findings": [
            {"file": "app/routes.py", "line": 26, "title": "SQL injection 1"},
            {"file": "app/routes.py", "line": 27, "title": "SQL injection 2"},
        ]
    }
    res = eval_score.score_report(report, SAMPLE_GT)
    assert res["found"] == 1
    assert res["verified"] == 2
    assert res["false_alarms"] == 1
    assert res["precision"] == 0.5


def test_decoy_hit_is_counted_as_false_alarm_and_listed():
    report = {
        "findings": [
            {"file": "app/auth.py", "line": 11, "title": "Possible SQL injection"},
        ]
    }
    res = eval_score.score_report(report, SAMPLE_GT)
    assert res["found"] == 0
    assert res["false_alarms"] == 1
    assert len(res["decoy_hits"]) == 1
    assert res["decoy_hits"][0]["decoy_id"] == "DECOY-01"


def test_empty_report_handles_zero_divisions():
    res = eval_score.score_report({"findings": []}, SAMPLE_GT)
    assert res["planted"] == 2
    assert res["found"] == 0
    assert res["verified"] == 0
    assert res["false_alarms"] == 0
    assert res["recall"] == 0.0
    assert res["precision"] == 0.0
    assert res["decoy_hits"] == []


def test_save_raw_report_strips_debug(tmp_path):
    report = {"mode": "full", "findings": [], "debug": [{"stage": "agent", "sample": "x"}]}
    saved = eval_score.save_raw_report(report, results_dir=tmp_path)
    data = saved.read_text(encoding="utf-8")
    assert '"debug"' not in data
