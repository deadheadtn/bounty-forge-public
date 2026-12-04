"""Unit tests for BountyForge static workflow and runner helpers."""

import json
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import runner
import workflow


def test_tag_chunk_routing():
    assert workflow.tag_chunk("config/.env.production") == "secrets"
    assert workflow.tag_chunk("app/auth/jwt_handler.py") == "auth"
    assert workflow.tag_chunk("routes/users_controller.ts") == "api_handler"
    assert workflow.tag_chunk("db/repositories/orders_sql.py") == "data_layer"
    assert workflow.tag_chunk("services/file_upload.py") == "file_handling"
    assert workflow.tag_chunk("utils/math_helpers.py") == "general"


def test_collect_files_and_chunk_file(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / ".git").mkdir()
    (tmp_path / "node_modules").mkdir()

    src_file = tmp_path / "src" / "auth_service.py"
    src_file.write_text("x = 1\n" * 5000, encoding="utf-8")
    (tmp_path / ".git" / "ignored.py").write_text("secret = 1", encoding="utf-8")
    (tmp_path / "node_modules" / "pkg.js").write_text("console.log(1)", encoding="utf-8")
    (tmp_path / "src" / "notes.txt").write_text("not scanned", encoding="utf-8")

    collected = workflow.collect_files(tmp_path)
    assert collected == [src_file]

    chunks = workflow.chunk_file(src_file, tmp_path)
    assert len(chunks) >= 2
    rel_path, tag, text = chunks[0]
    assert rel_path == "src/auth_service.py"
    assert tag == "auth"
    assert "=== FILE: src/auth_service.py | OFFSET: 0 ===" in text


def test_stage2_find_dual_routing_and_wrapped_json():
    chunks = [
        ("src/auth/login.py", "auth", "def login(): pass"),
        ("src/db/query.py", "data_layer", "cursor.execute(q)"),
    ]
    responses = [
        json.dumps([
            {
                "title": "Missing RBAC check",
                "vuln_type": "IDOR",
                "attacker_condition": "Authenticated user",
                "server_condition": "No ownership check",
                "security_impact": "Access peer profile",
            }
        ]),
        json.dumps({
            "findings": [
                {
                    "title": "SQL Injection in query",
                    "vuln_type": "SQLi",
                    "attacker_condition": "Controls query param",
                    "server_condition": "String formatting in SQL",
                    "security_impact": "Database read",
                }
            ]
        }),
    ]

    with patch("workflow.invoke_model", side_effect=responses) as mock_invoke:
        candidates = workflow.stage2_find(chunks, repo_name="demo")

    assert mock_invoke.call_count == 2
    assert len(candidates) == 2
    assert candidates[0].vuln_type == "IDOR"
    assert candidates[1].vuln_type == "SQLi"


def test_stage3_semi_triage_filters_false_positives():
    candidates = [
        workflow.VulnCandidate("a.py", 0, "Real Bug", "SQLi", "a", "b", "c", "{}"),
        workflow.VulnCandidate("b.py", 1, "Maybe Bug", "IDOR", "a", "b", "c", "{}"),
        workflow.VulnCandidate("c.py", 2, "Noise", "Info", "a", "b", "c", "{}"),
    ]
    verdicts = [
        json.dumps({"verdict": "REAL", "confidence": 90, "gate_failed": None, "must_verify": None, "reason": "Confirmed"}),
        json.dumps({"verdict": "NEEDS_VALIDATION", "confidence": 60, "gate_failed": "runtime", "must_verify": "Check middleware", "reason": "Uncertain"}),
        json.dumps({"verdict": "FALSE_POSITIVE", "confidence": 95, "gate_failed": "unreachable", "must_verify": None, "reason": "Dead code"}),
    ]

    with patch("workflow.invoke_model", side_effect=verdicts), patch("workflow.time.sleep"):
        survivors = workflow.stage3_semi_triage(candidates)

    assert [s.title for s in survivors] == ["Real Bug", "Maybe Bug"]
    assert survivors[0].needs_validation is False
    assert survivors[1].needs_validation is True
    assert survivors[1].must_verify == "Check middleware"


def test_runner_repo_root_and_cli_module():
    assert runner.REPO_ROOT.name == "bounty-forge-public"
    assert callable(runner.main)
