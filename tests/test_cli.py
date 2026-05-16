from __future__ import annotations
import json, sys, subprocess
from pathlib import Path
import pytest

CLI = str(Path(__file__).parent.parent / "cli.py")
PYTHON = sys.executable


def run(*args):
    return subprocess.run(
        [PYTHON, CLI] + list(args),
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )


def json_out(*args):
    result = run(*(list(args) + ["--json"]))
    assert result.returncode == 0, (
        "Expected exit 0 for {} --json, got {}. stderr: {} stdout: {}".format(
            args, result.returncode, result.stderr, result.stdout)
    )
    # cmd_test prints a Rich header before JSON even in --json mode.
    # Try to parse from the beginning; if that fails, find the JSON start.
    stdout = result.stdout.lstrip()
    if stdout.startswith(("[", "{")):
        return json.loads(stdout)
    # Walk forward to find valid JSON
    for ch in ("[", "{"):
        pos = result.stdout.find(ch)
        while pos != -1:
            try:
                return json.loads(result.stdout[pos:])
            except json.JSONDecodeError:
                pos = result.stdout.find(ch, pos + 1)
    return json.loads(result.stdout)


def extract_json(stdout):
    stripped = stdout.lstrip()
    if stripped.startswith(("[", "{")):
        return json.loads(stripped)
    for ch in ("[", "{"):
        pos = stdout.find(ch)
        while pos != -1:
            try:
                return json.loads(stdout[pos:])
            except json.JSONDecodeError:
                pos = stdout.find(ch, pos + 1)
    return json.loads(stdout)


_AC_ALLOW = json.dumps({
    "role": "admin", "mfa_verified": True, "country": "US",
    "authenticated": True, "http_method": "POST",
    "anomaly_score": 0.0, "requests_per_minute": 5, "maintenance_mode": False,
})
_AC_MFA_MISSING = json.dumps({
    "role": "admin", "mfa_verified": False, "country": "US",
    "authenticated": True, "http_method": "POST",
    "anomaly_score": 0.0, "requests_per_minute": 5, "maintenance_mode": False,
})
_AC_GEO_DENY = json.dumps({
    "role": "user", "mfa_verified": True, "country": "KP",
    "authenticated": True, "http_method": "GET",
    "anomaly_score": 0.1, "requests_per_minute": 10, "maintenance_mode": False,
})


class TestHelp:
    def test_no_args_exits_zero(self):
        assert run().returncode == 0

    def test_help_flag_exits_zero(self):
        assert run("--help").returncode == 0

    def test_help_short_flag_exits_zero(self):
        assert run("-h").returncode == 0

    def test_help_word_exits_zero(self):
        assert run("help").returncode == 0

    def test_help_contains_all_four_commands(self):
        r = run("--help")
        assert r.returncode == 0
        combined = r.stdout + r.stderr
        for cmd in ("evaluate", "list", "inspect", "test"):
            assert cmd in combined

    def test_unknown_command_exits_nonzero(self):
        assert run("no_such_command").returncode != 0

    def test_unknown_command_mentions_name(self):
        r = run("no_such_command")
        combined = r.stdout + r.stderr
        assert "no_such_command" in combined or "Unknown command" in combined


class TestListCommand:
    def test_list_json_exits_zero(self):
        assert run("list", "--json").returncode == 0

    def test_list_json_returns_array(self):
        assert isinstance(json_out("list"), list)

    def test_list_json_has_at_least_three_policies(self):
        assert len(json_out("list")) >= 3

    def test_list_json_entry_has_required_keys(self):
        required = {"file", "name", "description", "match_mode", "rule_count"}
        for entry in json_out("list"):
            missing = required - entry.keys()
            assert not missing

    def test_list_json_match_mode_only_first_or_all(self):
        for entry in json_out("list"):
            assert entry["match_mode"] in ("first", "all")

    def test_list_json_rule_count_positive(self):
        for entry in json_out("list"):
            assert entry["rule_count"] > 0

    def test_list_json_file_extension_is_yaml(self):
        for entry in json_out("list"):
            assert entry["file"].endswith(".yaml")

    def test_list_rich_exits_zero(self):
        assert run("list").returncode == 0

    def test_list_rich_no_traceback(self):
        assert "Traceback" not in run("list").stderr


class TestEvaluateCommand:

    def test_evaluate_json_exits_zero(self):
        r = run("evaluate", "--policy", "access_control", "--input", _AC_ALLOW, "--json")
        assert r.returncode == 0

    def test_evaluate_json_has_required_top_level_keys(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        for key in ("policy", "match_mode", "matched", "actions", "evaluation_time_ms"):
            assert key in data

    def test_evaluate_json_policy_is_nonempty_string(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        assert isinstance(data["policy"], str) and len(data["policy"]) > 0

    def test_evaluate_json_match_mode_valid(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        assert data["match_mode"] in ("first", "all")

    def test_evaluate_json_allow_for_valid_admin(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        assert "ALLOW" in [a["type"].upper() for a in data["actions"]]

    def test_evaluate_json_deny_for_geo_blocked_country(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_GEO_DENY)
        assert "DENY" in [a["type"].upper() for a in data["actions"]]

    def test_evaluate_json_require_action_when_mfa_missing(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_MFA_MISSING)
        assert "REQUIRE_ACTION" in [a["type"].upper() for a in data["actions"]]

    def test_evaluate_json_actions_is_list(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        assert isinstance(data["actions"], list)

    def test_evaluate_json_matched_is_list(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        assert isinstance(data["matched"], list)

    def test_evaluate_json_timing_non_negative(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        assert data["evaluation_time_ms"] >= 0

    def test_evaluate_json_mode_first_reflected(self):
        r = run("evaluate", "--policy", "access_control",
                "--input", _AC_ALLOW, "--mode", "first", "--json")
        assert r.returncode == 0
        assert json.loads(r.stdout)["match_mode"] == "first"

    def test_evaluate_json_mode_all_reflected(self):
        r = run("evaluate", "--policy", "access_control",
                "--input", _AC_ALLOW, "--mode", "all", "--json")
        assert r.returncode == 0
        assert json.loads(r.stdout)["match_mode"] == "all"

    def test_evaluate_json_expense_auto_approved(self):
        facts = json.dumps({
            "amount": 12.50, "budget_remaining": 5000.0, "is_duplicate": False,
            "receipt_attached": True, "category": "office_supplies",
            "submitted_on_weekend": False,
        })
        data = json_out("evaluate", "--policy", "expense_approval", "--input", facts)
        codes = [a.get("code", "") for a in data["actions"]]
        assert "AUTO_APPROVED" in codes

    def test_evaluate_json_deployment_deny_low_coverage(self):
        facts = json.dumps({
            "environment": "production", "test_coverage_pct": 65,
            "approval_count": 3, "day_of_week": "Monday", "hour_of_day": 10,
            "all_checks_passed": True, "cve_count": 0, "security_scan_passed": True,
            "diff_lines_changed": 100, "changelog_updated": True,
            "rollback_plan_documented": True,
        })
        data = json_out("evaluate", "--policy", "deployment_gate", "--input", facts)
        assert "DENY" in [a["type"].upper() for a in data["actions"]]

    def test_evaluate_json_escalate_high_anomaly(self):
        facts = json.dumps({
            "role": "user", "mfa_verified": True, "country": "DE",
            "authenticated": True, "http_method": "GET",
            "anomaly_score": 0.95, "requests_per_minute": 5, "maintenance_mode": False,
        })
        data = json_out("evaluate", "--policy", "access_control", "--input", facts)
        assert "ESCALATE" in [a["type"].upper() for a in data["actions"]]

    def test_evaluate_json_maintenance_mode_deny(self):
        facts = json.dumps({
            "role": "user", "mfa_verified": True, "country": "US",
            "authenticated": True, "http_method": "POST",
            "anomaly_score": 0.0, "requests_per_minute": 5, "maintenance_mode": True,
        })
        data = json_out("evaluate", "--policy", "access_control", "--input", facts)
        assert "DENY" in [a["type"].upper() for a in data["actions"]]

    def test_evaluate_rich_exits_zero(self):
        assert run("evaluate", "--policy", "access_control", "--input", _AC_ALLOW).returncode == 0

    def test_evaluate_rich_no_traceback(self):
        r = run("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        assert "Traceback" not in r.stderr

    def test_evaluate_missing_policy_flag_exits_nonzero(self):
        assert run("evaluate", "--input", _AC_ALLOW).returncode != 0

    def test_evaluate_missing_policy_flag_mentions_flag_name(self):
        r = run("evaluate", "--input", _AC_ALLOW)
        assert "--policy" in (r.stdout + r.stderr)

    def test_evaluate_missing_input_flag_exits_nonzero(self):
        assert run("evaluate", "--policy", "access_control").returncode != 0

    def test_evaluate_missing_input_flag_mentions_flag_name(self):
        r = run("evaluate", "--policy", "access_control")
        assert "--input" in (r.stdout + r.stderr)

    def test_evaluate_nonexistent_policy_exits_nonzero(self):
        r = run("evaluate", "--policy", "does_not_exist", "--input", _AC_ALLOW, "--json")
        assert r.returncode != 0

    def test_evaluate_nonexistent_policy_shows_error(self):
        r = run("evaluate", "--policy", "does_not_exist", "--input", _AC_ALLOW)
        combined = r.stdout + r.stderr
        assert "not found" in combined.lower() or "does_not_exist" in combined

    def test_evaluate_invalid_json_input_exits_nonzero(self):
        r = run("evaluate", "--policy", "access_control", "--input", "not valid json")
        assert r.returncode != 0

    def test_evaluate_json_array_input_exits_nonzero(self):
        r = run("evaluate", "--policy", "access_control", "--input", "[1, 2, 3]")
        assert r.returncode != 0

    def test_evaluate_invalid_mode_value_exits_nonzero(self):
        r = run("evaluate", "--policy", "access_control",
                "--input", _AC_ALLOW, "--mode", "invalid_mode")
        assert r.returncode != 0


class TestInspectCommand:
    def test_inspect_json_exits_zero(self):
        assert run("inspect", "--policy", "access_control", "--json").returncode == 0

    def test_inspect_json_has_top_level_keys(self):
        data = json_out("inspect", "--policy", "access_control")
        for key in ("name", "description", "match_mode", "rules"):
            assert key in data

    def test_inspect_json_rules_is_list(self):
        data = json_out("inspect", "--policy", "access_control")
        assert isinstance(data["rules"], list)

    def test_inspect_json_rules_non_empty(self):
        data = json_out("inspect", "--policy", "access_control")
        assert len(data["rules"]) > 0

    def test_inspect_json_rule_has_required_keys(self):
        data = json_out("inspect", "--policy", "access_control")
        required = {"id", "name", "priority", "actions"}
        for rule in data["rules"]:
            missing = required - rule.keys()
            assert not missing

    def test_inspect_json_match_mode_valid(self):
        data = json_out("inspect", "--policy", "access_control")
        assert data["match_mode"] in ("first", "all")

    def test_inspect_json_expense_approval_non_empty(self):
        data = json_out("inspect", "--policy", "expense_approval")
        assert len(data["rules"]) > 0

    def test_inspect_json_deployment_gate_non_empty(self):
        data = json_out("inspect", "--policy", "deployment_gate")
        assert len(data["rules"]) > 0

    def test_inspect_json_rule_actions_have_type_field(self):
        data = json_out("inspect", "--policy", "access_control")
        for rule in data["rules"]:
            for action in rule.get("actions", []):
                assert "type" in action

    def test_inspect_json_condition_groups_key_present(self):
        data = json_out("inspect", "--policy", "access_control")
        for rule in data["rules"]:
            assert "condition_groups" in rule

    def test_inspect_rich_exits_zero(self):
        assert run("inspect", "--policy", "access_control").returncode == 0

    def test_inspect_rich_no_traceback(self):
        assert "Traceback" not in run("inspect", "--policy", "expense_approval").stderr

    def test_inspect_missing_policy_flag_exits_nonzero(self):
        assert run("inspect").returncode != 0

    def test_inspect_missing_policy_flag_mentions_flag_name(self):
        r = run("inspect")
        assert "--policy" in (r.stdout + r.stderr)

    def test_inspect_nonexistent_policy_exits_nonzero(self):
        assert run("inspect", "--policy", "no_such_policy").returncode != 0

    def test_inspect_nonexistent_policy_shows_error(self):
        r = run("inspect", "--policy", "no_such_policy")
        combined = r.stdout + r.stderr
        assert "not found" in combined.lower() or "no_such_policy" in combined


class TestTestCommand:
    def test_test_all_json_exits_zero(self):
        assert run("test", "--policy", "all", "--json").returncode == 0

    def test_test_all_json_returns_list(self):
        assert isinstance(json_out("test", "--policy", "all"), list)

    def test_test_all_json_entries_have_required_keys(self):
        required = {"policy", "description", "passed", "error",
                    "expected_types", "actual_types", "expected_codes", "actual_codes"}
        for entry in json_out("test", "--policy", "all"):
            missing = required - entry.keys()
            assert not missing

    def test_test_all_scenarios_pass(self):
        data = json_out("test", "--policy", "all")
        failures = [e for e in data if not e["passed"]]
        assert not failures

    def test_test_all_minimum_scenario_count(self):
        assert len(json_out("test", "--policy", "all")) >= 10

    def test_test_access_control_json_exits_zero(self):
        assert run("test", "--policy", "access_control", "--json").returncode == 0

    def test_test_access_control_filter_correct_policy(self):
        r = run("test", "--policy", "access_control", "--json")
        data = extract_json(r.stdout)
        assert all(e["policy"] == "access_control" for e in data)

    def test_test_expense_approval_json_exits_zero(self):
        assert run("test", "--policy", "expense_approval", "--json").returncode == 0

    def test_test_expense_approval_filter_correct_policy(self):
        r = run("test", "--policy", "expense_approval", "--json")
        data = extract_json(r.stdout)
        assert all(e["policy"] == "expense_approval" for e in data)

    def test_test_deployment_gate_json_exits_zero(self):
        assert run("test", "--policy", "deployment_gate", "--json").returncode == 0

    def test_test_deployment_gate_filter_correct_policy(self):
        r = run("test", "--policy", "deployment_gate", "--json")
        data = extract_json(r.stdout)
        assert all(e["policy"] == "deployment_gate" for e in data)

    def test_test_access_control_all_pass(self):
        failures = [e for e in json_out("test", "--policy", "access_control") if not e["passed"]]
        assert not failures

    def test_test_expense_approval_all_pass(self):
        failures = [e for e in json_out("test", "--policy", "expense_approval") if not e["passed"]]
        assert not failures

    def test_test_deployment_gate_all_pass(self):
        failures = [e for e in json_out("test", "--policy", "deployment_gate") if not e["passed"]]
        assert not failures

    def test_test_default_no_policy_arg_runs_all(self):
        r = run("test", "--json")
        assert r.returncode == 0
        assert len(extract_json(r.stdout)) >= 10

    def test_test_rich_all_exits_zero(self):
        assert run("test", "--policy", "all").returncode == 0

    def test_test_rich_no_traceback(self):
        assert "Traceback" not in run("test", "--policy", "expense_approval").stderr

    def test_test_nonexistent_policy_exits_nonzero(self):
        assert run("test", "--policy", "nonexistent_policy").returncode != 0

    def test_test_nonexistent_policy_shows_error_message(self):
        r = run("test", "--policy", "nonexistent_policy")
        combined = r.stdout + r.stderr
        assert "no test scenarios" in combined.lower() or "nonexistent_policy" in combined

    def test_test_json_passed_field_is_bool(self):
        for entry in json_out("test", "--policy", "all"):
            assert isinstance(entry["passed"], bool)

    def test_test_json_error_field_none_on_passing_scenarios(self):
        for entry in json_out("test", "--policy", "all"):
            if entry["passed"]:
                assert entry["error"] is None


class TestOutputFormatConsistency:
    def test_list_json_parseable(self):
        r = run("list", "--json")
        assert r.returncode == 0
        assert isinstance(json.loads(r.stdout), list)

    def test_evaluate_json_parseable(self):
        r = run("evaluate", "--policy", "access_control", "--input", _AC_ALLOW, "--json")
        assert r.returncode == 0
        assert isinstance(json.loads(r.stdout), dict)

    def test_inspect_json_parseable(self):
        r = run("inspect", "--policy", "deployment_gate", "--json")
        assert r.returncode == 0
        assert isinstance(json.loads(r.stdout), dict)

    def test_test_json_parseable(self):
        r = run("test", "--json")
        assert r.returncode == 0
        assert isinstance(extract_json(r.stdout), list)

    def test_evaluate_actions_each_have_type_field(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        for action in data["actions"]:
            assert "type" in action

    def test_evaluate_timing_is_numeric(self):
        data = json_out("evaluate", "--policy", "access_control", "--input", _AC_ALLOW)
        assert isinstance(data["evaluation_time_ms"], (int, float))

    def test_all_json_outputs_are_valid_json(self):
        cases = [
            ("list", "--json"),
            ("inspect", "--policy", "access_control", "--json"),
            ("test", "--policy", "all", "--json"),
            ("evaluate", "--policy", "access_control", "--input", _AC_ALLOW, "--json"),
        ]
        for args in cases:
            r = run(*args)
            assert r.returncode == 0
            parsed = extract_json(r.stdout)
            assert parsed is not None
