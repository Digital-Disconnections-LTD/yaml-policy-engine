from __future__ import annotations
import textwrap
from pathlib import Path
import pytest
from policy_engine import (
    Condition, ConditionGroup, ConditionResult,
    MatchMode, PolicyRegistry, Rule, RuleResult,
    _coerce, _evaluate_group, _evaluate_rule,
    _parse_condition, _parse_condition_group, _parse_rule,
    evaluate, evaluate_condition, load_policy,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _w(d, name, content):
    p = d / (name + ".yaml")
    p.write_text(textwrap.dedent(content), encoding="utf-8")
    return p

def _mc(field, op, val):
    return Condition(field=field, operator=op, value=val)

def _mr(rule_id="r1", name="R", priority=10, condition_groups=None, actions=None):
    return Rule(id=rule_id, name=name, priority=priority,
                condition_groups=condition_groups or [],
                actions=actions or [{"type": "ALLOW", "code": "OK"}])

def _and(*conds):
    return ConditionGroup(logic="AND", conditions=list(conds))

def _or(*conds):
    return ConditionGroup(logic="OR", conditions=list(conds))

@pytest.fixture()
def tmp_p(tmp_path):
    d = tmp_path / "policies"
    d.mkdir()
    return d

# ===========================================================================
# 1. _coerce
# ===========================================================================
class TestCoerce:
    def test_str_to_int(self): assert _coerce("42", 10) == 42
    def test_str_to_float(self): assert _coerce("3.14", 1.0) == pytest.approx(3.14)
    def test_str_to_bool_true(self):
        for v in ("true", "1", "yes"): assert _coerce(v, True) is True
    def test_str_to_bool_false(self): assert _coerce("false", True) is False
    def test_none_ref_unchanged(self): assert _coerce("x", None) == "x"
    def test_bad_str_to_int_unchanged(self): assert _coerce("abc", 10) == "abc"
    def test_int_unchanged(self): assert _coerce(5, 10) == 5

# ===========================================================================
# 2. Operator ==
# ===========================================================================
class TestOperatorEquals:
    def test_string_match(self):
        r = evaluate_condition(_mc("role", "==", "admin"), {"role": "admin"})
        assert r.passed and r.error is None
    def test_string_no_match(self):
        assert not evaluate_condition(_mc("role", "==", "admin"), {"role": "user"}).passed
    def test_int_coercion(self):
        assert evaluate_condition(_mc("n", "==", 10), {"n": "10"}).passed
    def test_bool_true(self):
        assert evaluate_condition(_mc("a", "==", True), {"a": True}).passed
    def test_bool_false_no_match(self):
        assert not evaluate_condition(_mc("a", "==", True), {"a": False}).passed
    def test_none_value(self):
        assert evaluate_condition(_mc("f", "==", None), {"f": None}).passed

# ===========================================================================
# 3. Operator !=
# ===========================================================================
class TestOperatorNotEquals:
    def test_different(self):
        assert evaluate_condition(_mc("r", "!=", "admin"), {"r": "user"}).passed
    def test_same(self):
        assert not evaluate_condition(_mc("r", "!=", "admin"), {"r": "admin"}).passed
    def test_bool_not_equal(self):
        assert evaluate_condition(_mc("m", "!=", True), {"m": False}).passed
    def test_none_not_equal_string(self):
        assert evaluate_condition(_mc("f", "!=", "x"), {"f": None}).passed

# ===========================================================================
# 4. Operator: in
# ===========================================================================
class TestOperatorIn:
    def test_value_in_list(self):
        assert evaluate_condition(_mc("c", "in", ["US", "CA"]), {"c": "US"}).passed
    def test_value_not_in_list(self):
        assert not evaluate_condition(_mc("c", "in", ["US", "CA"]), {"c": "DE"}).passed
    def test_ref_not_list_error(self):
        r = evaluate_condition(_mc("c", "in", "US"), {"c": "US"})
        assert not r.passed and r.error and "list" in r.error
    def test_empty_list_no_match(self):
        assert not evaluate_condition(_mc("c", "in", []), {"c": "US"}).passed
    def test_int_in_list(self):
        assert evaluate_condition(_mc("n", "in", [200, 201]), {"n": 201}).passed

# ===========================================================================
# 5. Operator: not_in
# ===========================================================================
class TestOperatorNotIn:
    def test_absent(self):
        assert evaluate_condition(_mc("r", "not_in", ["banned"]), {"r": "user"}).passed
    def test_present(self):
        assert not evaluate_condition(_mc("r", "not_in", ["banned"]), {"r": "banned"}).passed
    def test_ref_not_list_error(self):
        r = evaluate_condition(_mc("r", "not_in", "banned"), {"r": "banned"})
        assert not r.passed and r.error and "list" in r.error
    def test_empty_list_always_passes(self):
        assert evaluate_condition(_mc("r", "not_in", []), {"r": "x"}).passed

# ===========================================================================
# 6. Operator: >
# ===========================================================================
class TestOperatorGreaterThan:
    def test_greater(self): assert evaluate_condition(_mc("s", ">", 80), {"s": 90}).passed
    def test_equal_not_greater(self): assert not evaluate_condition(_mc("s", ">", 80), {"s": 80}).passed
    def test_less_not_greater(self): assert not evaluate_condition(_mc("s", ">", 80), {"s": 70}).passed
    def test_float(self): assert evaluate_condition(_mc("a", ">", 0.8), {"a": 0.95}).passed
    def test_string_numeric(self): assert evaluate_condition(_mc("r", ">", 300), {"r": "350"}).passed
    def test_non_numeric_error(self):
        r = evaluate_condition(_mc("s", ">", 80), {"s": "high"})
        assert not r.passed and r.error

# ===========================================================================
# 7. Operator: <
# ===========================================================================
class TestOperatorLessThan:
    def test_less(self): assert evaluate_condition(_mc("c", "<", 80), {"c": 65}).passed
    def test_equal_not_less(self): assert not evaluate_condition(_mc("c", "<", 80), {"c": 80}).passed
    def test_float(self): assert evaluate_condition(_mc("r", "<", 0.5), {"r": 0.3}).passed
    def test_non_numeric_error(self):
        r = evaluate_condition(_mc("a", "<", 100), {"a": "cheap"})
        assert not r.passed and r.error

# ===========================================================================
# 8. Operators: >= and <=
# ===========================================================================
class TestGreaterOrLessEqual:
    def test_gte_eq(self): assert evaluate_condition(_mc("v", ">=", 50), {"v": 50}).passed
    def test_gte_gt(self): assert evaluate_condition(_mc("v", ">=", 50), {"v": 100}).passed
    def test_gte_lt(self): assert not evaluate_condition(_mc("v", ">=", 50), {"v": 49}).passed
    def test_lte_eq(self): assert evaluate_condition(_mc("v", "<=", 0), {"v": 0}).passed
    def test_lte_lt(self): assert evaluate_condition(_mc("v", "<=", 0), {"v": -5}).passed
    def test_lte_gt(self): assert not evaluate_condition(_mc("v", "<=", 0), {"v": 1}).passed

# ===========================================================================
# 9. Operator: contains
# ===========================================================================
class TestOperatorContains:
    def test_list_contains(self):
        assert evaluate_condition(_mc("t", "contains", "urgent"), {"t": ["normal", "urgent"]}).passed
    def test_list_not_contains(self):
        assert not evaluate_condition(_mc("t", "contains", "crit"), {"t": ["normal"]}).passed
    def test_string_contains(self):
        assert evaluate_condition(_mc("e", "contains", "@ex.com"), {"e": "u@ex.com"}).passed
    def test_string_not_contains(self):
        assert not evaluate_condition(_mc("e", "contains", "@evil"), {"e": "u@ex.com"}).passed
    def test_dict_contains_key(self):
        assert evaluate_condition(_mc("m", "contains", "owner"), {"m": {"owner": "a"}}).passed
    def test_dict_not_contains_key(self):
        assert not evaluate_condition(_mc("m", "contains", "x"), {"m": {"owner": "a"}}).passed
    def test_unsupported_type_error(self):
        r = evaluate_condition(_mc("n", "contains", 1), {"n": 42})
        assert not r.passed and r.error and "contains" in r.error
    def test_empty_list_no_contains(self):
        assert not evaluate_condition(_mc("i", "contains", "x"), {"i": []}).passed
    def test_empty_string_always_in_string(self):
        assert evaluate_condition(_mc("t", "contains", ""), {"t": "hello"}).passed

# ===========================================================================
# 10. Operator: matches (regex)
# ===========================================================================
class TestOperatorMatchesRegex:
    def test_simple_match(self):
        assert evaluate_condition(_mc("e", "matches", r"^[\w.]+@\w+\.\w+$"), {"e": "u@ex.com"}).passed
    def test_no_match(self):
        assert not evaluate_condition(_mc("e", "matches", r"^admin@"), {"e": "u@ex.com"}).passed
    def test_digits_pattern(self):
        assert evaluate_condition(_mc("c", "matches", r"^\d+$"), {"c": "12345"}).passed
    def test_non_string_error(self):
        r = evaluate_condition(_mc("n", "matches", r"\d+"), {"n": 42})
        assert not r.passed and r.error and "string" in r.error
    def test_invalid_regex_error(self):
        r = evaluate_condition(_mc("f", "matches", "[invalid("), {"f": "x"})
        assert not r.passed and r.error and "regex" in r.error
    def test_partial_match(self):
        assert evaluate_condition(_mc("m", "matches", "error"), {"m": "critical error"}).passed
    def test_case_sensitive(self):
        assert not evaluate_condition(_mc("m", "matches", "Error"), {"m": "error"}).passed
    def test_anchored_pattern(self):
        c = _mc("id", "matches", r"^[A-Z]{2}\d{4}$")
        assert evaluate_condition(c, {"id": "AB1234"}).passed
        assert not evaluate_condition(c, {"id": "AB12345"}).passed
        assert not evaluate_condition(c, {"id": "ab1234"}).passed

# ===========================================================================
# 11. Unknown operator
# ===========================================================================
class TestUnknownOperator:
    def test_unknown_gives_error(self):
        r = evaluate_condition(_mc("f", "between", 5), {"f": 3})
        assert not r.passed and r.error and "unknown operator" in r.error

# ===========================================================================
# 12. Nested field access
# ===========================================================================
class TestNestedFieldAccess:
    def test_one_level(self):
        assert evaluate_condition(_mc("u.r", "==", "admin"), {"u": {"r": "admin"}}).passed
    def test_two_levels(self):
        assert evaluate_condition(_mc("a.b.c", "==", "v"), {"a": {"b": {"c": "v"}}}).passed
    def test_missing_top(self):
        r = evaluate_condition(_mc("u.r", "==", "admin"), {})
        assert not r.passed and r.error and "not found" in r.error
    def test_missing_nested(self):
        r = evaluate_condition(_mc("u.r", "==", "admin"), {"u": {}})
        assert not r.passed and r.error and "not found" in r.error
    def test_non_dict_traverse_error(self):
        r = evaluate_condition(_mc("u.r", "==", "admin"), {"u": "notdict"})
        assert not r.passed and r.error and "non-dict" in r.error
    def test_deeply_nested(self):
        assert evaluate_condition(_mc("a.b.c.d", "==", "deep"),
                                   {"a": {"b": {"c": {"d": "deep"}}}}).passed

# ===========================================================================
# 13. ConditionResult.describe
# ===========================================================================
class TestConditionResultDescribe:
    def test_pass_desc(self):
        c = _mc("role", "==", "admin")
        d = ConditionResult(condition=c, passed=True, actual_value="admin").describe()
        assert "PASS" in d and "admin" in d
    def test_fail_desc(self):
        c = _mc("role", "==", "admin")
        assert "FAIL" in ConditionResult(condition=c, passed=False, actual_value="u").describe()
    def test_error_desc(self):
        c = _mc("role", "==", "admin")
        d = ConditionResult(condition=c, passed=False, actual_value=None, error="not found").describe()
        assert "error" in d and "not found" in d

# ===========================================================================
# 14. _evaluate_group AND / OR
# ===========================================================================
class TestEvaluateGroup:
    def test_and_all_pass(self):
        g = _and(_mc("a", "==", 1), _mc("b", "==", 2))
        assert _evaluate_group(g, {"a": 1, "b": 2}).passed
    def test_and_one_fail(self):
        g = _and(_mc("a", "==", 1), _mc("b", "==", 2))
        assert not _evaluate_group(g, {"a": 1, "b": 99}).passed
    def test_and_all_fail(self):
        g = _and(_mc("a", "==", 1), _mc("b", "==", 2))
        assert not _evaluate_group(g, {"a": 0, "b": 0}).passed
    def test_or_one_pass(self):
        g = _or(_mc("r", "==", "admin"), _mc("r", "==", "super"))
        assert _evaluate_group(g, {"r": "admin"}).passed
    def test_or_all_fail(self):
        g = _or(_mc("r", "==", "admin"), _mc("r", "==", "super"))
        assert not _evaluate_group(g, {"r": "guest"}).passed
    def test_empty_and_passes(self):
        assert _evaluate_group(ConditionGroup(logic="AND", conditions=[]), {}).passed
    def test_empty_or_fails(self):
        assert not _evaluate_group(ConditionGroup(logic="OR", conditions=[]), {}).passed
    def test_condition_results_count(self):
        g = _and(_mc("a", "==", 1), _mc("b", "==", 2))
        assert len(_evaluate_group(g, {"a": 1, "b": 2}).condition_results) == 2

# ===========================================================================
# 15. _evaluate_rule
# ===========================================================================
class TestEvaluateRule:
    def test_matches_all_groups(self):
        g1, g2 = _and(_mc("a", "==", 1)), _and(_mc("b", "==", 2))
        rr = _evaluate_rule(_mr(condition_groups=[g1, g2]), {"a": 1, "b": 2})
        assert rr.matched and rr.actions_taken
    def test_no_match_one_group_fail(self):
        g1, g2 = _and(_mc("a", "==", 1)), _and(_mc("b", "==", 2))
        rr = _evaluate_rule(_mr(condition_groups=[g1, g2]), {"a": 1, "b": 99})
        assert not rr.matched and rr.actions_taken == []
    def test_no_conditions_always_match(self):
        assert _evaluate_rule(_mr(condition_groups=[]), {}).matched
    def test_time_non_negative(self):
        assert _evaluate_rule(_mr(), {}).evaluation_time_ms >= 0

# ===========================================================================
# 16. evaluate() FIRST mode
# ===========================================================================
class TestEvaluateFirst:
    @pytest.fixture
    def rules(self):
        return [
            _mr("r1", priority=10,
                condition_groups=[_and(_mc("x", "==", 1))],
                actions=[{"type": "ALLOW", "code": "FIRST"}]),
            _mr("r2", priority=20,
                condition_groups=[_and(_mc("x", ">", 0))],
                actions=[{"type": "ALLOW", "code": "SECOND"}]),
        ]
    def test_stops_at_first(self, rules):
        r = evaluate({"x": 1}, rules, "p", MatchMode.FIRST)
        assert len(r.matched_rules) == 1 and r.matched_rules[0].id == "r1"
    def test_no_match_empty(self, rules):
        r = evaluate({"x": 0}, rules, "p", MatchMode.FIRST)
        assert r.matched_rules == [] and r.final_actions == []
    def test_metadata(self, rules):
        r = evaluate({"x": 1}, rules, "mypol", MatchMode.FIRST)
        assert r.policy_name == "mypol" and r.match_mode == MatchMode.FIRST
        assert r.input_facts == {"x": 1} and r.evaluation_time_ms >= 0
    def test_empty_rules(self):
        r = evaluate({"x": 1}, [], "p", MatchMode.FIRST)
        assert r.matched_rules == [] and r.all_rule_results == []
    def test_empty_facts(self, rules):
        assert evaluate({}, rules, "p", MatchMode.FIRST).matched_rules == []

# ===========================================================================
# 17. evaluate() ALL mode
# ===========================================================================
class TestEvaluateAll:
    @pytest.fixture
    def rules(self):
        return [
            _mr("r1", priority=10, condition_groups=[_and(_mc("x", ">", 0))],
                actions=[{"type": "WARN", "code": "W1"}]),
            _mr("r2", priority=20, condition_groups=[_and(_mc("x", ">", 5))],
                actions=[{"type": "DENY", "code": "D1"}]),
            _mr("r3", priority=30, condition_groups=[_and(_mc("x", "==", 999))],
                actions=[{"type": "ALLOW", "code": "A1"}]),
        ]
    def test_collects_all(self, rules):
        r = evaluate({"x": 10}, rules, "p", MatchMode.ALL)
        assert len(r.matched_rules) == 2 and {m.id for m in r.matched_rules} == {"r1", "r2"}
    def test_collects_all_actions(self, rules):
        r = evaluate({"x": 10}, rules, "p", MatchMode.ALL)
        codes = [a["code"] for a in r.final_actions]
        assert "W1" in codes and "D1" in codes
    def test_all_rule_results(self, rules):
        assert len(evaluate({"x": 10}, rules, "p", MatchMode.ALL).all_rule_results) == 3
    def test_no_matches(self, rules):
        r = evaluate({"x": 0}, rules, "p", MatchMode.ALL)
        assert r.matched_rules == [] and r.final_actions == []

# ===========================================================================
# 18. _parse_condition
# ===========================================================================
class TestParseCondition:
    def test_valid(self):
        c = _parse_condition({"field": "role", "operator": "==", "value": "admin"})
        assert c.field == "role" and c.operator == "==" and c.value == "admin"
    def test_missing_field(self):
        with pytest.raises(ValueError, match="field"):
            _parse_condition({"operator": "==", "value": "x"})
    def test_missing_operator(self):
        with pytest.raises(ValueError, match="operator"):
            _parse_condition({"field": "r", "value": "x"})
    def test_unsupported_op(self):
        with pytest.raises(ValueError, match="unsupported operator"):
            _parse_condition({"field": "r", "operator": "BETWEEN", "value": 5})
    def test_none_value_ok_for_eq(self):
        assert _parse_condition({"field": "x", "operator": "==", "value": None}).value is None
    def test_value_required_for_gt(self):
        with pytest.raises(ValueError, match="value"):
            _parse_condition({"field": "x", "operator": ">"})
    def test_non_dict_raises(self):
        with pytest.raises(ValueError, match="mapping"):
            _parse_condition("bad")
    def test_all_supported_ops(self):
        for op in ["==", "!=", ">", "<", ">=", "<=", "in", "not_in", "contains", "matches"]:
            val = [] if op in ("in", "not_in") else "x"
            assert _parse_condition({"field": "f", "operator": op, "value": val}).operator == op

# ===========================================================================
# 19. _parse_condition_group
# ===========================================================================
class TestParseConditionGroup:
    def test_list_shorthand_and(self):
        g = _parse_condition_group([{"field": "a", "operator": "==", "value": 1},
                                     {"field": "b", "operator": "==", "value": 2}])
        assert g.logic == "AND" and len(g.conditions) == 2
    def test_explicit_and(self):
        g = _parse_condition_group({"logic": "AND", "conditions": [
            {"field": "a", "operator": "==", "value": 1}]})
        assert g.logic == "AND"
    def test_explicit_or(self):
        g = _parse_condition_group({"logic": "OR", "conditions": [
            {"field": "r", "operator": "==", "value": "admin"},
            {"field": "r", "operator": "==", "value": "super"}]})
        assert g.logic == "OR" and len(g.conditions) == 2
    def test_logic_case_insensitive(self):
        g = _parse_condition_group({"logic": "or", "conditions": [
            {"field": "a", "operator": "==", "value": 1}]})
        assert g.logic == "OR"
    def test_invalid_logic_raises(self):
        with pytest.raises(ValueError, match="AND or OR"):
            _parse_condition_group({"logic": "XOR", "conditions": []})
    def test_single_dict_promoted(self):
        g = _parse_condition_group({"field": "x", "operator": "==", "value": 5})
        assert g.logic == "AND" and len(g.conditions) == 1
    def test_invalid_type_raises(self):
        with pytest.raises(ValueError):
            _parse_condition_group(42)

# ===========================================================================
# 20. _parse_rule
# ===========================================================================
class TestParseRule:
    def _min(self):
        return {"id": "r", "name": "R", "priority": 10,
                "conditions": [{"field": "x", "operator": "==", "value": 1}],
                "actions": [{"type": "ALLOW"}]}
    def test_valid(self):
        rule = _parse_rule(self._min(), 0)
        assert rule.id == "r" and rule.priority == 10 and len(rule.actions) == 1
    def test_default_id(self):
        assert _parse_rule({"actions": [{"type": "DENY"}]}, 3).id == "rule_3"
    def test_default_priority_100(self):
        assert _parse_rule({"actions": [{"type": "DENY"}]}, 0).priority == 100
    def test_no_actions_raises(self):
        with pytest.raises(ValueError, match="no actions"):
            _parse_rule({"id": "x", "actions": []}, 0)
    def test_action_missing_type_raises(self):
        with pytest.raises(ValueError, match="type"):
            _parse_rule({"id": "x", "actions": [{"code": "OK"}]}, 0)
    def test_tags_and_desc(self):
        raw = dict(self._min()); raw["tags"] = ["sec"]; raw["description"] = "d"
        rule = _parse_rule(raw, 0)
        assert rule.tags == ["sec"] and rule.description == "d"
    def test_non_dict_raises(self):
        with pytest.raises(ValueError, match="mapping"):
            _parse_rule("bad", 0)
    def test_explicit_logic_groups(self):
        raw = {"id": "mg", "conditions": [
            {"logic": "AND", "conditions": [{"field": "a", "operator": "==", "value": 1}]},
            {"logic": "OR",  "conditions": [{"field": "b", "operator": "==", "value": 2}]}],
            "actions": [{"type": "ALLOW"}]}
        rule = _parse_rule(raw, 0)
        assert len(rule.condition_groups) == 2
        assert rule.condition_groups[0].logic == "AND" and rule.condition_groups[1].logic == "OR"

# ===========================================================================
# 21. load_policy
# ===========================================================================
SIMPLE_POLICY = """\
name: SP
description: desc
match_mode: first
rules:
  - id: r1
    name: R1
    priority: 10
    conditions:
      - field: role
        operator: "=="
        value: admin
    actions:
      - type: ALLOW
        code: OK
"""

ALL_MODE_POLICY = """\
name: AM
match_mode: all
rules:
  - id: r1
    conditions:
      - field: x
        operator: ">"
        value: 0
    actions:
      - type: WARN
"""

PRIORITY_POLICY = """\
name: PR
match_mode: first
rules:
  - id: low
    priority: 100
    conditions:
      - field: x
        operator: ">"
        value: 0
    actions:
      - type: ALLOW
  - id: high
    priority: 10
    conditions:
      - field: x
        operator: ">"
        value: 0
    actions:
      - type: ALLOW
"""

REGISTRY_POLICY = """\
name: RT
match_mode: first
rules:
  - id: r1
    conditions:
      - field: v
        operator: "=="
        value: 1
    actions:
      - type: ALLOW
"""

EVAL_POLICY = """\
name: EV
match_mode: first
rules:
  - id: admin
    conditions:
      - field: role
        operator: "=="
        value: admin
    actions:
      - type: ALLOW
        code: ADMIN_OK
"""

OVERRIDE_POLICY = """\
name: OV
match_mode: first
rules:
  - id: r1
    priority: 10
    conditions:
      - field: x
        operator: ">"
        value: 0
    actions:
      - type: WARN
        code: W1
  - id: r2
    priority: 20
    conditions:
      - field: x
        operator: ">"
        value: 0
    actions:
      - type: WARN
        code: W2
"""


class TestLoadPolicy:
    def test_valid(self, tmp_p):
        (tmp_p / "s.yaml").write_text(SIMPLE_POLICY, encoding="utf-8")
        name, desc, mode, rules = load_policy(tmp_p / "s.yaml")
        assert name == "SP" and mode == MatchMode.FIRST and len(rules) == 1

    def test_all_mode(self, tmp_p):
        (tmp_p / "a.yaml").write_text(ALL_MODE_POLICY, encoding="utf-8")
        _, _, mode, _ = load_policy(tmp_p / "a.yaml")
        assert mode == MatchMode.ALL

    def test_sorted_by_priority(self, tmp_p):
        (tmp_p / "pr.yaml").write_text(PRIORITY_POLICY, encoding="utf-8")
        _, _, _, rules = load_policy(tmp_p / "pr.yaml")
        assert rules[0].id == "high" and rules[1].id == "low"

    def test_file_not_found(self, tmp_p):
        with pytest.raises(FileNotFoundError):
            load_policy(tmp_p / "ghost.yaml")

    def test_non_mapping_raises(self, tmp_p):
        (tmp_p / "bad.yaml").write_text("- a\n- b\n", encoding="utf-8")
        with pytest.raises(ValueError, match="mapping"):
            load_policy(tmp_p / "bad.yaml")

    def test_invalid_match_mode_raises(self, tmp_p):
        (tmp_p / "bm.yaml").write_text("name: X\nmatch_mode: random\nrules: []\n", encoding="utf-8")
        with pytest.raises(ValueError, match="match_mode"):
            load_policy(tmp_p / "bm.yaml")

    def test_empty_rules(self, tmp_p):
        (tmp_p / "er.yaml").write_text("name: E\nmatch_mode: first\nrules: []\n", encoding="utf-8")
        _, _, _, rules = load_policy(tmp_p / "er.yaml")
        assert rules == []

    def test_rules_not_list_raises(self, tmp_p):
        (tmp_p / "br.yaml").write_text("name: X\nmatch_mode: first\nrules:\n  id: r\n", encoding="utf-8")
        with pytest.raises(ValueError, match="list"):
            load_policy(tmp_p / "br.yaml")

    def test_name_defaults_to_stem(self, tmp_p):
        (tmp_p / "stem_pol.yaml").write_text("match_mode: first\nrules: []\n", encoding="utf-8")
        name, _, _, _ = load_policy(tmp_p / "stem_pol.yaml")
        assert name == "stem_pol"


# ===========================================================================
# 22. PolicyRegistry
# ===========================================================================
class TestPolicyRegistry:
    def test_load(self, tmp_p):
        (tmp_p / "rt.yaml").write_text(REGISTRY_POLICY, encoding="utf-8")
        name, _, _, rules = PolicyRegistry(policies_dir=tmp_p).load("rt")
        assert name == "RT" and len(rules) == 1

    def test_caches_result(self, tmp_p):
        (tmp_p / "c.yaml").write_text(REGISTRY_POLICY, encoding="utf-8")
        reg = PolicyRegistry(policies_dir=tmp_p)
        assert reg.load("c") is reg.load("c")

    def test_list_metadata(self, tmp_p):
        (tmp_p / "pa.yaml").write_text("name: PA\nmatch_mode: first\nrules: []\n", encoding="utf-8")
        (tmp_p / "pb.yaml").write_text("name: PB\nmatch_mode: all\nrules: []\n", encoding="utf-8")
        listing = PolicyRegistry(policies_dir=tmp_p).list_policies()
        names = {p["name"] for p in listing}
        assert "PA" in names and "PB" in names

    def test_list_broken_yaml_graceful(self, tmp_p):
        (tmp_p / "broken.yaml").write_text("match_mode: invalid\nrules: []\n", encoding="utf-8")
        listing = PolicyRegistry(policies_dir=tmp_p).list_policies()
        broken = next((p for p in listing if "broken" in p["file"]), None)
        assert broken and "ERROR" in broken["description"] and broken["rule_count"] == 0

    def test_evaluate(self, tmp_p):
        (tmp_p / "ev.yaml").write_text(EVAL_POLICY, encoding="utf-8")
        r = PolicyRegistry(policies_dir=tmp_p).evaluate("ev", {"role": "admin"})
        assert r.final_actions[0]["code"] == "ADMIN_OK"

    def test_evaluate_mode_override(self, tmp_p):
        (tmp_p / "ov.yaml").write_text(OVERRIDE_POLICY, encoding="utf-8")
        r = PolicyRegistry(policies_dir=tmp_p).evaluate("ov", {"x": 5}, MatchMode.ALL)
        assert len(r.matched_rules) == 2

    def test_load_nonexistent_raises(self, tmp_p):
        with pytest.raises(FileNotFoundError):
            PolicyRegistry(policies_dir=tmp_p).load("ghost")

    def test_list_empty_dir(self, tmp_p):
        assert PolicyRegistry(policies_dir=tmp_p).list_policies() == []


# ===========================================================================
# 23. Audit trail
# ===========================================================================
class TestAuditTrail:
    def test_all_rule_results_recorded(self):
        rules = [
            _mr("r1", priority=10, condition_groups=[_and(_mc("x", "==", 1))]),
            _mr("r2", priority=20, condition_groups=[_and(_mc("x", "==", 2))]),
        ]
        assert len(evaluate({"x": 1}, rules, "t", MatchMode.ALL).all_rule_results) == 2

    def test_matched_has_actions(self):
        rule = _mr("r1", condition_groups=[_and(_mc("x", "==", 1))],
                   actions=[{"type": "ALLOW", "code": "YES"}])
        r = evaluate({"x": 1}, [rule], "t", MatchMode.FIRST)
        assert r.all_rule_results[0].actions_taken == [{"type": "ALLOW", "code": "YES"}]

    def test_unmatched_no_actions(self):
        rule = _mr("r1", condition_groups=[_and(_mc("x", "==", 999))])
        r = evaluate({"x": 1}, [rule], "t", MatchMode.FIRST)
        assert r.all_rule_results[0].actions_taken == []

    def test_group_results_count(self):
        g1, g2 = _and(_mc("a", "==", 1)), _and(_mc("b", "==", 2))
        rule = _mr(condition_groups=[g1, g2])
        r = evaluate({"a": 1, "b": 2}, [rule], "t", MatchMode.FIRST)
        assert len(r.all_rule_results[0].group_results) == 2

    def test_condition_results_count(self):
        g = _and(_mc("a", "==", 1), _mc("b", ">", 5))
        rule = _mr(condition_groups=[g])
        r = evaluate({"a": 1, "b": 10}, [rule], "t", MatchMode.FIRST)
        assert len(r.all_rule_results[0].group_results[0].condition_results) == 2

    def test_failed_condition_captured(self):
        rule = _mr(condition_groups=[_and(_mc("role", "==", "admin"))])
        r = evaluate({"role": "user"}, [rule], "t", MatchMode.FIRST)
        cr = r.all_rule_results[0].group_results[0].condition_results[0]
        assert not cr.passed and cr.actual_value == "user"


# ===========================================================================
# 24. describe methods
# ===========================================================================
class TestDescribeMethods:
    def test_condition_describe(self):
        c = Condition(field="role", operator="==", value="admin")
        d = c.describe()
        assert "role" in d and "==" in d and "admin" in d

    def test_group_describe_and(self):
        g = _and(_mc("a", "==", 1), _mc("b", "==", 2))
        assert "AND" in g.describe()

    def test_group_describe_or(self):
        g = _or(_mc("x", "==", 1), _mc("x", "==", 2))
        assert "OR" in g.describe()


# ===========================================================================
# 25. MatchMode enum
# ===========================================================================
class TestMatchMode:
    def test_first(self):
        assert MatchMode.FIRST == "first" and MatchMode("first") == MatchMode.FIRST

    def test_all(self):
        assert MatchMode.ALL == "all" and MatchMode("all") == MatchMode.ALL

    def test_invalid_raises(self):
        with pytest.raises(ValueError):
            MatchMode("never")


# ===========================================================================
# 23. Audit trail
# ===========================================================================
class TestAuditTrail:
    def test_all_rule_results_recorded(self):
        rules = [
            _mr("r1", priority=10, condition_groups=[_and(_mc("x", "==", 1))]),
            _mr("r2", priority=20, condition_groups=[_and(_mc("x", "==", 2))]),
        ]
        assert len(evaluate({"x": 1}, rules, "t", MatchMode.ALL).all_rule_results) == 2

    def test_matched_has_actions(self):
        rule = _mr("r1", condition_groups=[_and(_mc("x", "==", 1))],
                   actions=[{"type": "ALLOW", "code": "YES"}])
        r = evaluate({"x": 1}, [rule], "t", MatchMode.FIRST)
        assert r.all_rule_results[0].actions_taken == [{"type": "ALLOW", "code": "YES"}]

    def test_unmatched_no_actions(self):
        rule = _mr("r1", condition_groups=[_and(_mc("x", "==", 999))])
        r = evaluate({"x": 1}, [rule], "t", MatchMode.FIRST)
        assert r.all_rule_results[0].actions_taken == []

    def test_group_results_count(self):
        g1, g2 = _and(_mc("a", "==", 1)), _and(_mc("b", "==", 2))
        rule = _mr(condition_groups=[g1, g2])
        r = evaluate({"a": 1, "b": 2}, [rule], "t", MatchMode.FIRST)
        assert len(r.all_rule_results[0].group_results) == 2

    def test_condition_results_count(self):
        g = _and(_mc("a", "==", 1), _mc("b", ">", 5))
        rule = _mr(condition_groups=[g])
        r = evaluate({"a": 1, "b": 10}, [rule], "t", MatchMode.FIRST)
        assert len(r.all_rule_results[0].group_results[0].condition_results) == 2

    def test_failed_condition_captured(self):
        rule = _mr(condition_groups=[_and(_mc("role", "==", "admin"))])
        r = evaluate({"role": "user"}, [rule], "t", MatchMode.FIRST)
        cr = r.all_rule_results[0].group_results[0].condition_results[0]
        assert not cr.passed and cr.actual_value == "user"


# ===========================================================================
# 24. describe methods
# ===========================================================================
class TestDescribeMethods:
    def test_condition_describe(self):
        c = Condition(field="role", operator="==", value="admin")
        d = c.describe()
        assert "role" in d and "==" in d and "admin" in d

    def test_group_describe_and(self):
        g = _and(_mc("a", "==", 1), _mc("b", "==", 2))
        assert "AND" in g.describe()

    def test_group_describe_or(self):
        g = _or(_mc("x", "==", 1), _mc("x", "==", 2))
        assert "OR" in g.describe()


# ===========================================================================
# 25. MatchMode enum
# ===========================================================================
class TestMatchMode:
    def test_first(self):
        assert MatchMode.FIRST == "first" and MatchMode("first") == MatchMode.FIRST

    def test_all(self):
        assert MatchMode.ALL == "all" and MatchMode("all") == MatchMode.ALL

    def test_invalid_raises(self):
        with pytest.raises(ValueError):
            MatchMode("never")


# ===========================================================================
# 26. Integration tests
# ===========================================================================
POLICIES_DIR = Path(__file__).parent.parent / "policies"


@pytest.mark.skipif(not POLICIES_DIR.exists(), reason="policies dir not found")
class TestRealPolicies:
    @pytest.fixture(autouse=True)
    def reg(self):
        self.registry = PolicyRegistry(policies_dir=POLICIES_DIR)

    def codes(self, result):
        return [a["code"] for a in result.final_actions]

    def test_blocked_country(self):
        r = self.registry.evaluate("access_control", {
            "country": "KP", "role": "user", "authenticated": True,
            "mfa_verified": True, "http_method": "GET",
            "anomaly_score": 0.1, "requests_per_minute": 10, "maintenance_mode": False})
        assert "GEO_BLOCK" in self.codes(r)

    def test_admin_without_mfa(self):
        r = self.registry.evaluate("access_control", {
            "country": "US", "role": "admin", "authenticated": True,
            "mfa_verified": False, "http_method": "POST",
            "anomaly_score": 0.0, "requests_per_minute": 5, "maintenance_mode": False})
        assert "MFA_REQUIRED" in self.codes(r)

    def test_admin_with_mfa_allowed(self):
        r = self.registry.evaluate("access_control", {
            "country": "US", "role": "admin", "authenticated": True,
            "mfa_verified": True, "http_method": "POST",
            "anomaly_score": 0.0, "requests_per_minute": 5, "maintenance_mode": False})
        assert "ALLOW_DEFAULT" in self.codes(r)

    def test_high_anomaly_escalates(self):
        r = self.registry.evaluate("access_control", {
            "country": "DE", "role": "user", "authenticated": True,
            "mfa_verified": True, "http_method": "GET",
            "anomaly_score": 0.95, "requests_per_minute": 5, "maintenance_mode": False})
        assert "HIGH_ANOMALY" in self.codes(r)

    def test_maintenance_blocks_writes(self):
        r = self.registry.evaluate("access_control", {
            "country": "US", "role": "user", "authenticated": True,
            "mfa_verified": True, "http_method": "POST",
            "anomaly_score": 0.0, "requests_per_minute": 5, "maintenance_mode": True})
        assert "MAINTENANCE_READ_ONLY" in self.codes(r)

    def test_maintenance_allows_reads(self):
        r = self.registry.evaluate("access_control", {
            "country": "US", "role": "user", "authenticated": True,
            "mfa_verified": True, "http_method": "GET",
            "anomaly_score": 0.0, "requests_per_minute": 5, "maintenance_mode": True})
        assert "MAINTENANCE_READ_ONLY" not in self.codes(r)

    def test_rate_limit_exceeded(self):
        r = self.registry.evaluate("access_control", {
            "country": "US", "role": "user", "authenticated": True,
            "mfa_verified": True, "http_method": "GET",
            "anomaly_score": 0.0, "requests_per_minute": 500, "maintenance_mode": False})
        assert "RATE_LIMIT_EXCEEDED" in self.codes(r)

    def test_unauthenticated_denied(self):
        r = self.registry.evaluate("access_control", {
            "country": "US", "role": "user", "authenticated": False,
            "mfa_verified": False, "http_method": "GET",
            "anomaly_score": 0.0, "requests_per_minute": 5, "maintenance_mode": False})
        assert "UNAUTHENTICATED" in self.codes(r)
    def test_auto_approve_small(self):
        r = self.registry.evaluate("expense_approval", {
            "amount": 12.50, "budget_remaining": 5000.0, "is_duplicate": False,
            "receipt_attached": True, "category": "office_supplies",
            "submitted_on_weekend": False})
        assert "AUTO_APPROVED" in self.codes(r)

    def test_manager_approval_mid(self):
        r = self.registry.evaluate("expense_approval", {
            "amount": 200.0, "budget_remaining": 5000.0, "is_duplicate": False,
            "receipt_attached": True, "category": "travel", "submitted_on_weekend": False})
        assert "MANAGER_APPROVAL_REQUIRED" in self.codes(r)

    def test_csuite_approval_large(self):
        r = self.registry.evaluate("expense_approval", {
            "amount": 7500.0, "budget_remaining": 50000.0, "is_duplicate": False,
            "receipt_attached": True, "category": "equipment", "submitted_on_weekend": False})
        assert "CSUITE_APPROVAL_REQUIRED" in self.codes(r)

    def test_duplicate_flagged(self):
        r = self.registry.evaluate("expense_approval", {
            "amount": 45.0, "budget_remaining": 5000.0, "is_duplicate": True,
            "receipt_attached": True, "category": "meals", "submitted_on_weekend": False})
        assert "DUPLICATE_SUBMISSION" in self.codes(r)

    def test_zero_budget_denied(self):
        r = self.registry.evaluate("expense_approval", {
            "amount": 30.0, "budget_remaining": 0, "is_duplicate": False,
            "receipt_attached": True, "category": "office_supplies",
            "submitted_on_weekend": False})
        assert "ZERO_BUDGET" in self.codes(r)

    def test_missing_receipt(self):
        r = self.registry.evaluate("expense_approval", {
            "amount": 100.0, "budget_remaining": 5000.0, "is_duplicate": False,
            "receipt_attached": False, "category": "travel", "submitted_on_weekend": False})
        assert "RECEIPT_REQUIRED" in self.codes(r)
    def test_low_coverage_blocked(self):
        r = self.registry.evaluate("deployment_gate", {
            "environment": "production", "test_coverage_pct": 65,
            "approval_count": 3, "day_of_week": "Monday", "hour_of_day": 10,
            "all_checks_passed": True, "cve_count": 0, "security_scan_passed": True,
            "diff_lines_changed": 100, "changelog_updated": True,
            "rollback_plan_documented": True})
        assert "LOW_TEST_COVERAGE" in self.codes(r)

    def test_friday_freeze_blocked(self):
        r = self.registry.evaluate("deployment_gate", {
            "environment": "production", "test_coverage_pct": 90,
            "approval_count": 3, "day_of_week": "Friday", "hour_of_day": 17,
            "all_checks_passed": True, "cve_count": 0, "security_scan_passed": True,
            "diff_lines_changed": 100, "changelog_updated": True,
            "rollback_plan_documented": True})
        assert "DEPLOY_FREEZE_WINDOW" in self.codes(r)

    def test_staging_auto_approved(self):
        r = self.registry.evaluate("deployment_gate", {
            "environment": "staging", "test_coverage_pct": 92,
            "approval_count": 1, "day_of_week": "Tuesday", "hour_of_day": 11,
            "all_checks_passed": True, "cve_count": 0, "security_scan_passed": True,
            "diff_lines_changed": 150, "changelog_updated": False,
            "rollback_plan_documented": False})
        assert "AUTO_APPROVED_STAGING" in self.codes(r)

    def test_cve_without_scan_blocked(self):
        r = self.registry.evaluate("deployment_gate", {
            "environment": "production", "test_coverage_pct": 90,
            "approval_count": 3, "day_of_week": "Monday", "hour_of_day": 10,
            "all_checks_passed": True, "cve_count": 3, "security_scan_passed": False,
            "diff_lines_changed": 100, "changelog_updated": True,
            "rollback_plan_documented": True})
        assert "CVE_SCAN_REQUIRED" in self.codes(r)

    def test_insufficient_approvals(self):
        r = self.registry.evaluate("deployment_gate", {
            "environment": "production", "test_coverage_pct": 90,
            "approval_count": 1, "day_of_week": "Monday", "hour_of_day": 10,
            "all_checks_passed": True, "cve_count": 0, "security_scan_passed": True,
            "diff_lines_changed": 100, "changelog_updated": True,
            "rollback_plan_documented": True})
        assert "INSUFFICIENT_APPROVALS" in self.codes(r)

    def test_multiple_failures_all_mode(self):
        r = self.registry.evaluate("deployment_gate", {
            "environment": "production", "test_coverage_pct": 50,
            "approval_count": 0, "day_of_week": "Friday", "hour_of_day": 18,
            "all_checks_passed": False, "cve_count": 5, "security_scan_passed": False,
            "diff_lines_changed": 5000, "changelog_updated": False,
            "rollback_plan_documented": False})
        codes = self.codes(r)
        assert len(r.matched_rules) > 1
        assert "LOW_TEST_COVERAGE" in codes and "CVE_SCAN_REQUIRED" in codes

# ===========================================================================
# 27. Edge cases
# ===========================================================================
class TestEdgeCases:
    def test_none_gt_error(self):
        r = evaluate_condition(_mc("v", ">", 10), {"v": None})
        assert not r.passed and r.error

    def test_empty_string_equals_empty(self):
        assert evaluate_condition(_mc("n", "==", ""), {"n": ""}).passed

    def test_zero_equals_zero(self):
        assert evaluate_condition(_mc("c", "==", 0), {"c": 0}).passed

    def test_false_neq_true(self):
        assert evaluate_condition(_mc("f", "!=", True), {"f": False}).passed

    def test_large_list_in(self):
        assert evaluate_condition(_mc("n", "in", list(range(10000))), {"n": 9999}).passed

    def test_float_boundary_gt(self):
        assert evaluate_condition(_mc("s", ">", 0.8), {"s": 0.8000000001}).passed

    def test_no_cond_rule_catch_all(self):
        rule = _mr(condition_groups=[], actions=[{"type": "ALLOW", "code": "DEFAULT"}])
        r = evaluate({"x": 1}, [rule], "catch", MatchMode.FIRST)
        assert len(r.matched_rules) == 1 and r.final_actions[0]["code"] == "DEFAULT"

    def test_multi_action_rule(self):
        rule = _mr(actions=[{"type": "WARN", "code": "W"}, {"type": "DENY", "code": "D"}],
                   condition_groups=[])
        r = evaluate({}, [rule], "m", MatchMode.FIRST)
        codes = [a["code"] for a in r.final_actions]
        assert "W" in codes and "D" in codes

    def test_contains_empty_list_false(self):
        assert not evaluate_condition(_mc("i", "contains", "x"), {"i": []}).passed

    def test_in_mixed_types(self):
        assert evaluate_condition(_mc("v", "in", [1, "two", 3.0]), {"v": "two"}).passed
