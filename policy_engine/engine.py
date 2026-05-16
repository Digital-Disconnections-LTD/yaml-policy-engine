"""
Policy Decision Table Engine
=============================
Loads YAML policy files and evaluates conditions against input facts.
Supports AND/OR logic, priority ordering, first-match and all-match modes,
and a full audit trail.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

class MatchMode(str, Enum):
    FIRST = "first"
    ALL = "all"


@dataclass
class Condition:
    field: str
    operator: str
    value: Any

    def describe(self) -> str:
        return f"{self.field} {self.operator} {self.value!r}"


@dataclass
class ConditionGroup:
    """A group of conditions combined with AND or OR logic."""
    logic: str  # "AND" | "OR"
    conditions: list[Condition]

    def describe(self) -> str:
        sep = f" {self.logic} "
        return sep.join(c.describe() for c in self.conditions)


@dataclass
class Rule:
    id: str
    name: str
    priority: int
    condition_groups: list[ConditionGroup]   # groups are ANDed together
    actions: list[dict[str, Any]]
    description: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class ConditionResult:
    condition: Condition
    passed: bool
    actual_value: Any
    error: str | None = None

    def describe(self) -> str:
        status = "PASS" if self.passed else "FAIL"
        if self.error:
            return f"[{status}] {self.condition.describe()} (error: {self.error})"
        return f"[{status}] {self.condition.describe()} (actual={self.actual_value!r})"


@dataclass
class GroupResult:
    group: ConditionGroup
    passed: bool
    condition_results: list[ConditionResult]


@dataclass
class RuleResult:
    rule: Rule
    matched: bool
    group_results: list[GroupResult]
    actions_taken: list[dict[str, Any]]
    evaluation_time_ms: float


@dataclass
class EvaluationResult:
    policy_name: str
    match_mode: MatchMode
    input_facts: dict[str, Any]
    matched_rules: list[Rule]
    all_rule_results: list[RuleResult]
    final_actions: list[dict[str, Any]]
    evaluation_time_ms: float


# ---------------------------------------------------------------------------
# Operator evaluation
# ---------------------------------------------------------------------------

SUPPORTED_OPERATORS = {
    "==", "!=", ">", "<", ">=", "<=",
    "in", "not_in", "contains", "matches",
}


def _coerce(value: Any, reference: Any) -> Any:
    """Try to coerce value to the same type as reference for comparison."""
    if reference is None:
        return value
    try:
        if isinstance(reference, bool):
            if isinstance(value, str):
                return value.lower() in ("true", "1", "yes")
            return bool(value)
        if isinstance(reference, int) and not isinstance(reference, bool):
            return int(value)
        if isinstance(reference, float):
            return float(value)
    except (ValueError, TypeError):
        pass
    return value


def evaluate_condition(condition: Condition, facts: dict[str, Any]) -> ConditionResult:
    """
    Evaluate a single condition against a dict of facts.
    Supports nested field access via dot notation (e.g. "user.role").
    """
    # Resolve nested field
    actual: Any = facts
    for part in condition.field.split("."):
        if isinstance(actual, dict):
            if part not in actual:
                return ConditionResult(
                    condition=condition,
                    passed=False,
                    actual_value=None,
                    error=f"field '{condition.field}' not found in facts",
                )
            actual = actual[part]
        else:
            return ConditionResult(
                condition=condition,
                passed=False,
                actual_value=None,
                error=f"cannot traverse into non-dict at '{part}'",
            )

    op = condition.operator
    ref = condition.value

    try:
        if op == "==":
            coerced = _coerce(actual, ref)
            passed = coerced == ref
        elif op == "!=":
            coerced = _coerce(actual, ref)
            passed = coerced != ref
        elif op == ">":
            passed = float(actual) > float(ref)
        elif op == "<":
            passed = float(actual) < float(ref)
        elif op == ">=":
            passed = float(actual) >= float(ref)
        elif op == "<=":
            passed = float(actual) <= float(ref)
        elif op == "in":
            if not isinstance(ref, list):
                return ConditionResult(
                    condition=condition,
                    passed=False,
                    actual_value=actual,
                    error=f"operator 'in' requires a list value, got {type(ref).__name__}",
                )
            passed = actual in ref
        elif op == "not_in":
            if not isinstance(ref, list):
                return ConditionResult(
                    condition=condition,
                    passed=False,
                    actual_value=actual,
                    error=f"operator 'not_in' requires a list value, got {type(ref).__name__}",
                )
            passed = actual not in ref
        elif op == "contains":
            if isinstance(actual, (list, str)):
                passed = ref in actual
            elif isinstance(actual, dict):
                passed = ref in actual
            else:
                return ConditionResult(
                    condition=condition,
                    passed=False,
                    actual_value=actual,
                    error=f"operator 'contains' requires list/str/dict, got {type(actual).__name__}",
                )
        elif op == "matches":
            if not isinstance(actual, str):
                return ConditionResult(
                    condition=condition,
                    passed=False,
                    actual_value=actual,
                    error=f"operator 'matches' requires a string field, got {type(actual).__name__}",
                )
            try:
                passed = bool(re.search(str(ref), actual))
            except re.error as exc:
                return ConditionResult(
                    condition=condition,
                    passed=False,
                    actual_value=actual,
                    error=f"invalid regex pattern: {exc}",
                )
        else:
            return ConditionResult(
                condition=condition,
                passed=False,
                actual_value=actual,
                error=f"unknown operator '{op}'",
            )
    except (TypeError, ValueError) as exc:
        return ConditionResult(
            condition=condition,
            passed=False,
            actual_value=actual,
            error=f"comparison error: {exc}",
        )

    return ConditionResult(condition=condition, passed=passed, actual_value=actual)


# ---------------------------------------------------------------------------
# YAML schema parsing
# ---------------------------------------------------------------------------

def _parse_condition(raw: dict[str, Any]) -> Condition:
    """
    Parse a raw YAML condition dict.

    Expected schema:
        field: user.role
        operator: ==
        value: admin
    """
    if not isinstance(raw, dict):
        raise ValueError(f"condition must be a mapping, got {type(raw).__name__}: {raw!r}")

    field_name = raw.get("field")
    operator = raw.get("operator")
    value = raw.get("value")

    if not field_name:
        raise ValueError(f"condition missing required key 'field': {raw!r}")
    if not operator:
        raise ValueError(f"condition missing required key 'operator': {raw!r}")
    if operator not in SUPPORTED_OPERATORS:
        raise ValueError(
            f"unsupported operator '{operator}'. "
            f"Supported: {', '.join(sorted(SUPPORTED_OPERATORS))}"
        )
    if value is None and operator not in ("==", "!="):
        raise ValueError(f"condition 'value' is required for operator '{operator}'")

    return Condition(field=field_name, operator=operator, value=value)


def _parse_condition_group(raw: Any) -> ConditionGroup:
    """
    Parse a condition group.

    Two formats supported:

    Shorthand (implicit AND):
        - field: x
          operator: ==
          value: y

    Explicit group:
        logic: OR
        conditions:
          - field: x
            operator: ==
            value: y
    """
    if isinstance(raw, list):
        # Shorthand: list of conditions → implicit AND
        return ConditionGroup(
            logic="AND",
            conditions=[_parse_condition(c) for c in raw],
        )

    if isinstance(raw, dict):
        if "logic" in raw:
            logic = str(raw["logic"]).upper()
            if logic not in ("AND", "OR"):
                raise ValueError(f"condition group 'logic' must be AND or OR, got '{logic}'")
            conditions_raw = raw.get("conditions", [])
            if not isinstance(conditions_raw, list):
                raise ValueError("condition group 'conditions' must be a list")
            return ConditionGroup(
                logic=logic,
                conditions=[_parse_condition(c) for c in conditions_raw],
            )
        # Single condition dict promoted to a group
        return ConditionGroup(logic="AND", conditions=[_parse_condition(raw)])

    raise ValueError(f"cannot parse condition group from {type(raw).__name__}: {raw!r}")


def _parse_rule(raw: dict[str, Any], rule_index: int) -> Rule:
    """Parse a single rule from the YAML structure."""
    if not isinstance(raw, dict):
        raise ValueError(f"rule #{rule_index} must be a mapping")

    rule_id = str(raw.get("id", f"rule_{rule_index}"))
    name = str(raw.get("name", rule_id))
    priority = int(raw.get("priority", 100))
    description = str(raw.get("description", ""))
    tags = list(raw.get("tags", []))

    # conditions: can be a list (shorthand AND group) or a list of groups
    conditions_raw = raw.get("conditions", [])
    actions_raw = raw.get("actions", [])

    if not actions_raw:
        raise ValueError(f"rule '{rule_id}' has no actions defined")

    # Detect whether conditions_raw is:
    #   a) A list of condition dicts    → single AND group (shorthand)
    #   b) A list of group dicts        → multiple groups (ANDed between them)
    condition_groups: list[ConditionGroup] = []

    if isinstance(conditions_raw, list) and conditions_raw:
        first = conditions_raw[0]
        if isinstance(first, dict) and "logic" in first:
            # List of explicit groups
            for g in conditions_raw:
                condition_groups.append(_parse_condition_group(g))
        elif isinstance(first, dict) and "field" in first:
            # Shorthand: list of condition dicts → single AND group
            condition_groups.append(
                ConditionGroup(
                    logic="AND",
                    conditions=[_parse_condition(c) for c in conditions_raw],
                )
            )
        else:
            # Fallback: treat each item as a group
            for g in conditions_raw:
                condition_groups.append(_parse_condition_group(g))
    elif isinstance(conditions_raw, dict):
        condition_groups.append(_parse_condition_group(conditions_raw))

    # Parse actions
    actions: list[dict[str, Any]] = []
    for act in actions_raw:
        if not isinstance(act, dict):
            raise ValueError(f"rule '{rule_id}': each action must be a mapping")
        if "type" not in act:
            raise ValueError(f"rule '{rule_id}': action missing required key 'type'")
        actions.append(dict(act))

    return Rule(
        id=rule_id,
        name=name,
        priority=priority,
        condition_groups=condition_groups,
        actions=actions,
        description=description,
        tags=tags,
    )


def load_policy(path: Path) -> tuple[str, str, MatchMode, list[Rule]]:
    """
    Load and parse a YAML policy file.

    Returns:
        (policy_name, description, match_mode, rules)
    """
    if not path.exists():
        raise FileNotFoundError(f"policy file not found: {path}")

    with path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)

    if not isinstance(raw, dict):
        raise ValueError(f"policy file must be a YAML mapping, got {type(raw).__name__}")

    policy_name = str(raw.get("name", path.stem))
    description = str(raw.get("description", ""))
    match_mode_raw = str(raw.get("match_mode", "first")).lower()

    try:
        match_mode = MatchMode(match_mode_raw)
    except ValueError:
        raise ValueError(
            f"invalid match_mode '{match_mode_raw}'. Must be 'first' or 'all'."
        )

    rules_raw = raw.get("rules", [])
    if not isinstance(rules_raw, list):
        raise ValueError("policy 'rules' must be a list")

    rules: list[Rule] = []
    for idx, rule_raw in enumerate(rules_raw):
        rules.append(_parse_rule(rule_raw, idx))

    # Sort by priority ascending (lower number = higher priority)
    rules.sort(key=lambda r: r.priority)

    return policy_name, description, match_mode, rules


# ---------------------------------------------------------------------------
# Evaluation engine
# ---------------------------------------------------------------------------

def _evaluate_group(group: ConditionGroup, facts: dict[str, Any]) -> GroupResult:
    results = [evaluate_condition(c, facts) for c in group.conditions]

    if group.logic == "AND":
        passed = all(r.passed for r in results)
    else:  # OR
        passed = any(r.passed for r in results)

    return GroupResult(group=group, passed=passed, condition_results=results)


def _evaluate_rule(rule: Rule, facts: dict[str, Any]) -> RuleResult:
    start = time.perf_counter()

    group_results = [_evaluate_group(g, facts) for g in rule.condition_groups]

    # All groups must pass (groups are ANDed)
    matched = bool(group_results) and all(gr.passed for gr in group_results)

    # If no condition groups defined, rule always matches
    if not rule.condition_groups:
        matched = True

    elapsed_ms = (time.perf_counter() - start) * 1000

    return RuleResult(
        rule=rule,
        matched=matched,
        group_results=group_results,
        actions_taken=rule.actions if matched else [],
        evaluation_time_ms=elapsed_ms,
    )


def evaluate(
    facts: dict[str, Any],
    rules: list[Rule],
    policy_name: str,
    match_mode: MatchMode = MatchMode.FIRST,
) -> EvaluationResult:
    """
    Evaluate input facts against a list of rules.

    Args:
        facts:       Input facts dict.
        rules:       List of Rule objects (pre-sorted by priority).
        policy_name: Name of the policy for the result.
        match_mode:  FIRST (stop at first match) or ALL (collect all matches).

    Returns:
        EvaluationResult with matched rules, actions, and full audit trail.
    """
    start = time.perf_counter()

    all_rule_results: list[RuleResult] = []
    matched_rules: list[Rule] = []
    final_actions: list[dict[str, Any]] = []

    for rule in rules:
        rule_result = _evaluate_rule(rule, facts)
        all_rule_results.append(rule_result)

        if rule_result.matched:
            matched_rules.append(rule)
            final_actions.extend(rule_result.actions_taken)

            if match_mode == MatchMode.FIRST:
                break

    elapsed_ms = (time.perf_counter() - start) * 1000

    return EvaluationResult(
        policy_name=policy_name,
        match_mode=match_mode,
        input_facts=facts,
        matched_rules=matched_rules,
        all_rule_results=all_rule_results,
        final_actions=final_actions,
        evaluation_time_ms=elapsed_ms,
    )


# ---------------------------------------------------------------------------
# Policy registry — loads all policies from a directory
# ---------------------------------------------------------------------------

@dataclass
class PolicyRegistry:
    policies_dir: Path
    _cache: dict[str, tuple[str, str, MatchMode, list[Rule]]] = field(
        default_factory=dict, repr=False
    )

    def load(self, policy_name: str) -> tuple[str, str, MatchMode, list[Rule]]:
        """Load a policy by name (filename without extension)."""
        if policy_name in self._cache:
            return self._cache[policy_name]

        path = self.policies_dir / f"{policy_name}.yaml"
        result = load_policy(path)
        self._cache[policy_name] = result
        return result

    def list_policies(self) -> list[dict[str, Any]]:
        """Return metadata for all .yaml files in the policies directory."""
        info = []
        for yaml_file in sorted(self.policies_dir.glob("*.yaml")):
            try:
                name, description, match_mode, rules = self.load(yaml_file.stem)
                info.append(
                    {
                        "file": yaml_file.name,
                        "name": name,
                        "description": description,
                        "match_mode": match_mode.value,
                        "rule_count": len(rules),
                    }
                )
            except Exception as exc:
                info.append(
                    {
                        "file": yaml_file.name,
                        "name": yaml_file.stem,
                        "description": f"ERROR: {exc}",
                        "match_mode": "unknown",
                        "rule_count": 0,
                    }
                )
        return info

    def evaluate(
        self,
        policy_name: str,
        facts: dict[str, Any],
        match_mode_override: MatchMode | None = None,
    ) -> EvaluationResult:
        """Load a policy and evaluate the given facts against it."""
        name, _desc, match_mode, rules = self.load(policy_name)
        if match_mode_override is not None:
            match_mode = match_mode_override
        return evaluate(facts, rules, name, match_mode)
