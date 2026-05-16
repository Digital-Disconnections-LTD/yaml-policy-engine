"""
Policy Decision Table Engine
=============================
Loads YAML policy files and evaluates conditions against input facts.
Supports AND/OR logic, priority ordering, first-match and all-match modes,
and a full audit trail.
"""

from policy_engine.engine import (
    MatchMode,
    Condition,
    ConditionGroup,
    Rule,
    ConditionResult,
    GroupResult,
    RuleResult,
    EvaluationResult,
    PolicyRegistry,
    SUPPORTED_OPERATORS,
    _coerce,
    evaluate_condition,
    _parse_condition,
    _parse_condition_group,
    _parse_rule,
    load_policy,
    _evaluate_group,
    _evaluate_rule,
    evaluate,
)

__version__ = "1.0.0"

__all__ = [
    "MatchMode",
    "Condition",
    "ConditionGroup",
    "Rule",
    "ConditionResult",
    "GroupResult",
    "RuleResult",
    "EvaluationResult",
    "PolicyRegistry",
    "SUPPORTED_OPERATORS",
    "_coerce",
    "evaluate_condition",
    "_parse_condition",
    "_parse_condition_group",
    "_parse_rule",
    "load_policy",
    "_evaluate_group",
    "_evaluate_rule",
    "evaluate",
    "__version__",
]
