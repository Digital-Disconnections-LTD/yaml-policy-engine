"""
Flask API wrapper for the Policy Decision Table Engine.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request
from flask_cors import CORS

from policy_engine import MatchMode, PolicyRegistry

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

app = Flask(__name__)
CORS(app)

POLICIES_DIR = Path(__file__).parent / "policies"
registry = PolicyRegistry(policies_dir=POLICIES_DIR)


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------

def _serialize_condition(condition: Any) -> dict:
    return {
        "field": condition.field,
        "operator": condition.operator,
        "value": condition.value,
    }


def _serialize_condition_group(group: Any) -> dict:
    return {
        "logic": group.logic,
        "conditions": [_serialize_condition(c) for c in group.conditions],
    }


def _serialize_rule(rule: Any) -> dict:
    return {
        "id": rule.id,
        "name": rule.name,
        "priority": rule.priority,
        "description": rule.description,
        "tags": rule.tags,
        "condition_groups": [_serialize_condition_group(g) for g in rule.condition_groups],
        "actions": rule.actions,
    }


def _serialize_condition_result(cr: Any) -> dict:
    return {
        "field": cr.condition.field,
        "operator": cr.condition.operator,
        "expected": cr.condition.value,
        "actual": cr.actual_value,
        "passed": cr.passed,
        "error": cr.error,
    }


def _serialize_group_result(gr: Any) -> dict:
    return {
        "logic": gr.group.logic,
        "passed": gr.passed,
        "condition_results": [_serialize_condition_result(cr) for cr in gr.condition_results],
    }


def _serialize_rule_result(rr: Any) -> dict:
    return {
        "rule_id": rr.rule.id,
        "rule_name": rr.rule.name,
        "priority": rr.rule.priority,
        "matched": rr.matched,
        "evaluation_time_ms": rr.evaluation_time_ms,
        "actions_taken": rr.actions_taken,
        "group_results": [_serialize_group_result(gr) for gr in rr.group_results],
    }


def _serialize_evaluation_result(result: Any) -> dict:
    return {
        "policy_name": result.policy_name,
        "match_mode": result.match_mode.value,
        "input_facts": result.input_facts,
        "evaluation_time_ms": result.evaluation_time_ms,
        "matched_rules": [_serialize_rule(r) for r in result.matched_rules],
        "final_actions": result.final_actions,
        "rule_results": [_serialize_rule_result(rr) for rr in result.all_rule_results],
    }


# ---------------------------------------------------------------------------
# Error helpers
# ---------------------------------------------------------------------------

def _error(message: str, status: int) -> tuple:
    return jsonify({"error": message}), status


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/policies", methods=["GET"])
def list_policies():
    if not POLICIES_DIR.exists():
        return jsonify([])

    try:
        policies = registry.list_policies()
        return jsonify(policies)
    except Exception as exc:
        return _error(f"Failed to list policies: {exc}", 500)


@app.route("/api/policies/<string:name>", methods=["GET"])
def get_policy(name: str):
    if not name or not name.replace("_", "").replace("-", "").isalnum():
        return _error("Invalid policy name. Use only letters, numbers, hyphens, and underscores.", 400)

    if not POLICIES_DIR.exists():
        return _error("Policies directory not found.", 500)

    try:
        policy_name, description, match_mode, rules = registry.load(name)
    except FileNotFoundError:
        return _error(f"Policy '{name}' not found.", 404)
    except ValueError as exc:
        return _error(f"Policy '{name}' is invalid: {exc}", 422)
    except Exception as exc:
        return _error(f"Failed to load policy '{name}': {exc}", 500)

    return jsonify({
        "name": policy_name,
        "file": f"{name}.yaml",
        "description": description,
        "match_mode": match_mode.value,
        "rule_count": len(rules),
        "rules": [_serialize_rule(r) for r in rules],
    })


@app.route("/api/evaluate", methods=["POST"])
def evaluate_policy():
    if not request.is_json:
        return _error("Request must have Content-Type: application/json.", 415)

    body = request.get_json(silent=True)
    if body is None:
        return _error("Request body is not valid JSON.", 400)

    policy_name = body.get("policy")
    if not policy_name:
        return _error("Missing required field: 'policy'.", 400)
    if not isinstance(policy_name, str):
        return _error("Field 'policy' must be a string.", 400)
    if not policy_name.replace("_", "").replace("-", "").isalnum():
        return _error("Invalid policy name. Use only letters, numbers, hyphens, and underscores.", 400)

    facts = body.get("facts")
    if facts is None:
        return _error("Missing required field: 'facts'.", 400)
    if not isinstance(facts, dict):
        return _error("Field 'facts' must be a JSON object.", 400)

    mode_raw = body.get("mode")
    mode_override: MatchMode | None = None
    if mode_raw is not None:
        if not isinstance(mode_raw, str):
            return _error("Field 'mode' must be a string ('first' or 'all').", 400)
        mode_raw_lower = mode_raw.lower()
        if mode_raw_lower not in ("first", "all"):
            return _error("Field 'mode' must be 'first' or 'all'.", 400)
        mode_override = MatchMode(mode_raw_lower)

    if not POLICIES_DIR.exists():
        return _error("Policies directory not found.", 500)

    try:
        result = registry.evaluate(policy_name, facts, mode_override)
    except FileNotFoundError:
        return _error(f"Policy '{policy_name}' not found.", 404)
    except ValueError as exc:
        return _error(f"Policy '{policy_name}' is invalid: {exc}", 422)
    except Exception as exc:
        return _error(f"Evaluation failed: {exc}", 500)

    return jsonify(_serialize_evaluation_result(result))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
