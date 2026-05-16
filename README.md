# yaml-policy-engine

[![PyPI version](https://img.shields.io/pypi/v/yaml-policy-engine.svg)](https://pypi.org/project/yaml-policy-engine/)
[![Python versions](https://img.shields.io/pypi/pyversions/yaml-policy-engine.svg)](https://pypi.org/project/yaml-policy-engine/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen.svg)](https://github.com/yourusername/policy-engine)

A YAML-driven policy decision table engine with a rich terminal CLI.

---

## Overview

`yaml-policy-engine` lets you encode business rules as YAML decision tables and evaluate them against input facts at runtime. Rules support **AND/OR condition logic**, **priority ordering**, **first-match and all-match modes**, and produce a **full audit trail** of every rule evaluation. The built-in CLI renders results in a rich terminal UI; a Python API is available for embedding the engine in your own code.

Typical use cases include CI/CD deployment gates, API access control, expense approval routing, compliance checks, and any workflow that needs auditable, human-readable rule definitions.

---

## Installation

```bash
pip install yaml-policy-engine
```

Python 3.9 through 3.13 is supported.

---

## Quick Start

Create a policy file `policies/my_policy.yaml`:

```yaml
name: My Policy
description: A simple access control example
match_mode: first

rules:
  - id: block_unauthenticated
    name: Block Unauthenticated Users
    priority: 10
    conditions:
      - field: authenticated
        operator: "=="
        value: false
    actions:
      - type: DENY
        reason: User is not authenticated
        code: NOT_AUTHENTICATED

  - id: allow_default
    name: Allow Authenticated Users
    priority: 100
    conditions:
      - field: authenticated
        operator: "=="
        value: true
    actions:
      - type: ALLOW
        reason: Authenticated user permitted
        code: ALLOW_DEFAULT
```

Evaluate it from the command line (the CLI looks for a `policies/` folder in the current directory):

```bash
policy-engine evaluate --policy my_policy --input '{"authenticated": true}'
```

To use the bundled example policies (no extra files needed after installation):

```bash
# List all available policies
policy-engine list

# Evaluate the bundled access control policy
policy-engine evaluate \
    --policy access_control \
    --input '{"role":"admin","mfa_verified":true,"country":"US","authenticated":true,"http_method":"GET","anomaly_score":0.1,"requests_per_minute":5,"maintenance_mode":false}'

# Machine-readable JSON output
policy-engine evaluate \
    --policy access_control \
    --input '{"role":"admin","mfa_verified":true,"country":"US","authenticated":true,"http_method":"GET","anomaly_score":0.0,"requests_per_minute":5,"maintenance_mode":false}' \
    --json
```

---

## Operator Reference

| Operator   | Description                                    | Example value in YAML            |
|------------|------------------------------------------------|----------------------------------|
| `==`       | Equals                                         | `value: admin`                   |
| `!=`       | Not equals                                     | `value: banned`                  |
| `>`        | Greater than (numeric)                         | `value: 0.8`                     |
| `<`        | Less than (numeric)                            | `value: 50`                      |
| `>=`       | Greater than or equal (numeric)                | `value: 80`                      |
| `<=`       | Less than or equal (numeric)                   | `value: 17`                      |
| `in`       | Value is in a list                             | `value: [US, CA, GB]`            |
| `not_in`   | Value is not in a list                         | `value: [KP, IR]`                |
| `contains` | List, string, or dict contains a value         | `value: urgent`                  |
| `matches`  | String matches a regex pattern                 | `value: ".*@corp\.com$"`       |

Notes:
- Numeric operators (`>`, `<`, `>=`, `<=`) coerce the fact value to `float` before comparing.
- `in` and `not_in` require the policy `value` to be a YAML list.
- `matches` uses Python `re.search` (partial match); anchor with `^` and `$` for full-string matching.
- `contains` works on lists (item in list), strings (substring), and dicts (key exists).

---

## Policy Structure

Full annotated schema:

```yaml
name: Policy Display Name          # Required. Human-readable name.
description: Optional description  # Optional.
match_mode: first                  # "first" or "all". Default: first.

rules:
  - id: unique_rule_id             # Required. Used in audit output and JSON results.
    name: Human-Readable Name      # Optional. Defaults to id.
    priority: 10                   # Optional. Lower number = higher priority. Default: 100.
    description: Optional detail   # Optional.
    tags: [tag1, tag2]             # Optional labels.

    conditions:
      # Shorthand: a flat list of conditions is a single AND group (all must pass).
      - field: role                # Dot notation for nested fields: "user.profile.role"
        operator: "=="
        value: admin

      - field: authenticated
        operator: "=="
        value: true

      # Explicit group with OR logic (any condition in this group must pass).
      - logic: OR
        conditions:
          - field: anomaly_score
            operator: ">"
            value: 0.8
          - field: flagged
            operator: "=="
            value: true

    # Multiple groups are ANDed: every group must pass for the rule to match.

    actions:
      - type: DENY                 # ALLOW | DENY | ESCALATE | REQUIRE_ACTION | WARN
        reason: Shown in UI and audit trail
        code: MACHINE_READABLE_CODE
        # Any extra key-value pairs are passed through as action metadata.
        notify_team: security
```

### Condition logic summary

- A flat list under `conditions:` is a single **AND** group -- all conditions must pass.
- A group entry with `logic: OR` means **any** condition in the group must pass.
- When multiple groups are present they are **ANDed** -- every group must pass.

### Match modes

| Mode    | Behavior                                                                        |
|---------|---------------------------------------------------------------------------------|
| `first` | Stop at the first matching rule (ordered by priority). Good for routing.        |
| `all`   | Evaluate every rule and collect all matches. Good for compliance/audit checks.  |

---

## CLI Reference

After `pip install yaml-policy-engine`, the `policy-engine` command is available on your PATH.

### `evaluate` -- Run a policy against input facts

```
policy-engine evaluate --policy NAME --input 'JSON' [--mode first|all] [--json]
```

| Flag       | Required | Description                                         |
|------------|----------|-----------------------------------------------------|
| `--policy` | Yes      | Policy filename stem (e.g. `access_control`)        |
| `--input`  | Yes      | Input facts as a JSON object string                 |
| `--mode`   | No       | Override the policy match_mode at runtime           |
| `--json`   | No       | Emit machine-readable JSON instead of the rich UI   |

```bash
# Rich terminal output
policy-engine evaluate \
    --policy access_control \
    --input '{"role":"admin","mfa_verified":false,"country":"US","authenticated":true,"http_method":"POST","anomaly_score":0.1,"requests_per_minute":5,"maintenance_mode":false}'

# Force all-match mode, get JSON output for CI
policy-engine evaluate \
    --policy deployment_gate \
    --input '{"environment":"production","test_coverage_pct":65,"approval_count":3,"day_of_week":"Monday","hour_of_day":10,"all_checks_passed":true,"cve_count":0,"security_scan_passed":true,"diff_lines_changed":100,"changelog_updated":true,"rollback_plan_documented":true}' \
    --mode all --json
```

### `list` -- List all available policies

```
policy-engine list [--json]
```

Displays name, match mode, rule count, and description for every discoverable policy. With `--json`, returns a JSON array.

```bash
policy-engine list
policy-engine list --json
```

### `inspect` -- Show all rules in a policy

```
policy-engine inspect --policy NAME [--json]
```

Prints each rule's conditions and actions in a formatted panel. With `--json`, returns the full policy structure.

```bash
policy-engine inspect --policy deployment_gate
policy-engine inspect --policy expense_approval --json
```

### `test` -- Run built-in test scenarios

```
policy-engine test [--policy NAME|all] [--json]
```

Runs the built-in test suite against the bundled policies. Reports pass/fail per scenario with expected vs. actual action types and codes.

```bash
# Test a specific bundled policy
policy-engine test --policy expense_approval

# Test all bundled policies
policy-engine test --policy all

# JSON output for CI integration
policy-engine test --policy all --json
```

### Policy file discovery order

The CLI searches for policy files in this order:

1. `./policies/` in the current working directory (your own policies take precedence)
2. Bundled policies inside the installed package (`policy_engine/policies/`)
3. `policies/` relative to the source file (development / editable install)

---

## Programmatic API

```python
from pathlib import Path
from policy_engine import PolicyRegistry, MatchMode

# Use the bundled example policies (no external files needed)
import importlib.resources as pkg_resources
bundled_dir = Path(str(pkg_resources.files("policy_engine") / "policies"))
registry = PolicyRegistry(policies_dir=bundled_dir)

# Or point at your own policies directory
registry = PolicyRegistry(policies_dir=Path("./policies"))

# --- Evaluate a policy ---
result = registry.evaluate(
    "access_control",
    facts={
        "role": "admin",
        "mfa_verified": True,
        "country": "US",
        "authenticated": True,
        "http_method": "POST",
        "anomaly_score": 0.0,
        "requests_per_minute": 5,
        "maintenance_mode": False,
    },
)

# Override the policy match_mode at call time (optional)
result = registry.evaluate(
    "deployment_gate",
    facts={},  # replace with real facts
    match_mode_override=MatchMode.ALL,
)

# --- Read the result ---
print(f"Policy:     {result.policy_name}")
print(f"Match mode: {result.match_mode.value}")
print(f"Elapsed:    {result.evaluation_time_ms:.2f}ms")

for action in result.final_actions:
    print(action["type"], action.get("code"), action.get("reason"))

# --- Inspect the full audit trail ---
for rule_result in result.all_rule_results:
    status = "MATCHED" if rule_result.matched else "skipped"
    print(f"  Rule {rule_result.rule.name!r} -> {status}")
    for group_result in rule_result.group_results:
        for cond_result in group_result.condition_results:
            outcome = "PASS" if cond_result.passed else "FAIL"
            print(f"    {cond_result.condition.describe()} (got {cond_result.actual_value!r}) -> {outcome}")

# --- List available policies ---
for info in registry.list_policies():
    print(info["name"], info["match_mode"], info["rule_count"])

# --- Load a policy without evaluating ---
name, description, match_mode, rules = registry.load("access_control")
for rule in rules:
    print(rule.id, rule.priority, rule.name)
```

`EvaluationResult` fields at a glance:

| Field                 | Type                | Description                                     |
|-----------------------|---------------------|-------------------------------------------------|
| `policy_name`         | `str`               | Name from the YAML file                         |
| `match_mode`          | `MatchMode`         | `MatchMode.FIRST` or `MatchMode.ALL`             |
| `input_facts`         | `dict`              | The facts dict that was evaluated               |
| `matched_rules`       | `list[Rule]`        | Rules that matched                              |
| `all_rule_results`    | `list[RuleResult]`  | Per-rule audit records (matched and skipped)    |
| `final_actions`       | `list[dict]`        | Collected actions from all matched rules        |
| `evaluation_time_ms`  | `float`             | Total evaluation time in milliseconds           |

---

## Bundled Example Policies

Three ready-to-use policies are included with the package.

### `access_control` -- Network / API access control

**Match mode:** `first`

Evaluates whether an incoming request should be allowed, denied, or escalated based on geography, authentication state, MFA verification, anomaly score, rate limits, and maintenance mode.

**Expected fact fields:**

| Field                   | Type      |
|-------------------------|-----------|
| `role`                  | `string`  |
| `authenticated`         | `boolean` |
| `mfa_verified`          | `boolean` |
| `country`               | `string`  |
| `http_method`           | `string`  |
| `anomaly_score`         | `float`   |
| `requests_per_minute`   | `integer` |
| `maintenance_mode`      | `boolean` |

**Action codes:** `GEO_BLOCK`, `NOT_AUTHENTICATED`, `MFA_REQUIRED`, `HIGH_ANOMALY`, `RATE_LIMIT_EXCEEDED`, `MAINTENANCE_READ_ONLY`, `ALLOW_DEFAULT`

---

### `deployment_gate` -- CI/CD deployment quality gate

**Match mode:** `all`

Collects every applicable gate violation or auto-approval for a proposed deployment. Because mode is `all`, multiple rules fire and all resulting actions are returned, giving you a complete list of blockers in a single call.

**Expected fact fields:**

| Field                        | Type      |
|------------------------------|-----------|
| `environment`                | `string`  |
| `test_coverage_pct`          | `integer` |
| `approval_count`             | `integer` |
| `day_of_week`                | `string`  |
| `hour_of_day`                | `integer` |
| `all_checks_passed`          | `boolean` |
| `cve_count`                  | `integer` |
| `security_scan_passed`       | `boolean` |
| `diff_lines_changed`         | `integer` |
| `changelog_updated`          | `boolean` |
| `rollback_plan_documented`   | `boolean` |

**Action codes:** `LOW_TEST_COVERAGE`, `CI_CHECKS_FAILED`, `INSUFFICIENT_APPROVALS`, `DEPLOY_FREEZE_WINDOW`, `CVE_DETECTED`, `LARGE_DIFF_WARNING`, `CHANGELOG_MISSING`, `ROLLBACK_PLAN_MISSING`, `SECURITY_SCAN_FAILED`, `AUTO_APPROVED_STAGING`

---

### `expense_approval` -- Expense routing by amount and risk

**Match mode:** `first`

Routes an expense submission to auto-approval, manager approval, or C-suite approval based on dollar amount thresholds, remaining budget, duplicate detection, and submission timing.

**Expected fact fields:**

| Field                    | Type      |
|--------------------------|-----------|
| `amount`                 | `float`   |
| `budget_remaining`        | `float`   |
| `is_duplicate`            | `boolean` |
| `receipt_attached`        | `boolean` |
| `category`                | `string`  |
| `submitted_on_weekend`    | `boolean` |

**Action codes:** `DUPLICATE_SUBMISSION`, `ZERO_BUDGET`, `AUTO_APPROVED`, `MANAGER_APPROVAL_REQUIRED`, `CSUITE_APPROVAL_REQUIRED`, `WEEKEND_SUBMISSION_FLAG`

---

## Contributing

Contributions are welcome. Please open an issue before submitting a large pull request so the approach can be discussed first.

```bash
# Clone and install in editable mode
git clone https://github.com/yourusername/policy-engine.git
cd policy-engine
pip install -e ".[dev]"

# Run the full test suite
pytest

# Run with coverage report
pytest --cov=policy_engine --cov-report=term-missing
```

---

## License

MIT License. See [LICENSE](LICENSE) for details.

