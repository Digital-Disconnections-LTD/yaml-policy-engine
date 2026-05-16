#!/usr/bin/env python3
"""
Policy Decision Table Engine - CLI
====================================
Rich terminal interface for evaluating, inspecting, and testing policies.

Usage:
  python cli.py evaluate --policy access_control --input '{"role":"admin","mfa_verified":false}'
  python cli.py list
  python cli.py inspect --policy deployment_gate
  python cli.py test --policy expense_approval
  python cli.py test --policy all
"""

from __future__ import annotations

import io
import json
import sys
import textwrap
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Bootstrap: check rich is installed before proceeding
# ---------------------------------------------------------------------------
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.tree import Tree
    from rich.rule import Rule
    from rich.align import Align
    from rich import box
except ImportError:
    print("ERROR: 'rich' is not installed. Run: pip install rich", file=sys.stderr)
    sys.exit(1)

try:
    import yaml  # noqa: F401
except ImportError:
    print("ERROR: 'pyyaml' is not installed. Run: pip install pyyaml", file=sys.stderr)
    sys.exit(1)

from policy_engine.engine import (
    EvaluationResult,  # noqa: F401
    MatchMode,
    PolicyRegistry,
    Rule as PolicyRule,  # noqa: F401
    RuleResult,
)

# ---------------------------------------------------------------------------
# Console setup: force UTF-8 on Windows so Unicode chars render correctly.
# If that fails, fall back gracefully.
# ---------------------------------------------------------------------------

def _make_console() -> Console:
    """Create a Rich Console that works correctly on Windows terminals."""
    if sys.platform == "win32":
        try:
            # Wrap stdout in a UTF-8 writer so Rich can emit any codepoint.
            utf8_stdout = io.TextIOWrapper(
                sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True
            )
            return Console(file=utf8_stdout, highlight=False)
        except AttributeError:
            # stdout.buffer not available (e.g. redirected to StringIO in tests)
            pass
    return Console(highlight=False)


console = _make_console()

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

def _find_policies_dir() -> Path:
    # 1. Check current working directory for policies/
    cwd_policies = Path.cwd() / "policies"
    if cwd_policies.exists():
        return cwd_policies
    # 2. Check bundled package policies (when installed via pip)
    try:
        import importlib.resources as _pkg_resources
        pkg_path = _pkg_resources.files("policy_engine") / "policies"
        pkg_policies = Path(str(pkg_path))
        if pkg_policies.exists():
            return pkg_policies
    except Exception:
        pass
    # 3. Check directory relative to this file (development mode)
    script_dir_policies = Path(__file__).parent.parent / "policies"
    if script_dir_policies.exists():
        return script_dir_policies
    # 4. Fall back to cwd/policies (will not crash on import)
    return cwd_policies


POLICIES_DIR = _find_policies_dir()
REGISTRY = PolicyRegistry(policies_dir=POLICIES_DIR)

# Action type -> (color, label_symbol)
ACTION_STYLE: dict[str, tuple[str, str]] = {
    "ALLOW":          ("bold green",   "[+]"),
    "DENY":           ("bold red",     "[X]"),
    "ESCALATE":       ("bold yellow",  "[!]"),
    "REQUIRE_ACTION": ("bold cyan",    "[?]"),
    "WARN":           ("bold orange1", "[~]"),
}

PASS_MARK = "[PASS]"
FAIL_MARK = "[FAIL]"
MATCH_MARK = "[v]"
SKIP_MARK  = "[ ]"


# ---------------------------------------------------------------------------
# Helpers - rendering
# ---------------------------------------------------------------------------

def _action_text(action_type: str) -> Text:
    color, symbol = ACTION_STYLE.get(action_type.upper(), ("white", "[?]"))
    t = Text()
    t.append(f" {symbol} {action_type} ", style=f"{color} reverse")
    return t


def _bool_badge(value: bool) -> Text:
    t = Text()
    if value:
        t.append("  PASS  ", style="bold white on green")
    else:
        t.append("  FAIL  ", style="bold white on red")
    return t


def _truncate(s: str, max_len: int = 60) -> str:
    return s if len(s) <= max_len else s[: max_len - 3] + "..."


def _render_actions_table(actions: list[dict[str, Any]]) -> Table:
    tbl = Table(
        box=box.ROUNDED,
        show_header=True,
        header_style="bold white on dark_blue",
        border_style="blue",
        expand=False,
        show_lines=True,
    )
    tbl.add_column("Type", style="bold", min_width=16)
    tbl.add_column("Code", style="cyan", min_width=20)
    tbl.add_column("Reason / Detail", min_width=40)

    for act in actions:
        act_type = act.get("type", "UNKNOWN").upper()
        color, symbol = ACTION_STYLE.get(act_type, ("white", "[?]"))
        type_cell = Text(f"{symbol} {act_type}", style=color)

        code = str(act.get("code", "-"))
        reason = str(act.get("reason", ""))

        # Collect extra fields as supplementary detail
        skip_keys = {"type", "code", "reason", "log_level"}
        extras = {k: v for k, v in act.items() if k not in skip_keys}
        if extras:
            extra_text = "  " + "  ".join(
                f"[dim]{k}[/dim]=[yellow]{v}[/yellow]" for k, v in extras.items()
            )
            reason = reason + "\n" + extra_text if reason else extra_text

        tbl.add_row(type_cell, code, reason)

    return tbl


def _render_audit_tree(rule_results: list[RuleResult]) -> Tree:
    root = Tree("[bold white]Audit Trail[/bold white]", guide_style="dim white")

    for rr in rule_results:
        rule = rr.rule
        match_icon = (
            "[bold green]" + MATCH_MARK + "[/bold green]"
            if rr.matched
            else "[dim]" + SKIP_MARK + "[/dim]"
        )
        match_label = (
            "[bold green]MATCHED[/bold green]"
            if rr.matched
            else "[dim]skipped[/dim]"
        )

        elapsed = f"[dim]{rr.evaluation_time_ms:.2f}ms[/dim]"
        rule_label = (
            f"{match_icon}  [bold]{rule.name}[/bold]  "
            f"[dim](id=[/dim][cyan]{rule.id}[/cyan][dim]  "
            f"priority={rule.priority})[/dim]  {match_label}  {elapsed}"
        )
        rule_node = root.add(rule_label)

        if not rr.group_results:
            rule_node.add("[dim italic]no conditions - always matches[/dim italic]")
            continue

        for gi, gr in enumerate(rr.group_results):
            group_pass_icon = (
                "[bold green]" + MATCH_MARK + "[/bold green]"
                if gr.passed
                else "[dim red]" + SKIP_MARK + "[/dim red]"
            )
            group_label = (
                f"{group_pass_icon}  "
                f"[dim]Group {gi + 1} ([/dim]"
                f"[bold white]{gr.group.logic}[/bold white]"
                f"[dim]) -> [/dim]"
                + ("[bold green]PASS[/bold green]" if gr.passed else "[dim red]FAIL[/dim red]")
            )
            group_node = rule_node.add(group_label)

            for cr in gr.condition_results:
                cond_icon = (
                    "[green]" + MATCH_MARK + "[/green]"
                    if cr.passed
                    else "[red]" + SKIP_MARK + "[/red]"
                )
                field_str = f"[cyan]{cr.condition.field}[/cyan]"
                op_str = f"[yellow]{cr.condition.operator}[/yellow]"
                expected_str = f"[white]{cr.condition.value!r}[/white]"
                actual_str = f"[bold]{cr.actual_value!r}[/bold]"

                if cr.error:
                    cond_detail = (
                        f"{cond_icon}  {field_str} {op_str} {expected_str}  "
                        f"[bold red]ERROR:[/bold red] [red]{cr.error}[/red]"
                    )
                else:
                    cond_detail = (
                        f"{cond_icon}  {field_str} {op_str} {expected_str}  "
                        f"[dim](got [/dim]{actual_str}[dim])[/dim]"
                    )
                group_node.add(cond_detail)

    return root


def _print_header(title: str, subtitle: str = "") -> None:
    content = f"[bold white]{title}[/bold white]"
    if subtitle:
        content += f"\n[dim]{subtitle}[/dim]"
    console.print(
        Panel(
            Align.center(content),
            border_style="bold blue",
            padding=(1, 4),
        )
    )


# ---------------------------------------------------------------------------
# Evaluate command
# ---------------------------------------------------------------------------

def cmd_evaluate(
    policy_name: str,
    input_json: str,
    match_mode_override: str | None = None,
    output_json: bool = False,
) -> int:
    """Evaluate a policy against a JSON input dict."""
    # Parse input facts
    try:
        facts: dict[str, Any] = json.loads(input_json)
    except json.JSONDecodeError as exc:
        console.print(f"[bold red]Invalid JSON input:[/bold red] {exc}")
        return 1

    if not isinstance(facts, dict):
        console.print(
            "[bold red]Input must be a JSON object (dict), not a list or scalar.[/bold red]"
        )
        return 1

    # Load and evaluate
    try:
        mm = MatchMode(match_mode_override) if match_mode_override else None
        result = REGISTRY.evaluate(policy_name, facts, mm)
    except FileNotFoundError:
        console.print(
            f"[bold red]Policy not found:[/bold red] [cyan]{policy_name}[/cyan]\n"
            f"[dim]Looked in: {POLICIES_DIR}[/dim]"
        )
        console.print(
            "\nAvailable policies: "
            + ", ".join(p["name"] for p in REGISTRY.list_policies())
        )
        return 1
    except Exception as exc:
        console.print(f"[bold red]Evaluation error:[/bold red] {exc}")
        return 1

    # JSON output mode
    if output_json:
        output = {
            "policy": result.policy_name,
            "match_mode": result.match_mode.value,
            "matched": [r.id for r in result.matched_rules],
            "actions": result.final_actions,
            "evaluation_time_ms": round(result.evaluation_time_ms, 3),
        }
        print(json.dumps(output, indent=2, default=str))
        return 0

    # Rich output
    _print_header(
        f"Policy: {result.policy_name}",
        f"mode={result.match_mode.value}  |  "
        f"{len(result.all_rule_results)} rules evaluated  |  "
        f"{result.evaluation_time_ms:.2f}ms",
    )

    # Input facts panel
    facts_text = Text()
    for k, v in facts.items():
        facts_text.append(f"  {k}", style="cyan")
        facts_text.append(" = ", style="dim")
        facts_text.append(repr(v), style="white")
        facts_text.append("\n")
    console.print(
        Panel(
            facts_text,
            title="[bold]Input Facts[/bold]",
            border_style="dim blue",
            padding=(0, 1),
        )
    )

    # Result summary
    matched_count = len(result.matched_rules)
    if matched_count == 0:
        status_panel = Panel(
            Align.center("[bold yellow]  NO RULES MATCHED[/bold yellow]"),
            border_style="yellow",
            padding=(0, 2),
        )
    else:
        lines = Text()
        for rule in result.matched_rules:
            first_act_type = (
                result.final_actions[0].get("type", "?") if result.final_actions else "?"
            )
            lines.append("  ")
            lines.append_text(_action_text(first_act_type))
            lines.append(f"  {rule.name}", style="bold white")
            lines.append(f"  (id={rule.id}, priority={rule.priority})\n", style="dim")

        status_panel = Panel(
            lines,
            title=f"[bold]{matched_count} Rule(s) Matched[/bold]",
            border_style="green" if matched_count else "yellow",
            padding=(0, 1),
        )
    console.print(status_panel)

    # Actions
    if result.final_actions:
        console.print(
            Panel(
                _render_actions_table(result.final_actions),
                title="[bold]Actions[/bold]",
                border_style="cyan",
                padding=(0, 1),
            )
        )

    # Audit trail
    console.print(
        Panel(
            _render_audit_tree(result.all_rule_results),
            title="[bold]Audit Trail[/bold]",
            border_style="dim",
            padding=(0, 1),
        )
    )

    console.print()
    return 0


# ---------------------------------------------------------------------------
# List command
# ---------------------------------------------------------------------------

def cmd_list(output_json: bool = False) -> int:
    """List all available policies."""
    policies = REGISTRY.list_policies()

    if not policies:
        console.print(f"[yellow]No policy files found in:[/yellow] {POLICIES_DIR}")
        return 0

    if output_json:
        print(json.dumps(policies, indent=2))
        return 0

    _print_header(
        "Available Policies",
        str(POLICIES_DIR),
    )

    tbl = Table(
        box=box.DOUBLE_EDGE,
        show_header=True,
        header_style="bold white on dark_blue",
        border_style="blue",
        show_lines=True,
        expand=True,
    )
    tbl.add_column("#", style="dim", justify="right", min_width=3)
    tbl.add_column("File", style="cyan", min_width=28)
    tbl.add_column("Policy Name", style="bold white", min_width=28)
    tbl.add_column("Match Mode", justify="center", min_width=11)
    tbl.add_column("Rules", justify="right", min_width=6)
    tbl.add_column("Description")

    for i, p in enumerate(policies, 1):
        mm = p["match_mode"]
        mm_text = Text(mm)
        if mm == "first":
            mm_text.stylize("bold cyan")
        else:
            mm_text.stylize("bold magenta")

        desc = p["description"] or "[dim italic]-[/dim italic]"
        tbl.add_row(
            str(i),
            p["file"],
            p["name"],
            mm_text,
            str(p["rule_count"]),
            _truncate(desc, 70),
        )

    console.print(tbl)
    console.print(
        f"\n[dim]Total: {len(policies)} polic{'y' if len(policies) == 1 else 'ies'}[/dim]"
    )
    return 0


# ---------------------------------------------------------------------------
# Inspect command
# ---------------------------------------------------------------------------

def cmd_inspect(policy_name: str, output_json: bool = False) -> int:
    """Show all rules of a policy in formatted panels."""
    try:
        name, description, match_mode, rules = REGISTRY.load(policy_name)
    except FileNotFoundError:
        console.print(f"[bold red]Policy not found:[/bold red] {policy_name}")
        return 1
    except Exception as exc:
        console.print(f"[bold red]Failed to load policy:[/bold red] {exc}")
        return 1

    if output_json:
        out = {
            "name": name,
            "description": description,
            "match_mode": match_mode.value,
            "rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "priority": r.priority,
                    "description": r.description,
                    "tags": r.tags,
                    "condition_groups": [
                        {
                            "logic": g.logic,
                            "conditions": [
                                {
                                    "field": c.field,
                                    "operator": c.operator,
                                    "value": c.value,
                                }
                                for c in g.conditions
                            ],
                        }
                        for g in r.condition_groups
                    ],
                    "actions": r.actions,
                }
                for r in rules
            ],
        }
        print(json.dumps(out, indent=2))
        return 0

    _print_header(
        name,
        f"match_mode=[cyan]{match_mode.value}[/cyan]  |  {len(rules)} rules",
    )

    if description:
        console.print(
            Panel(
                f"[italic]{description}[/italic]",
                border_style="dim",
                padding=(0, 2),
            )
        )

    for rule in rules:
        # Build condition string
        cond_parts = []
        for gi, grp in enumerate(rule.condition_groups):
            parts = [
                f"[cyan]{c.field}[/cyan] [yellow]{c.operator}[/yellow] [white]{c.value!r}[/white]"
                for c in grp.conditions
            ]
            sep = f" [bold]{grp.logic}[/bold] "
            group_str = sep.join(parts)
            if len(rule.condition_groups) > 1:
                group_str = f"([dim]group {gi + 1}:[/dim] {group_str})"
            cond_parts.append(group_str)

        if cond_parts:
            full_cond = "  [bold dim]AND[/bold dim]  ".join(cond_parts)
        else:
            full_cond = "[dim italic]always matches[/dim italic]"

        # Build actions summary
        action_parts = []
        for act in rule.actions:
            act_type = act.get("type", "UNKNOWN").upper()
            code = act.get("code", "")
            color, symbol = ACTION_STYLE.get(act_type, ("white", "[?]"))
            action_parts.append(
                f"[{color}]{symbol} {act_type}[/{color}]  [dim]{code}[/dim]"
            )

        # Tag list
        tags_str = ""
        if rule.tags:
            tags_str = "  ".join(
                f"[dim on dark_slate_gray2] {t} [/dim on dark_slate_gray2]"
                for t in rule.tags
            )

        rule_title = (
            f"[bold white]{rule.name}[/bold white]  "
            f"[dim](id=[/dim][cyan]{rule.id}[/cyan][dim]  priority={rule.priority})[/dim]"
        )

        body = f"{full_cond}\n\n[dim]Actions:[/dim] {'  '.join(action_parts)}"
        if rule.tags:
            body += f"\n\n[dim]Tags:[/dim] {tags_str}"
        if rule.description:
            body += f"\n\n[italic dim]{rule.description}[/italic dim]"

        console.print(Panel(body, title=rule_title, border_style="dim blue", padding=(0, 2)))

    console.print(
        f"\n[dim]{len(rules)} rules in policy '[italic]{name}[/italic]' "
        f"(match_mode={match_mode.value})[/dim]\n"
    )
    return 0


# ---------------------------------------------------------------------------
# Test command - built-in scenarios
# ---------------------------------------------------------------------------

TEST_SCENARIOS: list[dict[str, Any]] = [
    # --- access_control ---
    {
        "policy": "access_control",
        "description": "Block request from blocklisted country",
        "facts": {
            "country": "KP",
            "role": "user",
            "authenticated": True,
            "mfa_verified": True,
            "http_method": "GET",
            "anomaly_score": 0.1,
            "requests_per_minute": 10,
            "maintenance_mode": False,
        },
        "expect_action_types": ["DENY"],
        "expect_codes": ["GEO_BLOCK"],
    },
    {
        "policy": "access_control",
        "description": "Admin without MFA should be required to complete MFA",
        "facts": {
            "country": "US",
            "role": "admin",
            "authenticated": True,
            "mfa_verified": False,
            "http_method": "POST",
            "anomaly_score": 0.0,
            "requests_per_minute": 5,
            "maintenance_mode": False,
        },
        "expect_action_types": ["REQUIRE_ACTION"],
        "expect_codes": ["MFA_REQUIRED"],
    },
    {
        "policy": "access_control",
        "description": "Admin with MFA verified should be allowed",
        "facts": {
            "country": "US",
            "role": "admin",
            "authenticated": True,
            "mfa_verified": True,
            "http_method": "POST",
            "anomaly_score": 0.0,
            "requests_per_minute": 5,
            "maintenance_mode": False,
        },
        "expect_action_types": ["ALLOW"],
        "expect_codes": ["ALLOW_DEFAULT"],
    },
    {
        "policy": "access_control",
        "description": "High anomaly score triggers escalation",
        "facts": {
            "country": "DE",
            "role": "user",
            "authenticated": True,
            "mfa_verified": True,
            "http_method": "GET",
            "anomaly_score": 0.95,
            "requests_per_minute": 5,
            "maintenance_mode": False,
        },
        "expect_action_types": ["ESCALATE"],
        "expect_codes": ["HIGH_ANOMALY"],
    },
    {
        "policy": "access_control",
        "description": "Maintenance mode blocks writes",
        "facts": {
            "country": "US",
            "role": "user",
            "authenticated": True,
            "mfa_verified": True,
            "http_method": "POST",
            "anomaly_score": 0.0,
            "requests_per_minute": 5,
            "maintenance_mode": True,
        },
        "expect_action_types": ["DENY"],
        "expect_codes": ["MAINTENANCE_READ_ONLY"],
    },
    # --- deployment_gate ---
    {
        "policy": "deployment_gate",
        "description": "Block deploy - test coverage too low",
        "facts": {
            "environment": "production",
            "test_coverage_pct": 65,
            "approval_count": 3,
            "day_of_week": "Monday",
            "hour_of_day": 10,
            "all_checks_passed": True,
            "cve_count": 0,
            "security_scan_passed": True,
            "diff_lines_changed": 100,
            "changelog_updated": True,
            "rollback_plan_documented": True,
        },
        "expect_action_types": ["DENY"],
        "expect_codes": ["LOW_TEST_COVERAGE"],
    },
    {
        "policy": "deployment_gate",
        "description": "Block Friday after-hours production deploy",
        "facts": {
            "environment": "production",
            "test_coverage_pct": 90,
            "approval_count": 3,
            "day_of_week": "Friday",
            "hour_of_day": 17,
            "all_checks_passed": True,
            "cve_count": 0,
            "security_scan_passed": True,
            "diff_lines_changed": 200,
            "changelog_updated": True,
            "rollback_plan_documented": True,
        },
        "expect_action_types": ["DENY"],
        "expect_codes": ["DEPLOY_FREEZE_WINDOW"],
    },
    {
        "policy": "deployment_gate",
        "description": "Auto-approve staging when all checks pass",
        "facts": {
            "environment": "staging",
            "test_coverage_pct": 92,
            "approval_count": 1,
            "day_of_week": "Tuesday",
            "hour_of_day": 11,
            "all_checks_passed": True,
            "cve_count": 0,
            "security_scan_passed": True,
            "diff_lines_changed": 150,
            "changelog_updated": False,
            "rollback_plan_documented": False,
        },
        "expect_action_types": ["ALLOW"],
        "expect_codes": ["AUTO_APPROVED_STAGING"],
    },
    # --- expense_approval ---
    {
        "policy": "expense_approval",
        "description": "Auto-approve small expense under $50",
        "facts": {
            "amount": 12.50,
            "budget_remaining": 5000.0,
            "is_duplicate": False,
            "receipt_attached": True,
            "category": "office_supplies",
            "submitted_on_weekend": False,
        },
        "expect_action_types": ["ALLOW"],
        "expect_codes": ["AUTO_APPROVED"],
    },
    {
        "policy": "expense_approval",
        "description": "Manager approval for mid-range expense $200",
        "facts": {
            "amount": 200.0,
            "budget_remaining": 5000.0,
            "is_duplicate": False,
            "receipt_attached": True,
            "category": "travel",
            "submitted_on_weekend": False,
        },
        "expect_action_types": ["REQUIRE_ACTION"],
        "expect_codes": ["MANAGER_APPROVAL_REQUIRED"],
    },
    {
        "policy": "expense_approval",
        "description": "C-suite approval required for $7500 expense",
        "facts": {
            "amount": 7500.0,
            "budget_remaining": 50000.0,
            "is_duplicate": False,
            "receipt_attached": True,
            "category": "equipment",
            "submitted_on_weekend": False,
        },
        "expect_action_types": ["REQUIRE_ACTION"],
        "expect_codes": ["CSUITE_APPROVAL_REQUIRED"],
    },
    {
        "policy": "expense_approval",
        "description": "Flag duplicate submission",
        "facts": {
            "amount": 45.0,
            "budget_remaining": 5000.0,
            "is_duplicate": True,
            "receipt_attached": True,
            "category": "meals",
            "submitted_on_weekend": False,
        },
        "expect_action_types": ["ESCALATE"],
        "expect_codes": ["DUPLICATE_SUBMISSION"],
    },
    {
        "policy": "expense_approval",
        "description": "Reject expense - zero budget remaining",
        "facts": {
            "amount": 30.0,
            "budget_remaining": 0,
            "is_duplicate": False,
            "receipt_attached": True,
            "category": "office_supplies",
            "submitted_on_weekend": False,
        },
        "expect_action_types": ["DENY"],
        "expect_codes": ["ZERO_BUDGET"],
    },
]


def _run_single_test(scenario: dict[str, Any]) -> dict[str, Any]:
    """Run a single test scenario. Returns a result dict."""
    try:
        result = REGISTRY.evaluate(scenario["policy"], scenario["facts"])
    except Exception as exc:
        return {
            "passed": False,
            "error": str(exc),
            "scenario": scenario,
            "result": None,
        }

    actual_types = [a.get("type", "").upper() for a in result.final_actions]
    actual_codes = [a.get("code", "") for a in result.final_actions]

    expected_types = [t.upper() for t in scenario.get("expect_action_types", [])]
    expected_codes = scenario.get("expect_codes", [])

    # Check each expected type/code appears in actuals
    type_pass = all(t in actual_types for t in expected_types)
    code_pass = all(c in actual_codes for c in expected_codes)
    passed = type_pass and code_pass

    return {
        "passed": passed,
        "error": None,
        "scenario": scenario,
        "result": result,
        "actual_types": actual_types,
        "actual_codes": actual_codes,
        "expected_types": expected_types,
        "expected_codes": expected_codes,
        "type_pass": type_pass,
        "code_pass": code_pass,
    }


def cmd_test(policy_filter: str = "all", output_json: bool = False) -> int:
    """Run built-in test scenarios."""
    if policy_filter == "all":
        scenarios = TEST_SCENARIOS
    else:
        scenarios = [s for s in TEST_SCENARIOS if s["policy"] == policy_filter]
        if not scenarios:
            console.print(
                f"[bold red]No test scenarios for policy:[/bold red] {policy_filter}\n"
                f"[dim]Available: "
                f"{', '.join(sorted({s['policy'] for s in TEST_SCENARIOS}))}[/dim]"
            )
            return 1

    _print_header(
        "Policy Test Suite",
        f"{len(scenarios)} scenario(s) | policy filter: {policy_filter}",
    )

    results = [_run_single_test(s) for s in scenarios]

    if output_json:
        out = [
            {
                "policy": r["scenario"]["policy"],
                "description": r["scenario"]["description"],
                "passed": r["passed"],
                "error": r["error"],
                "expected_types": r.get("expected_types"),
                "actual_types": r.get("actual_types"),
                "expected_codes": r.get("expected_codes"),
                "actual_codes": r.get("actual_codes"),
            }
            for r in results
        ]
        print(json.dumps(out, indent=2))
        total_pass = sum(1 for r in results if r["passed"])
        return 0 if total_pass == len(results) else 1

    # Group by policy
    by_policy: dict[str, list[dict[str, Any]]] = {}
    for r in results:
        pol = r["scenario"]["policy"]
        by_policy.setdefault(pol, []).append(r)

    total_pass = 0
    total_fail = 0

    for policy_name, pol_results in by_policy.items():
        pass_count = sum(1 for r in pol_results if r["passed"])
        fail_count = len(pol_results) - pass_count
        total_pass += pass_count
        total_fail += fail_count

        header_color = "green" if fail_count == 0 else "red"
        console.print(
            Rule(
                f"[bold {header_color}] {policy_name}  "
                f"({pass_count}/{len(pol_results)} passed) [/bold {header_color}]",
                style=header_color,
            )
        )

        for r in pol_results:
            sc = r["scenario"]
            passed = r["passed"]
            icon = (
                "[bold green]" + PASS_MARK + "[/bold green]"
                if passed
                else "[bold red]" + FAIL_MARK + "[/bold red]"
            )
            desc = sc["description"]

            if r["error"]:
                line = (
                    f"  {icon}  [white]{desc}[/white]  "
                    f"[red]-> ERROR: {r['error']}[/red]"
                )
                console.print(line)
                continue

            expected_t = ", ".join(r["expected_types"])
            actual_t = (
                ", ".join(r["actual_types"]) if r["actual_types"] else "[dim]none[/dim]"
            )
            expected_c = ", ".join(r["expected_codes"])
            actual_c = (
                ", ".join(r["actual_codes"]) if r["actual_codes"] else "[dim]none[/dim]"
            )

            if passed:
                console.print(
                    f"  {icon}  [white]{desc}[/white]  "
                    f"[dim]->[/dim] [green]{actual_t}[/green]  [dim]({actual_c})[/dim]"
                )
            else:
                console.print(
                    f"  {icon}  [white]{desc}[/white]\n"
                    f"         [dim]expected:[/dim] types=[yellow]{expected_t}[/yellow]  "
                    f"codes=[yellow]{expected_c}[/yellow]\n"
                    f"         [dim]actual:  [/dim] types=[red]{actual_t}[/red]  "
                    f"codes=[red]{actual_c}[/red]"
                )

    # Summary panel
    summary_color = "green" if total_fail == 0 else "red"
    pct = (total_pass / len(results) * 100) if results else 0
    summary_text = (
        f"[bold]Results:[/bold]  "
        f"[bold green]{total_pass} passed[/bold green]  /  "
        f"[bold red]{total_fail} failed[/bold red]  "
        f"[dim]({pct:.0f}%)[/dim]"
    )
    console.print(
        Panel(
            Align.center(summary_text),
            border_style=summary_color,
            padding=(0, 2),
        )
    )

    return 0 if total_fail == 0 else 1


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def _usage() -> None:
    console.print(
        Panel(
            textwrap.dedent(
                """\
                [bold cyan]Policy Decision Table Engine[/bold cyan]

                [bold]Commands:[/bold]

                  [cyan]evaluate[/cyan]  --policy [yellow]NAME[/yellow] --input [yellow]'JSON'[/yellow] [dim][--mode first|all] [--json][/dim]
                            Evaluate a policy against a JSON input dict.

                  [cyan]list[/cyan]      [dim][--json][/dim]
                            List all available policies.

                  [cyan]inspect[/cyan]   --policy [yellow]NAME[/yellow] [dim][--json][/dim]
                            Show all rules in a policy.

                  [cyan]test[/cyan]      [dim][--policy NAME|all] [--json][/dim]
                            Run built-in test scenarios.

                [bold]Examples:[/bold]

                  python cli.py evaluate \\
                      --policy access_control \\
                      --input '{"role":"admin","mfa_verified":false,"country":"US","authenticated":true}'

                  python cli.py list

                  python cli.py inspect --policy deployment_gate

                  python cli.py test --policy expense_approval

                  python cli.py test --policy all --json
                """
            ),
            title="[bold blue]Usage[/bold blue]",
            border_style="blue",
            padding=(1, 2),
        )
    )


def _parse_flag(args: list[str], flag: str) -> bool:
    return flag in args


def _parse_option(args: list[str], option: str) -> str | None:
    try:
        idx = args.index(option)
        return args[idx + 1]
    except (ValueError, IndexError):
        return None


def main() -> int:
    args = sys.argv[1:]

    if not args or args[0] in ("-h", "--help", "help"):
        _usage()
        return 0

    command = args[0]
    output_json = _parse_flag(args, "--json")

    if command == "list":
        return cmd_list(output_json=output_json)

    if command == "evaluate":
        policy = _parse_option(args, "--policy")
        input_str = _parse_option(args, "--input")
        mode = _parse_option(args, "--mode")

        if not policy:
            console.print("[bold red]Missing required flag:[/bold red] --policy NAME")
            return 1
        if not input_str:
            console.print("[bold red]Missing required flag:[/bold red] --input 'JSON'")
            return 1
        if mode and mode not in ("first", "all"):
            console.print(
                f"[bold red]Invalid --mode:[/bold red] '{mode}'. Must be 'first' or 'all'."
            )
            return 1

        return cmd_evaluate(policy, input_str, mode, output_json)

    if command == "inspect":
        policy = _parse_option(args, "--policy")
        if not policy:
            console.print("[bold red]Missing required flag:[/bold red] --policy NAME")
            return 1
        return cmd_inspect(policy, output_json=output_json)

    if command == "test":
        policy = _parse_option(args, "--policy") or "all"
        return cmd_test(policy, output_json=output_json)

    console.print(
        f"[bold red]Unknown command:[/bold red] '{command}'\n"
        "Run [cyan]python cli.py --help[/cyan] for usage."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
