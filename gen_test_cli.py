import pathlib

OUT = pathlib.Path("C:/Users/jamal/policy-engine/tests/test_cli.py")

L = []
a = L.append

# Module docstring
a("""""")
a("Unit tests for cli.py - Policy Decision Table Engine CLI.")
a("")
a("Tests each command (list, evaluate, inspect, test) with:")
a("  - Valid inputs and JSON output format")
a("  - Rich formatted output (exit codes, no crash)")
a("  - Error handling (invalid policy, missing args, bad JSON input)")
a("  - Help text")
a("")
a("Strategy: invoke cli.py via subprocess so sys.argv and module-level globals")
a("are isolated between test cases. JSON mode is used for exact output assertions.")
a("Rich mode tests only verify exit codes and absence of tracebacks.")
a("""""")