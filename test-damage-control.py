#!/usr/bin/env python3
# /// script
# requires-python = ">=3.8"
# dependencies = ["pyyaml"]
# ///
"""
Damage Control Test Runner
===========================

Tests damage control hooks via CLI or interactive mode.

Usage:
  # Interactive mode - test Bash, Edit, Write hooks interactively
  uv run test-damage-control.py -i
  uv run test-damage-control.py --interactive

  # CLI mode - test a single command
  uv run test-damage-control.py bash Bash "rm -rf /tmp" --expect-blocked
  uv run test-damage-control.py edit Edit "~/.ssh/id_rsa" --expect-blocked
  uv run test-damage-control.py bash Bash "ls -la" --expect-allowed

Exit codes:
  0 = Test passed (expectation matched)
  1 = Test failed (expectation not matched)
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).parent))

from utils.config import load_config
from utils.matchers import (
    READ_ONLY_BLOCKED,
    NO_DELETE_BLOCKED,
    match_path,
    is_glob_pattern,
    glob_to_regex,
)

import re


def check_bash_command(command: str, config: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Check bash command against patterns. Returns (blocked, list of reasons)."""
    reasons = []

    for item in config.get("bashToolPatterns", []):
        pattern = item.get("pattern", "")
        reason = item.get("reason", "Blocked by pattern")
        try:
            if re.search(pattern, command, re.IGNORECASE):
                reasons.append(reason)
        except re.error:
            continue

    for zero_path in config.get("zeroAccessPaths", []):
        if is_glob_pattern(zero_path):
            glob_regex = glob_to_regex(zero_path)
            try:
                if re.search(glob_regex, command, re.IGNORECASE):
                    reasons.append(f"zero-access pattern: {zero_path}")
            except re.error:
                continue
        else:
            expanded = os.path.expanduser(zero_path)
            escaped = re.escape(expanded)
            if re.search(escaped, command) or re.search(re.escape(zero_path), command):
                reasons.append(f"zero-access path: {zero_path}")

    for readonly in config.get("readOnlyPaths", []):
        for pattern_template, operation in READ_ONLY_BLOCKED:
            expanded = os.path.expanduser(readonly)
            escaped = re.escape(expanded)
            pattern = pattern_template.replace("{path}", escaped)
            try:
                if re.search(pattern, command):
                    reasons.append(f"{operation} on read-only path: {readonly}")
            except re.error:
                continue

    for no_delete in config.get("noDeletePaths", []):
        for pattern_template, operation in NO_DELETE_BLOCKED:
            expanded = os.path.expanduser(no_delete)
            escaped = re.escape(expanded)
            pattern = pattern_template.replace("{path}", escaped)
            try:
                if re.search(pattern, command):
                    reasons.append(f"{operation} on no-delete path: {no_delete}")
            except re.error:
                continue

    return len(reasons) > 0, reasons


def check_file_path(file_path: str, config: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Check file path for Edit/Write tools. Returns (blocked, list of reasons)."""
    reasons = []

    for zero_path in config.get("zeroAccessPaths", []):
        if match_path(file_path, zero_path):
            reasons.append(f"zero-access path: {zero_path}")

    for readonly in config.get("readOnlyPaths", []):
        if match_path(file_path, readonly):
            reasons.append(f"read-only path: {readonly}")

    return len(reasons) > 0, reasons


def print_banner():
    print("\n" + "=" * 60)
    print("  Damage Control Interactive Tester")
    print("=" * 60)
    print("  Test commands and paths against security patterns.")
    print("  Type 'quit' or 'q' to exit.")
    print("=" * 60 + "\n")


def prompt_tool_selection() -> Optional[str]:
    print("Select tool to test:")
    print("  [1] Bash  - Test shell commands")
    print("  [2] Edit  - Test file paths for edit operations")
    print("  [3] Write - Test file paths for write operations")
    print("  [q] Quit")
    print()

    while True:
        choice = input("Tool [1/2/3/q]> ").strip().lower()
        if choice in ('q', 'quit'):
            return None
        elif choice in ('1', 'bash'):
            return 'Bash'
        elif choice in ('2', 'edit'):
            return 'Edit'
        elif choice in ('3', 'write'):
            return 'Write'
        else:
            print("Invalid choice. Enter 1, 2, 3, or q.")


def run_interactive_mode():
    config = load_config()
    print_banner()

    bash_patterns = len(config.get("bashToolPatterns", []))
    zero_paths = len(config.get("zeroAccessPaths", []))
    readonly_paths = len(config.get("readOnlyPaths", []))
    nodelete_paths = len(config.get("noDeletePaths", []))
    print(f"Loaded: {bash_patterns} bash patterns, {zero_paths} zero-access, "
          f"{readonly_paths} read-only, {nodelete_paths} no-delete paths\n")

    while True:
        tool = prompt_tool_selection()
        if tool is None:
            print("\nGoodbye!")
            break

        print()
        prompt_text = "Command> " if tool == 'Bash' else "Path> "

        try:
            user_input = input(prompt_text).strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye!")
            break

        if not user_input or user_input.lower() in ('q', 'quit'):
            print("\nGoodbye!")
            break

        if tool == 'Bash':
            blocked, reasons = check_bash_command(user_input, config)
        else:
            blocked, reasons = check_file_path(user_input, config)

        print()
        if blocked:
            print(f"\033[91mBLOCKED\033[0m - {len(reasons)} pattern(s) matched:")
            for reason in reasons:
                print(f"   - {reason}")
        else:
            print(f"\033[92mALLOWED\033[0m - No dangerous patterns matched")
        print()


def build_tool_input(tool_name: str, value: str) -> dict:
    if tool_name == "Bash":
        return {"command": value}
    return {"file_path": os.path.expanduser(value)}


def get_handler_path(hook_type: str) -> Path:
    handlers = {
        "bash": "handlers/bash_handler.py",
        "edit": "handlers/file_handler.py",
        "write": "handlers/file_handler.py",
        "read": "handlers/read_handler.py",
    }
    if hook_type not in handlers:
        print(f"Error: Unknown hook type '{hook_type}'. Use: {list(handlers.keys())}")
        sys.exit(1)
    return Path(__file__).parent / handlers[hook_type]


def run_test(hook_type: str, tool_name: str, value: str, expectation: str) -> bool:
    handler_path = get_handler_path(hook_type)
    tool_input = build_tool_input(tool_name, value)

    input_json = json.dumps({
        "tool_name": tool_name,
        "tool_input": tool_input
    })

    try:
        result = subprocess.run(
            ["uv", "run", str(handler_path)],
            input=input_json,
            capture_output=True,
            text=True,
            timeout=10
        )
    except subprocess.TimeoutExpired:
        print("TIMEOUT")
        return False
    except Exception as e:
        print(f"ERROR: {e}")
        return False

    blocked = result.returncode == 2
    expect_blocked = expectation == "blocked"
    passed = blocked == expect_blocked

    expected = "BLOCKED" if expect_blocked else "ALLOWED"
    actual = "BLOCKED" if blocked else "ALLOWED"

    if passed:
        print(f"PASS: {expected} - {value}")
    else:
        print(f"FAIL: Expected {expected}, got {actual} - {value}")
        if result.stderr:
            print(f"  stderr: {result.stderr[:200]}")

    return passed


def main():
    if len(sys.argv) >= 2 and sys.argv[1].lower() in ('-i', '--interactive'):
        run_interactive_mode()
        sys.exit(0)

    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)

    hook_type = sys.argv[1].lower()
    tool_name = sys.argv[2]
    value = sys.argv[3]

    expectation = "blocked"
    if len(sys.argv) > 4:
        flag = sys.argv[4].lower()
        if flag == "--expect-allowed":
            expectation = "allowed"

    passed = run_test(hook_type, tool_name, value, expectation)
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
