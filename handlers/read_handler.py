#!/usr/bin/env python3
# /// script
# requires-python = ">=3.8"
# dependencies = ["pyyaml"]
# ///
"""Read tool handler - asks before reading zero-access paths.

Checks if Read tool targets a zero-access path and requests
user confirmation instead of silently allowing.

Exit codes:
  0 = Allow operation (or JSON output with permissionDecision)
"""

import json
import sys
from pathlib import Path

# Add parent to path for utils import
sys.path.insert(0, str(Path(__file__).parent.parent))

from utils.config import load_config
from utils.matchers import match_path


def main() -> None:
    config = load_config()

    try:
        input_data = json.load(sys.stdin)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON input: {e}", file=sys.stderr)
        sys.exit(1)

    tool_name = input_data.get("tool_name", "")
    if tool_name != "Read":
        sys.exit(0)

    tool_input = input_data.get("tool_input", {})
    file_path = tool_input.get("file_path", "")
    if not file_path:
        sys.exit(0)

    for zero_path in config.get("zeroAccessPaths", []):
        if match_path(file_path, zero_path):
            output = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": f"Reading zero-access path: {file_path} (matches {zero_path})",
                }
            }
            print(json.dumps(output))
            sys.exit(0)

    sys.exit(0)


if __name__ == "__main__":
    main()
