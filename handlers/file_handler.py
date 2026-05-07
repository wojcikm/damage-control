#!/usr/bin/env python3
# /// script
# requires-python = ">=3.8"
# dependencies = ["pyyaml"]
# ///
"""Unified file handler for Edit and Write tools.

Blocks edits/writes to protected files via PreToolUse hook.
Loads zeroAccessPaths and readOnlyPaths from patterns.yaml.

Exit codes:
  0 = Allow operation
  2 = Block operation (stderr fed back to Claude)
"""

import json
import sys
from pathlib import Path

# Add parent to path for utils import
sys.path.insert(0, str(Path(__file__).parent.parent))

from utils.config import load_config
from utils.logger import log_security_decision
from utils.matchers import check_path


def main() -> None:
    config = load_config()

    try:
        input_data = json.load(sys.stdin)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON input: {e}", file=sys.stderr)
        sys.exit(1)

    tool_name = input_data.get("tool_name", "")
    if tool_name not in ("Edit", "Write"):
        sys.exit(0)

    tool_input = input_data.get("tool_input", {})
    file_path = tool_input.get("file_path", "")
    if not file_path:
        sys.exit(0)

    blocked, reason = check_path(file_path, config)

    if blocked:
        log_security_decision(tool_name, file_path, "block", reason)
        print(
            f"SECURITY: Blocked {tool_name.lower()} to {reason}: {file_path}",
            file=sys.stderr,
        )
        sys.exit(2)

    log_security_decision(tool_name, file_path, "allow", "No restrictions matched")
    sys.exit(0)


if __name__ == "__main__":
    main()
