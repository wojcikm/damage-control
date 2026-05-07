# /// script
# requires-python = ">=3.8"
# dependencies = []
# ///
"""Event logging utility for Claude Code hooks."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# Security audit log location
SECURITY_LOG = Path.home() / ".claude" / "logs" / "security-audit.jsonl"


def log_event(data: dict[str, Any], log_file: Path) -> None:
    """Append event data with timestamp to log file as JSON Line.

    Args:
        data: Event data dictionary to log.
        log_file: Path to the log file.
    """
    data["logged_at"] = datetime.now(timezone.utc).isoformat()

    # Ensure parent directory exists
    log_file.parent.mkdir(parents=True, exist_ok=True)

    with open(log_file, "a") as f:
        f.write(json.dumps(data) + "\n")


def log_security_decision(
    tool: str,
    target: str,
    decision: str,
    reason: str,
    pattern_matched: Optional[str] = None,
) -> None:
    """Log security decision to dedicated audit file.

    Args:
        tool: Tool name (e.g., "Bash", "Edit", "Write").
        target: Command or file path being evaluated.
        decision: One of "block", "ask", "allow", "auto-approve".
        reason: Brief explanation of why this decision was made.
        pattern_matched: Optional pattern that triggered the decision.
    """
    entry: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "target": target[:500],  # Truncate long commands
        "decision": decision,
        "reason": reason,
    }
    if pattern_matched:
        entry["pattern"] = pattern_matched

    SECURITY_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(SECURITY_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")
