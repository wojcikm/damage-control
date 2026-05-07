#!/usr/bin/env python3
# /// script
# requires-python = ">=3.8"
# dependencies = ["pyyaml"]
# ///
"""Claude Code Security Firewall - Bash command checker.

Blocks dangerous bash commands before execution via PreToolUse hook.
Loads patterns from patterns.yaml for easy customization.

Exit codes:
  0 = Allow command (or JSON output with permissionDecision)
  2 = Block command (stderr fed back to Claude)
"""

import fnmatch
import json
import os
import re
import shlex
import shutil
import sys
from datetime import datetime
from pathlib import Path

# Add parent to path for utils import
sys.path.insert(0, str(Path(__file__).parent.parent))

from utils.config import load_config
from utils.matchers import (
    READ_ONLY_BLOCKED,
    NO_DELETE_BLOCKED,
    check_path_patterns,
    match_path,
    is_glob_pattern,
    glob_to_regex,
)

TRASH_DIR = Path.home() / ".claude" / "trash"


def _extract_rm_subcommands(command: str) -> list[str]:
    """Extract rm/rmdir subcommands from a potentially chained command.

    Handles: cmd1 && rm file && cmd2, cmd1; rm file, cmd1 || rm file
    """
    # Split on shell operators
    parts = re.split(r'\s*(?:&&|\|\||;)\s*', command)
    return [p.strip() for p in parts if re.match(r'\s*(rm|rmdir)\s+', p.strip())]


def _parse_rm_targets(command: str) -> list[str]:
    """Extract file/directory paths from an rm or rmdir command.

    Parses the command, skips flags (tokens starting with -),
    and returns remaining tokens as target paths.
    Handles brace expansion like {a,b,c} and shell globs.
    """
    # Extract only rm/rmdir parts from chained commands
    rm_parts = _extract_rm_subcommands(command)
    if not rm_parts:
        return []

    targets = []
    for rm_cmd in rm_parts:
        # Expand brace patterns like {a.txt,b.txt,c.txt}
        expanded = _expand_braces(rm_cmd)

        for cmd in expanded:
            try:
                tokens = shlex.split(cmd)
            except ValueError:
                tokens = cmd.split()

            # Skip the rm/rmdir command itself
            for token in tokens[1:]:
                if token == "--":
                    continue
                if token.startswith("-"):
                    continue
                targets.append(token)

    return targets


def _expand_braces(command: str) -> list[str]:
    """Expand shell brace patterns in rm commands.

    Handles patterns like: rm dir/{a.txt,b.txt}
    Returns list of equivalent commands.
    """
    match = re.search(r'(\S*)\{([^}]+)\}(\S*)', command)
    if not match:
        return [command]

    prefix = match.group(1)
    items = match.group(2).split(",")
    suffix = match.group(3)

    expanded_paths = " ".join(f"{prefix}{item}{suffix}" for item in items)
    new_command = command[:match.start()] + expanded_paths + command[match.end():]

    # Recurse for nested braces
    return _expand_braces(new_command)


def _classify_rm_path(path: str, config: dict) -> str:
    """Classify a path into a deletion tier.

    Returns one of:
      'block'  — sensitive path, hard block
      'ask'    — important path, needs user confirmation
      'backup' — regular file, allow but backup first
    """
    resolved = os.path.expanduser(path)

    # Try to resolve to absolute path (relative to cwd)
    if not os.path.isabs(resolved):
        resolved = os.path.abspath(resolved)

    # Tier 1: BLOCK — zero-access paths (secrets, creds, system)
    for zero_path in config.get("zeroAccessPaths", []):
        if match_path(resolved, zero_path):
            return "block"

    # Tier 1b: BLOCK — system directories
    system_prefixes = ["/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/System/"]
    for sp in system_prefixes:
        if resolved.startswith(sp):
            return "block"

    # Tier 2: ASK — noDeletePaths (important project files)
    basename = os.path.basename(resolved)
    for no_delete in config.get("noDeletePaths", []):
        if match_path(resolved, no_delete):
            return "ask"
        # Also check basename matching for filename patterns
        # (e.g., ".gitignore", "README.md", "Dockerfile")
        if not no_delete.startswith("/") and not no_delete.startswith("~"):
            if is_glob_pattern(no_delete):
                if fnmatch.fnmatch(basename, no_delete) or fnmatch.fnmatch(basename.lower(), no_delete.lower()):
                    return "ask"
            elif basename == no_delete or basename == no_delete.rstrip("/"):
                return "ask"

    # Tier 3: BACKUP — everything else
    return "backup"


def _backup_file(path: str) -> str | None:
    """Create a backup of a file before deletion.

    Copies the file to ~/.claude/trash/ with metadata.
    Returns the backup path, or None if file doesn't exist.
    """
    resolved = os.path.expanduser(path)
    if not os.path.isabs(resolved):
        resolved = os.path.abspath(resolved)

    if not os.path.exists(resolved):
        return None

    TRASH_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    basename = os.path.basename(resolved)
    backup_name = f"{timestamp}_{basename}"
    backup_path = TRASH_DIR / backup_name

    # Handle name collisions
    counter = 1
    while backup_path.exists():
        backup_name = f"{timestamp}_{counter}_{basename}"
        backup_path = TRASH_DIR / backup_name
        counter += 1

    # Copy file or directory
    if os.path.isdir(resolved):
        shutil.copytree(resolved, backup_path)
    else:
        shutil.copy2(resolved, backup_path)

    # Write metadata
    meta_path = backup_path.parent / f"{backup_name}.meta"
    meta_path.write_text(
        f"original_path: {resolved}\n"
        f"backup_time: {datetime.now().isoformat()}\n"
        f"type: {'directory' if os.path.isdir(resolved) else 'file'}\n"
    )

    return str(backup_path)


def handle_rm(command: str, config: dict) -> tuple[bool, bool, str]:
    """Handle rm/rmdir commands with tiered path analysis and backup.

    Returns: (blocked, ask, reason) — same contract as check_command.
    """
    targets = _parse_rm_targets(command)

    if not targets:
        return False, False, ""

    # Check all targets — use the most restrictive tier
    blocked_paths = []
    ask_paths = []
    backup_paths = []

    for target in targets:
        tier = _classify_rm_path(target, config)
        if tier == "block":
            blocked_paths.append(target)
        elif tier == "ask":
            ask_paths.append(target)
        else:
            backup_paths.append(target)

    # If any path is blocked, block the whole command
    if blocked_paths:
        return True, False, f"Blocked: rm on sensitive path(s): {', '.join(blocked_paths)}"

    # If any path needs confirmation — block with descriptive message
    # (using block instead of ask because prompt hook can override ask)
    if ask_paths:
        return True, False, f"Blocked: rm on protected path(s): {', '.join(ask_paths)}. User must run manually."

    # All paths are in backup tier — create backups before allowing
    backed_up = []
    for target in backup_paths:
        result = _backup_file(target)
        if result:
            backed_up.append(result)

    if backed_up:
        # Log to stderr so user sees it (informational, not blocking)
        names = [os.path.basename(b) for b in backed_up]
        print(f"Backed up {len(backed_up)} file(s) to ~/.claude/trash/: {', '.join(names)}", file=sys.stderr)

    return False, False, ""


def check_command(command: str, config: dict) -> tuple[bool, bool, str]:
    """Check if command should be blocked or requires confirmation.

    Returns: (blocked, ask, reason)
      - blocked=True, ask=False: Block the command
      - blocked=False, ask=True: Show confirmation dialog
      - blocked=False, ask=False: Allow the command
    """
    patterns = config.get("bashToolPatterns", [])
    zero_access_paths = config.get("zeroAccessPaths", [])
    read_only_paths = config.get("readOnlyPaths", [])
    no_delete_paths = config.get("noDeletePaths", [])

    # 0. Handle rm/rmdir with smart tiered logic (before pattern matching)
    if re.search(r'\b(rm|rmdir)\s+', command):
        blocked, ask, reason = handle_rm(command, config)
        if blocked or ask:
            return blocked, ask, reason
        # If handle_rm allows (backup tier), continue to pattern checks
        # but skip the rm-specific catastrophic patterns (they're redundant)
        # since handle_rm already checked sensitivity tiers

    # 1. Check against patterns from YAML (may block or ask)
    for item in patterns:
        pattern = item.get("pattern", "")
        reason = item.get("reason", "Blocked by pattern")
        should_ask = item.get("ask", False)

        try:
            if re.search(pattern, command, re.IGNORECASE):
                if should_ask:
                    return False, True, reason
                else:
                    return True, False, f"Blocked: {reason}"
        except re.error:
            continue

    # 2. Check for ANY access to zero-access paths (including reads)
    for zero_path in zero_access_paths:
        if is_glob_pattern(zero_path):
            glob_regex = glob_to_regex(zero_path)
            try:
                if re.search(glob_regex, command, re.IGNORECASE):
                    return True, False, f"Blocked: zero-access pattern {zero_path} (no operations allowed)"
            except re.error:
                continue
        else:
            expanded = os.path.expanduser(zero_path)
            expanded_clean = expanded.rstrip('/')
            original_clean = zero_path.rstrip('/')

            escaped_expanded = re.escape(expanded_clean)
            escaped_original = re.escape(original_clean)

            path_suffix = r'(?:/[^\s"\']*|(?=\s|$|["\']))'

            try:
                if re.search(escaped_expanded + path_suffix, command) or \
                   re.search(escaped_original + path_suffix, command):
                    return True, False, f"Blocked: zero-access path {zero_path} (no operations allowed)"
            except re.error:
                continue

    # 3. Check for modifications to read-only paths
    for readonly in read_only_paths:
        blocked, reason = check_path_patterns(command, readonly, READ_ONLY_BLOCKED, "read-only path")
        if blocked:
            return True, False, reason

    # 4. Check for deletions on no-delete paths
    for no_delete in no_delete_paths:
        blocked, reason = check_path_patterns(command, no_delete, NO_DELETE_BLOCKED, "no-delete path")
        if blocked:
            return True, False, reason

    return False, False, ""


def main() -> None:
    config = load_config()

    try:
        input_data = json.load(sys.stdin)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON input: {e}", file=sys.stderr)
        sys.exit(1)

    tool_name = input_data.get("tool_name", "")
    tool_input = input_data.get("tool_input", {})

    if tool_name != "Bash":
        sys.exit(0)

    command = tool_input.get("command", "")
    if not command:
        sys.exit(0)

    is_blocked, should_ask, reason = check_command(command, config)

    if is_blocked:
        print(f"SECURITY: {reason}", file=sys.stderr)
        print(f"Command: {command[:100]}{'...' if len(command) > 100 else ''}", file=sys.stderr)
        sys.exit(2)
    elif should_ask:
        output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason
            }
        }
        print(json.dumps(output))
        sys.exit(0)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
