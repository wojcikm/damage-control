#!/usr/bin/env python3
# /// script
# requires-python = ">=3.8"
# dependencies = []
# ///
"""macOS notification utility for Claude Code hooks."""

import subprocess
import sys


def notify(message: str, title: str = "Claude Code", sound: str = "Glass") -> None:
    """Send macOS notification with sound.

    Args:
        message: Notification body text.
        title: Notification title.
        sound: Sound name to play.
    """
    script = f'display notification "{message}" with title "{title}" sound name "{sound}"'
    subprocess.Popen(
        ["osascript", "-e", script],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
    )


def main() -> None:
    """CLI entry point - takes message as argument."""
    message = sys.argv[1] if len(sys.argv) > 1 else "Claude Code"
    notify(message)


if __name__ == "__main__":
    main()
