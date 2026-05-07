# /// script
# requires-python = ">=3.8"
# dependencies = ["pyyaml"]
# ///
"""Shared configuration loading for Claude Code hooks."""

import os
from pathlib import Path
from typing import Any

import yaml


def get_config_path(config_name: str = "patterns.yaml") -> Path:
    """Get path to config file, checking multiple locations.

    Args:
        config_name: Name of the config file to find.

    Returns:
        Path to the config file (may not exist).
    """
    # 1. Check project hooks directory
    project_dir = os.environ.get("CLAUDE_PROJECT_DIR")
    if project_dir:
        project_config = Path(project_dir) / ".claude" / "hooks" / "damage-control" / config_name
        if project_config.exists():
            return project_config

    # 2. Installed layout: utils/ is sibling of handlers/, both under damage-control/
    #    ~/.claude/hooks/damage-control/{handlers,utils,patterns.yaml}
    install_root = Path(__file__).parent.parent
    local_config = install_root / config_name
    if local_config.exists():
        return local_config

    return local_config


def load_config(config_name: str = "patterns.yaml") -> dict[str, Any]:
    """Load configuration from YAML file.

    Args:
        config_name: Name of the config file to load.

    Returns:
        Parsed configuration dictionary.
    """
    config_path = get_config_path(config_name)

    if not config_path.exists():
        return {}

    with open(config_path, "r") as f:
        return yaml.safe_load(f) or {}
