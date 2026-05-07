#!/bin/bash
set -e

# Damage Control — Claude Code Security Hooks
# Installer script

INSTALL_DIR="$HOME/.claude/hooks/damage-control"
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== Damage Control Installer ==="
echo ""

# --- 1. Copy files ---
echo "[1/3] Installing to $INSTALL_DIR ..."

mkdir -p "$INSTALL_DIR/handlers"
mkdir -p "$INSTALL_DIR/utils"

cp "$REPO_DIR/handlers/bash_handler.py"  "$INSTALL_DIR/handlers/"
cp "$REPO_DIR/handlers/file_handler.py"  "$INSTALL_DIR/handlers/"
cp "$REPO_DIR/handlers/read_handler.py"  "$INSTALL_DIR/handlers/"

cp "$REPO_DIR/utils/__init__.py"    "$INSTALL_DIR/utils/"
cp "$REPO_DIR/utils/config.py"      "$INSTALL_DIR/utils/"
cp "$REPO_DIR/utils/matchers.py"    "$INSTALL_DIR/utils/"
cp "$REPO_DIR/utils/logger.py"      "$INSTALL_DIR/utils/"
cp "$REPO_DIR/utils/notification.py" "$INSTALL_DIR/utils/"

# --- 2. Create patterns.yaml if it doesn't exist ---
if [ ! -f "$INSTALL_DIR/patterns.yaml" ]; then
    echo "[2/3] Creating patterns.yaml from example ..."
    cp "$REPO_DIR/patterns.example.yaml" "$INSTALL_DIR/patterns.yaml"
else
    echo "[2/3] patterns.yaml already exists, skipping (won't overwrite your config)"
fi

# --- 3. Patch settings.json ---
echo "[3/3] Configuring hooks in Claude Code settings ..."

SETTINGS="$HOME/.claude/settings.json"

if [ ! -f "$SETTINGS" ]; then
    echo '{}' > "$SETTINGS"
fi

# Check if damage-control hooks are already configured
if grep -q "damage-control" "$SETTINGS" 2>/dev/null; then
    echo "  Hooks already configured in settings.json, skipping."
else
    # Use python to safely merge hooks into settings.json
    python3 - "$SETTINGS" <<'PYEOF'
import json, sys

settings_path = sys.argv[1]
with open(settings_path) as f:
    settings = json.load(f)

hooks = settings.setdefault("hooks", {})
pre = hooks.setdefault("PreToolUse", [])

dc_hooks = [
    {
        "matcher": "Bash",
        "hooks": [{
            "type": "command",
            "command": "uv run ~/.claude/hooks/damage-control/handlers/bash_handler.py",
            "timeout": 5
        }]
    },
    {
        "matcher": "Read",
        "hooks": [{
            "type": "command",
            "command": "uv run ~/.claude/hooks/damage-control/handlers/read_handler.py",
            "timeout": 5
        }]
    },
    {
        "matcher": "Edit",
        "hooks": [{
            "type": "command",
            "command": "uv run ~/.claude/hooks/damage-control/handlers/file_handler.py",
            "timeout": 5
        }]
    },
    {
        "matcher": "Write",
        "hooks": [{
            "type": "command",
            "command": "uv run ~/.claude/hooks/damage-control/handlers/file_handler.py",
            "timeout": 5
        }]
    },
]

pre.extend(dc_hooks)

with open(settings_path, "w") as f:
    json.dump(settings, f, indent=2)

print("  Added 4 PreToolUse hooks (Bash, Read, Edit, Write)")
PYEOF
fi

echo ""
echo "=== DONE ==="
echo ""
echo "Damage Control is now active. Claude Code will:"
echo "  - Block dangerous bash commands (rm -rf /, terraform destroy, etc.)"
echo "  - Protect sensitive files (.env, ~/.ssh/, credentials)"
echo "  - Guard read-only files (lock files, build artifacts)"
echo "  - Prevent deletion of important files (LICENSE, README, .git/)"
echo "  - Back up files to ~/.claude/trash/ before allowing deletion"
echo ""
echo "Customize: edit ~/.claude/hooks/damage-control/patterns.yaml"
echo "Test:      uv run $(dirname "$0")/test-damage-control.py -i"
