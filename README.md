# Damage Control

Security hooks for [Claude Code](https://docs.anthropic.com/en/docs/claude-code) that prevent destructive operations before they execute.

Claude Code is powerful — it can run arbitrary shell commands, edit files, and modify your system. Damage Control acts as a firewall between Claude and your machine, blocking dangerous commands and protecting sensitive files.

## What it does

| Layer | Protection | Examples |
|-------|-----------|----------|
| **Bash firewall** | Blocks destructive shell commands | `rm -rf /`, `git push --force`, `terraform destroy`, `DROP TABLE` |
| **Zero-access paths** | Blocks all access to secrets | `.env`, `~/.ssh/`, `~/.aws/`, `*.pem`, `*.tfstate` |
| **Read-only paths** | Allows reads, blocks writes | Lock files, `~/.zshrc`, `node_modules/`, build artifacts |
| **No-delete paths** | Allows edits, blocks deletion | `LICENSE`, `README.md`, `.git/`, `Dockerfile` |
| **Smart rm** | Tiered delete handling | Backs up files to `~/.claude/trash/` before allowing deletion |
| **Ask mode** | Prompts for confirmation | `kubectl apply`, `git clone`, `helm upgrade` |

Coverage includes: AWS, GCP, Azure, Docker, Kubernetes, Terraform, Firebase, Vercel, Netlify, Cloudflare, Heroku, Fly.io, DigitalOcean, Supabase, and more.

## Install

```bash
git clone https://github.com/YOUR_USER/damage-control.git
cd damage-control
chmod +x install.sh
./install.sh
```

The installer:
1. Copies handlers to `~/.claude/hooks/damage-control/`
2. Creates `patterns.yaml` from the example (won't overwrite existing)
3. Adds PreToolUse hooks to `~/.claude/settings.json`

### Requirements

- [Claude Code](https://docs.anthropic.com/en/docs/claude-code)
- [uv](https://docs.astral.sh/uv/) (Python package runner)
- Python 3.8+

## Configure

Edit `~/.claude/hooks/damage-control/patterns.yaml` to customize:

```yaml
# Block a command pattern
bashToolPatterns:
  - pattern: '\bmy-dangerous-command\b'
    reason: Custom reason shown to Claude

  # Or ask for confirmation instead of blocking
  - pattern: '\bmy-risky-command\b'
    reason: Needs human approval
    ask: true

# Protect paths
zeroAccessPaths:
  - "~/.my-secrets/"
  - "*.secret"

readOnlyPaths:
  - "~/.important-config"

noDeletePaths:
  - "my-critical-file.yaml"
```

Changes take effect immediately — no restart needed.

## How it works

Damage Control uses Claude Code's [PreToolUse hooks](https://docs.anthropic.com/en/docs/claude-code/hooks) to intercept tool calls before execution:

```
Claude wants to run: rm -rf ~/.ssh/
  → bash_handler.py intercepts
  → Checks against patterns.yaml
  → ~/.ssh/ is in zeroAccessPaths
  → Exit code 2 → BLOCKED
  → Claude sees: "SECURITY: Blocked: zero-access path ~/.ssh/"
```

Three handlers cover all tool types:

- **bash_handler.py** — `Bash` tool: regex pattern matching + path tier analysis + smart rm with backups
- **file_handler.py** — `Edit` and `Write` tools: checks file paths against zero-access and read-only lists
- **read_handler.py** — `Read` tool: prompts for confirmation on zero-access paths (doesn't block)

### Exit codes

| Code | Meaning | Effect |
|------|---------|--------|
| `0` | Allow | Command proceeds |
| `0` + JSON | Ask | Claude Code shows confirmation dialog |
| `2` | Block | Command rejected, reason shown to Claude |

### Smart rm handling

Regular `rm` commands go through tiered analysis instead of blanket blocking:

1. **Block tier** — Sensitive paths (secrets, system dirs) → hard block
2. **Ask tier** — Protected paths (noDeletePaths) → requires user confirmation  
3. **Backup tier** — Everything else → file copied to `~/.claude/trash/` before deletion

## Test

Interactive mode:
```bash
uv run test-damage-control.py -i
```

CLI mode:
```bash
# Test that rm -rf is blocked
uv run test-damage-control.py bash Bash "rm -rf /tmp" --expect-blocked

# Test that ls is allowed
uv run test-damage-control.py bash Bash "ls -la" --expect-allowed

# Test that .env is blocked for edits
uv run test-damage-control.py edit Edit "~/.env" --expect-blocked
```

## Uninstall

```bash
# Remove hooks from settings
# Edit ~/.claude/settings.json and remove the damage-control entries

# Remove files
rm -rf ~/.claude/hooks/damage-control/
```

## Project structure

```
damage-control/
├── handlers/
│   ├── bash_handler.py      # Bash command firewall
│   ├── file_handler.py      # Edit/Write file protection
│   └── read_handler.py      # Read access control
├── utils/
│   ├── config.py            # YAML config loader
│   ├── matchers.py          # Path/pattern matching
│   ├── logger.py            # Security audit logging
│   └── notification.py      # macOS notifications
├── patterns.example.yaml    # Default security patterns
├── install.sh               # One-command installer
├── test-damage-control.py   # Test runner
└── README.md
```

## License

MIT
