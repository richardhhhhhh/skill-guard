---
description: Quick safety check for skills (returns exit codes for automation)
---

# Skill Guard: Check

Quick pass/fail security check with exit codes. Perfect for:
- CI/CD pipelines
- Pre-install verification  
- Automation scripts

## Exit Codes

- **0** = Safe (no issues)
- **1** = Warning (high/medium issues - review recommended)
- **2** = Blocked (critical issues - do not use)

## Usage

`/skill-guard:check <path>` - Quick safety check

## Checking: $ARGUMENTS

```bash
cd /Users/xinhuang/clawd/skill-guard && node dist/cli/index.js check "$ARGUMENTS"
```

## Examples

```bash
# Simple check
skill-guard check ./my-skill/SKILL.md

# Use in automation
skill-guard check ./skill.md && echo "Safe to install"

# Check with JSON output
skill-guard check ./skill.md --json
```

## When to Use

- **scan** = Detailed report for humans
- **check** = Exit codes for scripts/automation

If the check fails (exit 1 or 2), run `skill-guard scan` for details.
