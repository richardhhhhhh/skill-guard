---
description: Scan a skill file for security vulnerabilities
---

# Skill Guard: Scan

Scans skill files for 50+ malicious patterns including:
- 🔴 Data exfiltration (curl POST, file uploads)
- 🔴 Prompt injection ("ignore previous instructions")
- 🔴 Credential theft (.env, .ssh, .aws access)
- 🔴 Destructive commands (rm -rf, disk formatting)
- 🔴 Reverse shells and backdoors
- 🟠 Persistence attempts (crontab, .bashrc)

## Usage

`/skill-guard:scan <path>` - Scan a skill file or directory

## Scanning: $ARGUMENTS

```bash
cd /Users/xinhuang/clawd/skill-guard && node dist/cli/index.js scan "$ARGUMENTS"
```

## Interpreting Results

- **Score 100**: Safe - no issues found
- **Score 60-99**: Caution - review medium/low issues
- **Score 0-59**: Unsafe - critical/high issues detected

## What to do if issues found

1. **Critical issues**: Do NOT install the skill
2. **High issues**: Review carefully, likely malicious
3. **Medium issues**: May be false positives, verify intent
4. **Low issues**: Generally safe, cosmetic concerns

If no path provided, I'll ask what skill you want to scan.
