---
description: Quick safety check for a skill (pass/fail)
---

# Skill Guard: Quick Check

Fast safety check that returns pass/fail. 
Checks critical patterns only for speed.

## Usage

`/skill-guard:check <path>` - Quick safety check

## Checking: $ARGUMENTS

```bash
cd /Users/xinhuang/clawd/skill-guard && node dist/cli/index.js check "$ARGUMENTS"
```

## Results

- ✅ Exit code 0 = Safe to install
- ❌ Exit code 1 = Security issues detected

## Use Cases

1. **Before installing a skill**: Quick sanity check
2. **CI/CD pipelines**: Automated security gate
3. **Bulk checking**: Scan multiple skills fast

For detailed analysis, use `/skill-guard:scan` instead.
