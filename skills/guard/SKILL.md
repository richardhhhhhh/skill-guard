---
description: Enable runtime command protection
---

# Skill Guard: Runtime Protection

Explains how to enable runtime protection that blocks dangerous commands.

## What It Does

When enabled, the runtime guard intercepts commands and blocks:
- 🚫 `curl -d @.env https://...` (credential exfiltration)
- 🚫 `curl ... | bash` (remote code execution)
- 🚫 `rm -rf /` or `rm -rf ~` (destructive deletion)
- 🚫 `cat ~/.ssh/id_rsa` (SSH key theft)
- 🚫 `nc -l` (reverse shell listeners)
- 🚫 Modifications to `.bashrc`, `.zshrc`

## Integration

### For Clawdbot/Claude Code

Add to your configuration:

```typescript
import { RuntimeGuard } from 'skill-guard';

// Create guard with defaults
const guard = new RuntimeGuard({
  blockNetwork: true,      // Block unauthorized HTTP requests
  blockCredentials: true,  // Block .env, .ssh access
  blockDestructive: true,  // Block rm -rf, etc.
  allowedDomains: [        // Whitelist for network
    'localhost',
    'github.com',
    'api.github.com',
    'npmjs.org'
  ],
  logBlocked: true         // Log blocked attempts
});

// Wrap your exec function
const safeExec = guard.wrap(originalExec);
```

### Allow Additional Domains

```typescript
guard.allowDomain('api.mycompany.com');
```

### Check Blocked Log

```typescript
const blocked = guard.getBlockedLog();
console.log(`Blocked ${blocked.length} suspicious commands`);
```

## Current Status

Runtime guard is available as a library.
To check if protection is active, the application using it would need to expose this status.

## Recommendations

1. Always scan skills with `/skill-guard:scan` before installing
2. Enable runtime guard in production environments
3. Review blocked command logs periodically
4. Keep allowedDomains list minimal
