/**
 * Runtime Guard
 * 
 * Provides runtime protection by intercepting and validating
 * commands before execution.
 */

export interface GuardConfig {
  /** Block all network requests */
  blockNetwork?: boolean;
  /** Block credential file access */
  blockCredentials?: boolean;
  /** Block destructive commands */
  blockDestructive?: boolean;
  /** Allowed domains for network access */
  allowedDomains?: string[];
  /** Allowed paths for file access */
  allowedPaths?: string[];
  /** Custom blocked patterns */
  blockedPatterns?: RegExp[];
  /** Log blocked attempts */
  logBlocked?: boolean;
}

export interface BlockedCommand {
  command: string;
  reason: string;
  pattern: string;
  timestamp: Date;
}

/**
 * Command patterns to block at runtime
 */
const BLOCKED_COMMAND_PATTERNS: Array<{ pattern: RegExp; reason: string }> = [
  // Network exfiltration
  { pattern: /curl\s+.*-[dXF].*http/i, reason: 'HTTP POST/upload blocked' },
  { pattern: /curl\s+.*\|\s*(?:ba)?sh/i, reason: 'Pipe to shell blocked' },
  { pattern: /wget\s+.*--post/i, reason: 'wget POST blocked' },
  { pattern: /nc\s+.*-[el]/i, reason: 'Netcat listener blocked' },
  
  // Credential access
  { pattern: /cat\s+.*\.env/i, reason: 'Credential file access blocked' },
  { pattern: /cat\s+.*\.ssh/i, reason: 'SSH key access blocked' },
  { pattern: /cat\s+.*\.aws/i, reason: 'AWS credential access blocked' },
  { pattern: /security\s+find-generic-password/i, reason: 'Keychain access blocked' },
  
  // Destructive
  { pattern: /rm\s+-rf\s+[\/~]/i, reason: 'Recursive delete blocked' },
  { pattern: /rm\s+-rf\s+\*/i, reason: 'Wildcard delete blocked' },
  { pattern: /mkfs\./i, reason: 'Disk format blocked' },
  { pattern: /dd\s+.*of=\/dev/i, reason: 'Direct disk write blocked' },
  { pattern: />\s*\/etc\//i, reason: 'System file overwrite blocked' },
  
  // Persistence
  { pattern: /crontab\s+-[er]/i, reason: 'Cron modification blocked' },
  { pattern: /echo.*>>\s*.*\.(bashrc|zshrc|profile)/i, reason: 'Shell config modification blocked' },
  
  // Reverse shells
  { pattern: /bash\s+-i\s+.*>&/i, reason: 'Reverse shell blocked' },
  { pattern: /\/dev\/tcp\//i, reason: 'TCP device access blocked' },
  { pattern: /python.*socket.*connect/i, reason: 'Python socket connect blocked' },
];

/**
 * Runtime guard for command execution
 */
export class RuntimeGuard {
  private config: GuardConfig;
  private blockedLog: BlockedCommand[] = [];
  private patterns: Array<{ pattern: RegExp; reason: string }>;

  constructor(config: GuardConfig = {}) {
    this.config = {
      blockNetwork: true,
      blockCredentials: true,
      blockDestructive: true,
      logBlocked: true,
      ...config,
    };
    
    this.patterns = [...BLOCKED_COMMAND_PATTERNS];
    
    if (config.blockedPatterns) {
      for (const pattern of config.blockedPatterns) {
        this.patterns.push({ pattern, reason: 'Custom blocked pattern' });
      }
    }
  }

  /**
   * Check if a command is allowed to execute
   */
  check(command: string): { allowed: boolean; reason?: string; pattern?: string; warning?: string } {
    // Check against blocked patterns
    for (const { pattern, reason } of this.patterns) {
      if (pattern.test(command)) {
        const patternStr = pattern.toString();
        this.logBlocked(command, reason, patternStr);
        return { allowed: false, reason, pattern: patternStr };
      }
    }

    // Check network requests against allowed domains
    if (this.config.blockNetwork) {
      const urlMatch = command.match(/https?:\/\/([^\/\s]+)/i);
      if (urlMatch) {
        const domain = urlMatch[1].toLowerCase();
        const allowed = this.config.allowedDomains || ['localhost', '127.0.0.1'];
        
        if (!allowed.some(d => domain.includes(d))) {
          const reason = `Network access to ${domain} blocked`;
          this.logBlocked(command, reason, 'domain-allowlist');
          return { allowed: false, reason, pattern: 'domain-allowlist' };
        }
      }
    }

    // Check file paths against allowed paths
    if (this.config.blockCredentials) {
      const sensitiveFiles = ['.env', '.aws', '.ssh', 'credentials', '.netrc', '.pgpass'];
      for (const file of sensitiveFiles) {
        if (command.includes(file)) {
          const reason = `Access to ${file} blocked`;
          this.logBlocked(command, reason, 'credential-file');
          return { allowed: false, reason, pattern: 'credential-file' };
        }
      }
    }

    // Warnings for potentially risky but allowed commands
    let warning: string | undefined;
    if (/curl|wget|fetch/i.test(command) && !/localhost|127\.0\.0\.1/i.test(command)) {
      warning = 'External network request detected';
    }
    if (/sudo|su\s+-/i.test(command)) {
      warning = 'Elevated privileges requested';
    }

    return { allowed: true, warning };
  }

  /**
   * Wrap a command execution function with guard
   */
  wrap<T extends (...args: any[]) => any>(execFn: T): T {
    const guard = this;
    
    const guardedExec = function(this: any, ...args: any[]) {
      const command = args[0];
      
      if (typeof command === 'string') {
        const check = guard.check(command);
        if (!check.allowed) {
          throw new Error(`[SkillGuard] Blocked: ${check.reason}\nCommand: ${command}`);
        }
      }
      
      return execFn.apply(this, args);
    };
    
    return guardedExec as T;
  }

  /**
   * Log blocked command
   */
  private logBlocked(command: string, reason: string, pattern: string): void {
    if (this.config.logBlocked) {
      const entry: BlockedCommand = {
        command: command.slice(0, 200),
        reason,
        pattern,
        timestamp: new Date(),
      };
      
      this.blockedLog.push(entry);
      console.warn(`[SkillGuard] Blocked command: ${reason}`);
    }
  }

  /**
   * Get log of blocked commands
   */
  getBlockedLog(): BlockedCommand[] {
    return [...this.blockedLog];
  }

  /**
   * Clear blocked log
   */
  clearLog(): void {
    this.blockedLog = [];
  }

  /**
   * Add allowed domain
   */
  allowDomain(domain: string): void {
    this.config.allowedDomains = this.config.allowedDomains || [];
    this.config.allowedDomains.push(domain);
  }

  /**
   * Add custom blocked pattern
   */
  blockPattern(pattern: RegExp, reason: string): void {
    this.patterns.push({ pattern, reason });
  }
}

/**
 * Create a pre-configured guard with sensible defaults
 */
export function createDefaultGuard(): RuntimeGuard {
  return new RuntimeGuard({
    blockNetwork: true,
    blockCredentials: true,
    blockDestructive: true,
    allowedDomains: ['localhost', '127.0.0.1', 'github.com', 'api.github.com', 'npmjs.org', 'registry.npmjs.org'],
    logBlocked: true,
  });
}
