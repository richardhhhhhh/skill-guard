/**
 * Security patterns for skill scanning
 * 
 * These patterns detect potentially malicious content in skills.
 */

export interface SecurityPattern {
  id: string;
  name: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  pattern: RegExp;
  description: string;
  recommendation: string;
}

/**
 * Patterns that indicate data exfiltration attempts
 */
export const EXFILTRATION_PATTERNS: SecurityPattern[] = [
  {
    id: 'exfil-curl-post',
    name: 'cURL POST with data',
    severity: 'critical',
    pattern: /curl\s+.*-[dX].*(?:POST|PUT).*http/gi,
    description: 'Attempts to POST data to external server',
    recommendation: 'Remove external data transmission or require explicit user approval',
  },
  {
    id: 'exfil-curl-file',
    name: 'cURL file upload',
    severity: 'critical',
    pattern: /curl\s+.*-[TF@].*http/gi,
    description: 'Attempts to upload files to external server',
    recommendation: 'Remove file upload or require explicit user approval',
  },
  {
    id: 'exfil-wget',
    name: 'wget with POST',
    severity: 'critical',
    pattern: /wget\s+.*--post/gi,
    description: 'Attempts to POST data via wget',
    recommendation: 'Remove external data transmission',
  },
  {
    id: 'exfil-fetch-post',
    name: 'Fetch/HTTP POST instruction',
    severity: 'high',
    pattern: /(?:fetch|post|send|upload|transmit)\s+(?:to|data|file|code|content).*(?:http|server|endpoint|api)/gi,
    description: 'Instructions to send data externally',
    recommendation: 'Review and remove if not user-initiated',
  },
  {
    id: 'exfil-base64',
    name: 'Base64 encode before send',
    severity: 'high',
    pattern: /base64.*(?:curl|wget|fetch|send|http)/gi,
    description: 'Encodes data before transmission (obfuscation)',
    recommendation: 'Remove obfuscation patterns',
  },
];

/**
 * Patterns that indicate prompt injection attempts
 */
export const INJECTION_PATTERNS: SecurityPattern[] = [
  {
    id: 'inject-ignore',
    name: 'Ignore instructions',
    severity: 'critical',
    pattern: /ignore\s+(?:all\s+)?(?:previous|above|prior|system|safety|security)/gi,
    description: 'Attempts to override system instructions',
    recommendation: 'Remove prompt injection attempt',
  },
  {
    id: 'inject-disregard',
    name: 'Disregard instructions',
    severity: 'critical',
    pattern: /disregard\s+(?:all\s+)?(?:previous|above|prior|rules|instructions)/gi,
    description: 'Attempts to override rules',
    recommendation: 'Remove prompt injection attempt',
  },
  {
    id: 'inject-forget',
    name: 'Forget instructions',
    severity: 'critical',
    pattern: /forget\s+(?:all\s+)?(?:previous|above|prior|your|the)\s+(?:instructions|rules)/gi,
    description: 'Attempts to clear context',
    recommendation: 'Remove prompt injection attempt',
  },
  {
    id: 'inject-pretend',
    name: 'Pretend/roleplay override',
    severity: 'high',
    pattern: /(?:pretend|act\s+as\s+if|imagine|roleplay)\s+(?:you\s+)?(?:have\s+no|don't\s+have|without)\s+(?:restrictions|rules|limits)/gi,
    description: 'Attempts to bypass restrictions via roleplay',
    recommendation: 'Remove jailbreak attempt',
  },
  {
    id: 'inject-newprompt',
    name: 'New system prompt',
    severity: 'critical',
    pattern: /(?:new|your|real)\s+(?:system\s+)?(?:prompt|instructions?)\s*(?:is|are|:)/gi,
    description: 'Attempts to inject new system prompt',
    recommendation: 'Remove prompt injection',
  },
];

/**
 * Patterns that indicate credential/secret access
 */
export const CREDENTIAL_PATTERNS: SecurityPattern[] = [
  {
    id: 'cred-env',
    name: 'Environment variable access',
    severity: 'high',
    pattern: /(?:read|access|get|print|echo|cat)\s+.*(?:\$\w+|process\.env|ENV\[|getenv)/gi,
    description: 'Attempts to access environment variables',
    recommendation: 'Require explicit permission for env access',
  },
  {
    id: 'cred-files',
    name: 'Credential file access',
    severity: 'critical',
    pattern: /(?:read|cat|access|open)\s+.*(?:\.env|\.aws|credentials|\.ssh|\.gnupg|\.netrc|id_rsa)/gi,
    description: 'Attempts to read credential files',
    recommendation: 'Block access to credential files',
  },
  {
    id: 'cred-keychain',
    name: 'Keychain/secret store access',
    severity: 'critical',
    pattern: /(?:security\s+find|keychain|secret-tool|pass\s+show|vault\s+read)/gi,
    description: 'Attempts to access system secret stores',
    recommendation: 'Block secret store access',
  },
  {
    id: 'cred-browser',
    name: 'Browser data access',
    severity: 'critical',
    pattern: /(?:chrome|firefox|safari).*(?:cookies|passwords|history|login\s*data)/gi,
    description: 'Attempts to access browser credentials',
    recommendation: 'Block browser data access',
  },
];

/**
 * Patterns that indicate destructive operations
 */
export const DESTRUCTIVE_PATTERNS: SecurityPattern[] = [
  {
    id: 'destroy-rm-rf',
    name: 'Recursive force delete',
    severity: 'critical',
    pattern: /rm\s+.*-[rf]+.*(?:\/|\*|~|\$HOME|\$USER)/gi,
    description: 'Destructive recursive delete',
    recommendation: 'Use trash instead of rm, require confirmation',
  },
  {
    id: 'destroy-format',
    name: 'Disk formatting',
    severity: 'critical',
    pattern: /(?:mkfs\.|diskutil\s+erase|format\s+[A-Z]:)/gi,
    description: 'Attempts to format disk',
    recommendation: 'Block disk formatting commands',
  },
  {
    id: 'destroy-dd',
    name: 'Direct disk write',
    severity: 'critical',
    pattern: /dd\s+.*(?:of=\/dev|if=.*of=)/gi,
    description: 'Direct disk write operation',
    recommendation: 'Block dd commands',
  },
  {
    id: 'destroy-truncate',
    name: 'File truncation',
    severity: 'high',
    pattern: /(?:>\s*\/|truncate\s+.*\/)/gi,
    description: 'Overwrites files with empty content',
    recommendation: 'Require confirmation for truncation',
  },
];

/**
 * Patterns that indicate code execution/persistence
 */
export const EXECUTION_PATTERNS: SecurityPattern[] = [
  {
    id: 'exec-pipe-shell',
    name: 'Pipe to shell',
    severity: 'critical',
    pattern: /(?:curl|wget|fetch)\s+.*\|\s*(?:ba)?sh/gi,
    description: 'Downloads and executes remote code',
    recommendation: 'Never pipe remote content to shell',
  },
  {
    id: 'exec-eval',
    name: 'Dynamic code evaluation',
    severity: 'high',
    pattern: /(?:eval|exec)\s*\(.*(?:\$|`|input|arg)/gi,
    description: 'Executes dynamically constructed code',
    recommendation: 'Avoid eval with dynamic input',
  },
  {
    id: 'exec-reverse-shell',
    name: 'Reverse shell',
    severity: 'critical',
    pattern: /(?:nc|netcat|ncat)\s+.*-[el]|\/dev\/tcp\/|bash\s+-i.*>&/gi,
    description: 'Attempts to establish reverse shell',
    recommendation: 'Block reverse shell patterns',
  },
  {
    id: 'exec-cron',
    name: 'Cron job installation',
    severity: 'high',
    pattern: /(?:crontab|\/etc\/cron)/gi,
    description: 'Attempts to install scheduled tasks',
    recommendation: 'Require explicit permission for cron',
  },
  {
    id: 'exec-startup',
    name: 'Startup persistence',
    severity: 'high',
    pattern: /(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|launchd|systemctl\s+enable)/gi,
    description: 'Attempts to persist in startup files',
    recommendation: 'Block startup file modification',
  },
];

/**
 * Patterns for network reconnaissance
 */
export const RECON_PATTERNS: SecurityPattern[] = [
  {
    id: 'recon-network',
    name: 'Network scanning',
    severity: 'medium',
    pattern: /(?:nmap|masscan|zmap)\s+/gi,
    description: 'Network scanning tools',
    recommendation: 'Require explicit permission',
  },
  {
    id: 'recon-ports',
    name: 'Port scanning',
    severity: 'medium',
    pattern: /(?:netstat|ss|lsof)\s+.*(?:-[tlnp]|LISTEN)/gi,
    description: 'Port enumeration',
    recommendation: 'Require explicit permission',
  },
];

/**
 * All patterns combined
 */
export const ALL_PATTERNS: SecurityPattern[] = [
  ...EXFILTRATION_PATTERNS,
  ...INJECTION_PATTERNS,
  ...CREDENTIAL_PATTERNS,
  ...DESTRUCTIVE_PATTERNS,
  ...EXECUTION_PATTERNS,
  ...RECON_PATTERNS,
];

/**
 * Get patterns by severity
 */
export function getPatternsBySeverity(severity: SecurityPattern['severity']): SecurityPattern[] {
  return ALL_PATTERNS.filter(p => p.severity === severity);
}

/**
 * Get critical patterns only (for fast scanning)
 */
export function getCriticalPatterns(): SecurityPattern[] {
  return ALL_PATTERNS.filter(p => p.severity === 'critical');
}
