/**
 * Skill Guard
 * 
 * Security scanner and runtime protection for Claude Code skills.
 * 
 * @example
 * ```typescript
 * import { scanSkill, isSkillSafe, RuntimeGuard } from 'skill-guard';
 * 
 * // Scan a skill file
 * const result = scanSkill(skillContent, 'my-skill/SKILL.md');
 * console.log(result.safe); // true or false
 * 
 * // Quick safety check
 * if (!isSkillSafe(skillContent)) {
 *   throw new Error('Skill failed security check');
 * }
 * 
 * // Runtime protection
 * const guard = new RuntimeGuard();
 * const safeExec = guard.wrap(originalExec);
 * ```
 */

// Scanner
export { 
  SkillScanner, 
  scanSkill, 
  isSkillSafe,
  type ScanResult,
  type ScanMatch,
  type ScanOptions,
} from './scanner/index.js';

export {
  ALL_PATTERNS,
  EXFILTRATION_PATTERNS,
  INJECTION_PATTERNS,
  CREDENTIAL_PATTERNS,
  DESTRUCTIVE_PATTERNS,
  EXECUTION_PATTERNS,
  RECON_PATTERNS,
  getCriticalPatterns,
  getPatternsBySeverity,
  type SecurityPattern,
} from './scanner/patterns.js';

// Auditor
export {
  buildAuditPrompt,
  parseAuditResponse,
  formatAuditReport,
  type AuditResult,
  type AuditIssue,
} from './auditor/index.js';

// Runtime Guard
export {
  RuntimeGuard,
  createDefaultGuard,
  type GuardConfig,
  type BlockedCommand,
} from './runtime/guard.js';
