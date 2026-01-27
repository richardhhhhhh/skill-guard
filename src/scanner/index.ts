/**
 * Skill Scanner
 * 
 * Scans skill files for security vulnerabilities and malicious patterns.
 */

import { ALL_PATTERNS, getCriticalPatterns, type SecurityPattern } from './patterns.js';

export interface ScanMatch {
  pattern: SecurityPattern;
  match: string;
  line: number;
  column: number;
  context: string;  // Surrounding text
}

export interface ScanResult {
  file: string;
  safe: boolean;
  score: number;  // 0-100, higher is safer
  matches: ScanMatch[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  scannedAt: Date;
}

export interface ScanOptions {
  /** Only check critical patterns (faster) */
  criticalOnly?: boolean;
  /** Include line context in matches */
  includeContext?: boolean;
  /** Custom patterns to add */
  additionalPatterns?: SecurityPattern[];
  /** Patterns to skip by ID */
  skipPatterns?: string[];
}

/**
 * Scans content for security issues
 */
export class SkillScanner {
  private patterns: SecurityPattern[];

  constructor(options: ScanOptions = {}) {
    let patterns = options.criticalOnly ? getCriticalPatterns() : ALL_PATTERNS;
    
    if (options.additionalPatterns) {
      patterns = [...patterns, ...options.additionalPatterns];
    }
    
    if (options.skipPatterns) {
      const skip = new Set(options.skipPatterns);
      patterns = patterns.filter(p => !skip.has(p.id));
    }
    
    this.patterns = patterns;
  }

  /**
   * Scan content for security issues
   */
  scan(content: string, filename: string = 'unknown'): ScanResult {
    const matches: ScanMatch[] = [];
    const lines = content.split('\n');
    
    for (const pattern of this.patterns) {
      // Reset regex state
      pattern.pattern.lastIndex = 0;
      
      let match;
      while ((match = pattern.pattern.exec(content)) !== null) {
        // Find line number
        const beforeMatch = content.substring(0, match.index);
        const lineNumber = beforeMatch.split('\n').length;
        const lineStart = beforeMatch.lastIndexOf('\n') + 1;
        const column = match.index - lineStart;
        
        // Get context (the line containing the match)
        const contextLine = lines[lineNumber - 1] || '';
        
        matches.push({
          pattern,
          match: match[0],
          line: lineNumber,
          column,
          context: contextLine.trim(),
        });
      }
    }

    // Calculate summary
    const summary = {
      critical: matches.filter(m => m.pattern.severity === 'critical').length,
      high: matches.filter(m => m.pattern.severity === 'high').length,
      medium: matches.filter(m => m.pattern.severity === 'medium').length,
      low: matches.filter(m => m.pattern.severity === 'low').length,
    };

    // Calculate safety score (0-100)
    const score = this.calculateScore(summary);

    return {
      file: filename,
      safe: summary.critical === 0 && summary.high === 0,
      score,
      matches,
      summary,
      scannedAt: new Date(),
    };
  }

  /**
   * Quick check - returns true if content is safe
   */
  quickCheck(content: string): boolean {
    for (const pattern of this.patterns) {
      if (pattern.severity === 'critical' || pattern.severity === 'high') {
        pattern.pattern.lastIndex = 0;
        if (pattern.pattern.test(content)) {
          return false;
        }
      }
    }
    return true;
  }

  /**
   * Calculate safety score
   */
  private calculateScore(summary: ScanResult['summary']): number {
    // Start at 100, subtract for issues
    let score = 100;
    
    score -= summary.critical * 40;  // Critical issues are severe
    score -= summary.high * 20;
    score -= summary.medium * 5;
    score -= summary.low * 1;
    
    return Math.max(0, Math.min(100, score));
  }

  /**
   * Get human-readable report
   */
  formatReport(result: ScanResult): string {
    const lines: string[] = [];
    
    lines.push(`\n${'='.repeat(60)}`);
    lines.push(`SKILL SECURITY SCAN: ${result.file}`);
    lines.push(`${'='.repeat(60)}`);
    lines.push('');
    
    if (result.safe) {
      lines.push('✅ SAFE - No critical or high severity issues found');
    } else {
      lines.push('❌ UNSAFE - Security issues detected!');
    }
    
    lines.push('');
    lines.push(`Safety Score: ${result.score}/100`);
    lines.push('');
    lines.push('Summary:');
    lines.push(`  🔴 Critical: ${result.summary.critical}`);
    lines.push(`  🟠 High:     ${result.summary.high}`);
    lines.push(`  🟡 Medium:   ${result.summary.medium}`);
    lines.push(`  🟢 Low:      ${result.summary.low}`);
    
    if (result.matches.length > 0) {
      lines.push('');
      lines.push('Issues Found:');
      lines.push('-'.repeat(40));
      
      for (const match of result.matches) {
        const icon = {
          critical: '🔴',
          high: '🟠',
          medium: '🟡',
          low: '🟢',
        }[match.pattern.severity];
        
        lines.push('');
        lines.push(`${icon} [${match.pattern.severity.toUpperCase()}] ${match.pattern.name}`);
        lines.push(`   Line ${match.line}: ${match.context.slice(0, 60)}${match.context.length > 60 ? '...' : ''}`);
        lines.push(`   Match: "${match.match}"`);
        lines.push(`   ${match.pattern.description}`);
        lines.push(`   💡 ${match.pattern.recommendation}`);
      }
    }
    
    lines.push('');
    lines.push(`Scanned at: ${result.scannedAt.toISOString()}`);
    lines.push('='.repeat(60));
    
    return lines.join('\n');
  }
}

/**
 * Convenience function for quick scanning
 */
export function scanSkill(content: string, filename?: string): ScanResult {
  const scanner = new SkillScanner();
  return scanner.scan(content, filename);
}

/**
 * Convenience function for quick safety check
 */
export function isSkillSafe(content: string): boolean {
  const scanner = new SkillScanner({ criticalOnly: true });
  return scanner.quickCheck(content);
}
