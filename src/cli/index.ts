#!/usr/bin/env node
/**
 * Skill Guard CLI
 * 
 * Security scanner and runtime protection for Claude Code skills.
 * 
 * Exit codes:
 *   0 = Safe (no issues)
 *   1 = Warning (high/medium issues)
 *   2 = Critical (critical issues - blocked)
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { execSync } from 'node:child_process';
import { SkillScanner } from '../scanner/index.js';
import { buildAuditPrompt } from '../auditor/index.js';
import { RuntimeGuard, createDefaultGuard } from '../runtime/index.js';

// ANSI colors
const colors = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  bgRed: '\x1b[41m',
  bgGreen: '\x1b[42m',
  bgYellow: '\x1b[43m',
};

const c = colors;

const VERSION = '2.0.0';

const BANNER = `
${c.cyan}${c.bold}┌─────────────────────────────────────────┐
│  🛡️  SKILL GUARD v${VERSION}                   │
│  Security Scanner for Claude Code       │
└─────────────────────────────────────────┘${c.reset}
`;

const HELP = `
${BANNER}
${c.bold}Usage:${c.reset}
  skill-guard scan <path>       Full security scan with detailed report
  skill-guard check <path>      Quick check (exit 0=safe, 1=warn, 2=block)
  skill-guard exec "<command>"  Execute with runtime protection
  skill-guard audit <path>      Generate LLM audit prompt
  skill-guard help              Show this help

${c.bold}Options:${c.reset}
  --critical-only    Only check critical severity patterns
  --json             Output results as JSON
  --quiet, -q        Suppress output (just exit codes)
  --no-color         Disable colored output

${c.bold}Examples:${c.reset}
  skill-guard scan ./my-skill/SKILL.md
  skill-guard scan ./skills/                 # Scan directory
  skill-guard check ./skill.md && echo "Safe!"
  skill-guard exec "curl https://api.example.com"

${c.bold}Exit Codes:${c.reset}
  ${c.green}0${c.reset} = Safe - no issues found
  ${c.yellow}1${c.reset} = Warning - high/medium issues (review recommended)
  ${c.red}2${c.reset} = Blocked - critical issues (do not use)
`;

async function main() {
  const args = process.argv.slice(2);
  
  // Handle no-color flag
  if (args.includes('--no-color') || process.env.NO_COLOR) {
    Object.keys(colors).forEach(k => (colors as any)[k] = '');
  }
  
  if (args.length === 0 || args[0] === 'help' || args[0] === '--help' || args[0] === '-h') {
    console.log(HELP);
    process.exit(0);
  }
  
  if (args[0] === '--version' || args[0] === '-v') {
    console.log(`skill-guard v${VERSION}`);
    process.exit(0);
  }

  const command = args[0];
  const targetPath = args[1];
  const flags = new Set(args.slice(2));
  
  if (!targetPath && command !== 'exec') {
    console.error(`${c.red}Error: Path required${c.reset}`);
    console.log(HELP);
    process.exit(1);
  }

  switch (command) {
    case 'scan':
      await scanCommand(targetPath, flags);
      break;
    case 'check':
      await checkCommand(targetPath, flags);
      break;
    case 'exec':
      const cmdArgs = args.slice(1).join(' ');
      await execCommand(cmdArgs, flags);
      break;
    case 'audit':
      await auditCommand(targetPath, flags);
      break;
    default:
      console.error(`${c.red}Unknown command: ${command}${c.reset}`);
      console.log(HELP);
      process.exit(1);
  }
}

async function scanCommand(targetPath: string, flags: Set<string>) {
  const quiet = flags.has('--quiet') || flags.has('-q');
  const json = flags.has('--json');
  
  if (!quiet && !json) {
    console.log(BANNER);
  }
  
  const scanner = new SkillScanner({
    criticalOnly: flags.has('--critical-only'),
  });
  
  const files = getFiles(targetPath);
  
  if (files.length === 0) {
    console.error(`${c.red}No skill files found at: ${targetPath}${c.reset}`);
    process.exit(1);
  }
  
  const results = [];
  let hasCritical = false;
  let hasHighMedium = false;
  
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    const result = scanner.scan(content, file);
    results.push(result);
    
    if (result.summary.critical > 0) hasCritical = true;
    if (result.summary.high > 0 || result.summary.medium > 0) hasHighMedium = true;
    
    if (!json && !quiet) {
      printScanResult(file, result);
    }
  }
  
  if (json) {
    console.log(JSON.stringify(results, null, 2));
  } else if (!quiet) {
    // Print summary
    console.log(`\n${c.bold}${'─'.repeat(50)}${c.reset}`);
    console.log(`${c.bold}SUMMARY${c.reset}`);
    console.log(`${'─'.repeat(50)}`);
    console.log(`Files scanned: ${files.length}`);
    
    if (hasCritical) {
      console.log(`\n${c.bgRed}${c.white}${c.bold} ❌ BLOCKED ${c.reset} Critical security issues found`);
      console.log(`${c.dim}These skills should NOT be used.${c.reset}`);
    } else if (hasHighMedium) {
      console.log(`\n${c.bgYellow}${c.bold} ⚠️  WARNING ${c.reset} Some security concerns found`);
      console.log(`${c.dim}Review carefully before using.${c.reset}`);
    } else {
      console.log(`\n${c.bgGreen}${c.bold} ✅ SAFE ${c.reset} No security issues detected`);
    }
    console.log();
  }
  
  // Exit codes: 0=safe, 1=warning, 2=critical
  if (hasCritical) process.exit(2);
  if (hasHighMedium) process.exit(1);
  process.exit(0);
}

function printScanResult(file: string, result: any) {
  const fileName = path.relative(process.cwd(), file);
  
  console.log(`\n${c.bold}📄 ${fileName}${c.reset}`);
  console.log(`${'─'.repeat(50)}`);
  
  // Score bar
  const score = result.score;
  const barWidth = 30;
  const filled = Math.round((score / 100) * barWidth);
  const empty = barWidth - filled;
  
  let scoreColor = c.green;
  if (score < 60) scoreColor = c.red;
  else if (score < 80) scoreColor = c.yellow;
  
  console.log(`Score: ${scoreColor}${c.bold}${score}/100${c.reset} [${'█'.repeat(filled)}${'░'.repeat(empty)}]`);
  
  // Summary counts
  const s = result.summary;
  if (s.critical > 0) console.log(`  ${c.red}● Critical: ${s.critical}${c.reset}`);
  if (s.high > 0) console.log(`  ${c.yellow}● High: ${s.high}${c.reset}`);
  if (s.medium > 0) console.log(`  ${c.blue}● Medium: ${s.medium}${c.reset}`);
  if (s.low > 0) console.log(`  ${c.dim}● Low: ${s.low}${c.reset}`);
  
  // Top issues
  if (result.matches.length > 0) {
    console.log(`\n${c.bold}Issues:${c.reset}`);
    
    const topIssues = result.matches.slice(0, 5);
    for (const match of topIssues) {
      const severityColors: Record<string, string> = {
        critical: c.red,
        high: c.yellow,
        medium: c.blue,
        low: c.dim,
      };
      const sevColor = severityColors[match.pattern.severity] || c.white;
      
      console.log(`\n  ${sevColor}[${match.pattern.severity.toUpperCase()}]${c.reset} ${match.pattern.name}`);
      console.log(`  ${c.dim}Line ${match.line}:${c.reset} ${match.match.substring(0, 60)}${match.match.length > 60 ? '...' : ''}`);
      console.log(`  ${c.cyan}→ ${match.pattern.recommendation}${c.reset}`);
    }
    
    if (result.matches.length > 5) {
      console.log(`\n  ${c.dim}... and ${result.matches.length - 5} more issues${c.reset}`);
    }
  }
}

async function checkCommand(targetPath: string, flags: Set<string>) {
  const quiet = flags.has('--quiet') || flags.has('-q');
  const json = flags.has('--json');
  
  const scanner = new SkillScanner({ criticalOnly: false });
  const files = getFiles(targetPath);
  
  if (files.length === 0) {
    if (!quiet) console.error(`${c.red}No skill files found${c.reset}`);
    process.exit(1);
  }
  
  let hasCritical = false;
  let hasHighMedium = false;
  const fileResults: any[] = [];
  
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    const result = scanner.scan(content, file);
    
    const status = result.summary.critical > 0 ? 'blocked' 
                 : (result.summary.high > 0 || result.summary.medium > 0) ? 'warning' 
                 : 'safe';
    
    if (result.summary.critical > 0) hasCritical = true;
    if (result.summary.high > 0 || result.summary.medium > 0) hasHighMedium = true;
    
    fileResults.push({ file, status, score: result.score, summary: result.summary });
    
    if (!quiet && !json) {
      const icon = status === 'safe' ? `${c.green}✅` 
                 : status === 'warning' ? `${c.yellow}⚠️` 
                 : `${c.red}❌`;
      console.log(`${icon} ${path.relative(process.cwd(), file)}${c.reset}`);
    }
  }
  
  if (json) {
    const exitCode = hasCritical ? 2 : hasHighMedium ? 1 : 0;
    console.log(JSON.stringify({ exitCode, files: fileResults }, null, 2));
  }
  
  // Exit codes: 0=safe, 1=warning, 2=critical
  if (hasCritical) process.exit(2);
  if (hasHighMedium) process.exit(1);
  process.exit(0);
}

async function execCommand(command: string, flags: Set<string>) {
  const quiet = flags.has('--quiet') || flags.has('-q');
  
  if (!command) {
    console.error(`${c.red}Error: Command required${c.reset}`);
    console.log('Usage: skill-guard exec "<command>"');
    process.exit(1);
  }
  
  const guard = createDefaultGuard();
  const result = guard.check(command);
  
  if (!result.allowed) {
    if (!quiet) {
      console.error(`\n${c.bgRed}${c.white}${c.bold} ❌ BLOCKED ${c.reset}`);
      console.error(`${c.red}${c.bold}${result.reason}${c.reset}`);
      console.error(`\n${c.dim}Command: ${command}${c.reset}`);
      console.error(`${c.dim}Pattern: ${result.pattern}${c.reset}\n`);
    }
    process.exit(2);
  }
  
  if (result.warning && !quiet) {
    console.error(`${c.yellow}⚠️  Warning: ${result.warning}${c.reset}`);
  }
  
  // Execute the command
  try {
    execSync(command, { stdio: 'inherit' });
    process.exit(0);
  } catch (err: any) {
    process.exit(err.status || 1);
  }
}

async function auditCommand(targetPath: string, flags: Set<string>) {
  const files = getFiles(targetPath);
  const json = flags.has('--json');
  
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    const skillName = path.basename(path.dirname(file)) || path.basename(file);
    const prompt = buildAuditPrompt(content, skillName);
    
    if (json) {
      console.log(JSON.stringify({ file, prompt }));
    } else {
      console.log(`\n${'='.repeat(60)}`);
      console.log(`${c.bold}Audit prompt for: ${file}${c.reset}`);
      console.log('='.repeat(60));
      console.log(prompt);
      console.log(`\n${c.cyan}--- Copy above and send to Claude for security audit ---${c.reset}\n`);
    }
  }
}

function getFiles(targetPath: string): string[] {
  const resolved = path.resolve(targetPath);
  
  if (!fs.existsSync(resolved)) {
    return [];
  }
  
  const stat = fs.statSync(resolved);
  
  if (stat.isFile()) {
    return [resolved];
  }
  
  if (stat.isDirectory()) {
    const files: string[] = [];
    
    function walk(dir: string) {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        
        if (entry.isDirectory() && entry.name !== 'node_modules' && !entry.name.startsWith('.')) {
          walk(fullPath);
        } else if (entry.isFile() && (entry.name === 'SKILL.md' || entry.name.endsWith('.md'))) {
          files.push(fullPath);
        }
      }
    }
    
    walk(resolved);
    return files;
  }
  
  return [];
}

main().catch(err => {
  console.error(`${colors.red}Error: ${err.message}${colors.reset}`);
  process.exit(1);
});
