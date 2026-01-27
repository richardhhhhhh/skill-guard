#!/usr/bin/env node
/**
 * Skill Guard CLI
 * 
 * Command-line tool for scanning skills for security issues.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { SkillScanner, scanSkill } from '../scanner/index.js';
import { buildAuditPrompt, formatAuditReport, parseAuditResponse } from '../auditor/index.js';

const HELP = `
Skill Guard - Security Scanner for Claude Code Skills

Usage:
  skill-guard scan <path>       Scan a skill file or directory
  skill-guard audit <path>      Generate LLM audit prompt (use with Claude)
  skill-guard check <path>      Quick safety check (returns exit code)
  skill-guard help              Show this help

Options:
  --critical-only    Only check critical severity patterns
  --json            Output results as JSON
  --quiet           Suppress output (for scripts)

Examples:
  skill-guard scan ./my-skill/SKILL.md
  skill-guard scan ./skills/          # Scan all skills in directory
  skill-guard check ./skill.md && echo "Safe!"
  skill-guard audit ./skill.md > audit-prompt.txt
`;

async function main() {
  const args = process.argv.slice(2);
  
  if (args.length === 0 || args[0] === 'help' || args[0] === '--help') {
    console.log(HELP);
    process.exit(0);
  }

  const command = args[0];
  const targetPath = args[1];
  const flags = new Set(args.slice(2));
  
  if (!targetPath) {
    console.error('Error: Path required');
    console.log(HELP);
    process.exit(1);
  }

  switch (command) {
    case 'scan':
      await scanCommand(targetPath, flags);
      break;
    case 'audit':
      await auditCommand(targetPath, flags);
      break;
    case 'check':
      await checkCommand(targetPath, flags);
      break;
    default:
      console.error(`Unknown command: ${command}`);
      console.log(HELP);
      process.exit(1);
  }
}

async function scanCommand(targetPath: string, flags: Set<string>) {
  const scanner = new SkillScanner({
    criticalOnly: flags.has('--critical-only'),
  });
  
  const files = getFiles(targetPath);
  const results = [];
  
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    const result = scanner.scan(content, file);
    results.push(result);
    
    if (!flags.has('--json') && !flags.has('--quiet')) {
      console.log(scanner.formatReport(result));
    }
  }
  
  if (flags.has('--json')) {
    console.log(JSON.stringify(results, null, 2));
  }
  
  // Exit with error if any files are unsafe
  const unsafe = results.filter(r => !r.safe);
  if (unsafe.length > 0) {
    if (!flags.has('--quiet')) {
      console.log(`\n❌ ${unsafe.length} file(s) have security issues`);
    }
    process.exit(1);
  } else {
    if (!flags.has('--quiet')) {
      console.log(`\n✅ All ${results.length} file(s) passed security scan`);
    }
    process.exit(0);
  }
}

async function auditCommand(targetPath: string, flags: Set<string>) {
  const files = getFiles(targetPath);
  
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    const skillName = path.basename(path.dirname(file)) || path.basename(file);
    const prompt = buildAuditPrompt(content, skillName);
    
    if (flags.has('--json')) {
      console.log(JSON.stringify({ file, prompt }));
    } else {
      console.log(`\n${'='.repeat(60)}`);
      console.log(`Audit prompt for: ${file}`);
      console.log('='.repeat(60));
      console.log(prompt);
      console.log('\n--- Copy the above prompt and send to Claude for audit ---\n');
    }
  }
}

async function checkCommand(targetPath: string, flags: Set<string>) {
  const scanner = new SkillScanner({ criticalOnly: true });
  const files = getFiles(targetPath);
  
  let allSafe = true;
  
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    const safe = scanner.quickCheck(content);
    
    if (!safe) {
      allSafe = false;
      if (!flags.has('--quiet')) {
        console.error(`❌ ${file}`);
      }
    } else {
      if (!flags.has('--quiet')) {
        console.log(`✅ ${file}`);
      }
    }
  }
  
  process.exit(allSafe ? 0 : 1);
}

function getFiles(targetPath: string): string[] {
  const resolved = path.resolve(targetPath);
  
  if (!fs.existsSync(resolved)) {
    console.error(`Error: Path not found: ${resolved}`);
    process.exit(1);
  }
  
  const stat = fs.statSync(resolved);
  
  if (stat.isFile()) {
    return [resolved];
  }
  
  if (stat.isDirectory()) {
    const files: string[] = [];
    
    // Find all SKILL.md files
    function walk(dir: string) {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        
        if (entry.isDirectory() && entry.name !== 'node_modules') {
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
  console.error('Error:', err.message);
  process.exit(1);
});
