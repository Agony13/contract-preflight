#!/usr/bin/env node
/**
 * contract-preflight — Zero-dependency static security preflight for Solidity,
 * Solana (Anchor), and Soroban (Rust) smart contracts.
 *
 * Usage:
 *   node preflight.mjs <dir-or-file> [--json] [--fail-on-high] [--fail-on-any]
 */

import fs from 'node:fs';
import path from 'node:path';

const VERSION = '0.1.0';
const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('-')));
const positional = args.filter((a) => !a.startsWith('-'));

if (flags.has('-v') || flags.has('--version')) {
  console.log(`contract-preflight ${VERSION}`);
  process.exit(0);
}

const targetPath = positional[0];
if (!targetPath || flags.has('-h') || flags.has('--help')) {
  console.log(
    [
      'Usage: contract-preflight <dir-or-file> [options]',
      '',
      'Options:',
      '  --json          Output findings as JSON',
      '  --fail-on-high  Exit with code 1 if any HIGH finding is reported',
      '  --fail-on-any   Exit with code 1 if any finding is reported',
      '  -v, --version   Show version',
      '  -h, --help      Show help'
    ].join('\n')
  );
  process.exit(0);
}

const jsonMode = flags.has('--json');
const failOnHigh = flags.has('--fail-on-high');
const failOnAny = flags.has('--fail-on-any');

const SKIP_DIRS = new Set([
  'node_modules',
  'lib',
  'target',
  'out',
  'cache',
  'artifacts',
  '.git',
  'test',
  'tests',
  'mock',
  'mocks',
  'script',
  'scripts'
]);

const SOL_RULES = [
  {
    id: 'SOL-01',
    severity: 'HIGH',
    title: 'Optional Merkle proof check skipped on empty array',
    regex: /if\s*\(\s*\w+\.length\s*>\s*0\s*\)\s*\{[^}]{0,220}MerkleProof\.verify/gs,
    hint: 'Gate on stored root != bytes32(0), not proof.length > 0.'
  },
  {
    id: 'SOL-02',
    severity: 'HIGH',
    title: 'Unprotected public/external initialize without initializer modifier',
    regex: /function\s+initialize\s*\([^)]*\)\s*(?:external|public)(?![^{]*\binitializer\b)[^{]*\{/gs,
    hint: 'Ensure initialize() cannot be frontrun or called twice.'
  },
  {
    id: 'SOL-03',
    severity: 'MEDIUM',
    title: 'EIP-712 domain missing chainId or verifyingContract',
    regex: /EIP712Domain\((?![^)]*verifyingContract)[^)]*\)/g,
    hint: 'Verify whether cross-contract / cross-chain signature replay is intended.'
  },
  {
    id: 'SOL-04',
    severity: 'MEDIUM',
    title: 'Unchecked raw ERC20 transfer / transferFrom return value',
    regex: /\.\s*transfer(?:From)?\s*\([^;]+\);/g,
    hint: 'Prefer SafeERC20.safeTransfer / safeTransferFrom for non-standard tokens.'
  },
  {
    id: 'SOL-05',
    severity: 'HIGH',
    title: 'Zero-slippage or caller-only minOut guard (> 0) on swap/buyback',
    regex: /min(?:Amount)?Out\s*(?:==\s*0|<=\s*0)/g,
    hint: 'Check if a permissionless swap accepts minAmountOut = 1 without an oracle floor.'
  },
  {
    id: 'SOL-06',
    severity: 'MEDIUM',
    title: 'tx.origin used for authorization',
    regex: /\btx\.origin\s*==/g,
    hint: 'Use msg.sender instead of tx.origin for auth checks.'
  },
  {
    id: 'SOL-07',
    severity: 'HIGH',
    title: 'Low-level delegatecall invocation',
    regex: /\.delegatecall\s*\(/g,
    hint: 'Verify target address is immutable/allowlisted and storage layouts match.'
  },
  {
    id: 'SOL-08',
    severity: 'MEDIUM',
    title: 'selfdestruct / suicide usage',
    regex: /\b(?:selfdestruct|suicide)\s*\(/g,
    hint: 'selfdestruct is deprecated (EIP-6780) and risky if reachable by non-admins.'
  }
];

const RUST_RULES = [
  {
    id: 'RS-01',
    severity: 'HIGH',
    title: 'Dropped Result on require_admin / auth helper (missing ?)',
    regex: /\brequire_admin\s*\([^)]*\)\s*;/g,
    hint: 'Check whether require_admin returns Result<(), Error> and needs a trailing `?`.'
  },
  {
    id: 'RS-02',
    severity: 'HIGH',
    title: 'Soroban initialize() without __constructor or require_auth()',
    regex: /pub\s+fn\s+initialize\s*\([^)]*\)[^{]*\{(?:(?!require_auth).){0,350}\}/gs,
    hint: 'Prefer Soroban __constructor or require_auth() to prevent deployment frontrunning.'
  },
  {
    id: 'RS-03',
    severity: 'HIGH',
    title: 'Permissionless swap/buyback checking only min_amount_out <= 0',
    regex: /if\s+min_amount_out\s*<=\s*0/g,
    hint: 'Verify whether caller-supplied min_amount_out = 1 allows sandwich draining without an oracle bound.'
  },
  {
    id: 'RS-04',
    severity: 'MEDIUM',
    title: 'Suppressed unused_must_use warning on contract module',
    regex: /#\[allow\([^)]*unused_must_use[^)]*\)\]/g,
    hint: 'Suppressing unused_must_use can silently hide dropped Result errors from auth/transfer checks.'
  },
  {
    id: 'RS-05',
    severity: 'HIGH',
    title: 'Anchor UncheckedAccount / raw AccountInfo without /// CHECK: doc',
    regex: /(?:UncheckedAccount|AccountInfo)\s*<\s*'info\s*>/g,
    hint: 'Document ownership/key invariants with `/// CHECK:` and validate the account in handler logic.',
    check: (text, index) => {
      const prefix = text.slice(0, index);
      const lines = prefix.split('\n');
      const recent = lines.slice(Math.max(0, lines.length - 3), lines.length).join('\n');
      return !/\/\/\/\s*CHECK\s*:/i.test(recent);
    }
  },
  {
    id: 'RS-06',
    severity: 'MEDIUM',
    title: 'Raw Solana invoke / invoke_signed CPI call',
    regex: /\binvoke(?:_signed)?\s*\(/g,
    hint: 'Verify the target program ID is pinned against a known constant before CPI.'
  }
];

function collectFiles(target) {
  const resolved = path.resolve(target);
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    return resolved.endsWith('.sol') || resolved.endsWith('.rs') ? [resolved] : [];
  }
  const out = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name.toLowerCase())) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.sol') || entry.name.endsWith('.rs')) out.push(full);
    }
  };
  walk(resolved);
  return out;
}

function lineAt(text, index) {
  return text.slice(0, index).split('\n').length;
}

const resolvedTarget = path.resolve(targetPath);
const baseDir = fs.statSync(resolvedTarget).isFile() ? path.dirname(resolvedTarget) : resolvedTarget;
const files = collectFiles(resolvedTarget);
const findings = [];

for (const file of files) {
  const text = fs.readFileSync(file, 'utf8');
  const rules = file.endsWith('.sol') ? SOL_RULES : RUST_RULES;
  for (const rule of rules) {
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(text)) !== null) {
      if (rule.check && !rule.check(text, m.index)) {
        if (m.index === rule.regex.lastIndex) rule.regex.lastIndex++;
        continue;
      }
      findings.push({
        id: rule.id,
        severity: rule.severity,
        title: rule.title,
        file: path.relative(baseDir, file),
        line: lineAt(text, m.index),
        hint: rule.hint
      });
      if (m.index === rule.regex.lastIndex) rule.regex.lastIndex++;
    }
  }
}

if (jsonMode) {
  console.log(JSON.stringify({ scannedFiles: files.length, count: findings.length, findings }, null, 2));
} else {
  console.log(`Scanned ${files.length} file(s) — ${findings.length} candidate finding(s):\n`);
  for (const f of findings) {
    console.log(`[${f.severity}] ${f.id} ${f.file}:${f.line} — ${f.title}`);
    console.log(`  -> ${f.hint}`);
  }
}

if (failOnAny && findings.length > 0) {
  process.exit(1);
}
if (failOnHigh && findings.some((f) => f.severity === 'HIGH')) {
  process.exit(1);
}
