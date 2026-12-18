#!/usr/bin/env node
/**
 * contract-preflight — Zero-dependency static security preflight for Solidity,
 * Solana (Anchor), and Soroban (Rust) smart contracts.
 *
 * Usage:
 *   node preflight.mjs <dir-or-file> [--format text|json|markdown] [--json] [--fail-on none|high|medium|any] [--fail-on-high] [--fail-on-any]
 */

import fs from 'node:fs';
import path from 'node:path';

const VERSION = '0.2.2';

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
    regex: /function\s+initialize\s*\([^)]*\)\s*(?:external|public)(?![^{;]*\b(?:initializer|reinitializer)\b)[^{;]*\{/gs,
    hint: 'Ensure initialize() cannot be frontrun or called twice.'
  },
  {
    id: 'SOL-03',
    severity: 'MEDIUM',
    title: 'EIP-712 domain missing verifyingContract',
    regex: /EIP712Domain\((?![^)]*verifyingContract)[^)]*\)/g,
    hint: 'Verify whether cross-contract / cross-chain signature replay is intended.'
  },
  {
    id: 'SOL-04',
    severity: 'MEDIUM',
    title: 'Unchecked raw ERC20 transfer / transferFrom return value',
    regex: /\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*|\([^();{}]*\))?\s*\.\s*transfer(?:From)?\s*\([^;]*\)\s*;/g,
    hint: 'Prefer SafeERC20.safeTransfer / safeTransferFrom or check the boolean return value.',
    check: (raw, index, text, match) => isUncheckedSolTransfer(text, index, match)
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
  },
  {
    id: 'SOL-09',
    severity: 'HIGH',
    title: 'Unchecked low-level .call() return value',
    regex: /\.\s*call\s*(?:\{[^}]*\}\s*)?\(/g,
    hint: 'Capture the boolean return value `(bool ok, ) = target.call(...)` and check `require(ok)` (or handle failure).',
    check: (raw, index, text) => isUncheckedSolCall(text, index)
  }
];

const RUST_RULES = [
  {
    id: 'RS-01',
    severity: 'HIGH',
    title: 'Dropped Result on require_admin / auth helper (missing ?)',
    regex: /\brequire_admin\s*\([^)]*\)\s*;/g,
    hint: 'Check whether require_admin returns Result<(), Error> and needs a trailing `?`.',
    check: (raw, index, text) => isDroppedRequireAdmin(text, index)
  },
  {
    id: 'RS-02',
    severity: 'HIGH',
    title: 'Soroban initialize() without __constructor or require_auth()',
    regex: /pub\s+fn\s+initialize\s*\([^)]*\)[^{]*\{(?:(?!require_auth).){0,350}\}/gs,
    hint: 'Prefer Soroban __constructor or require_auth() to prevent deployment frontrunning.',
    check: (raw, index, text, match) => isSorobanInitWithoutAuth(text, match)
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
    check: (raw, index, text) => isUndocumentedAnchorAccount(raw, index, text)
  },
  {
    id: 'RS-06',
    severity: 'MEDIUM',
    title: 'Raw Solana invoke / invoke_signed CPI call',
    regex: /\binvoke(?:_signed)?\s*\(/g,
    hint: 'Verify the target program ID is pinned against a known constant before CPI.'
  }
];

function printHelp() {
  console.log(
    [
      `contract-preflight ${VERSION}`,
      '',
      'Usage: contract-preflight <dir-or-file> [options]',
      '',
      'Options:',
      '  --format <text|json|markdown>     Output format (default: text)',
      '  --json                            Alias for --format json',
      '  --fail-on <none|high|medium|any>  Exit 1 when findings meet threshold (default: none)',
      '  --fail-on-high                    Alias for --fail-on high',
      '  --fail-on-any                     Alias for --fail-on any',
      '  -v, --version                     Show version',
      '  -h, --help                        Show help'
    ].join('\n')
  );
}

function parseArgs(argv) {
  const args = argv.slice(2);
  let targetPath = null;
  let format = 'text';
  let failOn = 'none';

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-v' || a === '--version') return { version: true };
    if (a === '-h' || a === '--help') return { help: true };
    if (a === '--json') {
      format = 'json';
    } else if (a === '--format') {
      const val = args[++i];
      if (!val || !['text', 'json', 'markdown'].includes(val)) {
        throw new Error(`Invalid --format value: ${val ?? '(missing)'}`);
      }
      format = val;
    } else if (a === '--fail-on-high') {
      failOn = 'high';
    } else if (a === '--fail-on-any') {
      failOn = 'any';
    } else if (a === '--fail-on') {
      const val = args[++i];
      if (!val || !['none', 'high', 'medium', 'any'].includes(val)) {
        throw new Error(`Invalid --fail-on value: ${val ?? '(missing)'}`);
      }
      failOn = val;
    } else if (a.startsWith('-')) {
      throw new Error(`Unknown option: ${a}`);
    } else if (!targetPath) {
      targetPath = a;
    } else {
      throw new Error(`Unexpected extra argument: ${a}`);
    }
  }

  if (!targetPath) return { help: true };
  return { targetPath, format, failOn };
}

/**
 * Strip // and /* *\/ comments while keeping double-quoted strings intact and
 * preserving newline positions so reported line numbers remain exact.
 */
function statementPrefix(text, index) {
  const stmtStart = Math.max(
    text.lastIndexOf(';', index - 1),
    text.lastIndexOf('{', index - 1),
    text.lastIndexOf('}', index - 1)
  ) + 1;
  return text.slice(stmtStart, index).trim();
}

function hasOpenParenPrefix(prefix) {
  let parenBal = 0;
  for (let i = 0; i < prefix.length; i++) {
    if (prefix[i] === '(') parenBal++;
    else if (prefix[i] === ')') parenBal--;
  }
  return parenBal > 0;
}

function isUncheckedSolTransfer(text, index, match) {
  if (/^(?:payable\s*\(|super\b|I?ERC721\b)/i.test(match)) return false;

  const stmtPrefix = statementPrefix(text, index);
  if (stmtPrefix.length > 0) {
    if (/[=!]/.test(stmtPrefix) || /\breturn\b/.test(stmtPrefix)) return false;
    if (hasOpenParenPrefix(stmtPrefix)) return false;
  }
  return true;
}

function isUncheckedSolCall(text, index) {
  const stmtPrefix = statementPrefix(text, index);
  if (stmtPrefix.length > 0) {
    const eqIdx = stmtPrefix.indexOf('=');
    if (eqIdx !== -1) {
      const lhs = stmtPrefix.slice(0, eqIdx).trim();
      if (!/^\(\s*,?\s*\)$/.test(lhs)) return false;
    }
    if (/\breturn\b/.test(stmtPrefix)) return false;
    if (hasOpenParenPrefix(stmtPrefix)) return false;
  }
  return true;
}

function isDroppedRequireAdmin(text, index) {
  const stmtStart = Math.max(
    text.lastIndexOf(';', index - 1),
    text.lastIndexOf('{', index - 1),
    text.lastIndexOf('}', index - 1)
  ) + 1;
  const stmtPrefix = text.slice(stmtStart, index).trim();
  if (stmtPrefix.includes('=') || /\breturn\b/.test(stmtPrefix)) return false;
  return true;
}

function isSorobanInitWithoutAuth(text, match) {
  if (!/\bsoroban_sdk\b|#\[contractimpl\]/.test(text)) return false;
  if (/&\s*(?:mut\s+)?self\b/.test(match)) return false;
  return true;
}

function isUndocumentedAnchorAccount(raw, index, text) {
  const lineStart = text.lastIndexOf('\n', index - 1) + 1;
  const lineEndIdx = text.indexOf('\n', index);
  const lineEnd = lineEndIdx === -1 ? text.length : lineEndIdx;
  const linePrefix = text.slice(lineStart, index);
  const fullLine = text.slice(lineStart, lineEnd);

  if (linePrefix.includes('->') || /&\s*(?:'[A-Za-z_]\w*\s+)?$/.test(linePrefix)) {
    return false;
  }
  if (/&\s*(?:'[A-Za-z_]\w*\s+)?(?:UncheckedAccount|AccountInfo)\s*<\s*'info\s*>/.test(fullLine)) {
    return false;
  }

  let parenBal = 0;
  let braceBal = 0;
  let enclosingBraceIdx = -1;
  const limit = Math.max(0, index - 4000);
  for (let i = index - 1; i >= limit; i--) {
    const ch = text[i];
    if (ch === ')') parenBal++;
    else if (ch === '(') {
      parenBal--;
      if (parenBal < 0 && braceBal === 0) return false;
    } else if (ch === '}') {
      braceBal++;
    } else if (ch === '{') {
      braceBal--;
      if (braceBal < 0) {
        enclosingBraceIdx = i;
        break;
      }
    }
  }
  if (enclosingBraceIdx === -1) return false;

  const headerStart = Math.max(
    text.lastIndexOf(';', enclosingBraceIdx - 1),
    text.lastIndexOf('{', enclosingBraceIdx - 1),
    text.lastIndexOf('}', enclosingBraceIdx - 1)
  ) + 1;
  const header = text.slice(headerStart, enclosingBraceIdx);
  if (!/\bstruct\b/.test(header)) return false;

  const rawLines = raw.split('\n');
  const currentLine = raw.slice(0, index).split('\n').length - 1;
  let attrDepth = 0;
  for (let i = currentLine - 1; i >= Math.max(0, currentLine - 30); i--) {
    const l = rawLines[i];
    if (/\/\/\/\s*CHECK\s*:/i.test(l)) return false;
    let opens = 0;
    let closes = 0;
    for (let j = 0; j < l.length; j++) {
      if (l[j] === '[') opens++;
      else if (l[j] === ']') closes++;
    }
    attrDepth += closes - opens;
    if (attrDepth > 0) continue;
    const trimmed = l.trim();
    if (trimmed === '' || trimmed.startsWith('//') || trimmed.startsWith('#[')) continue;
    break;
  }
  return true;
}

function stripCommentsPreserveLines(code) {
  let out = '';
  let i = 0;
  let inString = false;
  let inLineComment = false;
  let inBlockComment = false;

  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1];

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        out += '\n';
      } else {
        out += ' ';
      }
      i++;
      continue;
    }

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        out += '  ';
        i += 2;
      } else {
        out += ch === '\n' ? '\n' : ' ';
        i++;
      }
      continue;
    }

    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < code.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i++;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
    } else if (ch === '/' && next === '/') {
      inLineComment = true;
      out += '  ';
      i += 2;
    } else if (ch === '/' && next === '*') {
      inBlockComment = true;
      out += '  ';
      i += 2;
    } else {
      out += ch;
      i++;
    }
  }

  return out;
}

function collectFiles(resolved) {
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

function shouldFail(findings, failOn) {
  if (failOn === 'none') return false;
  if (failOn === 'high') return findings.some((f) => f.severity === 'HIGH');
  return findings.length > 0;
}

let parsed;
try {
  parsed = parseArgs(process.argv);
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(2);
}

if (parsed.version) {
  console.log(`contract-preflight ${VERSION}`);
  process.exit(0);
}
if (parsed.help) {
  printHelp();
  process.exit(0);
}

const resolvedTarget = path.resolve(parsed.targetPath);
if (!fs.existsSync(resolvedTarget)) {
  console.error(`Error: path not found: ${resolvedTarget}`);
  process.exit(2);
}

const baseDir = fs.statSync(resolvedTarget).isFile() ? path.dirname(resolvedTarget) : resolvedTarget;
const files = collectFiles(resolvedTarget);
const findings = [];

for (const file of files) {
  const raw = fs.readFileSync(file, 'utf8');
  const text = stripCommentsPreserveLines(raw);
  const rules = file.endsWith('.sol') ? SOL_RULES : RUST_RULES;
  for (const rule of rules) {
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(text)) !== null) {
      if (rule.check && !rule.check(raw, m.index, text, m[0])) {
        if (m.index === rule.regex.lastIndex) rule.regex.lastIndex++;
        continue;
      }
      findings.push({
        id: rule.id,
        severity: rule.severity,
        title: rule.title,
        file: path.relative(baseDir, file).replace(/\\/g, '/'),
        line: lineAt(text, m.index),
        hint: rule.hint
      });
      if (m.index === rule.regex.lastIndex) rule.regex.lastIndex++;
    }
  }
}

if (parsed.format === 'json') {
  console.log(JSON.stringify({ scannedFiles: files.length, count: findings.length, findings }, null, 2));
} else if (parsed.format === 'markdown') {
  console.log(`### Contract Preflight (${files.length} file(s), ${findings.length} candidate finding(s))\n`);
  if (findings.length === 0) {
    console.log('No candidate findings flagged.');
  } else {
    console.log('| Severity | Rule | Location | Issue |');
    console.log('| --- | --- | --- | --- |');
    for (const f of findings) {
      console.log(`| ${f.severity} | ${f.id} | \`${f.file}:${f.line}\` | ${f.title} — ${f.hint} |`);
    }
  }
} else {
  console.log(`Scanned ${files.length} file(s) — ${findings.length} candidate finding(s):\n`);
  for (const f of findings) {
    console.log(`[${f.severity}] ${f.id} ${f.file}:${f.line} — ${f.title}`);
    console.log(`  -> ${f.hint}`);
  }
}

if (shouldFail(findings, parsed.failOn)) {
  process.exit(1);
}
