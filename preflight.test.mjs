import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const CLI = path.resolve('preflight.mjs');

test('preflight detects Solidity and Rust/Anchor/Soroban rules accurately', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'preflight-test-'));
  try {
    fs.writeFileSync(
      path.join(dir, 'Vote.sol'),
      `
      contract Vote {
        function vote(bytes32[] calldata proof, bytes32 root) external {
          if (proof.length > 0) {
            require(MerkleProof.verify(proof, root, bytes32(0)));
          }
        }
        function forward(address impl, bytes calldata data) external {
          impl.delegatecall(data);
        }
        function teardown(address payable to) external {
          selfdestruct(to);
        }
      }
    `
    );
    fs.writeFileSync(
      path.join(dir, 'program.rs'),
      `
      pub fn set_config(env: &Env) -> Result<(), Error> {
        require_admin(env);
        Ok(())
      }
      pub fn execute(min_amount_out: i128) -> Result<(), Error> {
        if min_amount_out <= 0 { return Err(Error::Slippage); }
        Ok(())
      }
      pub struct UnsafeAccounts<'info> {
        pub vault: UncheckedAccount<'info>,
        /// CHECK: validated by program owner check below
        pub documented: AccountInfo<'info>,
      }
      pub fn cpi_call() {
        invoke(&ix, &infos);
      }
    `
    );

    const raw = execFileSync(process.execPath, [CLI, dir, '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(raw);
    const ids = new Set(parsed.findings.map((f) => f.id));

    assert.ok(ids.has('SOL-01'), 'expected SOL-01');
    assert.ok(ids.has('SOL-07'), 'expected SOL-07');
    assert.ok(ids.has('SOL-08'), 'expected SOL-08');
    assert.ok(ids.has('RS-01'), 'expected RS-01');
    assert.ok(ids.has('RS-03'), 'expected RS-03');
    assert.ok(ids.has('RS-05'), 'expected RS-05 for undocumented UncheckedAccount');
    assert.ok(ids.has('RS-06'), 'expected RS-06');

    const rs05Matches = parsed.findings.filter((f) => f.id === 'RS-05');
    assert.equal(rs05Matches.length, 1, 'documented AccountInfo with /// CHECK: should not trigger RS-05');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('preflight supports single-file scan and --fail-on-high exit codes', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'preflight-exit-'));
  try {
    const cleanSol = path.join(dir, 'Clean.sol');
    fs.writeFileSync(cleanSol, 'contract Clean { uint256 public x; }\n');
    const cleanRun = spawnSync(process.execPath, [CLI, cleanSol, '--fail-on-high'], { encoding: 'utf8' });
    assert.equal(cleanRun.status, 0);

    const mediumSol = path.join(dir, 'MediumOnly.sol');
    fs.writeFileSync(mediumSol, 'contract M { function auth() view external { require(tx.origin == msg.sender); } }\n');
    const medHighGate = spawnSync(process.execPath, [CLI, mediumSol, '--fail-on-high'], { encoding: 'utf8' });
    assert.equal(medHighGate.status, 0, '--fail-on-high should exit 0 when only MEDIUM findings exist');
    const medAnyGate = spawnSync(process.execPath, [CLI, mediumSol, '--fail-on-any'], { encoding: 'utf8' });
    assert.equal(medAnyGate.status, 1, '--fail-on-any should exit 1 on MEDIUM finding');

    const highSol = path.join(dir, 'High.sol');
    fs.writeFileSync(highSol, 'contract H { function run(address a, bytes calldata d) external { a.delegatecall(d); } }\n');
    const highRun = spawnSync(process.execPath, [CLI, highSol, '--fail-on-high'], { encoding: 'utf8' });
    assert.equal(highRun.status, 1, '--fail-on-high should exit 1 on HIGH finding');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
