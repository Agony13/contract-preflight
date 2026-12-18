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
        function initialize(address owner_) external {
          owner = owner_;
        }
        function vote(bytes32[] calldata proof, bytes32 root) external {
          if (proof.length > 0) {
            require(MerkleProof.verify(proof, root, bytes32(0)));
          }
        }
        function sweep(IERC20 token, address to, uint256 amt) external {
          token.transfer(to, amt);
        }
        function forward(address impl, bytes calldata data) external {
          impl.delegatecall(data);
        }
        function teardown(address payable to) external {
          selfdestruct(to);
        }
        function forwardCall(address target, bytes calldata data) external {
          target.call{value: msg.value}(data);
        }
        bytes32 constant TYPEHASH = keccak256("EIP712Domain(string name,string version)");
      }
    `
    );
    fs.writeFileSync(
      path.join(dir, 'program.rs'),
      `
      use soroban_sdk::{Env, Address};
      #[allow(unused_must_use)]
      pub fn initialize(env: &Env, admin: Address) {
        env.storage().instance().set(&ADMIN, &admin);
      }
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

    for (const expected of ['SOL-01', 'SOL-02', 'SOL-03', 'SOL-04', 'SOL-07', 'SOL-08', 'SOL-09', 'RS-01', 'RS-02', 'RS-03', 'RS-04', 'RS-05', 'RS-06']) {
      assert.ok(ids.has(expected), `expected ${expected} in ${[...ids].join(',')}`);
    }

    const rs05Matches = parsed.findings.filter((f) => f.id === 'RS-05');
    assert.equal(rs05Matches.length, 1, 'documented AccountInfo with /// CHECK: should not trigger RS-05');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('preflight ignores comments, SafeERC20, checked transfers, reinitializer, and require_admin?', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'preflight-neg-'));
  try {
    fs.writeFileSync(
      path.join(dir, 'SafeVault.sol'),
      `
      // token.transfer(to, amt);
      /*
        function initialize(address a) external {}
        impl.delegatecall(data);
        selfdestruct(to);
      */
      interface IPoolManager {
        function initialize(address pool, uint160 sqrtPriceX96) external returns (int24);
      }
      contract SafeVault {
        function initialize(address owner_) external reinitializer(2) {
          owner = owner_;
        }
        function sweep(IERC20 token, address to, uint256 amt) external {
          token.safeTransfer(to, amt);
          bool ok = token.transfer(to, amt);
          require(ok);
          require(token.transferFrom(msg.sender, to, amt));
          require(
            IERC20(address(token)).transferFrom(msg.sender, to, amt),
            "transfer failed"
          );
          if (!token.transfer(to, amt)) revert();
          super.transfer(to, amt);
          IERC721(address(token)).transferFrom(msg.sender, to, amt);
          payable(to).transfer(1 ether);
          (bool okCall, ) = address(token).call{value: 1 ether}("");
          require(okCall);
          require(address(token).call(""));
        }
        bytes32 constant TYPEHASH = keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)");
      }
    `
    );
    fs.writeFileSync(
      path.join(dir, 'safe_program.rs'),
      `
      // require_admin(env);
      use anchor_lang::prelude::*;
      pub struct StateCfg { pub flag: bool }
      impl StateCfg {
        pub fn initialize(&mut self) -> Result<()> {
          Ok(())
        }
      }
      pub fn initialize(env: &Env, admin: Address) {
        admin.require_auth();
      }
      pub fn set_config(env: &Env) -> Result<(), Error> {
        let admin = Self::require_admin(&env);
        admin.require_auth();
        require_admin(env)?;
        Ok(())
      }
      pub fn transfer_helper<'info>(a: &AccountInfo<'info>, b: AccountInfo<'info>) -> AccountInfo<'info> {
        b
      }
      pub struct SafeAccounts<'info> {
        /// CHECK: owner verified on instruction handler
        #[account(
          mut,
          seeds = [
            b"vault",
            other.key().as_ref()
          ],
          bump,
        )]
        pub documented: UncheckedAccount<'info>,
      }
    `
    );

    const raw = execFileSync(process.execPath, [CLI, dir, '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(raw);
    assert.equal(parsed.count, 0, `unexpected findings: ${JSON.stringify(parsed.findings)}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('preflight supports single-file scan, markdown format, and --fail-on exit codes', () => {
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
    const medNewGate = spawnSync(process.execPath, [CLI, mediumSol, '--fail-on', 'medium'], { encoding: 'utf8' });
    assert.equal(medNewGate.status, 1, '--fail-on medium should exit 1 on MEDIUM finding');

    const mdRun = spawnSync(process.execPath, [CLI, mediumSol, '--format', 'markdown'], { encoding: 'utf8' });
    assert.equal(mdRun.status, 0);
    assert.match(mdRun.stdout, /\| MEDIUM \| SOL-06 \| `MediumOnly\.sol:1` \|/);

    const highSol = path.join(dir, 'High.sol');
    fs.writeFileSync(highSol, 'contract H { function run(address a, bytes calldata d) external { a.delegatecall(d); } }\n');
    const highRun = spawnSync(process.execPath, [CLI, highSol, '--fail-on', 'high'], { encoding: 'utf8' });
    assert.equal(highRun.status, 1, '--fail-on high should exit 1 on HIGH finding');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
