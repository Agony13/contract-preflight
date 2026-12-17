# contract-preflight

[![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](package.json) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Zero-dependency static security preflight CLI & GitHub Action for Solidity, Solana (Anchor), and Soroban (Rust) smart contracts.**

**零依赖的 Solidity / Solana (Anchor) / Soroban (Rust) 智能合约静态安全预检 CLI 与 GitHub Action。**

[English](#english) · [中文](#中文)

---

## English

Before paying for a full audit — or even spinning up Slither/Aderyn/Anchor builds — `contract-preflight` scans `.sol` and `.rs` files in milliseconds using Node.js 18+ stdlib only and surfaces 14 recurring bug patterns seen in live DeFi, escrow, governance, and cross-chain contracts.

Comments (`//` and `/* ... */`) are stripped while keeping line numbers exact, and `SafeERC20.safeTransfer`, assigned/checked ERC-20 transfers, `reinitializer`, and Anchor `/// CHECK:` doc comments are respected to keep noise low.

### Quick Start

```bash
git clone https://github.com/Agony13/contract-preflight.git
cd contract-preflight

# Scan the included synthetic examples
node preflight.mjs examples

# Scan your repo (JSON, Markdown, or CI gate)
node preflight.mjs ../my-protocol/contracts --json
node preflight.mjs ../my-protocol/contracts --format markdown
node preflight.mjs ../my-protocol/programs --fail-on high
```

CLI options:
- `--format <text|json|markdown>` (or `--json`)
- `--fail-on <none|high|medium|any>` (plus `--fail-on-high` / `--fail-on-any` aliases)

### GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: Agony13/contract-preflight@v0.2.0
  with:
    path: "./contracts"
    format: "markdown"
    fail-on: "high"
```

### Rules (14 checks)

| ID | Target | Severity | What it flags |
|---|---|---|---|
| `SOL-01` | Solidity | `HIGH` | Optional `MerkleProof.verify` skipped when `proof.length == 0` |
| `SOL-02` | Solidity | `HIGH` | Public/external `initialize()` missing `initializer` / `reinitializer` |
| `SOL-03` | Solidity | `MEDIUM` | `EIP712Domain(...)` missing `verifyingContract` |
| `SOL-04` | Solidity | `MEDIUM` | Unchecked statement-level ERC-20 `.transfer()` / `.transferFrom()` |
| `SOL-05` | Solidity | `HIGH` | `minOut` / `minAmountOut <= 0` or `== 0` check on swap/buyback |
| `SOL-06` | Solidity | `MEDIUM` | `tx.origin ==` used for authorization |
| `SOL-07` | Solidity | `HIGH` | Low-level `.delegatecall(` target/storage layout risk |
| `SOL-08` | Solidity | `MEDIUM` | `selfdestruct(` / `suicide(` usage |
| `RS-01` | Rust | `HIGH` | `require_admin(...);` dropping `Result` (missing trailing `?`) |
| `RS-02` | Rust / Soroban | `HIGH` | `pub fn initialize` without `require_auth()` or `__constructor` |
| `RS-03` | Rust | `HIGH` | `if min_amount_out <= 0` slippage guard vulnerable to `min = 1` |
| `RS-04` | Rust | `MEDIUM` | `#[allow(unused_must_use)]` hiding dropped auth/transfer errors |
| `RS-05` | Rust / Anchor | `HIGH` | `UncheckedAccount<'info>` / `AccountInfo<'info>` missing `/// CHECK:` doc |
| `RS-06` | Rust / Solana | `MEDIUM` | Raw `invoke(` / `invoke_signed(` CPI requiring pinned program ID check |

### Sample Output

```text
Scanned 2 file(s) — 7 candidate finding(s):

[HIGH] SOL-01 VaultDemo.sol:13 — Optional Merkle proof check skipped on empty array
  -> Gate on stored root != bytes32(0), not proof.length > 0.
[HIGH] SOL-02 VaultDemo.sol:8 — Unprotected public/external initialize without initializer modifier
  -> Ensure initialize() cannot be frontrun or called twice.
[HIGH] RS-01 soroban_anchor_demo.rs:4 — Dropped Result on require_admin / auth helper (missing ?)
  -> Check whether require_admin returns Result<(), Error> and needs a trailing `?`.
[HIGH] RS-05 soroban_anchor_demo.rs:16 — Anchor UncheckedAccount / raw AccountInfo without /// CHECK: doc
  -> Document ownership/key invariants with `/// CHECK:` and validate the account in handler logic.
```

### Scope & Limitations

`contract-preflight` is a fast regex preflight, **not** a substitute for Slither, Foundry/Anchor invariant fuzzing, or manual security review. It intentionally skips `test/`, `tests/`, `mock/`, `script/`, `node_modules/`, `lib/`, and `target/` directories, and emits candidate leads for human verification.

Need a manual entry-point map, invariant review, or reproducible Foundry/Anchor PoC before mainnet or a full audit? Open a GitHub issue in this repository and share your repo link.

---

## 中文

在花大价钱请审计所之前——甚至不用配置 Slither / Aderyn / Anchor 编译环境——`contract-preflight` 只用 Node.js 18+ 原生标准库即可在毫秒内扫描 `.sol` 与 `.rs` 合约，自动剥离注释并定位实战 DeFi / 托管 / 跨链项目中最常见的 14 类高危与中危模式。

### 快速上手

```bash
git clone https://github.com/Agony13/contract-preflight.git
cd contract-preflight

# 扫描内置合成示例合约
node preflight.mjs examples

# 扫描你的项目（支持 JSON、Markdown 输出与分级门禁）
node preflight.mjs ../my-protocol/contracts --json
node preflight.mjs ../my-protocol/contracts --format markdown
node preflight.mjs ../my-protocol/programs --fail-on high
```

### 边界说明

本工具定位为**快速静态初筛前置检查**，不替代 Slither、Foundry/Anchor 不变量测试或人工深度审计；默认跳过 `test/`、`mock/`、`script/`、`node_modules/`、`target/` 等目录，所有命中项均需结合上下文人工复核。

需要在主网上线前或正式审计前做人工状态变更入口矩阵、不变量梳理或本地 Fork PoC 预审？欢迎在本仓库提 Issue 附上仓库链接交流。

### License

MIT — see [LICENSE](LICENSE).
