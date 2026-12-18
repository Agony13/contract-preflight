# contract-preflight

[![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](package.json) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Zero-dependency static security preflight CLI & GitHub Action for Solidity, Solana (Anchor), and Soroban (Rust) smart contracts.**

**零依赖的 Solidity / Solana (Anchor) / Soroban (Rust) 智能合约静态安全预检 CLI 与 GitHub Action。**

[English](#english) · [中文](#中文)

---

## English

Before paying for a full audit — or even spinning up Slither/Aderyn/Anchor builds — `contract-preflight` scans `.sol` and `.rs` files in milliseconds using Node.js 18+ stdlib only and surfaces 15 recurring bug patterns seen in live DeFi, escrow, governance, and cross-chain contracts.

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
- uses: Agony13/contract-preflight@v0.2.2
  with:
    path: "./contracts"
    format: "markdown"
    fail-on: "high"
```

### Rules (15 checks)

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
| `SOL-09` | Solidity | `HIGH` | Unchecked low-level `.call()` return value |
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

### Pre-Audit Security Health-Check (Manual Review)

`contract-preflight` is a fast regex preflight, **not** a substitute for Slither, Foundry/Anchor invariant fuzzing, or manual security review. It intentionally skips `test/`, `tests/`, `mock/`, `script/`, `node_modules/`, `lib/`, and `target/` directories, and emits candidate leads for human verification.

Need manual pre-launch coverage before mainnet or a full audit?

- **Free 1-Page Initial Triage Sample**: Share your repo link or commit first and review concrete entry-point and edge-case observations at zero cost before paying anything.
- **Fixed-Scope Pre-Audit Preflight (`$250 USDC`, 48–72h)**: State-changing entry-point access matrix, asset-flow & invariant checklist, cleaned static analysis, exact line-level fix diffs, and a reproducible local Foundry/Anchor PoC for confirmed high-risk leads. *(Scoped pre-screen only — not a full audit or a zero-vulnerability guarantee.)*
- **24h Audit Triage Subcontracting (`$150–$300 USDC`)**: For independent security researchers stacking back-to-back audits.
- **Settlement**: No KYC / no platform overhead (direct USDC/USDT).
- **Start here**: [Request Security Triage](https://github.com/Agony13/contract-preflight/issues/new?template=security-triage.yml)

### Related Zero-Dependency Tools

- **[agent-handoff-kit](https://github.com/Agony13/agent-handoff-kit)** (`pip install agent-handoff-tools`) — Zero-dependency Python CLI & GitHub Action to scan, redact, diff, and 3-way merge AI agent memory/handoff files (`MEMORY.md`, `CLAUDE.md`, `AGENTS.md`).
- **[web-prototypes](https://github.com/Agony13/web-prototypes)** — Single-file vanilla HTML/CSS/JS interactive merchant & SaaS prototypes ([Live Showcase](https://agony13.github.io/web-prototypes/)).

---

## 中文

在花大价钱请审计所之前——甚至不用配置 Slither / Aderyn / Anchor 编译环境——`contract-preflight` 只用 Node.js 18+ 原生标准库即可在毫秒内扫描 `.sol` 与 `.rs` 合约，自动剥离注释并定位实战 DeFi / 托管 / 跨链项目中最常见的 15 类高危与中危模式。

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

### 人工安全体检与审计初筛服务

本工具定位为**快速静态初筛前置检查**，不替代 Slither、Foundry/Anchor 不变量测试或人工深度审计；默认跳过 `test/`、`mock/`、`script/`、`node_modules/`、`target/` 等目录，所有命中项均需结合上下文人工复核。

需要在主网上线或大所审计前做一次低门槛人工预审？

- **免费 1 页初筛样本**：先发仓库链接或目标 commit 看初步发现，确认有价值再决定是否下单，零前期风险。
- **固定价合约上线前预筛（`$250 USDC`，48–72 小时交付）**：完整状态变更入口权限矩阵、资金流与关键不变量排查清单、静态扫描去噪、精确到行号的修复 Diff，以及实锤高危隐患的本地 Foundry/Anchor 可复现 PoC。（*时间盒前置预筛，不替代正式审计，也不承诺零漏洞。*）
- **24 小时审计初筛分包（`$150–$300 USDC`）**：面向独立白帽研究员或小型审计团队。
- **结算与对接**：免 KYC、直连钱包结算（USDC / USDT），点击 [提交安全体检 / 初筛申请](https://github.com/Agony13/contract-preflight/issues/new?template=security-triage.yml) 即可启动。

### 相关零依赖开源工具

- **[agent-handoff-kit](https://github.com/Agony13/agent-handoff-kit)**（`pip install agent-handoff-tools`）：零依赖 Python CLI 与 GitHub Action，扫描/脱敏 AI Agent 记忆文件中的密钥并支持三方冲突合并。
- **[web-prototypes](https://github.com/Agony13/web-prototypes)**：零构建单文件原生 HTML/CSS/JS 交互原型作品集（[在线预览](https://agony13.github.io/web-prototypes/)）。

### License

MIT — see [LICENSE](LICENSE).
