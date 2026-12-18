# Changelog

All notable changes to this project are documented here.

## [0.2.2] - 2026-12-18

### Added
- `SOL-09` (`HIGH`): detect unchecked low-level Solidity `.call()` return values (#3, thanks @Phantom6Paradise7).

### Improved
- `SOL-02`: Stop matching across `;` boundaries so Solidity `interface` `initialize(...) external;` declarations no longer trigger false positives against subsequent function bodies.
- `RS-01`: Ignore `require_admin(...)` calls whose return value is assigned (`let admin = Self::require_admin(&env);`) or returned, preserving detection for bare dropped `Result` statements.

## [0.2.1] - 2026-12-17

### Improved
- `SOL-04`: Ignore checked ERC-20 transfers inside `require(...)`, `if (...)`, `return`, `super.`, and `ERC721` contexts (including nested casts like `require(IERC20(token).transferFrom(...))`).
- `RS-05`: Expand `/// CHECK:` lookback across multi-line `#[account(...)]` macros and restrict findings to Anchor `struct` fields (skipping helper function parameters/return types and non-struct blocks).
- `RS-02`: Scope Soroban `initialize()` checks to files referencing `soroban_sdk` or `#[contractimpl]` (and skip `&self` / `&mut self` methods), preventing false positives on Solana Anchor state helpers.

## [0.2.0] - 2026-12-16

### Added
- 14 total static checks across Solidity (`SOL-01`–`SOL-08`) and Rust/Anchor/Soroban (`RS-01`–`RS-06`), adding `delegatecall`, `selfdestruct`, Anchor `UncheckedAccount` / `AccountInfo` missing `/// CHECK:`, and raw `invoke`/`invoke_signed` CPI checks.
- Comment stripper (`stripCommentsPreserveLines`) that removes `//` and `/* ... */` comments while preserving exact line numbers.
- `--format <text|json|markdown>` output modes and `--fail-on <none|high|medium|any>` exit-code gating.
- Composite GitHub Action (`action.yml`) for CI pull-request checks.

## [0.1.0] - 2026-12-13

### Added
- Initial zero-dependency CLI covering `SOL-01`–`SOL-06` and `RS-01`–`RS-04` with JSON output and `--fail-on-high`.
