# Contributing

Contributions for new high-signal `SOL-XX` (Solidity) and `RS-XX` (Solana / Anchor / Soroban Rust) rules and false-positive fixes are welcome.

## Adding a Detector Rule

1. Open `preflight.mjs` and add the rule to `SOL_RULES` or `RUST_RULES` using the next sequential ID (`SOL-09+`, `RS-07+`).
2. Keep regexes bounded and comment-safe (note `stripCommentsPreserveLines` runs before pattern matching; use `check(rawText, index)` if you need doc-comment inspection like `RS-05`).
3. Add **both** test cases in `preflight.test.mjs`:
   - A synthetic positive snippet confirming the new rule ID triggers at the expected condition.
   - A realistic safe/negative snippet confirming common safe patterns do not false-positive.
4. Run `npm test` (requires Node.js 18+ with zero external packages) and verify all tests pass before opening a PR.
