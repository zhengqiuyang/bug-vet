# Changelog

## v0.5.0 — 2026-12-06

Fail-closed probe auditing, repo admission, a security-boundary oracle, Node.js
probes, and a portable ContractBench.

### Added

- **`security_io` oracle** (Python AST + light TS/JS regex): embedded-NUL and
  prefix-escape path checks, unsanitized name joins, cross-origin redirect
  header leaks, credential logging, and partial redaction spreads. Registered in
  `scan --mode security_io`/`all`, the MCP `bv_scan` enum, and ContractBench.
- **`bug-vet admit <owner/repo>` and `bv_gate(action="admit")`.** Gate 0 is a
  one-vote veto over archived/locked repos, disabled PRs, non-`ALL` PR creation
  policy, and hard interaction limits. Gate 1 samples merged PRs from the last
  `--days` window, removes bots, org members, hidden core mergers, and
  quasi-core authors (>= 4 PRs), then scores the external ratio and median merge
  latency. Writes `admission-results.json`.
- **MCP tool annotations** for all nine `bv_*` tools (`readOnlyHint`,
  `destructiveHint`, `idempotentHint`, `openWorldHint`).
- **Falsifier additions**: `fake-third-party-client` warnings in the vacuity
  audit, and `audit_mock_leak_in_prod()` (CLI `--check-mock-leak`, MCP
  `bv_falsify(mode="mock_leak")`) for `isinstance(client, httpx.AsyncClient)` /
  `AsyncMock` branches in production source.
- **`security-boundaries` playbook** (sixth compiled playbook).
- **Node.js probe support**: `.mjs` probes run with `node`, optional `.ts` with
  `bun`/`tsx`/`npx tsx`, JS `CLAIM`/`OBLIGATION` and `selfCheck()` detection,
  crash-stack downgrade to `ERROR`, and a `node_probe.mjs.tmpl` scaffold
  (`new-probe --ecosystem node`, MCP `bv_probe(action="scaffold", ecosystem="node")`).
- **Portable ContractBench**: `--repos-root`/`BUG_VET_REPOS_ROOT`, relative
  repo names or `owner/name` slugs, missing checkouts marked `SKIPPED` instead
  of crashing, four new security cases plus a falsifier negative control, and
  `setup --uvx` for `uvx bug-vet mcp`.

### Fixed

- `admit` no longer drops human PRs merged by a bot/merge queue, and a disabled
  Issues tab is a caution instead of a Gate 0 hard rejection (PRs may still be open).
- `bv_verify` declares `openWorldHint: true` (its `--pip-version` path reaches
  the network); `bv_scan` documents `security_io`; `plugin.json` version is
  asserted against `pyproject.toml` and `__init__.__version__`.
- A missing Node/TypeScript runner is recorded as `ERROR` for that probe without
  aborting the rest of the run; `npx` uses `--no-install`, `.ts` probes are only
  auto-listed when a local `bun`/`tsx` exists, and empty arrow-function
  `selfCheck` forms are rejected as `CHECKER_BUG`.
- The production mock-leak audit recognizes generic `*Client` / `*Session`
  classes (and `mcp` SDKs), with the duplicate `MagicMock` entry removed.
- `security_io` rules use generic structural patterns instead of
  repository-specific identifiers; benchmark repos now point at standard
  upstream names and merged `origin/main` SHAs.
- Negative-control credit requires `falsified_filtered > 0` **and**
  `target_hits == 0`.

### Changed

- `runner.execute_probes()` statically audits every probe before execution:
  missing/empty `self_check()`, no assertions, tautological assertions, and
  swallowed assertions force `CHECKER_BUG` and never mint a `PASS`/`FAIL`.
- `gate.evaluate_gate()` re-audits every probe currently on disk and forces
  `not-ready` on blocking vacuity, covering shell-heredoc and manual writes.

## v0.4.1 — 2026-11-24

Packaging and safety-hook hardening for the Antigravity plugin bundle.

### Fixed

- **Plugin bundle now ships with the package.** Moved `plugin/` to
  `src/bug_vet/plugin/` and added it to `package-data`, so `pip install bug-vet`
  (wheel or sdist) can run `bug-vet setup --client antigravity --apply`.
  `_default_plugin_source()` resolves the packaged copy first and still falls
  back to a repository-root `plugin/` for old checkouts.
- **Probe vacuity guard no longer misses edits.** The `PreToolUse` matcher now
  covers `write_file|edit_file|multi_edit_file|replace_file_content`; append
  writes and patch fragments are reconstructed against the on-disk probe before
  auditing. Path matching accepts any `probes/` directory segment.
- **Fewer false positives in `self_check()` auditing.** Ternary returns,
  helper-delegated checkers, comprehensions, and unittest-style assertions are
  no longer reported as `empty-self-check`.
- **Local-only guard covers more remote writes:** `git -C <path> push`,
  `git -c k=v push`, `git send-email`, `gh release create`, `hub push`,
  `npm/pnpm/yarn/bun publish`, `cargo/poetry/uv publish`, `dotnet nuget push`,
  and `nuget push`.
- **Hooks fail closed.** A guard that cannot parse or audit a probe/command now
  returns `force_ask`/`ask` with a reason instead of silently allowing it.
- **Timed-out or crashed probes are no longer dropped from counts.**
  `ERROR(<code>)` verdicts count as failures (`runner.is_failing_verdict`),
  are reported as `inconclusive` blockers, and never settle as a pass in
  red/green verification.

### Added

- GitHub Actions CI (pytest on Linux/Windows, Python 3.10/3.12, plus a wheel
  content check for the plugin bundle).
- Tests for edit/append hook coverage, extended remote-write patterns,
  legitimate `self_check()` styles, and `ERROR(<code>)` verdict handling.

## v0.4.0 — 2026-11-24

- Packaged `bug-vet` as a native Antigravity plugin: `mcp_config.json`,
  3 on-demand skills, `bug-vet-hunter` / read-only `bug-vet-falsifier`
  subagents, `rules/AGENTS.md`, and 2 `PreToolUse` hooks.

## v0.3.1

- Hardened runner/oracles/falsifier, added CLI `ledger --promote`, and wrote the
  Chinese user guide.

## v0.3.0

- Structural oracles, falsifier, playbooks, SARIF reporter, and the 12-case
  ContractBench.

## v0.1.0

- Initial bug-vet core package, evidence ledger, and stdio MCP server.
