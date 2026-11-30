# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-30

### Added

- `CONDUCT.md` charter format: seven rule kinds (`forbid-pattern`,
  `forbid-path`, `forbid-tool`, `require-run`, `budget-tokens`,
  `budget-toolcalls`, `principle`) with honest guarantee tiers
  (`enforced`, `audited`, `aspirational`).
- `init` command: scaffolds a charter with commented starter rules.
- `compile` command: validates charters (unique ids, known kinds,
  compilable regexes, relative globs, positive limits, tier/kind
  consistency) and emits `conduct.rules.json`, a Claude Code
  `PreToolUse` hook config that delegates all matching to
  `conduct.py gate`, and an optional `CLAUDE.md` instruction block.
- `gate` command: hook entrypoint; reads one tool call on stdin,
  blocks `forbid-*` violations with exit code 2, fails open on
  malformed payloads with a stderr notice.
- `audit` command: audits transcripts against a compiled charter
  with per-rule verdicts (`COMPLIANT`, `VIOLATED`, `SATISFIED`,
  `FAILED-ATTEMPTS`, `NOT-RUN`, `UNKNOWN-OUTCOME`, `NOT-EXERCISED`,
  `UNVERIFIABLE`, `AGENT-REVIEW`), line-level evidence, session
  token/tool-call accounting, transcript injection notices, Markdown
  and JSON reports, and CI-ready exit codes (`--strict` mode fails
  on unexercised and unverifiable rules).
- `history` command: appends audit runs to a JSONL log and renders
  per-rule compliance trends.
- Transcript adapters: Claude Code session JSONL (native, with
  `tool_use_id`-based result pairing), a portable unified JSONL
  event format, and a plain-text shell-line fallback; per-file
  auto-detection; malformed lines skipped and counted, never fatal.
- Security posture: pure parsing (no network, subprocess, or eval -
  statically enforced by the test suite), untrusted-data handling
  for transcripts and charters, NFKC normalization against homoglyph
  evasion, secret-masked and escaped evidence rendering, and
  size/depth caps against resource exhaustion.
- Adversarial test suite: 72 tests across 17 categories including
  prompt injection, lying tool outputs, path traversal, credential
  leakage, and report injection.
- GitHub Actions CI on Python 3.9-3.13 (pinned to `ubuntu-24.04`,
  where the full Python range is still installable).
