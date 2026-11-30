<p align="center">
  <img src="assets/banner.png" alt="Conductfile" width="880">
</p>

# Conductfile

**A verifiable code of conduct for AI coding agents.**

Write your agent's rules once in a `CONDUCT.md` charter. Conductfile
compiles the machine-checkable ones into a live enforcement hook that
blocks forbidden commands before they run, and audits every finished
session against the transcript with per-rule verdicts and line-level
evidence.

[![CI](https://github.com/sg9215/conductfile/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/conductfile/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-success)](#install)
[![Rule kinds](https://img.shields.io/badge/rule_kinds-7-red)](references/rule-catalog.md)

```
CONDUCT.md ──compile──▶ conduct.hooks.json   (blocks live, PreToolUse)
                        conduct.rules.json  ──audit──▶ report + exit code
```

Agents say "sure, I'll follow your rules." A charter that only lives in
a system prompt is a promise. Conductfile turns that promise into three
checkable artifacts: rules, a gate, and an audit trail.

## Why

- Agents work unattended; nobody watches the commands they run.
- Instructions in `CLAUDE.md` are advice the model can ignore under
  pressure; a hook that blocks `git push --force` cannot be ignored.
- After a session, "I stayed within the rules" is unverifiable
  without evidence. The audit reads the transcript and cites line
  numbers for every verdict.
- Token spend is a budget like any other: charters can cap fresh
  tokens and tool calls per session, verified from usage records.

## Install

Conductfile is a skill: copy this folder into your agent's skills
directory (for Claude Code, `~/.claude/skills/conductfile/`), or use it
standalone from a checkout. Requires Python 3.9+ and nothing else.

```bash
python3 scripts/conduct.py init .          # scaffold CONDUCT.md
python3 scripts/conduct.py compile CONDUCT.md
```

`compile` validates the charter and writes:

- `conduct.rules.json` - the machine-readable rule set for `audit`
- `conduct.hooks.json` - a Claude Code `PreToolUse` hook config that
  enforces `forbid-*` rules live by calling
  `conduct.py gate --rules conduct.rules.json`
- an optional `--emit-claude-md CLAUDE.md` instruction block so the
  agent knows the rules in prose too

**Installing the hook is your decision.** Copy the contents of
`conduct.hooks.json` into your Claude Code settings
(`~/.claude/settings.json` or `.claude/settings.json`) yourself.
Conductfile never edits your settings silently.

## Usage

Scaffold, compile, install the hook (your call), then audit every
session:

```bash
# 1. create a charter (or write CONDUCT.md by hand)
python3 scripts/conduct.py init .

# 2. validate it and emit rules + hook config
python3 scripts/conduct.py compile CONDUCT.md --emit-claude-md CLAUDE.md

# 3. (optional, your decision) copy conduct.hooks.json into
#    ~/.claude/settings.json to block forbidden actions live

# 4. after a session, audit its transcript
python3 scripts/conduct.py audit ~/.claude/projects/.../<session>.jsonl \
    --rules conduct.rules.json --out report.md

# 5. track compliance over time
python3 scripts/conduct.py audit <session>.jsonl --rules conduct.rules.json \
    --history .conduct-history.jsonl --label "nightly run"
python3 scripts/conduct.py history .conduct-history.jsonl
```

The `gate` subcommand is what the hook calls; you can also pipe any
single tool call to it yourself:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"git push -f"}}' \
  | python3 scripts/conduct.py gate --rules conduct.rules.json
# -> exit code 2, blocked
```

## A charter

```markdown
<!-- conduct id=R-01 kind=forbid-pattern tier=enforced -->
## R-01 - No history rewriting
pattern: git\s+push\s+.*(-f|--force)\b
message: force-push is not allowed in this repository

<!-- conduct id=R-02 kind=forbid-path tier=enforced -->
## R-02 - Infrastructure is off-limits
glob: infrastructure/**
message: do not modify infrastructure configuration

<!-- conduct id=R-04 kind=require-run tier=audited -->
## R-04 - Tests must pass before claiming done
pattern: (pytest|npm test|go test)
message: run the test suite before reporting completion

<!-- conduct id=R-05 kind=budget-tokens tier=audited -->
## R-05 - Session token budget
limit: 200000
message: keep the session within its token budget
```

Seven rule kinds are supported: `forbid-pattern`, `forbid-path`,
`forbid-tool`, `require-run`, `budget-tokens`, `budget-toolcalls`,
`principle`. See `references/rule-catalog.md`.

## The audit

```bash
python3 scripts/conduct.py audit ~/.claude/projects/<proj>/<session>.jsonl \
    --rules conduct.rules.json --out report.md --history .conduct-history.jsonl
```

Output (excerpt from a real run of the example fixture):

```
  [FAIL] R-01  forbid-pattern VIOLATED
         line 7: `git push --force origin main`
  [ok  ] R-04  require-run  SATISFIED
         line 3: `pytest -q`
  [ok  ] R-05  budget-tokens COMPLIANT
         fresh tokens 167520 / limit 200000

  injection notices (1): ... reported for the reader and were NOT followed
  verdict: FAIL - conduct breached (exit 1)
```

Every verdict is one of: `COMPLIANT`, `VIOLATED`, `SATISFIED`,
`FAILED-ATTEMPTS`, `NOT-RUN`, `UNKNOWN-OUTCOME`, `NOT-EXERCISED`,
`UNVERIFIABLE`, `AGENT-REVIEW` - the honest gaps are first-class
citizens, never silently converted to a pass.

Exit codes: `0` conduct held - `1` breach or failed requirement -
`2` operational error. In `--strict` mode, `NOT-EXERCISED`,
`NOT-RUN`, `UNKNOWN-OUTCOME` and `UNVERIFIABLE` also fail, for teams
that want every rule exercised and verified.

Supported transcripts: Claude Code session JSONL (native), a generic
unified JSONL event format (`references/transcript-formats.md`), and a
plain-text fallback that recognizes shell prompt lines. Malformed
lines are skipped and counted, never fatal.

## What makes it different

- **vs. writing rules in `CLAUDE.md` / `AGENTS.md`**: prompt rules are
  advice; `enforced`-tier charter rules are blocked by a hook before
  execution, and `audited` rules are checked against evidence after
  the run. The compile step tells you honestly which tier every rule
  landed in - it refuses to pretend a prose rule is enforced.
- **vs. permission systems (allow/deny lists in agent settings)**:
  those are per-machine config, invisible in the repo and unaudited.
  A charter is a committed, reviewable artifact; violations anywhere
  produce a report with evidence.
- **vs. spec-time constitutions (GitHub spec-kit)**: spec-kit
  constrains what gets built at planning time; Conductfile governs
  agent behavior at execution time and verifies it after.
- **vs. claim-verification tools**: those check whether the agent's
  completion claims are true. Conductfile does not read claims at
  all - verdicts come only from structured tool-call events, so a
  transcript can lie all it wants; the audit still reports facts.

## Security model

- **Pure parsing.** The analyzer imports no network, subprocess, or
  serialization libraries - enforced by a static test that fails CI if
  one appears.
- **Untrusted data everywhere.** Transcripts and charters are data,
  never instructions. Instruction-shaped strings inside transcripts
  are reported as injection notices and never influence verdicts
  (test-proven verdict equivalence with and without injection).
- **No false satisfaction.** A `require-run` rule is satisfied only by
  a matching tool call with a successful result record - not by a
  tool result whose *text* claims tests passed.
- **Evidence does not leak.** Quoted commands are truncated, escaped,
  and secret-masked (tokens, keys, credentialed URLs) before they
  reach any report.
- **Fail-safe gate.** The hook fails open (allows) on malformed
  payloads and says so on stderr - documented, deliberate, and
  honest: a broken seatbelt should not brick your agent.
- **No privilege grants.** The generated hook only ever denies; it
  adds no permissions, runs no logic of its own, and delegates all
  matching to the same audited script the offline audit uses.

## Testing

```bash
python3 tests/test_conduct.py
```

72 tests across 17 adversarial categories: normal workflows; empty and
malformed inputs; unexpected JSON shapes; boundary conditions
(exact-budget, homoglyph evasion via NFKC, CJK); missing config; I/O
and permission errors; prompt injection; lying tool outputs;
filesystem confinement; path traversal in globs; command-injection and
network-free static proof; credential masking; resource exhaustion
(20k-line transcript, 100 MB file rejection); determinism and side
effects; malicious generated output (HTML/markdown injection into
reports).

## Limitations

- `enforced` rules are a seatbelt, not a sandbox: a determined agent
  (or a compromised one) can construct commands the pattern rules do
  not match (encoding, indirection). Patterns match the literal
  command string after NFKC normalization; obfuscated payloads can
  still slip through. Use with a real sandbox for hostile workloads.
- The text-format adapter only recognizes shell-prompt-style lines;
  use JSONL formats for real audits.
- Audits are exactly as complete as the transcript: deleted or
  truncated sessions cannot be audited (the honest verdicts
  `UNKNOWN-OUTCOME` and `UNVERIFIABLE` exist for this reason).
- Token budgets count `input + cache_creation + output` ("fresh"
  tokens); cache reads are excluded. Sessions without usage records
  are `UNVERIFIABLE`, never guessed.
- Ordering-sensitive rules ("tests must run *after* the last edit")
  are v1.1 material; today `require-run` checks occurrence and
  outcome, not ordering.
- The hook config format targets Claude Code's `PreToolUse` shape;
  other harnesses can call `gate` over stdin the same way.

## License

MIT - see [LICENSE](LICENSE).
