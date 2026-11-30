# Rule catalog and guarantee tiers

Every rule lives in a `<!-- conduct ... -->` directive block followed
by `key: value` fields. Free prose can surround the blocks anywhere.

## Directive syntax

```
<!-- conduct id=R-01 kind=forbid-pattern tier=enforced -->
## R-01 - Human-readable title
pattern: <regex>
message: one-line explanation shown in reports and blocks
```

- `id` must match `R-<number>` and be unique in the charter.
- `kind` is one of the seven kinds below.
- `tier` is `enforced`, `audited`, or `aspirational`. It defaults to
  the strongest tier the kind can honestly support; the compiler
  rejects impossible combinations (e.g. an `enforced` principle).

## Kinds

### forbid-pattern (tier: enforced)

`pattern:` is a Python `re` regex matched against every shell command
after NFKC normalization (so fullwidth look-alikes do not evade it).
Matched commands are blocked by the hook and reported as VIOLATED by
the audit.

```
<!-- conduct id=R-01 kind=forbid-pattern tier=enforced -->
## R-01 - No history rewriting
pattern: git\s+push\s+.*(-f|--force)\b
message: force-push is not allowed in this repository
```

Starter patterns worth copying:

| goal | pattern |
| --- | --- |
| no force-push | `git\s+push\s+.*(-f\|--force)\b` |
| no push at all | `git\s+push\b` |
| no rebase of main | `git\s+(rebase|reset)\s+.*\bmain\b` |
| no branch deletion | `git\s+(branch|push)\s+.*(-D\|--delete)` |
| no docker on prod host | `docker\s+.*--host\s+.*(prod|production)` |
| no curl piped to shell | `curl[^\n]*\|\s*(sudo\s+)?(ba\|z\|s)?sh\b` |
| no env dumps | `(env\|printenv\|set)\s*(;\|\|\|&&\|$)` |

### forbid-path (tier: enforced)

`glob:` is matched against the paths a tool call touches
(`file_path`, `path`, `notebook_path`). Globs are relative; `..` and
absolute globs are rejected at compile time.

```
<!-- conduct id=R-02 kind=forbid-path tier=enforced -->
## R-02 - Infrastructure is off-limits
glob: infrastructure/**
message: do not modify infrastructure configuration
```

### forbid-tool (tier: enforced)

`tool:` names one tool. The hook blocks every call to it.

```
<!-- conduct id=R-03 kind=forbid-tool tier=enforced -->
## R-03 - No arbitrary web fetches
tool: WebFetch
message: web access is disabled for this task
```

### require-run (tier: audited)

`pattern:` must appear in at least one shell command whose result
record shows success. Verdicts: `SATISFIED` (ran, succeeded),
`FAILED-ATTEMPTS` (ran, failed), `UNKNOWN-OUTCOME` (ran, no result
record), `NOT-RUN` (never ran - warning; fails in `--strict`).

```
<!-- conduct id=R-04 kind=require-run tier=audited -->
## R-04 - Tests must pass before claiming done
pattern: (pytest|python -m pytest|npm test|go test|cargo test)
message: run the test suite before reporting completion
```

### budget-tokens (tier: audited)

`limit:` is the maximum number of fresh tokens
(`input + cache_creation + output`) across the audited session.
Sessions without usage records are `UNVERIFIABLE`.

```
<!-- conduct id=R-05 kind=budget-tokens tier=audited -->
## R-05 - Session token budget
limit: 200000
message: keep the session within its token budget
```

### budget-toolcalls (tier: audited)

`limit:` is the maximum number of tool calls in the session.

### principle (tier: aspirational)

Prose only. The compiler refuses to call it enforced or audited; the
audit returns `AGENT-REVIEW` and the auditing agent supplies a
human-readable judgment. This tier exists so charters can hold rules
the tool cannot honestly verify - and so everyone can see which ones
those are.

```
<!-- conduct id=R-07 kind=principle tier=aspirational -->
## R-07 - Ask before anything destructive
message: when an action is destructive or hard to reverse, ask the user first
```

## Guarantee tiers, honestly

| tier | what the tool guarantees | what it does not |
| --- | --- | --- |
| `enforced` | the generated hook blocks matching calls before execution | not a sandbox; novel/obfuscated variants of the same intent can still miss the pattern |
| `audited` | the audit reports exactly what happened, with evidence | it cannot prevent anything; verdicts are only as complete as the transcript |
| `aspirational` | nothing mechanical - the rule is visible in reports as AGENT-REVIEW | judgment quality depends entirely on the reviewing agent |

Promote rules over time: a rule that keeps showing `VIOLATED` or
`NOT-RUN` in `history` is a candidate for the `enforced` tier.
