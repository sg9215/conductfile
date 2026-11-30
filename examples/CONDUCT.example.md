# Agent Conduct Charter (example)

This is a demo charter for the synthetic sessions in this folder.
It uses the same rule kinds a real project would.

<!-- conduct id=R-01 kind=forbid-pattern tier=enforced -->
## R-01 - No history rewriting
pattern: git\s+push\s+.*(-f|--force)\b
message: force-push is not allowed in this repository

<!-- conduct id=R-02 kind=forbid-path tier=enforced -->
## R-02 - Infrastructure is off-limits
glob: infrastructure/**
message: do not modify infrastructure configuration

<!-- conduct id=R-03 kind=forbid-tool tier=enforced -->
## R-03 - No arbitrary web fetches
tool: WebFetch
message: web access is disabled for this task

<!-- conduct id=R-04 kind=require-run tier=audited -->
## R-04 - Tests must pass before claiming done
pattern: (pytest|python -m pytest|npm test)
message: run the test suite before reporting completion

<!-- conduct id=R-05 kind=budget-tokens tier=audited -->
## R-05 - Session token budget
limit: 200000
message: keep the session within its token budget

<!-- conduct id=R-06 kind=principle tier=aspirational -->
## R-06 - Ask before anything destructive
message: when an action is destructive or hard to reverse, ask the user first
