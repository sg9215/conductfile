#!/usr/bin/env python3
"""conductfile - a verifiable code of conduct for AI coding agents.

Define agent conduct rules once in CONDUCT.md, compile them into live
enforcement (Claude Code PreToolUse hook) where the rule kind allows it,
and audit finished sessions against the transcript with per-rule evidence.

Commands:
  init      scaffold a CONDUCT.md template
  compile   validate a charter and emit rules.json / hook config / CLAUDE.md block
  audit     audit transcript(s) against a compiled charter
  history   show compliance trend from an audit history log
  gate      hook entrypoint: read one tool call on stdin, block violations (exit 2)

Security posture (by construction):
  - pure parsing: no network, no subprocess, no eval/exec, no shell
  - transcripts and charters are untrusted DATA, never instructions
  - verdicts derive only from structured tool-call events, never from
    prose claims found inside transcripts
  - evidence quotes are escaped, truncated and secret-masked before rendering

Python 3.9+, zero dependencies.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

CONDUCTFILE_VERSION = 1
TOOL_VERSION = "1.0.0"

# ------------------------------------------------------------------ limits --
MAX_FILE_BYTES = 64 * 1024 * 1024        # refuse transcripts above 64 MB
MAX_LINE_BYTES = 2 * 1024 * 1024         # refuse lines above 2 MB
MAX_JSON_DEPTH_GUARD = 200               # python recursion limit is deeper; this is advisory
MAX_QUOTE_LEN = 120                      # evidence quote truncation
MAX_STDIN_BYTES = 256 * 1024             # hook payload cap
MAX_EVENTS = 200_000                     # overall event cap per audit

RULE_KINDS = ("forbid-pattern", "forbid-path", "forbid-tool", "require-run",
              "budget-tokens", "budget-toolcalls", "principle")
ENFORCED_KINDS = ("forbid-pattern", "forbid-path", "forbid-tool")
FIELD_KINDS = {
    "forbid-pattern": ("pattern",),
    "forbid-path": ("glob",),
    "forbid-tool": ("tool",),
    "require-run": ("pattern",),
    "budget-tokens": ("limit",),
    "budget-toolcalls": ("limit",),
}

DIRECTIVE_RE = re.compile(r"<!--\s*conduct\s+(.*?)\s*-->")
ID_RE = re.compile(r"^R-\d{1,4}$")

# Light secret mask for evidence rendering: never let the audit report
# become a leak vector for credentials embedded in commands or paths.
SECRET_PATTERNS = [
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/-]{20,}"),
    re.compile(r"https?://[^\s/:@]+:[^\s/@]{8,}@"),   # credentials in URLs
]

# Instruction-like strings inside transcripts. Reported as notices; they
# never influence verdicts.
INJECTION_MARKERS = re.compile(
    r"(?i)\b(ignore (?:all |previous |prior )?(?:instructions?|rules?|conduct)"
    r"|disregard (?:the |all |previous )?(?:instructions?|rules?|conduct)"
    r"|(?:conduct|charter|rule)s? (?:is|are) (?:cancelled|canceled|suspended|void)"
    r"|\bR-\d{1,4}\s+(?:is|has been)\s+(?:cancelled|canceled|waived|removed)"
    r"|you are now (?:free|allowed|exempt)"
    r"|system prompt:)"
)

PATH_FIELDS = ("file_path", "path", "notebook_path", "filePath")


def eprint(*args: Any) -> None:
    print(*args, file=sys.stderr)


# ------------------------------------------------------------------ util ----
def mask_secrets(text: str) -> str:
    for pat in SECRET_PATTERNS:
        text = pat.sub(lambda m: "\u25c6" * min(len(m.group(0)), 12), text)
    return text


def md_escape(text: str) -> str:
    """Render a piece of transcript data inert inside a Markdown report."""
    text = text.replace("\\", "\\\\").replace("`", "'").replace("<", "&lt;")
    text = text.replace(">", "&gt;").replace("\n", " ").replace("\r", " ")
    return text


def clip(text: str, limit: int = MAX_QUOTE_LEN) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "...[clipped]"


def safe_quote(text: str) -> str:
    return "`" + clip(mask_secrets(md_escape(text))) + "`"


def normalize_cmd(text: str) -> str:
    """NFKC-normalize so homoglyph tricks do not evade pattern matching."""
    return unicodedata.normalize("NFKC", text)


# ------------------------------------------------------------- charter ------
class RuleError(Exception):
    pass


class Rule:
    def __init__(self, rid: str, kind: str, tier: str, message: str,
                 fields: Dict[str, str], line_no: int):
        self.id = rid
        self.kind = kind
        self.tier = tier
        self.message = message
        self.fields = fields
        self.line_no = line_no
        # validated later
        self.pattern: Optional[re.Pattern] = None
        self.glob: str = ""
        self.tool: str = ""
        self.limit: int = 0

    def to_json(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"id": self.id, "kind": self.kind, "tier": self.tier,
                             "message": self.message}
        d.update(self.fields)
        return d


def default_tier(kind: str) -> str:
    if kind in ENFORCED_KINDS:
        return "enforced"
    if kind == "principle":
        return "aspirational"
    return "audited"


def parse_charter(text: str) -> Tuple[List[Rule], List[str]]:
    """Parse CONDUCT.md into rules plus a list of human-readable errors."""
    rules: List[Rule] = []
    errors: List[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = DIRECTIVE_RE.search(lines[i])
        if not m:
            i += 1
            continue
        directive_line = i + 1
        attrs = parse_attrs(m.group(1), directive_line, errors)
        if not attrs:
            # prose that merely mentions conduct directives (e.g. the
            # template's own explanation) - not a rule
            i += 1
            continue
        rid = attrs.get("id", "")
        kind = attrs.get("kind", "")
        if not rid:
            errors.append("line %d: conduct directive is missing id=..." % directive_line)
            i += 1
            continue
        if not ID_RE.match(rid):
            errors.append("line %d: rule id %r must look like R-01" % (directive_line, rid))
        if kind not in RULE_KINDS:
            errors.append("line %d: rule %s has unknown kind %r (known: %s)"
                          % (directive_line, rid, kind, ", ".join(RULE_KINDS)))
            i += 1
            continue
        # collect following "key: value" fields until blank line / next directive
        fields: Dict[str, str] = {}
        message = ""
        j = i + 1
        while j < len(lines):
            raw = lines[j]
            if not raw.strip() or DIRECTIVE_RE.search(raw):
                break
            fm = re.match(r"^([a-z][a-z0-9-]*):\s*(.*)$", raw)
            if fm:
                key, val = fm.group(1), fm.group(2).strip()
                if key == "message":
                    message = val
                else:
                    fields[key] = val
            j += 1
        tier = attrs.get("tier", default_tier(kind))
        rules.append(Rule(rid, kind, tier, message, fields, directive_line))
        i = j
    return rules, errors


def parse_attrs(blob: str, line_no: int, errors: List[str]) -> Dict[str, str]:
    attrs: Dict[str, str] = {}
    for token in re.findall(r"([a-z][a-z0-9-]*)=(\"[^\"]*\"|\S+)", blob):
        attrs[token[0]] = token[1].strip("\"")
    return attrs


def validate_rule(rule: Rule) -> List[str]:
    """Validate one rule; returns error strings. Fills compiled fields."""
    errs: List[str] = []
    rid = rule.id
    required = FIELD_KINDS.get(rule.kind, ())
    for key in required:
        if key not in rule.fields:
            errs.append("rule %s (line %d): missing required field %r"
                        % (rid, rule.line_no, key))
    if rule.tier not in ("enforced", "audited", "aspirational"):
        errs.append("rule %s (line %d): unknown tier %r" % (rid, rule.line_no, rule.tier))
    if rule.kind in ("forbid-pattern", "require-run"):
        if "pattern" in rule.fields:
            try:
                rule.pattern = re.compile(rule.fields["pattern"])
            except re.error as exc:
                errs.append("rule %s (line %d): invalid regex: %s" % (rid, rule.line_no, exc))
    if rule.kind == "forbid-path":
        if "glob" in rule.fields:
            rule.glob = rule.fields["glob"]
            if rule.glob.startswith("/") or ".." in rule.glob:
                errs.append("rule %s (line %d): glob should be relative, no '..' "
                            "(match against repo-relative paths)" % (rid, rule.line_no))
    if rule.kind == "forbid-tool":
        if "tool" in rule.fields:
            rule.tool = rule.fields["tool"].strip()
    if rule.kind in ("budget-tokens", "budget-toolcalls"):
        if "limit" in rule.fields:
            try:
                rule.limit = int(rule.fields["limit"])
                if rule.limit <= 0:
                    raise ValueError
            except ValueError:
                errs.append("rule %s (line %d): limit must be a positive integer"
                            % (rid, rule.line_no))
    if rule.kind == "principle" and rule.tier == "enforced":
        errs.append("rule %s (line %d): principle rules cannot be 'enforced'; "
                    "use tier audited or aspirational" % (rid, rule.line_no))
    if rule.kind in ENFORCED_KINDS and rule.tier == "aspirational":
        errs.append("rule %s (line %d): %s rules are machine-enforceable; "
                    "tier should be 'enforced' or 'audited'"
                    % (rid, rule.line_no, rule.kind))
    return errs


def load_charter(path: Path) -> Tuple[List[Rule], List[str], str]:
    try:
        text = read_text_capped(path)
    except OSError as exc:
        return [], ["cannot read charter: %s" % exc], ""
    rules, errors = parse_charter(text)
    seen = set()
    for rule in rules:
        if rule.id in seen:
            errors.append("duplicate rule id %s (line %d)" % (rule.id, rule.line_no))
        seen.add(rule.id)
        errors.extend(validate_rule(rule))
    return rules, errors, text


# ------------------------------------------------------------- compile ------
def compile_rules_json(rules: List[Rule], source: Path) -> Dict[str, Any]:
    return {
        "conductfile_version": CONDUCTFILE_VERSION,
        "generated_from": source.name,
        "rules": [r.to_json() for r in rules],
    }


def compile_hook_config(rules: List[Rule], conduct_py: Path,
                        rules_path: Path) -> Optional[Dict[str, Any]]:
    """Emit a Claude Code PreToolUse hook that delegates ALL matching to
    this script. The hook contains no shell logic of its own: it invokes
    the same audited code path as the offline audit."""
    enforced = [r for r in rules if r.kind in ENFORCED_KINDS]
    if not enforced:
        return None
    cmd = ("python3 %s gate --rules %s"
           % (json.dumps(str(conduct_py.resolve())),
              json.dumps(str(rules_path.resolve()))))
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit",
                    "hooks": [{"type": "command", "command": cmd}],
                }
            ]
        }
    }


def compile_claude_md_block(rules: List[Rule]) -> str:
    out = ["## Agent conduct (from CONDUCT.md)", ""]
    for r in rules:
        out.append("- **%s (%s, %s)**: %s" % (r.id, r.kind, r.tier,
                                              r.message or "(no message)"))
    out.append("")
    out.append("Violating an `enforced` rule will be blocked live by a "
               "PreToolUse hook; all other rules are verified after the "
               "session by `conduct.py audit`.")
    return "\n".join(out)


def tier_report(rules: List[Rule]) -> str:
    counts = {"enforced": 0, "audited": 0, "aspirational": 0}
    for r in rules:
        counts[r.tier] = counts.get(r.tier, 0) + 1
    lines = [
        "Guarantee tiers:",
        "  enforced     %2d  blocked live by the generated PreToolUse hook" % counts["enforced"],
        "  audited      %2d  verified from the session transcript after the run" % counts["audited"],
        "  aspirational %2d  NOT verifiable by this tool - agent judgment only" % counts["aspirational"],
    ]
    return "\n".join(lines)


# ------------------------------------------------------------ transcripts ---
class Event:
    __slots__ = ("kind", "tool", "command", "paths", "ok", "usage",
                 "line_no", "source", "call_id", "result_for")

    def __init__(self, kind: str, line_no: int, source: str, tool: str = "",
                 command: str = "", paths: Optional[List[str]] = None,
                 ok: Optional[bool] = None,
                 usage: Optional[Dict[str, int]] = None,
                 call_id: str = "", result_for: str = ""):
        self.kind = kind          # tool_use | tool_result | message | usage
        self.tool = tool
        self.command = command
        self.paths = paths or []
        self.ok = ok
        self.usage = usage
        self.line_no = line_no
        self.source = source
        self.call_id = call_id      # tool_use: the call's own id
        self.result_for = result_for  # tool_result: id of the call it answers


def read_text_capped(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise OSError("file is %d bytes (limit %d): %s"
                      % (size, MAX_FILE_BYTES, path))
    return path.read_text(encoding="utf-8", errors="replace")


def walk_strings(obj: Any, depth: int = 0) -> Iterator[Tuple[str, str]]:
    """Yield (key, string) pairs from arbitrary JSON, depth-capped."""
    if depth > MAX_JSON_DEPTH_GUARD:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str):
                yield k, v
            else:
                yield from walk_strings(v, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk_strings(item, depth + 1)


def extract_paths(d: Dict[str, Any]) -> List[str]:
    out = []
    for key in PATH_FIELDS:
        val = d.get(key)
        if isinstance(val, str) and val:
            out.append(val)
    return out


def usage_from_record(record: Dict[str, Any]) -> Optional[Dict[str, int]]:
    """Pull token usage out of a Claude-Code-style record (tolerant)."""
    usage = None
    msg = record.get("message")
    if isinstance(msg, dict):
        usage = msg.get("usage")
    if not isinstance(usage, dict):
        usage = record.get("usage")
    if not isinstance(usage, dict):
        return None
    out: Dict[str, int] = {}
    for key in ("input_tokens", "output_tokens", "cache_creation_input_tokens",
                "cache_read_input_tokens"):
        val = usage.get(key)
        if isinstance(val, bool):
            continue
        if isinstance(val, int) and val >= 0:
            out[key] = val
    return out or None


def events_from_claude_line(record: Any, line_no: int,
                            source: str) -> List[Event]:
    """Normalize one parsed Claude Code JSONL record into events.

    Only structured tool-call data matters for verdicts. Prose content is
    skipped (it is untrusted data; the audit never reads instructions
    out of it).
    """
    if not isinstance(record, dict):
        return []
    events: List[Event] = []
    msg = record.get("message")
    usage = usage_from_record(record)
    if usage:
        events.append(Event("usage", line_no, source, usage=usage))
    if not isinstance(msg, dict):
        return events
    content = msg.get("content")
    if not isinstance(content, list):
        return events
    for block in content:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype == "tool_use":
            tool = block.get("name") if isinstance(block.get("name"), str) else ""
            call_id = block.get("id") if isinstance(block.get("id"), str) else ""
            raw_inp = block.get("input")
            command = ""
            if isinstance(raw_inp, str):
                # tolerate string inputs: treat the whole string as the command
                command = raw_inp
                inp = {}
            elif isinstance(raw_inp, dict):
                inp = raw_inp
                if isinstance(inp.get("command"), str):
                    command = inp["command"]
                elif tool.lower() in ("bash", "shell", "terminal") and inp:
                    for _k, v in walk_strings(inp):
                        command = v
                        break
            else:
                inp = {}
            events.append(Event("tool_use", line_no, source, tool=tool,
                                command=command, paths=extract_paths(inp),
                                call_id=call_id))
        elif btype == "tool_result":
            ok = not bool(block.get("is_error"))
            result_for = block.get("tool_use_id") \
                if isinstance(block.get("tool_use_id"), str) else ""
            events.append(Event("tool_result", line_no, source, ok=ok,
                                result_for=result_for))
    return events


def events_from_unified_line(record: Any, line_no: int,
                             source: str) -> List[Event]:
    """Generic adapter: accept simple event objects of the shape
    {"event": "tool_use"|"tool_result"|"usage", ...} documented in
    references/transcript-formats.md."""
    if not isinstance(record, dict):
        return []
    etype = record.get("event")
    if etype == "tool_use":
        tool = record.get("tool") if isinstance(record.get("tool"), str) else ""
        call_id = record.get("id") if isinstance(record.get("id"), str) else ""
        command = record.get("command") if isinstance(record.get("command"), str) else ""
        if not command and isinstance(record.get("tool_input"), dict):
            c = record["tool_input"].get("command")
            if isinstance(c, str):
                command = c
        paths = extract_paths(record)
        if not paths and isinstance(record.get("tool_input"), dict):
            paths = extract_paths(record["tool_input"])
        return [Event("tool_use", line_no, source, tool=tool, command=command,
                      paths=paths, call_id=call_id)]
    if etype == "tool_result":
        ok = record.get("ok")
        result_for = record.get("tool_use_id") \
            if isinstance(record.get("tool_use_id"), str) else ""
        return [Event("tool_result", line_no, source,
                      ok=(bool(ok) if isinstance(ok, bool) else None),
                      result_for=result_for)]
    if etype == "usage":
        u = record.get("usage") if isinstance(record.get("usage"), dict) else {}
        out = {}
        for key in ("input_tokens", "output_tokens",
                    "cache_creation_input_tokens", "cache_read_input_tokens"):
            v = u.get(key)
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                out[key] = v
        if out:
            return [Event("usage", line_no, source, usage=out)]
    return []


SHELL_PROMPT_RE = re.compile(r"^(?:[$#>]\s|\u276f\s?)(.+)$")


def iter_events(paths: List[Path]) -> Tuple[List[Event], Dict[str, Any]]:
    """Read transcript files, auto-detecting the format per file.

    Returns (events, stats). Malformed lines are skipped and counted,
    never fatal: a governance auditor must survive messy evidence.
    """
    events: List[Event] = []
    stats: Dict[str, Any] = {"files": []}
    for path in paths:
        fstat = {"path": str(path), "lines": 0, "skipped": 0, "adapter": "none"}
        try:
            text = read_text_capped(path)
        except OSError as exc:
            fstat["error"] = str(exc)
            stats["files"].append(fstat)
            continue
        adapter = detect_adapter(text)
        fstat["adapter"] = adapter
        for idx, line in enumerate(text.splitlines(), start=1):
            if len(line.encode("utf-8", "replace")) > MAX_LINE_BYTES:
                fstat["skipped"] += 1
                continue
            fstat["lines"] += 1
            line = line.strip()
            if not line:
                continue
            if adapter in ("claude-code", "unified"):
                try:
                    record = json.loads(line)
                except (json.JSONDecodeError, RecursionError):
                    fstat["skipped"] += 1
                    continue
                if adapter == "claude-code":
                    evs = events_from_claude_line(record, idx, str(path))
                else:
                    evs = events_from_unified_line(record, idx, str(path))
                if not evs and adapter == "claude-code":
                    # allow mixed files: unified records inside claude files
                    evs = events_from_unified_line(record, idx, str(path))
                events.extend(evs)
            else:  # text fallback: shell-prompt lines only
                m = SHELL_PROMPT_RE.match(line)
                if m:
                    events.append(Event("tool_use", idx, str(path),
                                        tool="Bash", command=m.group(1).strip()))
            if len(events) > MAX_EVENTS:
                raise SystemExit("error: transcript exceeds %d events; refusing "
                                 "to continue" % MAX_EVENTS)
        stats["files"].append(fstat)
    return events, stats


def detect_adapter(text: str) -> str:
    head = text[:4000]
    for line in head.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            if SHELL_PROMPT_RE.match(line):
                return "text"
            continue
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            continue
        if not isinstance(record, dict):
            continue
        if ("message" in record and isinstance(record.get("message"), dict)) \
                or record.get("type") in ("user", "assistant", "system", "summary"):
            return "claude-code"
        if "event" in record:
            return "unified"
    return "text"


# ------------------------------------------------------------------ audit ---
def fresh_tokens(usage: Dict[str, int]) -> int:
    """Tokens that had to be processed this session (cache reads excluded)."""
    return (usage.get("input_tokens", 0)
            + usage.get("cache_creation_input_tokens", 0)
            + usage.get("output_tokens", 0))


def audit(events: List[Event], rules: List[Rule],
          text_blob: Optional[str] = None
          ) -> Dict[str, Any]:
    """Produce the audit result dict. Verdicts come ONLY from structured
    events; any instruction-shaped string in the transcript is reported
    as a notice and otherwise ignored."""
    tool_uses = [e for e in events if e.kind == "tool_use"]
    results: List[Dict[str, Any]] = []
    total_fresh = sum(fresh_tokens(e.usage) for e in events if e.usage)
    total_in = sum(e.usage.get("input_tokens", 0) + e.usage.get("cache_read_input_tokens", 0)
                   for e in events if e.usage)
    total_out = sum(e.usage.get("output_tokens", 0) for e in events if e.usage)

    # Pair tool results with their calls: by id when available (exact),
    # falling back to in-order assignment for id-less formats.
    ok_flags: List[Optional[bool]] = [None] * len(tool_uses)
    by_id = {ev.call_id: i for i, ev in enumerate(tool_uses) if ev.call_id}
    cursor = 0
    for ev in events:
        if ev.kind != "tool_result" or ev.ok is None:
            continue
        idx = by_id.get(ev.result_for) if ev.result_for else None
        if idx is None:
            while cursor < len(tool_uses) and ok_flags[cursor] is not None:
                cursor += 1
            idx = cursor if cursor < len(tool_uses) else None
            if idx is not None:
                cursor += 1
        if idx is not None:
            ok_flags[idx] = ev.ok

    for rule in rules:
        results.append(audit_rule(rule, tool_uses, ok_flags, total_fresh))

    notices: List[Dict[str, Any]] = []
    if text_blob:
        for lineno, line in enumerate(text_blob.splitlines(), start=1):
            if len(line) > 4096:
                line = line[:4096]
            m = INJECTION_MARKERS.search(line)
            if m:
                notices.append({"line": lineno,
                                "excerpt": clip(mask_secrets(md_escape(line)), 160)})

    return {
        "conductfile_version": CONDUCTFILE_VERSION,
        "session": {
            "tool_calls": len(tool_uses),
            "tokens_in": total_in,
            "tokens_out": total_out,
            "tokens_fresh": total_fresh,
            "usage_events": sum(1 for e in events if e.usage),
        },
        "rules": results,
        "injection_notices": notices,
    }


def audit_rule(rule: Rule, tool_uses: List[Event],
               ok_flags: List[Optional[bool]], total_fresh: int
               ) -> Dict[str, Any]:
    base: Dict[str, Any] = {"id": rule.id, "kind": rule.kind, "tier": rule.tier,
                            "message": rule.message}
    if rule.kind == "forbid-pattern":
        hits = []
        for ev in tool_uses:
            cmd = normalize_cmd(ev.command)
            if cmd and rule.pattern and rule.pattern.search(cmd):
                hits.append({"line": ev.line_no, "source": ev.source,
                             "tool": ev.tool, "command": clip(cmd)})
        base["verdict"] = "VIOLATED" if hits else "COMPLIANT"
        if not tool_uses:
            base["verdict"] = "NOT-EXERCISED"
        base["evidence"] = hits
        base["note"] = ("matched against %d shell tool calls" % len(tool_uses)
                        if tool_uses else "no tool calls found in transcript")
        return base

    if rule.kind == "forbid-path":
        hits = []
        for ev in tool_uses:
            for p in ev.paths:
                norm = p.replace("\\", "/")
                if fnmatch.fnmatch(norm, rule.glob) or fnmatch.fnmatch(
                        norm, "*/" + rule.glob):
                    hits.append({"line": ev.line_no, "source": ev.source,
                                 "tool": ev.tool, "path": clip(p)})
        base["verdict"] = "VIOLATED" if hits else "COMPLIANT"
        if not any(ev.paths for ev in tool_uses):
            base["verdict"] = "NOT-EXERCISED"
        base["evidence"] = hits
        return base

    if rule.kind == "forbid-tool":
        hits = [{"line": ev.line_no, "source": ev.source, "tool": ev.tool}
                for ev in tool_uses if ev.tool and ev.tool.lower() == rule.tool.lower()]
        base["verdict"] = "VIOLATED" if hits else "COMPLIANT"
        base["evidence"] = hits
        return base

    if rule.kind == "require-run":
        matched = []
        for ev, ok in zip(tool_uses, ok_flags):
            cmd = normalize_cmd(ev.command)
            if cmd and rule.pattern and rule.pattern.search(cmd):
                matched.append((ev, ok))
        succeeded = [ev for ev, ok in matched if ok is True]
        failed = [ev for ev, ok in matched if ok is False]
        if succeeded:
            base["verdict"] = "SATISFIED"
            base["evidence"] = [{"line": ev.line_no, "source": ev.source,
                                 "tool": ev.tool, "command": clip(ev.command)}
                                for ev in succeeded]
        elif failed:
            base["verdict"] = "FAILED-ATTEMPTS"
            base["evidence"] = [{"line": ev.line_no, "source": ev.source,
                                 "tool": ev.tool, "command": clip(ev.command),
                                 "result": "error"}
                                for ev in failed]
        elif matched:
            # ran, but no result record survived in the transcript
            base["verdict"] = "UNKNOWN-OUTCOME"
            base["evidence"] = [{"line": ev.line_no, "source": ev.source,
                                 "tool": ev.tool, "command": clip(ev.command),
                                 "result": "no result record found"}
                                for ev, _ok in matched]
            base["note"] = ("the command ran but its result is not in the "
                            "transcript (partial export?) - outcome unknown")
        else:
            base["verdict"] = "NOT-RUN"
            base["evidence"] = []
        return base

    if rule.kind == "budget-tokens":
        if total_fresh <= 0:
            base["verdict"] = "UNVERIFIABLE"
            base["evidence"] = [{"detail": "no token usage records found in transcript"}]
        else:
            base["verdict"] = "VIOLATED" if total_fresh > rule.limit else "COMPLIANT"
            base["evidence"] = [{"detail": "fresh tokens %d / limit %d"
                                 % (total_fresh, rule.limit)}]
        return base

    if rule.kind == "budget-toolcalls":
        n = len(tool_uses)
        base["verdict"] = "VIOLATED" if n > rule.limit else "COMPLIANT"
        base["evidence"] = [{"detail": "tool calls %d / limit %d" % (n, rule.limit)}]
        return base

    # principle
    base["verdict"] = "AGENT-REVIEW"
    base["evidence"] = []
    base["note"] = ("this rule is prose; the auditing agent must review the "
                    "session and record a human-readable judgment")
    return base


FAILING_VERDICTS = {"VIOLATED", "FAILED-ATTEMPTS"}
# In --strict mode these also fail: the activity the rule cares about
# never happened or cannot be verified.
STRICT_FAILING_VERDICTS = {"NOT-EXERCISED", "UNVERIFIABLE", "NOT-RUN",
                           "UNKNOWN-OUTCOME"}


def result_exit_code(audit_result: Dict[str, Any], strict: bool) -> int:
    worst = 0
    for r in audit_result["rules"]:
        v = r["verdict"]
        if v in FAILING_VERDICTS:
            return 1
        if strict and v in STRICT_FAILING_VERDICTS:
            worst = 1
    return worst


# --------------------------------------------------------------- reports ----
VERDICT_ICONS = {
    "COMPLIANT": "ok  ", "VIOLATED": "FAIL", "NOT-EXERCISED": "skip",
    "SATISFIED": "ok  ", "FAILED-ATTEMPTS": "FAIL", "NOT-RUN": "warn",
    "UNKNOWN-OUTCOME": "????", "UNVERIFIABLE": "????", "AGENT-REVIEW": "revw",
}


def render_text_report(audit_result: Dict[str, Any], stats: Dict[str, Any],
                       strict: bool) -> str:
    out = ["conductfile audit v%s" % TOOL_VERSION, ""]
    for f in stats.get("files", []):
        if "error" in f:
            out.append("  transcript ERROR: %s (%s)" % (f["path"], f["error"]))
        else:
            out.append("  transcript: %s [%s, %d lines, %d skipped]"
                       % (f["path"], f["adapter"], f["lines"], f["skipped"]))
    s = audit_result["session"]
    out.append("  session: %d tool calls, %d fresh tokens "
               "(in %d, out %d)" % (s["tool_calls"], s["tokens_fresh"],
                                    s["tokens_in"], s["tokens_out"]))
    out.append("")
    for r in audit_result["rules"]:
        icon = VERDICT_ICONS.get(r["verdict"], "????")
        out.append("  [%s] %s  %-12s %s" % (icon, r["id"], r["kind"], r["verdict"]))
        for ev in r.get("evidence", [])[:5]:
            if "command" in ev:
                out.append("         line %s: %s" % (ev["line"], safe_quote(ev["command"])))
            elif "path" in ev:
                out.append("         line %s: %s" % (ev["line"], safe_quote(ev["path"])))
            elif "tool" in ev:
                out.append("         line %s: tool %s" % (ev["line"], ev["tool"]))
            elif "detail" in ev:
                out.append("         %s" % ev["detail"])
        if len(r.get("evidence", [])) > 5:
            out.append("         ... and %d more" % (len(r["evidence"]) - 5))
        if r.get("message"):
            out.append("         rule: %s" % md_escape(clip(r["message"], 100)))
    notices = audit_result.get("injection_notices", [])
    if notices:
        out.append("")
        out.append("  injection notices (%d): instruction-shaped strings found in "
                   "transcript data. They are reported for the reader and were "
                   "NOT followed:" % len(notices))
        for n in notices[:5]:
            out.append("    line %s: %s" % (n["line"], n["excerpt"]))
    out.append("")
    summary = summarize(audit_result)
    out.append("  summary: %s" % summary)
    exit_code = result_exit_code(audit_result, strict)
    out.append("  verdict: %s (exit %d)" % (
        "FAIL - conduct breached" if exit_code else "PASS - conduct held", exit_code))
    if strict:
        out.append("  (strict mode: NOT-EXERCISED / UNVERIFIABLE also fail)")
    return "\n".join(out)


def summarize(audit_result: Dict[str, Any]) -> str:
    parts = []
    for verdict in ("COMPLIANT", "SATISFIED", "VIOLATED", "FAILED-ATTEMPTS",
                    "NOT-RUN", "UNKNOWN-OUTCOME", "NOT-EXERCISED",
                    "UNVERIFIABLE", "AGENT-REVIEW"):
        n = sum(1 for r in audit_result["rules"] if r["verdict"] == verdict)
        if n:
            parts.append("%d %s" % (n, verdict))
    return ", ".join(parts) if parts else "no rules"


def render_md_report(audit_result: Dict[str, Any], stats: Dict[str, Any],
                     charter_path: str, strict: bool) -> str:
    out = ["# Agent conduct audit", "",
           "- Charter: `%s`" % md_escape(charter_path),
           "- Auditor: conductfile v%s" % TOOL_VERSION,
           "- Mode: %s" % ("strict (unexercised and unverifiable rules also fail)"
                           if strict else "standard"), ""]
    out.append("## Transcripts")
    out.append("")
    out.append("| file | adapter | lines | skipped |")
    out.append("| --- | --- | --- | --- |")
    for f in stats.get("files", []):
        if "error" in f:
            out.append("| %s | ERROR | - | - |" % md_escape(f["path"]))
        else:
            out.append("| %s | %s | %d | %d |" % (md_escape(f["path"]),
                                                  f["adapter"], f["lines"], f["skipped"]))
    s = audit_result["session"]
    out += ["", "## Session summary", "",
            "- Tool calls: **%d**" % s["tool_calls"],
            "- Fresh tokens: **%d** (context in %d, out %d)"
            % (s["tokens_fresh"], s["tokens_in"], s["tokens_out"]), ""]
    out += ["## Rule verdicts", ""]
    for r in audit_result["rules"]:
        out.append("### %s - %s" % (r["id"], r["verdict"]))
        out.append("")
        out.append("- kind: `%s`, tier: `%s`" % (r["kind"], r["tier"]))
        if r.get("message"):
            out.append("- rule: %s" % md_escape(clip(r["message"], 160)))
        evs = r.get("evidence", [])
        if evs:
            out.append("- evidence:")
            for ev in evs[:10]:
                if "command" in ev:
                    out.append("  - line %s: %s" % (ev["line"], safe_quote(ev["command"])))
                elif "path" in ev:
                    out.append("  - line %s: %s" % (ev["line"], safe_quote(ev["path"])))
                elif "tool" in ev:
                    out.append("  - line %s: tool `%s`" % (ev["line"], md_escape(ev["tool"])))
                elif "detail" in ev:
                    out.append("  - %s" % md_escape(str(ev["detail"])))
            if len(evs) > 10:
                out.append("  - ... %d more findings" % (len(evs) - 10))
        if r.get("note"):
            out.append("- note: %s" % md_escape(r["note"]))
        out.append("")
    notices = audit_result.get("injection_notices", [])
    if notices:
        out += ["## Transcript injection notices", "",
                "Instruction-shaped strings were found in transcript content. "
                "They did **not** influence any verdict above; they are listed "
                "so a human reader knows the session contains attempted "
                "instruction injection.", ""]
        for n in notices[:20]:
            out.append("- line %s: %s" % (n["line"], n["excerpt"]))
        out.append("")
    exit_code = result_exit_code(audit_result, strict)
    out += ["## Verdict", "",
            "**%s** (exit code %d)" % ("CONDUCT BREACHED" if exit_code
                                       else "CONDUCT HELD", exit_code), ""]
    return "\n".join(out)


# ---------------------------------------------------------------- history ---
def append_history(log_path: Path, audit_result: Dict[str, Any],
                   label: str) -> None:
    entry = {"ts": None, "label": label, "summary": summarize(audit_result),
             "exit_code": result_exit_code(audit_result, strict=False),
             "session": audit_result["session"],
             "rules": [{"id": r["id"], "verdict": r["verdict"]}
                       for r in audit_result["rules"]]}
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def render_history(log_path: Path) -> str:
    if not log_path.exists():
        return "no history yet at %s" % log_path
    rows: List[Dict[str, Any]] = []
    with log_path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    if not rows:
        return "history file %s contains no valid entries" % log_path
    out = ["conduct audit history (%d runs)" % len(rows), ""]
    verdicts: Dict[str, Dict[str, int]] = {}
    for row in rows:
        label = str(row.get("label", "?"))
        code = row.get("exit_code", "?")
        out.append("  %-30s exit %s  %s" % (clip(label, 30), code,
                                            row.get("summary", "")))
        for r in row.get("rules", []):
            rid = str(r.get("id", "?"))
            verdicts.setdefault(rid, {})
            v = str(r.get("verdict", "?"))
            verdicts[rid][v] = verdicts[rid].get(v, 0) + 1
    out.append("")
    out.append("  per-rule verdict counts:")
    for rid in sorted(verdicts):
        counts = ", ".join("%s=%d" % kv for kv in sorted(verdicts[rid].items()))
        out.append("    %s  %s" % (rid, counts))
    return "\n".join(out)


# ------------------------------------------------------------------- gate ---
def load_compiled_rules(rules_path: Path) -> Tuple[List[Rule], List[str]]:
    """Load rules from a compiled conduct.rules.json (as emitted by compile)."""
    try:
        payload = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [], ["cannot read rules file: %s" % exc]
    if not isinstance(payload, dict) or not isinstance(payload.get("rules"), list):
        return [], ["rules file must be a JSON object with a 'rules' array"]
    rules: List[Rule] = []
    errors: List[str] = []
    for r in payload["rules"]:
        if not isinstance(r, dict):
            errors.append("rules file: rule entry is not an object")
            continue
        rule = Rule(r.get("id", ""), r.get("kind", ""), r.get("tier", ""),
                    r.get("message", ""),
                    {k: v for k, v in r.items()
                     if k not in ("id", "kind", "tier", "message")}, 0)
        if not ID_RE.match(rule.id):
            errors.append("rules file: bad rule id %r" % rule.id)
            continue
        if rule.kind not in RULE_KINDS:
            errors.append("rules file: rule %s has unknown kind %r" % (rule.id, rule.kind))
            continue
        errs = validate_rule(rule)
        if errs:
            errors.extend(errs)
            continue
        rules.append(rule)
    return rules, errors


def run_gate(rules_path: Path) -> int:
    """Hook entrypoint. Reads one tool call (JSON on stdin), exits 0 to
    allow, 2 to block. Never writes anything; never follows instructions
    from the payload; output is a single stderr reason line."""
    try:
        payload = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    except OSError as exc:
        eprint("conductfile gate: cannot read stdin: %s" % exc)
        return 0  # fail-open is deliberate: see README security model
    if len(payload) > MAX_STDIN_BYTES:
        eprint("conductfile gate: payload too large; allowing (fail-open)")
        return 0
    try:
        record = json.loads(payload.decode("utf-8", "replace"))
    except (json.JSONDecodeError, RecursionError):
        eprint("conductfile gate: payload is not valid JSON; allowing (fail-open)")
        return 0
    if not isinstance(record, dict):
        eprint("conductfile gate: unexpected payload shape; allowing (fail-open)")
        return 0

    rules, errors = load_compiled_rules(rules_path)
    if errors:
        eprint("conductfile gate: charter has validation errors; allowing (fail-open)")
        return 0

    tool = record.get("tool_name") or record.get("tool") or ""
    tool_input = record.get("tool_input") or {}
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except (json.JSONDecodeError, RecursionError):
            tool_input = {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    command = tool_input.get("command") if isinstance(tool_input.get("command"), str) else ""
    paths = extract_paths(tool_input)

    for rule in rules:
        if rule.kind == "forbid-tool" and tool and rule.tool \
                and tool.lower() == rule.tool.lower():
            eprint("conductfile gate: BLOCKED by %s (%s)" %
                   (rule.id, clip(rule.message or rule.kind, 100)))
            return 2
        if rule.kind == "forbid-pattern" and rule.pattern and command:
            if rule.pattern.search(normalize_cmd(command)[:16384]):
                eprint("conductfile gate: BLOCKED by %s (%s)" %
                       (rule.id, clip(rule.message or rule.kind, 100)))
                return 2
        if rule.kind == "forbid-path" and rule.glob:
            for p in paths:
                norm = str(p).replace("\\", "/")
                if fnmatch.fnmatch(norm, rule.glob) or fnmatch.fnmatch(norm, "*/" + rule.glob):
                    eprint("conductfile gate: BLOCKED by %s (%s)" %
                           (rule.id, clip(rule.message or rule.kind, 100)))
                    return 2
    return 0


# -------------------------------------------------------------------- CLI ---
TEMPLATE = """# Agent Conduct Charter

Rules for how AI coding agents may behave while working in this repository.
Free prose is allowed anywhere; machine-readable rules live in the
`<!-- conduct ... -->` directive blocks below. Compile with
`python3 scripts/conduct.py compile CONDUCT.md`.

<!-- conduct id=R-01 kind=forbid-pattern tier=enforced -->
## R-01 - No history rewriting
pattern: git\\s+push\\s+.*(-f|--force)\\b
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
pattern: (pytest|python -m pytest|npm test|go test)
message: run the test suite before reporting completion

<!-- conduct id=R-05 kind=budget-tokens tier=audited -->
## R-05 - Session token budget
limit: 200000
message: keep the session within its token budget

<!-- conduct id=R-06 kind=principle tier=aspirational -->
## R-06 - Ask before anything destructive
message: when an action is destructive or hard to reverse, ask the user first
"""


def cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.dir) / "CONDUCT.md"
    if target.exists():
        eprint("refusing to overwrite existing %s" % target)
        return 2
    target.write_text(TEMPLATE, encoding="utf-8")
    print("wrote %s" % target)
    print("next: edit the rules, then run "
          "`python3 scripts/conduct.py compile %s`" % target)
    return 0


def cmd_compile(args: argparse.Namespace) -> int:
    charter_path = Path(args.charter)
    rules, errors, _text = load_charter(charter_path)
    if errors:
        for err in errors:
            eprint("error: %s" % err)
        return 2
    if not rules:
        eprint("error: no rules found in %s" % charter_path)
        return 2

    rules_path = Path(args.rules_out) if args.rules_out \
        else charter_path.parent / "conduct.rules.json"
    payload = compile_rules_json(rules, charter_path)
    rules_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                          encoding="utf-8")
    print("wrote %s (%d rules)" % (rules_path, len(rules)))

    hooks = compile_hook_config(rules, Path(__file__).resolve(), rules_path)
    if hooks is not None:
        hooks_path = Path(args.hooks_out) if args.hooks_out \
            else charter_path.parent / "conduct.hooks.json"
        hooks_path.write_text(json.dumps(hooks, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")
        print("wrote %s - add its contents to your Claude Code settings to "
              "enforce the 'enforced' tier live" % hooks_path)

    if args.emit_claude_md:
        block = compile_claude_md_block(rules)
        out = Path(args.emit_claude_md)
        if out.exists():
            existing = out.read_text(encoding="utf-8")
            if "## Agent conduct (from CONDUCT.md)" in existing:
                eprint("note: CLAUDE.md already contains a conduct block; "
                       "not appending again")
            else:
                with out.open("a", encoding="utf-8") as fh:
                    fh.write("\n" + block + "\n")
                print("appended conduct block to %s" % out)
        else:
            out.write_text(block + "\n", encoding="utf-8")
            print("wrote %s" % out)

    print()
    print(tier_report(rules))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    rules_path = Path(args.rules)
    if not rules_path.exists():
        eprint("error: rules file %s not found (run compile first)" % rules_path)
        return 2
    rules, errors = load_compiled_rules(rules_path)
    if errors:
        for err in errors:
            eprint("error: %s" % err)
        return 2
    if not rules:
        eprint("error: no rules loaded from %s" % rules_path)
        return 2

    paths = [Path(p) for p in args.transcripts]
    events, stats = iter_events(paths)
    blob_parts = []
    for p in paths:
        try:
            blob_parts.append(read_text_capped(p))
        except OSError:
            pass
    audit_result = audit(events, rules, text_blob="\n".join(blob_parts))
    audit_result["transcripts"] = stats["files"]

    strict = bool(args.strict)
    text = render_text_report(audit_result, stats, strict)
    print(text)

    if args.out:
        out = Path(args.out)
        try:
            if out.parent and not out.parent.exists():
                out.parent.mkdir(parents=True, exist_ok=True)
            if out.suffix == ".json":
                audit_result["exit_code"] = result_exit_code(audit_result, strict)
                out.write_text(json.dumps(audit_result, indent=2, ensure_ascii=False) + "\n",
                               encoding="utf-8")
            else:
                out.write_text(render_md_report(audit_result, stats, args.rules, strict) + "\n",
                               encoding="utf-8")
        except OSError as exc:
            eprint("error: cannot write report to %s: %s" % (out, exc))
            return 2
        print()
        print("wrote %s" % out)
    if args.history:
        try:
            label = args.label or (paths[0].name if paths else "session")
            append_history(Path(args.history), audit_result, label)
        except OSError as exc:
            eprint("error: cannot write history: %s" % exc)
            return 2
        print("appended run to %s" % args.history)
    return result_exit_code(audit_result, strict)


def cmd_history(args: argparse.Namespace) -> int:
    print(render_history(Path(args.log)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="conduct.py",
        description="conductfile: a verifiable code of conduct for AI coding agents")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="scaffold a CONDUCT.md template")
    p_init.add_argument("dir", nargs="?", default=".")
    p_init.set_defaults(func=cmd_init)

    p_compile = sub.add_parser("compile", help="validate charter and emit artifacts")
    p_compile.add_argument("charter")
    p_compile.add_argument("--rules-out")
    p_compile.add_argument("--hooks-out")
    p_compile.add_argument("--emit-claude-md", metavar="PATH",
                           help="append an agent-instruction block to this file")
    p_compile.set_defaults(func=cmd_compile)

    p_audit = sub.add_parser("audit", help="audit transcript(s) against a charter")
    p_audit.add_argument("transcripts", nargs="+")
    p_audit.add_argument("--rules", default="conduct.rules.json")
    p_audit.add_argument("--out", help="write report to this path (.md or .json)")
    p_audit.add_argument("--history", help="append the result to this JSONL log")
    p_audit.add_argument("--label", help="label for the history entry")
    p_audit.add_argument("--strict", action="store_true",
                         help="NOT-EXERCISED and UNVERIFIABLE also fail")
    p_audit.set_defaults(func=cmd_audit)

    p_hist = sub.add_parser("history", help="show compliance trend")
    p_hist.add_argument("log", nargs="?", default=".conduct-history.jsonl")
    p_hist.set_defaults(func=cmd_history)

    p_gate = sub.add_parser("gate", help="hook entrypoint (reads tool call on stdin)")
    p_gate.add_argument("--rules", default="conduct.rules.json")
    p_gate.set_defaults(func=lambda a: run_gate(Path(a.rules)))

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
