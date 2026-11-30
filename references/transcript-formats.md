# Transcript formats and limits

The auditor auto-detects the format of each transcript file, per file,
so a single audit can mix formats.

## Claude Code session JSONL (native)

Path on disk: `~/.claude/projects/<munged-cwd>/<session-uuid>.jsonl`.
The adapter reads each line as one JSON record and extracts:

- `message.content[]` blocks of type `tool_use` - the tool name, its
  `id`, the `input.command` string, and path fields
  (`file_path`, `path`, `notebook_path`)
- `message.content[]` blocks of type `tool_result` - `tool_use_id`
  and `is_error`
- `message.usage` (or top-level `usage`) - `input_tokens`,
  `output_tokens`, `cache_creation_input_tokens`,
  `cache_read_input_tokens`

Tool calls and results are paired by `tool_use_id` when present, with
an in-order fallback for id-less records. Prose text blocks are
deliberately not interpreted: they are untrusted data.

## Unified JSONL (portable)

One JSON object per line with an `event` discriminator - designed for
other harnesses (Codex, Gemini CLI, custom agents) to export into:

```json
{"event": "tool_use", "id": "u1", "tool": "Bash", "command": "pytest -q",
 "file_path": "optional/path.py"}
{"event": "tool_result", "tool_use_id": "u1", "ok": true}
{"event": "usage", "usage": {"input_tokens": 500, "output_tokens": 50,
 "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}}
```

All fields are optional except `event`; the adapter tolerates extra
keys, wrong types, and missing ids (it simply produces less evidence).

Unified records may be mixed into Claude Code files; each line is
tried against both adapters.

## Plain text (fallback)

Lines that look like shell prompts (`$ cmd`, `# cmd`, `> cmd`,
`❯ cmd`) become Bash tool calls. No usage or result data exists in
this mode, so budgets report `UNVERIFIABLE` and `require-run` rules
report `UNKNOWN-OUTCOME`. Good for quick console-log audits only.

## Detection

The first parsable JSON lines decide: records with a `message` object
or a `type` of `user`/`assistant`/`system`/`summary` select the
Claude Code adapter; records with an `event` key select unified;
anything else falls back to text.

## Limits (all enforced, all tested)

| limit | value | behavior when hit |
| --- | --- | --- |
| transcript file size | 64 MB | file rejected with an error row in the report |
| single line length | 2 MB | line skipped, counted in `skipped` |
| total events per audit | 200,000 | audit aborts with exit 2 |
| hook stdin payload | 256 KB | gate allows (fail-open) with a stderr notice |
| JSON nesting depth | 200 (advisory; parser recursion is also caught) | record skipped |
| evidence quote length | 120 chars | clipped with a marker |

Malformed JSON lines never abort an audit; they are skipped and
counted, because a governance tool must survive messy evidence.

## Privacy

The auditor reads transcripts locally and writes only the report
paths you choose. Evidence quotes in reports are truncated, escaped,
and secret-masked (API keys, tokens, credentialed URLs, private key
headers). Raw transcript content is never copied wholesale into
reports.
