# Operations and diagnostics

## Doctor

Run doctor after PyGhidra-MCP is listening and a function is selected:

```bash
.venv/bin/oghidra-doctor --config config.yaml
```

`--timeout` defaults to 10 seconds and applies independently to each requested
model and MCP connectivity check. Doctor validates the config,
credential-variable presence, compiled predictor path, MCP initialization,
required tools, and GUI selection. It calls only `get_gui_context`; it never
decompiles a function or invokes `rename_function`.

Pass `--check-model` to make a small, uncached inference request through the
configured DSPy/LiteLLM provider. The request can incur a provider charge. A
successful provider response is sufficient; doctor does not require a
particular response body.

Model failures include a sanitized provider error and a troubleshooting hint.
For certificate verification failures, OGhidra reports that Python is using the
operating-system trust store through `truststore`; check the endpoint hostname,
system clock, proxy or private CA installation, and operating-system trust
configuration. Keep `ssl_verify: true`.

Doctor returns exit status 0 when no checks fail, 1 when a check fails, and 2
for invalid command arguments. Without `--check-model`, a warning that model
connectivity was not tested is expected.
An unavailable configured Obsidian server is reported as a warning; Ghidra
checks continue and renames remain available without vault notes.

## First-run failures

| Observation | Meaning and next action |
| --- | --- |
| `Uvicorn running on http://127.0.0.1:8001` | PyGhidra-MCP is ready. Keep that terminal running. |
| `GET / HTTP/1.1` returns `404` | Expected: the MCP endpoint is `/mcp`, not `/`. |
| `Module.manifest` warnings or a Ghidra MCP server on port 8080 | An obsolete Ghidra extension is installed. Disable it through Ghidra's extension manager. |
| `ProgramManagerPlugin` restore fails with `Unknown protocol: ghidra` | The JVM did not register Ghidra's URL handler before reopening saved programs. Launch through `scripts/run-ghidra.sh`, which supplies the required JVM option. |
| Opening a program appears to do nothing | Expected: both servers wait for the host to invoke a tool. Run doctor, check `/mcp`, then request the workflow. |
| The project is open but no function is found | Open a program in CodeBrowser and place the cursor inside a function. |
| No new `logs/oghidra-*.jsonl` appears | The host did not launch OGhidra. Check its absolute registration path and restart the host session. |
| `server.stopped`, `server.exited`, or `MCP resources released` appears | The host connection or Ghidra process ended. Relaunch it and start a new host session. |

## Diagnostics and crash logs

Configure diagnostics with top-level keys in the same `config.yaml` passed to
`oghidra-workflows --config`. Do not put them under `lm` or `mcp_servers`.
There is no separate crash-log setting: OGhidra records normal diagnostic
events and uncaught failures in the same destination.

```yaml
log_level: DEBUG
log_file: logs/oghidra-{pid}.jsonl
log_max_bytes: 5000000
log_backup_count: 3
```

| Setting | Meaning | Default |
| --- | --- | --- |
| `log_level` | Minimum severity: `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL` | `INFO` |
| `log_file` | JSON log path; use `{pid}` per process, or `null` for stderr only | `logs/oghidra-{pid}.jsonl` |
| `log_max_bytes` | Approximate active-file rotation size | `5000000` |
| `log_backup_count` | Rotated backups retained for each resolved file | `3` |

Relative paths are resolved from the directory containing `config.yaml`, not
the host's working directory. A process can have an active file plus backups
named `.1`, `.2`, and `.3`. Restart the MCP server after changing settings.

Even with `log_file: null`, human-readable logs go to stderr. A malformed or
unreadable configuration cannot apply its logging settings, so OGhidra tries to
write a fallback `logs/oghidra-PID.jsonl` beside the configuration when that
directory is writable.

Normal logging never writes to stdout because stdout carries the stdio MCP
protocol. At INFO, look for `server.starting`, `server.ready`,
`workflow.started`, `mcp.initialized`, `workflow.target_selected`, and
`workflow.completed`. At DEBUG, stage events identify connection, discovery,
decompilation, DSPy, rename, verification, and cleanup work.

To diagnose a workflow failure:

1. Find the `request_id` in the host's tool error.
2. Open the newest `logs/oghidra-*.jsonl` file beside `config.yaml`.
3. Find that request ID and inspect the first `stage.failed` or
   `dspy.*.failed` event.
4. If no new log exists, inspect the MCP host's stderr log; the process may not
   have started.

The startup event records interpreter and library versions, the working
directory, absolute config path, and log path. `server.exited` commonly means
the host closed stdin. A forced kill or failure in the separate PyGhidra-MCP
process cannot produce an OGhidra traceback.

Prompts, decompiled code, complete model responses, tool arguments/results,
subprocess arguments, and environment dictionaries are not deliberately
logged. Known credential values and common credential patterns are redacted.
Endpoint metadata excludes URL userinfo, queries, and fragments. Exceptions can
still contain upstream application data, so review logs before sharing them.

## Workflow behavior and safety

The workflow:

1. Captures the active program, cursor address, and function name.
2. Decompiles the selected function and gathers configured read-only evidence.
3. Produces a typed name, analysis, behavioral summary, and rationale.
4. Rechecks the live program, cursor, and old name before a requested write.
5. Calls `rename_function` once when `apply: true`.
6. Validates the receipt and reads GUI state back.

Statuses are `proposed`, `unchanged`, `renamed`, and `verification_failed`.
Pre-write errors are MCP tool errors. An uncertain write is never retried
automatically. Moving the cursor after a successful write can prevent read-back
verification; inspect Ghidra before retrying a `verification_failed` result.

The upstream tools do not provide an atomic compare-and-rename operation.
Pre-write checks detect observed selection changes but cannot prevent another
client from editing or replacing the program between calls. Calls within one
workflow process are serialized.

## Bulk function rename

`rename_all_functions(apply=false, limit=5, cursor=null)` processes one batch
of generic functions in the active Ghidra program. `limit` accepts 1–25. Only
internal, non-thunk functions with `FUN_`, `sub_`, `loc_`, `unk_`, or `j_` names
are eligible; user-defined names are preserved even if they have one of those
prefixes. The GUI cursor does not need to be inside a function.

The default call previews names without writing. Set `apply=true` to analyze
and rename each function in the batch. Copy `next_cursor` into the next call's
`cursor` to continue in address order. A cursor is tied to the active program;
switching programs requires starting again without a cursor. To apply after a
preview, start without that preview's cursor so the first batch is included.

Bulk prepares decompilations and existing-note context, completes all naming
analyses, then applies and verifies renames in address order. The first rename
therefore waits for batch analysis. Investigation depth, evidence tools,
compiled predictors, and confidence assessment use the same analysis behavior.

The tool description tells agents that discovery and model analysis may take
minutes and asks them to warn the user before calling. Clients supplying an MCP
progress token receive updates while the call runs: waiting for workflow access,
discovery, preparation, completed analyses, and each processed result, followed by
the batch status. Progress counts completed work units, including failures and
skipped analysis; it is not an elapsed-time estimate or a count of successful
renames. Notifications contain counts and status text, not code or model output.
Client support determines whether these updates appear in the UI or reach the
agent. Clients without progress support still receive the usual final result.
A slow model request can leave time between updates; no automatic retry is made.

### Background jobs and agent updates

For regular agent-visible updates, use `start_bulk_rename(request_key="batch-1",
apply=false, limit=5, cursor=null)`. It immediately returns a job ID. Call
`get_rename_job_status(job_id)` repeatedly, then `get_rename_job_result(job_id)`
once when execution ends. These are ordinary MCP tool responses and require no
progress token or notification support. The existing synchronous tools remain
available; background jobs are opt-in and bulk-only.

Status polls wait up to 15 seconds by default and return early on completion.
`wait_sec` accepts 0–20 seconds; use the default during normal monitoring to avoid
rapid polling. Responses contain the current phase, elapsed time, selected,
analyzed and processed counts, processed outcome counts, last progress timestamp,
and result availability. Selection is unknown until discovery completes. Counts
show completed work, including failures, rather than a percentage or ETA. During
a slow model call the phase and counts can stay unchanged while elapsed time grows.

Tool descriptions instruct the agent to explain meaningful changes and tell the
user when analysis is still running. Narration still depends on the agent; the
server cannot force a CLI to display messages. Polling does not make additional
model requests inside OGhidra. It adds small tool responses and host-agent turns;
fetching the full result only at completion keeps token overhead bounded.

Jobs move through `queued`, `running`, and optionally `cancelling`, then end as
`completed`, `timed_out`, `cancelled`, or `failed`. `completed` means execution
ended; inspect the final bulk status and individual outcomes for failures.
Timeout and cancellation can retain partial results. An interruption before the
active program is captured returns a terminal error without a fabricated result.

Use `cancel_rename_job(job_id)` to request cancellation immediately, then poll
until cleanup ends. Cancelling a status poll leaves the job running. Explicit job
cancellation stops further work and note writes, preserves captured analysis and
verified renames, and marks unverified issued writes uncertain. It cannot undo
accepted Ghidra or vault writes. Note persistence keeps the deadline behavior
described below; cancellation provides no extra opportunity to write status notes.

There is one active background job per server process, including while it waits
for the same workflow lock used by synchronous tools. Jobs belong to the MCP
session that started them; another session cannot read or cancel them. Reuse a
request key with identical arguments if a start response was lost. A retained key
with different arguments is rejected. Use a new key for a new intended batch;
applying a preview performs fresh analysis. Do not automatically resubmit work
after an uncertain write.

Records and their request keys expire 30 minutes after completion. At most 20
records are retained; starting another job can evict the oldest terminal record.
Active work is never evicted. Records are memory-only and disappear on server
restart, so a key cannot deduplicate work across restarts or after eviction.
Shutdown cancels and drains active jobs. No database, native MCP task support,
or sub-agent launching is involved.

### Analysis concurrency

Set `bulk_analysis_concurrency: 2` in the workflow configuration to overlap
model analysis requests, then restart the MCP server. This setting accepts
1–25 and defaults to 1; the cap matches the maximum batch size of 25 functions.
The server creates `min(bulk_analysis_concurrency, requested batch size)` workers.
With batch size 5 and concurrency 5, up to five functions are analyzed at once,
one per worker. With concurrency 2, two workers pick up remaining functions as
they finish. Fewer eligible functions can leave workers idle.
Each worker has an independent DSPy predictor; Ghidra calls, including
evidence-tool calls, remain serialized. Endpoint capacity
determines whether concurrency helps; a server that queues inference may show
little improvement or increased latency. More workers increase simultaneous
requests and inference-server memory demand, and may cause rate limits, timeouts,
or retries. Concurrency itself does not increase tokens per function, but retries
can increase token cost. Benchmark before increasing the setting.
Single-function rename is unaffected.

For a fair comparison, use equivalent five-function batches with the same model,
`max_iters`, evidence tools, and Obsidian settings. Compare five single calls
against bulk with concurrency 1, 2, 4, and 5, including connection setup. Record
total time, time to the first rename, and proposal quality, including ambiguous
functions. Applied renames change the inputs, so use restored copies of a test
program for repeated comparisons. Do not rerun uncertain writes automatically.

With `log_level: DEBUG`, `bulk.discovery`, `bulk.prepare`, `bulk.analysis`,
`bulk.application`, `bulk.rename_function`, `bulk.verify_rename`, and
`bulk.write_note` report durations under the request ID. Per-function analysis
events include the zero-based `target_index`; symbol-search events include page
offset and page size. Bulk discovery uses 1,000-symbol pages to reduce upstream
rescans, but still reads all matches before choosing the batch. A small batch
limit does not bound discovery work. Bulk also makes fresh symbol checks around
each write, whereas single rename verifies the selected GUI function.

Each item reports its address, old name, proposal, status, and any error detail.
`counts` summarizes the batch. Function-specific failures do not stop later
functions. A stale target is skipped before writing; an uncertain write is
marked `verification_failed` and is never retried automatically. If the active
program changes, the batch aborts before the next write. A subsequent run from
the beginning can revisit still-generic functions that failed earlier.

When Obsidian is configured and available, a verified rename creates a note or
updates the matching existing note while preserving human annotations. Applied
attempts also write a **Workflow Status** section for failed analysis, unchanged
names, stale targets, and uncertain renames. It records the latest attempt time,
request ID, analysis state, rename outcome, interrupted phase, and concise
redacted detail. A failed attempt preserves the previous analysis and all user
annotations. If no note exists, OGhidra creates an identity-bearing status note
without invented analysis or a confidence request. Status-only updates keep the
existing note path and names; only verified renames can move notes and set a new
current name. Successful attempts replace stale failure status. Previews and
unattempted functions never write notes.

Workflow Status is output-only for naming analysis. Single and bulk workflows
remove that section before applying the 2,000-character prior-note context limit,
while keeping analysis and human annotations. Complete notes remain available for
identity checks and persistence; existing notes need no migration.

The configured Obsidian `vault_read` and `search_simple` evidence tools follow the
same rule. Search evidence reads each candidate note, removes status, excludes
hits that match only status, and rebuilds excerpts from the remaining text. It
omits upstream snippets and scores because they may reflect status content.
These extra vault reads share the existing workflow deadline and cancellation;
they make no model requests. Supported responses are plain or JSON-encoded note
text, `content` envelopes, and JSON search lists or `result` list envelopes.
Unsupported responses fail instead of forwarding unfiltered fragments. Custom
evidence tools have their own response formats and are outside this guarantee.

Each item reports `note_status` as `not_attempted`, `written`,
`unavailable`, or `failed`, with `note_detail` for a skipped or failed note.
These fields do not change the Ghidra rename status or `counts`. If Obsidian
fails after a verified rename, inspect the vault before trying to write that
note again.
If another function already owns `{name}.md`, OGhidra gives the new note a
stable program-and-address suffix and still checks ownership before writing.
Previously failed notes are not created by later bulk runs once their functions
no longer have generic names.

## Workflow deadlines

`rename_timeout_sec` defaults to **300 seconds** and
`bulk_rename_timeout_sec` to **600 seconds**. Both accept finite positive numbers.
One monotonic deadline starts at tool entry and includes lock waits, MCP setup,
discovery, analysis, application, verification, and optional note operations.
For background jobs it starts at job acceptance and is not reset by polling.
Progress, retries, and completed functions never reset it. Model request timeout
and retry settings remain independent. Restart the MCP server to change these
settings; existing local configuration need not be edited to receive defaults.

On expiry OGhidra stops new work, cancels and drains analysis workers, releases
workflow access, and allows at most five seconds for connection cleanup. Cleanup
failure cannot hide an available result. Cancellation is cooperative: a blocked
event loop or a downstream operation that ignores cancellation can delay return.
User/client cancellation propagates separately from a server deadline.

A bulk expiry returns `aborted` with its budget, interrupted phase, request ID,
and captured per-function results. Completed but unapplied analyses remain
`proposed`; interrupted analysis is `failed` with an incomplete detail. A rename
issued without completed verification is `verification_failed`: inspect Ghidra
before retrying because an accepted downstream write cannot be undone by
cancellation. A verified rename stays `renamed` even if notes later time out.
Continuation cursors advance only through the contiguous processed prefix,
never past an unapplied proposal, and are suppressed for uncertain writes.
If the active program is not yet known, expiry is a tool error. Single-function
expiry returns an available proposal/result, or a tool error when none exists.

Notes are best effort within the remaining overall deadline. There is no reserved
note budget or extra note-writing grace period. No new note write starts after
expiry, so a timed-out function may have no status note or retain its earlier
status. An interrupted vault write can be uncertain; inspect `note_detail` and
the vault. A note is reported `written` only after a confirmed write, and vault
failure cannot invalidate a verified Ghidra rename.

For Codex CLI, set `tool_timeout_sec = 620` or greater in the OGhidra entry under
`[mcp_servers.<name>]` in the client TOML configuration. If you increase the server
bulk deadline, increase the client timeout to leave room for cleanup and delivery.
Client progress rendering still depends on the CLI; server deadlines provide a
bounded result even when progress is not displayed.
Background job start and status calls return separately from the long-running
workflow; the status wait is at most 20 seconds. The server's bulk deadline still
bounds the background work, regardless of the client's polling behavior.
