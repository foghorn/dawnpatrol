# MCP server: the agentic-workflow surface

Every other component in this directory serves one closed loop: collect, reduce, judge,
report, deliver, once a day. That loop produces a good morning briefing and nothing
more - it has no notion of "investigate further," because a scheduled batch job doesn't
take follow-up questions.

`dawnpatrol/mcpserver/` is the answer: an MCP (Model Context Protocol) server, reachable
over streamable HTTP, that lets a *second* AI agent - your own Claude session, an
incident-response bot, a SIEM's enrichment step, anything that speaks MCP - read
everything the pipeline has produced and trigger a fresh, targeted look, on demand. The
daily email tells you something looks strange; this is how an agent goes and actually
looks, without you needing to SSH in, without re-deriving context the harness already
has, and without waiting for tomorrow's scheduled run.

That's the shape of an *agentic security workflow* for a home or small-office network:
a standing analyst that reports on its own schedule, plus a door that lets another
agent - human-directed or autonomous - dig deeper the moment something's worth digging
into.

## Why it's safe to expose

**It is one door onto existing rooms, not a new room.** Every tool below is a thin
wrapper over something the scheduled pipeline already does - the same read-only SQL
validator the in-run investigation agent uses, the same `Runner.run()` a terminal
`dawnpatrol run` would call, the same files the `file` output already writes. Auditing
this surface means auditing whether the wrapping is thin, not auditing a second
implementation of read access.

**Off by default, authenticated always.** `DAWNPATROL_MCP_ENABLED` must be set
explicitly - with the web console, which is only a client of it, this is the one thing
in the design that listens on a network interface. Every request needs `Authorization: Bearer <token>`, checked with a
constant-time comparison so response timing can't leak the token, in a small ASGI
middleware wrapped *around* the MCP app rather than built into it - a choice that keeps
the auth guarantee independent of how a future MCP SDK version changes its own
authentication internals.

**A shared lock, not a convention.** `trigger_analysis`, `start_analysis` and the
scheduled cron job all go through the same lock. Two runs writing to the event store at once isn't a
scenario worth supporting; a trigger that arrives mid-cron gets a clean `"a run is
already in progress"` response.

## The tools

| Tool | Signature | What it does |
|---|---|---|
| `list_reports` | `(limit=10)` | Recent runs: id, status, start and finish times, findings (count and `findings_by_severity`), cost, window, and each pipeline stage's duration (`stages`). |
| `get_latest_report` | `(format="text")` | The most recently delivered report. `format`: `text` \| `json` \| `markdown`. If the deployment didn't write that format (see `DAWNPATROL_OUTPUT_FILE_FORMATS`), returns one it did, with a `note` saying so. |
| `get_report` | `(run_id, format="text")` | A specific past report by id (from `list_reports`), or `latest` for the newest. An unknown id returns the five most recent ids. |
| `get_events` | `(kind="any", src_ip="", dst_ip="", client_ip="", domain="", action="", dst_port=0, user="", limit=20, run_id="")` | Raw events from the latest run (or `run_id`, while raw retention keeps its events), newest first, with no SQL. Every filter is an optional exact match; canary events are left out. |
| `describe_event_schema` | `()` | The current run id, the real column names, and example queries. Call this before `query_events`. |
| `query_events` | `(sql, limit=200)` | One read-only `SELECT` over events/metrics/signals/entities, for counting and grouping. Queries against `events` must filter by the latest run's `run_id`. |
| `get_metric_history` | `(key, days=30)` | A metric's time series, for trend questions. |
| `get_network_profile` | `()` | The zones/hosts/policy/quirks documentation - the same text the analysis agent sees. |
| `list_source_plugins` | `()` | Which sources are enabled - the valid `sources` values for the next tool. |
| `get_device_directory` | `(ip="")` | Every network device known from the most recently completed run - hostname, hardware, OS, status, uptime, location, and which source(s) reported it - or full detail for one IP. |
| `trigger_analysis` | `(sources=None, window_hours=None)` | Collect fresh data and run a full analysis now, **without emailing the result**. Real API spend, real time (a couple of minutes). |
| `start_analysis` | `(sources=None, window_hours=None, send_email=False, requested_by="mcp")` | Start the same run in the background and return its `run_id` at once. Emails only when `send_email` is true. Busy if a run is already going. |
| `get_run_progress` | `()` | The current or last run's state, stages with durations, model/tool call counts and recent log lines (from `<data_dir>/run-progress.json`). |
| `get_finding` | `(run_id, finding_id)` | One finding from the JSON report with its backing signals and their evidence. |
| `reanalyze_run` | `(run_id, send_email=False, requested_by="mcp")` | Run the analysis again for a stored run (e.g. one whose analysis failed), in the background, from that run's stored events, signals and statistics. Replaces its report and keeps the first version. Busy if a run is already going. |
| `read_notebook`¹ | `(limit=500)` | Every note submitted so far, oldest first. |
| `add_notebook_entry`¹ | `(text, author="")` | Submit a note that future runs will see alongside `profile.yml`. |
| `delete_notebook_entry`¹ | `(entry_id)` | Permanently remove a note that's no longer relevant, by id (from `read_notebook`). |

¹ Only registered when `DAWNPATROL_MCP_NOTEBOOK_ENABLED=true` - a separate opt-in from
`DAWNPATROL_MCP_ENABLED`, covered below.

`get_device_directory` is deliberately the *only* device-related MCP tool, and it is not
LibreNMS-specific - the MCP surface exposes core functionality, not one bespoke tool per
plugin. It is generated by merging whatever every enabled source contributed to the
cross-source device directory (`dawnpatrol/devices.py`), keyed by IP address, and there
is no separate persistence for it: `Report.devices` is just another field on the same
report `file_report.py` already writes to `latest.json` every run, so this tool reads
that file exactly like `get_latest_report` does. The *internal* stage-7 investigation
agent gets the identically-named `get_device_directory` tool too (`agent/tools.py`), but
that one reads the live, in-progress run's directory - this one reads the most recently
*completed* run's. See `docs/ARCHITECTURE.md` §6.4 and `docs/components/sources.md`.

**Written for weak models as well as strong ones.** Every tool and every parameter
carries a description, fixed choices are enums (`format`, `kind`), and optional filters
use flat defaults (`""`, `0`, `"any"`) rather than nullable types, which small models
often get wrong. A test fails if any tool or parameter is left undescribed. Errors
are written to be copied from: when `query_events` rejects a query, the response
includes the current run id and a working example query; when a query fails on a
column name, it includes every readable table's real columns. `get_events` exists so
a model that only wants to look at events never has to write SQL at all.

`trigger_analysis` and `start_analysis` are the tools with a side effect, and it's worth
being precise about what "without emailing" means mechanically: they call
`Runner.run(skip_outputs=frozenset({"smtp"}))`, which drops the `smtp` output from the
delivery list before stage 10 runs at all. File output still happens, so the result is
retrievable afterward through `get_report` - a real report exists, it just never leaves
the box as an email. `start_analysis(send_email=True)` is the one way to send it: the
normal report, to the configured recipients, exactly like a scheduled run.

The two differ in waiting. `trigger_analysis` holds the call open until the run ends,
which suits an agent that wants the result in one step but can take many minutes on a
local model. `start_analysis` takes the lock, starts the run in a background thread and
returns its `run_id` at once; `get_run_progress` then reports its stages, model and
tool calls, and recent log lines, read from `<data_dir>/run-progress.json`. Every run
writes that file, whatever started it (see `dawnpatrol/progress.py`).

## A real example of the guardrails holding up

During development, calling `trigger_analysis(sources=["pihole_dns"])` - deliberately
excluding the firewall source - produced a report with **status RED** and an executive
summary calling out the missing firewall telemetry as a monitoring gap, because the
`persistent_prober` canary came back `NOT DETECTED` (there was no firewall analyzer
running to detect it). That's not a bug in the ad hoc trigger path; it's the canary
system (`docs/components/canaries.md`) doing exactly its job even under a partial,
externally-triggered run - which is the kind of thing you want verified with a real
call, not just asserted in a design doc.

## The agent notebook: a second, narrower door

Every tool above is read-only except `trigger_analysis` and `start_analysis`, and they
only *run* something - it doesn't change what future runs think. `add_notebook_entry` is
different in kind: it writes free-text context that gets read back into every future
run's prompt, alongside `profile.yml`, until it ages out. That's a genuinely different
trust boundary - not "can this agent see my data or spend my API budget," but "can this
agent shape what the analyst believes about my network going forward" - which is why it
needs its own opt-in (`DAWNPATROL_MCP_NOTEBOOK_ENABLED`) rather than turning on
automatically with the rest of the MCP surface.

**What it's for.** `profile.yml` is deliberately stable, hand-edited, version-controlled
context: zones, hosts, policy. The notebook is for context that changes faster than
that file should - "a new smart plug went on the IoT segment this morning, expect new
egress to `*.tuya.com` for a while," "the DMZ Windows box is getting a firmware update
this week, ignore a reboot," "yesterday's finding about client X was confirmed benign,
here's why." An agent investigating something over `trigger_analysis` can leave a note
for tomorrow's scheduled run to pick up, instead of that context living only in a chat
transcript that the next run never sees.

**Two callers, one table.** This MCP `add_notebook_entry` is for a human or an external
agent writing in. The investigate stage's own `ToolBox` (`agent/tools.py`) exposes a
second, separate `add_notebook_entry` tool that lets a run write to the same `notebook`
table itself, mid-analysis - "I confirmed this device's identity, save it for next time"
- without a human relaying it through MCP first. Both tools write the same table, share
`DAWNPATROL_MCP_NOTEBOOK_ENABLED` as their single on/off switch, and are bounded by the
same two caps below. The system prompt tells the run-time agent explicitly that most runs
should write nothing, and gives it the live injection limit so it can judge whether an
entry is worth the cost of possibly evicting the oldest one.

**How it reaches the model.** `agent/harness.py` appends the notebook block to
`system_context` immediately after `profile.as_context()`, in the same cached
system-prompt segment - literally "alongside the core documentation," never replacing
it. The instruction injected alongside the notes is explicit that `profile.yml` is the
authority if the two ever disagree.

**Bounded on the read side, unbounded on the write side.** Every note ever submitted
stays readable in full through `read_notebook` - "read all the notes submitted so far"
is taken literally. But only the most recent `DAWNPATROL_MCP_NOTEBOOK_MAX_INJECTED`
(default 50) are actually injected into a run's context, and any single note over
`DAWNPATROL_MCP_NOTEBOOK_MAX_ENTRY_CHARS` (default 4000) is rejected outright rather than
silently truncated. Without both caps, an unbounded, ever-growing notebook would
otherwise quietly inflate every future run's token cost forever.

**Notes are retractable, not append-only forever.** `delete_notebook_entry` removes one
permanently by id - unlike suppressions, there's no expiry or soft-archive here, because
a note is context, not a tuning rule with its own audit trail. Delete one when it's
stale (the temporary device is gone, the situation it described has resolved) or simply
wrong. Deletion is immediate and takes effect on the very next run - there's no need to
wait for it to age out of `notebook_max_injected`.

**What it cannot do.** A note can bias interpretation and supply context - it cannot
manufacture a finding. `adjudicate.py`'s structural rule still applies uniformly: every
`Finding` must cite a real analyzer `Signal.id` or a real event of the run, and a note is
neither. The worst a
malicious or mistaken note can do is bias the model's *narrative* about real signals; it
cannot make the model report something the deterministic layer never observed.

**The real security implication of enabling it.** With the notebook off, a leaked bearer
token lets someone read your reports and spend your API budget. With it on, a leaked
token also lets someone durably shape what your analyst believes about your network
going forward, run after run, until you notice and remove or override the note. Treat
`DAWNPATROL_MCP_NOTEBOOK_ENABLED` as a materially bigger blast radius than the rest of
the MCP surface, not the same one - which is exactly why it isn't bundled into
`DAWNPATROL_MCP_ENABLED`.

## Deployment

```bash
DAWNPATROL_MCP_ENABLED=true
DAWNPATROL_MCP_HOST=0.0.0.0        # bind inside the container
DAWNPATROL_MCP_PORT=5030
DAWNPATROL_MCP_PATH=/mcp
DAWNPATROL_MCP_TOKEN=              # set it, or leave blank and read the startup log once

# Optional, and off even when the above is on - see "a second, narrower door" above.
DAWNPATROL_MCP_NOTEBOOK_ENABLED=false
DAWNPATROL_MCP_NOTEBOOK_MAX_INJECTED=50
DAWNPATROL_MCP_NOTEBOOK_MAX_ENTRY_CHARS=4000
```

Publish the port bound to a specific host address you control - not a public one -
and treat the token exactly like any other credential in `.env`. If left unset, a
token is generated fresh at process start and logged exactly once:

```
DAWNPATROL_MCP_TOKEN is not set; generated a bearer token for this process only,
shown once: <token> -- set DAWNPATROL_MCP_TOKEN to keep a stable token across restarts.
```

Point any MCP client at `http://<host>:<port><path>` with that bearer token. The web
console (`DAWNPATROL_WEB_ENABLED=true`, [docs/web-console.md](../web-console.md)) is one
such client: built into `serve`, it shares the server's token in-process, so even a
generated token works for it. The
official `mcp` Python SDK's `streamable_http_client` (used in this project's own
integration tests) or Claude Code's own MCP connector both work unmodified against it.

## Build your own tool

Every tool is a thin function registered in `mcpserver/server.py`'s `build_server()`,
backed by a method on `mcpserver.tools.ToolContext`:

```python
# tools.py
def list_suppressions(self) -> dict:
    return {"suppressions": self.store.active_suppressions()}

# server.py, inside build_server()
@mcp.tool()
def list_suppressions() -> dict:
    """List active suppressions - tuned-out false positives, with their expiry."""
    return ctx.list_suppressions()
```

The pattern to keep: **the tool method should be a thin wrapper over something that
already exists** - a `Store` method, a `Runner` call, a validated query - not new logic
written for MCP specifically. If what you want to expose doesn't have a non-MCP
equivalent yet (a CLI command, an internal method), build that first; the MCP tool
should be the second interface onto it, not the first. Describe every parameter with
`Annotated[..., Field(description=...)]`: `test_every_tool_and_parameter_is_described`
checks it.

### Wire it up and test it

```bash
DAWNPATROL_MCP_ENABLED=true dawnpatrol serve
```

`tests/test_mcpserver.py` is fully offline: tool logic is called directly against a
real temp-directory `Store` (no HTTP), and the bearer-auth middleware is exercised
against a raw ASGI scope (no real socket). For a genuine end-to-end check against the
real wire protocol, use the `mcp` client SDK directly:

```python
import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

auth_client = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
async with streamable_http_client(url, http_client=auth_client) as (read, write):
    async with ClientSession(read, write) as session:
        await session.initialize()
        result = await session.call_tool("list_reports", {"limit": 3})
```

That's the exact pattern used to validate this server against a real production
deployment before it was trusted with a real network.

## The web console

`dawnpatrol/web/` is a browser front end built entirely on these tools: it
holds an MCP client, not a database connection. See
[`docs/web-console.md`](../web-console.md).
