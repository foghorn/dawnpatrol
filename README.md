# DawnPatrol

<p align="center">
  <img src="docs/dawnpatrol_logo.svg" alt="DawnPatrol logo" width="200">
</p>

[dawnpatrolsoc.com](https://dawnpatrolsoc.com) ·
[Read the announcement post](https://blog.nickleghorn.com/2026/09/13/dawnpatrol-open-source-ai-agentic-soc-for-your-home-or-office/)

**An AI SOC analyst for your home or office network — one that reads every log,
every morning, and never gets bored, never gets tired, and never stops
learning the network it watches.**

A security operations center works because someone reviews the logs every day,
correlates what they see across sources, and knows the network well enough to
tell "routine" from "worth a second look." Most home networks and plenty of
small offices have the telemetry (a firewall, a DNS resolver) and none of the
analyst. DawnPatrol is that analyst: a scheduled network threat-hunting
pipeline in a single container. Deterministic code collects, verifies, and
reduces your telemetry; an AI agent spends its judgment on what actually
matters. One report per run, to files, email, or a webhook — waiting in your
inbox before you've had coffee, and a second, on-demand interface (below) for
when something in that report deserves a closer look.

---

## Why this exists

The obvious way to point an LLM at your logs is to paste them into a chat
window and ask "anything weird here?" That works until your firewall produces
75,000 lines and your DNS resolver produces 140,000 queries in a day — at
which point you're either truncating the evidence, paying to re-derive the
same `Counter(ports).most_common(15)` every single morning, or both. And a
model that has to re-parse epoch-vs-string timestamp quirks and pagination
edge cases from scratch each run has fewer tokens and less attention left for
the part it's actually good at: deciding what's worth your time.

DawnPatrol draws a hard boundary instead:

> **Sources fetch, analyzers count, the agent decides.**

Pagination, integrity checks, statistics, report formatting, and severity
guardrails are all plain code — testable, free to run, and identical every
day. A run's ~300,000 raw events get reduced to a few dozen metrics and
signals before the model ever sees them. The AI is spent entirely on
correlation and judgment: is this three-source cluster hammering port 8443 for
24 hours actually interesting, or is it just Tuesday? Is that DNS client with
an 80% block rate compromised, or is it just a smart TV with a lot of ad
trackers?

That reduction layer is also what makes DawnPatrol a good foundation for
**agentic security workflows**, not just a report generator. A scheduled run is
one agent working alone on a fixed cadence; an external agent connected over
MCP (below) can query the exact same reduced evidence, ask its own follow-up
questions in real SQL, and kick off a fresh, targeted investigation the moment
something looks worth a second opinion — the same judgment loop, available on
demand instead of only at 6 a.m.

In production against a real home network — LibreNMS firewall syslog
(auto-discovered across every managed device, ~190,000 syslog records) plus
Pi-hole DNS (~150,000-160,000 queries) per 24-hour window — a full run
(collection through a live Claude Opus 5 investigation, adjudication, and
delivery) completes in under five minutes and costs **$0.80-$1.80**,
depending on effort level and how much the model needs to investigate.
That's not a projection; that's what it actually costs to run this every day.

---

## Quick start

```bash
cp .env.example .env                      # fill in hosts and credentials
cp config/profile.example.yml config/profile.yml   # describe your network

# The container writes reports as a non-root user; a fresh bind mount needs
# to allow that before the first run (see Permissions, below).
mkdir -p out && chmod o+w out

docker compose run --rm dawnpatrol validate      # config and profile check
docker compose run --rm dawnpatrol list-plugins  # what is enabled, and why not
docker compose run --rm dawnpatrol probe         # test connectivity to sources
docker compose run --rm dawnpatrol run --stop-after analyze   # no API spend
docker compose up -d                             # start the scheduler
```

`run --stop-after analyze` executes the whole pipeline except the model call. It
prints the signals the analyzers found and costs nothing, which makes it the
right way to develop detections and to sanity-check a new deployment.

### Permissions

The container runs as a fixed non-root user, by design — the agent has no
shell and no filesystem access beyond its own mount points, and dropping root
inside the image is part of that. The tradeoff: a plain bind mount (`./out`)
keeps the host directory's original ownership, so the first write into it
fails with `Permission denied` until you widen it once with `chmod o+w out`
(shown above). The database volume doesn't need this — Docker initializes a
named volume from the image's own ownership, so it's correct from the first
run.

---

## How a run works

```
 1. PLAN        resolve the window, load the profile, open the database
 2. COLLECT     every enabled source, concurrently
 3. NORMALIZE   map raw records into one common Event model
 4. VERIFY      integrity gates; classify OK / DEGRADED / SUSPECT / FAILED
 5. PERSIST     write events; update the long-term entity baseline
 6. ANALYZE     analyzers -> metrics and signals
 7. INVESTIGATE the agent loop: evidence bundle in, structured findings out
 8. ADJUDICATE  validate findings, enforce guardrails, roll up status
 9. RENDER      plaintext / markdown / html / html_email / json
10. DELIVER     every enabled output
11. CHECKPOINT  persist metrics, findings, watchlist; purge by retention
```

Only stage 7 calls a model.

---

## Configuration

Two places, and only two:

- **Environment variables** — credentials, endpoints, schedule, budgets. Every
  secret also accepts a `_FILE` suffix (`..._PASSWORD_FILE=/run/secrets/x`) for
  Docker secrets. See `.env.example`.
- **`config/profile.yml`** — your network: zones, hosts, policy, known quirks.
  Gitignored; `config/profile.example.yml` is the tracked template.

Nothing in the source tree contains an address, hostname, or credential, which
is what makes the repo publishable.

The profile is more than documentation. Zones drive per-segment analysis,
`approved_resolvers` turns DNS bypass into a HIGH signal, and
`nat_attribution_limited_behind` makes DawnPatrol say "from behind the gateway"
instead of naming a device it genuinely cannot see — genuinely being the
operative word: check a gateway's own forwarded logs for a real client IP
before assuming NAT hides it, not every NAT gateway belongs on this list.

### Database

SQLite by default, inside `DAWNPATROL_DATA_DIR`, with nothing to configure.
Setting **both** `DAWNPATROL_DB_HOST` and `DAWNPATROL_DB_USER` switches to
MySQL automatically — the override is credential-driven, so there is no flag to
remember. A full `DAWNPATROL_DB_URL` overrides both.

Retention is split by cost: raw events age out in 7 days (configurable), while a
narrow long-term slice of DNS and flow records persists for 180 days. That slice
is what makes `dawnpatrol hunt --domain evil.example --days 180` possible when an
IOC surfaces next month.

### Indicator (IoC) lists

Drop published IoC lists into `/etc/dawnpatrol/iocs/` (or point
`DAWNPATROL_IOC_PATHS` at files or folders) and every run checks all of its
firewall and DNS traffic against them. Every distinct address and domain is
checked, not just the busiest, because the contact that matters is usually a
single probe or a single lookup. Lists can be:

- **CSV with a header row** — the value in `indicator`, plus `type`, and a
  `tier` (T1–T4) or `severity`; optional `source`, `campaign`, `warning`, and
  an `alert_until`/`valid_until` expiry. Published lists shaped like
  MalwareMustDie's ARTEX pack load as they are.
- **Plain text**, one indicator per line, with `#` comments. The type is
  inferred, a leading `*.` marks a domain suffix, and severity is `low`.

IP addresses, CIDR ranges, domains (which also match their subdomains) and
domain suffixes are matched, and defanged values (`198.51.100[.]7`) are
refanged. With web or cloud sources, user agents (exact or substring) and
markers inside requested URLs are matched too. The lowest-tier (T4) user
agents, generic ones like `curl` or `python-requests`, are counted but never
signalled, as the lists that carry them advise. Other indicator types (user agents, hashes, cloud IDs) can't be seen
in firewall and DNS logs; they're skipped, and `dawnpatrol validate` counts
them so nothing is dropped silently.

A match becomes a signal at the list's own severity (T1 CRITICAL, T2 HIGH,
T3 MEDIUM, T4 LOW). One exception: a listed address that only ever probed in
and had every packet dropped is capped at LOW. A closed-door probe is worth
recording, but it isn't worth an AMBER report. An internal host contacting a
listed address, or any accepted traffic, keeps the full severity.

When a new list arrives, sweep the long-term history for it too, since the
indicators were usually published after the traffic happened:

```bash
dawnpatrol hunt --ioc-file /etc/dawnpatrol/iocs --days 180
```

### AWS (CloudTrail, GuardDuty and posture)

DawnPatrol can watch an AWS account alongside the network. Three sources read it:

- **`aws_cloudtrail`** reads the account's API activity from the S3 bucket a
  CloudTrail trail delivers to, including organization trails covering many
  accounts. With `DAWNPATROL_SOURCE_AWS_CLOUDTRAIL_TRAIL` set, it also checks
  each run that the trail is still logging.
- **`aws_guardduty`** collects GuardDuty findings updated during the run, per
  region. A listed region with no detector is reported as a blind spot.
- **`aws_posture`** (optional) takes a daily snapshot of the account's security
  settings and reports what changed. It covers IAM users, keys and MFA, the
  password policy, bucket versioning and public access, trails, GuardDuty,
  Route 53 and CloudFront. It also flags DNS names and CDN origins that point at
  cloud resources which no longer exist (takeover risk).

The `cloud_activity` analyzer then looks for:

- root account use;
- console sign-ins without MFA, and bursts of failed sign-ins;
- logging or detection being switched off (CloudTrail, GuardDuty, AWS Config,
  flow logs);
- IAM changes that create or widen access;
- one identity denied across many APIs (permission probing);
- one identity reading many secrets, IAM objects or buckets in a day;
- bucket policy, ACL, public-access, versioning or lifecycle changes, and bucket
  deletion;
- compute launches, DNS and CDN changes, and calls from other AWS accounts;
- write activity outside your expected regions;
- a key checking its identity and then listing across services within minutes
  (what's done first with a stolen key);
- a long-term key calling from a new network: same /24 ignored, same /16 LOW,
  further away MEDIUM;
- use of services stolen keys are cashed in with: Bedrock (LLMjacking), SES,
  SMS and quota increases;
- with S3 data events on your backup buckets: mass deletion, objects
  re-encrypted with an attacker's key (SSE-C ransomware), and versioning or
  expiry changes on backup buckets;
- each GuardDuty finding type, at GuardDuty's severity;
- posture: critical states every day, new weaknesses once, and every change.

A `cloud_accounts` entry in `profile.yml` describes the account for the model
and adds rules that report at HIGH:
- identities that should be dormant;
- people who should never use long-term keys;
- keys limited to certain services or buckets;
- vendor accounts you've removed;
- resource names worth watching, such as dangling DNS names or orphaned secrets;
- backup buckets, whose retention changes are HIGH;
- abuse-prone services you really use, which are then left alone.

AWS statistics appear as a Cloud block in the report. Setting the bucket or the
GuardDuty regions switches each source on; credentials can be a dedicated
read-only access key, an assumed role, or the default AWS chain. The image
includes boto3; for a local install, `pip install "dawnpatrol[aws]"`.

[`docs/aws-setup.md`](docs/aws-setup.md) builds the AWS side step by step with
the AWS CLI: the log bucket, the trail, GuardDuty in each region, and the
read-only IAM identity.

### Remote servers over SSH (journal and nginx logs)

The `ssh_host` source reads servers DawnPatrol can only reach by SSH: the
systemd journal and nginx access logs. Configure one server or several, each
with its own `DAWNPATROL_SOURCE_SSH_<NAME>_*` settings.

- **Journal:** SSH logons go through the same parser as the router's, so the
  SSH logon checks cover these servers too. `sudo` commands and service
  errors are kept as well.
- **nginx logs:** found under folders you choose, sub-folders included (rotated
  and gzipped files too), and named by site from the folder layout. Only files
  changed during the window are read.
- **What's checked** (the `http_activity` analyzer):
  - scanners;
  - a sensitive file (`.env`, `.git`, backups) actually served;
  - injection attempts (URLs checked after decoding, including the usual sqlmap
    payload families) that the application reacted to;
  - web-shell-shaped scripts answering from upload folders;
  - login brute force, with what came of it read from the access log (blocked,
    refused, failed, or a possible success followed by admin pages - then HIGH);
    server-error spikes and very large responses;
  - WordPress password sprays across many addresses, and any successful login
    from an address you haven't listed as yours (`DAWNPATROL_WEB_TRUSTED_CLIENTS`);
  - fake Googlebots and Bingbots (checked against the ranges Google and Microsoft
    publish) and clients rotating user agents;
  - script files that run for the first time, the way a dropped web shell
    shows up.

Web statistics appear as a Web block in the report. IoC lists are also checked
against user agents and URL markers. The connection uses OpenSSH with a
pinned host key and a read-only account: no agent, nothing installed on the
server, no sudo. [`docs/ssh-setup.md`](docs/ssh-setup.md) walks through the
server-side setup.

### Model provider

Providers are plugins, and every model you want configured gets its own name
and its own namespace - `DAWNPATROL_AI_<NAME>_PROVIDER` is what defines the
designator, and everything else that config needs hangs off the same prefix
(`_MODEL`, `_API_KEY`, `_BASE_URL`, `_EFFORT`, ...). Every named config can be
fully filled in and left uncommented at the same time without conflict, since
none of them share a variable - `DAWNPATROL_AI_ACTIVE=<name>` is what picks
which one actually runs, not which blocks happen to be commented out. It can
be left unset only while exactly one designator is defined.

```bash
DAWNPATROL_AI_ACTIVE=local

DAWNPATROL_AI_LOCAL_PROVIDER=openai_compatible
DAWNPATROL_AI_LOCAL_BASE_URL=http://10.0.0.30:11434
DAWNPATROL_AI_LOCAL_MODEL=qwen2.5:32b

DAWNPATROL_AI_MAIN_PROVIDER=anthropic
DAWNPATROL_AI_MAIN_MODEL=claude-opus-5
DAWNPATROL_AI_MAIN_API_KEY=sk-ant-...
```

Both configs above are fully defined and valid at once; only `local` actually
runs until `DAWNPATROL_AI_ACTIVE` changes to `main` - no other edit needed.
`dawnpatrol validate` reports every configured designator's readiness, not
just the active one, so a typo in a config you're not currently using still
gets caught.

To fall back to another model when the active one fails (unreachable, erroring,
timing out, or finishing without an analysis), list it in
`DAWNPATROL_AI_FALLBACK`. With the configs above, `DAWNPATROL_AI_FALLBACK=main`
runs `local` first and `main` only if `local` fails. The report says when a
fallback ran and why. `DAWNPATROL_AI_MAX_COST_USD` covers the whole run, not
each attempt, and a run stopped by that ceiling never falls back.

Every analysis is checked against the expected format before it's used. A part
sent as JSON text instead of structured data (a common local-model habit, such
as a `findings` list wrapped in quotes, sometimes missing its final bracket or
with stray brackets or commas after it) is parsed first and used if it has the right shape. A
model that gets the format wrong is told exactly what was wrong, shown the
format, and asked to submit again, up to three times. If it is still wrong, its
attempted analysis is handed to the next model in `DAWNPATROL_AI_FALLBACK`, which
only reformats and submits it (it gets the attempt, the list of problems and the
submit tool, nothing else); the investigation is not run again, and the report
credits the model that wrote it. If no model manages, you get the statistics-only
report, emailed as ANALYSIS FAILED, never no report. A model that ends its turn without
submitting at all is reminded once to submit, and falls back the same way if it
stops again. Weaker local models need this most.

Every report's header names the model that wrote its analysis and how long the
analysis took (`analysis: claude-sonnet-5 in 3m 12s`; on a fallback, the
fallback's model), and says `none, statistics only` when no model finished.

Turn and tool-call limits default to `DAWNPATROL_AI_MAX_TURNS` and
`DAWNPATROL_AI_MAX_TOOL_CALLS`, and any designator can set its own. Every turn
resends the whole conversation, so a local model with a small context window
may need a shorter investigation than a hosted one:

```bash
DAWNPATROL_AI_LOCAL_MAX_TURNS=20
DAWNPATROL_AI_LOCAL_MAX_TOOL_CALLS=15
```

Every tool result tells the model how much of its tool-call budget it has
used (`[tool calls used: 12 of 35]`), and with three or fewer calls left asks it
to spend them on its most important open question. When choosing a limit for a
local model, leave room in its context window for the final reply
(`_MAX_TOKENS`): each tool call adds roughly a thousand tokens to every later
turn, and occasionally ten times that.

Each attempt logs the limits it runs under (`budget: max $3.00, 20 turns, 15 tool
calls`), and each model call logs its own token counts:

```
model call 9: 112340 input tokens (98112 cached), 15872/16000 output tokens
```

If a local model stops with `finish_reason=length`, those lines show which limit
it hit: input plus output nearing the model's context window (turn on context
management, below; use a variant with a larger window; or lower that designator's
`_MAX_TURNS`), or output reaching `_MAX_TOKENS` (raise it).

A local server with a fixed context window doesn't always fail cleanly when a
conversation outgrows it: Ollama can quietly drop the oldest messages, which here
means the evidence the whole analysis rests on. For an `openai_compatible` model,
`_CONTEXT_TOKENS` makes DawnPatrol keep the conversation inside the window itself:

```bash
DAWNPATROL_AI_LOCAL_CONTEXT_TOKENS=auto            # or the window in tokens, e.g. 131072
DAWNPATROL_AI_LOCAL_TOOL_RESULT_MAX_CHARS=8000     # default 20000
```

`auto` asks the server at the start of each run: first the model's entry in
`/v1/models` (`context_length`, `max_model_len`, `meta.n_ctx`, ...; strata and
Switchboard report it there), then Ollama's `num_ctx`. Servers that report neither
need the number. With it set:

- each call's reply budget is sized to the room actually left in the window,
  rather than always reserving the full `_MAX_TOKENS`;
- once the prompt passes 85% of the window, the oldest tool results are replaced
  with one-line placeholders until it is back under 60%. The evidence bundle, the
  model's own turns and the three newest results are never touched, and a
  placeholder names the query that produced it, so the model can run it again;
- if that still leaves too little room for an answer, the model is told to stop
  investigating and submit what it has.

When any of that happens, the report's data-quality notes say so. Each model call
also logs how full the window is (`model call 9: context 93100/131072 tokens (71%),
output budget 32000`). Unset, context management is off and the server decides
what happens on overflow. `_TOOL_RESULT_MAX_CHARS` caps any single tool result,
with a note telling the model how to narrow the query; around 8000 suits a
64–128k window.

`openai_compatible` points at any server speaking `/v1/chat/completions` —
Ollama, LM Studio, vLLM, LiteLLM, Open-WebUI, or a compatible gateway that
proxies OpenAI models through that same shape. It also works pointed directly
at `https://api.openai.com`, but newer OpenAI reasoning models (the gpt-5.x
line) are not fully drop-in there, confirmed live against `gpt-5.6-sol` - two
settings exist for that case, both no-ops for every other backend on this
provider:

```bash
DAWNPATROL_AI_<NAME>_MAX_TOKENS_PARAM=max_completion_tokens  # these models reject max_tokens outright
DAWNPATROL_AI_<NAME>_REASONING_EFFORT=none                   # required for tool calling on /v1/chat/completions
```

`_REASONING_EFFORT=none` is not a free lunch: on this endpoint it's what
makes tool calling work at all for these models, and it runs the model with
its reasoning effectively off for this task - a real capability loss, not a
config quirk. That gap is exactly why a second, dedicated provider exists:

```bash
DAWNPATROL_AI_<NAME>_PROVIDER=openai
DAWNPATROL_AI_<NAME>_MODEL=gpt-5.6-sol
DAWNPATROL_AI_<NAME>_API_KEY=sk-...
# base URL defaults to https://api.openai.com when unset
```

`openai` targets OpenAI's native `/v1/responses` endpoint instead, where tool
calling and reasoning work together with no workaround needed - confirmed
live (see "Model choice and report quality" below for the before/after this
made in practice). It reuses that designator's `_EFFORT` for
`reasoning.effort` directly - this model's own accepted values are exactly
this project's existing five-tier scale plus `none` - and always sends
`store: false`, since OpenAI's Responses API defaults to server-side
conversation retention and DawnPatrol's prompts carry internal IPs,
hostnames, and account names. Use `openai` for OpenAI's own models; use
`openai_compatible` for local, self-hosted, or proxied backends, including
ones that happen to route to OpenAI models under the hood - the proxy's own
compatibility shape is what matters there, not the upstream model.

Cost is bounded by the shared, non-per-model `DAWNPATROL_AI_MAX_COST_USD`, by
`..._MAX_TOOL_CALLS` and `..._MAX_TURNS` (which a designator can override with its
own `_MAX_TOOL_CALLS`/`_MAX_TURNS`), and by each designator's own `_EFFORT`. Tripping the cost
ceiling degrades the run to a statistics-only report — never to no report at
all. Each designator's own `_PRICE_IN`/`_PRICE_OUT`/`_PRICE_CACHE_READ`/
`_PRICE_CACHE_WRITE` drive its cost accounting and default to 0.0
("unknown/free") — real usage against a paid API is billed regardless of
what these are set to, so an unset price means the report's "est. cost"
reads $0.00 while real billing still happens. Treat the provider's own usage
dashboard as the source of truth until real per-token pricing is known and
set here.

### Model choice and report quality

The investigate stage is provider-agnostic, so swapping models is a config
change, not a code change. Real trials, one data point per row — not a
rigorous benchmark:

| Model | Provider | Rounds of investigation | Findings | Cost | Investigate stage |
|---|---|---|---|---|---|
| `claude-opus-5` | anthropic | 10 model calls | 8, all correctly grounded | $2.83 | ~5.0 min |
| `claude-sonnet-5` | anthropic | 10 model calls | 2, correctly synthesized | $0.77 | ~3.3 min |
| `gpt-5.6-sol` | openai (`/v1/responses`, reasoning `high`) | 6 model calls | 4, correctly grounded | $0.68* | ~4.2 min |
| `gpt-5.6-sol` | openai_compatible (`/v1/chat/completions`, reasoning forced `none`) | 4 model calls | 1, correctly scoped | $0.34* | ~0.8 min |
| `bonsai-2:27b-128k` (local, Ollama on an RTX 5060 Ti 16 GB) | openai_compatible | 7 model calls | 4, correctly grounded | $0.00 (local hardware) | ~13.1 min |

\* Pricing wasn't configured for OpenAI at the time (that designator's own
`_PRICE_IN`/`_PRICE_OUT`), so these are estimated: the real combined billed cost for both OpenAI
runs was $1.02, split between the two rows by each run's share of total
tokens (input + output).

Sonnet and GPT are both more conservative than Opus about promoting a signal
to a formal `Findings` entry, folding confirmed-benign ones into narrative
instead — a behavioral difference, not a quality gap. The local 27B model
investigated with real tool use and reached findings comparable to the hosted
models, including two it correctly matched to known quirks in the profile. It
is slower, but costs nothing per run.

For a local model, fit matters more than context size. The same model's 160k
context variant needs about 14.2 GiB and spilled about 1.3 GiB onto the CPU on
this 16 GB card; its investigate stage took ~74 minutes over 17 model calls.
The 128k variant (about 12.1 GiB) runs entirely on the GPU, and this run peaked
at about 49k input tokens per call, well inside its window. Pick a context
variant that fits entirely in VRAM rather than the largest one. One earlier run
on the 128k variant stopped with `finish_reason=length` and fell back to the
hosted model; this model reasons at length (up to ~8.5k output tokens in a
single call here), so its `_MAX_TOKENS` was raised from 16000 to 32000.

Read a new model's first several reports closely before trusting it
unattended: the anti-fabrication guardrail ensures every finding cites real
evidence, but it can't catch a wrong interpretation of what was cited.

---

## Extending it

Five plugin folders. Drop in a file, set its environment variables, and it is
discovered automatically. Each folder has a `TEMPLATE.py` to copy.

| Folder | Add one to... | Guide |
|---|---|---|
| `dawnpatrol/sources/` | read a new telemetry system | [docs/components/sources.md](docs/components/sources.md) |
| `dawnpatrol/analyzers/` | detect a new pattern | [docs/components/analyzers.md](docs/components/analyzers.md) |
| `dawnpatrol/enrichment/` | add external context on IPs or domains | [docs/components/enrichment.md](docs/components/enrichment.md) |
| `dawnpatrol/outputs/` | deliver somewhere new | [docs/components/outputs.md](docs/components/outputs.md) |
| `dawnpatrol/providers/` | use a different model backend | [docs/components/providers.md](docs/components/providers.md) |

A plugin enables itself when all of its declared `requires_env` variables are
present — there is no registry to edit and no way for a plugin to exist but
never be wired up. `dawnpatrol list-plugins` shows what is on and what each
disabled one is waiting for.

Analyzers are pure functions over the event store: no network, no model calls.
That is what makes them testable against fixtures and fast to iterate on.
Ships today with two sources (LibreNMS syslog, Pi-hole DNS) and nine
analyzers (firewall volume, firewall pattern classification, DNS anomalies,
new-device detection, beaconing, VPN/Wi-Fi authentication activity,
per-segment review, cross-source correlation, and baseline delta) — the shape
is built for a third source and a tenth analyzer to be a single new file, not
a rewrite. The detection self-test that proves those analyzers
are actually working (not just running) is its own system — see
[docs/components/canaries.md](docs/components/canaries.md) — and the network
documentation that gives every finding its context is `profile.yml` — see
[docs/components/profile.md](docs/components/profile.md).

---

## Why a report can be trusted

Four mechanisms, all structural rather than advisory:

**Findings must trace to data.** Every finding cites at least one analyzer
signal, or specific events from the run, and the adjudicator rejects one that
cites neither. Only a signal can rate a finding. One resting on raw events alone
is marked `SUSPECTED`: it's shown, but it can't move the status. Each one is
also listed as a detection gap, the place where a new parser or analyzer would
turn it into a real signal.

**Guardrails are code.** Reputation alone cannot create a finding. Severity
cannot exceed its strongest supporting signal by more than one level. CRITICAL
requires local evidence, not an external score. Country is never a severity
input. Each is a validator with a test, not a line in a prompt — and every clamp
is disclosed in the report.

**Empty is not the same as absent.** A source returning zero rows triggers its
own differential probes. It becomes `FAILED` only when probe evidence supports
it, and `SUSPECT` otherwise — so a malformed query can never be reported as
"monitoring is blind".

**The pipeline proves it is still looking.** Each run injects synthetic activity
in reserved documentation ranges and asserts the analyzers detect it. The header
reads `Detection self-test: 2/2 canaries detected`. A failed canary is itself a
CRITICAL finding, because it means every GREEN since the last successful check
is unverified. Canary events are analyzed in an isolated pass, so they never
touch a reported statistic.

None of this is aspirational — it's what a real deployment produces every
morning: a report that names its own blind spots (a DMZ Windows Server that
forwards no syslog of its own, a DNS source that came back short of its own
reported total) right alongside its findings, instead of a confident-sounding
wall of text with no way to check its work.

---

## Operating it

```bash
dawnpatrol run --print                  # run now and show the report
dawnpatrol run --dry-run                # everything except delivery
dawnpatrol run --ephemeral              # run for real, then delete this run's own trace
dawnpatrol runs                         # recent run history
dawnpatrol delete-run <run_id>          # delete one run's data and report files on demand
dawnpatrol reanalyze <run_id> [--email] # run the AI analysis again for a stored run
dawnpatrol canary                       # last detection self-test
dawnpatrol hunt --domain x --days 180   # retrospective IOC search
dawnpatrol hunt --ioc-file iocs.csv     # sweep history for a whole IoC list
dawnpatrol suppress --taxonomy scan.persistent_prober \
    --entity 203.0.113.45 --reason "my own scanner" --days 90
dawnpatrol suppressions                 # list active suppressions
dawnpatrol web                          # only the web console, pointed at an MCP server
```

**The web console.** With `DAWNPATROL_MCP_ENABLED=true` and
`DAWNPATROL_WEB_ENABLED=true`, `serve` also runs a browser console on
`DAWNPATROL_WEB_PORT`: the latest report, each finding with its evidence, a
**Runs** page to start a run (email off unless ticked) and watch its stages and
log, and the notebook. Set `DAWNPATROL_WEB_PUBLIC_URL` to its address and every
emailed report links straight to its own page there, each finding to its
evidence. See [docs/web-console.md](docs/web-console.md).

**When an analysis fails.** If every model fails (a server down, a model that
never sends its analysis in the right format), the run still produces a
statistics-only report, emailed with `ANALYSIS FAILED` in the subject. Fix the
cause, then re-run just the analysis for that run, from its own stored events,
signals and statistics - nothing is collected again:
`dawnpatrol reanalyze <run_id>`, the **Re-run analysis** button on the run's page in
the web console, or the `reanalyze_run` MCP tool. The run keeps its id, its report
is replaced (the first version is kept as `report-<run_id>.original.*`) and says it
was re-analysed, and no email goes out unless you ask (`--email`). It works while
the run's raw events are within `DAWNPATROL_RETENTION_RAW_DAYS`.

**Following a run.** `docker logs -f dawnpatrol` shows each run's progress as it
happens: every stage starting and finishing with its duration, each source and
analyzer with its record or signal counts and timing, every model call as it is
sent and answered, every tool the model calls (with its arguments and result
size), and how many findings survived adjudication:

```
stage investigate: started
model call 3: sent to <model> (prompt ~52,140 tokens), waiting
model call 3: 52133 input tokens (37070 cached), 6553/32000 output tokens
tool 7/35: query_events(sql=SELECT src_ip, count(*) FROM events WHERE ...) -> 2210 chars in 0.3s
analysis submitted and accepted: 6 finding(s), 4 recommended action(s)
stage investigate: done in 25m 27s
adjudicate: 6 finding(s) kept (2 MEDIUM, 2 LOW, 2 INFO), 0 rejected, 0 suppressed
```

`DAWNPATROL_LOG_LEVEL=DEBUG` adds the MCP server's per-request lines, which are
otherwise held back so a run's progress stays readable.

Suppressions carry a mandatory expiry, and matching findings move to a report
appendix rather than being deleted — so a tuned-out pattern that changes
character is still visible.

`--ephemeral` and `delete-run` exist for iteration, so testing against the real
network doesn't leave months of throwaway runs on disk. `--ephemeral` still
collects, analyzes, and delivers for real against the real database (add
`--dry-run` too if you also want to skip actually sending it) — it just
deletes that run's own `events`/`metrics`/`signals`/`findings`/`canaries`/
`deliveries`/`ioc_dns`/`ioc_flow` rows and report files the moment it finishes,
success or failure. `delete-run <run_id>` does the same cleanup after the fact,
against any run still on disk (`--force` if it never recorded a finish time).
Neither touches the `entities` baseline table — it isn't scoped to a single
run, and gets updated before that run's own analysis even runs, so there's no
way to cleanly undo one run's contribution to it.

Delivery policy is per output:
`DAWNPATROL_OUTPUT_SMTP_RUN_WHEN=ALWAYS|NEVER|IMPORTANT|AMBER,RED`. Email
defaults to daily, because silence is indistinguishable from a dead agent;
webhooks default to `IMPORTANT`, because a channel that pings every morning gets
muted. `DAWNPATROL_OUTPUT_<NAME>_MIN_SEVERITY=HIGH` additionally holds an output
back unless a finding is at least that severe (suspected findings never count).
A report whose AI analysis **failed** (every configured model failed, so it
has statistics only) is delivered regardless of `RUN_WHEN` statuses and
`MIN_SEVERITY`, with `ANALYSIS FAILED` in the email subject, so a missing analysis
is never silent. Only `RUN_WHEN=NEVER` stops it. AI switched off on purpose
(`DAWNPATROL_AI_ENABLED=false`) is not a failure.

---

## Agentic workflows: external agent access (MCP)

The scheduled email is the everyday case: one report, once a day, no action
needed to receive it. Sometimes that report says something that deserves a
closer look, and this is how a *second* agent goes and looks — your own
Claude session, an incident-response bot, anything that speaks MCP — without
waiting for tomorrow's run or re-deriving context DawnPatrol already has. It's
the difference between a report that tells you something looks strange and an
agent that can go find out why, right now, using the same evidence the
scheduled analyst already built.

Set `DAWNPATROL_MCP_ENABLED=true` and DawnPatrol exposes a small,
mostly-read-only tool surface over streamable HTTP, for any MCP-capable agent
to connect to directly:

| Tool | Does |
|---|---|
| `list_reports` / `get_latest_report` / `get_report` | Read past reports - the same files the `file` output writes. |
| `get_events` | Raw events from the latest run (or an earlier one, while retained), filtered by exact match - no SQL needed. |
| `describe_event_schema` / `query_events` | The same guarded read-only SQL the investigation agent uses: one `SELECT`, an allowlisted set of tables, a row cap. |
| `get_metric_history` | A metric's time series, for trend questions. |
| `get_network_profile` | The zones/hosts/policy/quirks documentation from `profile.yml`. |
| `list_source_plugins` | Which sources are enabled - the valid names for the next tool. |
| `get_device_directory` | Every device known from the most recently completed run (hostname, hardware, OS, status, uptime, location, reporting source) - merged across whichever collectors contributed one, not tied to any single source plugin. |
| `trigger_analysis` | Collect fresh data and run a full analysis now, optionally scoped to specific sources, **without emailing the result**. Real API spend, same pipeline a scheduled run would use. |
| `start_analysis` / `get_run_progress` | The same, started in the background (email only if asked for), and its live progress: stages, model and tool calls, log lines. |
| `get_finding` | One finding with the signals and evidence behind it. |
| `reanalyze_run` | Run the analysis again for a stored run (e.g. one whose analysis failed), in the background, from its stored data. |
| `read_notebook` / `add_notebook_entry` / `delete_notebook_entry` | Read, submit, and retract free-text notes that future runs see alongside `profile.yml` — a separate opt-in, see below. |

This is a second door onto capabilities that already exist, not a new set of
them: `trigger_analysis` runs the identical `Runner` a scheduled run does,
`query_events` runs through the identical validator the in-run agent's SQL
tool does, and reports come from the identical files the `file` output
writes. Nothing here can touch the filesystem outside the report and data
directories or reach a network destination DawnPatrol didn't already reach.
The only email it can cause is the normal report, to the configured
recipients, when `start_analysis` is asked to send it.

It listens on the network (as does the web console, which goes through it), so it is off by default and
authenticates every request with a bearer token
(`Authorization: Bearer <token>`) - set `DAWNPATROL_MCP_TOKEN` yourself, or
leave it unset and a token is generated for that process and printed once to
the container logs at startup. Bind it to a specific address
(`DAWNPATROL_MCP_HOST`), not a public one, and treat the token like any other
credential in `.env`.

**The agent notebook** (`DAWNPATROL_MCP_NOTEBOOK_ENABLED`, default off even
when MCP itself is on) is the one write path that shapes future automated
judgment rather than just reading data or running the existing pipeline: a
note can be left — "a new device went on the IoT segment today," "this
finding was confirmed benign" — and every future run reads it alongside
`profile.yml`, capped to the most recent entries so it can't grow the context
(or the bill) forever. There are two independent ways a note gets written:
this MCP tool, for a human or an external agent, and a second copy of
`add_notebook_entry` exposed directly to the scheduled run's own analysis
model, so it can persist something it learns mid-run without a human relaying
it through MCP first. Both write the same table and share the same opt-in and
caps. It supplements the profile; it can never make the model report a
finding that isn't backed by a real analyzer signal. It's a materially bigger
blast radius than the rest of the MCP surface if the token leaks, which is
exactly why it needs its own opt-in.

**A web console** (`DAWNPATROL_WEB_ENABLED=true`) puts all of this in a
browser:
- the latest report, every finding with its evidence, and each run's events;
- a Runs page to start a run (email off by default) and watch its stages and
  log as it goes;
- the notebook, with delete.

It is itself an MCP client, so it runs either inside the same container or on
its own (`dawnpatrol web`), and has an optional password. See
[docs/web-console.md](docs/web-console.md).

See [docs/components/mcp-server.md](docs/components/mcp-server.md) for the
full tool reference, the notebook's full design rationale, deployment
guidance, and a real example of the detection self-test correctly catching a
gap during an ad hoc, source-restricted run.

---

## Security notes

The agent has no shell, no filesystem access, and no delivery tool. Its only
outbound effects are budgeted reputation lookups. Report recipients come from
environment variables and cannot be influenced by log content — which matters,
because log content is attacker-influenced by definition and arrives fenced and
labelled as untrusted data.

Its SQL tool is read-only by construction: single `SELECT`, an allowlisted set
of tables, an injected row cap, and no access to configuration or delivery
tables. For MySQL, point it at a read-only database user as well.

Every rendered report is scanned for configured secret values before any output
runs; a match aborts delivery.

The web console is a second listener. Bind it to an address you control and set
`DAWNPATROL_WEB_PASSWORD` unless every machine that can reach it is yours,
including anything publishing it beyond the LAN, such as a reverse proxy or tunnel.
It escapes all report and log text (which is attacker-influenced), refuses
cross-site form posts, and never sends the MCP token to the browser
([details](docs/web-console.md#security)).

The container itself drops root before running your code, per the Dockerfile's
`USER` directive — the non-root uid is also why the `out/` bind mount needs the
one-time permission fix under Quick start.

---

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev,all]"
.venv/bin/pytest -q
.venv/bin/ruff check dawnpatrol tests
```

640 tests, fully offline — no network, no API key, no spend — including an
end-to-end pipeline exercise against a stubbed provider. Tests cover the parsing
traps that previously caused silent data loss, the false-positive guards
(benign traffic that must *not* be reported), the renderer's format contract
(plaintext, markdown, json, and html - including that attacker-influenced text
is escaped, not passed through as markup), every adjudication guardrail, and
the MCP server's tool logic and bearer-auth middleware. CI
(`.github/workflows/ci.yml`) runs the same lint and test suite on every push
and pull request, across Python 3.11-3.13.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — the systems-level reference for how
  DawnPatrol actually works: the pipeline stage by stage, the core data model,
  persistence, the plugin contracts, the AI harness and prompt caching, guardrails, the
  cost model measured against real production runs, and the MCP surface.
- [`docs/components/`](docs/components/README.md) — a tutorial-style guide per
  component (sources, analyzers, enrichment, outputs, providers, canaries, the network
  profile, the MCP server), each ending with a worked example of building your own.
  Start here if you want to extend DawnPatrol rather than just run it.
- [`docs/aws-setup.md`](docs/aws-setup.md) — enabling CloudTrail, GuardDuty and a
  read-only IAM identity for DawnPatrol with the AWS CLI.
- [`docs/ssh-setup.md`](docs/ssh-setup.md) — a read-only account, key and pinned
  host key for reading a remote server's journal and nginx logs.
- [`docs/web-console.md`](docs/web-console.md) — the optional browser console:
  pages, settings, built-in and standalone deployment, and its security model.

## License

Free for personal, home-network use — see [LICENSE](LICENSE). Commercial use
(by or for a business, nonprofit, or other organization, or as part of a
product or service you provide to others) requires a separate commercial
license. Contact [sales@dawnpatrolsoc.com](mailto:sales@dawnpatrolsoc.com)
to inquire.
