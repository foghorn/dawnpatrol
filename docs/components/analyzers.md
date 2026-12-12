# Analyzers

Analyzers are the reduction layer: a day of real telemetry (roughly 28,000 firewall
lines plus 140,000 DNS queries against the network this was built for) becomes a few
dozen metrics and signals - the ~25k tokens of dense, numeric evidence the model actually
reasons over. They are pure functions: no network, no model calls, which is what makes
them fast to iterate on and trivial to test against synthetic data.

Eleven ship today: `firewall_volume`, `firewall_patterns`, `traceroute`, `dns_anomalies`,
`novel_clients`, `beaconing`, `auth_activity`, `segment_review`, `data_volume`,
`correlation`, `baseline_delta`. This
guide explains the contract and query API, gives a one-paragraph mechanism summary of
every analyzer, then walks through `firewall_patterns.py` in full because it exercises
every part of the contract, and finally shows you how to add another.

**Looking for what a specific signal means, when it fires, or its exact severity and
evidence fields?** That's [signals.md](signals.md) — an exhaustive, per-signal catalog
of everything every analyzer currently emits. This guide explains *how* analyzers work;
that one is the reference for *what* they currently say.

## The contract

```python
# dawnpatrol/analyzers/base.py
class Analyzer(ABC):
    name: str
    requires_kinds: frozenset[EventKind]     # skipped entirely if no source supplied these
    requires_sources: frozenset[str] = frozenset()   # optional harder dependency
    order: int = 100                         # lower runs first

    @abstractmethod
    def run(self, q: EventQuery, profile: Profile, baseline: Baseline) -> AnalyzerResult:
        """Return metrics and signals. Must not raise for empty input."""
```

`AnalyzerResult` carries `metrics: list[Metric]`, `signals: list[Signal]`, and
`notes: list[str]` (freeform data-quality observations that land in the report's final
section, not attached to any specific metric).

**`Metric`** is a number that goes straight into the report, no model in the loop:

```python
Metric(key="fw.drops.total", value=19824, section="perimeter",
      label="Firewall DROPs", unit=None)
```

`prior` gets auto-filled from `state.db` by the runner after every analyzer has run, so
you almost never set it yourself - day-over-day comparison is free.

**`Signal`** is a candidate finding - deterministically computed, not yet judged:

```python
Signal(
    id="fw.prober.203.0.113.45.22",       # stable slug; used for dedup and sample_events
    analyzer=self.name,
    title="Sustained probe from 203.0.113.45 against port 22",
    taxonomy="scan.persistent_prober",     # a vocabulary the model and adjudicator share
    severity_hint=Severity.MEDIUM,          # the agent may adjust, within adjudicate.py's clamp
    confidence=0.75,
    entities=[Entity(type=EntityType.IP, value="203.0.113.45", role="source")],
    evidence={...},                         # numbers and quoted samples only - no narrative
    narrative_hint="...",                   # guidance for the model, not shown to the reader
)
```

**Only a `Signal` can give a finding a severity.** That's not a convention -
`adjudicate.py` enforces it structurally, regardless of how convincing the model's prose
is. The model can still report activity no analyzer covers by citing the raw events, but
that finding is marked `SUSPECTED`: unrated, and never counted toward the status. It also
appears under the report's detection gaps. Anything you want reported with a real
severity has to originate as a signal here, and those gaps tell you which analyzer to
write next.

## The query API: `EventQuery`

Analyzers never touch SQL directly. `EventQuery` (`dawnpatrol/query.py`) is a thin, typed
layer over one run's events, scoped by `run_id` automatically:

```python
q.count(kind=EventKind.FIREWALL, action="drop")
q.top("dst_port", n=15, by="unique:src_ip")     # ranked by distinct sources, not raw hits
q.hourly(kind=EventKind.FIREWALL, action="drop")
q.count_zone("iot", kind=EventKind.FIREWALL)    # src_zone OR dst_zone - see below
q.hourly_zone("iot", kind=EventKind.FIREWALL)   # same either-side matching, bucketed by hour
q.source_profile(n=60, action="drop")           # per-IP hits/ports/TTL-spread/timing
q.subnet_spread(n=12, action="drop")            # /24 buckets - the mass-sweep shape
q.dns_domain_stats(n=25, blocked=True)
q.dns_client_stats(n=40)                        # (client, total, blocked) per DNS client
q.distinct_count("src_ip", kind=EventKind.FIREWALL, src_zone="iot")   # a scalar count
q.distinct_values("dst_ip", kind=EventKind.FIREWALL, dst_zone="iot")  # the actual values
q.group_pairs("src_ip", "dst_port", n=50, action="accept")      # co-occurring column pairs
q.timestamps_for(limit=5000, kind=EventKind.DNS, client_ip="10.10.0.99")  # for periodicity
q.sample(n=20, src_ip="203.0.113.45")           # raw events backing a signal, for drill-down
```

`by="unique:<column>"` matters more than it looks: ranking by distinct source count
rather than raw hit count is the difference between "one host hit this port a lot" and
"many hosts probed this port," which is a materially different signal.

`count_zone`/`hourly_zone` exist because a plain `src_zone=` filter only sees traffic a
zone *originated*. Several real gateways in production only ever log DROP/REJECT, never
ACCEPT, for inbound traffic — a segment whose entire firewall footprint is other zones
being blocked reaching *in* would read as zero activity under `src_zone=` alone, while
simultaneously showing a real, nonzero client population from the (already
bidirectional) distinct-client count. `segment_review.py` learned this the hard way: the
mismatch showed up as a genuine internal inconsistency in a delivered report before
being traced back to this gap and fixed.

## Historical context: `Baseline`

```python
baseline.prior("fw.drops.total")           # this metric's value on the last completed run
baseline.novel(EntityType.DOMAIN, [...])   # which of these have never been seen before
baseline.recurrence("scan.persistent_prober", "203.0.113.45")   # how many prior runs
baseline.series("zone.iot.daypart.night", days=30)  # a metric's own history, for trend baselining
baseline.watchlist()                        # items the agent flagged to track, carried forward
```

This is what turns "RECURRING (day 4)" into a database count instead of a recollection,
and what makes newly-seen-domain detection a real query instead of a diff against
yesterday's notes. `novel()` isn't domain-specific — `EntityType` also covers `IP`
(internal device novelty), `DEVICE` (MAC addresses, immune to DHCP lease churn), and
`USER` (Windows/SSH account novelty); see [signals.md](signals.md) for exactly which
analyzers use which. `series()` is what a within-day trend check like `segment_review`'s
time-of-day baselining needs and a simple `prior()` (last run only) cannot give it -
several days of a metric's own history to judge whether *this* run's value is really
unusual.

`watchlist()` is populated and closed out entirely by the model's own structured output
(`watchlist_updates`/`watchlist_removals`), never by a human or a fixed rule - it is the
one piece of cross-run state the agent itself steers. `correlation.py` is what turns a
carried-forward item into a real signal again (`watchlist.hit`) if it recurs.

## What each analyzer does

One paragraph of mechanism per analyzer, in the order they actually run (`order`, lowest
first - a later one can rely on an earlier one's side effects, like sweep membership
being known before prober classification runs). For what any specific signal means,
its severity, and its evidence fields, see [signals.md](signals.md).

**`firewall_volume`** (order 10) computes the perimeter statistics tables every report's
"Key Statistics" section is built from - totals, protocol/interface breakdown, port
rankings by both raw hit count and distinct-source count, hourly distribution - and
deliberately raises almost no signals of its own. Volume is context, not a finding; the
one exception is a genuine spike (the peak hour beating the run's own median by 3× or
more, with enough hours of coverage for that median to mean anything).

**`firewall_patterns`** (order 20) classifies firewall sources into four behavioral
shapes from local evidence alone - reputation is applied later, by the model, and can
only corroborate. Sweep membership is computed first and excluded from everything after
it, so one `/24` sweep is never double-reported as forty individual probers.

**`traceroute`** (order 25) finds hosts tracing the route into another internal zone. A
traceroute leaves the same mark in a firewall log whatever its protocol (ICMP for
Windows `tracert`, UDP or TCP elsewhere): probes from one source to one destination with
consecutive TTLs starting at 1. Ordinary traffic arrives with a TTL far above that, so
the analyzer reads only events with a TTL of 30 or less, which keeps the query small. A
trace from a less trusted zone into a more trusted one, or to three or more internal
hosts, is MEDIUM; anything else is LOW. Traces from outside are left to
`firewall_patterns`' stepped-TTL check, because an internet packet's TTL has already
fallen by many hops before it reaches the edge.

**`dns_anomalies`** (order 30) does the most real detection of any analyzer, because DNS
is usually the most compromise-relevant telemetry available without endpoint agents:
domain novelty, a DGA-shape heuristic (long, high-entropy, vowel-poor or digit-heavy
leftmost labels), a genuine policy violation (a host resolving outside the approved
resolver), two outlier checks (block rate, NXDOMAIN rate) that each compare a
candidate against its *peers*, excluding the candidate itself - otherwise the very
outlier being tested for would inflate its own baseline and never trigger - and two
DNS tunneling shapes: one client resolving many distinct, almost-never-repeated
subdomains of one apex (encoded data typically lives in the subdomain itself), and a
domain with an unusual concentration of TXT/NULL queries (the classic payload-carrying
record types for tunneling tools). Both tunneling checks were validated against this
deployment's live 24h Pi-hole traffic before shipping - real CDN traffic (Meta's
`fbcdn.net`) crossed the subdomain-fanout threshold and is now in the default
benign-domain list, and a real Cloudflare Tunnel deployment crossed the TXT/NULL
threshold and is excluded via this deployment's own `profile.yml`.

**`novel_clients`** (order 35) reuses the exact same `Baseline.novel()` mechanism
`dns_anomalies` applies to domains, for two different device identities: internal IP
(from firewall/DNS traffic directly, so it works even for a device with no SNMP presence
and no local DNS resolver) and MAC address (from DHCP lease lines and Wi-Fi deauth
events, immune to a device's IP changing on lease renewal - the false-positive case the
IP-only check can't avoid alone).

**`beaconing`** (order 40) scores inter-arrival timing for (client, destination) pairs:
tight, regular gaps over enough samples and elapsed time is the signature of an
automated check-in, which is the most reliable behavioral evidence of live C2 available
without endpoint telemetry - it survives hardcoded IPs and brand-new infrastructure that
domain reputation has never seen. Runs on DNS query timing today; a flow source (when
configured) gives it materially stronger, cache-immune connection-level timing instead.

**`auth_activity`** (order 45) is the largest signal surface of any analyzer, because it
covers five independent auth-adjacent sources with very different data shapes: VPN
daemon lifecycle (this deployment's VPN log has no per-session data, so this stays a
restart-frequency check, explicitly labeled as not login analysis), Wi-Fi
deauthentication (a real per-device and mass-burst check), Windows logon/Defender
telemetry, Linux SSH, and router/gateway web-UI admin login (LuCI on the OpenWRT segment
gateways, the ASUS-family GUI on the edge router - the single highest-value target on a
home network, and until this was added, nothing watched who administers it). Every check
here was built and tuned against real captured production data for the specific source
it covers, not assumed from documentation - see the module's own docstring for the
verification history of each one.

**`segment_review`** (order 50) is driven entirely by `profile.yml` - nothing in the
code hardcodes what "IoT" or "DMZ" mean, only what the profile declares about a zone's
trust level, gateway, and expected egress, so the same code reviews any network's zone
layout unchanged. Three checks per zone: egress outside a declared allowlist, accepted
inbound sessions (blanket for untrusted zones, novelty-gated for trusted ones so a
standing intentional port-forward doesn't fire every run), and a time-of-day baseline
that flags real activity during hours a zone has historically been quiet.

**`data_volume`** (order 55) is the closest thing to exfiltration detection
possible without a flow source: total outbound-accepted bytes per internal
source, flagged when one source is a peer-relative outlier or when a single
(source, destination) pair moves an absolute large amount in one run,
boosted when that destination is novel. Written and validated against this
deployment's live feed with an honest result: the edge router currently logs
zero internal-to-external ACCEPT traffic at all, so today this analyzer
reports a confirmed-zero metric with a data-quality note rather than a
signal - see the module docstring for exactly what was checked and why the
code is still worth shipping now.

**`correlation`** (order 60) is the highest-value tier, and the one that only works
because every source normalizes into one `Event` shape: a host active in both DNS and
firewall telemetry, an internal host probing many ports (the lateral-movement shape),
and - the mechanism that gives the model's own `watchlist_updates` teeth - checking
whether anything it flagged for follow-up on a prior run actually recurred.

**`http_activity`** (order 50) reads `HTTP` events (from `ssh_host`). Public sites are
scanned all day, so most checks rate background noise LOW and save MEDIUM/HIGH for the
few shapes that mean a request reached the application: a sensitive path answered 2xx,
an injection attempt the application reacted to (a 5xx, or 2xx answers that differ between payloads; one identical page for every payload counts as refused), a script answering from an upload folder.
It reads up to 200,000 requests per run through `detail_rows()`. Three checks lean on
state outside the run: fake-crawler detection reads Google's and Microsoft's published
crawler ranges, which the runner (not the analyzer, which stays offline) refreshes weekly
into the data folder via `crawlers.py`; new-script detection uses the entity baseline,
where `store.script_endpoint()` records every script path that ran (entity type `url`);
and successful-login reporting skips `DAWNPATROL_WEB_TRUSTED_CLIENTS`. Noise is summarized:
scanners, refused injection and admin pages served are one signal each, with the top
clients in evidence, because one signal per client on a shared host produced 73 web
signals in a single real run and crowded out everything else.

**`cloud_activity`** (order 65) only runs when an AWS source is configured
(`requires_sources`). It reads CloudTrail events through `EventQuery.detail_rows()`,
which returns them with `raw` decoded, because the fields that matter (request targets,
MFA, user agent) have no column of their own. Each check is a small, named pattern; the
thresholds are module constants, and anything routine that trips one belongs in the
profile's `known_quirks`, not in a raised threshold.

Three of its checks lean on things outside the run:
- **The key-network check uses history.** Every call signed with a long-term key from a
  public address is recorded in the entity baseline as `EntityType.KEY_NETWORK`
  (`<key>|<ip>`, `store.key_network`). A new address is rated by the longest prefix it
  shares with any address the key used before (same /24 ignored, /16 LOW, else MEDIUM;
  /48 and /32 for IPv6). The check stays silent until that history exists.
- **DawnPatrol's own calls are left out** of the reconnaissance and sweep checks:
  `OWN_FOOTPRINT` lists the APIs its sources call, matched only for the access key in
  `DAWNPATROL_SOURCE_AWS_ACCESS_KEY_ID`. Anything else signed with that key counts.
- **Backup checks need S3 data events** (`docs/aws-setup.md`); without them they have
  nothing to read and stay quiet.

**`ioc_match`** (order 60) checks the run against operator-supplied indicator lists
(`DAWNPATROL_IOC_PATHS`, default `/etc/dawnpatrol/iocs`; formats in `iocs.py`). It reads
*every* distinct address and domain in the run, uncapped, because a list match is usually
one probe or one lookup, exactly what a top-N query drops first. Matching is in Python
(`IocSet.match_ips` / `match_domains`), so CIDR ranges, subdomains and suffixes cost
nothing extra; only the matched values go back to the database for detail. With no lists
present it emits nothing at all.

**`baseline_delta`** (order 900) runs last, after every other analyzer, so it can
compare this run's own metrics against history. It's the one analyzer whose entire job
is auditing the analysis itself rather than the network: a metric that moved by an order
of magnitude is flagged as a likely collection defect, not a security event, since that
shift is far more often a source outage or a query bug than something that actually
happened on the wire.

## Walkthrough: `firewall_patterns.py`

Four behavioral shapes, classified from local evidence alone - reputation is applied
later, by the agent, and can only corroborate, never lead:

| Shape | Signature | Taxonomy |
|---|---|---|
| Persistent prober | one source, ≤3 ports, ≥50 hits, ≥2h, ≥70% concentration on one port | `scan.persistent_prober` |
| Mass scanner sweep | ≥15 sources in a /24, ≤4 hits/source average | `scan.mass_sweep` |
| Stepped-TTL probe | UDP, TTL ≤8 stepping by ≥4 across ≥10 hits | `scan.stepped_ttl` |
| Conntrack return | TCP sourced from port 80/443, benign by construction | no signal - just a metric and a note |

Sweep members are computed first and excluded from prober classification (`sweep_members`
in the code), so a scanner sweep never gets double-reported as forty individual probers.
Attack-surface ports (`profile.policy.attack_surface_ports`) raise a prober's severity
from LOW to MEDIUM - the only place policy from `profile.yml` feeds directly into a
severity hint.

## Build your own

Copy `dawnpatrol/analyzers/TEMPLATE.py`. The whole job is: query, decide, emit.

```python
class NewTLDAnalyzer(Analyzer):
    name = "new_tld_watch"
    requires_kinds = frozenset({EventKind.DNS})

    def run(self, q, profile, baseline) -> AnalyzerResult:
        r = AnalyzerResult(analyzer=self.name)
        domains = q.distinct_values("domain", limit=5000)
        tlds = {d.rsplit(".", 1)[-1] for d in domains if d}
        novel_tlds = baseline.novel(EntityType.DOMAIN, list(tlds))   # illustrative;
        # in practice you'd track TLDs as their own entity type or a dedicated table
        ...
        return r
```

Real advice, not boilerplate:

- **Emit a `Metric` even when nothing interesting happened.** A section with zero
  metrics renders as "no data for this section," which reads as a collection failure to
  someone glancing at the report. A metric of `0` with a clear label reads as "checked,
  clean."
- **Put judgment calls in `evidence` as numbers, not in `title` as adjectives.** The
  model decides whether `port_concentration: 0.94` is alarming; your job is to compute
  0.94 correctly and consistently, every day.
- **Use `order` only when you genuinely depend on another analyzer's side effects**
  (`firewall_patterns` runs at `order=20`, before analyzers that assume sweep membership
  is already known). Most analyzers don't need to care.
- **Never raise on empty input.** `applicable()` already skips your analyzer when its
  `requires_kinds` aren't present; inside `run()`, an empty result set is a normal day,
  not an error.

### Wire it up and test it

```bash
dawnpatrol run --stop-after analyze   # see your new signals/metrics, zero API spend
```

Add a test in `tests/test_analyzers.py`: build a synthetic `Event` list with a known,
deliberately-planted pattern (see `tests/conftest.py::make_events` for the existing
shapes - a sweep, a persistent prober, conntrack return, ordinary DNS, a beacon), run
your analyzer against it directly, and assert the expected signal appears with the
expected taxonomy. No database, no fixtures, no cost.
