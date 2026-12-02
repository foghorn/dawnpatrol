"""Pipeline orchestration.

Ten stages, of which exactly one calls a model. Every stage records its outcome,
so a failed run is debuggable from the database without re-running it - which
matters when a run costs money and takes minutes.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from . import analyzers as analyzers_pkg
from . import crawlers
from . import enrichment as enrichment_pkg
from . import outputs as outputs_pkg
from . import sources as sources_pkg
from .adjudicate import (
    Adjudicator,
    parse_actions,
    parse_detection_gaps,
    parse_trends,
    parse_watchlist,
    parse_watchlist_removals,
    scan_for_secrets,
)
from .agent.harness import Harness, HarnessResult
from .analyzers.base import Analyzer
from .analyzers.baseline import Baseline
from .canary import CANARY_SOURCE, CanaryRunner
from .config import Settings
from .context import RunContext, new_run_id
from .enrichment.base import Enricher
from .enrichment.broker import EnrichmentBroker
from .models import (
    UTC,
    CollectionResult,
    DeliveryResult,
    EventKind,
    Metric,
    Report,
    Signal,
    SourceHealth,
    Status,
    Window,
)
from .outputs.base import Output
from .profile import Profile
from .progress import RunProgress
from .providers.registry import build_provider
from .query import EventQuery
from .registry import discover, env_satisfied
from .render import render as render_with
from .sources.base import Source
from .store import Store, entity_pairs_from_events
from .verify import classify

log = logging.getLogger(__name__)

STOP_STAGES = ["collect", "verify", "persist", "analyze", "investigate",
               "adjudicate", "render", "deliver"]


@dataclass
class RunOutcome:
    report: Report | None = None
    rendered: dict[str, str] = field(default_factory=dict)
    deliveries: list[DeliveryResult] = field(default_factory=list)
    error: str | None = None
    stopped_after: str = ""
    #: Set even when report is None (an early failure) - the one thing every
    #: outcome has, since start_run() writes the row before anything else runs.
    run_id: str = ""

    @property
    def ok(self) -> bool:
        return self.report is not None and self.error is None


class Runner:
    def __init__(self, settings: Settings, profile: Profile, store: Store) -> None:
        self.settings = settings
        self.profile = profile
        self.store = store
        self.canary = CanaryRunner(enabled=settings.canary_enabled)

    # ----- plugin loading ---------------------------------------------------- #

    def load_sources(self) -> list[Source]:
        chosen: list[Source] = []
        for cls in discover(sources_pkg, Source):
            if not self.settings.allowed("source", cls.name):
                continue
            satisfied, missing = env_satisfied(cls.requires_env)
            if not satisfied:
                log.info("source %s disabled (missing %s)", cls.name, ", ".join(missing))
                continue
            instance = cls()
            instance.configure(self.profile)
            chosen.append(instance)
        return chosen

    def load_analyzers(self) -> list[Analyzer]:
        found = [cls() for cls in discover(analyzers_pkg, Analyzer)
                 if self.settings.allowed("analyzer", cls.name)]
        return sorted(found, key=lambda a: (a.order, a.name))

    def load_enrichers(self) -> list[Enricher]:
        chosen: list[Enricher] = []
        for cls in discover(enrichment_pkg, Enricher):
            if not self.settings.allowed("enricher", cls.name):
                continue
            satisfied, missing = env_satisfied(cls.requires_env)
            if not satisfied:
                log.info("enricher %s disabled (missing %s)", cls.name, ", ".join(missing))
                continue
            chosen.append(cls())
        return chosen

    def load_outputs(self) -> list[Output]:
        chosen: list[Output] = []
        for cls in discover(outputs_pkg, Output):
            if not self.settings.allowed("output", cls.name):
                continue
            satisfied, missing = env_satisfied(cls.requires_env)
            if not satisfied:
                log.info("output %s disabled (missing %s)", cls.name, ", ".join(missing))
                continue
            instance = cls()
            instance.configure()
            chosen.append(instance)
        return chosen

    # ----- the pipeline -------------------------------------------------------- #

    def run(self, *, window_hours: int | None = None, dry_run: bool = False,
            stop_after: str = "", now: datetime | None = None,
            reuse_run_id: str | None = None, sources: list[str] | None = None,
            skip_outputs: frozenset[str] = frozenset(), trigger: str = "manual",
            fresh_run_id: str | None = None) -> RunOutcome:
        """Run the pipeline once, recording live progress (``progress.py``).

        ``trigger`` says what started it (scheduled, mcp, web, cli), for the
        progress view. ``fresh_run_id`` gives a new run a chosen id, so a caller
        that starts the run in the background can tell its user which one it is.
        """
        started = now or datetime.now(UTC)
        run_id = reuse_run_id or fresh_run_id or new_run_id(started)
        tracker = RunProgress(
            self.settings.data_dir, run_id=run_id, trigger=trigger,
            window_hours=window_hours or self.settings.window_hours, sources=sources,
            send_email="smtp" not in skip_outputs and not dry_run,
            redact=self.settings.secrets.redact)
        with tracker:
            outcome = self._run(window_hours=window_hours, dry_run=dry_run,
                                stop_after=stop_after, started=started, run_id=run_id,
                                reuse=reuse_run_id is not None, sources=sources,
                                skip_outputs=skip_outputs)
            report = outcome.report
            tracker.finish(status=report.status.value if report else None,
                           findings=report.finding_count if report else None,
                           error=outcome.error, stopped_after=outcome.stopped_after)
        return outcome

    def _run(self, *, window_hours: int | None, dry_run: bool, stop_after: str,
             started: datetime, run_id: str, reuse: bool, sources: list[str] | None,
             skip_outputs: frozenset[str]) -> RunOutcome:
        hours = window_hours or self.settings.window_hours
        window = Window.ending_now(hours, now=started)

        ctx = RunContext(
            run_id=run_id,
            started_at=started,
            window=window,
            settings=self.settings,
            profile=self.profile,
            store=self.store,
            run_number=self.store.next_run_number(),
            dry_run=dry_run,
        )
        outcome = RunOutcome(run_id=run_id)
        timings: dict[str, float] = {}

        log.info("run %s starting | window %s | %s", run_id, window,
                 "DRY RUN" if dry_run else "live")

        if not reuse:
            self.store.start_run(run_id, ctx.run_number, started, window)

        try:
            # 1-2 COLLECT
            with _timed(timings, "collect"):
                active_sources = self.load_sources()
                if sources is not None:
                    wanted = set(sources)
                    known = {s.name for s in active_sources}
                    unknown = wanted - known
                    active_sources = [s for s in active_sources if s.name in wanted]
                    if unknown:
                        outcome.error = (
                            f"requested source(s) not enabled: {', '.join(sorted(unknown))}. "
                            f"Enabled sources: {', '.join(sorted(known)) or '(none)'}"
                        )
                        self.store.finish_run(run_id, finished_at=datetime.now(UTC),
                                              error=outcome.error)
                        return outcome
                if not active_sources:
                    outcome.error = (
                        "no sources are enabled. Set the environment variables for at "
                        "least one source plugin (see `dawnpatrol list-plugins`)."
                    )
                    self.store.finish_run(run_id, finished_at=datetime.now(UTC),
                                          error=outcome.error)
                    return outcome
                results = self._collect(active_sources, ctx)

            # 3-4 VERIFY
            with _timed(timings, "verify"):
                health: list[SourceHealth] = []
                for source, result in results:
                    h = classify(source, result, ctx)
                    health.append(h)
                    log.info("source %s: %s (%d records, %.2fh)",
                             h.source, h.state, h.records, h.span_hours)
                self.store.save_health(run_id, health)

            if stop_after == "collect":
                return self._stop(outcome, "collect", timings, run_id)

            # 5 PERSIST
            with _timed(timings, "persist"):
                events = [e for _s, r in results for e in r.events]
                kinds = {e.kind for e in events}
                canary_events = self.canary.inject(window, kinds)
                ctx.canary_entities = self.canary.entity_values()
                stored = self.store.insert_events(run_id, events + canary_events)
                self.store.observe_entities(entity_pairs_from_events(events), started)
                log.info("persisted %d events (%d real, %d canary)",
                         stored, len(events), len(canary_events))

            if stop_after == "persist":
                return self._stop(outcome, "persist", timings, run_id)

            # 6 ANALYZE
            # Real analysis excludes canary events entirely, so synthetic
            # activity can never inflate a reported statistic.
            with _timed(timings, "analyze"):
                if any(e.kind == EventKind.HTTP for e in events):
                    state = crawlers.refresh(self.settings.data_dir)
                    log.info("crawler address lists: %s", state)
                query = EventQuery(self.store, run_id,
                                   exclude_sources={CANARY_SOURCE})
                baseline = Baseline(self.store, run_id)
                metrics, signals, notes = self._analyze(query, baseline)
                self.store.save_metrics(run_id, started, metrics)
                self.store.save_signals(run_id, signals)
                self._persist_ioc(query, run_id, started)

            # A second, tiny pass over canary events only proves the analyzer
            # chain still detects what it is designed to detect.
            canary_results = self._verify_canaries(run_id, baseline)
            self.store.save_canaries(run_id, canary_results)

            if stop_after == "analyze":
                outcome.report = self._skeleton(ctx, health, metrics, signals,
                                                canary_results, notes)
                return self._stop(outcome, "analyze", timings, run_id)

            # 7 INVESTIGATE
            with _timed(timings, "investigate"):
                analysis, harness_notes, usage, ai_used = self._investigate(
                    ctx, health, metrics, signals, notes, baseline
                )

            # 8 ADJUDICATE
            with _timed(timings, "adjudicate"):
                try:
                    report = self._adjudicate(
                        ctx, analysis, health, metrics, signals,
                        notes + harness_notes, canary_results, usage,
                    )
                except Exception as exc:  # noqa: BLE001
                    # The analysis already passed the format check, so this is a
                    # bug here rather than the model's doing. A statistics-only
                    # report still beats no report.
                    log.exception("could not build the report from the analysis")
                    analysis = None
                    report = self._adjudicate(
                        ctx, None, health, metrics, signals,
                        notes + harness_notes + [
                            f"The model's analysis could not be processed "
                            f"({type(exc).__name__}: {exc}), so this report is "
                            f"statistics-only."
                        ],
                        canary_results, usage,
                    )
                outcome.report = report
                kept = Counter(f.severity.label() for f in report.findings)
                log.info("adjudicate: %d finding(s) kept (%s), %d rejected, %d suppressed",
                         len(report.findings),
                         ", ".join(f"{n} {s}" for s, n in kept.most_common()) or "none",
                         len(report.rejected_findings), len(report.suppressed_findings))
                self.store.save_findings(run_id, started,
                                         report.findings + report.suppressed_findings)
                for update in parse_watchlist((analysis or {}).get("watchlist_updates")):
                    self.store.add_watch(update.entity_type, update.entity_value,
                                         update.reason, run_id, update.expires_days)
                for removal in parse_watchlist_removals(
                    (analysis or {}).get("watchlist_removals")
                ):
                    self.store.remove_watch(removal.entity_type, removal.entity_value)

            report.ai_model = ai_used.model if ai_used and not report.degraded else ""
            if analysis is None and self.settings.ai.enabled:
                report.analysis_failed = True
                report.analysis_error = next(
                    (n for n in harness_notes if n.startswith("AI analysis did not complete")),
                    "AI analysis did not complete")[:600]
            report.analysis_seconds = timings.get("investigate")

            if stop_after == "adjudicate":
                return self._stop(outcome, "adjudicate", timings, run_id)

            report.web_url = self.settings.web.public_url

            # 9 RENDER
            with _timed(timings, "render"):
                outputs = [o for o in self.load_outputs() if o.name not in skip_outputs]
                needed = {o.renderer for o in outputs} | {"plaintext"}
                for name in needed:
                    outcome.rendered[name] = render_with(name, report)
                leaks = scan_for_secrets(report, "\n".join(outcome.rendered.values()),
                                         self.settings.secrets)
                if leaks:
                    outcome.error = (f"delivery aborted: rendered report contains "
                                     f"configured secret value(s): {leaks}")
                    self.store.finish_run(run_id, finished_at=datetime.now(UTC),
                                          error=outcome.error)
                    return outcome

            if stop_after == "render":
                return self._stop(outcome, "render", timings, run_id)

            # 10 DELIVER
            with _timed(timings, "deliver"):
                outcome.deliveries = self._deliver(outputs, outcome.rendered, report, ctx)
                self.store.save_deliveries(run_id, outcome.deliveries)

            # 11 CHECKPOINT
            purged = self.store.purge()
            if purged:
                log.info("retention purge: %s", purged)

            self.store.finish_run(
                run_id,
                finished_at=datetime.now(UTC),
                status=report.status.value,
                finding_count=report.finding_count,
                degraded=report.degraded,
                # The model that actually produced the analysis, which differs
                # from the active one when a fallback ran.
                model=(ai_used or self.settings.ai).model,
                provider=(ai_used or self.settings.ai).provider,
                input_tokens=usage.input_tokens,
                output_tokens=usage.output_tokens,
                cache_read_tokens=usage.cache_read_tokens,
                cost_usd=usage.cost_usd,
                stages=timings,
            )
            log.info("run %s finished: %s, %d finding(s), est. $%.3f",
                     run_id, report.status.value, report.finding_count, usage.cost_usd)

        except Exception as exc:  # noqa: BLE001 - a crashed run must still be recorded
            log.exception("run %s failed", run_id)
            outcome.error = f"{type(exc).__name__}: {exc}"
            self.store.finish_run(run_id, finished_at=datetime.now(UTC),
                                  error=outcome.error, stages=timings)
        return outcome

    # ----- stages ---------------------------------------------------------------- #

    def _collect(self, sources: list[Source],
                 ctx: RunContext) -> list[tuple[Source, CollectionResult]]:
        """Sources run concurrently; each is isolated so one failure is not fatal."""
        results: list[tuple[Source, CollectionResult]] = []

        def one(source: Source) -> tuple[Source, CollectionResult]:
            log.info("source %s: collecting", source.name)
            start = time.monotonic()
            try:
                result = source.collect(ctx.window, ctx)
                log.info("source %s: collected %d record(s) in %s (%d page(s)/file(s)%s)",
                         source.name, result.count, _elapsed(time.monotonic() - start),
                         result.pages, f", {len(result.errors)} error(s)"
                         if result.errors else "")
                return source, result
            except Exception as exc:  # noqa: BLE001
                log.exception("source %s raised", source.name)
                return source, CollectionResult(
                    source=source.name, requested_window=ctx.window,
                    window=source.effective_window(ctx.window),
                    errors=[f"{type(exc).__name__}: {exc}"], complete=False,
                )

        with ThreadPoolExecutor(max_workers=min(8, len(sources))) as pool:
            for pair in pool.map(one, sources):
                results.append(pair)
        return results

    def _analyze(self, query: EventQuery,
                 baseline: Baseline) -> tuple[list[Metric], list[Signal], list[str]]:
        kinds = query.kinds_present()
        sources = query.sources_present()
        metrics: list[Metric] = []
        signals: list[Signal] = []
        notes: list[str] = []
        results = []

        for analyzer in self.load_analyzers():
            if not analyzer.applicable(kinds, sources):
                log.debug("analyzer %s not applicable", analyzer.name)
                continue
            start = time.monotonic()
            try:
                result = analyzer.run(query, self.profile, baseline)
                log.info("analyzer %s: %d signal(s), %d metric(s) in %s", analyzer.name,
                         len(result.signals), len(result.metrics),
                         _elapsed(time.monotonic() - start))
            except Exception as exc:  # noqa: BLE001 - one bad analyzer is not fatal
                log.exception("analyzer %s raised", analyzer.name)
                notes.append(f"analyzer {analyzer.name} failed: {type(exc).__name__}: {exc}")
                continue
            results.append(result)
            metrics.extend(result.metrics)
            signals.extend(result.signals)
            notes.extend(result.notes)

        self.canary.mark_signals(results)
        prior = baseline.prior_metrics
        for metric in metrics:
            if metric.prior is None and metric.key in prior:
                metric.prior = prior[metric.key]
        log.info("analysis: %d metrics, %d signals from %d analyzers",
                 len(metrics), len(signals), len(results))
        return metrics, signals, notes

    def _verify_canaries(self, run_id: str, baseline: Baseline) -> list[Any]:
        """Run the applicable analyzers over canary events alone.

        Cheap (a few hundred synthetic rows) and completely isolated: canary
        signals never enter the report, and canary events never enter a metric.
        """
        if not self.canary.enabled or not self.canary.tokens:
            return []
        q = EventQuery(self.store, run_id, only_sources={CANARY_SOURCE})
        kinds = q.kinds_present()
        signals: list[Signal] = []
        for analyzer in self.load_analyzers():
            if not analyzer.applicable(kinds, {CANARY_SOURCE}):
                continue
            try:
                result = analyzer.run(q, self.profile, baseline)
            except Exception as exc:  # noqa: BLE001
                log.warning("analyzer %s raised during canary verification: %s",
                            analyzer.name, exc)
                continue
            for signal in result.signals:
                signal.is_canary = True
            signals.extend(result.signals)
        return self.canary.verify(signals)

    def _persist_ioc(self, query: EventQuery, run_id: str, day: datetime) -> None:
        """Narrow long-term slice: small rows, long life, retroactive hunting."""
        try:
            dns_rows = [r for r in query.dns_pairs_for_ioc() if r[1]]
            if dns_rows:
                self.store.save_ioc_dns(run_id, day, dns_rows)
            flow_rows = [r for r in query.flow_pairs_for_ioc()
                         if r[1] and self.profile.is_external(r[1])]
            if flow_rows:
                self.store.save_ioc_flow(run_id, day, flow_rows)
        except Exception as exc:  # noqa: BLE001
            log.warning("IOC slice persistence failed: %s", exc)

    # ----- re-analysis of a stored run --------------------------------------------- #

    def reanalyze(self, run_id: str, *, send_email: bool = False,
                  trigger: str = "cli") -> RunOutcome:
        """Run the analysis again for a stored run, from that run's own stored
        events, signals, statistics, source health and self-test results.

        For a run whose AI analysis failed (or was poor): nothing is collected
        again, so it works however long ago the run was, as long as its raw
        events are within DAWNPATROL_RETENTION_RAW_DAYS. The run keeps its id;
        its report files are rewritten (the first version is kept as
        ``report-<id>.original.<ext>``), its database record is updated, and the
        report says it was re-analysed. Email is sent only with ``send_email``.
        """
        outcome = RunOutcome(run_id=run_id)
        tracker = RunProgress(self.settings.data_dir, run_id=run_id, trigger=f"reanalysis ({trigger})",
                              send_email=send_email, redact=self.settings.secrets.redact)
        with tracker:
            try:
                outcome = self._reanalyze(run_id, send_email=send_email)
            except Exception as exc:  # noqa: BLE001 - reported, never raised
                log.exception("re-analysis of %s failed", run_id)
                outcome.error = f"{type(exc).__name__}: {exc}"
            report = outcome.report
            tracker.finish(status=report.status.value if report else None,
                           findings=report.finding_count if report else None,
                           error=outcome.error)
        return outcome

    def _reanalyze(self, run_id: str, *, send_email: bool) -> RunOutcome:
        import json

        from sqlalchemy import select

        from . import schema as S
        from .devices import DeviceDirectory
        from .models import CanaryResult, Entity, EntityType, HealthState, Severity

        outcome = RunOutcome(run_id=run_id)
        with self.store.engine.connect() as conn:
            run = conn.execute(select(S.runs).where(S.runs.c.run_id == run_id)).mappings().first()
            if run is None:
                outcome.error = f"no run {run_id!r}"
                return outcome
            metric_rows = conn.execute(select(S.metrics).where(S.metrics.c.run_id == run_id)).mappings().all()
            health_rows = conn.execute(select(S.source_health).where(
                S.source_health.c.run_id == run_id)).mappings().all()
            canary_rows = conn.execute(select(S.canaries).where(S.canaries.c.run_id == run_id)).mappings().all()

        def aware(dt: datetime) -> datetime:
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)

        started = aware(run["started_at"])
        window = Window(start=aware(run["window_start"]), end=aware(run["window_end"]))
        query = EventQuery(self.store, run_id, exclude_sources={CANARY_SOURCE})
        if not query.count():
            outcome.error = (f"run {run_id} has no stored events left (raw retention is "
                             f"{self.settings.retention.raw_days} days), so it can't be re-analysed")
            return outcome

        report_dir = self.settings.output_dir / started.strftime("%Y-%m-%d")
        old_json = report_dir / f"report-{run_id}.json"
        old = json.loads(old_json.read_text(encoding="utf-8")) if old_json.is_file() else {}
        for path in report_dir.glob(f"report-{run_id}.*"):
            if ".original." in path.name:
                continue
            keep = path.with_name(f"report-{run_id}.original{path.suffix}")
            if not keep.exists():
                keep.write_bytes(path.read_bytes())

        devices = DeviceDirectory()
        for d in old.get("devices") or []:
            for src in d.get("sources") or ["report"]:
                devices.update(d.get("ip") or "", source=src, role=(d.get("roles") or [""])[0],
                               **{k: d.get(k) for k in ("hostname", "hardware", "os", "version",
                                                        "status", "location", "mac",
                                                        "uptime_seconds")})
        ctx = RunContext(run_id=run_id, started_at=started, window=window,
                         settings=self.settings, profile=self.profile, store=self.store,
                         run_number=run["run_number"], devices=devices)
        baseline = Baseline(self.store, run_id)
        timings: dict[str, float] = {}

        # Statistics keep the values recorded at the time; the database keeps no
        # labels, so those come from re-running the analyzers over the same events.
        with _timed(timings, "analyze"):
            fresh, _signals, _notes = self._analyze(query, baseline)
        labels = {m.key: m for m in fresh}
        priors = {m.get("key"): m.get("prior") for m in old.get("metrics") or []}
        metrics: list[Metric] = []
        for r in metric_rows:
            ref = labels.get(r["key"])
            metrics.append(Metric(
                key=r["key"], value=r["value_num"] if r["value_num"] is not None else r["value_text"],
                section=r["section"] or "general", unit=r["unit"],
                label=ref.label if ref else None,
                prior=priors.get(r["key"], ref.prior if ref else None)))

        # Signals as stored at the time: regenerating them now would lose the
        # ones based on novelty, since that run's entities are no longer new.
        signals: list[Signal] = []
        for s in self.store.signals_for(run_id):
            ents = []
            for e in s.get("entities") or []:
                try:
                    ents.append(Entity(EntityType(e["type"]), e["value"], e.get("role", "")))
                except (KeyError, ValueError):
                    continue
            signals.append(Signal(id=s["signal_id"], analyzer=s["analyzer"], title=s["title"] or "",
                                  taxonomy=s["taxonomy"] or "",
                                  severity_hint=Severity(int(s["severity_hint"] or 0)),
                                  confidence=float(s["confidence"] or 0.5), entities=ents,
                                  evidence=s.get("evidence") or {}))
        health = [SourceHealth(
            source=h["source"], state=HealthState(h["state"]), records=h["records"] or 0,
            unique_records=h["unique_records"] or 0, reported_total=h["reported_total"],
            span_hours=h["span_hours"] or 0.0, requested_hours=h["requested_hours"] or 0.0,
            pages=h["pages"] or 0, notes=json.loads(h["notes_json"] or "[]"))
            for h in health_rows]
        canaries = [CanaryResult(name=c["canary"], detected=bool(c["detected"]),
                                 detail=c["detail"] or "") for c in canary_rows]
        notes = [n for n in old.get("data_quality") or []
                 if not n.startswith("AI analysis did not complete") and "live lookups" not in n
                 and not n.startswith("Re-analysed on ")]
        log.info("re-analysing %s: %d signals, %d metrics, %d sources, window %s",
                 run_id, len(signals), len(metrics), len(health), window)

        with _timed(timings, "investigate"):
            analysis, harness_notes, usage, ai_used = self._investigate(
                ctx, health, metrics, signals, notes, baseline)
        with _timed(timings, "adjudicate"):
            stamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M")
            redo = (f"Re-analysed on {stamp} UTC from this run's stored events and signals; "
                    f"the original report is kept as report-{run_id}.original.*.")
            report = self._adjudicate(ctx, analysis, health, metrics, signals,
                                      notes + harness_notes + [redo], canaries, usage)
            outcome.report = report
            self.store.replace_findings(run_id, started,
                                        report.findings + report.suppressed_findings)
            report.ai_model = ai_used.model if ai_used and not report.degraded else ""
            if analysis is None and self.settings.ai.enabled:
                report.analysis_failed = True
                report.analysis_error = next(
                    (n for n in harness_notes if n.startswith("AI analysis did not complete")),
                    "AI analysis did not complete")[:600]
            report.analysis_seconds = timings.get("investigate")
            report.web_url = self.settings.web.public_url
        with _timed(timings, "render"):
            skip = frozenset() if send_email else frozenset({"smtp"})
            outputs = [o for o in self.load_outputs() if o.name not in skip]
            for name in {o.renderer for o in outputs} | {"plaintext"}:
                outcome.rendered[name] = render_with(name, report)
            leaks = scan_for_secrets(report, "\n".join(outcome.rendered.values()),
                                     self.settings.secrets)
            if leaks:
                outcome.error = (f"re-analysis not delivered: rendered report contains "
                                 f"configured secret value(s): {leaks}")
                return outcome
        with _timed(timings, "deliver"):
            outcome.deliveries = self._deliver(outputs, outcome.rendered, report, ctx)
        ai = ai_used or self.settings.ai
        self.store.finish_run(run_id, status=report.status.value,
                              finding_count=report.finding_count, degraded=report.degraded,
                              model=ai.model, provider=ai.provider,
                              input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
                              cache_read_tokens=usage.cache_read_tokens, cost_usd=usage.cost_usd,
                              error=None)
        log.info("re-analysis of %s finished: %s, %d finding(s)", run_id,
                 report.status.value, report.finding_count)
        return outcome

    def _investigate(self, ctx, health, metrics, signals, notes, baseline):
        """Run the analysis on the active model, falling back in order through
        DAWNPATROL_AI_FALLBACK when one fails.

        Returns the analysis, notes for the report, usage summed over every
        attempt, and the model config that produced the analysis (None when
        none did).
        """
        from .models import TokenUsage

        usage = TokenUsage()
        if not self.settings.ai.enabled:
            return (None, ["AI analysis is disabled; this is a statistics-only report."],
                    usage, None)

        enrichers = self.load_enrichers()
        broker = EnrichmentBroker(enrichers, self.store, self.profile,
                                  enabled=self.settings.enrichment_enabled)
        chain = self.settings.ai_chain
        failures: list[str] = []
        extra: list[str] = []
        #: A model that got as far as submitting, but whose analysis never passed
        #: the format check: (author label, author config, attempt, problems).
        #: Later models only reformat it - the investigation is not redone.
        rejected: tuple[str, Any, dict, list[str]] | None = None
        for attempt, (name, ai) in enumerate(chain):
            # The cost ceiling covers the whole run, so a fallback only gets
            # what the failed attempts left of it.
            if ai.max_cost_usd > 0:
                remaining = ai.max_cost_usd - usage.cost_usd
                if remaining <= 0:
                    failures.append(f"{name}: not tried, the run's cost ceiling is spent")
                    break
                ai = replace(ai, max_cost_usd=remaining)
            label = f"{name} ({ai.provider}/{ai.model})"

            try:
                provider = build_provider(ai)
            except Exception as exc:  # noqa: BLE001
                result = HarnessResult(error=f"provider could not be built: {exc}")
            else:
                harness = Harness(provider=provider, settings=self.settings, ai=ai,
                                  store=self.store, profile=self.profile, broker=broker)
                if rejected is not None:
                    result = harness.reformat(ctx=ctx, signals=signals, baseline=baseline,
                                              attempt=rejected[2], problems=rejected[3],
                                              author=rejected[0])
                else:
                    result = harness.run(ctx=ctx, health=health, metrics=metrics,
                                         signals=signals, notes=notes, baseline=baseline)
            usage.add(result.usage)

            if result.ok and rejected is not None:
                extra.append(
                    f"The analysis below was written by {rejected[0]}; its submission "
                    f"did not match the required format, so {label} reformatted it "
                    f"without re-running the investigation."
                )
                extra.extend(result.notes)
                extra.append(broker.stats.summary())
                return result.analysis, extra, usage, rejected[1]

            if result.ok:
                if failures:
                    extra.append(
                        f"The analysis below came from fallback model {label}, because "
                        f"{'; '.join(failures)}."
                    )
                extra.extend(result.notes)
                extra.append(broker.stats.summary())
                return result.analysis, extra, usage, ai

            if rejected is not None:
                failures.append(f"{label} could not reformat it: {str(result.error)[:300]}")
                log.error("reformatting on %s failed: %s", label, result.error)
            else:
                failures.append(f"{label} failed: {str(result.error)[:300]}")
                log.error("analysis on %s failed: %s", label, result.error)
                if result.rejected_submission is not None:
                    rejected = (label, ai, result.rejected_submission, result.format_problems)
            if result.budget_exceeded:
                # Hitting the ceiling is not a provider failure, and falling back
                # would only spend more.
                extra.extend(result.notes)
                break
            if attempt + 1 < len(chain):
                log.warning("%s AI model %s",
                            "handing the analysis to be reformatted by" if rejected
                            else "falling back to", chain[attempt + 1][0])

        extra.append(broker.stats.summary())
        extra.append(
            f"AI analysis did not complete ({'; '.join(failures)}). The statistics and "
            f"signals below are unaffected; only the narrative is missing."
        )
        return None, extra, usage, None

    def _adjudicate(self, ctx, analysis, health, metrics, signals, notes,
                    canary_results, usage) -> Report:
        # Findings may cite raw events, but only real ones from this run:
        # canary events are synthetic and never count as evidence.
        real_events = EventQuery(self.store, ctx.run_id, exclude_sources={CANARY_SOURCE})
        adjudicator = Adjudicator(self.profile, signals, event_lookup=real_events.existing_ids)
        data = analysis or {}

        findings = adjudicator.build_findings(data.get("findings") or [])
        suppressions = self.store.active_suppressions()
        kept, hidden, matched = adjudicator.apply_suppressions(findings, suppressions)
        for suppression_id in matched:
            self.store.bump_suppression(suppression_id)

        canaries_ok = all(c.detected for c in canary_results) if canary_results else True
        status = Adjudicator.rollup(kept, canaries_ok=canaries_ok)

        quality = list(notes)
        quality.extend(str(n) for n in (data.get("data_quality_notes") or []))
        quality.extend(adjudicator.adjustments)
        if not canaries_ok:
            failed = [c.name for c in canary_results if not c.detected]
            quality.insert(0, (
                f"DETECTION SELF-TEST FAILED for {', '.join(failed)}. The pipeline did "
                f"not detect synthetic activity it is designed to detect. Treat this "
                f"run's GREEN/AMBER assessment as unverified and investigate the "
                f"analyzer chain."
            ))

        return Report(
            run_id=ctx.run_id,
            generated_at=ctx.started_at,
            window=ctx.window,
            status=status,
            findings=kept,
            suppressed_findings=hidden,
            metrics=metrics,
            signals=[s for s in signals if not s.is_canary],
            health=health,
            devices=ctx.devices.to_bundle(),
            executive_summary=str(data.get("executive_summary") or ""),
            section_narratives=data.get("section_narratives") or {},
            trend_notes=parse_trends(data.get("trend_notes")),
            actions=parse_actions(data.get("recommended_actions")),
            data_quality=quality,
            detection_gaps=parse_detection_gaps(data.get("detection_gaps")),
            rejected_findings=adjudicator.rejections,
            canaries=canary_results,
            usage=usage,
            degraded=analysis is None,
            site_name=self.profile.site_name,
        )

    def _deliver(self, outputs: list[Output], rendered: dict[str, str],
                 report: Report, ctx: RunContext) -> list[DeliveryResult]:
        results: list[DeliveryResult] = []
        for output in outputs:
            should, reason = output.should_run(report)
            if not should:
                log.info("output %s skipped: %s", output.name, reason)
                results.append(DeliveryResult(output=output.name, ok=True,
                                              skipped=True, detail=reason))
                continue
            body = rendered.get(output.renderer) or rendered["plaintext"]
            try:
                result = output.emit(body, report, ctx)
            except Exception as exc:  # noqa: BLE001
                log.exception("output %s raised", output.name)
                result = DeliveryResult(output=output.name, ok=False,
                                        detail=f"{type(exc).__name__}: {exc}"[:300])
            level = logging.INFO if result.ok else logging.ERROR
            log.log(level, "output %s: %s", output.name, result.detail)
            results.append(result)
        return results

    # ----- helpers ------------------------------------------------------------------ #

    def _skeleton(self, ctx, health, metrics, signals, canary_results, notes) -> Report:
        """Statistics-only report, for --stop-after analyze."""
        return Report(
            run_id=ctx.run_id, generated_at=ctx.started_at, window=ctx.window,
            status=Status.GREEN, metrics=metrics,
            signals=[s for s in signals if not s.is_canary],
            health=health, devices=ctx.devices.to_bundle(), canaries=canary_results,
            data_quality=list(notes), degraded=True, site_name=self.profile.site_name,
            executive_summary="Pipeline stopped before analysis (--stop-after analyze).",
        )

    def _stop(self, outcome: RunOutcome, stage: str, timings: dict[str, float],
              run_id: str) -> RunOutcome:
        outcome.stopped_after = stage
        self.store.finish_run(run_id, finished_at=datetime.now(UTC), stages=timings)
        log.info("stopped after stage '%s'", stage)
        return outcome


class _timed:
    def __init__(self, sink: dict[str, float], name: str) -> None:
        self.sink, self.name, self.start = sink, name, 0.0

    def __enter__(self) -> _timed:
        self.start = time.monotonic()
        log.info("stage %s: started", self.name)
        return self

    def __exit__(self, exc_type: Any, *exc: Any) -> None:
        self.sink[self.name] = round(time.monotonic() - self.start, 3)
        log.info("stage %s: %s %s", self.name, "failed after" if exc_type else "done in",
                 _elapsed(self.sink[self.name]))


def _elapsed(seconds: float) -> str:
    """``0.4s``, ``52s``, ``3m 07s``."""
    if seconds < 10:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(round(seconds)), 60)
    return f"{minutes}m {secs:02d}s" if minutes else f"{secs}s"
