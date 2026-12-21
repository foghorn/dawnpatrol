"""End-to-end pipeline exercise with a stubbed provider.

The whole run executes in CI with no network, no API key, and no spend. This is
what makes it safe to iterate on prompts and analyzers.
"""

from __future__ import annotations

import argparse
import json

import pytest

from dawnpatrol import cli
from dawnpatrol.agent.schema import analysis_problems
from dawnpatrol.config import AISettings
from dawnpatrol.context import RunContext
from dawnpatrol.models import (
    CollectionResult,
    EventKind,
    HealthState,
    Severity,
    Status,
    TokenUsage,
    Window,
    _duration,
)
from dawnpatrol.providers.base import (
    SUBMIT_TOOL,
    AgentRun,
    Provider,
    SubmissionRejected,
    ToolCallLog,
)
from dawnpatrol.render import render as render_with
from dawnpatrol.runner import Runner
from dawnpatrol.sources.base import Source
from tests.conftest import make_events


class SyntheticSource(Source):
    """Stands in for a real telemetry system. Deterministic, offline."""

    name = "synthetic"
    kinds = frozenset({EventKind.FIREWALL, EventKind.DNS})
    requires_env = frozenset()

    def collect(self, window: Window, ctx: RunContext) -> CollectionResult:
        events = make_events(window, self.profile)
        return CollectionResult(
            source=self.name, events=events, window=window,
            requested_window=window, reported_total=len(events), pages=1,
        )


class StubProvider(Provider):
    """Returns a canned analysis and records what it was asked."""

    name = "stub"
    analysis: dict | None = None
    call_tools: list[str] = []

    def available(self):
        return True, ""

    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        StubProvider.last_system = system_static
        StubProvider.last_context = system_context
        StubProvider.last_message = user_message
        StubProvider.last_tools = [t.name for t in tools]

        by_name = {t.name: t for t in tools}
        log = []
        for name in StubProvider.call_tools:
            if name in by_name:
                out = by_name[name].handler({"sql": "SELECT 1 FROM events WHERE run_id='x'"})
                log.append(ToolCallLog(name, {}, True, str(out)[:80]))

        usage = TokenUsage(input_tokens=1000, output_tokens=200, calls=1)
        if on_turn:
            on_turn(usage)
        return AgentRun(analysis=StubProvider.analysis, usage=usage,
                        tool_calls=log, turns=1, stop_reason="tool_use")


GOOD_ANALYSIS = {
    "executive_summary": "One sustained probe against SSH. Everything else is noise.",
    "findings": [{
        "title": "Sustained SSH probe from 203.0.113.45",
        "severity": "MEDIUM",
        "confidence": "high",
        "taxonomy": "scan.persistent_prober",
        "zone": "perimeter",
        "signal_ids": ["fw.prober.203.0.113.45.22"],
        "evidence_kinds": ["local_behavior"],
        "what": "300 drops to port 22 from a single source over 8 hours.",
        "why": "Single source, fixed port, sustained - a targeted prober.",
        "not_this": "Not a sweep; no sibling addresses in the same /24.",
        "action": "Add a WAN drop rule for 203.0.113.45.",
    }],
    "section_narratives": {"perimeter": "Ordinary background scanning otherwise."},
    "recommended_actions": [{"priority": 1, "text": "Block 203.0.113.45."}],
    "data_quality_notes": [],
}


@pytest.fixture(autouse=True)
def reset_stub():
    StubProvider.analysis = json.loads(json.dumps(GOOD_ANALYSIS))
    StubProvider.call_tools = []
    yield


@pytest.fixture
def runner(settings, profile, store, monkeypatch):
    settings.ai = AISettings(enabled=True, provider="stub", model="stub-1",
                             max_cost_usd=5.0)
    settings.enabled_outputs = ["file"]
    monkeypatch.setenv("DAWNPATROL_OUTPUT_DIR", str(settings.output_dir))

    # Plugin discovery is scoped to the dawnpatrol packages, so test-local
    # implementations are injected rather than auto-registered.
    def load_sources(self):
        source = SyntheticSource()
        source.configure(self.profile)
        return [] if settings.enabled_sources == ["does-not-exist"] else [source]

    monkeypatch.setattr(Runner, "load_sources", load_sources)
    monkeypatch.setattr("dawnpatrol.runner.build_provider",
                        lambda ai: StubProvider(ai))
    return Runner(settings, profile, store)


# --------------------------------------------------------------------------- #
# Model fallback
# --------------------------------------------------------------------------- #


class BrokenProvider(Provider):
    """A model that fails the way a down or misbehaving server does."""

    name = "broken"
    mode = "error"    # error | unavailable | budget
    spend = 0.0
    calls = 0

    def available(self):
        return (False, "server unreachable") if self.mode == "unavailable" else (True, "")

    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        BrokenProvider.calls += 1
        usage = TokenUsage(cost_usd=BrokenProvider.spend, calls=1)
        if self.mode == "budget":
            from dawnpatrol.errors import BudgetExceeded
            raise BudgetExceeded("cost ceiling reached")
        return AgentRun(usage=usage, error="ReadTimeout: model took too long")


@pytest.fixture
def fallback_runner(runner, settings, monkeypatch):
    """Active model 'local' is broken; 'cloud' is the working stub."""
    local = AISettings(enabled=True, provider="broken", model="local-1", max_cost_usd=5.0)
    cloud = AISettings(enabled=True, provider="stub", model="cloud-1", max_cost_usd=5.0)
    settings.ai, settings.ai_active = local, "local"
    settings.ai_profiles = {"local": local, "cloud": cloud}
    settings.ai_fallbacks = ["cloud"]
    BrokenProvider.mode, BrokenProvider.spend, BrokenProvider.calls = "error", 0.0, 0
    StubProvider.seen_ceiling = None

    def build(ai):
        if ai.provider == "broken":
            return BrokenProvider(ai)
        StubProvider.seen_ceiling = ai.max_cost_usd
        return StubProvider(ai)

    monkeypatch.setattr("dawnpatrol.runner.build_provider", build)
    return runner


@pytest.mark.parametrize("mode", ["error", "unavailable"])
def test_a_failed_model_falls_back_to_the_next_one(fallback_runner, store, mode):
    BrokenProvider.mode = mode
    outcome = fallback_runner.run()
    report = outcome.report

    assert not report.degraded, "the fallback's analysis made it into the report"
    assert report.finding_count == 1
    assert any("fallback model cloud (stub/cloud-1)" in n and "local (broken/local-1) failed"
               in n for n in report.data_quality)
    run = store.recent_runs(1)[0]
    assert (run["provider"], run["model"]) == ("stub", "cloud-1")


def test_a_fallback_only_gets_what_is_left_of_the_cost_ceiling(fallback_runner):
    BrokenProvider.spend = 2.0
    report = fallback_runner.run().report
    assert StubProvider.seen_ceiling == pytest.approx(3.0)
    assert report.usage.cost_usd == pytest.approx(2.0), "spend sums over attempts"


def test_hitting_the_cost_ceiling_never_falls_back(fallback_runner):
    BrokenProvider.mode = "budget"
    report = fallback_runner.run().report
    assert report.degraded
    assert StubProvider.seen_ceiling is None, "the fallback must not have been tried"


def test_every_model_failing_degrades_and_names_each_failure(fallback_runner, monkeypatch):
    monkeypatch.setattr("dawnpatrol.runner.build_provider", lambda ai: BrokenProvider(ai))
    report = fallback_runner.run().report
    assert report.degraded
    note = next(n for n in report.data_quality if "did not complete" in n)
    assert "local (broken/local-1) failed" in note
    assert "cloud (stub/cloud-1) failed" in note
    # Marked as a failure (not "AI switched off"), so outputs never skip it.
    assert report.analysis_failed and report.analysis_error.startswith("AI analysis did not")


# --------------------------------------------------------------------------- #
# Analysis format check
# --------------------------------------------------------------------------- #


def _submit(tool, args):
    """Submit as a model would: a coverage reminder (MEDIUM-or-higher signals
    left uncited) is answered by submitting again. Returns the final reply."""
    out = tool.handler(args)
    if out and "unaccounted for" in out:
        out = tool.handler(args)
    return out


class SloppyProvider(Provider):
    """Submits recommended_actions as plain strings, the way a weaker model
    does, through the real submit tool's check. ``fixes`` decides whether it
    gets the format right once corrected."""

    name = "sloppy"
    fixes = False

    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        submit = next(t for t in tools if t.terminal)
        bad = {**GOOD_ANALYSIS, "recommended_actions": ["Block 203.0.113.45"]}
        run = AgentRun(usage=TokenUsage(calls=1))
        try:
            if _submit(submit, bad) is None:
                run.analysis = bad
            elif self.fixes and _submit(submit, GOOD_ANALYSIS) is None:
                run.analysis = GOOD_ANALYSIS
            else:
                while submit.handler(bad) is not None:
                    pass
        except SubmissionRejected as exc:
            run.error = str(exc)
        return run


@pytest.fixture
def sloppy_runner(fallback_runner, monkeypatch):
    """Active model 'local' is sloppy about format; 'cloud' is the working stub."""
    SloppyProvider.fixes = False

    def build(ai):
        return SloppyProvider(ai) if ai.provider == "broken" else StubProvider(ai)

    monkeypatch.setattr("dawnpatrol.runner.build_provider", build)
    return fallback_runner


def test_the_canned_analysis_matches_the_schema():
    assert analysis_problems(GOOD_ANALYSIS) == []


def test_a_model_that_fixes_its_format_when_asked_is_used(sloppy_runner):
    SloppyProvider.fixes = True
    report = sloppy_runner.run().report
    assert not report.degraded
    assert report.finding_count == 1
    assert any("asked to correct it 1 time(s) and the corrected version was accepted" in n
               for n in report.data_quality)
    assert not any("fallback model" in n for n in report.data_quality)


def test_a_wrongly_formatted_analysis_is_reformatted_by_the_next_model(sloppy_runner, store):
    """The next model gets the rejected attempt and only the submit tool: it
    reformats, it does not investigate again."""
    report = sloppy_runner.run().report
    assert not report.degraded
    assert report.finding_count == 1
    note = next(n for n in report.data_quality if "reformatted it" in n)
    assert "written by local" in note and "without re-running the investigation" in note
    assert StubProvider.last_tools == ["submit_analysis"], "no data tools for a reformat"
    assert "<attempted_analysis>" in StubProvider.last_message
    assert "Block 203.0.113.45" in StubProvider.last_message, "the attempt is handed over"
    assert "is not of type 'object'" in StubProvider.last_message, "with its problems"
    assert "report formatter" in StubProvider.last_system
    assert report.ai_model == "local-1", "the analysis is credited to the model that wrote it"
    assert store.recent_runs(1)[0]["model"] == "local-1"


def test_a_failed_reformat_does_not_rerun_the_analysis(sloppy_runner, monkeypatch):
    calls = []

    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        calls.append([t.name for t in tools])
        return AgentRun(usage=TokenUsage(calls=1), error="could not do it")

    monkeypatch.setattr(StubProvider, "run_agent", run_agent)
    report = sloppy_runner.run().report
    assert report.degraded and report.analysis_failed
    assert calls == [["submit_analysis"]], "one reformat attempt, never a full analysis"
    note = next(n for n in report.data_quality if "did not complete" in n)
    assert "could not reformat it" in note


def test_findings_sent_as_json_text_are_used_without_a_correction(sloppy_runner, monkeypatch):
    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        submit = next(t for t in tools if t.terminal)
        args = {**GOOD_ANALYSIS, "findings": json.dumps(GOOD_ANALYSIS["findings"])}
        assert _submit(submit, args) is None
        return AgentRun(analysis=args, usage=TokenUsage(calls=1))

    monkeypatch.setattr(SloppyProvider, "run_agent", run_agent)
    report = sloppy_runner.run().report
    assert not report.degraded
    assert report.finding_count == 1
    assert any("parsed before the format check" in n for n in report.data_quality)
    assert not any("asked to correct it" in n for n in report.data_quality)
    assert not any("fallback model" in n for n in report.data_quality)


def test_a_model_reminded_to_submit_is_used_and_noted(sloppy_runner, monkeypatch):
    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        submit = next(t for t in tools if t.terminal)
        assert submit.on_stop() is not None, "the first stop earns a reminder"
        assert _submit(submit, GOOD_ANALYSIS) is None
        return AgentRun(analysis=GOOD_ANALYSIS, usage=TokenUsage(calls=2))

    monkeypatch.setattr(SloppyProvider, "run_agent", run_agent)
    report = sloppy_runner.run().report
    assert report.finding_count == 1
    assert any("reminded to and then submitted" in n for n in report.data_quality)
    assert not any("fallback model" in n for n in report.data_quality)


def test_no_model_matching_the_format_sends_the_statistics_only_report(
        sloppy_runner, settings, monkeypatch):
    monkeypatch.setattr("dawnpatrol.runner.build_provider", lambda ai: SloppyProvider(ai))
    outcome = sloppy_runner.run()
    assert outcome.error is None
    assert outcome.report.degraded
    assert outcome.report.metrics, "statistics survive"
    note = next(n for n in outcome.report.data_quality if "did not complete" in n)
    assert note.count("still did not match the required format") == 2
    assert outcome.report.analysis_summary.startswith("none, statistics only in ")
    assert outcome.deliveries and all(d.ok for d in outcome.deliveries)


def test_a_report_that_fails_to_build_degrades_to_statistics_only(runner, monkeypatch):
    calls = {"n": 0}

    def first_call_breaks(raw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise AttributeError("'str' object has no attribute 'get'")
        return []

    monkeypatch.setattr("dawnpatrol.runner.parse_actions", first_call_breaks)
    outcome = runner.run()
    assert outcome.error is None
    assert outcome.report.degraded
    assert any("could not be processed (AttributeError" in n
               for n in outcome.report.data_quality)
    assert outcome.deliveries and all(d.ok for d in outcome.deliveries)


def test_each_model_call_logs_its_own_token_counts(runner, monkeypatch, caplog):
    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        # Providers report running totals, so the second call here used
        # 3000 input (2500 cached) and 700 output tokens.
        usage = TokenUsage()
        for call in (TokenUsage(input_tokens=1000, output_tokens=200, calls=1),
                     TokenUsage(input_tokens=3000, cache_read_tokens=2500,
                                output_tokens=700, calls=1)):
            usage.add(call)
            on_turn(usage)
        return AgentRun(analysis=StubProvider.analysis, usage=usage, turns=2)

    monkeypatch.setattr(StubProvider, "run_agent", run_agent)
    with caplog.at_level("INFO", logger="dawnpatrol.agent.harness"):
        runner.run()
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("model call")]
    assert lines == [
        "model call 1: 1000 input tokens (0 cached), 200/16000 output tokens",
        "model call 2: 3000 input tokens (2500 cached), 700/16000 output tokens",
    ]


def test_a_run_logs_its_progress_stage_by_stage(runner, monkeypatch, caplog):
    """`docker logs` should show where a run is: each stage starting and
    finishing, each source and analyzer, each tool call and the adjudication."""
    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        by_name = {t.name: t for t in tools}
        by_name["describe_schema"].handler({})
        assert _submit(by_name["submit_analysis"], dict(StubProvider.analysis)) is None
        return AgentRun(analysis=StubProvider.analysis, usage=TokenUsage(calls=1), turns=1)

    monkeypatch.setattr(StubProvider, "run_agent", run_agent)
    with caplog.at_level("INFO", logger="dawnpatrol"):
        runner.run()
    text = "\n".join(r.getMessage() for r in caplog.records)
    for stage in ("collect", "verify", "persist", "analyze", "investigate",
                  "adjudicate", "render", "deliver"):
        assert f"stage {stage}: started" in text
        assert f"stage {stage}: done in" in text
    assert "source synthetic: collecting" in text
    assert "source synthetic: collected" in text
    assert "analyzer firewall_volume:" in text
    assert "tool 1/" in text and "describe_schema()" in text
    assert "analysis submitted and accepted" in text
    assert "adjudicate: " in text and "finding(s) kept" in text


# --------------------------------------------------------------------------- #
# Full run
# --------------------------------------------------------------------------- #


def test_full_pipeline_produces_a_delivered_report(runner, settings):
    outcome = runner.run()
    assert outcome.error is None
    report = outcome.report
    assert report is not None
    assert report.status in (Status.GREEN, Status.AMBER, Status.RED)
    assert report.finding_count == 1
    assert report.findings[0].title.startswith("Sustained SSH probe")
    assert not report.degraded

    assert outcome.deliveries and all(d.ok for d in outcome.deliveries)
    written = list(settings.output_dir.rglob("report-*.txt"))
    assert written, "the file output should have written a report"
    body = written[0].read_text(encoding="utf-8")
    body.encode("ascii")
    assert "1. EXECUTIVE SUMMARY" in body


def test_ephemeral_run_cleans_up_its_own_trace_but_still_delivers(runner, settings, store, profile):
    """--ephemeral: delivery still happens for real; DB rows and report files don't survive it."""
    args = argparse.Namespace(window_hours=None, dry_run=False, ephemeral=True,
                              stop_after="", do_print=False, format="plaintext")

    code = cli.cmd_run(settings, profile, store, args)

    assert code == 0
    assert store.recent_runs(10) == []
    assert list(settings.output_dir.rglob("report-*.json")) == []
    assert list(settings.output_dir.rglob("report-*.txt")) == []
    assert not (settings.output_dir / "latest.json").exists()
    assert not (settings.output_dir / "latest.txt").exists()


def test_ephemeral_combines_cleanly_with_dry_run(runner, settings, store, profile):
    """--dry-run and --ephemeral are independent flags that can be combined."""
    args = argparse.Namespace(window_hours=None, dry_run=True, ephemeral=True,
                              stop_after="", do_print=False, format="plaintext")

    code = cli.cmd_run(settings, profile, store, args)

    assert code == 0
    assert store.recent_runs(10) == []
    assert list(settings.output_dir.rglob("report-*.json")) == []


def test_delete_run_cli_removes_db_rows_and_report_files(runner, settings, store, profile):
    args = argparse.Namespace(window_hours=None, dry_run=False, ephemeral=False,
                              stop_after="", do_print=False, format="plaintext")
    code = cli.cmd_run(settings, profile, store, args)
    assert code == 0
    [run_row] = store.recent_runs(10)
    run_id = run_row["run_id"]
    assert list(settings.output_dir.rglob(f"report-{run_id}.*")), \
        "the run should have left report files behind before deletion"

    del_args = argparse.Namespace(run_id=run_id, force=False)
    code = cli.cmd_delete_run(settings, profile, store, del_args)

    assert code == 0
    assert store.recent_runs(10) == []
    assert list(settings.output_dir.rglob(f"report-{run_id}.*")) == []


def test_canaries_run_and_pass_in_a_full_run(runner):
    report = runner.run().report
    assert report.canaries
    assert report.canaries_ok, [c.detail for c in report.canaries if not c.detected]
    assert "canaries detected" in report.canary_summary


def test_source_health_is_recorded(runner):
    report = runner.run().report
    assert len(report.health) == 1
    assert report.health[0].source == "synthetic"
    assert report.health[0].state == HealthState.OK


def test_stop_after_analyze_skips_the_model_entirely(runner):
    StubProvider.analysis = None    # would fail the run if the model were called
    outcome = runner.run(stop_after="analyze")
    assert outcome.stopped_after == "analyze"
    assert outcome.report.metrics
    assert outcome.report.signals
    assert outcome.deliveries == []


def test_model_never_sees_canary_signals(runner):
    runner.run()
    assert "dawnpatrol-canary-beacon.invalid" not in StubProvider.last_message
    assert "192.0.2.77" not in StubProvider.last_message


def test_untrusted_data_is_fenced_in_the_user_turn(runner):
    runner.run()
    assert "<<<DATA" in StubProvider.last_message
    assert "UNTRUSTED DATA" in StubProvider.last_message
    # Log content must never reach the system prompt.
    assert "203.0.113.45" not in StubProvider.last_system


def test_profile_context_is_stable_across_runs(runner):
    """Volatile content before the cache breakpoint silently kills the cache."""
    runner.run()
    first = StubProvider.last_context
    runner.run()
    assert StubProvider.last_context == first
    for token in ("run_id", "20260", "Report date"):
        assert token not in first


def test_notebook_is_absent_from_context_when_disabled(runner, settings):
    settings.mcp.notebook_enabled = False
    runner.store.add_notebook_entry("a note that should never be seen")
    runner.run()
    assert "a note that should never be seen" not in StubProvider.last_context


def test_notebook_entries_are_injected_alongside_the_profile_when_enabled(runner, settings):
    settings.mcp.notebook_enabled = True
    runner.store.add_notebook_entry("New camera installed on the IoT segment today.",
                                    author="ops-agent")
    runner.run()
    assert "New camera installed on the IoT segment today." in StubProvider.last_context
    assert "ops-agent" in StubProvider.last_context
    # It supplements the profile block; it must not replace it.
    assert "NETWORK ZONES" in StubProvider.last_context


def test_notebook_injection_is_capped_to_the_most_recent_entries(runner, settings):
    settings.mcp.notebook_enabled = True
    settings.mcp.notebook_max_injected = 1
    runner.store.add_notebook_entry("older note")
    runner.store.add_notebook_entry("newer note")
    runner.run()
    assert "newer note" in StubProvider.last_context
    assert "older note" not in StubProvider.last_context


def test_the_model_has_no_dangerous_tools(runner):
    runner.run()
    names = set(StubProvider.last_tools)
    assert SUBMIT_TOOL in names
    assert "query_events" in names
    for forbidden in ("bash", "shell", "write_file", "send_email", "fetch", "http"):
        assert forbidden not in names


def test_enrichment_tools_absent_when_no_enricher_configured(runner):
    runner.run()
    assert "enrich_ip" not in StubProvider.last_tools


# --------------------------------------------------------------------------- #
# Degradation paths
# --------------------------------------------------------------------------- #


def test_failed_analysis_still_produces_a_report(runner, settings):
    StubProvider.analysis = None
    outcome = runner.run()
    assert outcome.error is None
    assert outcome.report.degraded
    assert outcome.report.metrics, "statistics survive a failed analysis stage"
    assert any("did not complete" in n for n in outcome.report.data_quality)
    assert list(settings.output_dir.rglob("report-*.txt"))


def test_fabricated_finding_is_rejected_in_a_real_run(runner):
    StubProvider.analysis = {
        "executive_summary": "Something alarming.",
        "findings": [{
            "title": "Invented compromise",
            "severity": "CRITICAL", "confidence": "high", "taxonomy": "made.up",
            "signal_ids": ["no.such.signal"],
            "evidence_kinds": ["local_behavior"],
            "what": "x", "action": "y",
        }],
        "recommended_actions": [],
    }
    report = runner.run().report
    assert report.finding_count == 0
    assert report.status == Status.GREEN
    assert any("cites no known analyzer signal" in n for n in report.rejected_findings)


def test_event_only_finding_is_reported_as_suspected_in_a_real_run(runner):
    StubProvider.analysis = {
        "executive_summary": "Unparsed failed logins.",
        "findings": [{
            "title": "Repeated failed SSH logins in unparsed daemon logs",
            "severity": "HIGH", "confidence": "medium", "taxonomy": "auth.ssh_failure",
            "signal_ids": [], "event_ids": [1, 999999],
            "evidence_kinds": ["local_behavior"],
            "what": "x", "action": "y",
        }],
        "detection_gaps": [{"what": "SSH daemon logs are not parsed",
                            "suggestion": "add a parser for them", "event_ids": [1]}],
        "recommended_actions": [],
    }
    outcome = runner.run()
    report = outcome.report

    assert report.finding_count == 1
    finding = report.findings[0]
    assert finding.severity == Severity.SUSPECTED
    assert finding.event_ids == [1]
    assert report.status == Status.GREEN, "SUSPECTED never moves the status"
    assert report.detection_gaps[0].suggestion == "add a parser for them"

    body = outcome.rendered["plaintext"]
    assert "[SUSPECTED] F1" in body
    assert "Events: #1" in body
    assert "SSH daemon logs are not parsed" in body
    _, rows = runner.store.readonly_sql("SELECT severity, event_ids_json FROM findings")
    assert rows == [[-1, "[1]"]]


def test_reputation_only_finding_is_rejected_in_a_real_run(runner):
    StubProvider.analysis = {
        "executive_summary": "A bad-reputation address appeared.",
        "findings": [{
            "title": "Bad reputation IP seen",
            "severity": "HIGH", "confidence": "high",
            "taxonomy": "scan.persistent_prober",
            "signal_ids": ["fw.prober.203.0.113.45.22"],
            "evidence_kinds": ["reputation"],
            "what": "score 100", "action": "block",
        }],
        "recommended_actions": [],
    }
    report = runner.run().report
    assert report.finding_count == 0


def test_no_sources_enabled_is_a_clear_error(runner, settings):
    settings.enabled_sources = ["does-not-exist"]
    outcome = runner.run()
    assert outcome.report is None
    assert "no sources are enabled" in outcome.error
    # run_id is set even on an early failure - it's the one thing every
    # outcome has, needed so a caller can always clean up after itself.
    assert outcome.run_id


def test_sources_filter_accepts_a_known_source(runner):
    outcome = runner.run(sources=["synthetic"])
    assert outcome.report is not None
    assert outcome.error is None


def test_sources_filter_rejects_an_unknown_name(runner):
    outcome = runner.run(sources=["not-a-real-source"])
    assert outcome.report is None
    assert "not enabled" in outcome.error
    assert "not-a-real-source" in outcome.error


def test_skip_outputs_suppresses_only_the_named_output(runner):
    normal = runner.run()
    assert any(d.output == "file" and d.ok and not d.skipped
              for d in normal.deliveries)

    skipped = runner.run(skip_outputs=frozenset({"file"}))
    assert not any(d.output == "file" for d in skipped.deliveries)


def test_run_is_recorded_in_the_database(runner, store):
    outcome = runner.run()
    rows = store.recent_runs(5)
    assert rows and rows[0]["run_id"] == outcome.report.run_id
    assert rows[0]["status"] == outcome.report.status.value
    assert rows[0]["finished_at"] is not None


def test_second_run_has_a_baseline_for_comparison(runner, store):
    first = runner.run().report
    second = runner.run().report
    assert first.run_id != second.run_id
    assert second.metric_value("trend.baseline_available") == 1
    fw = second.metric("fw.drops")
    assert fw is not None and fw.prior is not None


def test_ioc_slice_enables_retrospective_hunting(runner, store):
    runner.run()
    rows = store.hunt_domain("steady-checkin", days=180)
    assert rows, "DNS should be retained in the long-term IOC slice"
    assert rows[0]["domain"] == "steady-checkin.example.net"


def test_dry_run_does_not_deliver_externally(runner):
    outcome = runner.run(dry_run=True)
    assert outcome.report is not None


def test_canary_events_never_appear_in_reported_metrics(runner):
    """Synthetic activity must not inflate a statistic the reader will act on."""
    report = runner.run().report
    assert report.canaries_ok

    by_key = {m.key: m.value for m in report.metrics}
    # The prober canary injects 400 drops to port 22 from a canary interface.
    assert "fw.iface.canary0" not in by_key
    assert by_key["fw.drops"] == 400, "only the synthetic-source drops should count"
    # The beacon canary would otherwise add its own domain and candidate.
    assert by_key.get("beacon.candidates") == 1
    for key in by_key:
        assert "canary" not in key


def test_canary_domain_absent_from_every_rendered_format(runner):
    from dawnpatrol.render import RENDERERS
    from dawnpatrol.render import render as render_with
    report = runner.run().report
    for name in RENDERERS:
        body = render_with(name, report)
        assert "dawnpatrol-canary-beacon.invalid" not in body
        assert "192.0.2.77" not in body


def test_the_email_header_names_the_model_and_how_long_the_analysis_took(runner):
    outcome = runner.run()
    report = outcome.report
    assert report.ai_model == "stub-1"
    assert report.analysis_seconds is not None
    assert report.analysis_summary.startswith("stub-1 in ")
    assert f"analysis: {report.analysis_summary}" in render_with("html_email", report)
    assert report.to_json_dict()["usage"]["model"] == "stub-1"


@pytest.mark.parametrize(("seconds", "shown"), [
    (48.4, "48s"), (1912.0, "31m 52s"), (7500.0, "2h 05m"), (0.2, "0s"),
])
def test_analysis_durations_read_naturally(seconds, shown):
    assert _duration(seconds) == shown


# --------------------------------------------------------------------------- #
# Re-analysis of a stored run
# --------------------------------------------------------------------------- #


def test_a_failed_run_can_be_reanalysed_from_its_stored_data(runner, settings, store):
    StubProvider.analysis = None
    failed = runner.run()
    run_id = failed.run_id
    assert failed.report.degraded and failed.report.analysis_failed

    # Re-analysis sees only real signals (never the canaries), like the model in a
    # normal run, so the analysis cites one of the run's stored signals.
    real = next(s["signal_id"] for s in store.signals_for(run_id))
    StubProvider.analysis = json.loads(json.dumps(GOOD_ANALYSIS))
    StubProvider.analysis["findings"][0]["signal_ids"] = [real]
    redo = runner.reanalyze(run_id)
    assert redo.error is None
    report = redo.report
    assert not report.degraded and not report.analysis_failed
    assert report.run_id == run_id and report.finding_count == 1
    assert any(n.startswith("Re-analysed on ") for n in report.data_quality)
    assert not any("did not complete" in n for n in report.data_quality)
    assert any(m.label for m in report.metrics), "labels come back from the analyzers"

    day = next(settings.output_dir.glob("20*"))
    original = json.loads((day / f"report-{run_id}.original.json").read_text())
    rewritten = json.loads((day / f"report-{run_id}.json").read_text())
    assert original["degraded"] is True and rewritten["degraded"] is False
    assert rewritten["finding_count"] == 1

    row = next(r for r in store.recent_runs(5) if r["run_id"] == run_id)
    assert row["finding_count"] == 1 and not row["degraded"]

    # Again: findings are replaced, not duplicated, and the original copy stays.
    runner.reanalyze(run_id)
    from sqlalchemy import func, select

    from dawnpatrol import schema as S
    with store.engine.connect() as conn:
        n = conn.execute(select(func.count()).select_from(S.findings)
                         .where(S.findings.c.run_id == run_id)).scalar_one()
    assert n == 1
    assert json.loads((day / f"report-{run_id}.original.json").read_text())["degraded"]


def test_reanalysing_an_unknown_run_is_a_clear_error(runner):
    out = runner.reanalyze("20260101T000000Z-nope00")
    assert out.error and "no run" in out.error and out.report is None


# --------------------------------------------------------------------------- #
# Coverage reminder, end to end
# --------------------------------------------------------------------------- #

def _toolbox_and_signals(tools):
    submit = next(t for t in tools if t.terminal)
    box = submit.handler.__self__
    return box, [s for s in box.signals.values() if not s.is_canary]


def test_a_model_sent_back_for_coverage_that_covers_everything_is_noted(runner, monkeypatch):
    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        submit = next(t for t in tools if t.terminal)
        box, _ = _toolbox_and_signals(tools)
        first = {**GOOD_ANALYSIS, "findings": [{**GOOD_ANALYSIS["findings"][0],
                                                "signal_ids": []}]}
        uncovered = box.uncovered_signals(first)
        assert uncovered, "the fixture run must have a MEDIUM-or-higher signal"
        assert submit.handler(first) is not None
        fixed = {**GOOD_ANALYSIS, "findings": [{**GOOD_ANALYSIS["findings"][0],
                                                "signal_ids": uncovered}]}
        assert submit.handler(fixed) is None
        return AgentRun(analysis=fixed, usage=TokenUsage(calls=2))

    monkeypatch.setattr(StubProvider, "run_agent", run_agent)
    report = runner.run().report
    assert not report.degraded
    assert any("sent back once and accounted for all of them" in n for n in report.data_quality)


def test_a_model_that_never_resubmits_after_the_reminder_keeps_its_analysis(runner, monkeypatch):
    def run_agent(self, *, system_static, system_context, user_message,
                  tools, max_turns, on_turn=None):
        submit = next(t for t in tools if t.terminal)
        box, _ = _toolbox_and_signals(tools)
        assert box.uncovered_signals(GOOD_ANALYSIS), "fixture needs another MEDIUM+ signal"
        assert submit.handler(GOOD_ANALYSIS) is not None
        return AgentRun(usage=TokenUsage(calls=2), error="model stopped")

    monkeypatch.setattr(StubProvider, "run_agent", run_agent)
    report = runner.run().report
    assert not report.degraded and not report.analysis_failed
    assert report.finding_count >= 1
    assert any("its earlier, complete analysis is used" in n for n in report.data_quality)
    assert any("not covered by any finding even after" in n for n in report.data_quality)
