"""Drives the model stage: bundle in, validated analysis out."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..analyzers.baseline import Baseline
from ..budget import Budget
from ..config import AISettings, Settings
from ..context import RunContext
from ..enrichment.broker import EnrichmentBroker
from ..errors import BudgetExceeded, ProviderError
from ..models import Metric, Signal, SourceHealth, TokenUsage
from ..profile import Profile
from ..providers.base import SUBMIT_TOOL, AgentRun, Provider
from ..query import EventQuery
from ..store import Store
from .bundle import build_bundle, build_task_message
from .tools import ToolBox

log = logging.getLogger(__name__)

PROMPT_DIR = Path(__file__).parent / "prompts"


@dataclass(slots=True)
class HarnessResult:
    analysis: dict[str, Any] | None = None
    usage: TokenUsage = field(default_factory=TokenUsage)
    error: str | None = None
    tool_calls: int = 0
    turns: int = 0
    notes: list[str] = field(default_factory=list)
    #: The run's cost ceiling stopped the model. Not a provider failure, so it
    #: never triggers a fallback - that would only spend more.
    budget_exceeded: bool = False
    #: The model got as far as submitting but its analysis never passed the
    #: format check: its last attempt and the problems with it. The runner hands
    #: these to the next model to reformat instead of re-running the analysis.
    rejected_submission: dict[str, Any] | None = None
    format_problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.analysis is not None


def load_prompt(name: str) -> str:
    path = PROMPT_DIR / f"{name}.md"
    if not path.is_file():
        raise ProviderError(f"prompt {name} not found at {path}")
    return path.read_text(encoding="utf-8")


class Harness:
    def __init__(
        self,
        *,
        provider: Provider,
        settings: Settings,
        store: Store,
        profile: Profile,
        broker: EnrichmentBroker,
        ai: AISettings | None = None,
    ) -> None:
        self.provider = provider
        self.settings = settings
        # The model config this harness runs: the active one unless the runner
        # is falling back to another.
        self.ai = ai or settings.ai
        self.store = store
        self.profile = profile
        self.broker = broker

    def run(
        self,
        *,
        ctx: RunContext,
        health: list[SourceHealth],
        metrics: list[Metric],
        signals: list[Signal],
        notes: list[str],
        baseline: Baseline,
    ) -> HarnessResult:
        result = HarnessResult()

        ok, reason = self.provider.available()
        if not ok:
            result.error = f"provider {self.provider.name} unavailable: {reason}"
            return result

        query = EventQuery(self.store, ctx.run_id)
        toolbox = ToolBox(
            store=self.store,
            query=query,
            profile=self.profile,
            baseline=baseline,
            broker=self.broker,
            signals=signals,
            run_id=ctx.run_id,
            max_calls=self.ai.max_tool_calls,
            devices=ctx.devices,
            notebook_enabled=self.settings.mcp.notebook_enabled,
            notebook_max_injected=self.settings.mcp.notebook_max_injected,
            notebook_max_entry_chars=self.settings.mcp.notebook_max_entry_chars,
        )

        bundle = build_bundle(
            window=ctx.window,
            profile=self.profile,
            health=health,
            metrics=metrics,
            signals=signals,
            notes=notes,
            watchlist=baseline.watchlist(),
            enrichment_budgets=self.broker.budget_report(),
            baseline_available=baseline.has_baseline(),
            run_id=ctx.run_id,
            devices=ctx.devices,
        )

        degraded_note = ""
        unusable = [h.source for h in health if not h.usable]
        if unusable:
            degraded_note = (
                f"These sources did not produce usable data this run: "
                f"{', '.join(unusable)}. Read their health state carefully - SUSPECT "
                f"means the cause was not established, which is different from a "
                f"confirmed outage."
            )

        system_static = load_prompt("system")
        system_context = self.profile.as_context()
        if self.settings.mcp.notebook_enabled:
            notebook_block = self._notebook_context()
            if notebook_block:
                system_context = f"{system_context}\n\n{notebook_block}"
        user_message = "\n\n".join([
            build_task_message(bundle, ctx.window, degraded_note),
            load_prompt("task"),
        ])

        budget = Budget(
            max_cost_usd=self.ai.max_cost_usd,
            max_turns=self.ai.max_turns,
            max_tool_calls=self.ai.max_tool_calls,
        )

        seen = TokenUsage()

        def on_turn(usage: TokenUsage) -> None:
            # Providers report running totals; the per-call difference shows
            # how close each call came to the context window and output limit.
            log.info("model call %d: %d input tokens (%d cached), %d/%d output tokens",
                     usage.calls, usage.input_tokens - seen.input_tokens,
                     usage.cache_read_tokens - seen.cache_read_tokens,
                     usage.output_tokens - seen.output_tokens, self.ai.max_tokens)
            seen.input_tokens = usage.input_tokens
            seen.cache_read_tokens = usage.cache_read_tokens
            seen.output_tokens = usage.output_tokens
            budget.check(usage)

        log.info("running %s (%s), budget: %s", self.provider.name,
                 self.ai.model, budget.describe())

        try:
            run: AgentRun = self.provider.run_agent(
                system_static=system_static,
                system_context=system_context,
                user_message=user_message,
                tools=toolbox.specs(),
                max_turns=self.ai.max_turns,
                on_turn=on_turn,
            )
        except BudgetExceeded as exc:
            result.error = str(exc)
            result.budget_exceeded = True
            result.notes.append(
                "the analysis stage was stopped by its cost ceiling; the report "
                "below is statistics-only"
            )
            return result
        except Exception as exc:  # noqa: BLE001
            result.error = f"{type(exc).__name__}: {exc}"
            return result

        result.usage = run.usage
        result.tool_calls = len(run.tool_calls)
        result.turns = run.turns

        if toolbox.stop_reminders and run.ok:
            result.notes.append(
                "the model ended its turn without submitting its analysis; it was "
                "reminded to and then submitted"
            )
        if toolbox.unwrapped_fields and run.ok:
            result.notes.append(
                "the model sent part of its analysis as JSON text rather than "
                "structured data; it was parsed before the format check"
            )
        if toolbox.format_corrections and run.ok:
            result.notes.append(
                f"the model's analysis did not match the required format; it was "
                f"asked to correct it {toolbox.format_corrections} time(s) and the "
                f"corrected version was accepted"
            )

        if run.transcript_note:
            result.notes.append(run.transcript_note)
        if run.context_note:
            result.notes.append(run.context_note)

        # Format corrections are reported above, not as failed tools.
        failed_tools = [t for t in run.tool_calls if not t.ok and t.name != SUBMIT_TOOL]
        if failed_tools:
            result.notes.append(
                f"{len(failed_tools)} tool call(s) failed during analysis: "
                + "; ".join(f"{t.name}: {t.detail}" for t in failed_tools[:3])
            )

        if toolbox.coverage_reminders:
            if run.ok and not toolbox.coverage_unaddressed:
                result.notes.append(
                    "the model's first analysis left MEDIUM-or-higher signals "
                    "unaccounted for; it was sent back once and accounted for all of them"
                )
            elif run.ok or toolbox.held_submission is not None:
                left = (toolbox.coverage_unaddressed if run.ok
                        else toolbox.uncovered_signals(toolbox.held_submission or {}))
                result.notes.append(
                    f"{len(left)} MEDIUM-or-higher signal(s) are not covered by any "
                    f"finding even after the model was asked to account for them: "
                    + ", ".join(left[:10]) + (" ..." if len(left) > 10 else "")
                )
        if not run.ok and toolbox.held_submission is not None:
            # The model was sent back for coverage and never resubmitted; its
            # earlier analysis passed the format check, so it stands.
            log.warning("model did not resubmit after the coverage reminder; using its "
                        "earlier analysis")
            result.notes.append(
                "the model did not resubmit after being asked to cover more signals; "
                "its earlier, complete analysis is used"
            )
            result.analysis = toolbox.held_submission
            return result
        if not run.ok:
            result.error = run.error or "provider returned no analysis"
            if toolbox.last_rejected is not None:
                result.rejected_submission = toolbox.last_rejected
                result.format_problems = toolbox.last_problems
            return result

        # A cache that never reads is a silent multiplier on cost.
        if run.usage.calls > 1 and run.usage.cache_read_tokens == 0:
            result.notes.append(
                "prompt cache never hit across multiple model calls; check that "
                "nothing volatile precedes the cache breakpoint"
            )

        result.analysis = run.analysis
        return result

    def reformat(self, *, ctx: RunContext, signals: list[Signal], baseline: Baseline,
                 attempt: dict[str, Any], problems: list[str], author: str) -> HarnessResult:
        """Have this model submit another model's analysis in the correct format.

        No investigation: the model gets only the submit tool, a short prompt
        and the rejected attempt, and its submission goes through the same
        format check (with corrections) and later the same adjudication, so a
        finding still has to cite real signals or events of this run.
        """
        result = HarnessResult()
        ok, reason = self.provider.available()
        if not ok:
            result.error = f"provider {self.provider.name} unavailable: {reason}"
            return result
        toolbox = ToolBox(store=self.store, query=EventQuery(self.store, ctx.run_id),
                          profile=self.profile, baseline=baseline, broker=self.broker,
                          signals=signals, run_id=ctx.run_id, max_calls=0,
                          devices=ctx.devices)
        toolbox.check_coverage = False
        body = json.dumps(attempt, indent=1, ensure_ascii=False, default=str)
        user_message = (
            f"The analysis below was written by {author} and rejected for these "
            f"format problems:\n" + "\n".join(f"- {p}" for p in problems[:15]) +
            "\n\n<attempted_analysis>\n" + body + "\n</attempted_analysis>\n\n"
            "Submit it now with submit_analysis, restructured into the required format "
            "and otherwise unchanged."
        )
        budget = Budget(max_cost_usd=self.ai.max_cost_usd, max_turns=6, max_tool_calls=0)
        log.info("asking %s (%s) to reformat the analysis %s wrote", self.provider.name,
                 self.ai.model, author)
        try:
            run = self.provider.run_agent(
                system_static=load_prompt("reformat"), system_context="",
                user_message=user_message, tools=toolbox.submit_only(), max_turns=6,
                on_turn=budget.check)
        except BudgetExceeded as exc:
            result.error = str(exc)
            result.budget_exceeded = True
            return result
        except Exception as exc:  # noqa: BLE001
            result.error = f"{type(exc).__name__}: {exc}"
            return result
        result.usage = run.usage
        result.turns = run.turns
        if not run.ok:
            result.error = run.error or "reformatting produced no analysis"
            return result
        result.analysis = run.analysis
        return result

    def _notebook_context(self) -> str:
        """Agent-submitted notes, bounded to the most recent N (§ MCP notebook).

        Appended after the profile block, inside the same cached system-prompt
        segment - so, like the profile, this must be read as "whatever it is
        right now," not depended on to be identical run over run. A note being
        added or aging out of the injected window invalidates the prompt cache
        for that one run, the same way an edited profile.yml would.
        """
        entries = self.store.recent_notebook_entries(self.settings.mcp.notebook_max_injected)
        if not entries:
            return ""
        lines = [
            "AGENT NOTEBOOK (persistent notes carried across runs - some written by "
            "a prior run of you via add_notebook_entry, some submitted by a human "
            "or another agent over MCP; supplements profile.yml, never overrides "
            "it - if the two conflict, profile.yml is the authority on network "
            "topology and policy)",
        ]
        for e in entries:
            author = f" ({e['author']})" if e["author"] else ""
            lines.append(f"  [{e['created_at']}]{author}: {e['text']}")
        return "\n".join(lines)
