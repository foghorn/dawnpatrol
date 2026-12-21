"""Tool implementations for the external-agent MCP surface.

Every read here reuses the same primitives the in-run investigation agent
uses (``agent.sqlguard`` for SQL safety, ``Store`` for persisted history,
``Profile.as_context`` for network documentation) rather than opening a
second, less-audited path to the same data. The one non-read tool,
``trigger_analysis``, does nothing a human running ``dawnpatrol run`` could
not already do - it is the same :class:`~dawnpatrol.runner.Runner` call.
"""

from __future__ import annotations

import asyncio
import glob
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import schema as S
from ..agent import sqlguard
from ..canary import CANARY_SOURCE
from ..config import Settings
from ..profile import Profile
from ..query import EventQuery
from ..store import Store

log = logging.getLogger(__name__)

# A run triggered over MCP never emails - the whole point is a quiet,
# on-demand look. File output still happens, same as any other run, so the
# result is discoverable afterwards through get_report / get_latest_report.
MCP_SKIP_OUTPUTS = frozenset({"smtp"})

#: Report formats in the order to fall back through when the one asked for was
#: not written. Which formats exist on disk is a deployment choice
#: (DAWNPATROL_OUTPUT_FILE_FORMATS), so the tools never assume one does.
_REPORT_SUFFIXES = ("txt", "json", "md")

#: Words a model reaches for when it means "the newest report" rather than an id.
LATEST_ALIASES = frozenset({"latest", "last", "newest", "recent", "most recent", "current"})

#: Filters get_events accepts, each an exact match on the events column of the
#: same name. Kept small so a weak model has few ways to get it wrong.
EVENT_FILTERS = ("kind", "src_ip", "dst_ip", "client_ip", "domain", "action", "dst_port",
                 "user")

#: Columns left out of get_events rows: bulky, and never needed to read an event.
_HIDDEN_EVENT_COLUMNS = {"raw_json", "dedup_key", "run_id"}


class ToolContext:
    """Everything a tool function needs, bound once when the server starts."""

    def __init__(self, *, settings: Settings, profile: Profile, store: Store,
                 trigger_run: Callable[..., Any],
                 start_run: Callable[..., tuple[str | None, str | None]] | None = None
                 ) -> None:
        self.settings = settings
        self.profile = profile
        self.store = store
        self.trigger_run = trigger_run
        #: Starts a run in the background: returns (run_id, None) or (None, why not).
        self.start_run = start_run

    # ----- reports ----------------------------------------------------------- #

    def list_reports(self, limit: int = 10) -> dict[str, Any]:
        limit = max(1, min(limit, 100))
        rows = self.store.recent_runs(limit)
        severities = self.store.finding_severities([r["run_id"] for r in rows])
        return {"runs": [{**_jsonable_run(r), "findings_by_severity":
                          severities.get(r["run_id"], {})} for r in rows]}

    def get_latest_report(self, format: str = "text") -> dict[str, Any]:
        out = self.settings.output_dir
        result = _read_report_as(format, lambda suffix: out / f"latest.{suffix}")
        return result or {"error": "no report has been written yet. A report appears "
                                   "after the first run completes."}

    def get_report(self, run_id: str, format: str = "text") -> dict[str, Any]:
        run_id = run_id.strip()
        if not run_id or run_id.lower() in LATEST_ALIASES:
            return self.get_latest_report(format)
        out = self.settings.output_dir

        def path_for(suffix: str) -> Path | None:
            matches = glob.glob(str(out / "*" / f"report-{run_id}.{suffix}"))
            return Path(matches[0]) if matches else None

        result = _read_report_as(format, path_for)
        if result is None:
            recent = [r["run_id"] for r in self.store.recent_runs(5)]
            return {"error": f"no report found on disk for run_id {run_id!r}. "
                             f"Use one of the recent run ids below, or 'latest'.",
                    "recent_run_ids": recent}
        return result

    # ----- raw and aggregate data --------------------------------------------- #

    def _latest_run_id(self) -> str:
        latest = self.store.recent_runs(1)
        return latest[0]["run_id"] if latest else ""

    def describe_event_schema(self) -> str:
        run_id = self._latest_run_id() or "<run_id>"
        return (f"CURRENT RUN ID: {run_id}\n"
                f"Every query against `events` must contain: WHERE run_id = '{run_id}'\n\n"
                + sqlguard.describe_schema(run_id, self.settings.db.dialect))

    def query_events(self, sql: str, limit: int = 200) -> dict[str, Any]:
        run_id = self._latest_run_id()
        try:
            safe_sql, cap = sqlguard.validate(sql, run_id, limit)
        except sqlguard.SQLRejected as exc:
            # The fix goes in the response, not just the rule: a weak model
            # copies what it is shown far more reliably than it applies advice.
            return {"error": f"query rejected: {exc}",
                    "current_run_id": run_id,
                    "example_query": _example_query(run_id),
                    "tip": "Or call get_events, which needs no SQL."}
        try:
            columns, rows = self.store.readonly_sql(safe_sql, max_rows=cap)
        except Exception as exc:  # noqa: BLE001 - surface the error to the caller
            result: dict[str, Any] = {"error": f"query failed: {type(exc).__name__}: {exc}"}
            if "column" in str(exc).lower():
                result["valid_columns"] = readable_columns()
                result["example_query"] = _example_query(run_id)
            return result
        return {"columns": columns, "row_count": len(rows), "rows": rows}

    def get_events(self, limit: int = 20, run_id: str = "", **filters: Any) -> dict[str, Any]:
        run_id = run_id.strip()
        if not run_id or run_id.lower() in LATEST_ALIASES:
            run_id = self._latest_run_id()
        if not run_id:
            return {"error": "no run has been recorded yet, so there are no events"}
        unknown = set(filters) - set(EVENT_FILTERS)
        if unknown:
            return {"error": f"unknown filter(s): {', '.join(sorted(unknown))}. "
                             f"Valid filters: {', '.join(EVENT_FILTERS)}"}
        # Empty, zero and "any" all mean "no filter": weak models handle flat
        # defaults far better than optional/nullable parameters.
        active = {k: v for k, v in filters.items() if v not in (None, "", 0, "any")}
        # Canary events are synthetic test traffic, never real activity.
        query = EventQuery(self.store, run_id, exclude_sources={CANARY_SOURCE})
        rows = query.sample(n=max(1, min(limit, 200)), with_id=True, **active)
        return {"run_id": run_id, "filters": active, "row_count": len(rows),
                "events": [{k: v for k, v in row.items() if k not in _HIDDEN_EVENT_COLUMNS}
                           for row in rows]}

    def get_metric_history(self, key: str, days: int = 30) -> dict[str, Any]:
        days = max(1, min(days, 365))
        series = self.store.metric_history(key, days=days)
        if not series:
            return {"key": key, "days": days, "series": [],
                     "note": "no history for this metric in the requested window"}
        return {"key": key, "days": days, "series": series}

    # ----- network documentation ---------------------------------------------- #

    def get_network_profile(self) -> str:
        return self.profile.as_context()

    # ----- agent notebook -------------------------------------------------------- #
    # Only registered when DAWNPATROL_MCP_NOTEBOOK_ENABLED=true - see server.py.

    def read_notebook(self, limit: int = 500) -> dict[str, Any]:
        limit = max(1, min(limit, 2000))
        entries = self.store.list_notebook_entries(limit=limit)
        return {"entries": entries, "count": len(entries),
                "injected_into_future_runs": min(len(entries),
                                                 self.settings.mcp.notebook_max_injected)}

    def add_notebook_entry(self, text: str, author: str = "") -> dict[str, Any]:
        text = (text or "").strip()
        if not text:
            return {"error": "text is required"}
        max_chars = self.settings.mcp.notebook_max_entry_chars
        if len(text) > max_chars:
            return {"error": f"entry is {len(text)} characters, over the "
                             f"{max_chars}-character limit "
                             f"(DAWNPATROL_MCP_NOTEBOOK_MAX_ENTRY_CHARS). "
                             f"Split it into more than one entry."}
        entry_id = self.store.add_notebook_entry(text, author=(author or "").strip()[:255])
        return {"id": entry_id, "stored": True,
                "note": "Included in the context of every future run until the "
                        f"entry count exceeds the most recent "
                        f"{self.settings.mcp.notebook_max_injected} - see read_notebook."}

    def delete_notebook_entry(self, entry_id: int) -> dict[str, Any]:
        deleted = self.store.delete_notebook_entry(entry_id)
        if not deleted:
            return {"error": f"no notebook entry with id {entry_id}. "
                             f"Use read_notebook to see current ids."}
        return {"id": entry_id, "deleted": True}

    # ----- discovery ----------------------------------------------------------- #

    def list_source_plugins(self) -> dict[str, Any]:
        from .. import sources as sources_pkg
        from ..registry import discover, env_satisfied
        from ..sources.base import Source

        result = []
        for cls in discover(sources_pkg, Source):
            satisfied, missing = env_satisfied(cls.requires_env)
            allowed = self.settings.allowed("source", cls.name)
            state = ("disabled (config)" if not allowed
                     else "enabled" if satisfied
                     else f"disabled (needs {', '.join(missing)})")
            result.append({"name": cls.name, "state": state})
        return {"sources": result}

    # ----- cross-source device directory ------------------------------------------ #
    # Generic, core functionality - not tied to any one source plugin. The data
    # already exists: every run's Report carries `devices` (dawnpatrol/devices.py,
    # merged across whichever collectors contributed one), and file_report.py
    # already writes it to latest.json like the rest of the report. No separate
    # persistence of our own - just read the same file get_latest_report reads.

    def get_device_directory(self, ip: str = "") -> dict[str, Any]:
        path = self.settings.output_dir / "latest.json"
        if not path.is_file():
            return {"error": "no report has been generated yet"}
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return {"error": f"latest.json is not valid JSON: {exc}"}
        devices = report.get("devices") or []
        if not devices:
            return {"error": "the most recent report recorded no device information - "
                             "populated by whichever source plugins are enabled and "
                             "report device-level data (see list_source_plugins)"}
        ip = ip.strip()
        if ip:
            match = next((d for d in devices if d.get("ip") == ip), None)
            if match is None:
                known = ", ".join(d.get("ip", "") for d in devices[:50])
                return {"error": f"no directory entry for {ip!r}. Known IPs: {known}"}
            return match
        return {"devices": devices, "run_id": report.get("run_id")}

    # ----- findings ------------------------------------------------------------- #

    def get_finding(self, run_id: str, finding_id: str) -> dict[str, Any]:
        report = self.get_report(run_id, "json")
        if "error" in report:
            return report
        body = report.get("report")
        if not isinstance(body, dict):
            return {"error": "this run's report was not saved as JSON, so its findings "
                             "can't be read one by one; read it with get_report"}
        findings = body.get("findings") or []
        match = next((f for f in findings if str(f.get("id")) == finding_id.strip()), None)
        if match is None:
            return {"error": f"no finding {finding_id!r} in run {body.get('run_id')}",
                    "finding_ids": [f.get("id") for f in findings]}
        rid = body.get("run_id") or run_id
        signals = self.store.signals_for(rid, match.get("signal_ids") or [])
        return {"run_id": rid, "generated_at": body.get("generated_at"),
                "finding": match, "signals": signals,
                "missing_signals": sorted(set(match.get("signal_ids") or [])
                                          - {s["signal_id"] for s in signals})}

    # ----- background runs and progress --------------------------------------- #

    def start_analysis(self, sources: list[str] | None = None,
                       window_hours: int | None = None, send_email: bool = False,
                       requested_by: str = "mcp") -> dict[str, Any]:
        if self.start_run is None:
            return {"error": "background runs are not available in this process; "
                             "use trigger_analysis"}
        run_id, busy = self.start_run(
            sources=sources or None, window_hours=window_hours or None,
            skip_outputs=frozenset() if send_email else MCP_SKIP_OUTPUTS,
            trigger=requested_by if requested_by in ("mcp", "web") else "mcp")
        if busy:
            return {"error": busy, "progress": self.get_run_progress()}
        return {"started": True, "run_id": run_id, "send_email": send_email,
                "note": "Follow it with get_run_progress; read the result with "
                        "get_report once its state is finished."}

    def reanalyze_run(self, run_id: str, send_email: bool = False,
                      requested_by: str = "mcp") -> dict[str, Any]:
        run_id = (run_id or "").strip()
        if not run_id:
            return {"error": "run_id is required"}
        if self.start_run is None:
            return {"error": "background runs are not available in this process; use "
                             "the dawnpatrol reanalyze command"}
        if not any(r["run_id"] == run_id for r in self.store.recent_runs(500)):
            return {"error": f"no run {run_id!r}; list_reports shows the run ids"}
        started, busy = self.start_run(reanalyze=run_id, send_email=send_email,
                                       trigger=requested_by if requested_by in ("mcp", "web")
                                       else "mcp")
        if busy:
            return {"error": busy, "progress": self.get_run_progress()}
        return {"started": True, "run_id": started, "send_email": send_email,
                "note": "The analysis runs again over this run's stored data and replaces "
                        "its report; follow it with get_run_progress."}

    def get_run_progress(self) -> dict[str, Any]:
        from ..progress import read_progress
        return read_progress(self.settings.data_dir)

    # ----- trigger --------------------------------------------------------------- #

    async def trigger_analysis(self, sources: list[str] | None = None,
                                window_hours: int | None = None) -> dict[str, Any]:
        outcome, busy = await asyncio.to_thread(
            self.trigger_run, sources=sources, window_hours=window_hours,
            skip_outputs=MCP_SKIP_OUTPUTS,
        )
        if busy:
            return {"error": busy}
        if outcome is None:
            return {"error": "run did not produce an outcome"}
        if outcome.error:
            return {"error": outcome.error, "run_id": None}
        report = outcome.report
        result: dict[str, Any] = {
            "run_id": report.run_id if report else None,
            "status": report.status.value if report else None,
            "finding_count": report.finding_count if report else 0,
            "cost_usd": round(report.usage.cost_usd, 4) if report else 0.0,
            "email_sent": False,
        }
        if report:
            result["executive_summary"] = report.executive_summary
        return result


def readable_columns() -> dict[str, list[str]]:
    """Real column names of every table query_events may read."""
    return {name: [c.name for c in S.metadata.tables[name].columns]
            for name in sorted(S.AGENT_READABLE)}


def _example_query(run_id: str) -> str:
    return (f"SELECT ts, kind, src_ip, dst_ip, domain, action, message FROM events "
            f"WHERE run_id = '{run_id or '<run_id>'}' ORDER BY ts DESC LIMIT 20")


def _suffix_for(format: str) -> str:
    fmt = (format or "text").strip().lower()
    return {"text": "txt", "plaintext": "txt", "txt": "txt",
            "json": "json", "markdown": "md", "md": "md"}.get(fmt, "txt")


_FORMAT_NAMES = {"txt": "text", "json": "json", "md": "markdown"}


def _read_report_as(format: str,
                    path_for: Callable[[str], Path | None]) -> dict[str, Any] | None:
    """Read a report in the requested format, or in the first format that exists.

    Returns None only when no copy exists in any format.
    """
    wanted = _suffix_for(format)
    available = [s for s in _REPORT_SUFFIXES if (p := path_for(s)) and p.is_file()]
    if not available:
        return None
    suffix = wanted if wanted in available else available[0]
    result = _read_report_file(path_for(suffix))
    if suffix != wanted:
        result["note"] = (f"this deployment does not write {_FORMAT_NAMES[wanted]} "
                          f"reports, so this is the {_FORMAT_NAMES[suffix]} version. "
                          f"Formats available: "
                          f"{', '.join(_FORMAT_NAMES[s] for s in available)}.")
    return result


def _read_report_file(path: Path) -> dict[str, Any]:
    body = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        try:
            report = json.loads(body)
        except json.JSONDecodeError:
            pass
        else:
            # The id comes from the report itself: the file may be latest.json.
            return {"run_id": report.get("run_id"), "format": "json", "report": report}
    return {"path": str(path), "format": _FORMAT_NAMES.get(path.suffix.lstrip("."), "text"),
            "body": body}


def _jsonable_run(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in row.items():
        if key == "stages_json":
            try:
                out["stages"] = json.loads(value) if value else {}
            except ValueError:
                out["stages"] = {}
            continue
        out[key] = value.isoformat() if hasattr(value, "isoformat") else value
    return out
