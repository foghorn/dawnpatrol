"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import threading
from datetime import datetime

from . import __version__
from . import analyzers as analyzers_pkg
from . import enrichment as enrichment_pkg
from . import outputs as outputs_pkg
from . import sources as sources_pkg
from .analyzers.base import Analyzer
from .config import Settings
from .context import RunContext, new_run_id
from .enrichment.base import Enricher
from .errors import ConfigError, DawnPatrolError
from .logging_setup import configure
from .models import UTC, Window
from .outputs.base import Output
from .profile import Profile
from .providers.registry import available_providers
from .registry import discover, env_satisfied
from .render import RENDERERS
from .render import render as render_with
from .runner import STOP_STAGES, Runner
from .scheduler import Scheduler, heartbeat_age_seconds
from .sources.base import Source
from .store import Store

log = logging.getLogger("dawnpatrol")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dawnpatrol",
        description="Scheduled network threat-hunting pipeline with an AI analysis harness.",
    )
    p.add_argument("--version", action="version", version=f"dawnpatrol {__version__}")
    p.add_argument("--log-level", default=None, help="DEBUG, INFO, WARNING, ERROR")
    sub = p.add_subparsers(dest="command")

    sub.add_parser("serve", help="run the scheduler loop (default)")
    rea = sub.add_parser("reanalyze", help="run the AI analysis again for a stored run "
                                           "(e.g. one whose analysis failed)")
    rea.add_argument("run_id")
    rea.add_argument("--email", action="store_true",
                     help="also email the new report (default: files and console only)")
    sub.add_parser("web", help="run only the web console, against an MCP server "
                               "(DAWNPATROL_WEB_MCP_URL)")

    run = sub.add_parser("run", help="execute one run now")
    run.add_argument("--window-hours", type=int, default=None)
    run.add_argument("--dry-run", action="store_true",
                     help="do everything except actually deliver")
    run.add_argument("--ephemeral", action="store_true",
                     help="delete this run's database rows and report files "
                          "immediately after it finishes (success or failure); "
                          "delivery still happens for real unless --dry-run is "
                          "also set. Does not undo this run's contribution to "
                          "the long-term entity baseline.")
    run.add_argument("--stop-after", choices=STOP_STAGES, default="",
                     help="halt after a stage; 'analyze' costs no API spend")
    run.add_argument("--print", dest="do_print", action="store_true",
                     help="print the rendered report to stdout")
    run.add_argument("--format", default="plaintext", choices=sorted(RENDERERS))

    sub.add_parser("validate", help="check configuration and profile, then exit")
    sub.add_parser("list-plugins", help="show discovered plugins and why each is on or off")
    sub.add_parser("probe", help="run each source's self-test against the live systems")
    sub.add_parser("healthcheck", help="exit non-zero if the scheduler looks wedged")
    sub.add_parser("init-db", help="create database tables and exit")

    hunt = sub.add_parser("hunt", help="search retained history for an IOC")
    hunt.add_argument("--domain")
    hunt.add_argument("--ip")
    hunt.add_argument("--ioc-file", action="append", default=[],
                      help="sweep history for every indicator in an IoC list (CSV or "
                           "text); repeatable, and a folder reads every list in it")
    hunt.add_argument("--days", type=int, default=180)

    rep = sub.add_parser("render", help="re-render a stored run")
    rep.add_argument("run_id")
    rep.add_argument("--format", default="plaintext", choices=sorted(RENDERERS))

    sup = sub.add_parser("suppress", help="tune out a false positive, with an expiry")
    sup.add_argument("--taxonomy")
    sup.add_argument("--entity")
    sup.add_argument("--title-contains")
    sup.add_argument("--max-severity")
    sup.add_argument("--reason", required=True)
    sup.add_argument("--days", type=int, default=90)
    sup.add_argument("--author", default="cli")

    sub.add_parser("suppressions", help="list active suppressions")
    unsup = sub.add_parser("unsuppress", help="remove a suppression by id")
    unsup.add_argument("suppression_id", type=int)

    runs = sub.add_parser("runs", help="list recent runs")
    runs.add_argument("--limit", type=int, default=15)

    delr = sub.add_parser("delete-run", help="permanently remove one run's data "
                          "(events, metrics, signals, findings, report files); "
                          "does not affect the long-term entity baseline")
    delr.add_argument("run_id")
    delr.add_argument("--force", action="store_true",
                      help="delete even if the run has no recorded finish time "
                           "(looks still in progress)")

    sub.add_parser("canary", help="report on the most recent detection self-test")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = args.command or "serve"

    try:
        settings = Settings.from_env()
    except (ConfigError, ValueError, FileNotFoundError) as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    configure(args.log_level or settings.log_level, settings.secrets)

    try:
        return _dispatch(command, args, settings)
    except DawnPatrolError as exc:
        log.error("%s", exc)
        return 1
    except KeyboardInterrupt:
        log.info("interrupted")
        return 130


def _dispatch(command: str, args: argparse.Namespace, settings: Settings) -> int:
    # Commands that need neither database nor profile.
    if command == "list-plugins":
        return cmd_list_plugins(settings)
    if command == "healthcheck":
        return cmd_healthcheck(settings)
    if command == "web":
        return cmd_web(settings)

    settings.ensure_dirs()
    profile = Profile.load(settings.profile_path)
    store = Store(settings.db, settings.retention)
    store.create_all()

    try:
        handlers = {
            "serve": cmd_serve, "run": cmd_run, "validate": cmd_validate,
            "probe": cmd_probe, "init-db": cmd_init_db, "hunt": cmd_hunt,
            "render": cmd_render, "suppress": cmd_suppress,
            "suppressions": cmd_suppressions, "unsuppress": cmd_unsuppress,
            "runs": cmd_runs, "canary": cmd_canary, "delete-run": cmd_delete_run,
            "reanalyze": cmd_reanalyze,
        }
        handler = handlers.get(command)
        if handler is None:
            print(f"unknown command {command!r}", file=sys.stderr)
            return 2
        return handler(settings, profile, store, args)
    finally:
        store.dispose()


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #


def cmd_serve(settings, profile, store, args) -> int:
    runner = Runner(settings, profile, store)
    run_lock = threading.Lock()
    busy_msg = "a run is already in progress; try again shortly"

    def guarded_run(**kwargs):
        """Shared by the scheduler and the MCP trigger tool - never two runs at once."""
        if not run_lock.acquire(blocking=False):
            return None, busy_msg
        try:
            return runner.run(**kwargs), None
        finally:
            run_lock.release()

    def start_run(reanalyze: str | None = None, **kwargs):
        """Start a run in a background thread (MCP start_analysis, the web
        console), or with ``reanalyze=<run_id>`` a re-analysis of a stored run.
        Takes the same lock, so it can't overlap any other run."""
        if not run_lock.acquire(blocking=False):
            return None, busy_msg
        run_id = reanalyze or new_run_id()

        def work() -> None:
            try:
                if reanalyze:
                    outcome = runner.reanalyze(reanalyze, **kwargs)
                else:
                    outcome = runner.run(fresh_run_id=run_id, **kwargs)
                if outcome.error:
                    log.error("run error: %s", outcome.error)
            except Exception:  # noqa: BLE001 - runner.run records its own failures
                log.exception("background run %s crashed", run_id)
            finally:
                run_lock.release()

        threading.Thread(target=work, name=f"run-{run_id}", daemon=True).start()
        return run_id, None

    def job() -> None:
        outcome, busy = guarded_run(trigger="scheduled")
        if busy:
            log.warning("scheduled run skipped: %s", busy)
        elif outcome.error:
            log.error("run error: %s", outcome.error)

    if settings.mcp.enabled:
        from .mcpserver import serve_forever
        from .mcpserver.auth import resolve_token
        token = resolve_token(settings)
        thread = threading.Thread(
            target=serve_forever, args=(settings, profile, store, guarded_run),
            kwargs={"start_run": start_run, "token": token},
            name="mcp-server", daemon=True,
        )
        thread.start()
        if settings.web.enabled:
            from .web import serve_forever as serve_web
            threading.Thread(target=serve_web, args=(settings,),
                             kwargs={"default_token": token},
                             name="web-console", daemon=True).start()
    elif settings.web.enabled:
        log.warning("DAWNPATROL_WEB_ENABLED is set but the console needs the MCP server: "
                    "set DAWNPATROL_MCP_ENABLED=true (the console is not started)")

    return Scheduler(settings, job).serve()


def cmd_reanalyze(settings, profile, store, args) -> int:
    from .progress import read_progress
    current = read_progress(settings.data_dir)
    if current.get("state") == "running":
        print(f"a run is in progress ({current.get('run_id')}, started by "
              f"{current.get('trigger')}); try again when it finishes", file=sys.stderr)
        return 1
    outcome = Runner(settings, profile, store).reanalyze(args.run_id, send_email=args.email,
                                                         trigger="cli")
    if outcome.error:
        log.error("re-analysis failed: %s", outcome.error)
        return 1
    r = outcome.report
    print(f"{r.status.value}: {r.finding_count} finding(s), run {r.run_id} re-analysed"
          + (" (analysis failed again; statistics only)" if r.degraded else ""))
    return 0


def cmd_web(settings) -> int:
    """The console on its own, pointed at an MCP server elsewhere."""
    from .web import serve_forever as serve_web
    if not settings.web.mcp_url and not settings.mcp.enabled:
        log.info("DAWNPATROL_WEB_MCP_URL is not set; using the local MCP address "
                 "http://127.0.0.1:%d%s", settings.mcp.port, settings.mcp.path)
    serve_web(settings)
    return 0


def cmd_run(settings, profile, store, args) -> int:
    runner = Runner(settings, profile, store)
    outcome = runner.run(
        window_hours=args.window_hours,
        dry_run=args.dry_run,
        stop_after=args.stop_after,
        trigger="cli",
    )
    try:
        if outcome.error:
            log.error("run failed: %s", outcome.error)
            return 1
        if outcome.report and args.do_print:
            print(render_with(args.format, outcome.report))
        if outcome.report and not args.do_print and not outcome.stopped_after:
            r = outcome.report
            print(f"{r.status.value}: {r.finding_count} finding(s), "
                  f"{r.canary_summary}, run {r.run_id}")
        if outcome.stopped_after == "analyze" and outcome.report:
            print(f"\n{len(outcome.report.metrics)} metrics, "
                  f"{len(outcome.report.signals)} signals, no API spend.")
            for signal in sorted(outcome.report.signals,
                                 key=lambda s: -int(s.severity_hint))[:15]:
                print(f"  [{signal.severity_hint.label():8}] {signal.id}: {signal.title}")
        failed = [d for d in outcome.deliveries if not d.ok]
        return 1 if failed else 0
    finally:
        if args.ephemeral and outcome.run_id:
            _cleanup_ephemeral_run(settings, store, outcome.run_id)


def _cleanup_ephemeral_run(settings: Settings, store: Store, run_id: str) -> None:
    """Best-effort: an ephemeral run's own failure shouldn't mask itself."""
    try:
        deleted = store.delete_run(run_id, force=True)
        removed_files = _delete_run_files(settings, run_id)
        log.info("ephemeral cleanup for %s: %s, %d file(s) removed",
                 run_id, deleted, len(removed_files))
    except DawnPatrolError as exc:
        log.warning("ephemeral cleanup failed for run %s: %s", run_id, exc)


def _delete_run_files(settings: Settings, run_id: str) -> list[str]:
    """Remove a run's report files, and latest.* if it was the most recent."""
    removed: list[str] = []
    out = settings.output_dir
    for path in out.glob(f"*/report-{run_id}.*"):
        path.unlink(missing_ok=True)
        removed.append(str(path))
    latest_json = out / "latest.json"
    is_latest = False
    if latest_json.is_file():
        try:
            is_latest = json.loads(latest_json.read_text(encoding="utf-8")
                                   ).get("run_id") == run_id
        except (OSError, json.JSONDecodeError):
            is_latest = False
    if is_latest:
        for latest in out.glob("latest.*"):
            latest.unlink(missing_ok=True)
            removed.append(str(latest))
    return removed


def cmd_validate(settings, profile, store, args) -> int:
    print("configuration")
    for key, value in settings.describe().items():
        print(f"  {key:22}: {value}")
    print(f"\nprofile: {profile.site_name}")
    print(f"  zones  : {len(profile.zones)} "
          f"({', '.join(z.name for z in profile.zones) or 'none'})")
    print(f"  hosts  : {len(profile.hosts)}")
    print(f"  quirks : {len(profile.known_quirks)}")
    if not profile.zones:
        print("  WARNING: no zones defined; segment review and zone attribution "
              "will be unavailable")
    print("\ndatabase: reachable, tables present")
    if settings.mcp.notebook_enabled and not settings.mcp.enabled:
        print("  WARNING: DAWNPATROL_MCP_NOTEBOOK_ENABLED is set but "
              "DAWNPATROL_MCP_ENABLED is not - no agent can submit a note "
              "until the MCP server itself is also enabled")
    providers = available_providers()
    from .iocs import ioc_paths, load_iocs
    from .secrets import read_env

    ioc_files = ioc_paths(read_env("DAWNPATROL_IOC_PATHS", ""))
    print(f"\nIoC lists: {load_iocs(ioc_files).summary() if ioc_files else 'none'}")
    print(f"\nproviders discovered: {', '.join(sorted(providers)) or 'none'}")
    fallback = (f", then fallback: {' -> '.join(settings.ai_fallbacks)}"
                if settings.ai_fallbacks else "")
    print(f"\nAI models configured (active: {settings.ai_active!r}{fallback}):")
    failed = False
    for name in sorted(settings.ai_profiles):
        ai = settings.ai_profiles[name]
        marker = (" <- active" if name == settings.ai_active
                  else f" <- fallback {settings.ai_fallbacks.index(name) + 1}"
                  if name in settings.ai_fallbacks else "")
        cls = providers.get(ai.provider)
        if cls is None:
            print(f"  {name} ({ai.provider}/{ai.model}): ERROR - provider not found{marker}")
            failed = failed or name == settings.ai_active
            continue
        ok, reason = cls(ai).available() if ai.enabled else (True, "AI disabled")
        state = "ready" if ok else f"NOT READY - {reason}"
        print(f"  {name} ({ai.provider}/{ai.model}): {state}{marker}")
        if not ok and name == settings.ai_active:
            failed = True
    return 1 if failed else 0


def cmd_list_plugins(settings: Settings) -> int:
    groups = [
        ("sources", sources_pkg, Source, "source"),
        ("analyzers", analyzers_pkg, Analyzer, "analyzer"),
        ("enrichment", enrichment_pkg, Enricher, "enricher"),
        ("outputs", outputs_pkg, Output, "output"),
    ]
    for label, package, base, kind in groups:
        print(f"\n{label}:")
        classes = discover(package, base)
        if not classes:
            print("  (none discovered)")
            continue
        for cls in classes:
            satisfied, missing = env_satisfied(getattr(cls, "requires_env", frozenset()))
            allowed = settings.allowed(kind, cls.name)
            if not allowed:
                state = "disabled (config)"
            elif satisfied:
                state = "ENABLED"
            else:
                state = f"disabled (needs {', '.join(missing)})"
            print(f"  {cls.name:22} {state}")
    print("\nproviders:")
    for name, _cls in sorted(available_providers().items()):
        marker = " <- selected" if name == settings.ai.provider else ""
        print(f"  {name:22}{marker}")
    print("\nrenderers:")
    print(f"  {', '.join(sorted(RENDERERS))}")
    return 0


def cmd_probe(settings, profile, store, args) -> int:
    runner = Runner(settings, profile, store)
    sources = runner.load_sources()
    if not sources:
        print("no sources are enabled; nothing to probe")
        return 1
    ctx = RunContext(
        run_id=new_run_id(), started_at=datetime.now(UTC),
        window=Window.ending_now(settings.window_hours),
        settings=settings, profile=profile, store=store,
    )
    failures = 0
    for source in sources:
        print(f"\n{source.name}:")
        try:
            probes = source.self_test(ctx)
        except Exception as exc:  # noqa: BLE001
            print(f"  self_test raised {type(exc).__name__}: {exc}")
            failures += 1
            continue
        if not probes:
            print("  (this source declares no probes)")
            continue
        for probe in probes:
            state = "ok  " if probe.ok else "FAIL"
            print(f"  [{state}] {probe.name:24} status={probe.status} "
                  f"records={probe.records} {probe.detail}".rstrip())
            if not probe.ok:
                failures += 1
    return 1 if failures else 0


def cmd_init_db(settings, profile, store, args) -> int:
    print(f"tables created in {settings.db.display}")
    return 0


def cmd_hunt(settings, profile, store, args) -> int:
    if args.ioc_file:
        return _hunt_ioc_files(store, args.ioc_file, args.days)
    if not args.domain and not args.ip:
        print("supply --domain, --ip or --ioc-file", file=sys.stderr)
        return 2
    rows = (store.hunt_domain(args.domain, args.days) if args.domain
            else store.hunt_ip(args.ip, args.days))
    target = args.domain or args.ip
    if not rows:
        print(f"no record of {target} in {args.days} days of retained history.")
        print("This is bounded by retention, and is not proof of absence.")
        return 0
    print(f"{len(rows)} record(s) for {target} in the last {args.days} days:\n")
    for row in rows:
        print("  " + "  ".join(f"{k}={v}" for k, v in row.items()))
    return 0


def _hunt_ioc_files(store, paths: list[str], days: int) -> int:
    from .iocs import ioc_paths, load_iocs

    files = ioc_paths(",".join(paths))
    if not files:
        print(f"no IoC list found at {', '.join(paths)}", file=sys.stderr)
        return 2
    iocs = load_iocs(files)
    print(f"IoC lists: {iocs.summary()}")
    ips, domains = store.history_values(days)
    ip_hits = iocs.match_ips(ips)
    dom_hits = iocs.match_domains(domains)
    if not ip_hits and not dom_hits:
        print(f"no indicator seen in {days} days of retained history "
              f"({len(ips)} addresses, {len(domains)} domains checked).")
        print("This is bounded by retention, and is not proof of absence.")
        return 0
    rows = store.history_for(sorted(ip_hits), sorted(dom_hits), days)
    for value, inds in sorted((ip_hits | dom_hits).items()):
        ind = max(inds, key=lambda i: i.severity)
        label = f"{ind.tier or ind.severity.label()} {ind.value}"
        if ind.value != value:
            label += f" (matched {value})"
        print(f"\n{label}  [{ind.campaign or ind.source or ind.origin}]")
        for row in rows:
            if value in (row.get("src_ip"), row.get("dst_ip"), row.get("domain")):
                print("  " + "  ".join(f"{k}={v}" for k, v in row.items()))
    print("\nRetained history keeps no firewall action: check whether contact was "
          "dropped before treating it as a breach.")
    return 0


def cmd_render(settings, profile, store, args) -> int:
    print(f"re-rendering stored runs is not implemented yet (run {args.run_id}).",
          file=sys.stderr)
    print("The JSON report written by the 'file' output is the durable record.",
          file=sys.stderr)
    return 2


def cmd_suppress(settings, profile, store, args) -> int:
    matcher = {}
    if args.taxonomy:
        matcher["taxonomy"] = args.taxonomy
    if args.entity:
        matcher["entity"] = args.entity
    if args.title_contains:
        matcher["title_contains"] = args.title_contains
    if args.max_severity:
        matcher["max_severity"] = args.max_severity
    if not any(k in matcher for k in ("taxonomy", "entity", "title_contains")):
        print("supply at least one of --taxonomy, --entity, --title-contains",
              file=sys.stderr)
        return 2
    sid = store.add_suppression(matcher, args.reason, args.author, args.days)
    print(f"suppression {sid} created, expires in {args.days} days: {matcher}")
    print("Matching findings will be moved to the report appendix, not deleted.")
    return 0


def cmd_suppressions(settings, profile, store, args) -> int:
    rows = store.active_suppressions()
    if not rows:
        print("no active suppressions")
        return 0
    for row in rows:
        print(f"  [{row['id']}] {json.dumps(row['matcher'])}")
        print(f"       reason: {row['reason']}  expires: {row['expires']}")
    return 0


def cmd_unsuppress(settings, profile, store, args) -> int:
    if store.delete_suppression(args.suppression_id):
        print(f"suppression {args.suppression_id} removed")
        return 0
    print(f"no suppression with id {args.suppression_id}", file=sys.stderr)
    return 1


def cmd_runs(settings, profile, store, args) -> int:
    rows = store.recent_runs(args.limit)
    if not rows:
        print("no runs recorded yet")
        return 0
    print(f"{'run_id':30} {'status':7} {'find':>4} {'cost':>7}  window")
    for row in rows:
        status = row.get("status") or ("ERROR" if row.get("error") else "?")
        print(f"{row['run_id']:30} {status:7} {row.get('finding_count') or 0:>4} "
              f"{row.get('cost_usd') or 0:>7.3f}  "
              f"{row['window_start']} -> {row['window_end']}")
    return 0


def cmd_delete_run(settings, profile, store, args) -> int:
    deleted = store.delete_run(args.run_id, force=args.force)
    removed_files = _delete_run_files(settings, args.run_id)
    print(f"deleted run {args.run_id}:")
    for table, count in sorted(deleted.items()):
        print(f"  {table:16} {count}")
    if removed_files:
        print(f"  {len(removed_files)} output file(s) removed")
    print("\nNote: this does not undo the run's contribution to the long-term "
          "entity baseline (occurrence counts, first/last seen in the "
          "`entities` table) - that table isn't scoped to a single run and "
          "can't be reversed per run.")
    return 0


def cmd_canary(settings, profile, store, args) -> int:
    runs = store.recent_runs(1)
    if not runs:
        print("no runs recorded yet")
        return 0
    from sqlalchemy import select

    from . import schema as S

    with store.engine.connect() as conn:
        rows = conn.execute(
            select(S.canaries).where(S.canaries.c.run_id == runs[0]["run_id"])
        ).mappings().all()
    if not rows:
        print(f"run {runs[0]['run_id']} recorded no canaries")
        return 0
    failures = 0
    for row in rows:
        state = "detected" if row["detected"] else "NOT DETECTED"
        print(f"  {row['canary']:22} {state}  {row['detail'] or ''}")
        if not row["detected"]:
            failures += 1
    return 1 if failures else 0


def cmd_healthcheck(settings: Settings) -> int:
    """Exit non-zero when the scheduler has stopped ticking."""
    age = heartbeat_age_seconds(settings.data_dir)
    if age is None:
        print("no heartbeat yet", file=sys.stderr)
        return 1
    if age > 900:
        print(f"heartbeat is {age:.0f}s old", file=sys.stderr)
        return 1
    print(f"ok (heartbeat {age:.0f}s old)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
