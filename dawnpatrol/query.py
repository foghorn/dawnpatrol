"""Typed query helpers over a run's events.

Analyzers use this instead of raw SQL so they stay short, readable, and portable
across SQLite and MySQL. Every method is scoped to one run_id.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import Integer, and_, case, cast, func, or_, select

from . import schema as S
from .models import EventKind
from .store import Store, _aware


class EventQuery:
    """Read-side API for analyzers. Immutable, cheap to construct.

    A query can be scoped to, or away from, particular sources. That is how
    canary events stay out of the reported statistics while still being visible
    to a second verification pass: real analysis runs on a query that excludes
    them, and detection is proven on a query that contains only them.
    """

    def __init__(self, store: Store, run_id: str, *,
                 exclude_sources: set[str] | None = None,
                 only_sources: set[str] | None = None) -> None:
        self.store = store
        self.run_id = run_id
        self.exclude_sources = exclude_sources or set()
        self.only_sources = only_sources or set()
        self._engine = store.engine

    # ----- predicates ------------------------------------------------------- #

    def _base(self, **filters: Any):
        clauses = [S.events.c.run_id == self.run_id]
        if self.only_sources:
            clauses.append(S.events.c.source.in_(sorted(self.only_sources)))
        if self.exclude_sources:
            clauses.append(S.events.c.source.notin_(sorted(self.exclude_sources)))
        for key, value in filters.items():
            if value is None:
                continue
            col = getattr(S.events.c, key, None)
            if col is None:
                raise KeyError(f"unknown event column {key!r}")
            if isinstance(value, (list, tuple, set)):
                clauses.append(col.in_(list(value)))
            else:
                if key == "kind":
                    value = str(value)
                clauses.append(col == value)
        return and_(*clauses)

    # ----- scalars ---------------------------------------------------------- #

    def count(self, **filters: Any) -> int:
        with self._engine.connect() as conn:
            return int(conn.execute(
                select(func.count()).select_from(S.events).where(self._base(**filters))
            ).scalar_one())

    def count_zone(self, zone: str, **filters: Any) -> int:
        """Count events touching ``zone`` on either side of the flow.

        A plain ``count(src_zone=zone)`` only sees traffic originating in the
        zone - a segment whose firewall activity is exclusively inbound
        (something else being blocked reaching in) reads as zero, which is
        indistinguishable from "no firewall activity at all". Mirrors the
        src_ip/dst_ip union already used for the distinct-client count.
        """
        with self._engine.connect() as conn:
            return int(conn.execute(
                select(func.count()).select_from(S.events).where(
                    self._base(**filters),
                    or_(S.events.c.src_zone == zone, S.events.c.dst_zone == zone),
                )
            ).scalar_one())

    def distinct_count(self, column: str, **filters: Any) -> int:
        col = getattr(S.events.c, column)
        with self._engine.connect() as conn:
            return int(conn.execute(
                select(func.count(func.distinct(col)))
                .where(self._base(**filters), col.is_not(None))
            ).scalar_one())

    def kinds_present(self) -> set[EventKind]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(func.distinct(S.events.c.kind)).where(self._base())
            ).all()
        out = set()
        for (k,) in rows:
            try:
                out.add(EventKind(k))
            except ValueError:
                continue
        return out

    def sources_present(self) -> set[str]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(func.distinct(S.events.c.source)).where(self._base())
            ).all()
        return {r[0] for r in rows}

    def time_bounds(self, **filters: Any) -> tuple[datetime | None, datetime | None]:
        with self._engine.connect() as conn:
            row = conn.execute(
                select(func.min(S.events.c.ts), func.max(S.events.c.ts))
                .where(self._base(**filters))
            ).first()
        if not row or row[0] is None:
            return None, None
        return _aware(row[0]), _aware(row[1])

    # ----- groupings -------------------------------------------------------- #

    def top(self, column: str, n: int = 15, *, by: str = "count",
            **filters: Any) -> list[tuple[Any, int]]:
        """Top ``n`` values of ``column``.

        ``by="count"`` ranks by raw hit count; ``by="unique:<other>"`` ranks by
        distinct values of another column - the difference between "one host hit
        this port a lot" and "many hosts probed this port", which is the more
        interesting signal.
        """
        col = getattr(S.events.c, column)
        if by.startswith("unique:"):
            other = getattr(S.events.c, by.split(":", 1)[1])
            measure = func.count(func.distinct(other))
        else:
            measure = func.count()
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(col, measure.label("n"))
                .where(self._base(**filters), col.is_not(None))
                .group_by(col).order_by(func.count().desc() if by == "count" else measure.desc())
                .limit(n)
            ).all()
        return [(r[0], int(r[1])) for r in rows]

    def group_pairs(self, col_a: str, col_b: str, n: int = 20,
                    **filters: Any) -> list[tuple[Any, Any, int]]:
        a, b = getattr(S.events.c, col_a), getattr(S.events.c, col_b)
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(a, b, func.count().label("n"))
                .where(self._base(**filters), a.is_not(None))
                .group_by(a, b).order_by(func.count().desc()).limit(n)
            ).all()
        return [(r[0], r[1], int(r[2])) for r in rows]

    def hourly(self, **filters: Any) -> dict[str, int]:
        """Event counts bucketed by hour. Portable across both dialects."""
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.ts).where(self._base(**filters))
            ).all()
        buckets: dict[str, int] = {}
        for (ts,) in rows:
            key = _aware(ts).strftime("%Y-%m-%d %H:00")
            buckets[key] = buckets.get(key, 0) + 1
        return dict(sorted(buckets.items()))

    def hourly_zone(self, zone: str, **filters: Any) -> dict[str, int]:
        """Like :meth:`hourly`, but touching ``zone`` on either side - see
        :meth:`count_zone` for why src_zone alone under-counts."""
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.ts).where(
                    self._base(**filters),
                    or_(S.events.c.src_zone == zone, S.events.c.dst_zone == zone),
                )
            ).all()
        buckets: dict[str, int] = {}
        for (ts,) in rows:
            key = _aware(ts).strftime("%Y-%m-%d %H:00")
            buckets[key] = buckets.get(key, 0) + 1
        return dict(sorted(buckets.items()))

    def timestamps_for(self, limit: int = 20000, **filters: Any) -> list[datetime]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.ts).where(self._base(**filters))
                .order_by(S.events.c.ts.asc()).limit(limit)
            ).all()
        return [_aware(r[0]) for r in rows]

    def distinct_values(self, column: str, limit: int = 5000, **filters: Any) -> list[Any]:
        col = getattr(S.events.c, column)
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(func.distinct(col))
                .where(self._base(**filters), col.is_not(None)).limit(limit)
            ).all()
        return [r[0] for r in rows]

    def sample(self, n: int = 20, *, with_id: bool = False,
               **filters: Any) -> list[dict[str, Any]]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events).where(self._base(**filters))
                .order_by(S.events.c.ts.desc()).limit(n)
            ).mappings().all()
        return [_sample_row(r, with_id) for r in rows]

    def sample_by_dedup(self, keys: Sequence[str], n: int = 20, *,
                        with_id: bool = False) -> list[dict[str, Any]]:
        if not keys:
            return []
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events)
                .where(self._base(), S.events.c.dedup_key.in_(list(keys)[:200]))
                .limit(n)
            ).mappings().all()
        return [_sample_row(r, with_id) for r in rows]

    def existing_ids(self, ids: Sequence[int]) -> set[int]:
        """The subset of ``ids`` that are events within this query's scope."""
        if not ids:
            return set()
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.id).where(self._base(), S.events.c.id.in_(list(ids)))
            ).all()
        return {int(r[0]) for r in rows}

    # ----- DNS-specific helpers ---------------------------------------------- #

    def dns_domain_stats(self, n: int = 50, blocked: bool | None = None
                         ) -> list[tuple[str, int, int]]:
        """(domain, total_queries, blocked_queries) ordered by total."""
        blocked_expr = func.sum(
            case((S.events.c.blocked.is_(True), 1), else_=0)
        ).label("blocked_n")
        clauses = [self._base(kind=EventKind.DNS), S.events.c.domain.is_not(None)]
        if blocked is not None:
            clauses.append(S.events.c.blocked.is_(blocked))
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.domain, func.count().label("n"), blocked_expr)
                .where(and_(*clauses))
                .group_by(S.events.c.domain)
                .order_by(func.count().desc()).limit(n)
            ).all()
        return [(r[0], int(r[1]), int(r[2] or 0)) for r in rows]

    def dns_client_stats(self, n: int = 30) -> list[tuple[str, int, int]]:
        blocked_expr = func.sum(
            case((S.events.c.blocked.is_(True), 1), else_=0)
        ).label("blocked_n")
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.client_ip, func.count().label("n"), blocked_expr)
                .where(self._base(kind=EventKind.DNS), S.events.c.client_ip.is_not(None))
                .group_by(S.events.c.client_ip)
                .order_by(func.count().desc()).limit(n)
            ).all()
        return [(r[0], int(r[1]), int(r[2] or 0)) for r in rows]

    def dns_client_domain_stats(self, limit: int = 50000) -> list[tuple[str, str, int]]:
        """(client_ip, domain, queries) for every distinct pair this run -
        deliberately unranked by count, unlike :meth:`group_pairs`. A
        subdomain-fanout detector needs every distinct domain a client asked
        for, not just the most-repeated ones: each tunneling subdomain is
        typically queried exactly once (the payload changes every request),
        which a count-descending ranking would push to the bottom and a
        small limit would then truncate away entirely."""
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.client_ip, S.events.c.domain, func.count().label("n"))
                .where(self._base(kind=EventKind.DNS), S.events.c.client_ip.is_not(None),
                       S.events.c.domain.is_not(None))
                .group_by(S.events.c.client_ip, S.events.c.domain)
                .order_by(S.events.c.client_ip, S.events.c.domain)
                .limit(limit)
            ).all()
        return [(r[0], r[1], int(r[2])) for r in rows]

    def dns_pairs_for_ioc(self, limit: int = 50000) -> list[tuple[str | None, str, int, int]]:
        """(client_ip, domain, queries, blocked) for the long-term IOC slice."""
        blocked_expr = func.sum(case((S.events.c.blocked.is_(True), 1), else_=0))
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.client_ip, S.events.c.domain,
                       func.count().label("n"), blocked_expr)
                .where(self._base(kind=EventKind.DNS), S.events.c.domain.is_not(None))
                .group_by(S.events.c.client_ip, S.events.c.domain)
                .order_by(func.count().desc()).limit(limit)
            ).all()
        return [(r[0], r[1], int(r[2]), int(r[3] or 0)) for r in rows]

    def bytes_by_pair(self, n: int = 500, **filters: Any) -> list[tuple[str, str, int, int]]:
        """(src_ip, dst_ip, total_bytes, hits) - sum of ``pkt_len`` per (src,
        dst) pair, ordered by bytes descending. A pair with no ``pkt_len`` on
        any of its events contributes 0, never null - callers should not have
        to special-case missing data."""
        bytes_expr = func.coalesce(
            func.sum(cast(S.events.c.pkt_len, Integer)), 0
        ).label("bytes")
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(S.events.c.src_ip, S.events.c.dst_ip, bytes_expr,
                       func.count().label("hits"))
                .where(self._base(**filters), S.events.c.src_ip.is_not(None),
                       S.events.c.dst_ip.is_not(None))
                .group_by(S.events.c.src_ip, S.events.c.dst_ip)
                .order_by(bytes_expr.desc()).limit(n)
            ).all()
        return [(r[0], r[1], int(r[2] or 0), int(r[3])) for r in rows]

    #: Event kinds whose src/dst addresses are real network contacts: firewall
    #: and flow logs, web requests, logins (SSH, console), cloud API calls and
    #: GuardDuty findings. Indicator matching covers all of them.
    CONTACT_KINDS = (EventKind.FIREWALL, EventKind.FLOW, EventKind.HTTP, EventKind.AUTH,
                     EventKind.IDS, EventKind.OTHER)

    def all_traffic_ips(self) -> set[str]:
        """Every distinct src/dst address on contact events (CONTACT_KINDS), uncapped.

        For indicator matching, where the one address that matters is likely
        to have a single hit and would be the first to fall off a top-N list.
        """
        kinds = [str(k) for k in self.CONTACT_KINDS]
        out: set[str] = set()
        with self._engine.connect() as conn:
            for col in (S.events.c.src_ip, S.events.c.dst_ip):
                out.update(r[0] for r in conn.execute(
                    select(col).where(self._base(kind=kinds), col.is_not(None)).distinct()
                ) if r[0])
        return out

    def all_user_agents(self) -> set[str]:
        """Every distinct user agent this run (HTTP requests, cloud API calls)."""
        with self._engine.connect() as conn:
            return {r[0] for r in conn.execute(
                select(S.events.c.user_agent)
                .where(self._base(), S.events.c.user_agent.is_not(None)).distinct()
            ) if r[0]}

    def all_dns_domains(self) -> set[str]:
        """Every distinct domain looked up this run, uncapped."""
        with self._engine.connect() as conn:
            return {r[0] for r in conn.execute(
                select(S.events.c.domain)
                .where(self._base(kind=EventKind.DNS), S.events.c.domain.is_not(None))
                .distinct()
            ) if r[0]}

    def traffic_involving(self, ips: Sequence[str], limit: int = 2000
                          ) -> list[dict[str, Any]]:
        """Contact events (CONTACT_KINDS) to or from ``ips``, grouped by kind,
        source, pair, port and action."""
        if not ips:
            return []
        e = S.events.c
        kinds = [str(k) for k in self.CONTACT_KINDS]
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(e.src_ip, e.dst_ip, e.dst_port, e.proto, e.action, e.kind, e.source,
                       func.count().label("n"), func.min(e.ts), func.max(e.ts))
                .where(self._base(kind=kinds), or_(e.src_ip.in_(list(ips)),
                                                    e.dst_ip.in_(list(ips))))
                .group_by(e.src_ip, e.dst_ip, e.dst_port, e.proto, e.action, e.kind, e.source)
                .order_by(func.count().desc()).limit(limit)
            ).all()
        return [{"src_ip": r[0], "dst_ip": r[1], "dst_port": r[2], "proto": r[3],
                 "action": r[4], "kind": r[5], "source": r[6], "hits": int(r[7]),
                 "first": _aware(r[8]), "last": _aware(r[9])} for r in rows]

    def lookups_of(self, domains: Sequence[str], limit: int = 2000
                   ) -> list[dict[str, Any]]:
        """DNS lookups of ``domains``, grouped by client and domain."""
        if not domains:
            return []
        e = S.events.c
        blocked_expr = func.sum(case((e.blocked.is_(True), 1), else_=0))
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(e.client_ip, e.domain, func.count().label("n"), blocked_expr,
                       func.min(e.ts), func.max(e.ts))
                .where(self._base(kind=EventKind.DNS), e.domain.in_(list(domains)))
                .group_by(e.client_ip, e.domain)
                .order_by(func.count().desc()).limit(limit)
            ).all()
        return [{"client_ip": r[0], "domain": r[1], "queries": int(r[2]),
                 "blocked": int(r[3] or 0), "first": _aware(r[4]), "last": _aware(r[5])}
                for r in rows]

    def detail_rows(self, *, programs: Sequence[str] | None = None,
                    program_prefixes: Sequence[str] | None = None,
                    user_suffix: str | None = None, raw_contains: str | None = None,
                    limit: int = 20000, **filters: Any) -> list[dict[str, Any]]:
        """Events with their ``raw`` payload decoded, for analyzers that need
        fields with no column of their own (CloudTrail request targets, user
        agents). Narrow it: ``programs`` (exact), ``program_prefixes``
        (``iam:List``), ``user_suffix`` (``:root``), plus the usual filters."""
        e = S.events.c
        clauses = [self._base(**filters)]
        alts = []
        if programs:
            alts.append(e.program.in_(list(programs)))
        for p in program_prefixes or []:
            alts.append(e.program.like(p.replace("%", r"\%") + "%", escape="\\"))
        if alts:
            clauses.append(or_(*alts))
        if user_suffix:
            clauses.append(e.user.like("%" + user_suffix.replace("%", r"\%"), escape="\\"))
        if raw_contains:
            needle = "%" + raw_contains.replace("%", r"\%") + "%"
            clauses.append(or_(e.raw_json.like(needle, escape="\\"),
                               e.user.like(needle, escape="\\")))
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(e.ts, e.kind, e.user, e.program, e.action, e.src_ip, e.dst_ip,
                       e.dst_port, e.device, e.severity, e.domain, e.message, e.pkt_len,
                       e.user_agent, e.raw_json)
                .where(and_(*clauses)).order_by(e.ts).limit(limit)
            ).mappings().all()
        out = []
        for r in rows:
            d = dict(r)
            d["ts"] = _aware(d["ts"])
            raw = d.pop("raw_json")
            try:
                d["raw"] = json.loads(raw) if raw else {}
            except ValueError:
                d["raw"] = {}
            out.append(d)
        return out

    def flow_pairs_for_ioc(self, limit: int = 50000
                           ) -> list[tuple[str | None, str, int | None, str | None, int]]:
        with self._engine.connect() as conn:
            # Logins, cloud API calls and GuardDuty findings often have no
            # destination address: they are kept with an empty one (hunts match
            # either side) and their kind in place of a protocol.
            dst = func.coalesce(S.events.c.dst_ip, "")
            proto = func.coalesce(S.events.c.proto, S.events.c.kind)
            rows = conn.execute(
                select(S.events.c.src_ip, dst, S.events.c.dst_port, proto,
                       func.count().label("n"))
                .where(self._base(kind=[str(k) for k in self.CONTACT_KINDS]),
                       or_(S.events.c.dst_ip.is_not(None), S.events.c.src_ip.is_not(None)))
                .group_by(S.events.c.src_ip, dst, S.events.c.dst_port, proto)
                .order_by(func.count().desc()).limit(limit)
            ).all()
        return [(r[0], r[1], r[2], r[3], int(r[4])) for r in rows]

    # ----- pattern helpers for the firewall analyzers ------------------------ #

    def source_profile(self, n: int = 40, **filters: Any) -> list[dict[str, Any]]:
        """Per-source-IP shape: hits, distinct ports, port spread, TTL spread, timing."""
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(
                    S.events.c.src_ip,
                    func.count().label("hits"),
                    func.count(func.distinct(S.events.c.dst_port)).label("ports"),
                    func.min(S.events.c.ts).label("first"),
                    func.max(S.events.c.ts).label("last"),
                    func.min(cast(S.events.c.ttl, Integer)).label("ttl_min"),
                    func.max(cast(S.events.c.ttl, Integer)).label("ttl_max"),
                    func.count(func.distinct(S.events.c.src_port)).label("sports"),
                )
                .where(self._base(**filters), S.events.c.src_ip.is_not(None))
                .group_by(S.events.c.src_ip)
                .order_by(func.count().desc()).limit(n)
            ).mappings().all()
        out = []
        for r in rows:
            first, last = _aware(r["first"]), _aware(r["last"])
            out.append({
                "src_ip": r["src_ip"],
                "hits": int(r["hits"]),
                "distinct_dst_ports": int(r["ports"] or 0),
                "distinct_src_ports": int(r["sports"] or 0),
                "first_seen": first.strftime("%Y-%m-%d %H:%M:%S") if first else None,
                "last_seen": last.strftime("%Y-%m-%d %H:%M:%S") if last else None,
                "duration_hours": round((last - first).total_seconds() / 3600.0, 2)
                if first and last else 0.0,
                "ttl_min": r["ttl_min"],
                "ttl_max": r["ttl_max"],
            })
        return out

    def low_ttl_pairs(self, max_ttl: int, limit: int = 20000,
                      **filters: Any) -> list[dict[str, Any]]:
        """Per (source, destination, protocol, TTL) counts for TTLs at or below
        ``max_ttl``. Ordinary traffic arrives with TTLs far above this, so the
        result is small, and a traceroute's TTL ladder shows up in it directly."""
        ttl = cast(S.events.c.ttl, Integer)
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(
                    S.events.c.src_ip, S.events.c.dst_ip, S.events.c.proto,
                    ttl.label("ttl"), func.count().label("n"),
                    func.min(S.events.c.ts).label("first"),
                    func.max(S.events.c.ts).label("last"),
                )
                .where(self._base(**filters), S.events.c.src_ip.is_not(None),
                       S.events.c.dst_ip.is_not(None), ttl <= max_ttl)
                .group_by(S.events.c.src_ip, S.events.c.dst_ip, S.events.c.proto, ttl)
                .limit(limit)
            ).mappings().all()
        return [
            {"src_ip": r["src_ip"], "dst_ip": r["dst_ip"], "proto": r["proto"],
             "ttl": int(r["ttl"]), "n": int(r["n"]),
             "first": _aware(r["first"]), "last": _aware(r["last"])}
            for r in rows
        ]

    def ports_for_source(self, src_ip: str, n: int = 10) -> list[tuple[int, int]]:
        return [(int(p), c) for p, c in self.top("dst_port", n=n, src_ip=src_ip) if p is not None]

    def return_traffic_count(self, **filters: Any) -> int:
        """TCP sourced from 80/443 - benign conntrack-timeout return traffic."""
        return self.count(proto="tcp", src_port=[80, 443], **filters)

    def subnet_spread(self, n: int = 10, **filters: Any) -> list[tuple[str, int, int]]:
        """(/24 prefix, distinct source IPs, hits) - the mass-scanner sweep shape."""
        rows = self.top("src_ip", n=5000, **filters)
        buckets: dict[str, list[int]] = {}
        for ip, count in rows:
            if not ip or ":" in ip:
                continue
            parts = ip.split(".")
            if len(parts) != 4:
                continue
            prefix = ".".join(parts[:3]) + ".0/24"
            slot = buckets.setdefault(prefix, [0, 0])
            slot[0] += 1
            slot[1] += count
        ranked = sorted(buckets.items(), key=lambda kv: (-kv[1][0], -kv[1][1]))
        return [(p, v[0], v[1]) for p, v in ranked[:n]]


def _sample_row(row: Any, with_id: bool) -> dict[str, Any]:
    """An event row trimmed for display. The id is kept only for callers that
    need to cite the event later, such as the agent."""
    skip = {"raw_json"} if with_id else {"raw_json", "id"}
    d = {k: v for k, v in dict(row).items() if v is not None and k not in skip}
    if isinstance(d.get("ts"), datetime):
        d["ts"] = _aware(d["ts"]).strftime("%Y-%m-%d %H:%M:%S")
    return d
