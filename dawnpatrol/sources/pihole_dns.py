"""Pi-hole v6 DNS query source.

Three behaviours of this API caused silent data loss in production and are
encoded here so they cannot recur:

  * ``cursor`` pagination is a no-op on some builds - it returns the same page
    with the same cursor forever, yielding N duplicated pages that look like a
    successful pull. Offset (``start``) is the working parameter, and the
    integrity gate below catches duplication regardless.
  * The query log contains malformed mDNS names with raw non-UTF-8 bytes.
    Strict decoding aborts the pull partway through. Everything decodes with
    ``errors="replace"``.
  * ``recordsFiltered`` (matching the window) is the loop target, not
    ``recordsTotal`` (the whole database).

Retention is typically ~24h from FTL's in-memory log regardless of the window
requested. That is a known limit, reported as a clamped window rather than as a
collection shortfall.

Every distinct client IP seen making a query is also registered in
``ctx.devices`` (see ``dawnpatrol/devices.py``), tagged with a ``dns-client``
role and a name if Pi-hole resolved one - the cross-source device table the
internal investigation agent sees a summary of every run.

``block_reason`` carries the raw Pi-hole status for every query, not only
blocked ones - ``NXDOMAIN``/``FORWARDED``/``CACHE``/etc. otherwise. This is
what ``dns_anomalies.py``'s NXDOMAIN-rate outlier reads; ``blocked`` remains
the only authority on whether a query was actually blocked.

More than one Pi-hole. ``DAWNPATROL_SOURCE_PIHOLE_URL``/``_PASSWORD`` configure
the main one. ``DAWNPATROL_SOURCE_PIHOLE_EXTRA`` names further servers, each
with its own ``DAWNPATROL_SOURCE_PIHOLE_<NAME>_URL`` and ``_PASSWORD`` (and
optionally ``_TIMEOUT``/``_VERIFY_TLS``, which default to the main server's).
All of them feed this one source. An extra server's events carry
``raw["resolver"]`` = its name, and its name in their dedup keys, because
query ids are only unique within one Pi-hole. The main server's events are
unchanged. One server failing does not lose the others' data, and a server
with short retention (a new one) does not shorten the window the others cover.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import httpx

from ..context import RunContext
from ..devices import DeviceDirectory
from ..models import UTC, CollectionResult, Event, EventKind, Probe, Window
from ..secrets import read_bool, read_env, read_int, read_list, read_secret
from .base import Source

log = logging.getLogger(__name__)

#: Every status that counts as a block. Filtering only for GRAVITY materially
#: understates the block rate - SPECIAL_DOMAIN and the CNAME variants are real.
BLOCKED_STATUSES = frozenset({
    "GRAVITY", "GRAVITY_CNAME", "DENYLIST", "DENYLIST_CNAME",
    "REGEX", "REGEX_CNAME", "SPECIAL_DOMAIN", "EXTERNAL_BLOCKED_IP",
    "EXTERNAL_BLOCKED_NULL", "EXTERNAL_BLOCKED_NXRA",
})

#: Transient; excluded from block-rate denominators.
TRANSIENT_STATUSES = frozenset({"IN_PROGRESS"})

ENV = "DAWNPATROL_SOURCE_PIHOLE_"

_NAME = re.compile(r"^[a-z0-9_]+$")


@dataclass(frozen=True)
class PiholeServer:
    """One Pi-hole. ``name`` is empty for the main server."""

    name: str
    base_url: str
    password: str
    timeout: int
    verify_tls: bool

    @property
    def prefix(self) -> str:
        """Prefix for this server's notes and errors; none for the main one."""
        return f"{self.name}: " if self.name else ""


class PiholeDNSSource(Source):
    name = "pihole_dns"
    kinds = frozenset({EventKind.DNS})
    requires_env = frozenset({"DAWNPATROL_SOURCE_PIHOLE_URL", "DAWNPATROL_SOURCE_PIHOLE_PASSWORD"})
    #: FTL's in-memory query log. Override if your deployment retains more.
    max_window_hours = 24

    PAGE_SIZE = 10000

    # ----- configuration ---------------------------------------------------- #

    @property
    def base_url(self) -> str:
        return (read_env("DAWNPATROL_SOURCE_PIHOLE_URL", "") or "").rstrip("/")

    @property
    def password(self) -> str:
        return read_secret("DAWNPATROL_SOURCE_PIHOLE_PASSWORD").get()

    @property
    def timeout(self) -> int:
        return read_int("DAWNPATROL_SOURCE_PIHOLE_TIMEOUT", 120)

    @property
    def verify_tls(self) -> bool:
        return read_bool("DAWNPATROL_SOURCE_PIHOLE_VERIFY_TLS", False)

    def __init__(self) -> None:
        super().__init__()
        max_hours = read_int("DAWNPATROL_SOURCE_PIHOLE_MAX_WINDOW_HOURS", 0)
        if max_hours > 0:
            self.max_window_hours = max_hours

    def servers(self) -> list[PiholeServer]:
        """The main server, then every one named in ``..._PIHOLE_EXTRA``."""
        found = [PiholeServer("", self.base_url, self.password, self.timeout, self.verify_tls)]
        for raw_name in read_list(f"{ENV}EXTRA"):
            name = raw_name.lower()
            if not _NAME.match(name):
                raise ValueError(f"{ENV}EXTRA: server name {raw_name!r} must be letters, "
                                 f"digits and underscores")
            p = f"{ENV}{name.upper()}_"
            found.append(PiholeServer(
                name=name,
                base_url=(read_env(f"{p}URL", "") or "").rstrip("/"),
                password=read_secret(f"{p}PASSWORD").get(),
                timeout=read_int(f"{p}TIMEOUT", self.timeout),
                verify_tls=read_bool(f"{p}VERIFY_TLS", self.verify_tls),
            ))
        return found

    def _client(self, server: PiholeServer | None = None) -> httpx.Client:
        server = server or self.servers()[0]
        return httpx.Client(timeout=server.timeout, verify=server.verify_tls)

    # ----- auth -------------------------------------------------------------- #

    def _authenticate(self, client: httpx.Client, server: PiholeServer) -> str:
        resp = client.post(f"{server.base_url}/auth", json={"password": server.password})
        resp.raise_for_status()
        data = _decode(resp)
        sid = (data.get("session") or {}).get("sid")
        if not sid:
            raise RuntimeError("authentication returned no session id")
        return sid

    def _logout(self, client: httpx.Client, server: PiholeServer, sid: str) -> None:
        try:
            client.request("DELETE", f"{server.base_url}/auth", headers={"sid": sid})
        except Exception:  # noqa: BLE001 - best effort
            pass

    # ----- collection --------------------------------------------------------- #

    def collect(self, window: Window, ctx: RunContext) -> CollectionResult:
        effective = self.effective_window(window)
        result = CollectionResult(source=self.name, window=effective, requested_window=window)
        covered: list[float] = []
        total = 0
        for server in self.servers():
            got = self._collect_server(server, effective, result, ctx)
            if got is not None:
                start, reported = got
                covered.append(start)
                total += reported
        if covered:
            result.reported_total = total
            # The broadest coverage any server gave: a new Pi-hole with an
            # hour of history must not shorten the window the others cover.
            start = min(covered)
            if start > effective.start.timestamp():
                result.window = Window(start=datetime.fromtimestamp(start, UTC),
                                       end=effective.end)
        return result

    def _collect_server(self, server: PiholeServer, effective: Window,
                        result: CollectionResult,
                        ctx: RunContext | None) -> tuple[float, int] | None:
        """Pull one server's queries into ``result``.

        Returns (start of the history it covered, its recordsFiltered), or None
        if nothing usable came back.
        """
        tag = server.prefix
        if not server.base_url or not server.password:
            result.errors.append(f"{tag}Pi-hole URL or password not configured")
            return None

        start_ts = int(effective.start.timestamp())
        end_ts = int(effective.end.timestamp())

        with self._client(server) as client:
            try:
                sid = self._authenticate(client, server)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"{tag}authentication failed: {type(exc).__name__}: {exc}")
                return None
            try:
                headers = {"sid": sid}
                probe = client.get(
                    f"{server.base_url}/queries",
                    params={"from": start_ts, "until": end_ts, "length": 1},
                    headers=headers,
                )
                probe.raise_for_status()
                meta = _decode(probe)
                total = int(meta.get("recordsFiltered") or 0)  # not recordsTotal
                earliest = meta.get("earliest_timestamp")

                covered_from = float(start_ts)
                if earliest and float(earliest) > start_ts:
                    covered_from = float(earliest)
                    available = (end_ts - covered_from) / 3600.0
                    result.notes.append(
                        f"{tag}retention limit: {available:.2f}h of history available "
                        f"against a {effective.hours:.0f}h request. Known limit, "
                        f"not a collection failure."
                    )

                seen: dict[int, dict[str, Any]] = {}
                offset = 0
                pages = 0
                while offset < total:
                    resp = client.get(
                        f"{server.base_url}/queries",
                        params={"from": start_ts, "until": end_ts,
                                "length": self.PAGE_SIZE, "start": offset},
                        headers=headers,
                    )
                    resp.raise_for_status()
                    payload = _decode(resp)
                    batch = payload.get("queries") or []
                    result.pages += 1
                    pages += 1
                    if not batch:
                        break
                    before = len(seen)
                    for q in batch:
                        qid = q.get("id")
                        if qid is not None:
                            seen[int(qid)] = q
                    if len(seen) == before:
                        # A full page yielding zero new ids is the cursor-repeat
                        # signature. Stop rather than spin.
                        result.complete = False
                        result.errors.append(
                            f"{tag}pagination stalled at offset {offset}: a full page "
                            f"produced no new record ids"
                        )
                        break
                    offset += len(batch)
                    if pages > 200:
                        result.complete = False
                        result.errors.append(f"{tag}pagination exceeded 200 pages; aborted")
                        break

                events = [self._normalize(q, server) for q in seen.values()]
                events = [e for e in events if e is not None]
                result.events.extend(events)
                if server.name:
                    result.notes.append(f"{tag}{len(events)} queries")
                if ctx is not None:
                    self._populate_device_directory(ctx.devices, seen.values())
                return covered_from, total
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"{tag}{type(exc).__name__}: {exc}")
                result.complete = False
                return None
            finally:
                self._logout(client, server, sid)

    def _populate_device_directory(self, devices: DeviceDirectory,
                                   queries: Any) -> None:
        """Feed the cross-source device table (see ``devices.py``).

        Pi-hole never reports hardware/OS - only a client IP and, sometimes,
        a name it resolved by reverse DNS or DHCP lease. That is still a
        legitimate, if sparse, contribution: it is the only source that ever
        observes some client-only devices (a phone, a smart-plug) that never
        appear in LibreNMS's own managed-device list.
        """
        seen_ips: set[str] = set()
        for q in queries:
            client_field = q.get("client")
            ip: str | None = None
            name: str | None = None
            if isinstance(client_field, dict):
                ip = client_field.get("ip") or None
                name = client_field.get("name") or None
            elif client_field:
                ip = str(client_field)
            if not ip or ip in seen_ips:
                continue
            seen_ips.add(ip)
            devices.update(ip, source=self.name, role="dns-client", hostname=name)

    # ----- normalization -------------------------------------------------------- #

    def _normalize(self, q: dict[str, Any],
                   server: PiholeServer | None = None) -> Event | None:
        raw_ts = q.get("time")
        if raw_ts is None:
            return None
        try:
            ts = datetime.fromtimestamp(float(raw_ts), UTC)
        except (TypeError, ValueError, OSError):
            return None

        status = str(q.get("status") or "").upper()
        if status in TRANSIENT_STATUSES:
            return None

        domain = _clean_domain(q.get("domain"))
        client_ip = None
        client_field = q.get("client")
        if isinstance(client_field, dict):
            client_ip = client_field.get("ip") or client_field.get("name")
        elif client_field:
            client_ip = str(client_field)

        upstream = q.get("upstream")
        if isinstance(upstream, dict):
            upstream = upstream.get("name") or upstream.get("ip")

        extra = server is not None and bool(server.name)
        return Event(
            ts=ts,
            source=self.name,
            kind=EventKind.DNS,
            # Query ids are per Pi-hole: an extra server's need its name. The
            # main server's keys are unchanged.
            dedup_key=(Event.make_dedup_key(self.name, server.name, q.get("id")) if extra
                       else Event.make_dedup_key(self.name, q.get("id"))),
            domain=domain,
            qtype=(q.get("type") or None),
            blocked=status in BLOCKED_STATUSES,
            # Carries the raw resolution status regardless of blocked/unblocked
            # (GRAVITY/DENYLIST/... when blocked; NXDOMAIN/FORWARDED/CACHE/...
            # otherwise) - dns_anomalies.py's NXDOMAIN-rate outlier reads this
            # for the non-blocked case. `blocked` remains the sole authority on
            # whether Pi-hole actually blocked the query.
            block_reason=status or None,
            upstream=str(upstream) if upstream else None,
            raw={"resolver": server.name} if extra else {},
            **self.assign_zones(client_ip=str(client_ip) if client_ip else None),
        )

    # ----- probes ---------------------------------------------------------------- #

    def self_test(self, ctx: RunContext) -> list[Probe]:
        probes: list[Probe] = []
        for server in self.servers():
            probes.extend(self._self_test_server(server, ctx))
        return probes

    def _self_test_server(self, server: PiholeServer, ctx: RunContext) -> list[Probe]:
        tag = f"{server.name}:" if server.name else ""
        probes: list[Probe] = []
        if not server.base_url or not server.password:
            return [Probe(name=f"{tag}config", request="(none)", ok=False,
                          detail="URL or password missing")]
        with self._client(server) as client:
            try:
                sid = self._authenticate(client, server)
            except Exception as exc:  # noqa: BLE001
                return [Probe(name=f"{tag}auth", request="POST /auth", ok=False,
                              detail=f"{type(exc).__name__}: {exc}")]
            headers = {"sid": sid}
            try:
                for name, params in (
                    ("summary-no-filter", None),
                    ("queries-last-hour", {"from": int(ctx.window.last_hour().start.timestamp()),
                                           "until": int(ctx.window.end.timestamp()), "length": 1}),
                ):
                    path = "/stats/summary" if params is None else "/queries"
                    try:
                        resp = client.get(f"{server.base_url}{path}", params=params,
                                          headers=headers)
                        payload = _decode(resp)
                        records = payload.get("recordsFiltered")
                        if records is None:
                            queries = payload.get("queries")
                            records = queries.get("total") if isinstance(queries, dict) else None
                        probes.append(Probe(name=f"{tag}{name}", request=path,
                                            ok=resp.status_code == 200,
                                            status=resp.status_code, records=records))
                    except Exception as exc:  # noqa: BLE001
                        probes.append(Probe(name=f"{tag}{name}", request=path, ok=False,
                                            detail=f"{type(exc).__name__}: {exc}"))
            finally:
                self._logout(client, server, sid)
        return probes

    def extra_health_notes(self, result: CollectionResult) -> list[str]:
        notes: list[str] = []
        if result.events:
            blocked = sum(1 for e in result.events if e.blocked)
            rate = 100.0 * blocked / len(result.events)
            notes.append(f"block rate {rate:.1f}% ({blocked} of {len(result.events)})")
        if result.clamped:
            notes.append(
                f"window clamped to {result.window.hours:.2f}h by DNS log retention; "
                f"never extrapolate this to the full requested window"
            )
        return notes


def _clean_domain(raw: Any) -> str | None:
    """Normalize a domain and strip the control characters that survive tolerant
    decoding, so they never reach the database, the model, or a report."""
    text = (raw or "")
    if not isinstance(text, str):
        text = str(text)
    cleaned = "".join(ch for ch in text if ch.isprintable() and ch != "\ufffd")
    return cleaned.strip().rstrip(".").lower() or None


def _decode(resp: httpx.Response) -> dict[str, Any]:
    """Decode tolerantly. Malformed mDNS names carry raw non-UTF-8 bytes."""
    import json

    text = resp.content.decode("utf-8", errors="replace")
    try:
        # strict=False permits raw control characters inside string literals.
        # Tolerant decoding alone is not enough: a malformed mDNS name such as
        # b"lb._dns-sd._udp.\xc0\x01\x02" still leaves \x01\x02 in the string,
        # which strict JSON rejects - aborting the whole paginated pull.
        data = json.loads(text, strict=False)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"non-JSON response ({resp.status_code}): {text[:200]}") from exc
    return data if isinstance(data, dict) else {"data": data}
