"""An IP-address or user-agent indicator is caught wherever that address or
user agent shows up: firewall and flow logs, web requests, SSH and console
logins, cloud API calls and GuardDuty findings - not only in firewall logs.

The list is written in the shape of the FBI IC3 PSA of 2026-12-05 (ARTEX /
"Super Intelligence" attacks): tier T3 addresses that may be reassigned, plus
the advisory's ARTEX user-agent fingerprints.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from dawnpatrol.analyzers.baseline import Baseline
from dawnpatrol.analyzers.ioc_match import IocMatchAnalyzer
from dawnpatrol.iocs import load_iocs
from dawnpatrol.models import Event, EventKind, Severity
from dawnpatrol.query import EventQuery

HEADER = ("indicator,type,tier,source,source_url,campaign,notes,warning,"
          "valid_until,alert_until\n")
ROWS = [
    "185.152.181[.]15,ipv4,T3", "193.86.97[.]83,ipv4,T3", "220.134.98[.]202,ipv4,T3",
    "80.78.226[.]43,ipv4,T3", "109.120.37[.]30,ipv4,T3", "185.160.21[.]61,ipv4,T3",
    "193.86.97[.]86,ipv4,T3", "81.177.186[.]247,ipv4,T3", "112.120.34[.]17,ipv4,T3",
    "artex-auth-pentest,user-agent,T2", "artex-,user-agent-substring,T2",
]
TAIL = (",FBI IC3,https://www.ic3.gov/PSA/2026/PSA261205,PSA I-120526-PSA,"
        "advisory,may be reassigned,2099-01-01,2099-01-01")

LAN = "10.0.0.5"
WEB = "203.0.113.20"


@pytest.fixture
def iocs(tmp_path):
    path = tmp_path / "ic3.csv"
    path.write_text(HEADER + "\n".join(r + TAIL for r in ROWS) + "\n", encoding="utf-8")
    return load_iocs([path])


def _run(store, profile, window, iocs, events):
    store.start_run("cov", 1, window.start, window)
    store.insert_events("cov", events)
    q = EventQuery(store, "cov")
    return IocMatchAnalyzer(iocs).run(q, profile, Baseline(store, "cov"))


def ev(window, i, kind, source, **kw):
    return Event(ts=window.end - timedelta(minutes=10 + i), source=source, kind=kind,
                 dedup_key=f"{source}-{i}", **kw)


def by_ip(result):
    return {s.id.removeprefix("ioc.ip."): s for s in result.signals
            if s.taxonomy == "ioc.ip_match"}


def test_the_list_loads_as_published(iocs):
    kinds = {i.kind for i in iocs.indicators}
    assert {"ip", "user_agent", "user_agent_substring"} <= kinds


def test_addresses_are_caught_in_every_kind_of_telemetry(store, profile, window, iocs):
    events = [
        # firewall: a probe, all dropped (capped LOW) ...
        ev(window, 1, EventKind.FIREWALL, "librenms_syslog", src_ip="185.152.181.15",
           dst_ip="198.51.100.1", dst_port=443, action="drop"),
        # ... and an internal host reaching out (full severity)
        ev(window, 2, EventKind.FIREWALL, "librenms_syslog", src_ip=LAN,
           dst_ip="193.86.97.83", dst_port=443, action="accept"),
        # web server: a request that was served, and one refused
        ev(window, 3, EventKind.HTTP, "ssh_host", src_ip="220.134.98.202", dst_ip=WEB,
           action="200", program="POST", domain="example.org",
           raw={"path": "/wp-login.php"}, user_agent="Mozilla/5.0"),
        ev(window, 4, EventKind.HTTP, "ssh_host", src_ip="80.78.226.43", dst_ip=WEB,
           action="404", program="GET", domain="example.org", raw={"path": "/.env"}),
        # SSH: a successful login and a failed one
        ev(window, 5, EventKind.AUTH, "librenms_syslog", src_ip="109.120.37.30",
           action="ssh_accepted", user="admin", device="3"),
        ev(window, 6, EventKind.AUTH, "ssh_host", src_ip="185.160.21.61",
           action="ssh_failed", user="root", device="web1"),
        # AWS: an API call that went through, and console sign-in failures
        ev(window, 7, EventKind.OTHER, "aws_cloudtrail", src_ip="193.86.97.86",
           action="ok", program="iam:ListUsers", user="arn:aws:iam::1:user/backup"),
        ev(window, 8, EventKind.AUTH, "aws_cloudtrail", src_ip="81.177.186.247",
           action="aws_login_fail", program="signin:ConsoleLogin"),
        # GuardDuty names the remote address
        ev(window, 9, EventKind.IDS, "aws_guardduty", src_ip="112.120.34.17",
           dst_ip="172.31.5.9", dst_port=22, action="gd_finding",
           program="Recon:EC2/PortProbeUnprotectedPort", severity="MEDIUM"),
    ]
    hits = by_ip(_run(store, profile, window, iocs, events))
    assert set(hits) == {"185.152.181.15", "193.86.97.83", "220.134.98.202", "80.78.226.43",
                         "109.120.37.30", "185.160.21.61", "193.86.97.86",
                         "81.177.186.247", "112.120.34.17"}

    # Closed doors stay LOW; anything that got through keeps the list's MEDIUM.
    assert hits["185.152.181.15"].severity_hint == Severity.LOW      # firewall drop
    assert hits["80.78.226.43"].severity_hint == Severity.LOW        # web 404
    assert hits["185.160.21.61"].severity_hint == Severity.LOW       # ssh failed
    assert hits["81.177.186.247"].severity_hint == Severity.LOW      # console login failed
    for ip in ("193.86.97.83", "220.134.98.202", "109.120.37.30", "193.86.97.86",
               "112.120.34.17"):
        assert hits[ip].severity_hint == Severity.MEDIUM, ip

    # The signal says where the address was seen.
    assert hits["109.120.37.30"].evidence["seen_in"] == {"auth": 1}
    assert "logged in" in hits["109.120.37.30"].title
    assert hits["220.134.98.202"].evidence["seen_in"] == {"http": 1}
    assert hits["193.86.97.86"].evidence["seen_in"] == {"other": 1}
    assert hits["112.120.34.17"].evidence["seen_in"] == {"ids": 1}


def test_artex_user_agents_are_caught_in_web_and_cloud_traffic(store, profile, window, iocs):
    events = [
        ev(window, 1, EventKind.HTTP, "ssh_host", src_ip="198.51.100.77", dst_ip=WEB,
           action="401", program="POST", domain="example.org",
           raw={"path": "/adfs/ls/"}, user_agent="artex-auth-pentest"),
        ev(window, 2, EventKind.HTTP, "ssh_host", src_ip="198.51.100.78", dst_ip=WEB,
           action="200", program="GET", domain="example.org",
           raw={"path": "/api/v1/users"}, user_agent="Mozilla/5.0 artex-enrich/2.0"),
        ev(window, 3, EventKind.OTHER, "aws_cloudtrail", src_ip="198.51.100.79",
           action="denied", program="sts:GetCallerIdentity",
           user_agent="ARTEX-Recon/0.9 Boto3/1.34"),
        ev(window, 4, EventKind.HTTP, "ssh_host", src_ip="198.51.100.80", dst_ip=WEB,
           action="200", program="GET", domain="example.org", raw={"path": "/"},
           user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"),
    ]
    result = _run(store, profile, window, iocs, events)
    ua = {s.evidence["indicator"]: s for s in result.signals
          if s.taxonomy == "ioc.user_agent_match"}
    assert set(ua) == {"artex-auth-pentest", "artex-"}
    assert ua["artex-auth-pentest"].severity_hint == Severity.HIGH
    # The substring catches every artex- variant, in any case, web or cloud.
    assert set(ua["artex-"].evidence["clients"]) == {"198.51.100.77", "198.51.100.78",
                                                    "198.51.100.79"}
