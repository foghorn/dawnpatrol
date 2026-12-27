"""Source parsing and the failure modes that previously caused silent data loss."""

from __future__ import annotations

from datetime import datetime

import pytest

from dawnpatrol.models import UTC, EventKind
from dawnpatrol.sources.librenms_syslog import (
    LibreNMSSyslogSource,
    _parse_timestamp,
    _severity_name,
)
from dawnpatrol.sources.pihole_dns import BLOCKED_STATUSES, PiholeDNSSource


@pytest.fixture
def librenms(profile):
    s = LibreNMSSyslogSource()
    s.configure(profile)
    return s


@pytest.fixture
def pihole(profile):
    s = PiholeDNSSource()
    s.configure(profile)
    return s


# --------------------------------------------------------------------------- #
# LibreNMS parsing
# --------------------------------------------------------------------------- #


def test_iptables_drop_line_is_parsed(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "KERNEL", "seq": 1, "level": 4,
        "msg": ("DROP IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.45 DST=198.51.100.9 "
                "LEN=60 TOS=0x00 PREC=0x00 TTL=51 ID=1234 PROTO=TCP SPT=54321 DPT=22"),
    }
    ev = librenms._normalize(entry, "3")
    assert ev.kind == EventKind.FIREWALL
    assert ev.action == "drop"
    assert ev.src_ip == "203.0.113.45"
    assert ev.dst_port == 22
    assert ev.src_port == 54321
    assert ev.proto == "tcp"
    assert ev.ttl == 51
    assert ev.iface_in == "eth0"


def test_openwrt_kernel_uptime_prefixed_line_is_still_parsed_as_firewall(librenms):
    """OpenWrt-based gateways (observed on the DMZ/IoT firewalls in production)
    prefix the action with a bracketed kernel uptime stamp and lowercase it -
    "[4081245.82] drop wan out: IN=...". Before this was handled, every one of
    these lines fell through to a bare SYSTEM event, indistinguishable from
    DHCP chatter and invisible to every firewall-shaped analyzer."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "KERNEL", "seq": 10, "level": 4,
        "msg": ("[4081245.823274] drop wan out: IN=eth0 OUT=eth1 MAC=02:00:00:00:00:01 "
                "SRC=10.10.15.135 DST=10.10.0.90 LEN=52 TTL=127 PROTO=TCP "
                "SPT=53056 DPT=7680"),
    }
    ev = librenms._normalize(entry, "4")
    assert ev.kind == EventKind.FIREWALL
    assert ev.action == "drop"
    assert ev.src_ip == "10.10.15.135"
    assert ev.dst_ip == "10.10.0.90"
    assert ev.dst_port == 7680
    assert ev.proto == "tcp"


def test_openwrt_kernel_uptime_prefixed_reject_is_parsed(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "KERNEL", "seq": 11,
        "msg": ("[4082607.98] reject wan out: IN=eth0 OUT=eth1 MAC=02:00:00:00:00:02 "
                "SRC=10.10.50.209 DST=10.10.0.161 LEN=256 TTL=63 PROTO=UDP "
                "SPT=62691 DPT=62743"),
    }
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.FIREWALL
    assert ev.action == "reject"
    assert ev.proto == "udp"


def test_numeric_protocol_is_normalized(librenms):
    """PROTO arrives as a raw number on some firmware; unified names keep
    protocol breakdowns from fragmenting."""
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "KERNEL", "seq": 2,
             "msg": "DROP IN=br0 SRC=10.10.0.5 DST=224.0.0.1 LEN=32 TTL=1 PROTO=2"}
    assert librenms._normalize(entry, "3").proto == "igmp"


def test_vpn_program_becomes_an_auth_event(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "VPNSERVER1", "seq": 3,
             "msg": "peer 198.51.100.7 authenticated"}
    assert librenms._normalize(entry, "3").kind == EventKind.AUTH


def test_wlceventd_deauth_becomes_an_auth_event_with_the_client_mac(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "WLCEVENTD", "seq": 4,
        "msg": ("wlceventd_proc_event(645): eth7: Deauth_ind 02:AB:CD:00:00:03, "
                "status: 0, reason: Previous authentication no longer valid (2), rssi:-65"),
    }
    ev = librenms._normalize(entry, "3")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "deauth"
    assert ev.user == "02:ab:cd:00:00:03"


def test_hostapd_deauth_becomes_an_auth_event_with_the_client_mac(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "HOSTAPD", "seq": 5,
        "msg": "eth7: STA 02:00:00:00:00:04 IEEE 802.11: deauthenticated due to local deauth request",
    }
    ev = librenms._normalize(entry, "3")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "deauth"
    assert ev.user == "02:00:00:00:00:04"


def test_non_deauth_wlceventd_lines_stay_system(librenms):
    """Association/roam events are not authentication failures - only lines
    that actually say "deauth" are reclassified."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "WLCEVENTD", "seq": 6,
        "msg": "wlceventd_proc_event(645): eth7: Assoc_ind 02:AB:CD:00:00:03",
    }
    assert librenms._normalize(entry, "3").kind == EventKind.SYSTEM


def test_non_firewall_program_becomes_a_system_event(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ-DHCP", "seq": 4,
             "msg": "DHCPACK(br0) 10.10.0.55"}
    assert librenms._normalize(entry, "3").kind == EventKind.SYSTEM


# --------------------------------------------------------------------------- #
# Windows Security auditing (verified against a real feed)
# --------------------------------------------------------------------------- #

#: Captured verbatim from LibreNMS's syslog API for a real Windows 11 host's
#: service (SYSTEM) logon - `\011` is literal text in the forwarded message,
#: not a real tab byte.
_WIN_SERVICE_LOGON = (
    "An account was successfully logged on.    Subject:  \\011Security ID:\\011\\011S-1-5-18  "
    "\\011Account Name:\\011\\011DESKTOP-5K06KTQ$  \\011Account Domain:\\011\\011WORKGROUP  "
    "\\011Logon ID:\\011\\0110x3E7    Logon Information:  \\011Logon Type:\\011\\0115  "
    "\\011Restricted Admin Mode:\\011-  \\011Elevated Token:\\011\\011Yes    New Logon:  "
    "\\011Security ID:\\011\\011S-1-5-18  \\011Account Name:\\011\\011SYSTEM  "
    "\\011Account Domain:\\011\\011NT AUTHORITY  \\011Logon ID:\\011\\0110x3E7    "
    "Process Information:  \\011Process ID:\\011\\0110x44c  "
    "\\011Process Name:\\011\\011C:\\\\Windows\\\\System32\\\\services.exe    "
    "Network Information:  \\011Workstation Name:\\011-  \\011Source Network Address:\\011-  "
    "\\011Source Port:\\011\\011-    Detailed Authentication Information:  "
    "\\011Logon Process:\\011\\011Advapi"
)

_WIN_PRIVILEGED_LOGON = (
    "Special privileges assigned to new logon.    Subject:  \\011Security ID:\\011\\011S-1-5-18  "
    "\\011Account Name:\\011\\011SYSTEM  \\011Account Domain:\\011\\011NT AUTHORITY  "
    "\\011Logon ID:\\011\\0110x3E7    Privileges:\\011\\011SeDebugPrivilege"
)


def test_windows_security_audit_service_logon(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "MICROSOFT-WINDOWS-SECURITY-AUDIT",
             "seq": 10, "msg": _WIN_SERVICE_LOGON}
    ev = librenms._normalize(entry, "8")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "logon_success"
    assert ev.user == "SYSTEM"          # New Logon's account, not Subject's
    assert ev.proto == "service"        # logon type 5
    assert ev.src_ip is None            # "Source Network Address: -"


def test_windows_security_audit_privileged_logon(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "MICROSOFT-WINDOWS-SECURITY-AUDIT",
             "seq": 11, "msg": _WIN_PRIVILEGED_LOGON}
    ev = librenms._normalize(entry, "8")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "privileged"
    assert ev.user == "SYSTEM"


def test_windows_security_audit_network_logon_captures_source_ip(librenms):
    """Structurally identical to the real service-logon template above, with
    a populated Network Information block - the shape a real RDP/network
    logon takes, not yet observed live but built from the same stable
    Microsoft template."""
    msg = (
        "An account was successfully logged on.    Subject:  \\011Security ID:\\011\\011S-1-5-18  "
        "\\011Account Name:\\011\\011DESKTOP-5K06KTQ$  \\011Account Domain:\\011\\011WORKGROUP    "
        "Logon Information:  \\011Logon Type:\\011\\01110    New Logon:  "
        "\\011Security ID:\\011\\011S-1-5-21  \\011Account Name:\\011\\011alice  "
        "\\011Account Domain:\\011\\011DESKTOP-5K06KTQ    Network Information:  "
        "\\011Workstation Name:\\011WORKSTATION1  "
        "\\011Source Network Address:\\011203.0.113.44  \\011Source Port:\\01151412"
    )
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "MICROSOFT-WINDOWS-SECURITY-AUDIT",
             "seq": 12, "msg": msg}
    ev = librenms._normalize(entry, "8")
    assert ev.action == "logon_success"
    assert ev.user == "alice"
    assert ev.proto == "rdp"            # logon type 10
    assert ev.src_ip == "203.0.113.44"
    assert ev.src_zone == "external"


def test_windows_security_audit_failed_logon_uses_the_target_account(librenms):
    """A failure event's Subject is usually SYSTEM too - the account that
    matters is under "Account For Which Logon Failed:", not the first
    "Account Name" in the message."""
    msg = (
        "An account failed to log on.    Subject:  \\011Security ID:\\011\\011S-1-5-18  "
        "\\011Account Name:\\011\\011DESKTOP-5K06KTQ$  \\011Account Domain:\\011\\011WORKGROUP    "
        "Account For Which Logon Failed:  \\011Security ID:\\011\\011S-1-0-0  "
        "\\011Account Name:\\011\\011administrator  \\011Account Domain:\\011\\011DESKTOP-5K06KTQ    "
        "Logon Type:\\011\\0113    Network Information:  "
        "\\011Source Network Address:\\011198.51.100.9  \\011Source Port:\\01133441"
    )
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "MICROSOFT-WINDOWS-SECURITY-AUDIT",
             "seq": 13, "msg": msg}
    ev = librenms._normalize(entry, "8")
    assert ev.action == "logon_failed"
    assert ev.user == "administrator"
    assert ev.proto == "network"
    assert ev.src_ip == "198.51.100.9"


def test_windows_defender_health_report_is_not_a_detection(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "MICROSOFT-WINDOWS-WINDOWS_DEFEND",
        "seq": 14,
        "msg": "Endpoint Protection client is up and running in a healthy state.",
    }
    assert librenms._normalize(entry, "8").kind == EventKind.SYSTEM


@pytest.mark.parametrize("msg", [
    # Verbatim shapes from a real LibreNMS feed - a routine scheduled Quick
    # Scan, and its housekeeping cleanup of OLD history.
    # Neither names a threat or a file path, unlike a real detection - this
    # was a real HIGH-severity false positive on the first live data with
    # any non-heartbeat Defender message.
    ("Microsoft Defender Antivirus scan has started.   \\011Scan ID: {AEBCC57A}   "
     "\\011Scan Type: Antimalware   \\011Scan Parameters: Quick Scan   "
     "\\011Scan Trigger: Scheduled maintenance   \\011Scan Only If Idle: Enabled"),
    ("Microsoft Defender Antivirus scan has finished.   \\011Scan ID: {AEBCC57A}   "
     "\\011Scan Type: Antimalware   \\011Scan Parameters: Quick Scan   "
     "\\011User: NT AUTHORITY\\\\SYSTEM   \\011Scan Time: 0:00:52"),
    ("Microsoft Defender Antivirus has removed history of malware and other "
     "potentially unwanted software.   \\011Time: 2026-09-03T15:03:16Z   "
     "\\011User: NT AUTHORITY\\\\SYSTEM"),
])
def test_windows_defender_scan_lifecycle_is_not_a_detection(librenms, msg):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "MICROSOFT-WINDOWS-WINDOWS_DEFEND",
             "seq": 16, "msg": msg}
    assert librenms._normalize(entry, "8").kind == EventKind.SYSTEM


@pytest.mark.parametrize("msg", [
    # Verbatim shapes from a later production pull - a second,
    # different pair of benign Defender templates (routine config-hash churn
    # from a definitions update, and the definitions update itself) that
    # produced a second false HIGH-severity positive under the old
    # inverse-match design, on data the first fix's benign list never saw.
    # This is exactly why the design was flipped to a positive match instead
    # of continuing to enumerate every new benign template as it appears.
    ("Microsoft Defender Antivirus Configuration has changed. If this is an "
     "unexpected event you should review the settings as this may be the "
     "result of malware.   \\011Old value: HKLM\\\\SOFTWARE\\\\Microsoft\\\\"
     "Windows Defender\\\\CoreService\\\\WdConfigHash = 0xDE07B17C   "
     "\\011New value: HKLM\\\\SOFTWARE\\\\Microsoft\\\\"),
    ("Microsoft Defender Antivirus security intelligence version updated.   "
     "\\011Current security intelligence Version: 1.459.277.0   "
     "\\011Previous security intelligence Version: 1.459.267.0   "
     "\\011Security intelligence Type: AntiVirus   \\011Update Type: Delta"),
])
def test_windows_defender_routine_config_and_update_is_not_a_detection(librenms, msg):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "MICROSOFT-WINDOWS-WINDOWS_DEFEND",
             "seq": 17, "msg": msg}
    assert librenms._normalize(entry, "8").kind == EventKind.SYSTEM


def test_windows_defender_detection_is_flagged(librenms):
    """"Microsoft Defender Antivirus," matching this device's real naming
    convention throughout every other message captured from it - not the
    older "Windows Defender Antivirus" name this fixture used before any
    real detection-shaped message had ever actually been observed live."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "MICROSOFT-WINDOWS-WINDOWS_DEFEND",
        "seq": 15,
        "msg": ("Microsoft Defender Antivirus has detected malware or other "
                "potentially unwanted software."),
    }
    ev = librenms._normalize(entry, "8")
    assert ev.kind == EventKind.IDS
    assert ev.action == "detection"


# --------------------------------------------------------------------------- #
# Linux SSH auth (verified against a real feed)
# --------------------------------------------------------------------------- #


def test_ssh_accepted_password_captures_account_and_source(librenms):
    """Verbatim shape from a real LibreNMS feed for a real login on a Linux
    host running OpenSSH."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD-SESSION", "seq": 20,
        "msg": "Accepted password for alice from 10.10.0.35 port 62404 ssh2",
    }
    ev = librenms._normalize(entry, "6")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "ssh_accepted"
    assert ev.user == "alice"
    assert ev.src_ip == "10.10.0.35"
    assert ev.src_port == 62404
    assert ev.proto == "password"


def test_ssh_accepted_publickey_is_parsed_with_trailing_fingerprint(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD-SESSION", "seq": 21,
        "msg": ("Accepted publickey for alice from 10.10.0.35 port 62404 ssh2: "
                "RSA SHA256:abc123"),
    }
    ev = librenms._normalize(entry, "6")
    assert ev.action == "ssh_accepted"
    assert ev.proto == "publickey"


def test_ssh_failed_password_captures_account_and_source(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD-SESSION", "seq": 22,
        "msg": "Failed password for alice from 203.0.113.5 port 41123 ssh2",
    }
    ev = librenms._normalize(entry, "6")
    assert ev.action == "ssh_failed"
    assert ev.user == "alice"
    assert ev.src_ip == "203.0.113.5"


def test_ssh_failed_password_for_invalid_user_still_captures_the_attempted_name(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD-SESSION", "seq": 23,
        "msg": "Failed password for invalid user admin from 203.0.113.5 port 41123 ssh2",
    }
    ev = librenms._normalize(entry, "6")
    assert ev.action == "ssh_failed"
    assert ev.user == "admin"


def test_ssh_invalid_user_without_a_password_attempt_is_captured(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD-SESSION", "seq": 24,
        "msg": "Invalid user admin from 203.0.113.5 port 41123",
    }
    ev = librenms._normalize(entry, "6")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "ssh_invalid"
    assert ev.user == "admin"
    assert ev.src_ip == "203.0.113.5"


def test_ssh_session_opened_strips_the_uid_suffix(librenms):
    """Verbatim shape from the real feed: no space between the account name
    and its "(uid=N)" annotation."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD-SESSION", "seq": 25,
        "msg": "pam_unix(sshd:session): session opened for user alice(uid=1000) by alice(uid=0)",
    }
    ev = librenms._normalize(entry, "6")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "session_open"
    assert ev.user == "alice"


def test_ssh_session_closed_is_captured(librenms):
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD-SESSION", "seq": 26,
        "msg": "pam_unix(sshd:session): session closed for user alice",
    }
    ev = librenms._normalize(entry, "6")
    assert ev.action == "session_close"
    assert ev.user == "alice"


def test_ssh_disconnect_lines_are_not_parsed_as_a_session_event(librenms):
    """Deliberately out of scope - see _parse_sshd_session's docstring."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD-SESSION", "seq": 27,
        "msg": "Received disconnect from 10.10.0.35 port 62404:11: disconnected by user",
    }
    assert librenms._normalize(entry, "6").kind == EventKind.SYSTEM


def test_sshd_program_variant_without_the_session_suffix_is_also_parsed(librenms):
    """Older, non-systemd-managed OpenSSH logs this program tag as plain
    "SSHD" - it must not be swallowed by the VPN-lifecycle-noise branch."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "SSHD", "seq": 28,
        "msg": "Accepted password for alice from 10.10.0.35 port 62404 ssh2",
    }
    ev = librenms._normalize(entry, "6")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "ssh_accepted"


# --------------------------------------------------------------------------- #
# Dropbear SSH (a real ASUS-family router, verified against a real feed)
# --------------------------------------------------------------------------- #


def test_dropbear_child_connection_alone_carries_no_auth_outcome(librenms):
    """Verbatim shape from the real feed. A bare connection, still mid-
    handshake or about to disconnect without ever attempting a login, must
    not be reported as an auth event of any kind."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "DROPBEAR", "seq": 30,
        "msg": "Child connection from 10.8.0.6:60018",
    }
    assert librenms._normalize(entry, "2").kind == EventKind.SYSTEM


def test_dropbear_exit_before_auth_exited_normally_is_not_a_failure(librenms):
    """Verbatim shape from the real feed: a connection that closed without
    ever attempting a login is not a failed auth attempt."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "DROPBEAR", "seq": 31,
        "msg": "Exit before auth from <10.8.0.6:39652>: Exited normally",
    }
    assert librenms._normalize(entry, "2").kind == EventKind.SYSTEM


def test_dropbear_max_auth_tries_with_invalid_user_is_ssh_invalid(librenms):
    """Verbatim shape from the real feed: Dropbear substitutes the literal
    "is invalid" for the username slot when the attempt never offered a real
    one."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "DROPBEAR", "seq": 32,
        "msg": "Exit before auth from <10.8.0.6:60018>: Max auth tries reached - user 'is invalid'",
    }
    ev = librenms._normalize(entry, "2")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "ssh_invalid"
    assert ev.user is None
    assert ev.src_ip == "10.8.0.6"
    assert ev.src_port == 60018


def test_dropbear_max_auth_tries_with_a_real_username_is_ssh_failed(librenms):
    """Not observed live here - built from Dropbear's own stable log format,
    same reasoning as auth_activity.py's other not-yet-occurred cases."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "DROPBEAR", "seq": 33,
        "msg": "Exit before auth from <203.0.113.5:41123>: Max auth tries reached - user 'root'",
    }
    ev = librenms._normalize(entry, "2")
    assert ev.action == "ssh_failed"
    assert ev.user == "root"


def test_dropbear_accepted_password_is_ssh_accepted(librenms):
    """Not observed live here - built from Dropbear's own stable log format."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "DROPBEAR", "seq": 34,
        "msg": "Password auth succeeded for 'root' from 10.10.0.35:62404",
    }
    ev = librenms._normalize(entry, "2")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "ssh_accepted"
    assert ev.user == "root"
    assert ev.src_ip == "10.10.0.35"


def test_dropbear_bad_password_attempt_is_ssh_failed(librenms):
    """Not observed live here - built from Dropbear's own stable log format."""
    entry = {
        "timestamp": "2026-06-01 03:14:15", "program": "DROPBEAR", "seq": 35,
        "msg": "Bad password attempt for 'root' from 203.0.113.5:41123",
    }
    ev = librenms._normalize(entry, "2")
    assert ev.action == "ssh_failed"
    assert ev.user == "root"


# --------------------------------------------------------------------------- #
# Router/gateway web-UI admin login
# --------------------------------------------------------------------------- #


def test_luci_accepted_login_becomes_an_auth_event(librenms):
    """Verbatim shape from LibreNMS's /logs/syslog/7 (the IoT gateway) and
    /logs/syslog/4 (the DMZ gateway) for a real LuCI admin login."""
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "UHTTPD", "seq": 30,
             "msg": "[info] luci: accepted login on / for root from 10.10.0.35"}
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "web_login_success"
    assert ev.user == "root"
    assert ev.src_ip == "10.10.0.35"


def test_luci_failed_login_becomes_an_auth_event(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "UHTTPD", "seq": 31,
             "msg": "[info] luci: failed login on / for root from 10.10.0.35"}
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "web_login_failed"


def test_asus_web_login_successful_becomes_an_auth_event(librenms):
    """Verbatim shape from a real feed for a real ASUS-family router."""
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "HTTPD", "seq": 32,
             "msg": "[LOGIN][http][Web] successful (10.10.0.35)"}
    ev = librenms._normalize(entry, "3")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "web_login_success"
    assert ev.src_ip == "10.10.0.35"
    assert ev.user is None


def test_asus_web_login_failed_becomes_an_auth_event(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "HTTPD", "seq": 33,
             "msg": "[LOGIN][http][Web] failed (10.10.0.35)"}
    ev = librenms._normalize(entry, "3")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "web_login_failed"


def test_asus_web_login_translation_quirk_is_still_a_success(librenms):
    """Verbatim shape from LibreNMS's /logs/syslog/7 - a firmware translation
    quirk spells the success case "successed" rather than "successful"; it is
    still a successful login, not a different outcome."""
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "HTTPD", "seq": 34,
             "msg": "[LOGIN][http][Web] successed (10.10.0.35)"}
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.AUTH
    assert ev.action == "web_login_success"


def test_non_login_uhttpd_and_httpd_chatter_stays_system(librenms):
    for program in ("UHTTPD", "HTTPD"):
        entry = {"timestamp": "2026-06-01 03:14:15", "program": program, "seq": 35,
                 "msg": "some other line under this program tag"}
        ev = librenms._normalize(entry, "3")
        assert ev.kind == EventKind.SYSTEM


@pytest.mark.parametrize("program,message,expected", [
    ("UHTTPD", "[info] luci: accepted login on / for root from 10.0.0.5",
     {"success": True, "ip": "10.0.0.5", "user": "root"}),
    ("UHTTPD", "[info] luci: failed login on / for admin from 10.0.0.6",
     {"success": False, "ip": "10.0.0.6", "user": "admin"}),
    ("HTTPD", "[LOGIN][http][Web] successful (10.0.0.7)",
     {"success": True, "ip": "10.0.0.7", "user": None}),
    ("HTTPD", "[LOGIN][http][Web] successed (10.0.0.8)",
     {"success": True, "ip": "10.0.0.8", "user": None}),
    ("HTTPD", "[LOGIN][http][Web] failed (10.0.0.9)",
     {"success": False, "ip": "10.0.0.9", "user": None}),
    ("UHTTPD", "not a login line at all", None),
    ("HTTPD", "not a login line at all", None),
    ("KERNEL", "[LOGIN][http][Web] successful (10.0.0.7)", None),
])
def test_parse_router_admin_login(program, message, expected):
    from dawnpatrol.sources.librenms_syslog import _parse_router_admin_login

    assert _parse_router_admin_login(program, message) == expected


# --------------------------------------------------------------------------- #
# DHCP lease parsing
# --------------------------------------------------------------------------- #


def test_dhcpack_captures_ip_mac_and_hostname(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ-DHCP", "seq": 7,
             "msg": "DHCPACK(br0) 10.10.0.90 02:00:00:00:00:05 sensor-iot"}
    ev = librenms._normalize(entry, "3")
    assert ev.kind == EventKind.SYSTEM
    assert ev.action == "dhcpack"
    assert ev.src_ip == "10.10.0.90"
    assert ev.user == "02:00:00:00:00:05"


def test_dhcpack_without_a_hostname_still_captures_ip_and_mac(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ-DHCP", "seq": 8,
             "msg": "DHCPREQUEST(eth0) 10.10.15.135 02:00:00:00:00:06"}
    ev = librenms._normalize(entry, "3")
    assert ev.action == "dhcprequest"
    assert ev.src_ip == "10.10.15.135"
    assert ev.user == "02:00:00:00:00:06"


def test_dhcpdiscover_has_a_mac_but_no_ip_yet(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ-DHCP", "seq": 9,
             "msg": "DHCPDISCOVER(eth0) 02:00:00:00:00:07"}
    ev = librenms._normalize(entry, "3")
    assert ev.action == "dhcpdiscover"
    assert ev.src_ip is None
    assert ev.user == "02:00:00:00:00:07"


def test_dhcp_pool_exhaustion_error_is_not_parsed_as_a_lease(librenms):
    """dnsmasq logs plenty of non-lease chatter under the same program tag -
    only recognized DHCP verbs should ever produce a user/action."""
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ-DHCP", "seq": 10,
             "msg": "no address range available for DHCP request via eth1"}
    ev = librenms._normalize(entry, "3")
    assert ev.kind == EventKind.SYSTEM
    assert ev.action is None
    assert ev.user is None


def test_dhcpack_feeds_the_device_directory_with_hostname_and_mac(librenms, monkeypatch, window):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_URL", "http://librenms.example/api/v0")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_TOKEN", "tok")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_DEVICES", "7")

    def handler(request):
        if request.url.path.endswith("/devices"):
            return httpx.Response(200, json={"devices": []})
        return httpx.Response(200, json={"total": 1, "logs": [
            {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ-DHCP", "seq": 1,
             "msg": "DHCPACK(eth0) 10.10.50.104 02:00:00:00:00:08 camera-indoor"},
        ]})

    monkeypatch.setattr(librenms, "_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(handler),
                                            headers=librenms._headers()))
    ctx = _FakeCtx()
    librenms.collect(window, ctx=ctx)

    device = ctx.devices.get("10.10.50.104")
    assert device is not None
    assert device.hostname == "camera-indoor"
    assert device.mac == "02:00:00:00:00:08"
    assert "dhcp-client" in device.roles
    assert "librenms_syslog" in device.sources


@pytest.mark.parametrize("message,expected", [
    ("DHCPACK(br0) 10.0.0.5 aa:bb:cc:dd:ee:ff hostname",
     {"verb": "DHCPACK", "ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:ff", "hostname": "hostname"}),
    ("DHCPOFFER(br0) 10.0.0.5 aa:bb:cc:dd:ee:ff",
     {"verb": "DHCPOFFER", "ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:ff", "hostname": None}),
    ("DHCPDISCOVER(br0) aa:bb:cc:dd:ee:ff",
     {"verb": "DHCPDISCOVER", "ip": None, "mac": "aa:bb:cc:dd:ee:ff", "hostname": None}),
    ("not a dhcp line at all", None),
])
def test_parse_dhcp(message, expected):
    from dawnpatrol.sources.librenms_syslog import _parse_dhcp

    assert _parse_dhcp(message) == expected


# --------------------------------------------------------------------------- #
# dnsmasq query log (program "DNSMASQ", not "DNSMASQ-DHCP") - a segment
# gateway resolving for its own clients, format confirmed against a real
# feed from an IoT segment gateway.
# --------------------------------------------------------------------------- #


def test_dnsmasq_query_a_becomes_a_dns_event(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ", "seq": 20,
             "msg": "119 10.10.50.163/51007 query[A] jnn-pa.googleapis.com from 10.10.50.163"}
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.DNS
    assert ev.domain == "jnn-pa.googleapis.com"
    assert ev.qtype == "A"
    assert ev.client_ip == "10.10.50.163"
    assert ev.src_zone == "iot"
    assert ev.blocked is False


def test_dnsmasq_query_aaaa_is_also_captured(librenms):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ", "seq": 21,
             "msg": "120 10.10.50.163/53438 query[AAAA] jnn-pa.googleapis.com from 10.10.50.163"}
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.DNS
    assert ev.qtype == "AAAA"


@pytest.mark.parametrize("verb_line", [
    # forwarded/reply/cached answer a query already captured by its own
    # query[...] line - one query can produce several reply lines (one per
    # round-robin A record), so turning these into events too would multiply
    # a single lookup into many.
    "119 10.10.50.163/51007 forwarded jnn-pa.googleapis.com to 10.10.10.69",
    "119 10.10.50.163/51007 reply jnn-pa.googleapis.com is 172.217.113.4",
    "131 10.10.50.131/49153 cached info.cspserver.net is 13.192.20.145",
])
def test_dnsmasq_answer_lines_are_not_turned_into_dns_events(librenms, verb_line):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ", "seq": 22, "msg": verb_line}
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.SYSTEM


@pytest.mark.parametrize("verb_line", [
    # Every dnsmasq restart replays a bulk self-test sweep against its own
    # loopback address for every statically-known host and DHCP lease -
    # confirmed live: one restart produced 118 query[PTR] + 80 config + 36
    # DHCP + 2 bare-hosts-path lines, all from 127.0.0.1, none of it real
    # device activity.
    "1 127.0.0.1/60318 query[PTR] 218.10.10.10.in-addr.arpa from 127.0.0.1",
    "1 127.0.0.1/60318 config 10.10.10.218 is NXDOMAIN",
    "13 127.0.0.1/60318 DHCP 10.10.50.114 is camera-indoor.lan",
    "53 127.0.0.1/60318 /tmp/hosts/dhcp.cfg01411c 10.10.50.1 is IoTFirewall.lan",
])
def test_dnsmasq_restart_self_test_from_loopback_is_not_a_dns_event(librenms, verb_line):
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ", "seq": 23, "msg": verb_line}
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.SYSTEM


def test_dnsmasq_rebind_warning_is_not_a_dns_event(librenms):
    """Not a query line at all - falls through to a plain SYSTEM event like
    any other unparsed dnsmasq chatter. The full message is preserved, so
    it's still queryable, just not a per-lookup Event."""
    entry = {"timestamp": "2026-06-01 03:14:15", "program": "DNSMASQ", "seq": 24,
             "msg": "possible DNS-rebind attack detected: clients3.google.com"}
    ev = librenms._normalize(entry, "7")
    assert ev.kind == EventKind.SYSTEM
    assert "rebind" in (ev.message or "")


@pytest.mark.parametrize("message,expected", [
    ("119 10.10.50.163/51007 query[A] jnn-pa.googleapis.com from 10.10.50.163",
     {"client": "10.10.50.163", "qtype": "A", "domain": "jnn-pa.googleapis.com"}),
    ("1 127.0.0.1/60318 query[PTR] 1.10.10.10.in-addr.arpa from 127.0.0.1", None),
    ("119 10.10.50.163/51007 forwarded jnn-pa.googleapis.com to 10.10.10.69", None),
    ("119 10.10.50.163/51007 reply jnn-pa.googleapis.com is 172.217.113.4", None),
    ("exiting on receipt of SIGTERM", None),
])
def test_parse_dnsmasq_query(message, expected):
    from dawnpatrol.sources.librenms_syslog import _parse_dnsmasq_query

    assert _parse_dnsmasq_query(message) == expected


def test_unparseable_timestamp_is_dropped_not_guessed(librenms):
    assert librenms._normalize({"timestamp": "not a date", "msg": "x"}, "3") is None


@pytest.mark.parametrize("raw,expected", [
    ("2026-06-01 03:14:15", datetime(2026, 6, 1, 3, 14, 15, tzinfo=UTC)),
    ("2026-06-01T03:14:15", datetime(2026, 6, 1, 3, 14, 15, tzinfo=UTC)),
    ("2026-06-01 03:14:15.123", datetime(2026, 6, 1, 3, 14, 15, tzinfo=UTC)),
    ("2026-06-01", datetime(2026, 6, 1, 0, 0, 0, tzinfo=UTC)),
])
def test_timestamp_formats(raw, expected):
    assert _parse_timestamp(raw) == expected


def test_severity_numbers_map_to_names():
    assert _severity_name(0) == "emerg"
    assert _severity_name(6) == "info"
    assert _severity_name("warning") == "warning"


def test_emerg_noise_is_contextualised_not_alarming(librenms, window):
    """Consumer firmware mislabels routine chatter as 'emerg'. The health note
    must break it down by program rather than let the count speak for itself."""
    from dawnpatrol.models import CollectionResult, Event

    events = [
        Event(ts=window.end, source="librenms_syslog", kind=EventKind.SYSTEM,
              dedup_key=f"k{i}", severity="emerg", program="ROAMAST", message="x")
        for i in range(50)
    ]
    notes = librenms.extra_health_notes(
        CollectionResult(source="librenms_syslog", events=events))
    assert notes and "ROAMAST=50" in notes[0]
    assert "not a severity signal" in notes[0]


def test_windowed_urls_use_string_dates_never_epoch(librenms, window):
    """Epoch integers return HTTP 200 with total=0 - a silent failure that looks
    exactly like a dead feed."""
    assert window.start_str == window.start.strftime("%Y-%m-%d %H:%M:%S")
    assert not window.start_str.isdigit()


# --------------------------------------------------------------------------- #
# LibreNMS device selection and directory
# --------------------------------------------------------------------------- #


def _mock_client(handler):
    import httpx
    return httpx.Client(transport=httpx.MockTransport(handler),
                        headers={"X-Auth-Token": "t"})


def test_device_directory_parses_the_devices_endpoint(librenms, monkeypatch):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_URL", "http://librenms.example/api/v0")

    def handler(request):
        assert request.url.path.endswith("/devices")
        return httpx.Response(200, json={"devices": [
            {"device_id": 3, "hostname": "edge", "ip": "10.10.0.1",
             "hardware": "ExampleCo AX-1000", "os": "example-firmware",
             "status": 1, "uptime": 123456},
            {"device_id": 8, "hostname": "dmz-windows", "status": 0},
        ]})

    with _mock_client(handler) as client:
        directory = librenms._device_directory(client)
    assert directory["3"]["hostname"] == "edge"
    assert directory["3"]["hardware"] == "ExampleCo AX-1000"
    assert directory["3"]["status"] == "up"
    assert directory["8"]["status"] == "down"


def test_resolve_devices_prefers_an_explicit_list(librenms, monkeypatch):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_URL", "http://librenms.example/api/v0")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_DEVICES", "3,4")

    def handler(request):
        return httpx.Response(200, json={"devices": [
            {"device_id": i, "hostname": f"h{i}"} for i in range(1, 13)
        ]})

    with _mock_client(handler) as client:
        devices, directory = librenms._resolve_devices(client)
    assert devices == ["3", "4"]
    # The directory is still fetched for metadata even when it isn't used to
    # pick which devices to collect from.
    assert len(directory) == 12


def test_resolve_devices_discovers_every_device_when_unset(librenms, monkeypatch):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_URL", "http://librenms.example/api/v0")
    monkeypatch.delenv("DAWNPATROL_SOURCE_LIBRENMS_DEVICES", raising=False)

    def handler(request):
        return httpx.Response(200, json={"devices": [
            {"device_id": i, "hostname": f"h{i}"} for i in (3, 1, 12, 7)
        ]})

    with _mock_client(handler) as client:
        devices, directory = librenms._resolve_devices(client)
    assert devices == ["1", "3", "7", "12"]  # numeric order, not string order
    assert len(directory) == 4


def test_resolve_devices_directory_failure_is_not_fatal_with_an_explicit_list(librenms, monkeypatch):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_DEVICES", "3")

    def handler(request):
        return httpx.Response(500)

    with _mock_client(handler) as client:
        devices, directory = librenms._resolve_devices(client)
    assert devices == ["3"]
    assert directory == {}


def test_collect_health_notes_carry_device_metadata_when_available(librenms, monkeypatch, window):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_URL", "http://librenms.example/api/v0")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_TOKEN", "tok")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_DEVICES", "3")

    def handler(request):
        if request.url.path.endswith("/devices"):
            return httpx.Response(200, json={"devices": [
                {"device_id": 3, "hostname": "edge", "hardware": "ExampleCo AX-1000",
                 "os": "example-firmware", "status": 1},
            ]})
        return httpx.Response(200, json={"total": 1, "logs": [
            {"timestamp": "2026-06-01 03:14:15", "program": "KERNEL", "seq": 1,
             "msg": "DROP IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 LEN=60 TTL=51 PROTO=TCP DPT=22"},
        ]})

    monkeypatch.setattr(librenms, "_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(handler),
                                            headers=librenms._headers()))
    result = librenms.collect(window, ctx=None)
    assert any("edge=1" in n for n in result.notes)


def test_collect_notes_are_a_single_summary_not_one_per_device(librenms, monkeypatch, window):
    """Regression test: a per-device note list is exactly what every renderer's
    SourceHealth.notes[:5-6] truncation silently caps. One summary note must
    cover every device's record count regardless of how many there are."""
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_URL", "http://librenms.example/api/v0")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_TOKEN", "tok")
    monkeypatch.delenv("DAWNPATROL_SOURCE_LIBRENMS_DEVICES", raising=False)

    device_ids = list(range(1, 10))

    def handler(request):
        if request.url.path.endswith("/devices"):
            return httpx.Response(200, json={"devices": [
                {"device_id": i, "hostname": f"h{i}"} for i in device_ids
            ]})
        device_id = int(request.url.path.rsplit("/", 1)[-1])
        # Every other device returns zero records.
        if device_id % 2 == 0:
            return httpx.Response(200, json={"total": 0, "logs": []})
        return httpx.Response(200, json={"total": 1, "logs": [
            {"timestamp": "2026-06-01 03:14:15", "program": "KERNEL", "seq": device_id,
             "msg": "DROP IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 LEN=60 TTL=51 PROTO=TCP DPT=22"},
        ]})

    monkeypatch.setattr(librenms, "_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(handler),
                                            headers=librenms._headers()))
    result = librenms.collect(window, ctx=None)
    summary = next(n for n in result.notes if n.startswith(f"{len(device_ids)} device(s)"))
    for i in device_ids:
        assert f"h{i}=" in summary
    zero_note = next(n for n in result.notes if "zero records" in n)
    for i in device_ids:
        if i % 2 == 0:
            assert f"h{i}" in zero_note
    # Exactly two notes total, no matter how many devices - never one per device.
    assert len(result.notes) == 2


def test_no_devices_configured_or_discovered_is_a_clear_error(librenms, monkeypatch, window):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_URL", "http://librenms.example/api/v0")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_TOKEN", "tok")
    monkeypatch.delenv("DAWNPATROL_SOURCE_LIBRENMS_DEVICES", raising=False)

    def handler(request):
        return httpx.Response(200, json={"devices": []})

    monkeypatch.setattr(librenms, "_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(handler),
                                            headers=librenms._headers()))
    result = librenms.collect(window, ctx=None)
    assert not result.events
    assert any("no devices configured" in e for e in result.errors)


# --------------------------------------------------------------------------- #
# Cross-source device directory (dawnpatrol/devices.py)
# --------------------------------------------------------------------------- #


class _FakeCtx:
    """Minimal stand-in for RunContext - collect() only touches ctx.devices."""

    def __init__(self):
        from dawnpatrol.devices import DeviceDirectory
        self.devices = DeviceDirectory()


def test_librenms_collect_registers_devices_by_ip(librenms, monkeypatch, window):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_URL", "http://librenms.example/api/v0")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_TOKEN", "tok")
    monkeypatch.setenv("DAWNPATROL_SOURCE_LIBRENMS_DEVICES", "3")

    def handler(request):
        if request.url.path.endswith("/devices"):
            return httpx.Response(200, json={"devices": [
                {"device_id": 3, "hostname": "edge", "ip": "10.10.0.1",
                 "hardware": "ExampleCo AX-1000", "os": "example-firmware", "status": 1},
                {"device_id": 8, "hostname": "no-ip-device"},
            ]})
        return httpx.Response(200, json={"total": 0, "logs": []})

    monkeypatch.setattr(librenms, "_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(handler),
                                            headers=librenms._headers()))
    ctx = _FakeCtx()
    librenms.collect(window, ctx=ctx)

    device = ctx.devices.get("10.10.0.1")
    assert device is not None
    assert device.hostname == "edge"
    assert device.hardware == "ExampleCo AX-1000"
    assert device.status == "up"
    assert "librenms_syslog" in device.sources
    assert "librenms-managed" in device.roles
    # The device with no IP has nothing to key an entry on - it is skipped.
    assert len(ctx.devices) == 1


def test_pihole_collect_registers_dns_clients_by_ip(pihole, monkeypatch, window):
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_URL", "http://pihole.example/api")
    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_PASSWORD", "pw")

    def handler(request):
        if request.url.path.endswith("/auth"):
            return httpx.Response(200, json={"session": {"sid": "s1"}})
        if request.url.path.endswith("/queries"):
            return httpx.Response(200, json={
                "recordsFiltered": 1,
                "queries": [{"id": 1, "time": 1780000000.0, "domain": "example.com",
                            "status": "FORWARDED",
                            "client": {"ip": "10.10.0.55", "name": "kids-ipad"}}],
            })
        return httpx.Response(200, json={})

    monkeypatch.setattr(pihole, "_client",
                        lambda *a: httpx.Client(transport=httpx.MockTransport(handler)))
    ctx = _FakeCtx()
    pihole.collect(window, ctx=ctx)

    device = ctx.devices.get("10.10.0.55")
    assert device is not None
    assert device.hostname == "kids-ipad"
    assert "pihole_dns" in device.sources
    assert "dns-client" in device.roles


def _two_piholes(pihole, monkeypatch, *, second_auth_ok=True, second_earliest=None,
                 window=None):
    """A main Pi-hole and an extra one called "pi" that both hold query id 1."""
    import httpx

    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_URL", "http://main.example/api")
    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_PASSWORD", "pw")
    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_EXTRA", "pi")
    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_PI_URL", "http://pi.example/api")
    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_PI_PASSWORD", "pw2")
    ts = window.start.timestamp() + 3600

    def handler(request):
        host = request.url.host
        if request.url.path.endswith("/auth"):
            if host == "pi.example" and not second_auth_ok:
                return httpx.Response(401, json={"session": {"valid": False}})
            return httpx.Response(200, json={"session": {"sid": f"sid-{host}"}})
        if request.url.path.endswith("/queries"):
            client = "10.10.0.55" if host == "main.example" else "10.10.0.66"
            body = {"recordsFiltered": 1,
                    "queries": [{"id": 1, "time": ts, "domain": f"{host}.test",
                                 "status": "FORWARDED", "client": {"ip": client}}]}
            if host == "pi.example" and second_earliest is not None:
                body["earliest_timestamp"] = second_earliest
            return httpx.Response(200, json=body)
        return httpx.Response(200, json={})

    monkeypatch.setattr(pihole, "_client",
                        lambda *a: httpx.Client(transport=httpx.MockTransport(handler)))


def test_an_extra_pihole_is_collected_alongside_the_main_one(pihole, monkeypatch, window):
    from dawnpatrol.models import Event

    _two_piholes(pihole, monkeypatch, window=window)
    ctx = _FakeCtx()
    result = pihole.collect(window, ctx=ctx)

    assert not result.errors
    assert sorted(e.domain for e in result.events) == ["main.example.test", "pi.example.test"]
    # Both servers used query id 1: the extra server's key carries its name, so
    # neither event is dropped as a duplicate of the other.
    assert result.unique_count == 2
    assert result.reported_total == 2
    main = next(e for e in result.events if e.domain == "main.example.test")
    extra = next(e for e in result.events if e.domain == "pi.example.test")
    # The main server's events are exactly as before the change.
    assert main.dedup_key == Event.make_dedup_key("pihole_dns", 1)
    assert main.raw == {}
    assert extra.raw == {"resolver": "pi"}
    assert ctx.devices.get("10.10.0.66") is not None


def test_a_failing_extra_pihole_does_not_lose_the_main_ones_data(pihole, monkeypatch, window):
    _two_piholes(pihole, monkeypatch, second_auth_ok=False, window=window)
    result = pihole.collect(window, ctx=_FakeCtx())

    assert [e.domain for e in result.events] == ["main.example.test"]
    assert len(result.errors) == 1
    assert result.errors[0].startswith("pi: authentication failed")


def test_a_new_extra_pihole_does_not_shorten_the_window(pihole, monkeypatch, window):
    """A Pi-hole set up an hour ago has an hour of history. The main server
    still covers the whole window, so the result's window is not clamped; the
    new server's short history is a note."""
    recent = window.end.timestamp() - 3600
    _two_piholes(pihole, monkeypatch, second_earliest=recent, window=window)
    result = pihole.collect(window, ctx=_FakeCtx())

    assert not result.clamped
    assert any(n.startswith("pi: retention limit: 1.00h") for n in result.notes)


def test_extra_pihole_names_must_be_env_safe(pihole, monkeypatch):
    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_EXTRA", "pi-hole")
    with pytest.raises(ValueError, match="letters, digits and underscores"):
        pihole.servers()


def test_without_extras_there_is_only_the_main_pihole(pihole, monkeypatch):
    monkeypatch.delenv("DAWNPATROL_SOURCE_PIHOLE_EXTRA", raising=False)
    monkeypatch.setenv("DAWNPATROL_SOURCE_PIHOLE_URL", "http://main.example/api/")
    servers = pihole.servers()
    assert [(s.name, s.base_url) for s in servers] == [("", "http://main.example/api")]


def test_device_directory_merges_across_sources_without_clobbering():
    from dawnpatrol.devices import DeviceDirectory

    devices = DeviceDirectory()
    devices.update("10.10.0.1", source="pihole_dns", role="dns-client")
    devices.update("10.10.0.1", source="librenms_syslog", role="librenms-managed",
                  hostname="edge", hardware="ExampleCo AX-1000")
    # A later, sparser contribution never overwrites a field already filled in.
    devices.update("10.10.0.1", source="librenms_syslog", hostname="should-not-win")

    device = devices.get("10.10.0.1")
    assert device.hostname == "edge"
    assert device.hardware == "ExampleCo AX-1000"
    assert device.sources == {"pihole_dns", "librenms_syslog"}
    assert device.roles == {"dns-client", "librenms-managed"}


def test_device_directory_sorts_numerically_by_ip():
    from dawnpatrol.devices import DeviceDirectory

    devices = DeviceDirectory()
    for ip in ("10.10.0.20", "10.10.0.3", "10.10.0.100"):
        devices.update(ip, source="test")
    assert [d.ip for d in devices.all()] == ["10.10.0.3", "10.10.0.20", "10.10.0.100"]


def test_device_directory_excludes_public_ips_by_default(monkeypatch):
    from dawnpatrol.devices import DeviceDirectory

    monkeypatch.delenv("DAWNPATROL_DEVICES_INCLUDE_PUBLIC_IPS", raising=False)
    devices = DeviceDirectory()
    assert devices.update("75.119.223.77", source="librenms_syslog") is None
    assert devices.get("75.119.223.77") is None
    assert len(devices) == 0
    # Private, loopback, and link-local addresses are never "public".
    devices.update("10.10.0.1", source="librenms_syslog")
    devices.update("127.0.0.1", source="pihole_dns")
    devices.update("169.254.1.1", source="pihole_dns")
    assert len(devices) == 3


def test_device_directory_includes_public_ips_when_opted_in(monkeypatch):
    from dawnpatrol.devices import DeviceDirectory

    monkeypatch.setenv("DAWNPATROL_DEVICES_INCLUDE_PUBLIC_IPS", "true")
    devices = DeviceDirectory()
    devices.update("75.119.223.77", source="librenms_syslog", hostname="example.com")
    assert devices.get("75.119.223.77") is not None
    assert devices.get("75.119.223.77").hostname == "example.com"


def test_device_directory_invalid_ip_is_not_public():
    from dawnpatrol.devices import _is_public

    assert _is_public("not-an-ip") is False


# --------------------------------------------------------------------------- #
# Pi-hole parsing
# --------------------------------------------------------------------------- #


def test_blocked_statuses_cover_more_than_gravity():
    """Filtering only for GRAVITY materially understates the block rate."""
    for status in ("GRAVITY", "GRAVITY_CNAME", "DENYLIST", "REGEX", "SPECIAL_DOMAIN"):
        assert status in BLOCKED_STATUSES


def test_query_normalization(pihole):
    ev = pihole._normalize({
        "id": 42, "time": 1780000000.0, "domain": "Ads.Example.COM.",
        "type": "A", "status": "GRAVITY", "client": {"ip": "10.10.0.55"},
    })
    assert ev.kind == EventKind.DNS
    assert ev.domain == "ads.example.com"   # normalized case and trailing dot
    assert ev.blocked is True
    assert ev.block_reason == "GRAVITY"
    assert ev.client_ip == "10.10.0.55"


def test_allowed_query_is_not_marked_blocked(pihole):
    ev = pihole._normalize({"id": 43, "time": 1780000000.0, "domain": "example.com",
                            "status": "FORWARDED", "client": "10.10.0.60"})
    assert ev.blocked is False
    assert ev.client_ip == "10.10.0.60"


def test_in_progress_queries_are_excluded(pihole):
    """Transient rows would otherwise distort the block-rate denominator."""
    assert pihole._normalize({"id": 44, "time": 1780000000.0, "domain": "x.com",
                              "status": "IN_PROGRESS"}) is None


def test_malformed_records_are_dropped_not_fatal(pihole):
    assert pihole._normalize({"id": 45, "domain": "x.com"}) is None
    assert pihole._normalize({"id": 46, "time": "garbage", "domain": "x.com"}) is None


def test_decoding_tolerates_non_utf8_bytes():
    """A poison mDNS record must not abort a 200,000-record pull."""
    import httpx

    from dawnpatrol.sources.pihole_dns import _decode

    body = b'{"queries":[{"id":1,"domain":"lb._dns-sd._udp.\xc0\x01\x02"}]}'
    data = _decode(httpx.Response(200, content=body))
    assert data["queries"][0]["id"] == 1


def test_retention_ceiling_is_declared(pihole):
    assert pihole.max_window_hours == 24


def test_window_is_clamped_to_retention(pihole, window):
    from datetime import timedelta

    from dawnpatrol.models import Window
    long_window = Window(start=window.end - timedelta(hours=48), end=window.end)
    assert pihole.effective_window(long_window).hours == 24


def test_control_characters_are_stripped_from_domains(pihole):
    """Bytes that survive tolerant decoding must never reach the database."""
    ev = pihole._normalize({
        "id": 47, "time": 1780000000.0,
        "domain": "lb._dns-sd._udp.�\x01\x02", "status": "FORWARDED",
    })
    assert ev.domain == "lb._dns-sd._udp."[:-1] or ev.domain == "lb._dns-sd._udp"
    assert all(c.isprintable() for c in ev.domain)
