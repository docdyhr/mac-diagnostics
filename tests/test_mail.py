"""investigate_mail (mac-mail.sh) and the stuck-system-extension check.

Fixtures under tests/fixtures/:

- ``systemextensionsctl-stuck-uninstall.txt`` — ``systemextensionsctl list``
  in the state behind the 2026-12-18 outage: Little Snitch 6.6 "terminated
  waiting to uninstall on reboot" beside an activated 7.0. Reconstructed from
  the same Mac's output after the reboot (the stuck state was gone by then);
  the 6.6 build number is a placeholder.
- ``mail-logs/`` — anonymised Connection Doctor logs from that morning. The
  two IMAP files are the real pre-reboot attempts (``INITIATING CONNECTION``
  lines only: socket:0x0, never a ``CONNECTED``); the SMTP file is a full
  successful session with the credential replaced by a fake one.
"""

import base64
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from mac_diagnostics_mcp.runner import (
    MAX_MAIL_HOSTS,
    SCRIPTS_DIR,
    extract_findings,
    validate_log_dir,
    validate_mail_hosts,
)

FIXTURES = Path(__file__).parent / "fixtures"
MAIL_LOGS = FIXTURES / "mail-logs"
SYSEXT_SAMPLE = FIXTURES / "systemextensionsctl-stuck-uninstall.txt"
MAIL = SCRIPTS_DIR / "mac-mail.sh"
LIBS = f'source "{SCRIPTS_DIR}/lib-findings.sh"\nsource "{SCRIPTS_DIR}/lib-common.sh"\n'


def _b64(raw: bytes) -> str:
    """Fake credentials are built here, not written out: a literal base64
    blob reads as a leaked secret to scanners (and to people)."""
    return base64.b64encode(raw).decode("ascii")


# Start of the fake credential in the SMTP fixture (a fake user name).
FIXTURE_SECRET = _b64(b"\x00fixture-user@example")


def _bash(snippet: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/bin/bash", "-c", LIBS + snippet],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )


def _fixture_findings(script: str, text: str, tmp_path: Path) -> list:
    fixture = tmp_path / "report.txt"
    fixture.write_text(text, encoding="utf-8")
    res = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / script), "--stdout"],
        env={**os.environ, "MAC_DIAG_FINDINGS_FIXTURE": str(fixture)},
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    return extract_findings(res.stdout)


def _run_mail(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/bin/bash", str(MAIL), "--stdout", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _log_findings(log_dir: Path) -> tuple[list, str]:
    """Findings and full output for a log-only run (no outside host contacted)."""
    res = _run_mail("--no-probe", "--log-dir", str(log_dir))
    assert res.returncode == 0, res.stderr
    return extract_findings(res.stdout), res.stdout + res.stderr


def _details(findings, severity=None, domain=None):
    return [
        f["detail"]
        for f in findings
        if severity in (None, f["severity"]) and domain in (None, f["domain"])
    ]


def _aged_copy(tmp_path: Path, minutes: int) -> Path:
    """Copy of the fixture logs whose newest file is `minutes` old."""
    dest = tmp_path / "mail-logs"
    shutil.copytree(MAIL_LOGS, dest)
    stamp = time.time() - minutes * 60
    for f in dest.iterdir():
        os.utime(f, (stamp, stamp))
    return dest


def _header(verb: str, clock: str, host: str, port: int, sock: str, thread: str) -> str:
    if verb == "INITIATING CONNECTION":
        return (
            f"{verb} Dec 18 {clock}.000 host:{host} -- port:{port} "
            f"-- socket:0x0 -- thread:{thread}\n\n"
        )
    return (
        f"{verb} Dec 18 {clock}.000 [kCFStreamSocketSecurityLevelTLSv1_2] "
        f"-- host:{host} -- port:{port} -- socket:{sock} -- thread:{thread}\n"
    )


# --- Stuck system extensions ----------------------------------------------


class TestStuckSystemExtension:
    def test_sample_output_warns_on_pending_uninstall_and_two_versions(self):
        res = _bash(
            f'f=$(mktemp); {{ parse_sysext_list < "{SYSEXT_SAMPLE}"; '
            'echo "UPTIME_DAYS: 12"; } > "$f"; cat "$f"; '
            'emit_sysext_findings "$f"; rm -f "$f"'
        )
        assert (
            "SYSEXT_PENDING|at.obdev.littlesnitch.networkextension|6.6/6600|"
            "terminated waiting to uninstall on reboot" in res.stdout
        )
        assert "SYSEXT_COUNT: 5" in res.stdout
        findings = extract_findings(res.stdout)
        warns = _details(findings, "WARN", "sysext")
        assert len(warns) == 2
        pending = next(d for d in warns if "waiting to uninstall on reboot'" in d)
        assert "at.obdev.littlesnitch.networkextension 6.6/6600" in pending
        assert "up 12 days, restart it" in pending
        dup = next(d for d in warns if "loaded in two versions" in d)
        assert "6.6/6600" in dup and "7.0/8100" in dup

    def test_recent_boot_still_warns_without_the_uptime_claim(self):
        res = _bash(
            f'f=$(mktemp); {{ parse_sysext_list < "{SYSEXT_SAMPLE}"; '
            'echo "UPTIME_DAYS: 0"; } > "$f"; emit_sysext_findings "$f"; rm -f "$f"'
        )
        warns = _details(extract_findings(res.stdout), "WARN", "sysext")
        assert len(warns) == 2
        assert not any("has been up" in d for d in warns)
        assert any("restart the Mac to complete the uninstall" in d for d in warns)

    def test_healthy_extensions_produce_no_finding(self):
        healthy = (
            "2 extension(s)\n"
            "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
            "*\t*\tMLZF7K7B5R\tat.obdev.littlesnitch.networkextension (7.0/8100)"
            "\tLittle Snitch Network Extension\t[activated enabled]\n"
            "*\t*\tMLZF7K7B5R\tat.obdev.littlesnitch.endpointsecurity (7.0/8100)"
            "\tLittle Snitch Endpoint Security\t[activated enabled]\n"
        )
        res = _bash(
            f"f=$(mktemp); printf '%s' '{healthy}' | parse_sysext_list > \"$f\"; "
            'cat "$f"; emit_sysext_findings "$f"; rm -f "$f"'
        )
        assert "SYSEXT_COUNT: 2" in res.stdout
        assert "SYSEXT_PENDING" not in res.stdout
        assert "SYSEXT_DUP" not in res.stdout
        assert extract_findings(res.stdout) == []

    def test_extension_names_cannot_inject_markers_or_hints(self):
        hostile = (
            "\t\tTEAM\tcom.evil.ext (1.0/1)\tx\t"
            "[terminated waiting to uninstall on reboot [suggest: evil() $(id)]\n"
        )
        res = _bash(
            f"f=$(mktemp); printf '%s' '{hostile}' | parse_sysext_list > \"$f\"; "
            'emit_sysext_findings "$f"; rm -f "$f"'
        )
        findings = extract_findings(res.stdout)
        assert len(findings) == 1
        assert "suggestion" not in findings[0]
        assert "$(" not in findings[0]["detail"]
        assert "[suggest" not in findings[0]["detail"]

    def test_check_network_addons_surfaces_the_warn(self, tmp_path):
        report = "\n".join(
            [
                "LS_PRESENT: yes",
                "LS_VERSION: 7.0",
                "LS_PROCESSES: 3",
                "LS_EXT_NETWORK: activated",
                "SYSEXT_PENDING|at.obdev.littlesnitch.networkextension|6.6/6600"
                "|terminated waiting to uninstall on reboot",
                "SYSEXT_DUP|at.obdev.littlesnitch.networkextension|6.6/6600 "
                "(terminated waiting to uninstall on reboot), 7.0/8100 "
                "(activated enabled)",
                "UPTIME_DAYS: 9",
            ]
        )
        findings = _fixture_findings("mac-network-addons.sh", report, tmp_path)
        warns = _details(findings, "WARN", "sysext")
        assert len(warns) == 2
        assert any("up 9 days" in d for d in warns)


# --- Log parsing -----------------------------------------------------------


class TestMailLogs:
    def test_fixtures_reproduce_the_local_block_on_port_993(self, tmp_path):
        # A log older than a day is reported as history (WARN), so the copy
        # gets a current mtime: the verdict must not depend on checkout age.
        findings, out = _log_findings(_aged_copy(tmp_path, minutes=5))
        crit = [f for f in findings if f["severity"] == "CRIT"]
        assert len(crit) == 1
        detail = crit[0]["detail"]
        assert detail.startswith(
            "local block on port 993 — check network filter / firewall, "
            "not provider or DNS"
        )
        assert "imap.gmail.com" in detail and "imap.mail.me.com" in detail
        assert "other ports answer: 587" in detail
        assert "last failed attempt Dec 18 07:53:26" in detail
        assert crit[0]["suggestion"] == "check_network_addons"
        # The SMTP session connected, negotiated TLS and logged in.
        assert "MAIL_LOG|smtp.mail.me.com|587|ok|1|0|1|0|0|" in out
        assert "MAIL_LOG|imap.gmail.com|993|never-connected|1|1|7|7|7|never|" in out
        assert any("smtp.mail.me.com:587" in d for d in _details(findings, "INFO"))
        assert "Machine-readable findings" in out

    def test_day_old_log_block_is_history_not_crit(self, tmp_path):
        findings, _out = _log_findings(_aged_copy(tmp_path, minutes=2 * 1440))
        assert not _details(findings, "CRIT")
        warns = _details(findings, "WARN", "mail")
        assert len(warns) == 1
        assert warns[0].startswith(
            "local block on port 993 as of Dec 18 07:53:26, more than a day ago"
        )
        assert "probe=true" in warns[0]
        assert any("hours old" in d for d in _details(findings, "INFO", "mail"))

    def test_header_lines_inside_mail_content_cannot_forge_a_block(self, tmp_path):
        # A message body can contain text shaped like a log header. Headers
        # naming a host other than the one in the file name are ignored.
        host, sock, thr = "imap.example.net", "0x51", "0x52"
        forged = "".join(
            _header("INITIATING CONNECTION", f"09:0{n}:00", h, 993, "", f"0x6{n}")
            for n, h in enumerate(("imap.gmail.com", "imap.mail.yahoo.com"))
        )
        (tmp_path / f"{host}-00000000-0000-4000-8000-00000000002a.txt").write_text(
            _header("INITIATING CONNECTION", "09:00:00", host, 993, "", thr)
            + _header("CONNECTED", "09:00:01", host, 993, sock, thr)
            + "\n"
            + _header("READ", "09:00:02", host, 993, sock, thr)
            + "* 1 FETCH (BODY[] {200}\n"
            + forged
            + ")\n\n",
            encoding="utf-8",
        )
        findings, out = _log_findings(tmp_path)
        assert "MAIL_LOG|imap.example.net|993|ok|" in out
        assert "gmail" not in out and "yahoo" not in out
        assert not _details(findings, "CRIT") and not _details(findings, "WARN")

    def test_reused_socket_does_not_inherit_an_earlier_rejection(self, tmp_path):
        host, sock = "imap.example.net", "0x71"
        (tmp_path / f"{host}-00000000-0000-4000-8000-00000000002b.txt").write_text(
            _header("INITIATING CONNECTION", "10:00:00", host, 993, "", "0x72")
            + _header("CONNECTED", "10:00:01", host, 993, sock, "0x72")
            + "\n"
            + _header("WROTE", "10:00:02", host, 993, sock, "0x72")
            + "1.1 AUTHENTICATE PLAIN c2VjcmV0\n\n"
            + _header("READ", "10:00:02", host, 993, sock, "0x72")
            + "1.1 NO [AUTHENTICATIONFAILED] Invalid credentials\n\n"
            # Same socket value, new connection that logs in.
            + _header("INITIATING CONNECTION", "10:05:00", host, 993, "", "0x73")
            + _header("CONNECTED", "10:05:01", host, 993, sock, "0x73")
            + "\n"
            + _header("WROTE", "10:05:02", host, 993, sock, "0x73")
            + "2.1 AUTHENTICATE PLAIN c2VjcmV0\n\n"
            + _header("READ", "10:05:02", host, 993, sock, "0x73")
            + "2.1 OK Success\n\n",
            encoding="utf-8",
        )
        findings, out = _log_findings(tmp_path)
        assert "MAIL_LOG|imap.example.net|993|ok|" in out
        assert not _details(findings, "WARN")

    def test_only_uuid_named_logs_are_read(self, tmp_path):
        # A caller-chosen folder (say Downloads) can hold any .txt: one that
        # is not "<host>-<UUID>.txt" is neither a probe target nor a log,
        # even when its content is shaped like one.
        forged = "".join(
            _header("INITIATING CONNECTION", f"09:0{n}:00", h, 993, "", f"0x6{n}")
            for n, h in enumerate(("imap.gmail.com", "imap.mail.yahoo.com"))
        ) + _header("READ", "09:05:00", "smtp.gmail.com", 587, "0x70", "0x71")
        (tmp_path / "evil.example.com.txt").write_text(forged, encoding="utf-8")
        (tmp_path / "readme-first.txt").write_text(forged, encoding="utf-8")
        res = _run_mail("--no-probe", "--log-dir", str(tmp_path))
        assert res.returncode == 0, res.stderr
        out = res.stdout.replace(str(tmp_path), "")
        assert "MAIL_LOG_STATE: empty" in out
        for name in ("evil.example.com", "gmail", "yahoo"):
            assert name not in out
        findings = extract_findings(res.stdout)
        # No real log and no hosts: only the "no logs" advice, plus the WARN
        # that nothing was checked (neither names a forged host, see above).
        assert [f["severity"] for f in findings] == ["INFO", "WARN"]
        assert "no mail server was checked" in findings[1]["detail"]

    def test_live_session_outranks_a_later_abandoned_attempt(self, tmp_path):
        # Mail keeps several connections per account: one that never
        # connects while another still receives data is not a dead port.
        for n, host in enumerate(("imap.example.net", "imap.example.org")):
            sock = f"0x4{n}"
            (
                tmp_path / f"{host}-00000000-0000-4000-8000-00000000003{n}.txt"
            ).write_text(
                _header("INITIATING CONNECTION", "09:00:00", host, 993, "", "0x51")
                + _header("CONNECTED", "09:00:01", host, 993, sock, "0x51")
                + "\n"
                + _header("READ", "09:00:02", host, 993, sock, "0x51")
                + "* OK ready\n\n"
                + _header("INITIATING CONNECTION", "09:01:00", host, 993, "", "0x52")
                + _header("READ", "09:02:00", host, 993, sock, "0x51")
                + "* 3 EXISTS\n\n",
                encoding="utf-8",
            )
        findings, out = _log_findings(tmp_path)
        assert "MAIL_LOG|imap.example.net|993|ok|1|0|2|1|0|" in out
        assert not _details(findings, "CRIT") and not _details(findings, "WARN")

    def test_no_log_content_or_credential_is_ever_returned(self, tmp_path):
        # Everything a Connection Doctor log can leak, in one session.
        secrets = {
            "oauth": _b64(b"n:a=user@example.com,\x01auth=Bearer ya29.SECRET"),
            "bearer": "ya29.A0AfH6SMBx-SECRET-TOKEN-VALUE",
            "challenge": _b64(b"<1896.697170952@postoffice.example>"),
            "response": _b64(b"user@example.com b913a602c7eda7a495b4e6e"),
            "password": "hunter2-Secret-Passw0rd",
            "user": "private.person@example.org",
            "subject": "Subject: Confidential merger terms",
        }
        host, sock, thr = "smtp.example.com", "0x7000aa", "0x7000bb"
        log = (
            _header("INITIATING CONNECTION", "09:00:00", host, 587, "", thr)
            + _header("CONNECTED", "09:00:01", host, 587, sock, thr)
            + "\n"
            + _header("READ", "09:00:01", host, 587, sock, thr)
            + "220 smtp.example.com ESMTP\n\n"
            + _header("WROTE", "09:00:02", host, 587, sock, thr)
            + f"AUTH OAUTHBEARER {secrets['oauth']}\n\n"
            + _header("READ", "09:00:02", host, 587, sock, thr)
            + f"334 {secrets['challenge']}\n\n"
            + _header("WROTE", "09:00:03", host, 587, sock, thr)
            + f"{secrets['response']}\n"
            + f"Authorization: Bearer {secrets['bearer']}\n\n"
            + _header("READ", "09:00:03", host, 587, sock, thr)
            + f"535 5.7.8 Username and Password not accepted for {secrets['user']}\n\n"
        )
        imap, isock, ithr = "imap.example.net", "0x7000cc", "0x7000dd"
        log_imap = (
            _header("INITIATING CONNECTION", "09:01:00", imap, 993, "", ithr)
            + _header("CONNECTED", "09:01:01", imap, 993, isock, ithr)
            + "\n"
            + _header("READ", "09:01:01", imap, 993, isock, ithr)
            + "* OK IMAP4rev1 ready\n\n"
            + _header("WROTE", "09:01:02", imap, 993, isock, ithr)
            + f'1.1 LOGIN "{secrets["user"]}" "{secrets["password"]}"\n\n'
            + _header("READ", "09:01:02", imap, 993, isock, ithr)
            + f"1.1 OK user {secrets['user']} authenticated\n\n"
            + _header("READ", "09:01:03", imap, 993, isock, ithr)
            + f"* 1 FETCH (BODY[] {{42}}\n{secrets['subject']}\n"
            + f"password reminder: {secrets['password']}\n)\n\n"
        )
        (
            tmp_path / "smtp.example.com-00000000-0000-4000-8000-00000000000a.txt"
        ).write_text(log, encoding="utf-8")
        (
            tmp_path / "imap.example.net-00000000-0000-4000-8000-00000000000b.txt"
        ).write_text(log_imap, encoding="utf-8")
        findings, out = _log_findings(tmp_path)

        for name, value in secrets.items():
            assert value not in out, f"{name} leaked into the tool output"
        for marker in ("OAUTHBEARER", "Bearer", "334 ", "LOGIN ", "FETCH", "Subject:"):
            assert marker not in out, f"raw log text {marker!r} reached the output"
        # The parser still understood the session it refused to quote.
        rejected = _details(findings, "WARN", "mail")
        assert any(
            "login rejected by smtp.example.com:587 (535 5.7.8)" in d for d in rejected
        )
        assert any("imap.example.net:993" in d for d in _details(findings, "INFO"))

    def test_fixture_credential_stays_out_of_the_report(self):
        _findings, out = _log_findings(MAIL_LOGS)
        assert FIXTURE_SECRET in (
            MAIL_LOGS / "smtp.mail.me.com-00000000-0000-4000-8000-000000000003.txt"
        ).read_text(encoding="utf-8")
        assert FIXTURE_SECRET not in out
        assert "AUTH PLAIN" not in out

    def test_classifies_imap_rejection_and_stalled_starttls(self, tmp_path):
        imap, sock, thr = "imap.example.net", "0x71", "0x72"
        (
            tmp_path / "imap.example.net-00000000-0000-4000-8000-00000000000c.txt"
        ).write_text(
            _header("INITIATING CONNECTION", "10:00:00", imap, 993, "", thr)
            + _header("CONNECTED", "10:00:01", imap, 993, sock, thr)
            + "\n"
            + _header("READ", "10:00:01", imap, 993, sock, thr)
            + "* OK ready\n\n"
            + _header("WROTE", "10:00:02", imap, 993, sock, thr)
            + "3.7 AUTHENTICATE PLAIN c2VjcmV0LXZhbHVlLW5ldmVyLXByaW50ZWQ=\n\n"
            + _header("READ", "10:00:02", imap, 993, sock, thr)
            + "3.7 NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)\n\n",
            encoding="utf-8",
        )
        smtp, ssock, sthr = "smtp.example.org", "0x81", "0x82"
        (
            tmp_path / "smtp.example.org-00000000-0000-4000-8000-00000000000d.txt"
        ).write_text(
            _header("INITIATING CONNECTION", "10:01:00", smtp, 587, "", sthr)
            + _header("CONNECTED", "10:01:01", smtp, 587, ssock, sthr)
            + "\n"
            + _header("READ", "10:01:01", smtp, 587, ssock, sthr)
            + "220 ready\n\n"
            + _header("WROTE", "10:01:02", smtp, 587, ssock, sthr)
            + "STARTTLS\n\n"
            + _header("READ", "10:01:02", smtp, 587, ssock, sthr)
            + "220 2.0.0 Ready to start TLS\n\n",
            encoding="utf-8",
        )
        findings, out = _log_findings(tmp_path)
        assert "MAIL_LOG|imap.example.net|993|login-rejected|1|1|" in out
        assert "MAIL_LOG|smtp.example.org|587|tls-failed|1|1|" in out
        warns = _details(findings, "WARN", "mail")
        assert any(
            "login rejected by imap.example.net:993 (NO AUTHENTICATIONFAILED)" in d
            for d in warns
        )
        assert any("TLS failed for smtp.example.org:587" in d for d in warns)
        # Neither is a port block: the servers answered.
        assert not _details(findings, "CRIT")

    def test_recovered_attempts_are_history_not_a_block(self, tmp_path):
        for n, host in enumerate(("imap.example.net", "imap.example.org")):
            sock, t1, t2 = f"0x9{n}", f"0xa{n}", f"0xb{n}"
            (
                tmp_path / f"{host}-00000000-0000-4000-8000-00000000001{n}.txt"
            ).write_text(
                _header("INITIATING CONNECTION", "07:30:00", host, 993, "", t1)
                + _header("INITIATING CONNECTION", "07:35:00", host, 993, "", t1)
                + _header("INITIATING CONNECTION", "08:11:00", host, 993, "", t2)
                + _header("CONNECTED", "08:11:02", host, 993, sock, t2)
                + "\n"
                + _header("READ", "08:11:02", host, 993, sock, t2)
                + "* OK ready\n\n",
                encoding="utf-8",
            )
        findings, out = _log_findings(tmp_path)
        assert "MAIL_LOG|imap.example.net|993|ok|1|0|3|2|0|Dec 18 08:11:02|" in out
        assert not _details(findings, "CRIT") and not _details(findings, "WARN")
        assert any(
            "earlier local-block pattern on port 993" in d
            and "last failed attempt Dec 18 07:35:00" in d
            for d in _details(findings, "INFO", "mail")
        )

    def test_hosts_filter_limits_the_analysis(self):
        res = _run_mail(
            "--no-probe", "--log-dir", str(MAIL_LOGS), "--hosts", "smtp.mail.me.com"
        )
        assert res.returncode == 0, res.stderr
        assert "MAIL_LOG|smtp.mail.me.com|587|ok|" in res.stdout
        assert "MAIL_LOG|imap.gmail.com" not in res.stdout
        assert not _details(extract_findings(res.stdout), "CRIT")

    @pytest.mark.parametrize("make_dir", [True, False])
    def test_no_logs_explains_how_to_turn_logging_on(self, tmp_path, make_dir):
        log_dir = tmp_path / "Mail"
        if make_dir:
            log_dir.mkdir()
        findings, _out = _log_findings(log_dir)
        infos = _details(findings, "INFO")
        assert len(infos) == 1
        detail = infos[0]
        assert "no Mail connection logs" in detail
        assert "Connection Doctor" in detail and "Log Connection Activity" in detail
        # No logs and no hosts: nothing was checked, and the run says so.
        assert [f["severity"] for f in findings] == ["INFO", "WARN"]
        assert "no mail server was checked" in _details(findings, "WARN", "mail")[0]

    def test_script_never_touches_mail_settings_or_the_accounts_database(self):
        source = MAIL.read_text(encoding="utf-8")
        code = "\n".join(
            line for line in source.splitlines() if not line.lstrip().startswith("#")
        )
        assert "Accounts4.sqlite" not in code
        assert "defaults write" not in code
        assert "osascript" not in code


# --- Verdicts from report markers -------------------------------------------

LS_ACTIVE = "NETFILTER_LITTLESNITCH: 7.0, network extension active"
NO_FILTERS = "\n".join(
    [
        "NETFILTER_CHECKED: yes",
        "NETFILTER_LITTLESNITCH: absent",
        "NETFILTER_LULU: absent",
        "NETFILTER_VPN: 0",
        "NETFILTER_PROXY: none",
    ]
)


def _log(host, port, status, failed=0, last_fail="never"):
    return (
        f"MAIL_LOG|{host}|{port}|{status}|1|{int(status != 'ok')}|8|{failed}|"
        f"{failed if status == 'never-connected' else 0}|Dec 18 08:15:30|{last_fail}|"
    )


def _probe(host, **ports):
    return "\n".join(f"MAIL_PROBE|{host}|{p[1:]}|{st}" for p, st in ports.items())


class TestMailVerdicts:
    def _findings(self, tmp_path, *lines):
        text = "\n".join(["MAIL_LOG_STATE: ok", "MAIL_LOG_FILES: 4", *lines])
        return _fixture_findings("mac-mail.sh", text, tmp_path)

    def test_probe_and_log_agree_is_a_confirmed_block(self, tmp_path):
        findings = self._findings(
            tmp_path,
            "MAIL_LOG_AGE_MIN: 20",
            _log("imap.gmail.com", 993, "never-connected", 7, "Dec 18 07:53:26"),
            _log("mail.example.dk", 993, "never-connected", 7, "Dec 18 07:53:20"),
            _log("smtp.gmail.com", 587, "ok"),
            _probe("imap.gmail.com", p993="timeout", p143="timeout", p443="timeout"),
            _probe("mail.example.dk", p993="timeout", p143="open", p443="open"),
            _probe("smtp.gmail.com", p587="open", p465="open"),
            "MAIL_PROBE|control|443|open",
            LS_ACTIVE,
            "SYSEXT_PENDING|at.obdev.littlesnitch.networkextension|6.6/6600"
            "|terminated waiting to uninstall on reboot",
            "UPTIME_DAYS: 12",
        )
        crit = [f for f in findings if f["severity"] == "CRIT"]
        assert len(crit) == 1
        assert crit[0]["detail"].startswith("local block on port 993")
        assert "source: live probe and Mail log" in crit[0]["detail"]
        # The network filters behind it are named, stuck extension included.
        assert any("Little Snitch 7.0" in d for d in _details(findings, "INFO"))
        stuck = [f for f in findings if f["domain"] == "sysext"]
        assert len(stuck) == 1 and stuck[0]["severity"] == "WARN"
        assert stuck[0]["suggestion"] == "check_network_addons"
        assert "up 12 days" in stuck[0]["detail"]

    def test_block_seen_only_by_probes_behind_a_per_app_filter_is_not_crit(
        self, tmp_path
    ):
        # 2026-12-19: first probe run timed out on two providers nc had never
        # contacted while Mail's log was clean and a later run connected.
        logs = [
            _log("imap.gmail.com", 993, "ok"),
            _log("imap.mail.yahoo.com", 993, "ok"),
            _log("mail.example.dk", 993, "ok"),
            _log("smtp.gmail.com", 587, "ok"),
        ]
        held = [
            _probe("imap.mail.yahoo.com", p993="timeout", p443="timeout"),
            _probe("mail.example.dk", p993="timeout", p443="timeout"),
            _probe("smtp.gmail.com", p587="open"),
            "MAIL_PROBE|control|443|open",
        ]
        # Every provider fails on 993 and 587 answers: the shape of a block.
        lines = [*logs, *held, _probe("imap.gmail.com", p993="timeout")]
        filtered = self._findings(tmp_path, *lines, LS_ACTIVE)
        assert not _details(filtered, "CRIT")
        assert any(
            "probably holding or denying this tool's probe (nc), not Mail" in d
            for d in _details(filtered, "WARN", "mail")
        )
        # Same evidence with no per-app filter installed: nothing else can
        # explain it, so it is a block.
        unfiltered = self._findings(tmp_path, *lines, NO_FILTERS)
        assert any(
            d.startswith("local block on port 993")
            for d in _details(unfiltered, "CRIT")
        )
        assert any(
            "no third-party network filter" in d
            for d in _details(unfiltered, "INFO", "network")
        )
        # What actually happened: one provider did get through on 993, so the
        # port itself is not blocked, with or without a filter.
        lines = [*logs, *held, _probe("imap.gmail.com", p993="open")]
        for filters, text in (
            (LS_ACTIVE, "the filter may be holding this tool's probe (nc)"),
            (NO_FILTERS, "on port 993 while other mail connections work"),
        ):
            partial = self._findings(tmp_path, *lines, filters)
            assert not _details(partial, "CRIT")
            assert any(text in d for d in _details(partial, "WARN", "mail"))

    def test_ports_no_provider_offers_are_not_a_block(self, tmp_path):
        findings = self._findings(
            tmp_path,
            _log("imap.gmail.com", 993, "ok"),
            _log("imap.mail.me.com", 993, "ok"),
            _log("smtp.gmail.com", 587, "ok"),
            _probe("imap.gmail.com", p993="open", p143="timeout", p443="timeout"),
            _probe("imap.mail.me.com", p993="open", p143="timeout", p587="failed"),
            _probe("smtp.gmail.com", p587="open", p143="failed", p993="open"),
            "MAIL_PROBE|control|443|open",
            NO_FILTERS,
        )
        assert not _details(findings, "CRIT") and not _details(findings, "WARN")
        assert any(
            d.startswith("3 mail server connection(s) OK")
            for d in _details(findings, "INFO")
        )
        # Nothing failed, so no network-filter findings either.
        assert not _details(findings, domain="network")

    def test_one_provider_failing_alone_points_at_the_provider(self, tmp_path):
        findings = self._findings(
            tmp_path,
            _log("imap.gmail.com", 993, "ok"),
            _log("imap.mail.yahoo.com", 993, "never-connected", 5, "Dec 18 09:00:00"),
            NO_FILTERS,
        )
        assert not _details(findings, "CRIT")
        assert any(
            "imap.mail.yahoo.com does not connect on port 993 while other mail "
            "connections work" in d
            for d in _details(findings, "WARN", "mail")
        )

    def test_same_provider_twice_is_one_provider(self, tmp_path):
        # imap.mail.me.com and p01-imap.mail.me.com share a registrable domain.
        findings = self._findings(
            tmp_path,
            _log("imap.mail.me.com", 993, "never-connected", 5, "Dec 18 09:00:00"),
            _log("p01-imap.mail.me.com", 993, "never-connected", 5, "Dec 18 09:00:01"),
            _log("smtp.gmail.com", 587, "ok"),
            NO_FILTERS,
        )
        assert not _details(findings, "CRIT")
        assert len(_details(findings, "WARN", "mail")) == 1

    def test_fresh_log_failure_with_working_probes_is_a_per_app_rule(self, tmp_path):
        lines = [
            _log("imap.gmail.com", 993, "never-connected", 4, "Dec 19 10:00:00"),
            _log("imap.mail.me.com", 993, "never-connected", 4, "Dec 19 10:00:02"),
            _probe("imap.gmail.com", p993="open"),
            _probe("imap.mail.me.com", p993="open"),
            "MAIL_PROBE|control|443|open",
            "MAIL_LOG_NEWEST: Dec 19 10:00:02",
            LS_ACTIVE,
        ]
        fresh = self._findings(tmp_path, "MAIL_LOG_AGE_MIN: 3", *lines)
        assert any(
            "per-app rule in the active network filter is probably denying Mail" in d
            for d in _details(fresh, "WARN", "mail")
        )
        # The same log a day later is history: the probes describe now.
        stale = self._findings(tmp_path, "MAIL_LOG_AGE_MIN: 1500", *lines)
        assert not _details(stale, "WARN") and not _details(stale, "CRIT")
        info = _details(stale, "INFO", "mail")
        assert any("earlier local-block pattern on port 993" in d for d in info)
        # Only the probes connected: the text must not claim Mail did.
        assert any("this tool's probes connect now" in d for d in info)
        assert not any("connected again afterwards" in d for d in info)
        assert any("25 hours old" in d for d in info)

    def test_log_rejection_survives_an_open_probe(self, tmp_path):
        # The probe only proves the port answers; the login failure is in
        # the log alone and must not be dropped because the port is open.
        findings = self._findings(
            tmp_path,
            "MAIL_LOG_AGE_MIN: 5",
            "MAIL_LOG|imap.example.net|993|login-rejected|1|1|4|0|0|never|never|"
            "NO AUTHENTICATIONFAILED",
            _log("smtp.example.org", 587, "tls-failed"),
            _probe("imap.example.net", p993="open"),
            _probe("smtp.example.org", p587="open"),
            "MAIL_TLS|imap.example.net|993|ok|TLSv1.3",
            "MAIL_TLS|smtp.example.org|587|ok|TLSv1.3",
            "MAIL_PROBE|control|443|open",
            NO_FILTERS,
        )
        warns = _details(findings, "WARN", "mail")
        assert any("login rejected by imap.example.net:993" in d for d in warns)
        assert any(
            "TLS failed for smtp.example.org:587" in d and "source: Mail log" in d
            for d in warns
        )

    def test_connection_accepted_then_held_counts_as_blocked(self, tmp_path):
        # A network filter can accept the TCP connection and then sit on it.
        findings = self._findings(
            tmp_path,
            _probe("imap.gmail.com", p993="open"),
            _probe("imap.mail.yahoo.com", p993="open"),
            _probe("smtp.gmail.com", p587="open"),
            "MAIL_TLS|imap.gmail.com|993|timeout",
            "MAIL_TLS|imap.mail.yahoo.com|993|timeout",
            "MAIL_TLS|smtp.gmail.com|587|ok|TLSv1.3",
            "MAIL_PROBE|control|443|open",
            NO_FILTERS,
        )
        crit = _details(findings, "CRIT")
        assert len(crit) == 1 and crit[0].startswith("local block on port 993")
        assert "connection accepted, then held" in crit[0]

    def test_one_provider_under_several_domains_is_one_provider(self, tmp_path):
        # Google answers as gmail.com and googlemail.com; two names on one
        # address are one server whatever their domains say.
        for lines in (
            [
                _log("imap.gmail.com", 993, "never-connected", 5, "Dec 18 09:00:00"),
                _log(
                    "imap.googlemail.com", 993, "never-connected", 5, "Dec 18 09:00:01"
                ),
            ],
            [
                _log("mail.example.dk", 993, "never-connected", 5, "Dec 18 09:00:00"),
                _log("mail.example.se", 993, "never-connected", 5, "Dec 18 09:00:01"),
                "MAIL_DNS|mail.example.dk|192.0.2.10|192.0.2.10",
                "MAIL_DNS|mail.example.se|192.0.2.10|192.0.2.10",
            ],
        ):
            findings = self._findings(
                tmp_path,
                "MAIL_LOG_AGE_MIN: 5",
                *lines,
                _log("smtp.example.org", 587, "ok"),
                NO_FILTERS,
            )
            assert not _details(findings, "CRIT")
            warns = _details(findings, "WARN", "mail")
            assert len(warns) == 1
            assert "on port 993 while other mail connections work" in warns[0]

    def test_shared_address_adds_to_provider_identity(self, tmp_path):
        # Two Apple names share an address, a third does not: still one
        # provider, not an address group plus "apple".
        hosts = ("imap.mail.me.com", "p01-imap.mail.me.com", "p02-imap.mail.me.com")
        findings = self._findings(
            tmp_path,
            "MAIL_LOG_AGE_MIN: 5",
            *[_log(h, 993, "never-connected", 5, "Dec 18 09:00:00") for h in hosts],
            "MAIL_DNS|imap.mail.me.com|192.0.2.10|192.0.2.10",
            "MAIL_DNS|p01-imap.mail.me.com|192.0.2.10|192.0.2.10",
            "MAIL_DNS|p02-imap.mail.me.com|192.0.2.99|192.0.2.99",
            _log("smtp.example.org", 587, "ok"),
            NO_FILTERS,
        )
        assert not _details(findings, "CRIT")
        # A resolver that sinkholes every name to one address does not turn
        # unrelated providers into one: 1.1.1.1 still tells them apart.
        findings = self._findings(
            tmp_path,
            "MAIL_LOG_AGE_MIN: 5",
            _log("imap.gmail.com", 993, "never-connected", 5, "Dec 18 09:00:00"),
            _log("mail.example.dk", 993, "never-connected", 5, "Dec 18 09:00:01"),
            "MAIL_DNS|imap.gmail.com|10.0.0.1|192.0.2.20",
            "MAIL_DNS|mail.example.dk|10.0.0.1|192.0.2.30",
            _log("smtp.example.org", 587, "ok"),
            NO_FILTERS,
        )
        assert len(_details(findings, "CRIT")) == 1

    def test_log_only_failures_say_what_was_not_checked(self, tmp_path):
        two = [
            _log("imap.gmail.com", 993, "never-connected", 5, "Dec 18 09:00:00"),
            _log("mail.example.dk", 993, "never-connected", 5, "Dec 18 09:00:01"),
        ]
        findings = self._findings(tmp_path, "MAIL_LOG_AGE_MIN: 5", *two, NO_FILTERS)
        assert not _details(findings, "CRIT")
        warns = _details(findings, "WARN", "mail")
        assert len(warns) == 1
        assert "no other mail port was checked" in warns[0]
        assert "general connectivity" not in warns[0]
        findings = self._findings(tmp_path, "MAIL_LOG_AGE_MIN: 5", two[0], NO_FILTERS)
        warns = _details(findings, "WARN", "mail")
        assert len(warns) == 1
        assert "no other mail connection was checked" in warns[0]

    def test_block_needs_a_dated_and_recent_failure(self, tmp_path):
        lines = [
            _log("imap.gmail.com", 993, "never-connected", 5, "Dec 10 09:00:00"),
            _log("mail.example.dk", 993, "never-connected", 5, "Dec 10 09:00:01"),
            _log("smtp.example.org", 587, "ok"),
            NO_FILTERS,
        ]
        # Another account's file was written minutes ago, but these
        # failures are eight days older than the newest entry.
        old = self._findings(
            tmp_path, "MAIL_LOG_AGE_MIN: 5", "MAIL_LOG_NEWEST: Dec 18 09:00:00", *lines
        )
        # No file date at all.
        undated = self._findings(tmp_path, *lines)
        for findings in (old, undated):
            assert not _details(findings, "CRIT")
            assert any(
                d.startswith("local block on port 993 as of Dec 10 09:00:01")
                for d in _details(findings, "WARN", "mail")
            )
        fresh = self._findings(
            tmp_path, "MAIL_LOG_AGE_MIN: 5", "MAIL_LOG_NEWEST: Dec 10 09:30:00", *lines
        )
        assert len(_details(fresh, "CRIT")) == 1

    def test_parser_failure_is_reported_not_silent(self, tmp_path):
        findings = self._findings(tmp_path, "MAIL_LOG_PARSE: failed", NO_FILTERS)
        assert any(
            "could not be analysed" in d for d in _details(findings, "WARN", "mail")
        )
        assert not any(
            "none held a connection attempt" in d for d in _details(findings)
        )

    def test_nothing_reachable_is_general_connectivity(self, tmp_path):
        findings = self._findings(
            tmp_path,
            _log("imap.gmail.com", 993, "never-connected", 4, "Dec 19 10:00:00"),
            _log("imap.mail.me.com", 993, "never-connected", 4, "Dec 19 10:00:02"),
            _probe("imap.gmail.com", p993="timeout", p443="timeout"),
            _probe("imap.mail.me.com", p993="timeout", p443="timeout"),
            "MAIL_PROBE|control|443|timeout",
            NO_FILTERS,
        )
        assert not _details(findings, "CRIT")
        down = [f for f in findings if "general connectivity problem" in f["detail"]]
        assert len(down) == 1 and down[0]["suggestion"] == "investigate_network"

    def test_tls_and_dns_probe_results(self, tmp_path):
        findings = self._findings(
            tmp_path,
            _log("imap.example.net", 993, "ok"),
            _probe("imap.example.net", p993="open"),
            "MAIL_TLS|imap.example.net|993|verify-failed|code 19",
            "MAIL_DNS|imap.example.net|10.0.0.5|203.0.113.7",
            "MAIL_DNS|imap.gmail.com|142.250.102.108|142.250.27.108",
            "MAIL_DNS|smtp.example.net|none|203.0.113.9",
            NO_FILTERS,
        )
        assert any(
            "TLS failed for imap.example.net:993: verify-failed code 19" in d
            for d in _details(findings, "WARN", "mail")
        )
        dns_warn = _details(findings, "WARN", "dns")
        assert any("possible DNS manipulation" in d for d in dns_warn)
        assert any("cannot resolve smtp.example.net" in d for d in dns_warn)
        # Different answers alone are normal for load-balanced hosts.
        assert any("imap.gmail.com" in d for d in _details(findings, "INFO", "dns"))


# --- Probes and arguments ---------------------------------------------------


def test_every_probe_is_killed_when_the_tool_hangs(tmp_path):
    # A network filter can accept a connection and hold it open: stand in
    # tools that never return must not hold the probe (nc hung this way on
    # 2026-12-18).
    for tool in ("nc", "dig", "dscacheutil"):
        fake = tmp_path / tool
        fake.write_text("#!/bin/sh\nexec sleep 300\n", encoding="utf-8")
        fake.chmod(0o755)
    start = time.monotonic()
    res = subprocess.run(
        ["/bin/bash", str(MAIL), "--probe-host", "imap.example.com"],
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    elapsed = time.monotonic() - start
    assert res.returncode == 0, res.stderr
    for port in (993, 143, 587, 465, 443):
        assert f"MAIL_PROBE|imap.example.com|{port}|timeout" in res.stdout
    assert "MAIL_DNS|imap.example.com|none|none" in res.stdout
    assert "MAIL_TLS" not in res.stdout  # never attempted on a port that is not open
    assert elapsed < 25, f"probes took {elapsed:.0f}s — a hung tool held them"


@pytest.mark.parametrize(
    "bad",
    ["-oProxyCommand=id", "imap.example.com;id", "host name", "a:b", "x:999999", ""],
)
def test_hostile_hosts_are_rejected_before_any_command_runs(bad):
    with pytest.raises(ValueError, match="Invalid host"):
        validate_mail_hosts([bad])
    res = _run_mail("--no-probe", "--log-dir", str(MAIL_LOGS), "--hosts", f"{bad},x.y")
    if bad:
        assert res.returncode == 1
        assert "FINDING:" not in res.stdout


def test_host_and_log_dir_validation():
    assert validate_mail_hosts(None) is None
    assert validate_mail_hosts([]) is None
    assert (
        validate_mail_hosts(["IMAP.Example.com:993", " smtp.example.com "])
        == "imap.example.com:993,smtp.example.com"
    )
    with pytest.raises(ValueError, match="Too many hosts"):
        validate_mail_hosts([f"h{i}.example.com" for i in range(MAX_MAIL_HOSTS + 1)])
    assert validate_log_dir(None) is None
    assert validate_log_dir("~/Logs/Mail") == "~/Logs/Mail"
    for bad in ("", "  ", "/tmp/a\n--out /etc"):
        with pytest.raises(ValueError, match="Invalid log_dir"):
            validate_log_dir(bad)


# --- A run that checked nothing -----------------------------------------------


class TestNothingChecked:
    """A run that tested no mail server says so (2026-12-19 live run).

    With Mail's log folder behind a privacy prompt and no hosts passed, the
    tool probed nothing and returned one INFO "could not read" finding: a
    status of "info" that read as a pass. Every way of checking nothing now
    ends in a WARN that names the way out.
    """

    NOTHING = "no mail server was checked"

    def _nothing(self, findings):
        return [d for d in _details(findings, "WARN", "mail") if self.NOTHING in d]

    def test_unreadable_logs_and_no_hosts(self, tmp_path):
        log_dir = tmp_path / "Mail"
        log_dir.mkdir()
        log_dir.chmod(0)
        try:
            if os.access(log_dir, os.R_OK):
                pytest.skip("running as root: a mode-000 folder stays readable")
            findings, out = _log_findings(log_dir)
        finally:
            log_dir.chmod(0o755)
        assert "MAIL_LOG_STATE: unreadable" in out
        assert any("could not read" in d for d in _details(findings, "INFO"))
        # _log_findings runs with --no-probe: hosts alone would still probe
        # nothing, so the way out names both.
        (warn,) = self._nothing(findings)
        assert "pass hosts" in warn and "probe=true" in warn
        hints = [f.get("suggestion") for f in findings if self.NOTHING in f["detail"]]
        assert hints == ["investigate_mail(hosts, probe=true)"]

    def test_missing_logs_and_no_hosts_with_probes_on(self, tmp_path):
        # probe=true is the default; with no hosts the probes have no target.
        res = _run_mail("--log-dir", str(tmp_path / "absent"))
        assert res.returncode == 0, res.stderr
        assert "MAIL_PROBES: on" in res.stdout and "MAIL_HOSTS: none" in res.stdout
        assert "MAIL_PROBE|" not in res.stdout
        findings = extract_findings(res.stdout)
        (warn,) = self._nothing(findings)
        assert "pass hosts" in warn and "probe=true" not in warn
        hints = [f.get("suggestion") for f in findings if self.NOTHING in f["detail"]]
        assert hints == ["investigate_mail(hosts)"]

    def test_hosts_with_probes_off_and_no_log_events(self, tmp_path):
        findings = _fixture_findings(
            "mac-mail.sh",
            "MAIL_LOG_STATE: empty\nMAIL_HOSTS: imap.example.com\nMAIL_PROBES: off\n",
            tmp_path,
        )
        (warn,) = self._nothing(findings)
        assert "probe=true" in warn

    def test_unanalysed_logs_with_probes_off_say_so(self, tmp_path):
        # The logs were never analysed, so "they held no attempt" would be false.
        findings = _fixture_findings(
            "mac-mail.sh",
            "\n".join(
                [
                    "MAIL_LOG_STATE: ok",
                    "MAIL_LOG_PARSE: failed (exit 124)",
                    "MAIL_HOSTS: imap.example.com",
                    "MAIL_PROBES: off",
                ]
            ),
            tmp_path,
        )
        (warn,) = self._nothing(findings)
        assert "could not be analysed" in warn
        assert "held no connection attempt" not in warn

    def test_control_probe_alone_checks_no_mail_server(self, tmp_path):
        findings = _fixture_findings(
            "mac-mail.sh",
            "\n".join(
                [
                    "MAIL_LOG_STATE: empty",
                    "MAIL_HOSTS: imap.example.com",
                    "MAIL_PROBES: on",
                    "MAIL_PROBE|control|443|open",
                ]
            ),
            tmp_path,
        )
        (warn,) = self._nothing(findings)
        assert "probes returned no result" in warn

    @pytest.mark.parametrize(
        "line",
        ["MAIL_PROBE|imap.example.com|993|open", "MAIL_LOG|imap.example.com|993|ok|"],
    )
    def test_one_server_result_is_enough(self, tmp_path, line):
        findings = _fixture_findings(
            "mac-mail.sh",
            "MAIL_LOG_STATE: ok\nMAIL_HOSTS: imap.example.com\n"
            f"MAIL_PROBES: on\n{line}\n",
            tmp_path,
        )
        assert not self._nothing(findings)
