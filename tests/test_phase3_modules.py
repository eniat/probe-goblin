from __future__ import annotations

import stat
import time

import pytest
import respx

from probegoblin.core.models import SEVERITIES, Finding, Status
from probegoblin.core.registry import discover
from probegoblin.modules import tls as tls_module
from probegoblin.modules import waf as waf_module
from probegoblin.modules.direct_ip import IPGoblin, ip_url
from probegoblin.modules.methods import MethodsGoblin
from probegoblin.modules.tls import TLSGoblin, parse_testssl, summary
from probegoblin.modules.waf import WAFGoblin, parse_wafw00f
from tests.conftest import FIXTURES, TARGET, fast_settings, make_ctx, make_page, run


def titles(result, *statuses):
    return {f.title for f in result.findings if f.status in statuses}


def fake_tool(tmp_path, monkeypatch, module, name: str, script: str):
    """Put an executable script on a private PATH and point find_tool at it."""
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(module, "find_tool", lambda tool: str(path))
    return path


def landing_ctx(settings=None, target=TARGET):
    return make_ctx(
        [make_page(target, body="<title>Home</title>", source="landing")], settings, target
    )


# testssl parsing


def test_parse_real_testssl_output():
    items = parse_testssl((FIXTURES / "testssl" / "selfsigned.json").read_text())
    assert len(items) == 158
    by_id = {i.id: i for i in items}
    assert by_id["cert_chain_of_trust"].severity == "CRITICAL"
    text = summary(items)
    assert text.startswith("TLS 1.2, 1.3 | certificate valid until 2026-12-26")
    assert "testssl grade T" in text


def test_parse_failure_raises():
    with pytest.raises(ValueError):
        parse_testssl("not json")


def test_tls_module_with_real_output(tmp_path, monkeypatch):
    fixture = FIXTURES / "testssl" / "selfsigned.json"
    fake_tool(tmp_path, monkeypatch, tls_module, "testssl", f'cp "{fixture}" "$2"\n')
    ctx = landing_ctx()
    result = run(TLSGoblin().run(ctx))
    medium = titles(result, Status.MEDIUM)
    assert {"Certificate chain not trusted", "Certificate does not match the hostname"} <= medium
    assert "Certificate expiry date" not in titles(result, *SEVERITIES)  # merged into expiry
    assert "Certificate expiry" in titles(result, Status.INFO)  # 29 days left, not expired
    assert "No certificate revocation information" in titles(result, Status.INFO)
    assert "Certificate has no subjectAltName" in titles(result, Status.LOW)
    assert "TLS 1.2, 1.3" in ctx.summary["tls"]
    hsts = [f for f in result.findings if "HSTS" in f.title or "BREACH" in f.title]
    assert hsts == []  # owned by HeaderGoblin and CompressionGoblin
    chain = [f for f in result.findings if f.title == "Certificate chain not trusted"][0]
    assert chain.reproduce[0].startswith("testssl -S ")
    assert "Rating: testssl.sh CRITICAL (bold red), raised here as MEDIUM." in chain.why_it_matters
    ciphers = [f for f in result.findings if f.title == "Weaker ciphers offered"]
    assert len(ciphers) == 1 and ciphers[0].status == Status.LOW
    assert (
        ciphers[0]
        .observed.splitlines()[0]
        .startswith("LOW (testssl LOW) Obsoleted ciphers (CBC, no AEAD): offered")
    )
    lines = ciphers[0].observed.splitlines()
    assert len(lines) == 4  # the CBC group, both CBC ciphers, and the attack on them
    assert lines[3].startswith("LOW (testssl LOW) LUCKY13: ")
    assert f"testssl -L {TARGET}" in ciphers[0].reproduce
    assert not any("LUCKY13" in f.title for f in result.findings if f.status != Status.OK)
    assert not any("cipherlist_" in f.title for f in result.findings)
    assert result.tables[0].rows


def test_tls_levels_and_private_ca():
    item = tls_module.Item(
        "cert_chain_of_trust", "", "CRITICAL", "failed (self signed CA in chain)."
    )
    assert tls_module.level_of(item)[0] == Status.LOW
    item = tls_module.Item("cert_chain_of_trust", "", "CRITICAL", "failed (self signed).")
    assert tls_module.level_of(item) == (Status.MEDIUM, "")
    item = tls_module.Item("cert_expirationStatus", "", "CRITICAL", "expired")
    assert tls_module.level_of(item)[0] == Status.MEDIUM
    assert tls_module.level_of(tls_module.Item("heartbleed", "", "HIGH", "VULNERABLE"))[0] == (
        Status.CRITICAL
    )
    assert tls_module.level_of(tls_module.Item("BEAST_CBC_TLS1", "", "LOW", "x"))[0] == Status.LOW
    # unlisted ids keep testssl's rating
    assert tls_module.level_of(tls_module.Item("cert_extlifeSpan", "", "HIGH", "x"))[0] == (
        Status.HIGH
    )


def test_tls_beast_is_one_finding_with_its_cbc_ciphers():
    items = [
        tls_module.Item("BEAST_CBC_SSL3", "a/192.0.2.1", "MEDIUM", "AES128-SHA"),
        tls_module.Item("BEAST_CBC_TLS1", "a/192.0.2.1", "MEDIUM", "AES128-SHA AES256-SHA"),
        tls_module.Item("BEAST", "a/192.0.2.1", "LOW", "VULNERABLE -- but also supports higher"),
    ]
    found = TLSGoblin()._findings(landing_ctx(), items)
    beast = [f for f in found if "BEAST" in f.title]
    assert len(beast) == 1
    assert beast[0].title == "Vulnerabilities: BEAST"
    assert beast[0].status == Status.LOW
    assert beast[0].observed.splitlines()[1:] == [
        "CBC ciphers on SSLv3: AES128-SHA",
        "CBC ciphers on TLS 1.0: AES128-SHA AES256-SHA",
    ]
    # Without a verdict the CBC lists still show, so nothing is lost.
    alone = TLSGoblin()._findings(landing_ctx(), items[1:2])
    assert [f.title for f in alone] == ["Vulnerabilities: BEAST CBC ciphers (TLS1)"]


def test_tls_table_is_coloured_and_grouped(tmp_path, monkeypatch):
    fixture = FIXTURES / "testssl" / "selfsigned.json"
    fake_tool(tmp_path, monkeypatch, tls_module, "testssl", f'cp "{fixture}" "$2"\n')
    table = run(TLSGoblin().run(landing_ctx())).tables[0]
    assert table.grouped and table.caption
    assert table.columns == ["Group", "Check", "Rating", "Result"]
    assert len(table.styles) == len(table.rows)
    rows = {row[1]: (row, style) for row, style in zip(table.rows, table.styles, strict=True)}
    row, style = rows["Chain of trust"]
    assert row[2] == "CRITICAL" and style[2] == style[3] == "bold red"
    assert style[0] == "bold red"  # Certificate group: worst rating CRITICAL
    row, style = rows["TLS 1.2"]
    assert row[2] == "OK" and style[2] == "green" and style[1] == ""
    assert rows["TLS 1.0"][1][3] == ""  # INFO results stay plain
    # testssl's natural order, not sorted by rating
    protocols = [r[1] for r in table.rows if r[0] == "Protocols"]
    assert protocols[:6] == ["SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]
    row, style = rows["ECDHE-RSA-AES256-SHA384"]
    assert row[3] == ("TLSv1.2, ECDH 253, AES 256 bit (TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384)")
    assert style[2] == "bold yellow"  # testssl prints LOW in bold yellow
    assert style[0] == "bold yellow"  # Ciphers group: worst rating LOW
    assert "Wildcard certificate" not in rows


def test_tls_wildcard_certificate_flagged(tmp_path, monkeypatch):
    fixture = FIXTURES / "testssl" / "wildcard.json"
    fake_tool(tmp_path, monkeypatch, tls_module, "testssl", f'cp "{fixture}" "$2"\n')
    ctx = landing_ctx(fast_settings(pinned_ip="192.0.2.5"))
    result = run(TLSGoblin().run(ctx))
    wildcard = [f for f in result.findings if f.title == "Wildcard certificate in use"]
    assert len(wildcard) == 1
    assert wildcard[0].status == Status.INFO
    assert wildcard[0].observed == "Certificate names *.example.com"
    assert (
        wildcard[0]
        .reproduce[1]
        .startswith("openssl s_client -connect 192.0.2.5:443 -servername app.example.com")
    )
    rows = [r for r in result.tables[0].rows if r[1] == "Wildcard certificate"]
    assert rows == [
        ["Certificate", "Wildcard certificate", "FLAG", "Wildcard names: *.example.com"]
    ]
    assert "(wildcard)" in ctx.summary["tls"]


def test_wildcard_items_per_ip():
    items = [
        tls_module.Item("cert_commonName", "a/192.0.2.1", "OK", "*.example.com"),
        tls_module.Item("cert_subjectAltName", "a/192.0.2.1", "INFO", "*.example.com x.example"),
        tls_module.Item("cert_commonName <hostCert#2>", "a/192.0.2.2", "OK", "*.other.example"),
        tls_module.Item("cert_commonName", "a/192.0.2.3", "OK", "www.example.com"),
    ]
    found = tls_module.wildcard_items(items)
    assert [(i.ip, i.finding) for i in found] == [
        ("a/192.0.2.1", "*.example.com"),
        ("a/192.0.2.2", "*.other.example"),
    ]


def test_tls_command_is_defaults_plus_jsonfile(tmp_path):
    ctx = landing_ctx()
    argv = TLSGoblin().command(ctx, tmp_path / "x.json")
    assert argv[1:] == ["--jsonfile", str(tmp_path / "x.json"), TARGET]
    pinned = landing_ctx(fast_settings(pinned_ip="192.0.2.5"))
    argv = TLSGoblin().command(pinned, tmp_path / "x.json")
    assert argv[1:] == ["--jsonfile", str(tmp_path / "x.json"), "--ip", "192.0.2.5", TARGET]


def test_tls_fatal_is_not_assessed(tmp_path, monkeypatch):
    fixture = FIXTURES / "testssl" / "closed.json"
    fake_tool(tmp_path, monkeypatch, tls_module, "testssl", f'cp "{fixture}" "$2"\nexit 246\n')
    result = run(TLSGoblin().run(landing_ctx()))
    assert result.not_assessed_reason.startswith("testssl.sh stopped: Can't connect")


def test_tls_unparsable_output(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, tls_module, "testssl", 'echo "garbage" > "$2"\n')
    result = run(TLSGoblin().run(landing_ctx()))
    assert result.not_assessed_reason == "could not parse testssl.sh output"


def test_tls_time_limit_stops_hung_tool(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, tls_module, "testssl", "sleep 60\n")
    settings = fast_settings()
    settings.tool_limits.testssl = 1
    started = time.monotonic()
    result = run(TLSGoblin().run(landing_ctx(settings)))
    assert result.not_assessed_reason == "timed out after 1 seconds"
    assert time.monotonic() - started < 6


def test_tls_skipped_for_http_target():
    ctx = landing_ctx(target="http://app.example.com/")
    result = run(TLSGoblin().run(ctx))
    assert result.not_assessed_reason == "target uses plain HTTP"


def test_missing_tools_reported_with_install_command(monkeypatch):
    monkeypatch.setattr(tls_module, "find_tool", lambda tool: None)
    monkeypatch.setattr(waf_module, "find_tool", lambda tool: None)
    assert "sudo apt install testssl.sh" in TLSGoblin().unavailable_reason()
    assert "sudo apt install wafw00f" in WAFGoblin().unavailable_reason()


# wafw00f


def test_parse_real_wafw00f_output():
    entries = parse_wafw00f((FIXTURES / "wafw00f" / "cloudflare.json").read_text())
    assert entries[0]["detected"] is True and entries[0]["firewall"] == "Cloudflare"
    assert parse_wafw00f((FIXTURES / "wafw00f" / "down.json").read_text()) == []


def test_waf_detected_and_corroborated(tmp_path, monkeypatch):
    fixture = FIXTURES / "wafw00f" / "cloudflare.json"
    fake_tool(tmp_path, monkeypatch, waf_module, "wafw00f", f'cp "{fixture}" "$3"\n')
    landing = make_page(
        TARGET, headers=[("CF-RAY", "8a1b-LHR"), ("Server", "cloudflare")], source="landing"
    )
    ctx = make_ctx([landing])
    result = run(WAFGoblin().run(ctx))
    assert "WAF identified: Cloudflare" in titles(result, Status.OBSERVATION)
    assert ctx.summary["waf"].startswith("Cloudflare (wafw00f, CF-RAY header")
    assert not any("indicators" in t for t in titles(result, Status.OBSERVATION))


def test_waf_none_never_says_no_waf(tmp_path, monkeypatch):
    fixture = FIXTURES / "wafw00f" / "none.json"
    fake_tool(tmp_path, monkeypatch, waf_module, "wafw00f", f'cp "{fixture}" "$3"\n')
    ctx = landing_ctx()
    result = run(WAFGoblin().run(ctx))
    assert ctx.summary["waf"] == "No WAF identified by wafw00f"
    assert all(f.title != "No WAF" for f in result.findings)


def test_waf_site_down(tmp_path, monkeypatch):
    fixture = FIXTURES / "wafw00f" / "down.json"
    stderr = FIXTURES / "wafw00f" / "down.stderr"
    fake_tool(
        tmp_path, monkeypatch, waf_module, "wafw00f", f'cp "{fixture}" "$3"\ncat "{stderr}" >&2\n'
    )
    result = run(WAFGoblin().run(landing_ctx()))
    na = [f for f in result.findings if f.status == Status.NOT_ASSESSED]
    assert na and "Something went wrong" in na[0].observed


def test_waf_not_run_when_pinned(tmp_path, monkeypatch):
    marker = tmp_path / "ran"
    fake_tool(tmp_path, monkeypatch, waf_module, "wafw00f", f'touch "{marker}"\n')
    result = run(WAFGoblin().run(landing_ctx(fast_settings(pinned_ip="192.0.2.5"))))
    assert not marker.exists()
    assert any("cannot be pinned" in (f.observed or "") for f in result.findings)


def test_waf_header_only_evidence(tmp_path, monkeypatch):
    fixture = FIXTURES / "wafw00f" / "none.json"
    fake_tool(tmp_path, monkeypatch, waf_module, "wafw00f", f'cp "{fixture}" "$3"\n')
    landing = make_page(
        TARGET, headers=[("Set-Cookie", "incap_ses_123=abc; path=/")], source="landing"
    )
    result = run(WAFGoblin().run(make_ctx([landing])))
    assert "Imperva Incapsula indicators in responses" in titles(result, Status.OBSERVATION)


# MethodsGoblin


@respx.mock
def test_methods_only_sends_options():
    respx.options(TARGET).respond(
        200, headers={"Allow": "GET, HEAD, OPTIONS, PUT, DELETE", "DAV": "1,2"}
    )
    result = run(MethodsGoblin().run(landing_ctx()))
    manual = [f for f in result.findings if f.status == Status.MANUAL_CHECK]
    assert manual and "PUT" in manual[0].observed and "DELETE" in manual[0].observed
    assert "not tested" in manual[0].title
    assert {c.request.method for c in respx.calls} == {"OPTIONS"}


@respx.mock
def test_methods_are_one_finding_across_urls():
    respx.options(TARGET).respond(200, headers={"Allow": "GET, PUT"})
    respx.options(f"{TARGET}api").respond(200, headers={"Allow": "GET, PUT"})
    ctx = make_ctx([make_page(TARGET, source="landing"), make_page(f"{TARGET}api", body="{}")])
    ctx.settings.api_paths = ["/api"]
    result = run(MethodsGoblin().run(ctx))
    (hit,) = [f for f in result.findings if f.status == Status.MANUAL_CHECK]
    assert hit.observed == f"OPTIONS 200: PUT\nAlso on: {TARGET}api"


@respx.mock
def test_methods_safe_set_is_ok():
    respx.options(TARGET).respond(204, headers={"Allow": "GET, HEAD, OPTIONS"})
    result = run(MethodsGoblin().run(landing_ctx()))
    assert titles(result, Status.MANUAL_CHECK) == set()


# IPGoblin


def test_ip_url_formats():
    assert ip_url("http", "192.0.2.1") == "http://192.0.2.1/"
    assert ip_url("https", "2001:db8::1") == "https://[2001:db8::1]/"


@respx.mock
def test_direct_ip_access():
    respx.get("http://192.0.2.10/").respond(200, html="<title>Home</title>")
    respx.get("https://192.0.2.10/").respond(403, html="<title>Forbidden</title>")
    ctx = landing_ctx()
    ctx.ips = ["192.0.2.10"]
    ctx.client.scope.ips = ["192.0.2.10"]
    result = run(IPGoblin().run(ctx))
    rows = dict(result.tables[0].rows)
    assert rows["http://192.0.2.10/"] == "serves the same application"
    assert rows["https://192.0.2.10/"].startswith("responds with different content")
    assert "Direct IP access possible, serves the same application" in titles(result, Status.INFO)


@respx.mock
def test_direct_ip_is_one_finding():
    for ip in ("192.0.2.10", "192.0.2.11"):
        respx.get(f"http://{ip}/").respond(200, html="<title>Home</title>")
        respx.get(f"https://{ip}/").respond(200, html="<title>Home</title>")
    ctx = landing_ctx()
    ctx.ips = ctx.client.scope.ips = ["192.0.2.10", "192.0.2.11"]
    result = run(IPGoblin().run(ctx))
    (hit,) = [f for f in result.findings if f.status == Status.INFO]
    assert "https://192.0.2.10/, http://192.0.2.11/, https://192.0.2.11/" in hit.observed


# Order


def test_external_tools_run_after_http_modules_waf_last():
    goblins = discover()
    stages = [g.stage for g in goblins]
    assert stages == sorted(stages, key=lambda s: s != "http")
    assert goblins[-1].name == "WAFGoblin"
    assert goblins[-2].name == "TLSGoblin"


def test_ids_number_problems_first():
    from probegoblin.core.models import ModuleResult
    from probegoblin.core.registry import assign_ids

    goblin = MethodsGoblin()
    result = ModuleResult(module="x")
    for status in (Status.OK, Status.INFO, Status.OBSERVATION, Status.HIGH):
        result.findings.append(
            goblin.finding(title=status.value, status=status, affected_url="u", why_it_matters="w")
        )
    assign_ids(goblin, result)
    assert [(f.finding_id, f.status) for f in result.findings] == [
        ("MTH-001", Status.HIGH),
        ("MTH-002", Status.INFO),
        ("MTH-003", Status.OBSERVATION),
        ("MTH-004", Status.OK),
    ]


def test_no_tool_runs_concurrently(tmp_path):
    import asyncio

    from probegoblin.core.external import run_tool

    log = tmp_path / "log"
    script = tmp_path / "t.sh"
    script.write_text(f'#!/bin/sh\necho start >> "{log}"\nsleep 0.3\necho end >> "{log}"\n')
    script.chmod(0o755)

    async def go():
        await asyncio.gather(run_tool([str(script)], 5), run_tool([str(script)], 5))

    run(go())
    assert log.read_text().split() == ["start", "end", "start", "end"]


def test_ctrl_c_stops_external_tool(tmp_path):
    import asyncio
    import os

    from probegoblin.core.external import run_tool

    pidfile = tmp_path / "pid"
    script = tmp_path / "hang.sh"
    script.write_text(f'#!/bin/sh\necho $$ > "{pidfile}"\nsleep 60\n')
    script.chmod(0o755)

    async def go():
        task = asyncio.ensure_future(run_tool([str(script)], 120))
        while not pidfile.exists():
            await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run(go())
    pid = int(pidfile.read_text())
    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


# testssl results that are not in a group, and --testssl-json


def tls_items(*rows):
    return [tls_module.Item(id_, "a/192.0.2.1", severity, text) for id_, severity, text in rows]


def tls_rows(items):
    return {row[1]: row[0] for row in TLSGoblin()._table(items).rows}


KNOWN = {
    "DNS_CAArecord": "Certificate",
    "cert_keyUsage": "Certificate",
    "cert_extKeyUsage": "Certificate",
    "cert_mustStapleExtension": "Certificate",
    "cert_serialNumberLen": "Certificate",
    "cert_ocspRevoked": "Certificate",
    "TLS_session_ticket": "Forward secrecy",
    "FS_KEMs": "Forward secrecy",
    "FS_TLS12_sig_algs": "Forward secrecy",
    "FS_TLS13_sig_algs": "Forward secrecy",
    "pre_128cipher": "Ciphers",
    "cookie_bigip_f5": "HTTP response",
    "ipv4_in_header": "HTTP response",
    "insecure_redirect": "HTTP response",
    "HTTP_headerAge": "HTTP response",
}


def test_tls_known_checks_are_in_their_group_with_a_plain_name():
    items = tls_items(*[(id_, "MEDIUM", "x") for id_ in KNOWN])
    rows = tls_rows(items)
    assert rows == {tls_module.LABELS[id_]: group for id_, group in KNOWN.items()}
    found = TLSGoblin()._findings(landing_ctx(), items)
    assert len(found) == len(KNOWN)
    levels = {f.title: f.status for f in found}
    assert levels.pop("No DNS CAA record") == Status.OBSERVATION
    assert levels.pop("Forward secrecy: Post-quantum key exchange") == Status.INFO
    assert set(levels.values()) == {Status.MEDIUM}
    # Unrated, they would only bury the rest of the table.
    assert tls_rows(tls_items(*[(id_, "INFO", "x") for id_ in KNOWN])) == {}


def tls_found(items):
    out = TLSGoblin()._findings(landing_ctx(), items)
    return {f.title: f for f in out if f.status != Status.OK}


def test_tls_wildcard_trust_is_not_a_hostname_mismatch():
    # testssl puts the certificate number in the middle of this id when a server has several.
    items = tls_items(
        ("cert_subjectAltName <hostCert#1>", "INFO", "*.example.com example.com"),
        ("cert_trust <hostCert#1>", "OK", "Ok via SAN wildcard (same w/o SNI)"),
        ("cert_trust <hostCert#1>_wildcard", "LOW", "trust is via wildcard"),
        ("cert_subjectAltName <hostCert#2>", "INFO", "*.example.com example.com"),
        ("cert_trust <hostCert#2>", "OK", "Ok via SAN wildcard (same w/o SNI)"),
        ("cert_trust <hostCert#2>_wildcard", "LOW", "trust is via wildcard"),
    )
    found = tls_found(items)
    assert set(found) == {"Wildcard certificate in use"}
    assert found["Wildcard certificate in use"].status == Status.INFO
    single = tls_items(("cert_trust_wildcard", "LOW", "trust is via wildcard"))
    assert set(tls_found(single)) == {"Wildcard certificate in use"}
    assert "Other" not in tls_rows(single).values()


def test_tls_hostname_finding_says_what_testssl_says():
    no = tls_items(("cert_trust", "HIGH", "certificate does not match supplied URI"))
    assert tls_found(no)["Certificate does not match the hostname"].status == Status.MEDIUM
    cn = tls_items(("cert_trust", "HIGH", "via CN only (same w/o SNI)"))
    assert set(tls_found(cn)) == {"Certificate names the host in its common name only"}


def test_tls_same_result_on_every_ip_and_certificate_is_said_once():
    items = [
        tls_module.Item(id=id_, ip=ip, severity=severity, finding=finding)
        for ip in ("a/192.0.2.1", "a/192.0.2.2")
        for id_, severity, finding in (
            ("TLS1", "LOW", "offered (deprecated)"),
            ("cert_keySize <hostCert#1>", "INFO", "RSA 2048 bits"),
            ("cert_keySize <hostCert#2>", "INFO", "EC 256 bits"),
            ("cert_revocation <hostCert#1>", "HIGH", "neither CRL nor OCSP URI provided"),
            ("cert_revocation <hostCert#2>", "HIGH", "neither CRL nor OCSP URI provided"),
        )
    ]
    found = TLSGoblin()._findings(landing_ctx(), items)
    assert sorted(f.title for f in found) == [
        "No certificate revocation information",
        "TLS 1.0 offered",
    ]
    old = next(f for f in found if f.title == "TLS 1.0 offered")
    assert old.observed == "testssl LOW: offered (deprecated) (on all 2 IPs)"
    revocation = next(f for f in found if f != old)
    assert revocation.observed.endswith("(on all 2 IPs, certificate 1 and certificate 2)")
    table = TLSGoblin()._table(items)
    assert "IP" not in table.columns and "same on every IP" in table.caption
    assert [r[1] for r in table.rows] == [
        "TLS 1.0",
        "Key size (certificate 1)",
        "Key size (certificate 2)",
        "Revocation (CRL or OCSP)",
    ]
    rc4 = tls_module.Item(id="RC4", ip="a/192.0.2.2", severity="HIGH", finding="VULNERABLE")
    table = TLSGoblin()._table([*items, rc4])
    assert {r[2]: r[1] for r in table.rows}["RC4"] == "192.0.2.2"
    assert {r[2]: r[1] for r in table.rows}["TLS 1.0"] == "all"


def test_tls_forward_secrecy_is_info_unless_testssl_rates_a_detail_badly():
    items = tls_items(
        ("FS", "MEDIUM", "No ciphers supporting Forward Secrecy offered"),
        ("FS_KEMs", "MEDIUM", "No KEMs offered"),
        ("FS_TLS12_sig_algs", "LOW", "RSA+SHA1"),
        ("DH_groups", "HIGH", "768 bits"),
    )
    levels = {t: f.status for t, f in tls_found(items).items()}
    assert levels["Forward secrecy"] == Status.INFO
    assert levels["Forward secrecy: Post-quantum key exchange"] == Status.INFO
    assert levels["Forward secrecy: TLS 1.2 signature algorithms"] == Status.INFO
    assert levels["Forward secrecy: DH groups"] == Status.HIGH


def test_tls_attacks_join_the_cipher_or_protocol_they_need():
    found = tls_found(
        tls_items(
            ("SSLv3", "CRITICAL", "offered"),
            ("cipherlist_3DES_IDEA", "MEDIUM", "offered"),
            ("SWEET32", "LOW", "uses 64 bit block ciphers"),
            ("RC4", "HIGH", "VULNERABLE, Detected ciphers: RC4-SHA"),
            ("POODLE_SSL", "HIGH", "VULNERABLE, uses SSLv3+CBC"),
            ("BEAST_CBC_TLS1", "MEDIUM", "AES128-SHA"),
            ("BEAST", "LOW", "VULNERABLE -- but also supports higher protocols"),
        )
    )
    assert set(found) == {"SSLv3 offered", "Weaker ciphers offered"}
    assert found["SSLv3 offered"].status == Status.HIGH
    assert "POODLE (SSLv3), testssl HIGH: VULNERABLE" in found["SSLv3 offered"].observed
    ciphers = found["Weaker ciphers offered"]
    assert ciphers.status == Status.MEDIUM
    assert all(name in ciphers.observed for name in ("SWEET32", "RC4", "BEAST"))
    assert "CBC ciphers on TLS 1.0: AES128-SHA" in ciphers.observed
    # On its own, nothing is lost.
    alone = tls_found(tls_items(("SWEET32", "LOW", "uses 64 bit block ciphers")))
    assert set(alone) == {"Vulnerabilities: SWEET32"}


def test_tls_unknown_rated_result_is_never_lost():
    items = tls_items(("brand_new_check", "HIGH", "broken"), ("another_new_one", "INFO", "fine"))
    assert tls_rows(items) == {"brand_new_check": "Other"}
    (finding,) = TLSGoblin()._findings(landing_ctx(), items)
    assert finding.title == "Other: brand_new_check" and finding.status == Status.HIGH
    assert finding.reproduce == [f"testssl {TARGET}"]
    assert "1 high" in summary(items)


def test_tls_repeats_and_other_goblins_checks_are_left_out():
    items = tls_items(
        ("HSTS_time", "MEDIUM", "x"),
        ("HSTS_multiple", "MEDIUM", "x"),
        ("HPKP_SPKIs", "HIGH", "x"),
        ("cert_caIssuers", "CRITICAL", "x"),
        ("overall_grade", "CRITICAL", "T"),
        ("security_headers", "MEDIUM", "--"),
    )
    assert tls_rows(items) == {} and TLSGoblin()._findings(landing_ctx(), items) == []


def test_tls_header_checks_are_left_to_the_goblin_that_raised_them():
    from probegoblin.core.models import ModuleResult

    items = tls_items(("ipv4_in_header", "MEDIUM", "X-Backend: 10.1.2.3"))
    ctx = landing_ctx()
    ctx.results["LeakGoblin"] = ModuleResult(
        module="LeakGoblin",
        findings=[
            Finding(
                module="LeakGoblin",
                title="Internal hostnames or private addresses",
                status=Status.INFO,
                affected_url=TARGET,
                why_it_matters="x",
            )
        ],
    )
    assert TLSGoblin()._findings(ctx, items) == [] and len(tls_rows(items)) == 1


def test_tls_ids_with_a_certificate_suffix():
    items = tls_items(
        ("cert_notAfter <hostCert#1>", "OK", "2027-01-01 00:00"),
        ("cert_expirationStatus <hostCert#1>", "OK", "300 >= 60 days"),
        ("cert_expirationStatus <hostCert#2>", "CRITICAL", "expired"),
        ("cert_keySize <hostCert#2>", "HIGH", "RSA 1024 bits"),
        ("cert_caIssuers <hostCert#2>", "CRITICAL", "x"),
    )
    rows = tls_rows(items)
    assert rows["Key size (certificate 2)"] == "Certificate"
    titles_ = {
        f.title: f for f in TLSGoblin()._findings(landing_ctx(), items) if f.status in SEVERITIES
    }
    assert set(titles_) == {"Certificate expiry", "Weak certificate key"}
    assert "(certificate 2)" in titles_["Weak certificate key"].observed
    assert "valid until 2027-01-01" in summary(items)


def test_testssl_json_is_kept_even_on_a_timeout(tmp_path, monkeypatch):
    folder = tmp_path / "raw"
    folder.mkdir()
    fixture = FIXTURES / "testssl" / "selfsigned.json"
    fake_tool(tmp_path, monkeypatch, tls_module, "testssl", f'cp "{fixture}" "$2"\n')
    settings = fast_settings()
    settings.testssl_json = folder
    run(TLSGoblin().run(landing_ctx(settings)))
    kept = folder / "app.example.com_443.json"
    assert kept.read_text() == fixture.read_text()
    fake_tool(tmp_path, monkeypatch, tls_module, "testssl", 'echo "[ {" > "$2"\nsleep 30\n')
    settings.tool_limits.testssl = 1
    result = run(TLSGoblin().run(landing_ctx(settings)))
    assert "timed out after 1 seconds, partial results kept in" in result.not_assessed_reason
    files = sorted(folder.iterdir())
    assert len(files) == 2 and kept.read_text() == fixture.read_text()  # never overwritten
