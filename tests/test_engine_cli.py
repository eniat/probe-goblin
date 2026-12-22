from __future__ import annotations

import asyncio
import os
import re
import signal
import sys
import time
import tomllib
from pathlib import Path

import pytest
import respx
from typer.testing import CliRunner

from probegoblin import __version__, cli
from probegoblin.core import preflight, registry
from probegoblin.core.config import Settings
from probegoblin.core.engine import Engine
from probegoblin.core.external import run_tool
from probegoblin.core.models import ModuleResult, Status
from probegoblin.core.preflight import plan_target, validate_target
from probegoblin.core.registry import Goblin
from probegoblin.output.terminal import Renderer
from tests.conftest import fast_settings, run

runner = CliRunner()
LOCAL = "http://127.0.0.1:8999/"


class SlowGoblin(Goblin):
    name = "SlowGoblin"
    flag = "slow"
    prefix = "SLW"

    async def run(self, ctx):
        await asyncio.sleep(30)
        return self.result()


class QuickGoblin(Goblin):
    name = "QuickGoblin"
    flag = "quick"
    prefix = "QCK"

    async def run(self, ctx):
        result = self.result()
        result.findings.append(
            self.finding(
                title="Quick",
                status=Status.OBSERVATION,
                affected_url=ctx.target,
                why_it_matters="x",
            )
        )
        return result


class MissingToolGoblin(Goblin):
    name = "MissingToolGoblin"
    flag = "missing"
    prefix = "MIS"

    def unavailable_reason(self):
        return "faketool not installed (sudo apt install faketool)"


def test_validate_target():
    assert validate_target("https://example.com") == ("https://example.com/", None)
    assert validate_target("example.com")[1].startswith("example.com: include the scheme")
    assert "only http and https" in validate_target("ftp://example.com/")[1]
    assert "credentials" in validate_target("https://user:pw@example.com/")[1]
    url, _ = validate_target("https://Example.com/Path?x=1")
    assert url == "https://example.com/Path?x=1"


def test_unresolvable_target_is_skipped(monkeypatch):
    async def fail(host, port):
        raise OSError("NXDOMAIN")

    monkeypatch.setattr(preflight, "resolve", fail)
    plan = run(plan_target("https://nope.example.invalid/"))
    assert plan.error == "nope.example.invalid does not resolve, target skipped"


def test_unresolvable_target_is_left_to_the_proxy(monkeypatch):
    async def fail(host, port):
        raise OSError("NXDOMAIN")

    monkeypatch.setattr(preflight, "resolve", fail)
    plan = run(plan_target("https://only-burp-knows.example/", proxied=True))
    assert plan.error is None
    assert plan.note == "only-burp-knows.example does not resolve here, leaving it to the proxy"


def test_pinned_ip_allows_unresolvable_host(monkeypatch):
    async def fail(host, port):
        raise OSError("NXDOMAIN")

    monkeypatch.setattr(preflight, "resolve", fail)
    plan = run(plan_target("https://lab.internal/", pinned_ip="10.0.0.5"))
    assert plan.error is None and plan.ips == ["10.0.0.5"]
    assert "does not resolve" in plan.note


def test_cdn_label():
    assert preflight.cdn_for("104.16.1.1", None) == "Cloudflare"
    assert preflight.cdn_for("192.0.2.1", "server-1.foo.akamaitechnologies.com") == "Akamai"
    assert preflight.cdn_for("192.0.2.1", None) is None


@respx.mock
def test_preflight_prompt_blocks_requests():
    route = respx.route().respond(200)
    result = runner.invoke(cli.app, ["scan", LOCAL], input="n\n")
    assert result.exit_code == 1
    assert "Proceed?" in result.output
    assert "Nothing was sent" in result.output
    assert not route.called


def test_ip_with_file_rejected(tmp_path):
    targets = tmp_path / "t.txt"
    targets.write_text("https://a.example/\n# comment\n\nhttps://b.example/\n")
    result = runner.invoke(cli.app, ["scan", "-f", str(targets), "--ip", "192.0.2.1"])
    assert result.exit_code == 2
    assert "--ip cannot be used with -f" in result.output


def test_targets_file_parsing(tmp_path):
    targets = tmp_path / "t.txt"
    targets.write_text("https://a.example/\n# comment\n\n  https://b.example/  \n")
    assert preflight.read_targets_file(targets) == ["https://a.example/", "https://b.example/"]


def test_unknown_module_flag():
    result = runner.invoke(cli.app, ["scan", LOCAL, "--nonsense", "--yes"])
    assert result.exit_code == 2
    assert "no such option: --nonsense" in result.output


def test_module_selection_and_skip():
    goblins = registry.discover()
    chosen, _ = cli.select_goblins(goblins, ["headers", "cookies"], None)
    assert [g.flag for g in chosen] == ["headers", "cookies"]
    chosen, skipped = cli.select_goblins(goblins, [], "tech,clickjack")
    assert "TechnologyGoblin" in skipped and all(
        g.flag not in ("tech", "clickjack") for g in chosen
    )


def test_registry_discovers_modules_in_order():
    names = [g.name for g in registry.discover()]
    assert names[:4] == ["TechnologyGoblin", "HeaderGoblin", "CookieGoblin", "ClickjackGoblin"]


def test_drop_in_module(tmp_path, monkeypatch):
    from probegoblin import modules

    (tmp_path / "zz_dropin.py").write_text(
        "from probegoblin.core.registry import Goblin\n"
        "class DropInGoblin(Goblin):\n"
        "    name = 'DropInGoblin'\n    flag = 'dropin'\n    prefix = 'DRP'\n    order = 5\n"
    )
    monkeypatch.setattr(modules, "__path__", [*modules.__path__, str(tmp_path)])
    names = [g.name for g in registry.discover()]
    assert names[0] == "DropInGoblin"
    sys.modules.pop("probegoblin.modules.zz_dropin", None)


@respx.mock
def test_engine_interrupt_keeps_partial_results():
    respx.route().respond(200, html="<title>x</title>")
    plan = run(plan_target(LOCAL))
    engine = Engine(fast_settings(), [QuickGoblin(), SlowGoblin(), QuickGoblin()])

    async def go():
        task = asyncio.ensure_future(engine.scan([plan]))
        while not any(r for r in [engine._current] if r) or engine.interrupted:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.3)
        engine.interrupt()
        return await task

    started = time.monotonic()
    [result] = run(go())
    assert time.monotonic() - started < 10
    assert result.interrupted
    assert result.modules[0].findings[0].title == "Quick"
    assert result.modules[1].not_assessed_reason == "interrupted"
    assert result.modules[2].not_assessed_reason == "interrupted"


@respx.mock
def test_ctrl_c_prints_partial_results(monkeypatch):
    respx.route().respond(200, html="<title>x</title>")

    class InterruptingGoblin(Goblin):
        name = "InterruptingGoblin"
        flag = "intr"
        prefix = "INT"

        async def run(self, ctx):
            os.kill(os.getpid(), signal.SIGINT)
            await asyncio.sleep(30)
            return self.result()

    monkeypatch.setattr(
        cli, "discover", lambda: [QuickGoblin(), InterruptingGoblin(), QuickGoblin()]
    )
    result = runner.invoke(cli.app, ["scan", LOCAL, "--yes", "--no-color", "--rate", "1000"])
    assert result.exit_code == 130
    assert "interrupted" in result.output
    assert "QuickGoblin" in result.output
    assert "Not assessed: interrupted" in result.output


@respx.mock
def test_missing_tool_reports_not_assessed():
    respx.route().respond(200, html="<title>x</title>")
    plan = run(plan_target(LOCAL))
    [result] = run(Engine(fast_settings(), [MissingToolGoblin()]).scan([plan]))
    assert "faketool not installed" in result.modules[0].not_assessed_reason


@respx.mock
def test_module_crash_is_contained():
    respx.route().respond(200, html="<title>x</title>")

    class BrokenGoblin(Goblin):
        name = "BrokenGoblin"
        flag = "broken"
        prefix = "BRK"

        async def run(self, ctx):
            raise ValueError("boom")

    plan = run(plan_target(LOCAL))
    [result] = run(Engine(fast_settings(), [BrokenGoblin(), QuickGoblin()]).scan([plan]))
    assert "ValueError: boom" in result.modules[0].not_assessed_reason
    assert result.modules[1].findings


def test_external_tool_time_limit_stops_hung_tool():
    started = time.monotonic()
    result = run(run_tool(["sleep", "30"], 0.5))
    assert result.timed_out
    assert time.monotonic() - started < 5


@respx.mock
def test_save_writes_plain_text_and_never_overwrites_with_yes(tmp_path, monkeypatch):
    respx.route().respond(200, html="<title>x</title>")
    monkeypatch.setattr(cli, "discover", lambda: [QuickGoblin()])
    out = tmp_path / "results.txt"
    out.write_text("old")
    result = runner.invoke(cli.app, ["scan", LOCAL, "--yes", "--rate", "1000", "--save", str(out)])
    assert result.exit_code == 0, result.output
    assert out.read_text() == "old"
    saved = [p for p in tmp_path.iterdir() if p.name.startswith("results-")]
    assert len(saved) == 1
    text = saved[0].read_text()
    assert "QuickGoblin" in text and "\x1b[" not in text


def test_supplied_secrets_are_masked(tmp_path):
    from rich.console import Console

    settings = Settings(cookie="session=SuperSecretValue123", headers={"X-Key": "hdr-secret-9"})
    console = Console(record=True, width=120)
    renderer = Renderer(console, secrets=settings.secret_values())
    result = ModuleResult(module="X")
    result.findings.append(
        QuickGoblin().finding(
            title="t",
            status=Status.LOW,
            affected_url="https://a/?k=SuperSecretValue123",
            observed="sent hdr-secret-9",
            why_it_matters="x",
        )
    )
    renderer._module(result)
    text = console.export_text()
    assert "SuperSecretValue123" not in text and "hdr-secret-9" not in text
    assert "<masked>" in text


def test_config_file_matches_defaults():
    path = Path(__file__).parent.parent / "config" / "probegoblin.toml"
    with path.open("rb") as handle:
        assert Settings.model_validate(tomllib.load(handle)) == Settings()


def test_version():
    result = runner.invoke(cli.app, ["--version"])
    assert result.output.strip() == f"ProbeGoblin {__version__}"


def test_doctor_version_parsing():
    assert cli.tool_version_text("whatweb", "WhatWeb version 0.5.5 ( https://x )") == "0.5.5"
    assert cli.tool_version_text("testssl", "    testssl       3.2rc3 from x") == "3.2rc3"
    wafw00f = "[+] The version of WAFW00F you have is \x1b[1;94mv2.4.2\x1b[0m"
    assert cli.tool_version_text("wafw00f", wafw00f) == "2.4.2"
    assert cli.tool_version_text("whatweb", "ruby: LoadError").startswith("unknown")


def test_sign_off_summarises_all_targets():
    from rich.console import Console

    from probegoblin.core.models import Finding, TargetResult

    console = Console(record=True, width=100)
    result = TargetResult(target="https://a/", host="a")
    module = ModuleResult(module="X")
    module.findings.append(
        Finding(module="X", title="t", status=Status.MEDIUM, affected_url="u", why_it_matters="w")
    )
    result.modules.append(module)
    Renderer(console).sign_off([result, TargetResult(target="x", host="x", skipped_reason="dns")])
    text = console.export_text()
    assert "1 target poked" in text and "1 medium" in text and "over to you" in text


@pytest.mark.parametrize(
    ("width", "expect_title", "title_rows"),
    [(150, True, 8), (110, True, 16), (70, False, 0)],
)
def test_banner_fits_the_terminal(width, expect_title, title_rows):
    import io

    from rich.console import Console

    from probegoblin.output import art

    buffer = io.StringIO()
    Renderer(Console(width=width, file=buffer)).banner()
    lines = [line.rstrip() for line in buffer.getvalue().splitlines()]
    assert max(len(line) for line in lines) <= width
    assert sum("888" in line for line in lines) >= title_rows if expect_title else True
    assert not any("8888888b." in line for line in lines) if not expect_title else True
    feet = art.GOBLIN[-1].strip()
    feet_line = next(line for line in lines if feet in line)
    if expect_title:
        assert "888" in feet_line  # feet sit on the title's bottom line
    assert any("Poking around where it matters" in line for line in lines)


def test_banner_on_a_tiny_terminal_is_just_the_tagline():
    import io

    from rich.console import Console

    buffer = io.StringIO()
    Renderer(Console(width=30, file=buffer)).banner()
    assert "⣿" not in buffer.getvalue() and "ProbeGoblin" in buffer.getvalue()


def test_grouped_table_shows_group_once_with_styles_and_masking():
    from rich.console import Console

    from probegoblin.core.models import Table

    console = Console(record=True, width=100, force_terminal=True, color_system="truecolor")
    table = Table(
        title="T",
        columns=["Group", "Check", "Result"],
        rows=[["Alpha", "one", "token-123"], ["Alpha", "two", "b"], ["Beta", "three", "c"]],
        styles=[["", "", "red1"], [], ["", "", ""]],
        caption="caption here",
        grouped=True,
    )
    Renderer(console, secrets=["token-123"])._table(table)
    text = console.export_text(clear=False)
    assert text.count("Alpha") == 1 and "Beta" in text
    assert "token-123" not in text and "<masked>" in text
    assert "caption here" in text
    assert text.count("├") == 1  # one line between the two groups
    assert "38;5;196m<masked>" in console.export_text(styles=True)  # red1


@respx.mock
def test_json_and_html_exports(tmp_path, monkeypatch):
    import json

    respx.route().respond(200, html="<title>x</title>")
    monkeypatch.setattr(cli, "discover", lambda: [QuickGoblin()])
    out_json, out_html = tmp_path / "r.json", tmp_path / "r.html"
    result = runner.invoke(
        cli.app,
        ["scan", LOCAL, "--yes", "--rate", "1000", "--cookie", "s=TopSecretCookie1"]
        + ["--json", str(out_json), "--html", str(out_html)],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(out_json.read_text())
    assert data["tool"] == "ProbeGoblin" and data["schema"] == 1
    [target] = data["targets"]
    assert target["target"] == LOCAL and target["counts"] == {"observation": 1}
    finding = target["modules"][0]["findings"][0]
    assert finding["title"] == "Quick" and finding["status"] == "observation"
    assert finding["finding_id"] == "QCK-001"
    page = out_html.read_text()
    assert page.startswith("<!DOCTYPE html>") and "QCK-001" in page and "Quick" in page
    assert 'data-status="observation"' in page
    head = page.split("<body>")[0]
    assert "<script src" not in page and "<link" not in head and "@import" not in head
    assert "TopSecretCookie1" not in out_json.read_text() + page


def test_export_masks_and_keeps_table_colours():
    from probegoblin.core.models import Table, TargetResult
    from probegoblin.output import export

    module = ModuleResult(
        module="TLSGoblin",
        tables=[
            Table(
                title="TLS",
                columns=["Group", "Check"],
                rows=[["Certificate", "secret-1234"], ["", "x"]],
                styles=[["bold red", ""], ["", "green"]],
                grouped=True,
            )
        ],
    )
    result = TargetResult(target="https://a/", host="a", modules=[module])
    page = export.to_html([result], Settings(), lambda v: (v or "").replace("secret-1234", "<m>"))
    assert "secret-1234" not in page and "&lt;m&gt;" in page
    assert '<td style="color:#ff6b6b;font-weight:700">Certificate</td>' in page
    assert '<tr class="group">' not in page  # one group, no divider
    assert export.css_for("bold white on dark_red") == (
        "color:#ffffff;background:#870000;font-weight:700"
    )


@respx.mock
def test_engine_reports_progress_steps():
    respx.route().respond(200, html="<title>x</title>")
    plans = [run(plan_target(LOCAL)), run(plan_target(LOCAL))]
    steps = []
    run(Engine(fast_settings(), [QuickGoblin()], progress=steps.append).scan(plans))
    labels = [(s.target, s.label, s.done, s.total) for s in steps]
    assert labels[:3] == [
        (0, "building page store", 0, 2),
        (0, "QuickGoblin", 1, 2),
        (0, "done", 2, 2),
    ]
    assert labels[-1] == (1, "done", 2, 2) and all(s.targets == 2 for s in steps)


def test_login_option_paths_and_urls():
    settings = Settings(
        login=["/portal/signin", "https://a.example.com/sso", "https://b.example.com/x"]
    )
    assert settings.login_urls("https://a.example.com/app/") == [
        "https://a.example.com/portal/signin",
        "https://a.example.com/sso",
    ]
    bad = runner.invoke(cli.app, ["scan", LOCAL, "--login", "portal", "--yes"])
    assert bad.exit_code == 2 and "--login must be a path" in bad.output


def test_proxy_option_checks():
    both = runner.invoke(cli.app, ["scan", LOCAL, "--proxy", "127.0.0.1:8080", "--ip", "127.0.0.1"])
    assert both.exit_code == 2 and "cannot be used with --ip" in both.output
    assert cli.check_proxy("127.0.0.1:8080") == "http://127.0.0.1:8080"
    bad = runner.invoke(cli.app, ["scan", LOCAL, "--proxy", "http://127.0.0.1", "--yes"])
    assert bad.exit_code == 2 and "--proxy must look like" in bad.output
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        free = sock.getsockname()[1]
    assert "nothing is listening" in cli.proxy_problem(f"http://127.0.0.1:{free}")


def fake_machine(monkeypatch, tmp_path, version="Linux version 6.8", vendor="", product=""):
    (tmp_path / "version").write_text(version)
    (tmp_path / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\n"
        "eth0\t00000000\t0170A8C0\t0003\n"  # 192.168.112.1, little-endian
        "eth0\t0070A8C0\t00000000\t0001\n"
    )
    dmi = tmp_path / "dmi"
    dmi.mkdir(exist_ok=True)
    (dmi / "sys_vendor").write_text(vendor)
    (dmi / "product_name").write_text(product)
    monkeypatch.setattr(cli, "PROC_VERSION", tmp_path / "version")
    monkeypatch.setattr(cli, "PROC_ROUTE", tmp_path / "route")
    monkeypatch.setattr(cli, "DMI", dmi)


def test_loopback_proxy_hint_in_wsl2(monkeypatch, tmp_path):
    fake_machine(monkeypatch, tmp_path, version="Linux version 5.15.167.4-microsoft-standard-WSL2")
    hint = cli.loopback_hint("127.0.0.1", 8080)
    assert "This is WSL2" in hint and "networkingMode=mirrored" in hint
    assert hint.endswith("--proxy http://192.168.112.1:8080")
    assert cli.loopback_hint("192.168.112.1", 8080) is None  # only for loopback addresses
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        free = sock.getsockname()[1]
    problem = cli.proxy_problem(f"http://127.0.0.1:{free}")
    assert problem.startswith("nothing is listening there") and "This is WSL2" in problem


def test_loopback_proxy_hint_in_vms(monkeypatch, tmp_path):
    fake_machine(monkeypatch, tmp_path, vendor="innotek GmbH", product="VirtualBox")
    assert "--proxy http://10.0.2.2:8080" in cli.loopback_hint("127.0.0.1", 8080)
    fake_machine(monkeypatch, tmp_path, vendor="VMware, Inc.", product="VMware Virtual Platform")
    assert "VMnet8" in cli.loopback_hint("localhost", 8080)
    fake_machine(monkeypatch, tmp_path, vendor="Microsoft Corporation", product="Virtual Machine")
    assert "Default Switch" in cli.loopback_hint("127.0.0.1", 8080)
    fake_machine(monkeypatch, tmp_path, version="Linux version 4.4.0-19041-Microsoft")
    assert cli.loopback_hint("127.0.0.1", 8080) is None  # WSL1 shares the Windows network
    fake_machine(monkeypatch, tmp_path)
    assert cli.loopback_hint("127.0.0.1", 8080) is None


def test_https_proxy_that_speaks_plain_http_is_caught_at_pre_flight():
    import socket
    import threading

    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def answer():  # a plain HTTP listener, as Burp's is
        conn, _ = server.accept()
        conn.recv(1024)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        conn.close()

    threading.Thread(target=answer, daemon=True).start()
    problem = cli.proxy_problem(f"https://127.0.0.1:{port}")
    server.close()
    assert "does not speak TLS" in problem
    assert f"use --proxy http://127.0.0.1:{port}" in problem


def test_request_failure_names_the_error_and_the_proxy():
    import httpx

    from probegoblin.core.http_client import SafeClient, Scope

    client = SafeClient(fast_settings(proxy="http://127.0.0.1:8080"), Scope.from_url(LOCAL))
    text = client._failure(httpx.ConnectError("[SSL: WRONG_VERSION_NUMBER] wrong version"))
    assert text == (
        "request failed: ConnectError ([SSL: WRONG_VERSION_NUMBER] wrong version) "
        "through proxy http://127.0.0.1:8080"
    )
    run(client.aclose())


def test_proxy_is_used_for_python_requests():
    from probegoblin.core.http_client import SafeClient, Scope

    settings = fast_settings(proxy="http://127.0.0.1:8080")
    client = SafeClient(settings, Scope.from_url(LOCAL))
    transport = client._client._transport
    assert type(transport).__name__ == "AsyncHTTPTransport"
    assert transport._pool._proxy_url.port == 8080
    run(client.aclose())


def test_shipped_config_follows_the_installed_version_for_the_user_agent():
    from pathlib import Path

    from probegoblin import __version__
    from probegoblin.core.config import load_settings

    shipped = Path(__file__).parent.parent / "config" / "probegoblin.toml"
    assert load_settings(shipped).user_agent == f"ProbeGoblin/{__version__}"


# 0.1.4 options


def scan(*args):
    return runner.invoke(cli.app, ["scan", "http://127.0.0.1:1/", "--no-color", *args], input="n\n")


def test_urls_and_endpoints_show_in_pre_flight(tmp_path):
    listed = tmp_path / "urls.txt"
    listed.write_text(
        "http://127.0.0.1:1/a\nhttp://127.0.0.1:1/a\nhttp://127.0.0.1:1/x.png\nhttps://b.example/\n"
    )
    plain = re.search(r"up to (\d+) Python requests", scan().output)
    result = scan("--urls", str(listed), "--endpoints")
    text = " ".join(result.output.replace("│", " ").split())
    assert "1 of 4 URLs requested" in text and "1 other host, port or scheme" in text
    assert "Some applications change data on a GET" in text
    both = re.search(r"up to (\d+) Python requests", result.output)
    assert plain and both and int(both.group(1)) - int(plain.group(1)) == 1 + 20
    assert "Nothing was sent" in result.output


def test_options_that_need_a_module_or_a_file(tmp_path):
    assert "--endpoints needs LeakGoblin" in scan("--endpoints", "--headers").output
    assert "--testssl-json needs TLSGoblin" in scan("--testssl-json", "x", "--headers").output
    assert "--urls file not found" in scan("--urls", str(tmp_path / "none.txt")).output
    (tmp_path / "file").write_text("x")
    said = scan("--testssl-json", str(tmp_path / "file")).output
    assert "--testssl-json: cannot use" in " ".join(said.split())


def test_pre_flight_says_when_the_estimate_is_over_the_cap():
    text = " ".join(scan("--max-requests", "50").output.replace("│", " ").split())
    assert "up to 50 Python requests per target (cap 50)" in text
    assert re.search(r"The selected checks can need \d+\.", text)


def test_old_fingerprint_data_is_mentioned_once(monkeypatch, tmp_path):
    from datetime import date

    for name in ("a", "b"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "RETRIEVED").write_text("2026-01-01 from somewhere\n")
    monkeypatch.setattr(
        cli, "data_folders", lambda: [("RetireJS", tmp_path / "a"), ("webapp", tmp_path / "b")]
    )
    assert cli.old_data(date(2026, 1, 31)) is None  # 30 days
    said = cli.old_data(date(2026, 2, 1))
    assert said == "RetireJS is 31 days old, webapp is 31 days old. Run probegoblin update."
    text = " ".join(scan().output.replace("│", " ").split())
    assert text.count("Run probegoblin update") == 1
