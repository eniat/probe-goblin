"""probegoblin command line."""

from __future__ import annotations

import asyncio
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import date, datetime
from pathlib import Path

import httpx
import typer
from rich.console import Console
from rich.progress import BarColumn, Progress, ProgressColumn, SpinnerColumn, TextColumn
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from probegoblin import TAGLINE, __version__
from probegoblin.core import browser
from probegoblin.core.config import Settings, load_settings
from probegoblin.core.discovery import estimate_requests
from probegoblin.core.engine import Engine, Step
from probegoblin.core.external import INSTALL_HINTS, find_tool, tool_version
from probegoblin.core.preflight import plan_target, read_targets_file, validate_ip
from probegoblin.core.registry import Goblin, discover
from probegoblin.core.update import OWN_FILES
from probegoblin.core.urllist import pick_urls
from probegoblin.output import export
from probegoblin.output.terminal import Renderer

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
    help=f"ProbeGoblin {__version__}: {TAGLINE.lower()}.",
)
err = Console(stderr=True)


def _module_epilog() -> str:
    try:
        goblins = discover()
    except Exception:  # help text must render even if a module is broken
        return ""
    flags = "  ".join(f"--{g.flag}" for g in goblins)
    return f"Module flags (run only these): {flags}"


def _version(value: bool) -> None:
    if value:
        typer.echo(f"ProbeGoblin {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    version: bool = typer.Option(
        False, "--version", callback=_version, is_eager=True, help="Show the version and exit."
    ),
) -> None:
    """ProbeGoblin: safe first-pass checks for authorised web application tests."""


def fail(message: str, code: int = 2) -> None:
    err.print(f"[bold red]Error:[/] {message}")
    raise typer.Exit(code)


def parse_header(value: str) -> tuple[str, str]:
    if ":" not in value:
        fail(f"--header must look like 'Name: value', got {value!r}")
    name, _, rest = value.partition(":")
    if not name.strip():
        fail(f"--header has no name: {value!r}")
    return name.strip(), rest.strip()


def select_goblins(
    goblins: list[Goblin], flags: list[str], skip: str | None
) -> tuple[list[Goblin], list[str]]:
    by_flag = {g.flag: g for g in goblins}
    unknown = [f for f in flags if f not in by_flag]
    if unknown:
        known = ", ".join(f"--{f}" for f in by_flag)
        fail(f"no such option: {', '.join('--' + u for u in unknown)}. Module flags: {known}")
    chosen = [g for g in goblins if g.flag in flags] if flags else list(goblins)
    skipped: list[str] = []
    if skip:
        names = {s.strip().lower() for s in skip.split(",") if s.strip()}
        lookup = {g.flag: g for g in goblins} | {g.name.lower(): g for g in goblins}
        lookup |= {g.name.lower().removesuffix("goblin"): g for g in goblins}
        bad = [n for n in names if n not in lookup]
        if bad:
            fail(f"--skip: unknown module {', '.join(bad)}")
        drop = {lookup[n].name for n in names}
        skipped = [g.name for g in chosen if g.name in drop]
        chosen = [g for g in chosen if g.name not in drop]
    return chosen, skipped


def timestamped(path: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return path.with_name(f"{path.stem}-{stamp}{path.suffix}")


def choose_save_path(path: Path, assume_yes: bool) -> Path:
    if not path.exists():
        return path
    if not assume_yes and Confirm.ask(f"{path} exists. Overwrite?", default=False, console=err):
        return path
    new = timestamped(path)
    err.print(f"Results will be saved to {new}")
    return new


@app.command(
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
    epilog=_module_epilog(),
)
def scan(
    ctx: typer.Context,
    targets: list[str] = typer.Argument(None, help="Target URL, for example https://example.com"),
    file: Path | None = typer.Option(None, "-f", "--file", help="File with one URL per line."),
    skip: str | None = typer.Option(None, "--skip", help="Modules to skip, e.g. waf,tls"),
    ip: str | None = typer.Option(None, "--ip", help="Connect to this IP, keep the hostname."),
    cookie: str | None = typer.Option(None, "--cookie", help="Cookie header to send."),
    header: list[str] = typer.Option(None, "--header", help="Extra header 'Name: value'."),
    rate: float | None = typer.Option(None, "--rate", help="Requests per second."),
    concurrency: int | None = typer.Option(None, "--concurrency", help="Parallel requests."),
    max_requests: int | None = typer.Option(None, "--max-requests", help="Request cap."),
    save: Path | None = typer.Option(None, "--save", help="Also write the output as text."),
    json_out: Path | None = typer.Option(None, "--json", help="Also write findings as JSON."),
    html_out: Path | None = typer.Option(None, "--html", help="Also write an HTML report."),
    login: list[str] = typer.Option(
        None, "--login", help="Login page path or URL, if not a usual one. Repeatable."
    ),
    urls: Path | None = typer.Option(
        None, "--urls", help="File of URLs to check too, e.g. Burp's Copy URLs in this host."
    ),
    endpoints: bool = typer.Option(
        False,
        "--endpoints",
        help="Request endpoints found in JavaScript, without the session. GET only.",
    ),
    testssl_json: Path | None = typer.Option(
        None, "--testssl-json", help="Keep testssl's raw JSON in this folder."
    ),
    proxy: str | None = typer.Option(
        None, "--proxy", help="Send traffic through this proxy, e.g. http://127.0.0.1:8080"
    ),
    request_log: Path | None = typer.Option(None, "--request-log", help="Log each request."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip prompts."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="List passed checks too."),
    no_color: bool = typer.Option(False, "--no-color", help="Plain output."),
    config: Path | None = typer.Option(None, "--config", help="Config file to use."),
) -> None:
    """Scan one or more targets."""
    raw_targets: list[str] = []
    flags: list[str] = []
    for arg in [*(targets or []), *ctx.args]:
        if arg.startswith("--"):
            flags.append(arg[2:])
        elif arg.startswith("-"):
            fail(f"no such option: {arg}")
        else:
            raw_targets.append(arg)
    if file is not None:
        if ip:
            fail("--ip cannot be used with -f, pin one target at a time")
        if not file.is_file():
            fail(f"targets file not found: {file}")
        raw_targets.extend(read_targets_file(file))
    if not raw_targets:
        fail("give a target URL or -f targets.txt")
    if ip and len(raw_targets) > 1:
        fail("--ip can only be used with a single target")

    try:
        settings = load_settings(config)
    except (FileNotFoundError, ValueError) as exc:
        fail(str(exc))
    apply_options(settings, ip, cookie, header, rate, concurrency, max_requests, yes, verbose)
    settings.login = [check_login(value) for value in login or []]
    settings.endpoints = endpoints
    if urls is not None:
        if not urls.is_file():
            fail(f"--urls file not found: {urls}")
        settings.url_list = read_targets_file(urls)
        if not settings.url_list:
            fail(f"--urls file has no URLs: {urls}")
    if proxy:
        if ip:
            fail(
                "--proxy cannot be used with --ip: the proxy resolves the hostname itself. "
                "Set a hostname resolution override in the proxy (Burp: Settings > Network > "
                "Connections > Hostname resolution overrides) instead."
            )
        settings.proxy = check_proxy(proxy)

    goblins, user_skipped = select_goblins(discover(), flags, skip)
    selected = {g.flag for g in goblins}
    if endpoints and "leaks" not in selected:
        fail("--endpoints needs LeakGoblin: add --leaks, or take it out of --skip")
    if testssl_json is not None:
        if "tls" not in selected:
            fail("--testssl-json needs TLSGoblin: add --tls, or take it out of --skip")
        settings.testssl_json = check_folder(testssl_json)
    console = Console(record=True, no_color=no_color, highlight=False)
    renderer = Renderer(console, verbose=verbose, secrets=settings.secret_values())
    save_path = choose_save_path(save, yes) if save else None
    json_path = choose_save_path(json_out, yes) if json_out else None
    html_path = choose_save_path(html_out, yes) if html_out else None

    renderer.banner()
    plans = asyncio.run(_plan(raw_targets, settings.pinned_ip, bool(settings.proxy)))
    unavailable = [(g, r) for g in goblins if (r := g.unavailable_reason())]
    run = [g for g in goblins if not g.unavailable_reason()]
    listed = {p.url: pick_urls(settings, p.url) for p in plans if settings.url_list and p.url}
    most = max((len(pick.pages) for pick in listed.values()), default=0)
    estimate = estimate_requests(settings, most) + sum(g.estimate_requests(settings) for g in run)
    loads, browser_note = 0, None
    if any(g.uses_browser for g in run):
        browser_note = browser.unavailable_reason()
        if browser_note is None:
            frames = browser.MAX_AUTH_PAGES + 1 if any(g.flag == "clickjack" for g in run) else 0
            loads = min(settings.browser_page_limit, browser.MAX_AUTH_PAGES + 1 + frames)
            if any(g.flag == "javascript" for g in run):
                # JSGoblin's second look at runtime detections, in a fresh browser.
                loads += min(settings.browser_page_limit, browser.MAX_AUTH_PAGES + 1)
            browser_note = "up to"
    else:
        browser_note = "no selected module uses the browser"
    renderer.preflight(
        plans,
        run,
        unavailable + [(g, "skipped with --skip") for g in discover() if g.name in user_skipped],
        estimate,
        settings.max_requests,
        loads,
        browser_note,
        extras=run_extras(settings)
        + [("URL list", f"{url}: {pick.summary()}") for url, pick in listed.items()]
        + ([("Data", note)] if (note := old_data()) else []),
    )
    if settings.proxy:
        problem = proxy_problem(settings.proxy)
        if problem:
            fail(f"--proxy {settings.proxy}: {problem}")
    if all(p.error for p in plans):
        fail("no target can be scanned", code=1)
    if not yes and not Confirm.ask("Proceed?", default=False, console=console):
        console.print("Aborted. Nothing was sent.")
        raise typer.Exit(1)

    log = request_log.open("a", encoding="utf-8") if request_log else None
    try:
        results, interrupted = run_engine(settings, goblins, plans, log, renderer)
    finally:
        if log:
            log.close()
    renderer.report(results)
    renderer.sign_off(results)
    if save_path:
        save_path.write_text(console.export_text(clear=False), encoding="utf-8")
        err.print(f"Saved to {save_path}")
    if json_path:
        json_path.write_text(export.to_json(results, settings, renderer.mask), encoding="utf-8")
        err.print(f"JSON saved to {json_path}")
    if html_path:
        html_path.write_text(export.to_html(results, settings, renderer.mask), encoding="utf-8")
        err.print(f"HTML report saved to {html_path}")
    if interrupted:
        raise typer.Exit(130)


def apply_options(
    settings: Settings,
    ip: str | None,
    cookie: str | None,
    header: list[str] | None,
    rate: float | None,
    concurrency: int | None,
    max_requests: int | None,
    yes: bool,
    verbose: bool,
) -> None:
    if ip:
        try:
            settings.pinned_ip = validate_ip(ip)
        except ValueError:
            fail(f"--ip is not an IP address: {ip}")
    if rate is not None:
        if rate <= 0:
            fail("--rate must be above 0")
        settings.rate = rate
    if concurrency is not None:
        if concurrency < 1:
            fail("--concurrency must be at least 1")
        settings.concurrency = concurrency
    if max_requests is not None:
        if max_requests < 1:
            fail("--max-requests must be at least 1")
        settings.max_requests = max_requests
    settings.cookie = cookie
    settings.headers = dict(parse_header(h) for h in header or [])
    settings.assume_yes = yes
    settings.verbose = verbose


def check_login(value: str) -> str:
    value = value.strip()
    if value.startswith("/"):
        return value
    if re.match(r"^https?://[^/\s]+", value, re.I):
        return value
    fail(f"--login must be a path starting with / or a full http(s) URL, got {value!r}")
    return value


def check_folder(folder: Path) -> Path:
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        fail(f"--testssl-json: cannot use {folder} as a folder ({exc.strerror or exc})")
    return folder


def check_proxy(value: str) -> str:
    value = value.strip()
    if "://" not in value:
        value = "http://" + value
    match = re.match(r"^(https?)://([^/:\s]+|\[[0-9a-fA-F:]+\]):(\d{1,5})/?$", value)
    if not match:
        fail(f"--proxy must look like http://127.0.0.1:8080, got {value!r}")
    return value.rstrip("/")


def proxy_problem(proxy: str) -> str | None:
    """None when something accepts connections on the proxy's port. Nothing is sent to the
    target here, so Aborted. Nothing was sent. stays true."""
    import socket
    import ssl

    url = httpx.URL(proxy)
    port = url.port or (443 if url.scheme == "https" else 80)
    try:
        sock = socket.create_connection((url.host, port), timeout=3)
    except OSError as exc:
        problem = f"nothing is listening there ({exc.strerror or exc})"
        hint = loopback_hint(url.host, port)
        return f"{problem}\n{hint}" if hint else problem
    with sock:
        if url.scheme != "https":
            return None
        # https:// means TLS to the proxy itself. Burp's listener is plain HTTP, even for
        # HTTPS targets, so this is the usual mistake. A handshake sends nothing to the target.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with context.wrap_socket(sock, server_hostname=url.host):
                return None
        except (OSError, ssl.SSLError):
            return (
                "the proxy does not speak TLS. Burp and most proxies listen on plain HTTP, "
                f"also for HTTPS targets: use --proxy http://{url.host}:{port}"
            )


# Where to look when a loopback proxy is not there: Burp is often on the Windows side.
PROC_VERSION = Path("/proc/version")
PROC_ROUTE = Path("/proc/net/route")
DMI = Path("/sys/class/dmi/id")


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return ""


def default_gateway() -> str | None:
    """The default route's gateway, from /proc/net/route (in WSL2, the Windows host)."""
    import socket
    import struct

    for line in _read(PROC_ROUTE).splitlines()[1:]:
        fields = line.split()
        if len(fields) > 2 and fields[1] == "00000000":
            try:
                return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
            except (ValueError, struct.error):
                return None
    return None


def platform_kind() -> str:
    """wsl2, virtualbox, vmware, hyperv, or "" when none of those."""
    version = _read(PROC_VERSION).lower()
    if "microsoft" in version:
        # WSL1 shares the Windows network, so 127.0.0.1 already reaches Burp there.
        return "wsl2" if ("wsl2" in version or "microsoft-standard" in version) else ""
    product = f"{_read(DMI / 'sys_vendor')} {_read(DMI / 'product_name')}".lower()
    if "virtualbox" in product or "innotek" in product:
        return "virtualbox"
    if "vmware" in product:
        return "vmware"
    if "microsoft" in product and "virtual machine" in product:
        return "hyperv"
    return ""


def loopback_hint(host: str, port: int) -> str | None:
    """Why 127.0.0.1 may not be Burp, when ProbeGoblin runs in WSL2 or a VM."""
    if host not in ("localhost", "::1") and not host.startswith("127."):
        return None
    kind = platform_kind()
    if kind == "wsl2":
        gateway = default_gateway() or "<Windows host IP>"
        return (
            "This is WSL2, where 127.0.0.1 is WSL's own loopback, not Windows where Burp "
            "listens. Either set networkingMode=mirrored under [wsl2] in "
            "%UserProfile%\\.wslconfig and run wsl --shutdown, or bind Burp's listener to "
            f"All interfaces, allow inbound TCP {port} in the Windows firewall and use "
            f"--proxy http://{gateway}:{port}"
        )
    if kind == "virtualbox":
        return (
            "This looks like a VirtualBox VM. If Burp runs on the host and the VM uses NAT, "
            f"use --proxy http://10.0.2.2:{port} (VirtualBox maps it to the host's 127.0.0.1)."
        )
    if kind in ("vmware", "hyperv"):
        name, adapter = (
            ("VMware", "the VMnet8 adapter (NAT)")
            if kind == "vmware"
            else ("Hyper-V", "vEthernet (Default Switch)")
        )
        return (
            f"This looks like a {name} VM. If Burp runs on the host, bind its listener to "
            f"All interfaces, allow inbound TCP {port} in the host firewall, and use the "
            f"host's IP on {adapter} (ipconfig on Windows): --proxy http://<that IP>:{port}"
        )
    return None


def run_extras(settings: Settings) -> list[tuple[str, str]]:
    extras = []
    if settings.login:
        extras.append(("Login pages", ", ".join(settings.login)))
    if settings.endpoints:
        extras.append(
            (
                "Endpoints",
                f"up to {settings.max_endpoints} found in JavaScript and HTML get one GET each, "
                "without the session. Some applications change data on a GET.",
            )
        )
    if settings.testssl_json:
        extras.append(("testssl JSON", f"kept in {settings.testssl_json}"))
    if settings.proxy:
        extras.append(
            (
                "Proxy",
                f"{settings.proxy} for Python requests, the browser, wafw00f and whatweb "
                "(not testssl or lookups). Turn interception off.",
            )
        )
    return extras


def old_data(today: date | None = None) -> str | None:
    """A line for pre-flight when the fingerprint data is old enough to miss new rules."""
    today = today or date.today()
    ages = []
    for label, base in data_folders():
        stamp = base / "RETRIEVED"
        try:
            when = date.fromisoformat(stamp.read_text("utf-8").split()[0])
        except (OSError, ValueError, IndexError):
            continue
        if (today - when).days > MAX_DATA_AGE:
            ages.append(f"{label} is {(today - when).days} days old")
    return f"{', '.join(ages)}. Run probegoblin update." if ages else None


async def _plan(raw_targets: list[str], pinned_ip: str | None, proxied: bool = False):
    return list(await asyncio.gather(*(plan_target(t, pinned_ip, proxied) for t in raw_targets)))


class StepTime(ProgressColumn):
    """Time spent on the current step, so a long testssl run still shows it is alive."""

    def render(self, task) -> Text:
        since = task.fields.get("since")
        if since is None:
            return Text("")
        seconds = int(time.monotonic() - since)
        return Text(f"{seconds // 60}:{seconds % 60:02d}", style="grey62")


class ScanProgress:
    """Two bars: all targets, and the target being scanned. Between steps the bars creep
    towards the end of the current step, so they keep moving during long modules."""

    CREEP = 0.04  # share of the remaining step covered per tick
    TICK = 0.1

    def __init__(self, console: Console) -> None:
        self.bars = Progress(
            SpinnerColumn("dots12", style="green3", finished_text=" "),
            TextColumn("{task.description}", markup=True),
            BarColumn(
                bar_width=36,
                style="grey23",
                complete_style="green3",
                finished_style="green4",
            ),
            TextColumn("[bold green3]{task.percentage:>3.0f}%"),
            StepTime(),
            console=console,
            transient=True,
        )
        self.overall = self.bars.add_task("[bold]Sharpening claws[/]", total=1000)
        self.current = self.bars.add_task("", total=1000, visible=False)
        self.step: Step | None = None
        self.position = 0.0  # 0..1 within the current target
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._creep, daemon=True)

    def __enter__(self) -> ScanProgress:
        self.bars.start()
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join(timeout=1)
        self.bars.stop()

    def stop(self) -> None:
        self.bars.stop()

    def start(self) -> None:
        self.bars.start()

    def message(self, text: str) -> None:
        self.bars.update(self.overall, description=text)

    def update(self, step: Step) -> None:
        first = self.step is None or step.target != self.step.target
        self.step = step
        self.position = step.done / step.total
        label = "done" if step.label == "done" else step.label
        self.bars.update(
            self.current,
            visible=True,
            description=f"[green3]{step.host}[/] [grey62]>[/] [bold]{label}[/]",
            since=time.monotonic(),
        )
        if first:
            self.bars.reset(self.current, total=1000, visible=True, since=time.monotonic())
        self.bars.update(
            self.overall,
            description=f"[bold]Target {step.target + 1} of {step.targets}[/]",
        )
        self._draw()

    def _draw(self) -> None:
        step = self.step
        if step is None:
            return
        self.bars.update(self.current, completed=self.position * 1000)
        overall = (step.target + self.position) / step.targets
        self.bars.update(self.overall, completed=overall * 1000)

    def _creep(self) -> None:
        while not self._stop.wait(self.TICK):
            step = self.step
            if step is None or step.done >= step.total:
                continue
            end = (step.done + 0.95) / step.total
            if self.position < end:
                self.position += (end - self.position) * self.CREEP
                self._draw()


def run_engine(settings, goblins, plans, log, renderer=None):
    bars = ScanProgress(err)

    def progress(step: Step) -> None:
        bars.update(step)

    async def on_blocked(reason: str) -> str:
        bars.stop()
        err.print(f"[bold gold1]The target keeps blocking requests:[/] {reason}")
        choice = await asyncio.to_thread(
            Prompt.ask,
            "Continue slower, continue, or stop?",
            choices=["slower", "continue", "stop"],
            default="stop",
            console=err,
        )
        bars.start()
        return choice

    engine = Engine(settings, goblins, progress=progress, on_blocked=on_blocked, request_log=log)

    async def main():
        loop = asyncio.get_running_loop()

        def on_sigint() -> None:
            engine.interrupt()
            bars.message("[bold red]Interrupted, stopping and printing results so far[/]")
            loop.remove_signal_handler(signal.SIGINT)

        loop.add_signal_handler(signal.SIGINT, on_sigint)
        try:
            return await engine.scan(plans)
        finally:
            loop.remove_signal_handler(signal.SIGINT)

    try:
        with bars:
            results = asyncio.run(main())
    except KeyboardInterrupt:
        err.print("[bold red]Stopped immediately.[/] No results were printed.")
        raise typer.Exit(130) from None
    return results, engine.interrupted


@app.command("modules")
def modules_command() -> None:
    """List modules, their flags and whether they can run here."""
    console = Console(highlight=False)
    table = Table(header_style="bold green3", border_style="grey42")
    for column in ("Module", "Flag", "Checks", "Available"):
        table.add_column(column, overflow="fold")
    browser_reason = browser.unavailable_reason()
    for goblin in discover():
        reason = goblin.unavailable_reason()
        state = "[green]yes[/]" if reason is None else f"[red]{reason}[/]"
        if reason is None and goblin.uses_browser:
            state += (
                " [grey62](uses the browser)[/]"
                if browser_reason is None
                else f" [gold1](browser checks skipped: {browser_reason})[/]"
            )
        table.add_row(goblin.name, f"--{goblin.flag}", goblin.description, state)
    console.print(table)


VERSION_PATTERNS = {
    "testssl": r"testssl(?:\.sh)?\s+v?(\d[\w.~+-]*)",
    "wafw00f": r"WAFW00F you have is\s+\S*?v(\d[\w.]*)",
    "whatweb": r"WhatWeb version\s+(\d[\w.]*)",
    "retire": r"^v?(\d[\w.-]*)",
}


def tool_version_text(tool: str, text: str | None) -> str:
    if not text:
        return "unknown"
    clean = re.sub(r"\x1b\[[0-9;]*m", "", text)
    match = re.search(VERSION_PATTERNS[tool], clean)
    if match:
        return match.group(1)
    first = clean.strip().splitlines()[0][:60] if clean.strip() else "no output"
    return f"unknown (could not read version: {first})"


MAX_DATA_AGE = 30  # days


def data_folders() -> list[tuple[str, Path]]:
    from probegoblin.core import datafiles
    from probegoblin.modules import _fingerprints

    return [
        ("webappanalyzer", _fingerprints.data_dir()),
        ("RetireJS", datafiles.path("retirejs/jsrepository.json").parent),
    ]


def data_dates() -> list[str]:
    from probegoblin.core import datafiles

    lines = []
    for label, base in data_folders():
        stamp = base / "RETRIEVED"
        when = stamp.read_text("utf-8").strip() if stamp.is_file() else "unknown"
        lines.append(f"{label}: {when}")
    own = ", ".join(f"{name} ({datafiles.origin(name)})" for name in OWN_FILES)
    lines.append(f"ProbeGoblin data: {own}")
    return lines


@app.command("doctor")
def doctor() -> None:
    """Check external tools, Playwright, Chromium and fingerprint data."""
    console = Console(highlight=False)
    table = Table(header_style="bold green3", border_style="grey42")
    for column in ("Component", "Found", "Version", "Install"):
        table.add_column(column, overflow="fold")
    args = ("--version",)
    for tool in ("testssl", "wafw00f", "whatweb", "retire"):
        path = find_tool(tool)
        version = tool_version_text(tool, asyncio.run(tool_version(tool, args))) if path else None
        table.add_row(
            tool,
            f"[green]{path}[/]" if path else "[red]no[/]",
            version or "-",
            "" if path else INSTALL_HINTS[tool],
        )
    found, version, detail = browser.chromium_status()
    table.add_row(
        "Chromium",
        f"[green]{detail}[/]" if found else f"[red]no[/] ({detail})",
        version or "-",
        "" if found else INSTALL_HINTS["chromium"],
    )
    console.print(table)
    for line in data_dates():
        console.print(line)
    keys = [
        k for k in ("NVD_API_KEY", "SNYK_TOKEN", "SNYK_ORG_ID", "GITHUB_TOKEN") if os.environ.get(k)
    ]
    console.print(
        f"API keys set: {', '.join(keys) if keys else 'none (OSV is used without a key)'}"
    )


@app.command("update")
def update_command() -> None:
    """Refresh RetireJS, webappanalyzer and ProbeGoblin data files."""
    from probegoblin.core.update import Updater

    console = Console(highlight=False)
    console.print("Updating fingerprint data. Each file is validated before it is used.")
    results = Updater().run()
    for item in results:
        mark = "[green]updated[/]" if item.ok else "[gold1]not updated[/]"
        console.print(f"  {item.name}: {mark} {item.detail}")
    if not any(item.ok for item in results):
        raise typer.Exit(1)


@app.command("setup")
def setup() -> None:
    """Download Chromium for the browser stage and list missing system tools."""
    console = Console(highlight=False)
    console.print("Downloading Chromium for Playwright...")
    code = subprocess.call([sys.executable, "-m", "playwright", "install", "chromium"])
    if code != 0:
        console.print("[red]Chromium download failed.[/] Run it again, or check your network.")
    missing = [t for t in ("testssl", "wafw00f", "whatweb") if find_tool(t) is None]
    if missing:
        packages = " ".join(INSTALL_HINTS[t].split()[-1] for t in missing)
        console.print(f"Missing tools. Install them with:\n  sudo apt install {packages}")
    else:
        console.print("[green]All external tools found.[/]")
    raise typer.Exit(code)


def main() -> None:
    app()
