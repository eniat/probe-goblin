# Usage

## Commands

```bash
probegoblin scan https://example.com
```

```bash
probegoblin scan -f targets.txt --save results.txt
```

```bash
probegoblin scan https://example.com --headers --cookies --clickjack
```

```bash
probegoblin scan https://example.com --skip waf,tls
```

```bash
probegoblin scan https://example.com --ip 192.0.2.10
```

```bash
probegoblin scan https://example.com --cookie "session=<value>" --header "X-Pentest: <value>"
```

```bash
probegoblin scan https://example.com --rate 2 --concurrency 2 --max-requests 200
```

```bash
probegoblin scan https://example.com --request-log requests.log --yes
```

```bash
probegoblin scan https://example.com --login /portal/signin --proxy http://127.0.0.1:8080
```

```bash
probegoblin scan -f targets.txt --json results.json --html report.html
```

```bash
probegoblin scan https://example.com --urls burp-urls.txt --endpoints
```

```bash
probegoblin scan https://example.com --testssl-json testssl-raw
```

### Run through Burp

1. In Burp, turn interception off (Proxy > Intercept), so requests are not held.
2. Check the proxy listener address, `127.0.0.1:8080` by default (Proxy > Proxy settings).
3. Run the scan with `--proxy`:

```bash
probegoblin scan https://example.com --proxy http://127.0.0.1:8080
```

- Every ProbeGoblin request, the browser stage, wafw00f and whatweb then show in Burp's HTTP history, ready to send to Repeater.
- testssl does not go through Burp, so the TLS results are the server's, not Burp's certificate.
- Use `http://` for the proxy even when the target is HTTPS: Burp's listener is plain HTTP. `--proxy https://...` against Burp stops at pre-flight with that advice.
- You do not need to install Burp's CA certificate: ProbeGoblin does not check certificates on proxied traffic. Burp's event log may show a few "client failed to negotiate a TLS connection" lines from the browser's first attempts; they are harmless.
- If nothing is listening on that address, the scan stops at pre-flight before anything is sent.
- Burp on Windows, ProbeGoblin in WSL2 or a VM: `127.0.0.1` there is not Windows, so it will not reach Burp. When nothing answers on a loopback address, pre-flight says what to use instead:
    - WSL2: set `networkingMode=mirrored` under `[wsl2]` in `%UserProfile%\.wslconfig` and run `wsl --shutdown` (then `127.0.0.1` works), or bind Burp's listener to All interfaces, allow inbound TCP 8080 in the Windows firewall and use the Windows host IP it prints.
    - VirtualBox with NAT: `--proxy http://10.0.2.2:8080`, no Burp or firewall change needed.
    - VMware or Hyper-V: bind Burp to All interfaces, allow inbound TCP 8080, and use the host's IP on `VMnet8` or `vEthernet (Default Switch)` from `ipconfig`.
    - Check from inside first: `curl -x http://<address>:8080 -I http://example.com` should show in Burp's history.
- A hostname that does not resolve on your machine is left for Burp to resolve (for example a Burp hostname resolution override or an upstream proxy), with a note in pre-flight.
- whatweb cannot open HTTPS targets through any proxy (a whatweb bug, "SSL session is not started yet"), so its second-opinion table is NOT ASSESSED with that reason. The rest of TechnologyGoblin is unaffected.
- A request that fails says why and through which proxy, for example `request failed: ConnectError (...) through proxy http://127.0.0.1:8080`.
- `--ip` cannot be used with `--proxy`. To test a specific IP through Burp, add the hostname and IP under Settings > Network > Connections > Hostname resolution overrides, then run without `--ip`.

### Login page at an unusual path

ProbeGoblin looks for login pages at common paths such as `/login` and `/signin`. If the application uses another path, give it with `--login`:

```bash
probegoblin scan https://example.com --login /portal/signin
```

- Repeat `--login` for several pages.
- A path (starting with `/`) is used on every target. A full URL is only used on the target with the same host:

```bash
probegoblin scan -f targets.txt --login /portal/signin --login https://app2.example.com/sso/start
```

- The page is then checked as a login page by every module (cookies, caching, clickjacking, remember me) and loaded first in the browser stage.

### Pages from Burp or a list

ProbeGoblin does not crawl. To have it check pages you already know about, give it a file with one URL per line, such as Burp's "Copy URLs in this host":

```bash
probegoblin scan https://example.com --urls burp-urls.txt --cookie "session=<value>"
```

- This is separate from `-f`, which lists targets. Every page is requested once with a GET, with `--cookie` and `--header` as normal, and the usual modules then check it. Login, account, password reset and API pages are recognised from their path and content and checked as such.
- Only URLs with the target's scheme, host and port are used. Duplicates, images, fonts and CSS are left out, and so is anything with a word from `unsafe_url_words`. Pre-flight says how many URLs are used and why the rest are not.
- Up to 30 pages per target (`max_urls`). JavaScript files in the list are scanned with the site's other scripts, under `max_js_files`.
- Read the list first: a GET to a listed URL is sent as it is, with your session. Take out any that change something.

### Endpoints found in JavaScript

LeakGoblin lists the API endpoints it finds in JavaScript and HTML but does not request them. With `--endpoints` each one gets one GET, without a session, to see what it gives a visitor who is not logged in:

```bash
probegoblin scan https://example.com --endpoints
```

> **Some applications change data on a GET.** Use `--endpoints` only where that is acceptable, and never as a first step against a live system you know little about. Endpoints with a word such as apply, reset, send, create, update, cancel, approve, pay or run in their path are left alone, but a name does not always say what an endpoint does.

- No cookie and no `Authorization` or `--header` value is sent, even when they are set for the rest of the scan. Redirects are not followed.
- Left out, with the reason in the table: other hosts, paths with a placeholder (`{id}`, `:id`, `${...}`), the same endpoint with a trailing slash, `unsafe_url_words`, `endpoint_action_words`, and anything over 20 per target (`max_endpoints`).
- A page ProbeGoblin already fetched without a session is read, not requested again.
- Findings name the fields and count the records, never the values: see [LeakGoblin](goblins.md#leakgoblin---leaks).

### Reports

```bash
probegoblin scan -f targets.txt --save results.txt --json results.json --html report.html
```

- `--save`: the terminal output as plain text, in the same layout as the terminal.
- A real example: [sample-report.html](sample-report.html), from a scan of OWASP Juice Shop running locally. Download it and open it in a browser. It was made in a sandbox that could not reach the online CVE sources, so its JavaScript CVEs come from the bundled RetireJS data and it shows that lookup as NOT ASSESSED.
- `--html`: open `report.html` in any browser. It works offline and can be attached as it is. It carries a Content-Security-Policy that allows only its own script (by hash) and no outside resources, so text taken from the target cannot run even if escaping ever failed.
    - Tick or untick levels at the top to show or hide them. OK is hidden until ticked.
    - Pick a target or module from the lists, or type in the search box to filter by title, URL or finding ID.
    - Click a finding to open it. Expand all and Collapse all work on what is shown.
    - Copy next to each reproduce command copies it to the clipboard.
    - Every table has a Copy as Markdown button, and findings that list several items (such as Outdated JavaScript libraries) have a Markdown row with a ready-made report table.
    - With several targets it opens on **By finding** (overview grid, each finding once with its targets, shared infrastructure). **By target** switches to one section per target. The level, target, module and search filters work in both.
- `--json`: for scripts and other tools. Top level: `tool`, `version`, `schema`, `generated`, `targets`. Each target has its summary, `counts` per level and `modules`, each with `findings` and `tables`. Each finding has `finding_id`, `title`, `status`, `affected_url`, `observed`, `why_it_matters`, `remediation`, `reproduce`, `manual_steps`, `references` and `markdown` (a table ready to paste into a report, or null when the finding has none).
- Cookie and header values given with `--cookie` and `--header` are shown as `<masked>` in all three.

### Several targets

```bash
probegoblin scan -f targets.txt
```

- With two or more targets scanned, the output reads as one assessment rather than one run per target:
    - **Overview**: a grid of findings down the side and targets across the top, each cell coloured by severity, `·` where a target does not have it. Manual checks, not assessed and requests sent are counted per target under it. Skipped targets are listed below it. On a narrow terminal the columns are numbered with a key above.
    - **Findings across N targets**: each finding once, worst first and then most widespread, with "2 of 3 targets" next to the title ("same result" when every target showed the same thing). Under it, each affected target with its URL and anything that differs for it, such as Observed and its own reproduce commands. What is the same everywhere, such as Why and Fix, is shown once. A target where the finding was raised at a different level shows that level next to its name.
    - **Shared infrastructure**: targets that share an IP, a TLS summary or an identical table (for example the testssl results) are grouped in one panel, with WAF and tech added when those match too. A shared table is printed once there.
    - **Targets**: each target's summary panel, its own tables, and what was not assessed.
- Finding IDs are numbered across the whole run, so `HDR-002` is the same finding on every target. The JSON and HTML use the same IDs.
- One target, or one left after the others were skipped, keeps the per-target layout.

### Options

- `-f, --file`: one URL per line; blank lines and `#` comments ignored; targets run one after another.
- Module flags (`--tech`, `--headers`, `--cookies`, `--clickjack`, `--cache`, `--compression`, `--cors`, `--redirects`, `--host`, `--disclosure`, `--robots`, `--api`, `--leaks`, `--javascript`, `--methods`, `--direct-ip`, `--grade`, `--tls`, `--waf`): run only those. No flags runs everything.
- `--skip`: comma-separated flags or names, for example `waf,tls`.
- `--ip`: connect to this IP, keep the hostname for Host and SNI. Works for an unresolvable hostname. Single target only, so not with `-f`.
- `--cookie`, `--header`: sent on every request to the target (except the `--endpoints` ones) and in the browser (target host only). Masked as `<masked>` in all output.
- `--rate`, `--concurrency`, `--max-requests`: defaults 3 per second, 3, 300 per target.
- `--save <file>`: the same output as plain text. If the file exists you are asked before it is overwritten; with `--yes` a timestamped name is used instead.
- `--json <file>`: every finding (OK and NOT ASSESSED included), table and target summary as JSON, one file for the whole run, with `schema` and `version` fields. Secrets are masked as in the terminal.
- `--html <file>`: one self-contained HTML report for the whole run, in the terminal's colours. Filters by level, target, module and text, OK hidden by default, collapsible findings and a copy button on each reproduce command. No external scripts, fonts or styles, so it opens offline. Existing files are handled as for `--save`.
- `--login <path or URL>`: a login page with an unusual path, repeatable. Always fetched and treated as a login page (cookies, cache, clickjacking, remember me, browser stage first). A path applies to every target, a full URL only to its own host.
- `--urls <file>`: also check these pages, one URL per line. Only those on the target's scheme, host and port, up to `max_urls` (30). See Pages from Burp or a list.
- `--endpoints`: request the endpoints found in JavaScript and HTML, one GET each without a session, up to `max_endpoints` (20). Off by default, as some applications change data on a GET. Needs LeakGoblin.
- `--testssl-json <folder>`: keep testssl's raw JSON, one file per target (`<host>_<port>.json`), including what it had written when it timed out or was interrupted. The folder is created if needed and an earlier file is never overwritten. Needs TLSGoblin.
- `--proxy <url>`: send ProbeGoblin's own requests, the Chromium browser stage, wafw00f and whatweb through a proxy such as Burp, so the traffic shows in its history. testssl never uses it (the proxy would answer the TLS handshakes), nor do lookups to OSV, npm and NVD. Not with `--ip`: set a hostname resolution override in the proxy instead. Checked for a listener at pre-flight; turn interception off before the run.
- `--request-log <file>`: one line per Python request (UTC time, method, URL, status, module).
- `--yes`: no prompts. If the target keeps blocking (5 consecutive 429 or 503, or unexpected 403), the scan stops and affected modules report `Not assessed`.
- `--verbose`: also list passed checks.
- `--no-color`, `--config <file>`, `--version`.
- Progress: one bar for all targets and one for the current target, naming the step (page store, browser, module) with time spent on it. The bars move between steps, so long modules such as testssl still show progress. They are not part of `--save`, `--json` or `--html`.
- Ctrl+C stops requests and tools cleanly and prints what was collected; unfinished modules show `Not assessed: interrupted`. A second Ctrl+C quits immediately.

### Other commands

- `probegoblin modules`: each Goblin, its flag, what it checks and whether it can run here.
- `probegoblin doctor`: tools, Chromium, data dates, API keys.
- Pre-flight says so when the RetireJS or webappanalyzer data is more than 30 days old.
- `probegoblin update`: refreshes the RetireJS repository, the webappanalyzer fingerprints and ProbeGoblin's data files into `~/.local/share/probegoblin`. Each file is validated before it replaces the old copy; on any failure the previous or bundled copy stays in use.
- `probegoblin setup`: downloads Chromium for Playwright.

## What it sends

- Python requests: `GET`, `HEAD` and `OPTIONS` only, enforced in the HTTP client. No forms, logins, registrations or state-changing methods.
- Same host only: the target's hostname, scheme and port. Two exceptions: one `GET http://<host>/` (RedirectGoblin, reused by GradeGoblin) and `GET /` on each resolved IP (IPGoblin).
- GradeGoblin sends one `GET` of the landing page with `Origin: https://probegoblin-grade.invalid`, to score CORS the way the Observatory does.
- Redirects to other hosts are recorded, never followed. The hostname is never changed (no `www.` added or removed).
- URLs that look like actions (logout, signout, delete, remove, unsubscribe) are never requested, and are listed at the end.
- No crawling. Roughly 40 to 240 requests per target, up to 50 more with `--urls` and `--endpoints`; the pre-flight panel shows the estimate before anything is sent, and says when it is over the request cap.
- One malformed URL, `/%c0`, to see whether the error page shows debug output.
- `--endpoints` requests carry no cookie or credential header.
- Browser: Chromium loads the landing page and up to three login, account or password reset pages, then frame-tests them, up to 8 page loads. JSGoblin's second look loads the pages with runtime detections again in a fresh browser, up to 4 more. No clicks, typing, scrolling or form submission. Third-party resources load as they would for a visitor.
- External tools run one at a time after the HTTP modules, with time limits (testssl 15 minutes, wafw00f 2 minutes, whatweb 1 minute, retire 1 minute).
- retire, when installed, scans copies of scripts already collected and sends the target nothing. It downloads its own data from GitHub.
- wafw00f sends its own test requests with attack-style strings in query parameters (XSS, SQLi and path traversal patterns) to provoke a WAF. Skip it with `--skip waf` where that is not acceptable.
- testssl.sh runs with its default checks, which make many TLS handshakes.
- Lookups to other hosts: OSV, npm registry, endoflife.date, FIRST EPSS, CISA KEV, and NVD, GitHub or Snyk only when their keys are set. The target is never sent to them; only package names, versions and CVE IDs.

## Results

- Each finding is raised at a severity, worst first:
    - `CRITICAL`: directly exploitable, for example a heap dump, private key or live secret key, Heartbleed.
    - `HIGH`: serious exposure, for example `.git` or `.env`, a login form sent over HTTP, SSLv3.
    - `MEDIUM`: a real weakness that needs a condition to exploit, for example credentialed CORS, an untrusted certificate, no HTTP to HTTPS redirect.
    - `LOW`: hardening that matters, for example missing CSP or HSTS, clickjacking, session cookie attributes.
    - `INFO`: best practice, for example X-Content-Type-Options, Referrer-Policy, non-session cookie attributes.
- Other statuses:
    - `MANUAL CHECK`: possible issue that was deliberately not tested. Always has manual steps.
    - `OBSERVATION`: worth knowing, not a problem by itself (fingerprints, WAF identified, endpoints seen).
    - `OK`: check passed. Collapsed to a count unless `--verbose`.
    - `NOT ASSESSED`: could not run, with the reason.
- Finding IDs are numbered in that order, so the lowest IDs in each module are the worst. With several targets they are numbered across the run (see Several targets).
- Every finding rated LOW or worse, and every manual check, has a reproduce entry that is safe to run as is (GET, HEAD or OPTIONS to the same host, supplied cookies as placeholders), or a local PoC for clickjacking.
- Some levels depend on what was seen, for example a cookie problem is LOW on the session cookie and INFO on any other. Each finding's "Why it matters" says why when it is not obvious.
- TLS findings show testssl's own rating next to the level raised here.
- Secrets found in responses are shown as their first 4 characters only, for example `AKIA...(20 chars)`.

## API keys

Environment variables only; never written to output or files.

- `NVD_API_KEY`: server-side CVE lookups in TechnologyGoblin.
- `GITHUB_TOKEN`: GitHub Advisories as an extra source for JSGoblin.
- `SNYK_TOKEN` and `SNYK_ORG_ID`: Snyk's official REST API as an extra source.
- OSV, npm, endoflife.date, EPSS and KEV need no key. Lookups are cached for 24 hours in `~/.cache/probegoblin`.
- The GitHub and Snyk clients follow the providers' published API formats but have not been tested against a live account.

## Configuration

- Defaults: `config/probegoblin.toml` in this repository. Copy it to `~/.config/probegoblin/probegoblin.toml` to change them, or pass `--config <file>`.
- Covers rate, concurrency, request cap, timeouts, size limits, JS file limit, `--urls` and `--endpoints` limits, tool time limits, User-Agent (default `ProbeGoblin/<version>`, following the installed version unless `user_agent` is set), extra headers, known paths, disclosure paths, the never-request word list, the endpoint action words and the browser page limit.
- CLI options override the file.
- `PROBEGOBLIN_CHROMIUM=/path/to/chrome` uses a specific Chromium instead of Playwright's.

## Development

```bash
pip install -e ".[dev]"
```

```bash
ruff check probegoblin tests && black --check probegoblin tests && mypy && pytest
```

```bash
python tests/verify_js_runtime.py --write
```

- New Goblins: drop a file into `probegoblin/modules/` with a `Goblin` subclass. No engine edits needed.
- `tests/verify_js_runtime.py` rechecks every runtime expression against the npm packages in Chromium and records the result in `js_runtime.yaml`.
- Browser tests are skipped when Chromium is not installed.
