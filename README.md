# ProbeGoblin

Poking around where it matters.

```text
8888888b.                888              .d8888b.         888     888d8b
888   Y88b               888             d88P  Y88b        888     888Y8P
888    888               888             888    888        888     888
888   d88P888d888 .d88b. 88888b.  .d88b. 888        .d88b. 88888b. 88888888888b.
8888888P" 888P"  d88""88b888 "88bd8P  Y8b888  88888d88""88b888 "88b888888888 "88b
888       888    888  888888  88888888888888    888888  888888  888888888888  888
888       888    Y88..88P888 d88PY8b.    Y88b  d88PY88..88P888 d88P888888888  888
888       888     "Y88P" 88888P"  "Y8888  "Y8888P88 "Y88P" 88888P" 888888888  888
```

First-pass checks for authorised web application tests. Complements Burp Suite and Nessus, does not replace them.

## Install on Kali

```bash
pipx install git+https://github.com/eniat/probe-goblin
```

```bash
probegoblin setup
```

```bash
sudo apt install testssl.sh wafw00f whatweb
```

```bash
probegoblin doctor
```

- `setup` downloads Chromium for the browser stage and lists any missing system tools.
- `doctor` shows each tool, its version, Chromium, the fingerprint data dates and which API keys are set.
- whatweb is optional. Everything else missing is reported as `Not assessed` with the install command, never skipped silently.
- Kali blocks plain `pip install` into the system Python, so use pipx.
- Python 3.11 or later.

Upgrade:

```bash
pipx upgrade probegoblin
```

```bash
probegoblin update
```

## Use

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

### Reports

```bash
probegoblin scan -f targets.txt --save results.txt --json results.json --html report.html
```

- `--save`: the terminal output as plain text, in the same layout as the terminal.
- `--html`: open `report.html` in any browser. It works offline and can be attached as it is.
    - Tick or untick levels at the top to show or hide them. OK is hidden until ticked.
    - Pick a target or module from the lists, or type in the search box to filter by title, URL or finding ID.
    - Click a finding to open it. Expand all and Collapse all work on what is shown.
    - Copy next to each reproduce command copies it to the clipboard.
    - With several targets it opens on **By finding** (overview grid, each finding once with its targets, shared infrastructure). **By target** switches to one section per target. The level, target, module and search filters work in both.
- `--json`: for scripts and other tools. Top level: `tool`, `version`, `schema`, `generated`, `targets`. Each target has its summary, `counts` per level and `modules`, each with `findings` and `tables`. Each finding has `finding_id`, `title`, `status`, `affected_url`, `observed`, `why_it_matters`, `remediation`, `reproduce`, `manual_steps` and `references`.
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
- Module flags (`--tech`, `--headers`, `--cookies`, `--clickjack`, `--cache`, `--compression`, `--cors`, `--redirects`, `--host`, `--disclosure`, `--robots`, `--api`, `--leaks`, `--javascript`, `--methods`, `--tls`, `--direct-ip`, `--waf`): run only those. No flags runs everything.
- `--skip`: comma-separated flags or names, for example `waf,tls`.
- `--ip`: connect to this IP, keep the hostname for Host and SNI. Works for an unresolvable hostname. Single target only, so not with `-f`.
- `--cookie`, `--header`: sent on every request to the target and in the browser (target host only). Masked as `<masked>` in all output.
- `--rate`, `--concurrency`, `--max-requests`: defaults 3 per second, 3, 300 per target.
- `--save <file>`: the same output as plain text. If the file exists you are asked before it is overwritten; with `--yes` a timestamped name is used instead.
- `--json <file>`: every finding (OK and NOT ASSESSED included), table and target summary as JSON, one file for the whole run, with `schema` and `version` fields. Secrets are masked as in the terminal.
- `--html <file>`: one self-contained HTML report for the whole run, in the terminal's colours. Filters by level, target, module and text, OK hidden by default, collapsible findings and a copy button on each reproduce command. No external scripts, fonts or styles, so it opens offline. Existing files are handled as for `--save`.
- `--login <path or URL>`: a login page with an unusual path, repeatable. Always fetched and treated as a login page (cookies, cache, clickjacking, remember me, browser stage first). A path applies to every target, a full URL only to its own host.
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
- `probegoblin update`: refreshes the RetireJS repository, the webappanalyzer fingerprints and ProbeGoblin's data files into `~/.local/share/probegoblin`. Each file is validated before it replaces the old copy; on any failure the previous or bundled copy stays in use.
- `probegoblin setup`: downloads Chromium for Playwright.

## What it sends

- Python requests: `GET`, `HEAD` and `OPTIONS` only, enforced in the HTTP client. No forms, logins, registrations or state-changing methods.
- Same host only: the target's hostname, scheme and port. Two exceptions: one `GET http://<host>/` (RedirectGoblin) and `GET /` on each resolved IP (IPGoblin).
- Redirects to other hosts are recorded, never followed. The hostname is never changed (no `www.` added or removed).
- URLs that look like actions (logout, signout, delete, remove, unsubscribe) are never requested, and are listed at the end.
- No crawling. Roughly 40 to 170 requests per target; the pre-flight panel shows the estimate before anything is sent.
- Browser: Chromium loads the landing page and up to three login, account or password reset pages, then frame-tests them, up to 8 page loads. JSGoblin's second look loads the pages with runtime detections again in a fresh browser, up to 4 more. No clicks, typing, scrolling or form submission. Third-party resources load as they would for a visitor.
- External tools run one at a time after the HTTP modules, with time limits (testssl 15 minutes, wafw00f 2 minutes, whatweb 1 minute).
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

## Goblins

Requests are extra Python requests beyond the shared page store.

### TechnologyGoblin `--tech`

- Server, language, framework, CMS, JS frameworks, CDN, proxy, hosting and integrations, from the webappanalyzer fingerprints (headers, cookies, HTML, meta, script URLs and content, robots.txt, plus JS globals and DOM from the browser).
- Version and debug headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Debug-Token`, `X-Runtime`, `Server-Timing` and similar).
- Timing headers (`Server-Timing`, `X-Runtime`, `X-Envoy-Upstream-Service-Time`) are one INFO finding for the whole run, with a count of responses per header and one example value.
- Favicon mmh3 hash (Shodan format), matched against a small set of verified hashes and always printed.
- whatweb at aggression 1 as a second opinion, with redirects off.
- With `NVD_API_KEY`: CVEs for server-side versions.
- Requests: none (whatweb sends one request of its own).
- Limits:
    - Fingerprints only see what was fetched.
    - Server-side CVEs are version-based and unconfirmed; distributions backport fixes without changing the version.
    - The favicon list is small; a match identifies the favicon, not the version.
    - whatweb cannot be pinned, so it is skipped with `--ip`.

### HeaderGoblin `--headers`

- CSP (header or meta, enforced or Report-Only, multiple policies, `unsafe-inline` and its neutralisation by nonces, hashes or `strict-dynamic`, wildcards, `data:`, `blob:`, `object-src`, `base-uri`, known bypass hosts from Google CSP Evaluator).
- HSTS, X-Content-Type-Options, X-XSS-Protection (`0` or absent recommended), Referrer-Policy.
- Permissions-Policy and cross-origin headers, for information.
- Two or more CSP problems on a page are raised as one `Content-Security-Policy weaknesses` finding at the worst level, listing each problem with its level and the policy once. HSTS problems are grouped the same way as `Strict-Transport-Security weaknesses`. A single problem keeps its own title.
- Landing page and every login, account and password reset page, with differences between them.
- Requests: none.
- Limits:
    - The CSP bypass list covers common hosts, not every JSONP endpoint.
    - Pages behind authentication are only seen with `--cookie`.

### CookieGoblin `--cookies`

- Every cookie from `Set-Cookie` (including on redirects) and every cookie set by JavaScript in the browser.
- Secure, HttpOnly, SameSite, lifetime, Domain, Path, duplicates, `__Host-` and `__Secure-` rules, judged against the cookie's likely purpose (session, CSRF, analytics, preference, load balancer).
- `Remember me option on login form` (LOW): a form with a password field and a checkbox named or labelled remember me, keep me signed in, stay logged in or remember this device. Read from fetched HTML and from the browser's DOM, so script-built login pages count.
- The manual check for cookies after login includes replaying the old session cookie after logout (session invalidation).
- Requests: none.
- Limits:
    - Cookies issued after login are not seen; this is always listed as a manual check.
    - Purpose is guessed from the name.
    - Chromium reports `SameSite=Lax` for cookies without the attribute, so Lax from the browser is not trusted.

### ClickjackGoblin `--clickjack`

- X-Frame-Options and CSP `frame-ancestors` on every HTML page fetched; meta and Report-Only `frame-ancestors` are ignored, as browsers ignore them.
- Browser confirmation: each browsed page is loaded in an iframe on a local page and recorded as framed, blocked or broke out.
- Any frameable page is LOW. The session cookie's SameSite value is noted, because Lax or Strict makes authenticated clickjacking unlikely.
- Gives a PoC HTML snippet to open locally.
- Requests: none (up to 4 browser loads).
- Limits:
    - Chromium blocks frame-busting navigation from cross-origin frames, so scripts that try to break out show as blocked attempts.
    - Results reflect current Chromium, not older browsers.

### CacheGoblin `--cache`

- Cache-Control, Pragma, Expires and Vary on login, account, password reset and API responses, judged by what the page contains (password form, anti-CSRF token, session cookie).
- When none of those pages is found, the landing page is checked instead and every problem is INFO, titled `Landing page ...`.
- With `--cookie`: compares the authenticated and anonymous responses for the same pages.
- Requests: up to 4 with `--cookie`, otherwise none.
- Limits:
    - Cannot see what intermediary caches actually store.

### CompressionGoblin `--compression`

- Content-Encoding on the landing and sensitive pages. Raises a BREACH manual check only when a compressed response also holds a secret token.
- Requests: none.
- Limits:
    - Does not test reflection, so BREACH is never confirmed.

### CORSGoblin `--cors`

- Probes the landing page and up to 4 API URLs with `https://probegoblin.invalid`, `null`, a prefix-match origin and a suffix-match origin (including the port when it is not the default).
- Reflected or `null` origins with credentials, wildcards, missing `Vary: Origin`, status changes.
- Reflected origins with credentials are MEDIUM, as ProbeGoblin does not see what the response holds. Raise to HIGH by hand if it carries personal, account or other sensitive data, or tokens that act on the user's behalf.
- Requests: up to 20.
- Limits:
    - Only paths in the page store are probed.
    - Confirming data exposure needs an authenticated request, given as a manual step.

### RedirectGoblin `--redirects`

- Plain HTTP to HTTPS (permanent, same host), HTTPS to HTTP downgrades, loops, long chains, hostname canonicalisation.
- Mixed content from the HTML and from the browser's console and network log, active and passive kept apart.
- Lists redirect-style parameters (`next`, `url`, `redirect_uri`, `returnUrl` and similar) as manual checks. Never tests them.
- Requests: 1 plus same-host redirects.
- Limits:
    - HTTPS is not checked for an `http://` target, because it is outside the target given.

### HostGoblin `--host`

- `Host: probegoblin.invalid` and `X-Forwarded-Host: probegoblin.invalid` on the landing page; reflection in Location, headers, canonical tags, links, scripts or body.
- Requests: 2.
- Limits:
    - Cache poisoning and reset link poisoning are not tested; manual steps cover them.

### DisclosureGoblin `--disclosure`

- `/.git/HEAD`, `/.env`, `/.DS_Store`, server-status and server-info, phpinfo, `web.config`, cross-domain policies, backup archives, configurable in the config file.
- Tech path packs (WordPress, Drupal, Joomla, Spring Boot, Laravel, Symfony, ASP.NET) when the technology is detected or seen in responses.
- `Admin interface reachable` (MEDIUM): 20 admin and management paths (`/admin`, `/administrator/`, `/wp-admin/`, Tomcat Manager and Host Manager, phpMyAdmin, Adminer, Jenkins, WebLogic, JBoss, Felix, Solr, Kibana, Grafana, Umbraco, TYPO3, Sitecore and others). A 401 counts as reachable. A 200 counts only when it is not the not-found page or the home page and shows a login form or the product's name in its title. 403 is not raised.
- Content is confirmed (for example `ref:` in `.git/HEAD`, `KEY=value` lines in `.env`) and compared with three not-found baselines before anything is reported. At most 4 KB of each file is read; the heap dump is checked with HEAD only.
- Every stored response is scanned for stack traces, debug pages, internal paths, default pages and directory listings.
- Source maps confirmed with a 1 KB read; security.txt parsed against RFC 9116.
- Requests: about 35 to 50.
- Limits:
    - Fixed path lists, no brute forcing.
    - A 403 on a dotfile is only reported when the not-found baseline differs.

### RobotsGoblin `--robots`

- Interesting robots.txt and sitemap entries (admin, backup, staging, dev, internal, API, config and similar), with the status each returned. Off-host entries are listed and never requested.
- Requests: none.

### APIGoblin `--api`

- Swagger and OpenAPI documents (title, version, path and operation counts), Swagger UI, GraphiQL, API version disclosure, verbose JSON errors.
- GraphQL introspection with one GET query, never POST.
- Requests: 1.
- Limits:
    - Only the configured API paths are checked.
    - A server that rejects GET queries is reported as not assessed.

### LeakGoblin `--leaks`

- Same-host and third-party JavaScript, HTML and headers already collected: AWS keys, Google API keys, Stripe keys, Slack and GitHub tokens, private keys, JWTs, generic secret assignments, cloud storage buckets, internal hosts and private IPs, email addresses, and API endpoints for testing.
- Keys that can be public by design (Google browser keys, Stripe publishable keys) are manual checks.
- Requests: none.
- Limits:
    - Pattern matching; generic matches can be false positives.
    - Third-party JS is only scanned when the browser stage runs.

### JSGoblin `--javascript`

- Runtime: 170 libraries read from the live page by property reads only; 125 of the expressions are verified in Chromium against the real npm packages, the rest are labelled "expression not verified".
- Static: RetireJS signatures for CDN URLs, version banners, code signatures and file hashes, on same-host and third-party scripts. Whole files are scanned, up to `max_js_bytes`.
- webpack license files: when a bundle says `For license information please see main.js.LICENSE.txt`, that file is fetched (up to 10) and scanned, as it holds the banners minification removed from the bundle.
- `Some JavaScript files not scanned` (NOT ASSESSED) lists same-host scripts over the `max_js_files` limit (30), scripts that failed to fetch, scripts that returned an HTML page instead (a login redirect or an app's catch-all page), and discovery that stopped before scripts were fetched.
- For each library: detected version and method, latest version and release date (npm), end of life (endoflife.date), CVEs with affected range, fixed version, CVSS, EPSS and CISA KEV (OSV first, then GitHub and Snyk when configured). Outdated and known vulnerability are separate statuses.
- When no online source answers (a client network with restricted outbound access, for example), CVEs come from the RetireJS data bundled with ProbeGoblin, marked `RetireJS (offline)` in the table and in each finding. Levels then come from RetireJS's own low, medium and high ratings, as it has no CVSS scores, and newer advisories may be missing.
- When nothing at all could check a version, the CVEs column shows `? (lookup failed)`, the status says `CVEs not checked`, and the library is NOT ASSESSED rather than passed. "No known vulnerability matched" only appears when a source actually answered.
- Failed lookups are listed together in one `Vulnerability lookups` (NOT ASSESSED) finding, a line per source.
- A filename alone never gives a version: the library shows `Unknown`.
- A version taken from a URL path (for example `/static/3.1.0/lodash.min.js`) gives way to the file's own banner when they disagree.
- A banner paired with a version from the next bundled module (a webpack module boundary between them) is ignored.
- Second look: every detected version is checked again the way its reproduce step does it, before it is reported.
    - Banner, code signature and file hash: the same-host file is fetched again with the same cookies and headers, and must still match. Third-party files are checked from a second browser visit to the page that loaded them; they are never requested directly.
    - Runtime: the page is loaded again in a fresh browser and the expression must return the same version.
    - URL path version: confirmed only when the file's own banner agrees.
    - Observed shows what matched the first time (`Matched in ...`), then `Confirmed:` or `Not confirmed:` for each check.
    - A version that no check confirms is marked `Unconfirmed` in the table. Its known vulnerability and end of life findings become MANUAL CHECK with the same title, and Why says which level to report at once confirmed. Outdated stays INFO.
    - Reproduce for a file is `curl ... | grep -oF '<matched text>'`, so it prints exactly what was matched; for runtime it says to use a private window with extensions off and the top frame selected in DevTools.
- Third-party scripts without SRI.
- Third-party script hosts are looked up in DNS (no request is sent to them). `Script loaded from an unregistered domain` (HIGH) when the host's domain does not exist, as anyone could register it; `Script host does not resolve` (INFO) when the domain exists but the host does not. A resolver that denies the top-level domain too is not trusted and the check is not assessed.
- Requests: one per same-host script with a detected version (the second look, at most `max_js_files` plus 10 license files), and up to 4 more browser loads. Lookups go to the intelligence sources.
- Limits:
    - A CVE is only reported when the version is inside the published affected range, but the vulnerable function may not be used.
    - Some libraries expose no version and show as present only.
    - Libraries compiled into a bundle with their banners stripped and no license file expose neither a global nor a banner, and cannot be detected.

### MethodsGoblin `--methods`

- `OPTIONS` to the landing page and API paths; `Allow`, `Public`, `DAV` and `Access-Control-Allow-Methods`.
- PUT, DELETE, TRACE, CONNECT, PATCH and WebDAV methods are listed as `Manual check: advertised, not tested`. They are never sent.
- nmap is not used: its http-methods script always sends POST and a random method.
- Requests: up to 5.
- Limits:
    - Advertised methods are often rejected in practice.

### TLSGoblin `--tls`

- `testssl --jsonfile <tmp> <url>` with testssl's default checks (plus `--ip` when pinned). Protocols, ciphers, forward secrecy, certificate, renegotiation, TLS compression and vulnerability checks, grouped, with testssl's own ratings.
- The TLS table shows each group once, in testssl's order, with plain check names. Ratings and results use testssl's own terminal colours: CRITICAL bold red, HIGH red, MEDIUM yellow, LOW bold yellow, WARN magenta, OK green, INFO plain. Each group name takes the colour of its worst rating.
- Wildcard certificates (`*.` in the common name or subjectAltName) are flagged as `Wildcard certificate in use` (INFO), with a `FLAG` row in the table, in testssl's bold cyan for hints. testssl does not rate these.
- Each finding's "Why it matters" ends with a rating line, for example `Rating: testssl.sh CRITICAL (bold red), raised here as MEDIUM.` ProbeGoblin's levels for TLS:
    - An untrusted chain is MEDIUM, or LOW when the chain ends at a private CA (testssl's `self signed CA in chain`), as that is expected on internal services.
    - An expired certificate is MEDIUM; one close to expiry is INFO.
    - Heartbleed and Winshock are CRITICAL; SSLv2, SSLv3, NULL, anonymous and export ciphers, CCS, Ticketbleed, ROBOT and DROWN are HIGH.
    - Anything not listed keeps testssl's rating.
- Weak cipher findings (NULL, anonymous, export, LOW, 3DES and obsoleted CBC groups, and each weaker cipher) are grouped into one `Weaker ciphers offered` finding at the worst level, one line each.
- Requests: none from ProbeGoblin (testssl makes its own connections).
- Limits:
    - testssl tests every IP the hostname resolves to, which can take a long time behind a CDN.
    - HSTS and BREACH results are left to HeaderGoblin and CompressionGoblin.

### IPGoblin `--direct-ip`

- `GET http://<ip>/` and `GET https://<ip>/` for up to 4 resolved IPs, compared with the hostname's response.
- Requests: up to 8.
- Limits:
    - Only the resolved IPs are tried, not origin servers hidden behind a CDN.

### WAFGoblin `--waf`

- `wafw00f <url>`, runs last. Corroborated with CDN and WAF headers and cookies already seen (Cloudflare, CloudFront, Akamai, Imperva, Sucuri, Fastly, F5 and others).
- Reports "No WAF identified by wafw00f", never "no WAF".
- Requests: none from ProbeGoblin (wafw00f sends its own).
- Limits:
    - wafw00f cannot be pinned, so it is skipped with `--ip`.
    - Many WAFs are not fingerprinted.

## API keys

Environment variables only; never written to output or files.

- `NVD_API_KEY`: server-side CVE lookups in TechnologyGoblin.
- `GITHUB_TOKEN`: GitHub Advisories as an extra source for JSGoblin.
- `SNYK_TOKEN` and `SNYK_ORG_ID`: Snyk's official REST API as an extra source.
- OSV, npm, endoflife.date, EPSS and KEV need no key. Lookups are cached for 24 hours in `~/.cache/probegoblin`.
- The GitHub and Snyk clients follow the providers' published API formats but have not been tested against a live account.

## Configuration

- Defaults: `config/probegoblin.toml` in this repository. Copy it to `~/.config/probegoblin/probegoblin.toml` to change them, or pass `--config <file>`.
- Covers rate, concurrency, request cap, timeouts, size limits, JS file limit, tool time limits, User-Agent (default `ProbeGoblin/<version>`, following the installed version unless `user_agent` is set), extra headers, known paths, disclosure paths, the never-request word list and the browser page limit.
- CLI options override the file.
- `PROBEGOBLIN_CHROMIUM=/path/to/chrome` uses a specific Chromium instead of Playwright's.

## Development

```bash
pip install -e ".[dev]"
```

```bash
ruff check probegoblin tests && black --check probegoblin tests && pytest
```

```bash
python tests/verify_js_runtime.py --write
```

- New Goblins: drop a file into `probegoblin/modules/` with a `Goblin` subclass. No engine edits needed.
- `tests/verify_js_runtime.py` rechecks every runtime expression against the npm packages in Chromium and records the result in `js_runtime.yaml`.
- Browser tests are skipped when Chromium is not installed.

## Licence

GPL-3.0-or-later. Copyright (C) 2026 Taine (github.com/eniat).

- webappanalyzer fingerprints: enthec/webappanalyzer, GPL-3.0.
- RetireJS repository: RetireJS/retire.js, Apache-2.0.
- CSP bypass lists: google/csp-evaluator, Apache-2.0.
- wafw00f (BSD-3-Clause), testssl.sh (GPL-2.0) and whatweb (GPL-2.0) are run as separate programs, not bundled.
