# Goblins

Requests are extra Python requests beyond the shared page store.

A problem is one finding per site, listing the pages, cookies, IPs or certificates it was seen on.

## TechnologyGoblin `--tech`

- Server, language, framework, CMS, JS frameworks, CDN, proxy, hosting and integrations, from the webappanalyzer fingerprints (headers, cookies, HTML, meta, script URLs and content, robots.txt, plus JS globals, DOM, background (XHR) requests and stylesheets from the browser).
- Version and debug headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Debug-Token`, `X-Runtime`, `Server-Timing` and similar). Two or more that name software are one `Software disclosed in response headers` finding, versions first: LOW when any gives a version, otherwise INFO.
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

## HeaderGoblin `--headers`

- CSP (header or meta, enforced or Report-Only, multiple policies, `unsafe-inline` and its neutralisation by nonces, hashes or `strict-dynamic`, wildcards, `data:`, `blob:`, `object-src`, `base-uri`, known bypass hosts from Google CSP Evaluator).
- HSTS, X-Content-Type-Options, X-XSS-Protection (`0` or absent recommended), Referrer-Policy.
- `Permissions-Policy header`, for information.
- Two or more CSP problems on a page are raised as one `Content-Security-Policy weaknesses` finding at the worst level, listing each problem with its level and the policy once. HSTS problems are grouped the same way as `Strict-Transport-Security weaknesses`. A single problem keeps its own title.
- Landing page and every login, account and password reset page, with differences between them.
- `Insufficient site isolation against Spectre` (INFO): Cross-Origin-Opener-Policy not `same-origin`, Cross-Origin-Embedder-Policy not `require-corp` or `credentialless`, or Cross-Origin-Resource-Policy missing or invalid on HTML pages. Each problem is a numbered line.
- Requests: none.
- Limits:
    - The CSP bypass list covers common hosts, not every JSONP endpoint.
    - Pages behind authentication are only seen with `--cookie`.

## CookieGoblin `--cookies`

- Every cookie from `Set-Cookie` (including on redirects) and every cookie set by JavaScript in the browser.
- Secure, HttpOnly, SameSite, lifetime, Domain, Path, duplicates, `__Host-` and `__Secure-` rules, judged against the cookie's likely purpose (session, CSRF, analytics, preference, load balancer).
- Problems are grouped per site: `Session cookies with missing or weak attributes` (LOW, or INFO when only SameSite, lifetime or scope is left) and `Other cookies with missing or weak attributes` (INFO). Each cookie has a line with everything wrong with it.
- `Remember me option on login form` (LOW): a form with a password field and a checkbox named or labelled remember me, keep me signed in, stay logged in or remember this device. Read from fetched HTML and from the browser's DOM, so script-built login pages count.
- `Password field allows autocomplete` (INFO): a password field without `autocomplete="off"` or `"new-password"`, on the field or its form. Informational because most browsers now ignore autocomplete=off on login forms.
- `Session token in URL` (MEDIUM): `;jsessionid=` or session-style query parameters (`PHPSESSID`, `sessionid`, `sid` and similar) in links, form actions, redirects, final URLs and requests the browser made, on the target's host. Values are shown as their first 4 characters. socket.io and Engine.IO connection ids are left out.
- The manual check for cookies after login includes replaying the old session cookie after logout (session invalidation).
- Requests: none.
- Limits:
    - Cookies issued after login are not seen; this is always listed as a manual check.
    - Purpose is guessed from the name.
    - Chromium reports `SameSite=Lax` for cookies without the attribute, so Lax from the browser is not trusted.

## ClickjackGoblin `--clickjack`

- X-Frame-Options and CSP `frame-ancestors` on every HTML page fetched; meta and Report-Only `frame-ancestors` are ignored, as browsers ignore them.
- Browser confirmation: each browsed page is loaded in an iframe on a local page and recorded as framed, blocked or broke out. The result is added to `Page can be framed (no clickjacking protection)`, one finding for every such page. `Framing confirmed in Chromium` is its own finding only when the headers looked safe.
- Any frameable page is LOW. The session cookie's SameSite value is noted, because Lax or Strict makes authenticated clickjacking unlikely.
- Gives a PoC HTML snippet to open locally.
- Requests: none (up to 4 browser loads).
- Limits:
    - Chromium blocks frame-busting navigation from cross-origin frames, so scripts that try to break out show as blocked attempts.
    - Results reflect current Chromium, not older browsers.

## CacheGoblin `--cache`

- Cache-Control, Pragma, Expires and Vary on login, account, password reset and API responses, judged by what the page contains (password form, anti-CSRF token, session cookie).
- When none of those pages is found, the landing page is checked instead and every problem is INFO, titled `Landing page ...`.
- Two or more different problems are one `Caching weaknesses on sensitive pages` finding, a numbered line each, naming the pages with nothing wrong too. A single problem keeps its own title.
- With `--cookie`: compares the authenticated and anonymous responses for the same pages.
- Requests: up to 4 with `--cookie`, otherwise none.
- Limits:
    - Cannot see what intermediary caches actually store.

## CompressionGoblin `--compression`

- Content-Encoding on the landing and sensitive pages. One finding per site: `BREACH conditions may be present` (INFO) when a compressed response also holds a secret token, with the pages, otherwise `HTTP compression enabled (<encoding>)` (OBSERVATION).
- Requests: none.
- Limits:
    - Does not test reflection, so BREACH is never confirmed.

## CORSGoblin `--cors`

- Probes the landing page and up to 4 API URLs with `https://probegoblin.invalid`, `null`, a prefix-match origin and a suffix-match origin (including the port when it is not the default).
- Reflected or `null` origins with credentials, wildcards, missing `Vary: Origin`, status changes. One finding per kind of problem, listing the URLs. A URL that reflects any origin is raised for that only, with `null` and `Vary: Origin` as part of it.
- Reflected origins with credentials are MEDIUM, as ProbeGoblin does not see what the response holds. Raise to HIGH by hand if it carries personal, account or other sensitive data, or tokens that act on the user's behalf.
- Requests: up to 20.
- Limits:
    - Only paths in the page store are probed.
    - Confirming data exposure needs an authenticated request, given as a manual step.

## RedirectGoblin `--redirects`

- Plain HTTP to HTTPS (permanent, same host), HTTPS to HTTP downgrades, loops, long chains, hostname canonicalisation.
- Mixed content from the HTML and from the browser's console and network log, as one `Active mixed content` (MEDIUM) and one `Passive mixed content` (LOW) finding. What Chromium really requested is marked.
- Lists redirect-style parameters (`next`, `url`, `redirect_uri`, `returnUrl` and similar) as manual checks. Never tests them.
- `Basic authentication over unencrypted HTTP` (HIGH) and `Digest authentication over unencrypted HTTP` (MEDIUM): a 401 with that `WWW-Authenticate` scheme on any plain HTTP response seen, including the HTTP check.
- Requests: 1 plus same-host redirects.
- Limits:
    - HTTPS is not checked for an `http://` target, because it is outside the target given.

## HostGoblin `--host`

- `Host: probegoblin.invalid` and `X-Forwarded-Host: probegoblin.invalid` on the landing page; reflection in Location, headers, canonical tags, links, scripts or body.
- Requests: 2.
- Limits:
    - Cache poisoning and reset link poisoning are not tested; manual steps cover them.

## DisclosureGoblin `--disclosure`

- `/.git/HEAD`, `/.env`, `/.DS_Store`, server-status and server-info, phpinfo, `web.config`, cross-domain policies, backup archives, configurable in the config file.
- Also `/.svn/wc.db`, `/.hg/requires`, `/debug/pprof/` and `/docker-compose.yml` (MEDIUM), `/metrics`, `/composer.lock`, `/package.json` and `/Dockerfile` (LOW). `docker-compose.yml` is HIGH when it holds a written password or key, which is masked; a `${VARIABLE}` or `_FILE` path does not count.
- Tech path packs (WordPress, Drupal, Joomla, Spring Boot, Laravel, Symfony, ASP.NET) when the technology is detected or seen in responses.
- `Admin interface reachable` (MEDIUM): 20 admin and management paths (`/admin`, `/administrator/`, `/wp-admin/`, Tomcat Manager and Host Manager, phpMyAdmin, Adminer, Jenkins, WebLogic, JBoss, Felix, Solr, Kibana, Grafana, Umbraco, TYPO3, Sitecore and others). A 401 counts as reachable. A 200 counts only when it is not the not-found page or the home page and shows a login form or the product's name in its title. 403 is not raised.
- Content is confirmed (for example `ref:` in `.git/HEAD`, `KEY=value` lines in `.env`) and compared with three not-found baselines before anything is reported. At most 4 KB of each file is read (64 KB for `package.json`, `composer.lock` and `docker-compose.yml`); the heap dump is checked with HEAD only.
- Every stored response is scanned for stack traces, debug pages, internal paths, default pages and directory listings (Apache, nginx, Python and Express). API paths are scanned when they answer with an error. The same problem on several pages is one finding listing the pages.
- One GET to the malformed URL `/%c0`, which some frameworks answer with a debug page. A plain error page raises nothing.
- Source maps confirmed with a 1 KB read; security.txt parsed against RFC 9116.
- Requests: about 45 to 60.
- Limits:
    - Fixed path lists, no brute forcing.
    - A 403 on a dotfile is only reported when the not-found baseline differs.

## RobotsGoblin `--robots`

- Interesting robots.txt and sitemap entries (admin, backup, staging, dev, internal, API, config, ftp, logs, dump, export, database and similar; the short names count only as whole words, so `/blog` and `/login` do not), with the status each returned. Off-host entries are listed and never requested.
- Requests: none.

## APIGoblin `--api`

- Swagger and OpenAPI documents (title, version, path and operation counts), Swagger UI, GraphiQL, API version disclosure, verbose JSON errors.
- GraphQL introspection with one GET query, never POST.
- Requests: 1.
- Limits:
    - Only the configured API paths, and API pages from `--urls`, are checked.
    - A server that rejects GET queries is reported as not assessed.

## LeakGoblin `--leaks`

- Same-host and third-party JavaScript, HTML and headers already collected: AWS keys, Google API keys, Stripe keys, Slack and GitHub tokens, private keys, JWTs, generic secret assignments, cloud storage buckets, internal hosts and private IPs, email addresses, and API endpoints for testing.
- Keys that can be public by design (Google browser keys, Stripe publishable keys) are manual checks.
- One finding per kind of secret and place, for example `JWT in headers`: every value found (masked to its first 4 characters) is listed with the header or line and the URL, up to 10, then a count. A token that changes on every response is one finding, not one per endpoint.
- Endpoints in JavaScript and HTML are listed, not requested. With `--endpoints`, each gets one GET without a cookie or credential header (see [usage](usage.md#endpoints-found-in-javascript) for what is left out and the warning), and a table gives its status, content type, size and result:
    - `Data returned without logging in` (MANUAL CHECK): a 200 JSON response with records, or an object with an id, email or username, that is not the not-found page. Field names and the record count are shown, never values.
    - `Sensitive fields returned without logging in` (LOW): the same, when a field name looks like email, password, token, role, phone, address or similar.
    - Settings, version and health responses are not raised unless they hold a password or secret field. Anti-CSRF tokens do not count.
    - Stack traces and verbose errors use DisclosureGoblin's and APIGoblin's rules and titles.
    - 401 and 403 are the right answer: counted under the table, not raised.
- Requests: none, or up to 20 with `--endpoints`.
- Limits:
    - A public endpoint such as a product list is a manual check too: only you can say what is meant to be public.
    - Pattern matching; generic matches can be false positives. In JavaScript an internal hostname counts only in a string, a URL or a comment line, so properties such as `options.internal` are not listed.
    - Third-party JS is only scanned when the browser stage runs.

## JSGoblin `--javascript`

- Runtime: 176 libraries read from the live page by property reads only; 131 of the expressions are verified in Chromium against the real npm packages, the rest are labelled "expression not verified".
- Static: RetireJS signatures for CDN URLs, version banners, code signatures and file hashes, on same-host and third-party scripts. Whole files are scanned, up to `max_js_bytes`.
- webpack license files: when a bundle says `For license information please see main.js.LICENSE.txt`, that file is fetched (up to 10) and scanned, as it holds the banners minification removed from the bundle.
- Scripts are taken from the landing page and the other pages fetched, following `<base href>` on the same host. A single page app's catch-all page is not a source: its relative script paths do not exist.
- `Some JavaScript files not scanned` (NOT ASSESSED) lists same-host scripts over the `max_js_files` limit (30), scripts that failed to fetch, scripts that returned an HTML page instead (a login redirect or an app's catch-all page), and discovery that stopped before scripts were fetched.
- For each library: detected version and method, latest version, its release date and where it came from, end of life (endoflife.date), CVEs with affected range, fixed version, CVSS, EPSS and CISA KEV (OSV first, then GitHub and Snyk when configured). Outdated and known vulnerability are separate statuses.
- Latest version: read live at each scan from the source that publishes the library, so new releases show without updating ProbeGoblin.
    - npm registry for most libraries: the `latest` tag, or the highest stable release when that tag points at a pre-release. Packages too large to download whole (Next.js, Firebase) use npm's record of the latest release, without its date.
    - GitHub releases, else the highest version tag across every page of tags (up to 30 pages), for projects whose npm package is not their own (MooTools, Prototype, easyXDM, SWFObject, WOW, DWR), and npm's renamed package where the project moved (Ext JS as `@sencha/ext`, CKEditor 4 as `ckeditor4`). The list is `probegoblin/data/latest_sources.toml`, refreshed by `probegoblin update`.
    - SheetJS stopped publishing to npm at 0.18.5; its latest shows as `0.20.3 or later` with the date it was checked and its CDN address.
    - A source that stops answering (a repository moved, for example) leaves latest Unknown, never a guess.
    - A package its maintainers deprecated, or one replaced by another (popper.js by `@popperjs/core`, Fancybox 3 by `@fancyapps/ui`, raven-js by `@sentry/browser`), counts as outdated even at its last release. The finding says what replaced it and Fix says to move to it; the Markdown table's Latest version says `Replaced by ...` or `Deprecated`.
    - The JavaScript libraries table's Latest column gives the release, its date and source, for example `4.1.0 (2026-11-17, npm)`. Findings name the source only when it is not npm.
    - Every upgrade line in Fix ends with a link to where to get the latest release, in the grouped finding and in single library findings, for example `jQuery: upgrade to 3.5.0 or later (latest 4.1.0): https://jquery.com/download/`. The fixed version and the latest are both named, as the fix is often in the release line already in use.
        - The link is the project's own download page for common libraries (the `download` key in `latest_sources.toml`: jQuery, jQuery UI, Bootstrap, AngularJS, Vue, React, Moment.js, Lodash, DOMPurify, Select2, DataTables, Chart.js, TinyMCE and CKEditor). A `download` key does not change where the latest version is read from.
        - Otherwise it is the source the latest version came from: the project's GitHub releases, or its tags when it publishes no releases, SheetJS's CDN, or the npm page of the package that was looked up.
        - A replaced library links to its successor. A deprecated one with nothing to replace it says to move to a maintained alternative and has no link.
        - A link is never split across lines. One too long for its column gets a line of its own in the terminal and in `--save`.
- When no online source answers (a client network with restricted outbound access, for example), CVEs come from the RetireJS data bundled with ProbeGoblin, marked `RetireJS (offline)` in the table and in each finding. Levels then come from RetireJS's own low, medium and high ratings, as it has no CVSS scores, and newer advisories may be missing.
- When nothing at all could check a version, the CVEs column shows `? (lookup failed)`, the status says `CVEs not checked`, and the library is NOT ASSESSED rather than passed. "No known vulnerability matched" only appears when a source actually answered.
- Failed lookups are listed together in one `Vulnerability lookups` (NOT ASSESSED) finding, a line per source.
- File banners: the opening comment of each script, and `/*! */` and `@license` comments inside bundles, such as `bootbox.js 5.5.2`, `Magnific Popup - v1.1.0 - 2016-02-20` or a `Version: 5.0.3` line under the library's name. The name and version must come from the same comment, and a version said to be required, included, based on or a licence's is never taken. Used only for libraries with no runtime or RetireJS version. The method shows as `file banner`.
- Every JavaScript library Wappalyzer's fingerprints detect is listed. One whose version nothing can read is `<name>: version unknown`, never a guess. Two or more are one `JavaScript libraries with no version found` finding, a line each.
- retire.js second opinion: when the `retire` command is installed, it scans copies of the scripts already collected, under neutral file names, with `--deep`, which also reads minified code. Results are merged by npm package and show `retire.js` as a method. When it is not installed or fails, `retire.js second opinion` (NOT ASSESSED) says why.
- Wappalyzer handoff: when Wappalyzer's fingerprints (the same set TechnologyGoblin uses) read a version for a JavaScript library from a script URL or a JS property, and JSGoblin's own rules found no version for it, that version is assessed like the rest. The name is mapped to its npm package (`probegoblin/data/wappalyzer_npm.toml`, or the js_runtime.yaml entry of the same name). Libraries outside Wappalyzer's JavaScript categories count too when they map to an npm package (DPlayer is a video player, TinyMCE a rich text editor). Libraries with no known package, from Wappalyzer or a banner, are listed in one `Library versions not looked up` (NOT ASSESSED) finding. A version JSGoblin found itself is never replaced.
- A version in a library's own file name (`slick-1.8.1.min.js`) or in the folder named after it (`slick/1.8.1/slick.js`) is used when nothing better gives one. When the file does not state it too, it is marked unconfirmed, so a known vulnerability is a MANUAL CHECK. Only known library names count, never `app-1.2.3.js` or a folder that could be the site's own version.
- A version elsewhere in a script URL (`?ver=4.1.4`) counts only once the file itself holds it. When the file is read again and does not, the version is dropped and the library shows `Unknown`, with the URL's version as a hint.
- `Outdated JavaScript libraries`: every confirmed library that is outdated, end of life or has known vulnerabilities is one finding, written as a report entry, at the worst level among them. Observed has a line per library (version, file, latest release, fixed version, end of life) and its top 3 advisories on one line each (ID, level and CVSS, short description), worst first. Fix gives the upgrade for each library, and Reproduce one command per library. How each version was detected and confirmed stays in the JavaScript libraries table. Unconfirmed libraries stay as their own MANUAL CHECK findings until confirmed.
- A library found in several versions (for example a private copy compiled into a bundle next to the page's global copy) is not a mistake: each copy is loaded and each is checked. The version the runtime check read is the global copy; the others are marked with their file and `global copy is X`, and a current copy not in the finding is listed as `also loaded: X (global, current)`. The Markdown table puts them on one row: `3.3.1 (/js/app.js), 3.7.1 (global)`, with latest and CVEs per version.
- `JavaScript library CVEs` table: every advisory for those libraries, with level, CVSS, affected range, fixed version, EPSS, CISA KEV and source.
- In the HTML report the finding has a Markdown row under Reproduce with a Copy button: one row per library with Library, Installed version, Latest version and CVEs, ready to paste into a report. Latest version says Unsupported when the installed release line is end of life (with the latest release in brackets when known). CVEs lists every CVE worst first, counts advisories without one, and says None known or CVEs not checked when there are none.
- A version taken from a URL path (for example `/static/3.1.0/lodash.min.js`) gives way to the file's own banner when they disagree.
- A banner paired with a version from the next bundled module (a webpack module boundary between them) is ignored.
- Second look: every detected version is checked again the way its reproduce step does it, before it is reported.
    - Banner, code signature and file hash: the same-host file is fetched again with the same cookies and headers, and must still match. Third-party files are checked from a second browser visit to the page that loaded them; they are never requested directly.
    - Runtime: the page is loaded again in a fresh browser and the expression must return the same version.
    - URL path version: confirmed only when the file's own banner agrees.
    - File name, `?ver=` and Wappalyzer script URL versions: confirmed when the file fetched again holds the version; Reproduce greps for the text around it. For a file name the file does not back up, Reproduce greps the page for the name.
    - File banner: the file fetched again must state the same version. For retire.js, it must still hold the version it read.
    - Wappalyzer JS property: the page is loaded again and the property must give the same version.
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

## MethodsGoblin `--methods`

- `OPTIONS` to the landing page and API paths; `Allow`, `Public`, `DAV` and `Access-Control-Allow-Methods`.
- PUT, DELETE, TRACE, CONNECT, PATCH and WebDAV methods are listed as `Manual check: advertised, not tested`. They are never sent.
- nmap is not used: its http-methods script always sends POST and a random method.
- Requests: up to 5.
- Limits:
    - Advertised methods are often rejected in practice.

## TLSGoblin `--tls`

- `testssl --jsonfile <tmp> <url>` with testssl's default checks (plus `--ip` when pinned). Protocols, ciphers, forward secrecy, certificate, renegotiation, TLS compression and vulnerability checks, grouped, with testssl's own ratings.
- The TLS table shows each group once, in testssl's order, with plain check names. Ratings and results use testssl's own terminal colours: CRITICAL bold red, HIGH red, MEDIUM yellow, LOW bold yellow, WARN magenta, OK green, INFO plain. Each group name takes the colour of its worst rating.
- Wildcard certificates (`*.` in the common name or subjectAltName) are flagged as `Wildcard certificate in use` (INFO), with a `FLAG` row in the table, in testssl's bold cyan for hints. testssl's own note, `cert_trust_wildcard` (LOW), is not repeated.
- Each finding's "Why it matters" ends with a rating line, for example `Rating: testssl.sh CRITICAL (bold red), raised here as MEDIUM.` ProbeGoblin's levels for TLS:
    - An untrusted chain is MEDIUM, or LOW when the chain ends at a private CA (testssl's `self signed CA in chain`), as that is expected on internal services.
    - An expired certificate is MEDIUM; one close to expiry is INFO.
    - Heartbleed and Winshock are CRITICAL; SSLv2, SSLv3, NULL, anonymous and export ciphers, CCS, Ticketbleed, ROBOT and DROWN are HIGH.
    - A missing CAA record is OBSERVATION. No forward secrecy, no post-quantum key exchange, and other forward secrecy details testssl rates LOW, are INFO.
    - Anything not listed keeps testssl's rating.
- Everything testssl rates LOW or worse is shown. A check ProbeGoblin does not know, for example one a newer testssl adds, goes in the group `Other` with testssl's rating. HSTS, HPKP, BREACH, cookie flags and the security header list belong to other Goblins; `cert_caIssuers` and `overall_grade` repeat the trust finding and the summary line.
- With several IPs or certificates each is assessed. A result that is the same on all of them is one finding and one table row, saying where (`on all 2 IPs, certificate 1 and certificate 2`). The IP column shows only when the IPs differ.
- The CAA record, key usage, session ticket lifetime, signature algorithms, post-quantum key exchange, F5 BIG-IP cookie, Age header, private IP in a header and redirect to plain HTTP appear only when rated. The last two are left to LeakGoblin and RedirectGoblin when those raised them.
- `--testssl-json <folder>` keeps testssl's raw JSON for each target, also after a timeout.
- Weak cipher findings (NULL, anonymous, export, LOW, 3DES and obsoleted CBC groups, and each weaker cipher) are grouped into one `Weaker ciphers offered` finding at the worst level, one line each. SWEET32, BEAST, LUCKY13, RC4 and FREAK join it, and POODLE joins `SSLv3 offered`, as they need those ciphers or that protocol and have the same fix. When testssl raises only the attack, it is a finding of its own.
- Requests: none from ProbeGoblin (testssl makes its own connections).
- Limits:
    - testssl tests every IP the hostname resolves to, which can take a long time behind a CDN.
    - HSTS and BREACH results are left to HeaderGoblin and CompressionGoblin.

## IPGoblin `--direct-ip`

- `GET http://<ip>/` and `GET https://<ip>/` for up to 4 resolved IPs, compared with the hostname's response.
- Requests: up to 8.
- Limits:
    - Only the resolved IPs are tried, not origin servers hidden behind a CDN.

## WAFGoblin `--waf`

- `wafw00f <url>`, runs last. Corroborated with CDN and WAF headers and cookies already seen (Cloudflare, CloudFront, Akamai, Imperva, Sucuri, Fastly, F5 and others).
- Reports "No WAF identified by wafw00f", never "no WAF".
- Requests: none from ProbeGoblin (wafw00f sends its own).
- Limits:
    - wafw00f cannot be pinned, so it is skipped with `--ip`.
    - Many WAFs are not fingerprinted.

## GradeGoblin `--grade`

- One header grade per target, scored the way Mozilla's HTTP Observatory does: start at 100, apply each test's penalty, and add bonuses only when the score is already 90 or more. Grades A+ to F use the Observatory's boundaries.
- Tests and score changes follow the published Observatory grader (`@mdn/mdn-http-observatory` 1.4.8): Content Security Policy, cookies, CORS, redirection, Referrer Policy, HSTS, Subresource Integrity, X-Content-Type-Options, X-Frame-Options (or CSP frame-ancestors) and Cross-Origin-Resource-Policy.
- Shown in the target's summary panel, as a row in the multi-target overview grid, in the HTML report and JSON, and as a table listing every test with its result and score change.
- An `OBSERVATION`, not a finding to report: the other Goblins carry the detail and the levels.
- Requests: up to 2 (the landing page with an `Origin` header for the CORS test, and `http://<host>/` when RedirectGoblin did not already fetch it).
- Limits:
    - HSTS preloading and certificate validity are not checked, so their results never apply. The live Observatory can score a preloaded site 5 higher.
