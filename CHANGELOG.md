# Changelog

All notable changes to ProbeGoblin are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.5] - 2026-12-22

One finding per problem: what used to repeat for every page, cookie, IP or certificate is now raised once, listing where it was seen.

### Changed

- Cookie problems are two findings per site instead of one per cookie and attribute: `Session cookies with missing or weak attributes` (LOW, or INFO when only minor points are left) and `Other cookies with missing or weak attributes` (INFO). Each lists every cookie with what is wrong with it, and Fix says which cookies each line is for. They replace the `Cookie <name> ...` and `Session cookie <name> ...` titles.
- `Page can be framed (no clickjacking protection)` is one finding for every such page, and says which ones Chromium confirmed. `Framing confirmed in Chromium` is raised only when a page was framed although its headers looked safe.
- HTTP compression and BREACH are one finding: `BREACH conditions may be present` when a compressed response holds a secret, listing the pages, otherwise `HTTP compression enabled`.
- CORS is one finding per kind of problem, listing the URLs. A site that reflects any origin is raised for that only: accepting `null` and a missing `Vary: Origin` are part of it, so `Reflected CORS response without Vary: Origin` is gone.
- `Active mixed content` and `Passive mixed content` cover both the HTML and what Chromium requested, on every page. The `... seen by the browser` titles are gone.
- Different caching problems are one `Caching weaknesses on sensitive pages` finding (`... on landing page` when only that was checked). A single problem keeps its title. `Inconsistent caching policy across sensitive pages` is gone; pages with nothing wrong are named in the finding instead.
- Two or more headers that name software are one `Software disclosed in response headers` finding, LOW when any gives a version. A single one keeps its title.
- `Remember me option on login form`, `Password field allows autocomplete`, `Risky methods advertised, not tested` and `Direct IP access possible, serves the same application` are raised once per site.
- SWEET32, BEAST, LUCKY13, RC4 and FREAK join `Weaker ciphers offered`, and POODLE joins `SSLv3 offered`, when testssl raises both. On their own they keep their titles.
- Two or more JavaScript libraries with no version are one `JavaScript libraries with no version found` (OBSERVATION) finding, a line each. A single one keeps `<name>: version unknown`.
- A version in a library's own file name (`slick-1.8.1.min.js`) or folder (`slick/1.8.1/slick.js`) is used even when the file does not state it. It is marked unconfirmed, and anything it would mean at LOW or worse is a MANUAL CHECK.
- A testssl result that is the same on every IP or certificate is one finding and one table row, not one each. The IP column shows only when the IPs differ.
- `Insufficient site isolation against Spectre` is INFO, `security.txt not present` and `No DNS CAA record` are OBSERVATION. Missing forward secrecy and post-quantum key exchange are INFO, as are other forward secrecy details testssl rates LOW.
- `Cross-origin and permissions headers` is now `Permissions-Policy header`, as the cross-origin headers are in the Spectre finding.

### Removed

- `CORS results for API paths`, which only pointed at CORSGoblin's findings.

### Fixed

- `Certificate does not match the hostname` (MEDIUM) was raised for a certificate that matches, when the server has several certificates and the match is through a wildcard. testssl names that note `cert_trust <hostCert#1>_wildcard`, which was read as the hostname check.
- testssl's `cert_trust_wildcard` was raised as a LOW under `Other`, repeating `Wildcard certificate in use`.
- A certificate that names the host only in its common name was said not to match. It is now `Certificate names the host in its common name only`.
- Images and media Chromium requested over HTTP were raised as active mixed content (MEDIUM). They are passive (LOW).
- A port in the URL could be read as a library version, for example Select2 `8443` from `https://host:8443/js/select2.min.js`.
- jQuery Validation was not recognised by its file name, `jquery.validate`.
- Properties in JavaScript such as `this.options.resolve.internal` were listed as internal hostnames, documentation addresses such as 198.51.100.42 as private ones, and pieces of minified code as generic secrets.
- A CSP with a nonce was a separate finding for every page, as the nonce changes on each response.
- `Set on` for cookies listed the made-up URLs of the not-found check.

## [0.1.4] - 2026-12-22

### Added

- `--endpoints`: one GET, without a session, to each API endpoint found in JavaScript and HTML, up to 20 per target (`max_endpoints`). A table gives each endpoint's status, content type, size and result, and why any was left out. New findings `Data returned without logging in` (MANUAL CHECK) and `Sensitive fields returned without logging in` (LOW) name the fields and count the records, never the values. Off by default, as some applications change data on a GET.
- `--urls <file>`: also check a list of pages, such as Burp's "Copy URLs in this host", up to 30 per target (`max_urls`), with the session as normal. Pre-flight says how many are used and why the rest are not.
- `--testssl-json <folder>`: keep testssl's raw JSON, one file per target, including when it times out.
- DisclosureGoblin checks `/metrics`, `/.svn/wc.db`, `/.hg/requires`, `/debug/pprof/`, `/composer.lock`, `/package.json`, `/docker-compose.yml` and `/Dockerfile`, each confirmed by its content, and requests one malformed URL (`/%c0`) to see whether the error page shows debug output.
- JavaScript library versions are read from the files' own banners, for example `bootbox.js 5.5.2` or a `Version: 5.0.3` line under the library's name. The method shows as `file banner`. A version the banner gives for another library or a licence is never used.
- Optional retire.js second opinion on JavaScript libraries, when the `retire` command is installed (`npm install -g retire`), with its time limit in the config file.
- npm packages for about 100 more library names, including typeahead.js, Inputmask, intl-tel-input, Bootstrap Table, Lightbox, iCheck and Selectize, each checked against npm.
- Every upgrade line in Fix ends with a link to where to get the latest version, in `Outdated JavaScript libraries` and in single library findings, for example `jQuery: upgrade to 3.5.0 or later (latest 4.1.0): https://jquery.com/download/`.
    - Common libraries (jQuery, jQuery UI, Bootstrap, AngularJS, Vue, React, Moment.js, Lodash, DOMPurify, Select2, DataTables, Chart.js, TinyMCE and CKEditor) link to their own download page, set by the new `download` key in `latest_sources.toml`. The key does not change where the latest version is read from.
    - Others link to where the latest version came from: the project's GitHub releases (its tags when it publishes no releases), SheetJS's CDN, or the npm page. A replaced library links to its successor.
    - Links are clickable in the HTML report and are never split across lines there, in the terminal or in `--save`.
- Wappalyzer's `xhr` and `css` fingerprints, from the requests and stylesheets the browser already loaded.
- Pre-flight says when the RetireJS or webappanalyzer data is more than 30 days old, and when the estimate is over the request cap.

### Changed

- RobotsGoblin also picks out ftp, logs, dump, export, database and similar names. Short names count as whole words, so `/blog` and `/login` no longer match `log`.
- The same stack trace or error page on several pages is one finding listing the pages.
- RetireJS and webappanalyzer data refreshed.

### Fixed

- Every JavaScript library Wappalyzer detects now reaches JSGoblin. One detected without a version, such as Bootbox.js from `/js/bootbox.min.js`, was dropped and never appeared in the JavaScript libraries table; it is now versioned from its banner or listed as `version unknown`.
- Express directory listings (`listing directory /ftp`) and Node.js stack traces in Express's HTML error pages were not recognised, and API paths that answered with an error page were never read for stack traces.
- Scripts were taken from a single page app's catch-all pages, where their relative paths are wrong, so up to 30 requests went to URLs that do not exist, the real scripts on other pages could be crowded out, and `Some JavaScript files not scanned` listed them. Catch-all and not-found pages are no longer script sources.
- `<base href>` is followed when links and scripts are resolved. A base on another host makes them third-party scripts, which are never requested.
- testssl results whose check was not in a known group were dropped even when rated, such as `DNS_CAArecord`, `cookie_bigip_f5`, `ipv4_in_header` and `cert_ocspRevoked`, as was every certificate check on a server with several certificates. All results rated LOW or worse are now shown, unknown ones under `Other`. testssl 3.2's post-quantum key exchange check (`FS_KEMs`, rated MEDIUM when a server offers none) is one of them.
- A deprecated library with nothing to replace it was told to upgrade when it had a known vulnerability. Fix now says to move to a maintained alternative, without a link.
- Single library findings ignored that a library had been replaced or deprecated, and told the reader to upgrade it. They now use the same line as the grouped finding.
- `probegoblin update` never refreshed `wappalyzer_npm.toml` and `latest_sources.toml`, although 0.1.3 said it did.
- RetireJS's lodash pattern could not be compiled in Python and was dropped silently. It now works, a test covers every bundled pattern, and `probegoblin update` names any it cannot use.
- A script's license file under `/api-docs/` was treated as an API page and reported for caching and CORS.

## [0.1.3] - 2026-12-21

### Changed

- `Outdated JavaScript libraries` reads as a report entry: a line per library with its version, file, latest release and fixed version, and its top 3 advisories on one line each, worst first. Detection and confirmation detail is no longer repeated there; it stays in the JavaScript libraries table. Fix gives one upgrade line and Reproduce one command per library.
- New `JavaScript library CVEs` table with every advisory for those libraries: level, CVSS, affected range, fixed version, EPSS, CISA KEV and source.
- Advisories without a CVE show as `No CVE (RetireJS)`.
- HTML report: `Outdated JavaScript libraries` has a Markdown row under Reproduce with a table ready to paste into a report: Library, Installed version, Latest version (Unsupported when the installed line is end of life) and CVEs, one row per library. Every table has a Copy as Markdown button. The JSON carries the same table in the finding's `markdown` field.
- A library loaded in more than one version (for example a private jQuery compiled into a bundle next to the page's global jQuery) says where each copy lives: the finding marks the global copy and names it on the others, and the Markdown table has one row per library listing each version with its location, with latest and CVEs per version.
- HTML report: multi-line Fix text keeps its line breaks.

### Added

- Runtime detection for Parsley.js, iScroll, Quasar, Vuetify and Lazy.js, each checked in Chromium against the real npm package (176 libraries, 131 verified).
- Every JavaScript library's latest version comes from the source that publishes it, read live at each scan: npm for most, GitHub for projects whose npm package is not their own (MooTools, Prototype, easyXDM, SWFObject, WOW, DWR), npm's renamed package where a project moved (Ext JS, CKEditor 4), and a checked release for SheetJS, which left npm. The JavaScript libraries table shows each latest with its date and source.
- Deprecated and replaced packages (popper.js, Fancybox 3, raven-js, Materialize, Twemoji, Plyr, iScroll and others npm marks deprecated) count as outdated even at their last release, and say what replaced them.

### Fixed

- JavaScript libraries Wappalyzer's fingerprints could version but JSGoblin's own rules could not (imagesLoaded, Typed.js and about 200 others, often versioned from a `?ver=` script URL or a JS property) were never looked up or reported. JSGoblin now takes those versions when it has none of its own for the library, maps the name to its npm package, and assesses them like the rest. The table shows the method as `Wappalyzer (script URL)` or `Wappalyzer (JS <property>)`. Libraries in other Wappalyzer categories (video players, editors, maps) count too when they map to an npm package.
- A version from a script URL or filename is confirmed when the file itself holds it, and dropped when the file is read again and does not (WordPress themes often put their own version in `?ver=`). The library then shows its version as Unknown, with the URL's version as a hint.
- Libraries Wappalyzer versioned that have no known npm package are listed in one `Library versions not looked up` (NOT ASSESSED) finding instead of disappearing.
- The runtime check read Underscore.js's `_.VERSION` as Lodash's on any page with Underscore loaded (WordPress ships it), so Underscore was reported as an old Lodash with Lodash's CVEs. A version read from the same global as an entry's `detect` property now counts only when that property is there.
- A latest version read from a project's GitHub tags (when it has no usable release) came from the first 100 tags only. GitHub lists tags by name, not date, so a project with more tags could show an old release, for example 9.9 instead of 10.6. Every page of tags is read, up to 30 pages, and a failure on any page leaves latest Unknown with the source named rather than a partial answer.
- npm documents over 15 MB (Next.js, Firebase, hls.js, Handsontable) were rejected, so those libraries had no latest version. npm's record of the latest release is used instead.
- An npm `latest` tag that points at a pre-release (pickadate 5.0.0-alpha.3) made every stable release look outdated. The highest stable release is used instead.
- TechnologyGoblin no longer sends UI frameworks such as Bootstrap to the NVD lookup for server-side versions; JSGoblin looks those up.

## [0.1.2] - 2026-12-16

### Changed

- Outdated, end of life and vulnerable JavaScript libraries are one finding, `Outdated JavaScript libraries`, at the worst level among them, listing each library with its version, latest release and CVEs, and the upgrade for each. Unconfirmed libraries stay separate MANUAL CHECK findings.
- Advisory summaries in library findings are shortened, and advisories without a CVE are labelled as such.

### Fixed

- A secret that differs on every response, such as a JWT in a response header, was raised once per endpoint. Each kind of secret in each place is now one finding (for example `JWT in headers`) listing every masked value with its header or line and URL, up to 10, then a count.

## [0.1.1] - 2026-12-12

### Changed

- New goblin mascot beside the title, converted from the owner's artwork to braille with its shapes filled in, and its staff in bright orange reaching for the title.
- The banner needs a wider terminal for the title beside the goblin: 147 columns for the title on one line, 109 for "Probe" over "Goblin", 68 for the goblin alone. The tagline moves to the left edge when it would not fit under the title.
- README screenshots and the sample report redone with the new banner, from a fresh scan of OWASP Juice Shop.

## [0.1.0] - 2026-12-10

First release.

### Scanning

- Nineteen Goblins: technology fingerprinting, security headers, cookies, clickjacking (confirmed by framing in Chromium), caching, compression and BREACH, CORS, redirects and mixed content, Host header reflection, disclosure and admin interfaces, robots and sitemaps, API documentation and GraphQL, secrets and leaks, JavaScript libraries, HTTP methods, direct IP access, header grade, TLS (testssl.sh) and WAF (wafw00f).
- Safe by design: `GET`, `HEAD` and `OPTIONS` only, same host only, no crawling, no forms, action-like URLs never requested, a per-target request cap and a pre-flight summary before anything is sent.
- Browser stage in Chromium for runtime JavaScript, script-built pages, cookies set by script and mixed content.
- `--proxy` sends Python requests, the browser, wafw00f and whatweb through Burp or another proxy. Pre-flight explains an unreachable proxy, including WSL2 and VirtualBox, VMware or Hyper-V VMs with Burp on the Windows host.
- `--login` adds a login page at an unusual path, as a path for every target or a full URL for one.

### Findings

- Every finding has a severity (CRITICAL, HIGH, MEDIUM, LOW, INFO) or a status (MANUAL CHECK, OBSERVATION, OK, NOT ASSESSED), the evidence, why it matters, the fix and a reproduce command that is safe to run.
- Header grade per target, scored like Mozilla's HTTP Observatory (A+ to F).
- Passive checks common in UK web application reports: password fields that allow autocomplete, session tokens in URLs, Basic or Digest authentication over plain HTTP, insufficient site isolation against Spectre (COOP, COEP, CORP).
- JavaScript libraries are checked a second time before they are reported. A version nothing confirms becomes a MANUAL CHECK, and the reproduce command greps for exactly the text that matched.
- CVEs from OSV, with npm, endoflife.date, EPSS and CISA KEV, plus GitHub Advisories and Snyk when keys are set. When no online source answers, CVEs come from the bundled RetireJS data, labelled `RetireJS (offline)`. A failed lookup is never shown as a clean result.

### Output

- Terminal report with a per-target summary, and for several targets one assessment: an overview grid, each finding once with the targets it affects, and shared infrastructure.
- `--save` (text), `--json` and `--html`. The HTML report works offline, filters by level, target, module and text, switches between By finding and By target, and carries a Content-Security-Policy that allows only its own script.
- Supplied cookie and header values are masked in every output; secrets found in responses show only their first 4 characters.

### Project

- GitHub Actions CI on Python 3.11, 3.12 and 3.13: ruff, black, mypy and pytest.
- Releases are built from version tags by the release workflow.

[Unreleased]: https://github.com/eniat/probe-goblin/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/eniat/probe-goblin/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/eniat/probe-goblin/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/eniat/probe-goblin/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/eniat/probe-goblin/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/eniat/probe-goblin/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/eniat/probe-goblin/releases/tag/v0.1.0
