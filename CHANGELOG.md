# Changelog

All notable changes to ProbeGoblin are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.3] - 2026-12-20

### Changed

- `Outdated JavaScript libraries` reads as a report entry: a line per library with its version, file, latest release and fixed version, and its top 3 advisories on one line each, worst first. Detection and confirmation detail is no longer repeated there; it stays in the JavaScript libraries table. Fix gives one upgrade line and Reproduce one command per library.
- New `JavaScript library CVEs` table with every advisory for those libraries: level, CVSS, affected range, fixed version, EPSS, CISA KEV and source.
- Advisories without a CVE show as `No CVE (RetireJS)`.
- HTML report: `Outdated JavaScript libraries` has a Markdown row under Reproduce with a table ready to paste into a report: Library, Installed version, Latest version (Unsupported when the installed line is end of life) and CVEs, one row per library. Every table has a Copy as Markdown button. The JSON carries the same table in the finding's `markdown` field.
- HTML report: multi-line Fix text keeps its line breaks.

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

[Unreleased]: https://github.com/eniat/probe-goblin/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/eniat/probe-goblin/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/eniat/probe-goblin/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/eniat/probe-goblin/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/eniat/probe-goblin/releases/tag/v0.1.0
