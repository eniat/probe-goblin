# ProbeGoblin

[![CI](https://github.com/eniat/probe-goblin/actions/workflows/ci.yml/badge.svg)](https://github.com/eniat/probe-goblin/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/eniat/probe-goblin)](https://github.com/eniat/probe-goblin/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![Licence](https://img.shields.io/badge/licence-GPL--3.0--or--later-green)](LICENSE)

First-pass checks for authorised web application tests. One command runs nineteen focused checks ("Goblins") against a target and gives a report where every finding has a severity, the evidence, why it matters, the fix and a command to reproduce it. It complements Burp Suite and Nessus; it does not replace them.

> **Authorised use only.** Run ProbeGoblin only against systems you own or have written permission to test. It sends real requests and runs testssl.sh and wafw00f, which send their own. See [What it sends](docs/usage.md#what-it-sends) before using it on an engagement.

![Scan summary in the terminal](docs/images/terminal-summary.png)

![Findings with evidence, fix and reproduce commands](docs/images/terminal-findings.png)

![The HTML report](docs/images/html-report.png)

A full example report from a scan of OWASP Juice Shop is in [docs/sample-report.html](docs/sample-report.html): download it and open it in a browser.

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
- whatweb is optional, and so is retire.js (`npm install -g retire`), a second opinion on JavaScript libraries. Everything else missing is reported as `Not assessed` with the install command, never skipped silently.
- Kali blocks plain `pip install` into the system Python, so use pipx.
- Python 3.11 or later.

Upgrade:

```bash
pipx upgrade probegoblin
```

```bash
probegoblin update
```

## Quick start

```bash
probegoblin scan https://example.com
```

```bash
probegoblin scan -f targets.txt --save results.txt --json results.json --html report.html
```

```bash
probegoblin scan https://example.com --proxy http://127.0.0.1:8080
```

```bash
probegoblin scan https://example.com --urls burp-urls.txt --endpoints
```

- `--urls` also checks the pages in a list, such as Burp's "Copy URLs in this host". `--endpoints` requests the API endpoints found in JavaScript without a session; some applications change data on a GET, so [read this first](docs/usage.md#endpoints-found-in-javascript).
- Pre-flight shows the target, the Goblins that will run and the request estimate, then asks before anything is sent. `--yes` skips the question.
- Several targets read as one assessment: an overview grid, each finding once with the targets it affects, and shared infrastructure.
- Every option, the how-to guides (Burp, unusual login paths, reports, several targets) and exactly what is sent: [docs/usage.md](docs/usage.md).

## Goblins

| Goblin | Flag | Checks |
|---|---|---|
| TechnologyGoblin | `--tech` | Server, frameworks, CMS, CDN and integrations; version headers; favicon hash |
| HeaderGoblin | `--headers` | CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Spectre site isolation |
| CookieGoblin | `--cookies` | Cookie attributes and scope, remember me, password autocomplete, session tokens in URLs |
| ClickjackGoblin | `--clickjack` | X-Frame-Options and frame-ancestors, confirmed by framing in Chromium |
| CacheGoblin | `--cache` | Caching of login, account and API responses |
| CompressionGoblin | `--compression` | Compression and BREACH preconditions |
| CORSGoblin | `--cors` | Origin reflection, null origin, wildcards and credentials |
| RedirectGoblin | `--redirects` | HTTP to HTTPS, downgrades, mixed content, Basic or Digest auth over HTTP |
| HostGoblin | `--host` | Host and X-Forwarded-Host reflection |
| DisclosureGoblin | `--disclosure` | Exposed files, repositories and metrics, admin interfaces, error pages, source maps, security.txt |
| RobotsGoblin | `--robots` | Interesting robots.txt and sitemap entries |
| APIGoblin | `--api` | Swagger and OpenAPI docs, GraphQL, verbose API errors |
| LeakGoblin | `--leaks` | Secrets, endpoints (requested with `--endpoints`), buckets, internal hosts and emails in responses |
| JSGoblin | `--javascript` | JS library versions with CVEs, EOL and SRI, each detection checked twice |
| MethodsGoblin | `--methods` | Methods advertised by OPTIONS (never sent) |
| IPGoblin | `--direct-ip` | Direct access to each resolved IP |
| GradeGoblin | `--grade` | One header grade per target, scored like Mozilla's HTTP Observatory |
| TLSGoblin | `--tls` | testssl.sh: protocols, ciphers, certificate, vulnerabilities |
| WAFGoblin | `--waf` | wafw00f, corroborated with CDN and WAF headers |

Each Goblin's checks, levels, request count and limits: [docs/goblins.md](docs/goblins.md).

## Documentation

- [Usage](docs/usage.md): commands, options, how-tos, what it sends, results, API keys, configuration, development.
- [Goblins](docs/goblins.md): what each check looks at and how it decides.
- [Changelog](CHANGELOG.md) and [releases](https://github.com/eniat/probe-goblin/releases).
- [Security policy](SECURITY.md): reporting a vulnerability in ProbeGoblin.

## Licence

GPL-3.0-or-later. Copyright (C) 2026 Taine (github.com/eniat).

- webappanalyzer fingerprints: enthec/webappanalyzer, GPL-3.0.
- RetireJS repository: RetireJS/retire.js, Apache-2.0.
- CSP bypass lists: google/csp-evaluator, Apache-2.0.
- Header grade scoring: from Mozilla's HTTP Observatory grader (mdn/mdn-http-observatory, MPL-2.0); the scores are reimplemented, no code is copied.
- wafw00f (BSD-3-Clause), testssl.sh (GPL-2.0), whatweb (GPL-2.0) and retire.js (Apache-2.0) are run as separate programs, not bundled.
