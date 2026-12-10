"""TLSGoblin: runs testssl.sh with its defaults and summarises the result."""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from probegoblin.core.context import TargetContext
from probegoblin.core.external import INSTALL_HINTS, find_tool, run_tool
from probegoblin.core.models import SEVERITIES, Finding, ModuleResult, Status, Table, worst
from probegoblin.core.registry import STAGE_EXTERNAL, Goblin

PROBLEM = {"CRITICAL", "HIGH", "MEDIUM"}

# Group name, testssl option that rechecks it, and ids (exact or prefix ending in *).
GROUPS: list[tuple[str, str, list[str]]] = [
    ("Protocols", "-p", ["SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3", "ALPN", "NPN"]),
    (
        "Ciphers",
        "-s",
        [
            "cipherlist_*",
            "cipher_order",
            "cipher-tls*",
            "cipher-ssl*",
        ],
    ),
    ("Forward secrecy", "-f", ["FS", "FS_ECDHE_curves", "DH_groups"]),
    (
        "Certificate",
        "-S",
        [
            "cert_chain_of_trust",
            "cert_trust",
            "cert_commonName",
            "cert_subjectAltName",
            "cert_wildcard",
            "cert_expirationStatus",
            "cert_notAfter",
            "cert_signatureAlgorithm",
            "cert_keySize",
            "cert_revocation",
            "cert_extlifeSpan",
            "OCSP_stapling",
            "certificate_transparency",
            "certs_list_ordering_problem",
            "intermediate_cert_*",
        ],
    ),
    ("Renegotiation", "-R", ["secure_renego", "secure_client_renego"]),
    ("TLS compression", "-C", ["CRIME_TLS"]),
    (
        "Vulnerabilities",
        "-U",
        [
            "heartbleed",
            "CCS",
            "ticketbleed",
            "opossum",
            "ROBOT",
            "POODLE_SSL",
            "fallback_SCSV",
            "SWEET32",
            "FREAK",
            "DROWN",
            "LOGJAM",
            "LOGJAM-common_primes",
            "BEAST",
            "BEAST_CBC_*",
            "LUCKY13",
            "winshock",
            "RC4",
            "GREASE",
        ],
    ),
]
# Owned by other modules, so not repeated here.
SKIP = {"HSTS", "HPKP", "BREACH", "security_headers", "cookie_count", "cookie_secure"}
VULN_FLAGS = {
    "heartbleed": "-H",
    "CCS": "-I",
    "ticketbleed": "-T",
    "ROBOT": "--BB",
    "POODLE_SSL": "-O",
    "fallback_SCSV": "-Z",
    "SWEET32": "-W",
    "FREAK": "-F",
    "DROWN": "-D",
    "LOGJAM": "-J",
    "BEAST": "-A",
    "LUCKY13": "-L",
    "winshock": "-WS",
    "RC4": "-4",
}
TITLES = {
    "SSLv2": "SSLv2 offered",
    "SSLv3": "SSLv3 offered",
    "TLS1": "TLS 1.0 offered",
    "TLS1_1": "TLS 1.1 offered",
    "cert_chain_of_trust": "Certificate chain not trusted",
    "cert_trust": "Certificate does not match the hostname",
    "cert_subjectAltName": "Certificate has no subjectAltName",
    "cert_expirationStatus": "Certificate expiry",
    "cert_notAfter": "Certificate expiry date",
    "cert_signatureAlgorithm": "Weak certificate signature algorithm",
    "cert_keySize": "Weak certificate key",
    "cert_revocation": "No certificate revocation information",
    "FS": "Forward secrecy",
    "secure_client_renego": "Client-initiated renegotiation",
    "secure_renego": "Secure renegotiation",
    "CRIME_TLS": "TLS compression (CRIME)",
}
# Plain names for the TLS table. Unlisted ids are shown as testssl names them.
LABELS = {
    "TLS1": "TLS 1.0",
    "TLS1_1": "TLS 1.1",
    "TLS1_2": "TLS 1.2",
    "TLS1_3": "TLS 1.3",
    "cipherlist_NULL": "NULL ciphers (no encryption)",
    "cipherlist_aNULL": "Anonymous ciphers (no authentication)",
    "cipherlist_EXPORT": "Export ciphers",
    "cipherlist_LOW": "Low strength ciphers (64 bit, DES)",
    "cipherlist_3DES_IDEA": "Triple DES and IDEA ciphers",
    "cipherlist_OBSOLETED": "Obsoleted ciphers (CBC, no AEAD)",
    "cipherlist_AVERAGE": "Average strength ciphers",
    "cipherlist_STRONG_NOFS": "Strong ciphers without forward secrecy",
    "cipherlist_STRONG_FS": "Strong ciphers with forward secrecy",
    "cipher_order": "Server picks the cipher",
    "FS": "Forward secrecy",
    "FS_ECDHE_curves": "ECDHE curves",
    "DH_groups": "DH groups",
    "cert_chain_of_trust": "Chain of trust",
    "cert_trust": "Matches hostname",
    "cert_commonName": "Common name",
    "cert_subjectAltName": "Subject alternative names",
    "cert_wildcard": "Wildcard certificate",
    "cert_expirationStatus": "Expiry",
    "cert_notAfter": "Valid until",
    "cert_signatureAlgorithm": "Signature algorithm",
    "cert_keySize": "Key size",
    "cert_revocation": "Revocation (CRL or OCSP)",
    "cert_extlifeSpan": "Lifetime",
    "OCSP_stapling": "OCSP stapling",
    "certificate_transparency": "Certificate transparency",
    "certs_list_ordering_problem": "Chain order problem",
    "intermediate_cert_badOCSP": "Intermediate OCSP",
    "secure_renego": "Secure renegotiation",
    "secure_client_renego": "Client-initiated renegotiation",
    "CRIME_TLS": "CRIME (TLS compression)",
    "heartbleed": "Heartbleed",
    "CCS": "CCS injection",
    "ticketbleed": "Ticketbleed",
    "opossum": "Opossum",
    "POODLE_SSL": "POODLE (SSLv3)",
    "fallback_SCSV": "Downgrade protection (SCSV)",
    "LOGJAM-common_primes": "LOGJAM common primes",
    "winshock": "Winshock",
}
# The colours testssl.sh 3.2 prints each rating in, so the table reads like testssl's own output.
# INFO is printed plain. FLAG marks ProbeGoblin's own rows, which testssl does not rate: it takes
# testssl's colour for hints.
TESTSSL_STYLE = {
    "CRITICAL": "bold red",  # \033[1;31m
    "HIGH": "red",  # \033[0;31m
    "MEDIUM": "yellow",  # \033[0;33m
    "LOW": "bold yellow",  # \033[1;33m
    "WARN": "magenta",  # \033[0;35m
    "OK": "green",  # \033[0;32m
    "FLAG": "bold cyan",  # \033[1;36m
}
RANK = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN", "FLAG", "OK", "INFO"]
# ProbeGoblin's level for a check testssl rates LOW or worse. Unlisted checks keep testssl's rating.
LEVELS: dict[str, Status] = {
    "SSLv2": Status.HIGH,
    "SSLv3": Status.HIGH,
    "TLS1": Status.LOW,
    "TLS1_1": Status.LOW,
    "cert_trust": Status.MEDIUM,
    "cert_subjectAltName": Status.LOW,
    "cert_signatureAlgorithm": Status.MEDIUM,
    "cert_keySize": Status.MEDIUM,
    "cert_revocation": Status.INFO,
    "OCSP_stapling": Status.INFO,
    "certificate_transparency": Status.INFO,
    "FS": Status.LOW,
    "secure_renego": Status.MEDIUM,
    "secure_client_renego": Status.LOW,
    "CRIME_TLS": Status.MEDIUM,
    "cipherlist_NULL": Status.HIGH,
    "cipherlist_aNULL": Status.HIGH,
    "cipherlist_EXPORT": Status.HIGH,
    "cipherlist_LOW": Status.MEDIUM,
    "cipherlist_3DES_IDEA": Status.MEDIUM,
    "cipherlist_OBSOLETED": Status.LOW,
    "heartbleed": Status.CRITICAL,
    "winshock": Status.CRITICAL,
    "CCS": Status.HIGH,
    "ticketbleed": Status.HIGH,
    "ROBOT": Status.HIGH,
    "DROWN": Status.HIGH,
    "POODLE_SSL": Status.MEDIUM,
    "FREAK": Status.MEDIUM,
    "RC4": Status.MEDIUM,
    "opossum": Status.MEDIUM,
    "LOGJAM": Status.LOW,
    "LOGJAM-common_primes": Status.LOW,
    "SWEET32": Status.LOW,
    "fallback_SCSV": Status.LOW,
    "BEAST": Status.LOW,
    "LUCKY13": Status.LOW,
    "GREASE": Status.INFO,
}
TESTSSL_LEVEL = {
    "CRITICAL": Status.CRITICAL,
    "HIGH": Status.HIGH,
    "MEDIUM": Status.MEDIUM,
    "LOW": Status.LOW,
}


@dataclass
class Item:
    id: str
    ip: str
    severity: str
    finding: str


def parse_testssl(text: str) -> list[Item]:
    data = json.loads(text)
    if isinstance(data, dict) and "scanResult" in data:  # --jsonfile-pretty layout
        data = [
            entry
            for result in data["scanResult"]
            for section in result.values()
            if isinstance(section, list)
            for entry in section
        ]
    if not isinstance(data, list):
        raise ValueError("unexpected testssl JSON layout")
    items = []
    for entry in data:
        if not isinstance(entry, dict) or "id" not in entry:
            continue
        items.append(
            Item(
                id=str(entry["id"]),
                ip=str(entry.get("ip", "")),
                severity=str(entry.get("severity", "INFO")).upper(),
                finding=" ".join(str(entry.get("finding", "")).split()),
            )
        )
    return items


def group_of(item_id: str) -> tuple[str, str] | None:
    place = _place(item_id)
    if place is None:
        return None
    name, flag, _ids = GROUPS[place[0]]
    return name, flag


def _place(item_id: str) -> tuple[int, int] | None:
    """Group index and position in that group, so the table keeps testssl's natural order."""
    for group, (_name, _flag, ids) in enumerate(GROUPS):
        for position, pattern in enumerate(ids):
            if pattern.endswith("*"):
                if item_id.startswith(pattern[:-1]):
                    return group, position
            elif item_id == pattern:
                return group, position
    return None


def wildcard_items(items: list[Item]) -> list[Item]:
    """One cert_wildcard item per IP whose certificate names a *. host, in CN or SAN."""
    names: dict[str, list[str]] = {}
    for item in items:
        if item.id.split()[0] not in ("cert_commonName", "cert_subjectAltName"):
            continue
        found = names.setdefault(item.ip, [])
        for name in item.finding.split():
            if name.startswith("*.") and name not in found:
                found.append(name)
    return [
        Item(id="cert_wildcard", ip=ip, severity="FLAG", finding=", ".join(found))
        for ip, found in names.items()
        if found
    ]


def level_of(item: Item) -> tuple[Status, str]:
    """ProbeGoblin's level for an item testssl rates LOW or worse, and why it differs."""
    if item.id.startswith("cert_chain_of_trust"):
        if "self signed CA in chain" in item.finding:
            return Status.LOW, (
                "Issued by a private CA that is not publicly trusted, normal for internal "
                "sites. Raise to MEDIUM if the site is meant for the public."
            )
        return Status.MEDIUM, ""
    if item.id.startswith("cert_expirationStatus"):
        if "expired" in item.finding.lower():
            return Status.MEDIUM, "The certificate has expired."
        return Status.INFO, "Not expired yet, so a reminder rather than a finding."
    base = item.id.split()[0]  # testssl adds " <hostCert#2>" when a server has several
    if base.startswith("BEAST_CBC_"):
        base = "BEAST"
    level = LEVELS.get(base)
    return level or TESTSSL_LEVEL.get(item.severity, Status.INFO), ""


def rating_line(item: Item, level: Status, reason: str = "") -> str:
    colour = TESTSSL_STYLE.get(item.severity, "plain")
    line = f"Rating: testssl.sh {item.severity} ({colour}), raised here as {level.name}."
    return f"{line} {reason}" if reason else line


def summary(items: list[Item]) -> str:
    by_id = {i.id: i for i in items}
    offered = [
        label
        for key, label in (
            ("SSLv2", "SSLv2"),
            ("SSLv3", "SSLv3"),
            ("TLS1", "1.0"),
            ("TLS1_1", "1.1"),
            ("TLS1_2", "1.2"),
            ("TLS1_3", "1.3"),
        )
        if key in by_id and by_id[key].finding.startswith("offered")
    ]
    parts = []
    if offered:
        parts.append("TLS " + ", ".join(offered))
    if "cert_notAfter" in by_id:
        cert = f"certificate valid until {by_id['cert_notAfter'].finding.split()[0]}"
        if wildcard_items(items):
            cert += " (wildcard)"
        parts.append(cert)
    counts: dict[Status, int] = {}
    reported = {(i.id, i.finding) for i in items if i.id != "cert_notAfter"}
    for item in items:
        if (item.id, item.finding) not in reported or item.id in SKIP or not group_of(item.id):
            continue
        reported.discard((item.id, item.finding))
        if item.severity in TESTSSL_LEVEL:
            level = level_of(item)[0]
            counts[level] = counts.get(level, 0) + 1
    if wildcard_items(items):
        counts[Status.INFO] = counts.get(Status.INFO, 0) + 1
    shown = [f"{counts[s]} {s.value}" for s in SEVERITIES if counts.get(s)]
    parts.append(", ".join(shown) or "nothing rated LOW or worse")
    if "overall_grade" in by_id:
        parts.append(f"testssl grade {by_id['overall_grade'].finding}")
    return " | ".join(parts)


class TLSGoblin(Goblin):
    name = "TLSGoblin"
    flag = "tls"
    prefix = "TLS"
    order = 160
    stage = STAGE_EXTERNAL
    description = (
        "testssl.sh with default options: protocols, ciphers, certificate, vulnerabilities"
    )

    def unavailable_reason(self) -> str | None:
        if find_tool("testssl") is None:
            return f"testssl.sh not found ({INSTALL_HINTS['testssl']})"
        return None

    def command(self, ctx: TargetContext, jsonfile: Path) -> list[str]:
        argv = [find_tool("testssl") or "testssl", "--jsonfile", str(jsonfile)]
        if ctx.settings.pinned_ip:
            argv += ["--ip", ctx.settings.pinned_ip]
        return [*argv, ctx.target]

    def reproduce(self, ctx: TargetContext, flag: str) -> str:
        pin = f" --ip {ctx.settings.pinned_ip}" if ctx.settings.pinned_ip else ""
        return f"testssl {flag}{pin} {ctx.target}"

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        if not ctx.https:
            result.not_assessed_reason = "target uses plain HTTP"
            return result
        limit = ctx.settings.tool_limits.testssl
        with tempfile.TemporaryDirectory(prefix="probegoblin-") as tmp:
            jsonfile = Path(tmp) / "testssl.json"
            try:
                run = await run_tool(self.command(ctx, jsonfile), limit)
            except OSError as exc:
                result.not_assessed_reason = f"testssl.sh failed to start: {exc}"
                return result
            if run.timed_out:
                result.not_assessed_reason = f"timed out after {limit} seconds"
                return result
            try:
                items = parse_testssl(jsonfile.read_text("utf-8"))
            except (OSError, ValueError):
                result.not_assessed_reason = "could not parse testssl.sh output"
                return result
        fatal = [i for i in items if i.severity == "FATAL"]
        if fatal:
            result.not_assessed_reason = f"testssl.sh stopped: {fatal[0].finding}"
            return result
        ctx.summary["tls"] = summary(items)
        result.tables.append(self._table(items))
        result.findings = self._findings(ctx, items)
        return result

    def _table(self, items: list[Item]) -> Table:
        ips = {i.ip for i in items if i.ip}
        shown = []
        for item in [*items, *wildcard_items(items)]:
            place = _place(item.id)
            if place is None or item.id in SKIP:
                continue
            # One row per cipher category; individual ciphers only when rated LOW or worse.
            if item.id.startswith("cipher-") and item.severity not in PROBLEM | {"LOW"}:
                continue
            shown.append((place, item))
        shown.sort(key=lambda pair: pair[0])
        worst: dict[str, str] = {}
        for (group, _position), item in shown:
            name = GROUPS[group][0]
            if _rank(item.severity) < _rank(worst.get(name, "INFO")):
                worst[name] = item.severity
        rows: list[list[str]] = []
        styles: list[list[str]] = []
        for (group, _position), item in shown:
            name = GROUPS[group][0]
            colour = TESTSSL_STYLE.get(item.severity, "")
            group_colour = TESTSSL_STYLE.get(worst[name], "").removeprefix("bold ")
            row = [name, _label(item), item.severity, _result(item)]
            style = [f"bold {group_colour}".strip(), "", colour, colour]
            if len(ips) > 1:
                row.insert(1, item.ip.split("/")[-1])
                style.insert(1, "")
            rows.append(row)
            styles.append(style)
        columns = ["Group", "Check", "Rating", "Result"]
        if len(ips) > 1:
            columns.insert(1, "IP")
        return Table(
            title="TLS (testssl.sh)",
            columns=columns,
            rows=rows,
            styles=styles,
            caption=(
                "Rating and colour are testssl.sh's own, worst first: CRITICAL, HIGH, MEDIUM, "
                "LOW, WARN, OK, INFO. FLAG is ProbeGoblin's own, testssl does not rate it."
            ),
            grouped=True,
        )

    def _findings(self, ctx: TargetContext, items: list[Item]) -> list[Finding]:
        out: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        ciphers: list[Item] = []
        several_ips = len({i.ip for i in items}) > 1
        # testssl gives BEAST as a verdict plus one BEAST_CBC_<protocol> item per protocol
        # listing the CBC ciphers. They are one problem, so the ciphers join the verdict.
        beast_ips = {i.ip for i in items if i.id == "BEAST"}
        for item in items:
            if item.id in SKIP:
                continue
            if item.id.startswith("BEAST_CBC_") and item.ip in beast_ips:
                continue
            group = group_of(item.id)
            if group is None:
                continue
            name, flag = group
            flag = VULN_FLAGS.get(item.id, flag)
            key = (item.id, item.finding)
            if key in seen:
                continue
            if item.id == "cert_notAfter" and any(i.id == "cert_expirationStatus" for i in items):
                continue  # same problem as cert_expirationStatus, kept in the table only
            seen.add(key)
            observed = f"testssl {item.severity}: {item.finding}"
            if item.ip and several_ips:
                observed += f" ({item.ip.split('/')[-1]})"
            if item.id == "BEAST":
                observed += _beast_ciphers(items, item.ip)
            if item.severity == "WARN":
                out.append(
                    self.finding(
                        title=TITLES.get(item.id) or f"{name}: {_label(item)}",
                        status=Status.NOT_ASSESSED,
                        affected_url=ctx.target,
                        observed=f"Not assessed: {observed}",
                        why_it_matters="testssl.sh could not complete this check.",
                    )
                )
                continue
            if item.severity == "OK":
                out.append(
                    self.finding(
                        title=TITLES.get(item.id) or f"{name}: {_label(item)}",
                        status=Status.OK,
                        affected_url=ctx.target,
                        observed=observed,
                        why_it_matters="Check passed.",
                    )
                )
                continue
            if item.severity not in TESTSSL_LEVEL:
                continue
            if item.id.startswith(("cipher-", "cipherlist_")):
                ciphers.append(item)
                continue
            level, reason = level_of(item)
            out.append(
                self.finding(
                    title=TITLES.get(item.id) or f"{name}: {_label(item)}",
                    status=level,
                    affected_url=ctx.target,
                    observed=observed,
                    why_it_matters=f"{_why(name, item)}\n{rating_line(item, level, reason)}",
                    reproduce=[self.reproduce(ctx, flag)],
                )
            )
        if ciphers:
            out.append(self._ciphers(ctx, ciphers, several_ips))
        out.extend(self._wildcard(ctx, items))
        return out

    def _ciphers(self, ctx: TargetContext, ciphers: list[Item], several_ips: bool) -> Finding:
        """One finding for the weaker cipher groups and ciphers, at the worst level among them."""
        levels = [level_of(c)[0] for c in ciphers]
        lines = []
        for item, level in zip(ciphers, levels, strict=True):
            line = f"{level.name} (testssl {item.severity}) {_label(item)}: {_result(item)}"
            if item.ip and several_ips:
                line += f" ({item.ip.split('/')[-1]})"
            lines.append(line)
        return self.finding(
            title="Weaker ciphers offered",
            status=worst(levels),
            affected_url=ctx.target,
            observed="\n".join(lines),
            why_it_matters=_why("Ciphers", ciphers[0])
            + "\nRating: each cipher keeps testssl.sh's rating, the finding takes the worst.",
            remediation="Disable CBC and other non-AEAD cipher suites; keep AES-GCM and "
            "ChaCha20-Poly1305 with ECDHE.",
            reproduce=[
                self.reproduce(ctx, flag)
                for flag, prefix in (("-s", "cipherlist_"), ("-E", "cipher-"))
                if any(c.id.startswith(prefix) for c in ciphers)
            ],
        )

    def _wildcard(self, ctx: TargetContext, items: list[Item]) -> list[Finding]:
        found = wildcard_items(items)
        if not found:
            return []
        names: list[str] = []
        for item in found:
            names += [n for n in item.finding.split(", ") if n not in names]
        observed = f"Certificate names {', '.join(names)}"
        if len({i.ip for i in items}) > 1:
            observed += f" (on {', '.join(i.ip.split('/')[-1] for i in found)})"
        parts = urlsplit(ctx.target)
        host = parts.hostname or ctx.host
        connect = ctx.settings.pinned_ip or host
        if ":" in connect:
            connect = f"[{connect}]"
        return [
            self.finding(
                title="Wildcard certificate in use",
                status=Status.INFO,
                affected_url=ctx.target,
                observed=observed,
                why_it_matters=(
                    "A wildcard certificate is valid for every host one level under its domain, "
                    "and its private key is usually copied to each server that uses it. A key "
                    "stolen from any of those servers lets an attacker impersonate all of them."
                    "\nRating: testssl.sh does not rate wildcards, raised here as INFO."
                ),
                remediation=(
                    "Use certificates that name specific hosts where practical. Where a wildcard "
                    "is needed, keep its key off less trusted or internet-facing test systems."
                ),
                reproduce=[
                    self.reproduce(ctx, "-S"),
                    f"openssl s_client -connect {connect}:{parts.port or 443} -servername {host}"
                    " </dev/null 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName",
                ],
            )
        ]


def _beast_ciphers(items: list[Item], ip: str) -> str:
    """The CBC ciphers testssl lists per protocol for BEAST, one line each."""
    lines = []
    for item in items:
        if item.id.startswith("BEAST_CBC_") and item.ip == ip and item.finding:
            protocol = item.id.removeprefix("BEAST_CBC_")
            name = LABELS.get(protocol, protocol.replace("SSL3", "SSLv3"))
            lines.append(f"\nCBC ciphers on {name}: {item.finding}")
    return "".join(lines)


def _rank(severity: str) -> int:
    return RANK.index(severity) if severity in RANK else len(RANK)


def _label(item: Item) -> str:
    if item.id.startswith("cipher-"):
        return _cipher_name(item.finding)
    if item.id.startswith("cipher_order-"):
        return f"Server picks the cipher ({item.id.split('-')[-1]})"
    if item.id.startswith("BEAST_CBC_"):
        return f"BEAST CBC ciphers ({item.id.removeprefix('BEAST_CBC_')})"
    return LABELS.get(item.id, item.id)


def _result(item: Item) -> str:
    if item.id.startswith("cipher-"):
        # TLSv1.2 xc028 ECDHE-RSA-AES256-SHA384 ECDH 253 AES 256 TLS_ECDHE_RSA_WITH_...
        parts = item.finding.split()
        if len(parts) >= 7 and parts[-2].isdigit():
            kx = " ".join(parts[3:-3])
            return f"{parts[0]}, {kx}, {parts[-3]} {parts[-2]} bit ({parts[-1]})"
    if item.id == "cert_wildcard":
        return f"Wildcard names: {item.finding}"
    text = item.finding or "-"
    return text if len(text) <= 100 else text[:97] + "..."


def _cipher_name(finding: str) -> str:
    parts = finding.split()
    return parts[2] if len(parts) > 2 else finding


def _why(group: str, item: Item) -> str:
    reasons = {
        "Protocols": "Old protocol versions have known weaknesses and are disabled in modern "
        "browsers.",
        "Ciphers": "Weaker cipher suites reduce the protection of the connection.",
        "Forward secrecy": "Without forward secrecy, a stolen server key decrypts recorded "
        "traffic.",
        "Certificate": "Certificate problems cause browser warnings or weaken trust in the "
        "connection.",
        "Renegotiation": "Insecure renegotiation can allow request injection or denial of "
        "service.",
        "TLS compression": "TLS compression allows the CRIME attack on secrets in requests.",
        "Vulnerabilities": "testssl.sh's version-based and configuration-based checks can be "
        "wrong; confirm before reporting.",
    }
    return reasons.get(group, f"testssl.sh rates this {item.severity}.")
