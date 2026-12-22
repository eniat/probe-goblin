"""TLSGoblin: runs testssl.sh with its defaults and summarises the result."""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime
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
            "cipher_order-*",
            "pre_128cipher",
        ],
    ),
    (
        "Forward secrecy",
        "-f",
        [
            "FS",
            "FS_KEMs",
            "FS_ECDHE_curves",
            "DH_groups",
            "FS_TLS12_sig_algs",
            "FS_TLS13_sig_algs",
            "TLS_session_ticket",
        ],
    ),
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
            "cert_ocspRevoked",
            "cert_crlRevoked",
            "pwnedkeys",
            "cert_eTLS",
            "cert_keyUsage",
            "cert_extKeyUsage",
            "cert_mustStapleExtension",
            "cert_serialNumberLen",
            "DNS_CAArecord",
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
            "POODLE_TLS",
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
    (
        "HTTP response",
        "-h",
        ["insecure_redirect", "ipv4_in_header", "cookie_bigip_f5", "HTTP_headerAge"],
    ),
    # Anything else testssl rates LOW or worse, so a check a newer testssl adds is never lost.
    ("Other", "", []),
]
OTHER = len(GROUPS) - 1
# Owned by other modules (headers, cookies, BREACH), or repeats of the trust finding
# (cert_caIssuers), the wildcard finding (cert_trust_wildcard) and the summary
# (overall_grade), so not shown here.
SKIP = {
    "HSTS",
    "HPKP",
    "BREACH",
    "security_headers",
    "cookie_count",
    "cookie_secure",
    "cookie_httponly",
    "cert_caIssuers",
    "cert_trust_wildcard",
    "overall_grade",
}
SKIP_PREFIXES = ("HSTS_", "HPKP_")
# Shown only when testssl rates them LOW or worse (or could not check them): otherwise they
# are detail that would bury the rest of the table.
QUIET = {
    "pre_128cipher",
    "FS_KEMs",
    "HTTP_headerAge",
    "FS_TLS12_sig_algs",
    "FS_TLS13_sig_algs",
    "TLS_session_ticket",
    "cert_ocspRevoked",
    "cert_crlRevoked",
    "pwnedkeys",
    "cert_eTLS",
    "cert_keyUsage",
    "cert_extKeyUsage",
    "cert_mustStapleExtension",
    "cert_serialNumberLen",
    "DNS_CAArecord",
    "POODLE_TLS",
    "insecure_redirect",
    "ipv4_in_header",
    "cookie_bigip_f5",
}
# testssl checks another Goblin makes too: (Goblin, its finding title). The row stays in the
# table; the finding is left to that Goblin when it raised one.
ALSO_RAISED_BY = {
    "insecure_redirect": ("RedirectGoblin", re.compile(r"^HTTPS redirects to plain HTTP$")),
    "ipv4_in_header": ("LeakGoblin", re.compile(r"^Internal hostnames or private addresses$")),
}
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
    "TLS_session_ticket": "-S",
    "pre_128cipher": "-S",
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
    "intermediate_cert_expiration": "Intermediate certificate expiry",
    "cert_ocspRevoked": "Certificate revoked",
    "cert_crlRevoked": "Certificate revoked",
    "DNS_CAArecord": "No DNS CAA record",
    "TLS_session_ticket": "TLS session ticket lifetime",
    "insecure_redirect": "Redirect to plain HTTP",
    "ipv4_in_header": "Private IP address in a response header",
    "cookie_bigip_f5": "F5 BIG-IP cookie reveals an internal address",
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
    "FS_KEMs": "Post-quantum key exchange",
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
    "intermediate_cert_expiration": "Intermediate expiry",
    "intermediate_cert_notAfter": "Intermediate valid until",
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
    "POODLE_TLS": "POODLE (TLS)",
    "pre_128cipher": "128 cipher limit bug",
    "FS_TLS12_sig_algs": "TLS 1.2 signature algorithms",
    "FS_TLS13_sig_algs": "TLS 1.3 signature algorithms",
    "TLS_session_ticket": "Session ticket lifetime",
    "cert_ocspRevoked": "Revoked (OCSP)",
    "cert_crlRevoked": "Revoked (CRL)",
    "pwnedkeys": "Known compromised key (pwnedkeys)",
    "cert_eTLS": "eTLS (ETS) visibility information",
    "cert_keyUsage": "Key usage",
    "cert_extKeyUsage": "Extended key usage",
    "cert_mustStapleExtension": "OCSP must staple",
    "cert_serialNumberLen": "Serial number length",
    "DNS_CAArecord": "DNS CAA record",
    "insecure_redirect": "Redirect to plain HTTP",
    "ipv4_in_header": "Private IP address in a header",
    "HTTP_headerAge": "Age header",
    "cookie_bigip_f5": "F5 BIG-IP cookie",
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
    "DNS_CAArecord": Status.OBSERVATION,
    "FS": Status.INFO,
    "FS_KEMs": Status.INFO,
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


# testssl numbers the certificates when a server has several, and the intermediates. The mark is
# not always last: "cert_trust <hostCert#1>_wildcard" is cert_trust_wildcard, not cert_trust.
NUMBERED = re.compile(r" <(hostCert)?#(\d+)>")


def base_id(item_id: str) -> str:
    """The id without the numbers testssl adds, such as ' <hostCert#2>'."""
    return NUMBERED.sub("", item_id)


def skipped(item_id: str) -> bool:
    base = base_id(item_id)
    return base in SKIP or base.startswith(SKIP_PREFIXES)


def group_of(item: Item) -> tuple[str, str] | None:
    place = _place(item)
    if place is None:
        return None
    name, flag, _ids = GROUPS[place[0]]
    return name, flag


def _place(item: Item) -> tuple[int, int] | None:
    """Group index and position in that group, so the table keeps testssl's natural order. None
    for what is not shown: other modules' checks, and detail testssl does not rate."""
    if skipped(item.id):
        return None
    item_id = base_id(item.id)
    rated = item.severity in TESTSSL_LEVEL
    quiet = item_id in QUIET or item_id.startswith("cipher_order-")
    if item_id.startswith("intermediate_cert") and item_id != "intermediate_cert_badOCSP":
        quiet = True
    if quiet and not rated and item.severity != "WARN":
        return None
    for group, (_name, _flag, ids) in enumerate(GROUPS):
        for position, pattern in enumerate(ids):
            if pattern.endswith("*"):
                if item_id.startswith(pattern[:-1]):
                    return group, position
            elif item_id == pattern:
                return group, position
    return (OTHER, 0) if rated else None


def wildcard_items(items: list[Item]) -> list[Item]:
    """One cert_wildcard item per IP whose certificate names a *. host, in CN or SAN, or that
    testssl says is trusted through a wildcard."""
    names: dict[str, list[str]] = {}
    for item in items:
        if base_id(item.id) not in ("cert_commonName", "cert_subjectAltName"):
            continue
        found = names.setdefault(item.ip, [])
        for name in item.finding.split():
            if name.startswith("*.") and name not in found:
                found.append(name)
    for item in items:
        if base_id(item.id) == "cert_trust_wildcard" and not names.get(item.ip):
            names[item.ip] = ["a wildcard (name not given by testssl)"]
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
    base = base_id(item.id)
    if base.startswith("BEAST_CBC_"):
        base = "BEAST"
    group = group_of(item)
    if item.severity == "LOW" and group and group[0] == "Forward secrecy":
        return Status.INFO, ""  # curves, signature algorithms: detail, unless testssl says worse
    level = LEVELS.get(base)
    return level or TESTSSL_LEVEL.get(item.severity, Status.INFO), ""


def rating_line(item: Item, level: Status, reason: str = "") -> str:
    colour = TESTSSL_STYLE.get(item.severity, "plain")
    line = f"Rating: testssl.sh {item.severity} ({colour}), raised here as {level.name}."
    return f"{line} {reason}" if reason else line


# Attacks that need a cipher or protocol testssl also lists: the same problem and the same fix,
# so they join that finding when it is raised.
ATTACK_ON = {
    "SWEET32": "Weaker ciphers offered",
    "BEAST": "Weaker ciphers offered",
    "LUCKY13": "Weaker ciphers offered",
    "RC4": "Weaker ciphers offered",
    "FREAK": "Weaker ciphers offered",
    "POODLE_SSL": "SSLv3 offered",
}
WILDCARD = "Wildcard certificate in use"
CIPHERS = "Weaker ciphers offered"
# testssl rates this like a mismatch, as browsers no longer read the common name, but the name
# is there.
CN_ONLY = "Certificate names the host in its common name only"


def title_of(item: Item) -> str:
    """The finding an item belongs to. The same check on another IP or certificate, and every
    weak cipher, belong to one finding."""
    base = base_id(item.id)
    if base.startswith(("cipher-", "cipherlist_")) and item.severity in TESTSSL_LEVEL:
        return CIPHERS
    if base == "cert_trust" and item.finding.startswith("via CN"):
        return CN_ONLY
    group = group_of(item)
    return TITLES.get(base) or f"{group[0] if group else ''}: {_label(item)}"


def assessed(items: list[Item]) -> list[Item]:
    """What findings are made of: shown items, less those that repeat another one."""
    bases = {base_id(i.id) for i in items}
    beast_ips = {i.ip for i in items if i.id == "BEAST"}
    out = []
    for item in items:
        base = base_id(item.id)
        # The same problem as the expiry check, kept in the table only.
        if base == "cert_notAfter" and "cert_expirationStatus" in bases:
            continue
        if base == "intermediate_cert_notAfter" and "intermediate_cert_expiration" in bases:
            continue
        # testssl gives BEAST as a verdict plus one BEAST_CBC_<protocol> item per protocol
        # listing the CBC ciphers. They are one problem, so the ciphers join the verdict.
        if item.id.startswith("BEAST_CBC_") and item.ip in beast_ips:
            continue
        if group_of(item) is not None:
            out.append(item)
    return out


def problems(items: list[Item]) -> dict[str, list[Item]]:
    """Finding title -> the items rated LOW or worse behind it, wildcard included."""
    out: dict[str, list[Item]] = {}
    for item in assessed(items):
        if item.severity in TESTSSL_LEVEL:
            out.setdefault(title_of(item), []).append(item)
    for title, group in list(out.items()):
        base = base_id(group[0].id)
        parent = ATTACK_ON.get("BEAST" if base.startswith("BEAST_CBC_") else base)
        if parent in out:
            out[parent] += out.pop(title)
    wildcard = wildcard_items(items)
    if wildcard:
        out[WILDCARD] = wildcard
    return out


def places(found: list[Item], every: list[Item]) -> str:
    """Where a result was seen, when the server has several IPs or certificates: '' when there
    is only one of each, or the result is the same on all of them."""
    parts = []
    all_ips = list(dict.fromkeys(i.ip for i in every if i.ip))
    ips = list(dict.fromkeys(i.ip for i in found if i.ip))
    if len(all_ips) > 1 and ips:
        same = len(ips) == len(all_ips)
        parts.append(
            f"on all {len(all_ips)} IPs"
            if same
            else "on " + ", ".join(ip.split("/")[-1] for ip in ips)
        )
    marks = [mark for i in found if (mark := _certificate(i))]
    if marks:
        parts.append(" and ".join(dict.fromkeys(marks)))
    return f" ({', '.join(parts)})" if parts else ""


def same_results(found: list[Item]) -> list[list[Item]]:
    """Items grouped by check, rating and result, so a result repeated for each IP or
    certificate is said once."""
    out: dict[tuple[str, str, str], list[Item]] = {}
    for item in found:
        out.setdefault((base_id(item.id), item.severity, item.finding), []).append(item)
    return list(out.values())


def summary(items: list[Item]) -> str:
    by_id = {base_id(i.id): i for i in reversed(items)}  # the first certificate, when several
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
    for title, group in problems(items).items():
        level = Status.INFO if title == WILDCARD else worst([level_of(i)[0] for i in group])
        counts[level] = counts.get(level, 0) + 1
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
        return f"testssl{f' {flag}' if flag else ''}{pin} {ctx.target}"

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        if not ctx.https:
            result.not_assessed_reason = "target uses plain HTTP"
            return result
        limit = ctx.settings.tool_limits.testssl
        with tempfile.TemporaryDirectory(prefix="probegoblin-") as tmp:
            jsonfile = Path(tmp) / "testssl.json"
            kept: Path | None = None
            try:
                run = await run_tool(self.command(ctx, jsonfile), limit)
            except OSError as exc:
                result.not_assessed_reason = f"testssl.sh failed to start: {exc}"
                return result
            finally:  # also when it timed out or was interrupted: what it wrote so far
                kept = keep_json(ctx, jsonfile)
            if run.timed_out:
                result.not_assessed_reason = f"timed out after {limit} seconds" + (
                    f", partial results kept in {kept}" if kept else ""
                )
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
        """One row per check and result. A result that is the same for every IP or certificate
        is one row, not one each."""
        ips = list(dict.fromkeys(i.ip for i in items if i.ip))
        certificates = {mark for i in items if (mark := _certificate(i))}
        merged: dict[tuple, list[Item]] = {}
        for item in [*items, *wildcard_items(items)]:
            place = _place(item)
            if place is None:
                continue
            # One row per cipher category; individual ciphers only when rated LOW or worse.
            if item.id.startswith("cipher-") and item.severity not in PROBLEM | {"LOW"}:
                continue
            key = (place, _label(item), item.severity, _result(item))
            merged.setdefault(key, []).append(item)
        shown = sorted(merged.items(), key=lambda pair: pair[0][0])
        worst: dict[str, str] = {}
        for ((group, _position), _name, severity, _text), _items in shown:
            name = GROUPS[group][0]
            if _rank(severity) < _rank(worst.get(name, "INFO")):
                worst[name] = severity

        def where(same: list[Item]) -> str:
            found = list(dict.fromkeys(i.ip.split("/")[-1] for i in same))
            return "all" if len(found) == len(ips) else ", ".join(found)

        by_ip = len(ips) > 1 and any(where(same) != "all" for _key, same in shown)
        rows: list[list[str]] = []
        styles: list[list[str]] = []
        for ((group, _position), label, severity, text), same in shown:
            name = GROUPS[group][0]
            marks = list(dict.fromkeys(mark for i in same if (mark := _certificate(i))))
            if marks and len(marks) < len(certificates):
                label += f" ({' and '.join(marks)})"
            colour = TESTSSL_STYLE.get(severity, "")
            group_colour = TESTSSL_STYLE.get(worst[name], "").removeprefix("bold ")
            row = [name, label, severity, text]
            style = [f"bold {group_colour}".strip(), "", colour, colour]
            if by_ip:
                row.insert(1, where(same))
                style.insert(1, "")
            rows.append(row)
            styles.append(style)
        columns = ["Group", "Check", "Rating", "Result"]
        if by_ip:
            columns.insert(1, "IP")
        caption = (
            "Rating and colour are testssl.sh's own, worst first: CRITICAL, HIGH, MEDIUM, "
            "LOW, WARN, OK, INFO. FLAG is ProbeGoblin's own, testssl does not rate it."
        )
        if len(ips) > 1:
            tested = ", ".join(ip.split("/")[-1] for ip in ips)
            caption += (
                f" IPs tested: {tested}." if by_ip else f" The same on every IP tested: {tested}."
            )
        return Table(
            title="TLS (testssl.sh)",
            columns=columns,
            rows=rows,
            styles=styles,
            caption=caption,
            grouped=True,
        )

    def _findings(self, ctx: TargetContext, items: list[Item]) -> list[Finding]:
        """One finding per problem, however many IPs and certificates show it."""
        kept = [i for i in assessed(items) if not _raised_elsewhere(ctx, i)]
        rated = {t: g for t, g in problems(items).items() if t not in (CIPHERS, WILDCARD)}
        out: list[Finding] = []
        for title, found in rated.items():
            found = [i for i in found if i in kept]
            if found:
                out.append(self._problem(ctx, title, found, items))
        for severity, status, why, said in (
            (
                "WARN",
                Status.NOT_ASSESSED,
                "testssl.sh could not complete this check.",
                "Not assessed: ",
            ),
            ("OK", Status.OK, "Check passed.", ""),
        ):
            groups: dict[str, list[Item]] = {}
            for item in kept:
                if item.severity == severity:
                    groups.setdefault(title_of(item), []).append(item)
            for title, found in groups.items():
                out.append(
                    self.finding(
                        title=title,
                        status=status,
                        affected_url=ctx.target,
                        observed=said + "\n".join(self._lines(found, items)),
                        why_it_matters=why,
                    )
                )
        ciphers = problems(items).get(CIPHERS)
        if ciphers:
            out.append(self._ciphers(ctx, ciphers, items))
        out.extend(self._wildcard(ctx, items))
        return out

    @staticmethod
    def _lines(found: list[Item], items: list[Item]) -> list[str]:
        lines = []
        for same in same_results(found):
            line = f"testssl {same[0].severity}: {same[0].finding}{places(same, items)}"
            if base_id(same[0].id) in ATTACK_ON and len(found) > len(same):
                line = f"{_label(same[0])}, {line}"
            if same[0].id == "BEAST":
                line += "".join(dict.fromkeys(_beast_ciphers(items, i.ip) for i in same))
            lines.append(line)
        return lines

    def _problem(
        self, ctx: TargetContext, title: str, found: list[Item], items: list[Item]
    ) -> Finding:
        levels = [level_of(item) for item in found]
        level = worst([status for status, _reason in levels])
        item, reason = next(
            (i, why) for i, (status, why) in zip(found, levels, strict=True) if status == level
        )
        name, flag = group_of(item) or ("Other", "")
        flag = VULN_FLAGS.get(base_id(item.id), flag)
        return self.finding(
            title=title,
            status=level,
            affected_url=ctx.target,
            observed="\n".join(self._lines(found, items)),
            why_it_matters=f"{_why(name, item)}\n{rating_line(item, level, reason)}",
            reproduce=[self.reproduce(ctx, flag)],
        )

    def _ciphers(self, ctx: TargetContext, ciphers: list[Item], items: list[Item]) -> Finding:
        """One finding for the weaker cipher groups and ciphers, at the worst level among them."""
        lines = []
        for same in same_results(ciphers):
            item = same[0]
            level = level_of(item)[0]
            lines.append(
                f"{level.name} (testssl {item.severity}) {_label(item)}: {_result(item)}"
                + places(same, items)
                + (
                    "".join(dict.fromkeys(_beast_ciphers(items, i.ip) for i in same))
                    if item.id == "BEAST"
                    else ""
                )
            )
        attacks = list(dict.fromkeys(base_id(c.id) for c in ciphers if c.id in ATTACK_ON))
        return self.finding(
            title=CIPHERS,
            status=worst([level_of(c)[0] for c in ciphers]),
            affected_url=ctx.target,
            observed="\n".join(lines),
            why_it_matters=_why("Ciphers", ciphers[0])
            + (
                f" The attacks listed ({', '.join(attacks)}) depend on these ciphers, so removing "
                "them fixes those too."
                if attacks
                else ""
            )
            + "\nRating: each cipher keeps testssl.sh's rating, the finding takes the worst.",
            remediation="Disable CBC and other non-AEAD cipher suites; keep AES-GCM and "
            "ChaCha20-Poly1305 with ECDHE.",
            reproduce=[
                self.reproduce(ctx, flag)
                for flag, prefix in (("-s", "cipherlist_"), ("-E", "cipher-"))
                if any(c.id.startswith(prefix) for c in ciphers)
            ]
            + [self.reproduce(ctx, VULN_FLAGS[attack]) for attack in attacks],
        )

    def _wildcard(self, ctx: TargetContext, items: list[Item]) -> list[Finding]:
        found = wildcard_items(items)
        if not found:
            return []
        names: list[str] = []
        for item in found:
            names += [n for n in item.finding.split(", ") if n not in names]
        observed = f"Certificate names {', '.join(names)}{places(found, items)}"
        rated = any(base_id(i.id) == "cert_trust_wildcard" for i in items)
        rating = "testssl.sh rates it LOW" if rated else "testssl.sh does not rate wildcards"
        parts = urlsplit(ctx.target)
        host = parts.hostname or ctx.host
        connect = ctx.settings.pinned_ip or host
        if ":" in connect:
            connect = f"[{connect}]"
        return [
            self.finding(
                title=WILDCARD,
                status=Status.INFO,
                affected_url=ctx.target,
                observed=observed,
                why_it_matters=(
                    "A wildcard certificate is valid for every host one level under its domain, "
                    "and its private key is usually copied to each server that uses it. A key "
                    "stolen from any of those servers lets an attacker impersonate all of them."
                    f"\nRating: {rating}, raised here as INFO."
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


def keep_json(ctx: TargetContext, jsonfile: Path) -> Path | None:
    """Copy testssl's raw JSON to the --testssl-json folder, one file per target. An earlier
    file is never overwritten."""
    folder = ctx.settings.testssl_json
    if folder is None or not jsonfile.is_file():
        return None
    name = re.sub(r"[^\w.-]+", "_", f"{ctx.host}_{ctx.port}")
    target = folder / f"{name}.json"
    if target.exists():
        target = folder / f"{name}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    try:
        shutil.copyfile(jsonfile, target)
    except OSError:
        return None
    return target


def _raised_elsewhere(ctx: TargetContext, item: Item) -> bool:
    module, title = ALSO_RAISED_BY.get(base_id(item.id), ("", None))
    result = ctx.results.get(module)
    if title is None or result is None:
        return False
    return any(f.status in SEVERITIES and title.search(f.title) for f in result.findings)


def _certificate(item: Item) -> str:
    """'certificate 2' for ' <hostCert#2>' in an id, 'intermediate 1' for ' <#1>'."""
    parts = [
        f"{'certificate' if host else 'intermediate'} {number}"
        for host, number in NUMBERED.findall(item.id)
    ]
    return ", ".join(parts)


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
    return LABELS.get(base_id(item.id), base_id(item.id))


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
        "HTTP response": "Seen in the HTTP response testssl.sh requested; it tells an attacker "
        "about internal systems, or sends visitors to an unencrypted page.",
        "Other": "testssl.sh rates this, and ProbeGoblin has no explanation of its own for it "
        "yet. Run testssl.sh on the target and read its output.",
        "Vulnerabilities": "testssl.sh's version-based and configuration-based checks can be "
        "wrong; confirm before reporting.",
    }
    return reasons.get(group, f"testssl.sh rates this {item.severity}.")
