"""DNS lookups for hosts that third-party resources load from. Only DNS is sent: nothing
is requested from those hosts."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import dns.asyncresolver
import dns.exception
import dns.resolver

TIMEOUT = 4.0
# Second-level labels under a country code that act as public suffixes (co.uk, com.au).
SUFFIX_LABELS = {"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "go", "gv"}


@dataclass
class Lookup:
    host: str
    state: str  # "ok", "missing_host", "unregistered", "error"
    detail: str = ""
    domain: str = ""  # the registrable domain when state is unregistered


def _is_public_suffix(name: str) -> bool:
    labels = name.rstrip(".").split(".")
    if len(labels) == 1:
        return True
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in SUFFIX_LABELS


async def _exists(resolver: dns.asyncresolver.Resolver, name: str) -> bool | None:
    """True if the name exists (any answer or NODATA), False on NXDOMAIN, None if unsure."""
    try:
        await resolver.resolve(name, "SOA", raise_on_no_answer=False)
        return True
    except dns.resolver.NXDOMAIN:
        return False
    except (dns.exception.DNSException, OSError):
        return None


async def lookup(host: str, resolver: dns.asyncresolver.Resolver | None = None) -> Lookup:
    resolver = resolver or dns.asyncresolver.Resolver()
    resolver.lifetime = TIMEOUT
    try:
        answer = await resolver.resolve(host, "A", raise_on_no_answer=False)
        if answer.rrset is not None:
            return Lookup(host, "ok")
        answer = await resolver.resolve(host, "AAAA", raise_on_no_answer=False)
        if answer.rrset is not None:
            return Lookup(host, "ok")
        return Lookup(host, "missing_host", "no A or AAAA record")
    except dns.resolver.NXDOMAIN as exc:
        try:
            final = str(exc.canonical_name).rstrip(".")
        except Exception:  # older dnspython or no response kept
            final = host
        if final.lower() != host.lower().rstrip("."):
            detail = f"CNAME to {final}, which does not exist"
        else:
            detail = "NXDOMAIN"
    except (dns.exception.DNSException, OSError) as exc:
        return Lookup(host, "error", type(exc).__name__)
    # The host does not exist: walk up to the closest name that does. If that is a public
    # suffix, the domain under it is not registered and anyone can register it.
    labels = host.rstrip(".").split(".")
    for index in range(1, len(labels)):
        parent = ".".join(labels[index:])
        exists = await _exists(resolver, parent)
        if exists is None:
            return Lookup(host, "error", f"could not check {parent}")
        if exists:
            if _is_public_suffix(parent):
                domain = ".".join(labels[index - 1 :])
                return Lookup(host, "unregistered", detail, domain)
            return Lookup(host, "missing_host", detail)
    return Lookup(host, "error", "no parent name resolved")


class ResolverUntrustedError(Exception):
    """The resolver denies names that must exist, so an NXDOMAIN from it proves nothing."""


async def lookup_all(hosts: list[str]) -> dict[str, Lookup]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = TIMEOUT
    tlds = sorted({h.rstrip(".").rsplit(".", 1)[-1] for h in hosts})
    for tld in tlds[:3]:
        if await _exists(resolver, tld) is not True:
            raise ResolverUntrustedError(
                f"the DNS resolver did not confirm that .{tld} exists, so its answers cannot be "
                "trusted (sandboxed or filtered DNS?)"
            )
    results = await asyncio.gather(*(lookup(h, resolver) for h in hosts))
    return {r.host: r for r in results}
