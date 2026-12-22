"""CompressionGoblin: HTTP compression and BREACH conditions, from responses already fetched."""

from __future__ import annotations

import re

from probegoblin.core.context import TargetContext
from probegoblin.core.models import Finding, ModuleResult, Page, Status
from probegoblin.core.registry import Goblin

TOKEN_NAME = re.compile(
    r"csrf|xsrf|_token|authenticity_token|requestverificationtoken|anti.?forgery", re.I
)
TOKEN_VALUE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")


def csrf_token(ctx: TargetContext, page: Page) -> str | None:
    """Name of a secret-looking token in the response body, if any."""
    info = ctx.store.info(page)
    if info is None:
        return None
    for meta in info.metas:
        name = meta.get("name", "")
        if TOKEN_NAME.search(name) and TOKEN_VALUE.fullmatch(meta.get("content", "")):
            return f"meta {name}"
    text = page.text
    for form in info.forms:
        for _kind, name in form.inputs:
            if name and TOKEN_NAME.search(name):
                value = re.search(
                    r"name=[\"']?" + re.escape(name) + r"[\"']?[^>]*value=[\"']([^\"']+)", text
                ) or re.search(r"value=[\"']([^\"']+)[\"'][^>]*name=[\"']?" + re.escape(name), text)
                if value and TOKEN_VALUE.fullmatch(value.group(1)):
                    return f"form field {name}"
    return None


class CompressionGoblin(Goblin):
    name = "CompressionGoblin"
    flag = "compression"
    prefix = "CMP"
    order = 60
    description = "Content-Encoding and BREACH preconditions (no extra requests)"

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        pages = [p for p in ctx.store.sensitive_pages() if p.status and p.is_html]
        if not pages:
            result.not_assessed_reason = "no HTML pages returned"
            return result
        compressed: list[tuple[str, str]] = []  # (URL, encoding)
        tokens: list[tuple[str, str, str]] = []  # (URL, encoding, token)
        for page in pages:
            url = page.final_url or page.url
            encoding = page.header("content-encoding")
            if not encoding or encoding.lower() == "identity":
                result.findings.append(
                    self.finding(
                        title="Response not compressed",
                        status=Status.OK,
                        affected_url=url,
                        observed="No Content-Encoding",
                        why_it_matters="Check passed.",
                    )
                )
                continue
            compressed.append((url, encoding))
            token = csrf_token(ctx, page)
            if token:
                tokens.append((url, encoding, token))
        if tokens:
            result.findings.append(self._breach(ctx, compressed, tokens))
        elif compressed:
            result.findings.append(self._compressed(ctx, compressed))
        return result

    @staticmethod
    def _reproduce(ctx: TargetContext, url: str) -> list[str]:
        return [
            ctx.curl(url, "-s", "-o /dev/null", "-D -", "-H 'Accept-Encoding: gzip, br'")
            + " | grep -i '^content-encoding:'"
        ]

    def _compressed(self, ctx: TargetContext, pages: list[tuple[str, str]]) -> Finding:
        encodings = ", ".join(dict.fromkeys(encoding for _url, encoding in pages))
        return self.finding(
            title=f"HTTP compression enabled ({encodings})",
            status=Status.OBSERVATION,
            affected_url=pages[0][0],
            observed="\n".join(f"Content-Encoding: {e} on {url}" for url, e in pages),
            why_it_matters="Not a problem by itself. It is one precondition for BREACH.",
            reproduce=self._reproduce(ctx, pages[0][0]),
        )

    def _breach(
        self,
        ctx: TargetContext,
        compressed: list[tuple[str, str]],
        tokens: list[tuple[str, str, str]],
    ) -> Finding:
        """Compression and a secret in the same response are one finding; compressed pages
        without a secret are only mentioned."""
        lines = [
            f"Compressed ({encoding}) response contains a secret token ({token}): {url}"
            for url, encoding, token in tokens
        ]
        with_token = {url for url, _encoding, _token in tokens}
        rest = [url for url, _encoding in compressed if url not in with_token]
        if rest:
            lines.append(f"Also compressed, no token seen: {', '.join(rest)}")
        return self.finding(
            title="BREACH conditions may be present",
            status=Status.INFO,
            affected_url=tokens[0][0],
            observed="\n".join(lines),
            why_it_matters=(
                "HTTP compression is enabled on responses that hold a secret. If "
                "attacker-controlled input is reflected in the same compressed response, the "
                "token may be recoverable from response sizes."
            ),
            remediation=(
                "Mask tokens per response (XOR with a random value), or disable compression for "
                "responses containing secrets."
            ),
            reproduce=self._reproduce(ctx, tokens[0][0]),
            manual_steps=[
                "Check whether any request input is reflected in this response.",
                "Check whether the token changes on every response.",
                "Only report BREACH if reflection and a static token are both present.",
            ],
            references=["https://www.breachattack.com/"],
        )
