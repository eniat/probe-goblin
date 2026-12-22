"""Settings: code defaults, overridden by a TOML file, overridden by CLI options."""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path

import httpx
from pydantic import BaseModel, Field

from probegoblin import __version__

USER_CONFIG = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "probegoblin"
USER_CONFIG_FILE = USER_CONFIG / "probegoblin.toml"

AUTH_PATHS = [
    "/login",
    "/signin",
    "/sign-in",
    "/account/login",
    "/user/login",
    "/auth/login",
    "/account",
    "/my-account",
    "/profile",
    "/register",
    "/signup",
    "/forgot-password",
    "/password/reset",
    "/reset-password",
]

API_PATHS = [
    "/api",
    "/api/v1",
    "/swagger",
    "/swagger-ui/",
    "/swagger-ui.html",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/openapi.json",
    "/swagger.json",
    "/graphql",
    "/graphiql",
]

DISCLOSURE_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/.DS_Store",
    "/server-status",
    "/server-info",
    "/phpinfo.php",
    "/info.php",
    "/web.config",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/.well-known/security.txt",
    "/security.txt",
    "/backup.zip",
    "/site.zip",
    "/metrics",
    "/.svn/wc.db",
    "/.hg/requires",
    "/debug/pprof/",
    "/composer.lock",
    "/package.json",
    "/docker-compose.yml",
    "/Dockerfile",
]

# URLs matching these words are never requested, so a supplied session is not ended
# and nothing is removed by a GET that the application treats as an action.
UNSAFE_URL_WORDS = [
    "logout",
    "log-out",
    "log_out",
    "signout",
    "sign-out",
    "sign_out",
    "logoff",
    "delete",
    "remove",
    "destroy",
    "unsubscribe",
]


# Words that make an endpoint found in client code an action, so --endpoints leaves it alone.
# Whole words of the path: "pay" matches /api/pay and /api/payNow, not /api/payments.
ENDPOINT_ACTION_WORDS = [
    "apply",
    "reset",
    "send",
    "create",
    "update",
    "cancel",
    "approve",
    "pay",
    "run",
    "add",
    "edit",
    "save",
    "set",
    "change",
    "insert",
    "submit",
    "confirm",
    "reject",
    "activate",
    "deactivate",
    "enable",
    "disable",
    "revoke",
    "grant",
    "invite",
    "execute",
    "exec",
    "trigger",
    "start",
    "stop",
    "restart",
    "shutdown",
    "clear",
    "purge",
    "flush",
    "drop",
    "import",
    "upload",
    "publish",
    "deploy",
    "sync",
    "generate",
    "regenerate",
    "rotate",
    "refund",
    "transfer",
    "withdraw",
    "purchase",
    "checkout",
    "redeem",
    "vote",
]

# Header names that carry a session or key, so a response fetched with one is not anonymous.
CREDENTIAL_HEADER = re.compile(r"auth|cookie|token|session|secret|credential|jwt|api-?key", re.I)


class ToolLimits(BaseModel):
    testssl: int = 900
    wafw00f: int = 120
    whatweb: int = 60
    retire: int = 60


class Settings(BaseModel):
    rate: float = 3.0
    concurrency: int = 3
    max_requests: int = 300
    timeout: float = 10.0
    max_response_bytes: int = 2 * 1024 * 1024
    max_js_bytes: int = 5 * 1024 * 1024
    max_js_files: int = 30
    max_robots_urls: int = 20
    max_urls: int = 30  # pages requested from a --urls file
    max_endpoints: int = 20  # endpoints requested with --endpoints
    max_redirects: int = 5
    blocked_threshold: int = 5
    browser_page_limit: int = 8
    user_agent: str = f"ProbeGoblin/{__version__}"
    extra_headers: dict[str, str] = Field(default_factory=dict)
    auth_paths: list[str] = Field(default_factory=lambda: list(AUTH_PATHS))
    api_paths: list[str] = Field(default_factory=lambda: list(API_PATHS))
    disclosure_paths: list[str] = Field(default_factory=lambda: list(DISCLOSURE_PATHS))
    unsafe_url_words: list[str] = Field(default_factory=lambda: list(UNSAFE_URL_WORDS))
    endpoint_action_words: list[str] = Field(default_factory=lambda: list(ENDPOINT_ACTION_WORDS))
    tool_limits: ToolLimits = Field(default_factory=ToolLimits)

    # Runtime only, never read from a file.
    cookie: str | None = Field(default=None, exclude=True)
    headers: dict[str, str] = Field(default_factory=dict, exclude=True)
    pinned_ip: str | None = Field(default=None, exclude=True)
    assume_yes: bool = Field(default=False, exclude=True)
    verbose: bool = Field(default=False, exclude=True)
    login: list[str] = Field(default_factory=list, exclude=True)  # paths or full URLs
    proxy: str | None = Field(default=None, exclude=True)
    url_list: list[str] = Field(default_factory=list, exclude=True)  # from --urls
    endpoints: bool = Field(default=False, exclude=True)
    testssl_json: Path | None = Field(default=None, exclude=True)  # folder for testssl's JSON

    def unsafe_url(self, url: httpx.URL) -> bool:
        """The path or query holds a word from unsafe_url_words."""
        lowered = (url.path + "?" + (url.query.decode() if url.query else "")).lower()
        return any(word in lowered for word in self.unsafe_url_words)

    @property
    def credentialed(self) -> bool:
        """Normal requests carry a session or key, from --cookie, --header or extra_headers."""
        names = [*self.headers, *self.extra_headers]
        return bool(self.cookie) or any(CREDENTIAL_HEADER.search(name) for name in names)

    def login_urls(self, target: str) -> list[str]:
        """--login values that apply to this target: paths on every target, full URLs only on
        their own scheme, host and port."""
        base = httpx.URL(target)
        out = []
        for value in self.login:
            if value.startswith("/"):
                url = base.copy_with(query=None, fragment=None).join(value)
            else:
                url = httpx.URL(value)
                if (url.scheme, url.host, url.port) != (base.scheme, base.host, base.port):
                    continue
            if str(url) not in out:
                out.append(str(url))
        return out

    @property
    def known_paths(self) -> list[str]:
        return [*self.auth_paths, *self.api_paths]

    def secret_values(self) -> list[str]:
        """Values that must never appear in output."""
        values = []
        if self.cookie:
            values.append(self.cookie)
            for part in self.cookie.split(";"):
                if "=" in part:
                    value = part.split("=", 1)[1].strip()
                    if len(value) >= 4:
                        values.append(value)
        for value in self.headers.values():
            if len(value) >= 4:
                values.append(value)
        return sorted(set(values), key=len, reverse=True)


def load_settings(path: Path | None = None) -> Settings:
    """Load defaults, then the user config file (or the one given) if it exists."""
    file = path or USER_CONFIG_FILE
    if path is not None and not path.is_file():
        raise FileNotFoundError(f"Config file not found: {path}")
    if file.is_file():
        with file.open("rb") as handle:
            data = tomllib.load(handle)
        return Settings.model_validate(data)
    return Settings()
