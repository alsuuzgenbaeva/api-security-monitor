from __future__ import annotations

import http.cookiejar
import re
import time
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlencode, urljoin

from .models import Credentials, RequestSpec
from .target import LocalTarget, TargetSecurityError


class AuthenticationError(RuntimeError):
    pass


@dataclass(frozen=True)
class HttpResponse:
    status: int
    url: str


class _LoopbackRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, target: LocalTarget):
        super().__init__()
        self.target = target

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.target.validate_redirect(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HttpClient:
    """Small urllib client preserving application authentication and CSRF."""

    _csrf_pattern = re.compile(r'name=["\']_csrf["\'][^>]*value=["\']([^"\']+)', re.IGNORECASE)

    def __init__(self, target: LocalTarget, timeout_seconds: float, credentials: Credentials | None = None):
        self.target = target
        self.timeout_seconds = timeout_seconds
        self.credentials = credentials
        self._cookies = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(_LoopbackRedirectHandler(target))
        self._opener.add_handler(urllib.request.HTTPCookieProcessor(self._cookies))
        self._csrf_token: str | None = None
        self._authenticated = False
        self._authentication_request_count = 0
        self._last_request_started_at_utc: datetime | None = None

    @property
    def authenticated(self) -> bool:
        return self._authenticated

    @property
    def authentication_request_count(self) -> int:
        return self._authentication_request_count

    @property
    def last_request_started_at_utc(self) -> datetime | None:
        return self._last_request_started_at_utc

    def request(self, spec: RequestSpec) -> HttpResponse:
        self._last_request_started_at_utc = None
        deadline = time.monotonic() + self.timeout_seconds
        if spec.method == "POST" and not self._authenticated:
            self._authenticate(deadline)
        self._last_request_started_at_utc = datetime.now(timezone.utc)
        response = self._open(spec, csrf_token=self._csrf_token, deadline=deadline)
        if self._looks_like_login(response):
            csrf_token = self._authenticate(deadline)
            self._last_request_started_at_utc = datetime.now(timezone.utc)
            response = self._open(spec, csrf_token=csrf_token, deadline=deadline)
        return response

    def _authenticate(self, deadline: float) -> str:
        if self.credentials is None:
            raise AuthenticationError("A protected endpoint requires credentials")
        login_url = self.target.url_for("/login")
        token = self._load_login_csrf_token(login_url, deadline)

        form = urlencode({"username": self.credentials.username, "password": self.credentials.password, "_csrf": token})
        request = urllib.request.Request(
            login_url,
            data=form.encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded", "X-CSRF-TOKEN": token},
            method="POST",
        )
        try:
            self._authentication_request_count += 1
            with self._opener.open(request, timeout=self._remaining_timeout(deadline)) as response:
                response.read(8 * 1024)
                if response.status in {401, 403} or response.geturl().rstrip("/").endswith("/login"):
                    raise AuthenticationError("The local application rejected the supplied credentials or CSRF token")
        except urllib.error.HTTPError as exc:
            if exc.code in {401, 403}:
                raise AuthenticationError("The local application rejected the supplied credentials or CSRF token") from exc
            raise AuthenticationError(f"Login failed with HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise AuthenticationError(f"Unable to submit the local login form: {type(exc).__name__}") from exc

        # Spring Security rotates the session CSRF token after successful
        # authentication. The token in the submitted login form is therefore
        # no longer valid for the first protected POST. Re-read the generated
        # login page in the authenticated session instead of reusing it.
        self._csrf_token = self._load_login_csrf_token(login_url, deadline)
        self._authenticated = True
        return self._csrf_token

    def _load_login_csrf_token(self, login_url: str, deadline: float) -> str:
        try:
            self._authentication_request_count += 1
            login_request = urllib.request.Request(login_url, method="GET")
            with self._opener.open(login_request, timeout=self._remaining_timeout(deadline)) as response:
                body = response.read(64 * 1024).decode("utf-8", errors="replace")
                token_match = self._csrf_pattern.search(body)
                token = token_match.group(1) if token_match else None
        except (urllib.error.URLError, OSError) as exc:
            raise AuthenticationError(f"Unable to load the local login form: {type(exc).__name__}") from exc
        if not token:
            raise AuthenticationError("The local login form did not expose a CSRF token")
        return token

    def _looks_like_login(self, response: HttpResponse) -> bool:
        # A protected request can legitimately return 401/403 (for example, a
        # CSRF rejection or an authorization failure). Retrying those responses
        # creates a second server-side request-log record for one measured
        # scenario request. Form-login redirects are the unambiguous signal that
        # this client needs to authenticate and retry.
        return response.url.rstrip("/").endswith("/login")

    def _open(self, spec: RequestSpec, csrf_token: str | None, deadline: float) -> HttpResponse:
        headers: dict[str, str] = {}
        if spec.content_type:
            headers["Content-Type"] = spec.content_type
        if csrf_token and spec.method not in {"GET", "HEAD", "OPTIONS"}:
            headers["X-CSRF-TOKEN"] = csrf_token
        request = urllib.request.Request(
            self.target.url_for(spec.path),
            data=spec.body,
            headers=headers,
            method=spec.method,
        )
        try:
            with self._opener.open(request, timeout=self._remaining_timeout(deadline)) as response:
                return HttpResponse(response.status, response.geturl())
        except urllib.error.HTTPError as exc:
            return HttpResponse(exc.code, exc.geturl())

    @staticmethod
    def _remaining_timeout(deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP request deadline exceeded")
        return remaining

    def close(self) -> None:
        # CookieJar is memory-only and is dropped with the client.  This method
        # makes the lifecycle explicit for callers and tests.
        self._csrf_token = None
        self._authenticated = False
        self._cookies.clear()
