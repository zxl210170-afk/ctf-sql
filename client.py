"""Minimal throttled HTTP client (GET and POST) built on the standard library."""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from typing import Optional, Union
from urllib.parse import urlsplit, urlunsplit

from .models import HttpRequest, ResponseView, Target

MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class FetchError(Exception):
    """Transport-level failure; the SQL condition was not observed."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def parse_url(raw: str) -> Target:
    """Validate a GET URL and retain its raw query pairs for exact rebuilding."""
    from .request_parser import parse_url as _parse_url

    return _parse_url(raw)


class HttpClient:
    def __init__(
        self,
        *,
        timeout: float = 10.0,
        interval: float = 0.05,
        cookie: Optional[str] = None,
        insecure: bool = False,
        use_env_proxy: bool = True,
    ):
        self.timeout = timeout
        self.interval = interval
        self.cookie = cookie
        self.insecure = insecure
        self._last_end = 0.0
        self._lock = threading.Lock()
        handlers = [urllib.request.HTTPCookieProcessor(CookieJar())]
        if insecure:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=context))
        if not use_env_proxy:
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def _throttle(self) -> None:
        if self.interval > 0:
            wait = self.interval - (time.monotonic() - self._last_end)
            if wait > 0:
                time.sleep(wait)

    @staticmethod
    def _decode(body: bytes, charset: Optional[str]) -> str:
        if charset:
            try:
                return body.decode(charset, errors="replace")
            except LookupError:
                pass
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError:
            try:
                return body.decode("gb18030")
            except UnicodeDecodeError:
                return body.decode("utf-8", errors="replace")

    def _fetch_once(self, request_spec: HttpRequest, timeout: float) -> ResponseView:
        headers = {
            "User-Agent": "sqli-helper/0.2 (authorized lab testing)",
            "Accept": "text/html,application/xhtml+xml,text/plain,*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if self.cookie:
            headers["Cookie"] = self.cookie
        supplied_cookie = False
        for name, value in request_spec.headers:
            if name.lower() == "user-agent":
                headers.pop("User-Agent", None)
            if name.lower() == "cookie" and self.cookie:
                # Explicit --cookie takes precedence over a pasted Cookie.
                continue
            if name.lower() == "cookie":
                supplied_cookie = True
            headers[name] = value
        if request_spec.content_type:
            headers["Content-Type"] = request_spec.content_type
        data = None
        if request_spec.body is not None:
            data = request_spec.body.encode("utf-8")
            headers["Content-Length"] = str(len(data))
        elif request_spec.method == "POST":
            headers.setdefault("Content-Length", "0")
        request = urllib.request.Request(
            request_spec.url, data=data, headers=headers, method=request_spec.method
        )
        start = time.monotonic()
        status = 0
        response = None
        try:
            try:
                response = self._opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as exc:
                response = exc
            if response is None:
                raise FetchError("network", "服务器未返回响应")
            status = int(response.status)
            headers_out = response.headers
            final_url = response.geturl()
            try:
                body = response.read(MAX_RESPONSE_BYTES + 1)
            except http.client.IncompleteRead as exc:
                if len(exc.partial) > MAX_RESPONSE_BYTES:
                    raise FetchError("too_large", "响应超过 2 MiB 上限") from exc
                raise FetchError("network", "响应被截断") from exc
            if len(body) > MAX_RESPONSE_BYTES:
                raise FetchError("too_large", "响应超过 2 MiB 上限")
        except FetchError:
            raise
        except (socket.timeout, TimeoutError) as exc:
            raise FetchError("timeout", "请求超时") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (socket.timeout, TimeoutError)):
                raise FetchError("timeout", "请求超时") from exc
            raise FetchError("network", "连接失败：%s" % exc.reason) from exc
        except (http.client.HTTPException, OSError) as exc:
            raise FetchError("network", "连接异常：%s" % exc) from exc
        finally:
            self._last_end = time.monotonic()
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass
        elapsed = time.monotonic() - start
        text = self._decode(body, headers_out.get_content_charset())
        return ResponseView(
            status=status,
            text=text,
            content_type=headers_out.get_content_type().lower(),
            elapsed=elapsed,
            final_url=final_url,
        )

    def fetch(
        self, target: Union[str, HttpRequest], timeout: Optional[float] = None
    ) -> ResponseView:
        """Send a GET/POST request; retry a transient failure at most twice."""
        request_spec = (
            HttpRequest(method="GET", url=target)
            if isinstance(target, str)
            else target
        )
        effective_timeout = self.timeout if timeout is None else timeout
        last_error: Optional[FetchError] = None
        for attempt in range(3):
            with self._lock:
                self._throttle()
                try:
                    return self._fetch_once(request_spec, effective_timeout)
                except FetchError as exc:
                    # A size-limit error is deterministic and must not be retried.
                    if exc.kind == "too_large":
                        raise
                    last_error = exc
                    if attempt < 2:
                        time.sleep(0.15 * (attempt + 1))
        assert last_error is not None
        raise last_error
