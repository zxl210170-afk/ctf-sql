"""Recognize GET/POST requests and build one injectable request template.

Supported inputs:
  * a URL (GET when it has a query string)
  * ``POST <url> [body]`` or a URL followed by a body
  * a pasted curl command (bash/PowerShell quoting)
  * a raw HTTP/1.x request (as copied from Burp/browser dev tools)

Bodies are form-urlencoded or JSON. Multipart is intentionally not supported.
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlsplit

from .models import InjectionPoint, Target

_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_RAW_REQUEST_LINE = re.compile(r"^([A-Za-z]+)\s+(\S+)\s+HTTP/\d(?:\.\d+)?\s*$")
_FORM_TYPE = "application/x-www-form-urlencoded"
_JSON_TYPE = "application/json"
_MANAGED_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection", "proxy-connection",
    "accept-encoding", "expect",
}


class RequestInputError(ValueError):
    """The pasted request could not be recognized or is not supported."""

    def __init__(self, message: str, *, code: Optional[str] = None):
        super().__init__(message)
        self.code = code


def looks_like_raw_http(first_line: str) -> bool:
    return bool(_RAW_REQUEST_LINE.match(first_line.strip("\r").strip()))


def raw_http_prelude(raw: str) -> Optional[Tuple[str, List[Tuple[str, str]]]]:
    """Return method/headers already present while collecting a pasted request."""
    normalized = raw.replace("\r\r\n", "\r\n").replace("\r\n", "\n")
    head = normalized.split("\n\n", 1)[0]
    lines = head.split("\n")
    if not lines or not looks_like_raw_http(lines[0]):
        return None
    first = _RAW_REQUEST_LINE.match(lines[0].strip().rstrip("\r"))
    assert first is not None
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if line[0] in " \t" or ":" not in line:
            raise RequestInputError("原始请求头格式无效（应为 Name: Value）：%s" % line)
        name, value = line.split(":", 1)
        headers.append((name.strip(), value.strip()))
    return first.group(1).upper(), headers


def looks_like_curl(first_line: str) -> bool:
    token = first_line.lstrip().lower()
    return token == "curl" or token.startswith(("curl ", "curl.exe ", "curl\t", "curl.exe\t"))


def _split_url(raw: str) -> Tuple[str, str, str, str]:
    raw = raw.strip()
    if not raw:
        raise RequestInputError("URL 不能为空")
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in raw):
        raise RequestInputError("URL 不能包含空格、换行或控制字符")
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise RequestInputError("只支持 http:// 或 https:// 开头的 URL")
    if not parts.netloc or not parts.hostname:
        raise RequestInputError("URL 缺少主机名")
    if parts.username is not None or parts.password is not None:
        raise RequestInputError("请不要把用户名或密码嵌在 URL 中")
    try:
        _ = parts.port
    except ValueError as exc:
        raise RequestInputError("URL 中的端口无效") from exc
    return scheme, parts.netloc, parts.path or "/", parts.query


def request_url_part(raw: str) -> str:
    """Extract a URL from the first whitespace-delimited token of user input."""
    text = raw.strip()
    if not text:
        return ""
    return text.split()[0]


def _normalize_headers(headers: Iterable[Any]) -> List[Tuple[str, str]]:
    normalized: List[Tuple[str, str]] = []
    for item in headers:
        if isinstance(item, str):
            if ":" not in item:
                raise RequestInputError("请求头格式无效（应为 Name: Value）：%s" % item)
            name, value = item.split(":", 1)
        else:
            name, value = item
        name = str(name).strip()
        value = str(value).strip()
        if not _HEADER_NAME.fullmatch(name):
            raise RequestInputError("请求头名称无效：%r" % name)
        if any(ch in value for ch in "\r\n\x00"):
            raise RequestInputError("请求头 %s 的值包含换行或空字节" % name)
        normalized.append((name, value))
    return normalized


def _decode_pair(raw_pair: str) -> Tuple[str, str, bool]:
    raw_name, sep, raw_value = raw_pair.partition("=")
    # Form fields and query strings both conventionally decode '+' as space.
    return unquote_plus(raw_name), (unquote_plus(raw_value) if sep else ""), bool(sep)


def _media_type(content_type: Optional[str]) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


def build_target(
    raw_url: str,
    *,
    method: str = "GET",
    body: Optional[str] = None,
    content_type: Optional[str] = None,
    cookie: Optional[str] = None,
    headers: Iterable[Any] = (),
) -> Target:
    """Validate a request and enumerate query, form or JSON scalar fields."""
    scheme, netloc, path, query = _split_url(raw_url)
    method = method.strip().upper()
    if method not in ("GET", "POST"):
        raise RequestInputError("目前只支持 GET 和 POST 请求，检测到 %s" % (method or "(空)"))
    normalized_headers = _normalize_headers(headers)
    header_ct: Optional[str] = None
    cookies: List[str] = []
    kept_headers: List[Tuple[str, str]] = []
    if isinstance(cookie, str) and any(ch in cookie for ch in "\r\n\x00"):
        raise RequestInputError("Cookie 不能包含换行或空字节")
    for name, value in normalized_headers:
        low = name.lower()
        if low == "content-type":
            header_ct = value
        elif low == "cookie":
            cookies.append(value)
        elif low not in _MANAGED_HEADERS:
            kept_headers.append((name, value))
    if cookie:
        if any(ch in cookie for ch in "\r\n\x00"):
            raise RequestInputError("Cookie 不能包含换行或空字节")
        cookies.append(cookie)
    if cookies:
        kept_headers.append(("Cookie", "; ".join(cookies)))
    effective_ct = content_type if content_type is not None else header_ct

    pairs = tuple(pair for pair in query.split("&") if pair) if query else ()
    points: List[InjectionPoint] = []

    def add_point(location: str, label: str, name: str, value: str, **extra: Any) -> None:
        points.append(
            InjectionPoint(
                location=location,
                label=label,
                name=name or "(空名称)",
                value=value,
                position=len(points) + 1,
                **extra,
            )
        )

    query_label = "GET 查询参数" if method == "GET" else "URL 查询参数"
    for slot, raw_pair in enumerate(pairs):
        name, value, _ = _decode_pair(raw_pair)
        if not name:
            continue
        add_point("query", query_label, name, value, slot=slot)

    if body is not None and not isinstance(body, str):
        raise RequestInputError("请求体必须是文本")

    if method == "GET":
        if body not in (None, ""):
            raise RequestInputError(
                "不支持带请求体的 GET；请把数据放在 URL 查询字符串中，或改用 POST",
                code="get_body",
            )
        if not pairs or not any(p.location == "query" for p in points):
            raise RequestInputError(
                "URL 中没有查询参数，例如 http://127.0.0.1/item.php?id=1",
                code="no_query",
            )
        return Target(
            scheme=scheme,
            netloc=netloc,
            path=path,
            params=pairs,
            index=0,
            method="GET",
            body=None,
            body_kind=None,
            content_type=None,
            headers=tuple(kept_headers),
            points=tuple(points),
        )

    # POST: body parameters live next to any query parameters already present.
    body_raw = body if body is not None else ""
    media = _media_type(effective_ct)
    body_kind: Optional[str] = None
    if media == "multipart/form-data" or media.startswith("multipart/"):
        raise RequestInputError(
            "暂不支持 multipart/form-data（含文件上传或 curl -F）；支持普通 POST 表单和 JSON",
            code="multipart",
        )
    has_body = bool(body_raw.strip())
    if has_body:
        if media in ("application/json", "text/json") or media.endswith("+json"):
            body_kind = "json"
        elif media in ("", _FORM_TYPE):
            if not media and body_raw.lstrip().startswith(("{", "[")):
                body_kind = "json"
            else:
                body_kind = "form"
        else:
            raise RequestInputError(
                "暂不支持该 POST 内容类型：%s（支持 application/x-www-form-urlencoded 与 JSON）" % effective_ct,
                code="content_type",
            )

    if body_kind == "json":
        try:
            document = json.loads(body_raw)
        except json.JSONDecodeError as exc:
            raise RequestInputError("请求体不是有效的 JSON：%s" % exc, code="invalid_json") from exc
        if not effective_ct:
            effective_ct = _JSON_TYPE

        def walk(node: Any, path_parts: Tuple[Any, ...], display: str) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    child_display = ("%s.%s" % (display, key)) if display else str(key)
                    walk(value, path_parts + (key,), child_display)
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    child_display = "%s[%d]" % (display or "body", index)
                    walk(value, path_parts + (index,), child_display)
            elif isinstance(node, bool) or node is None:
                return
            elif isinstance(node, str):
                add_point("json", "POST JSON 字段", display or "$", node, path=path_parts)
            elif isinstance(node, (int, float)):
                # Keep the numeric type so build_request can decide between
                # emitting a JSON number (numeric payload) or a JSON string.
                add_point("json", "POST JSON 字段", display or "$", node, path=path_parts)

        if isinstance(document, (dict, list)):
            walk(document, (), "")
        if not points:
            raise RequestInputError(
                "JSON 请求体必须是对象或数组，且至少包含一个字符串或数字叶子字段",
                code="no_json_fields",
            )

    elif body_kind == "form":
        if not effective_ct:
            effective_ct = _FORM_TYPE
        body_pairs = body_raw.split("&")
        for slot, raw_pair in enumerate(body_pairs):
            if not raw_pair:
                continue
            name, value, _ = _decode_pair(raw_pair)
            if not name:
                continue
            add_point("form", "POST 表单参数", name, value, slot=slot)
        if not points:
            raise RequestInputError("POST 表单请求体中没有可用字段", code="no_form_fields")
    elif not points:
        raise RequestInputError(
            "POST 请求中没有查询参数或请求体，无法确定注入点",
            code="no_post_fields",
        )

    return Target(
        scheme=scheme,
        netloc=netloc,
        path=path,
        params=pairs,
        index=0,
        method="POST",
        body=body_raw if body_kind is not None else None,
        body_kind=body_kind,
        content_type=effective_ct if (body_kind is not None or header_ct) else None,
        headers=tuple(kept_headers),
        points=tuple(points),
    )


def parse_url(raw: str) -> Target:
    """Backward-compatible GET URL parser used by the original callers/tests."""
    return build_target(raw, method="GET")


def _parse_header_arg(value: str) -> Tuple[str, str]:
    if value.startswith("@"):
        raise RequestInputError("暂不支持从文件读取 curl 请求头（-H @file）")
    if ":" not in value:
        raise RequestInputError("curl 的 -H/--header 需要 Name: Value 形式：%s" % value)
    name, header_value = value.split(":", 1)
    name = name.strip()
    header_value = header_value.strip()
    if not _HEADER_NAME.fullmatch(name) or any(ch in header_value for ch in "\r\n\x00"):
        raise RequestInputError("curl 的请求头格式无效：%s" % value)
    return name, header_value


def _data_value(opt: str, value: str) -> str:
    if opt != "--data-raw" and value.startswith("@"):
        raise RequestInputError("暂不支持 curl 的 @文件 数据（%s %s）；请粘贴实际请求体" % (opt, value))
    return value


def _urlencode_data(value: str) -> str:
    if value.startswith("@"):
        raise RequestInputError("暂不支持 curl --data-urlencode @文件")
    if "=" in value:
        name, content = value.split("=", 1)
        if content.startswith("@"):
            raise RequestInputError("暂不支持 curl --data-urlencode 从文件读取（name@file）")
        return name + "=" + quote_plus(content)
    if "@" in value:
        raise RequestInputError("暂不支持 curl --data-urlencode 从文件读取（name@file）")
    return quote_plus(value)


def _strip_curl_pipeline(command: str) -> str:
    """Ignore an unquoted shell pipe/redirection appended after the curl command.

    The helper never executes the command, so only curl's arguments are used.
    """
    quote: Optional[str] = None
    escaped = False
    i = 0
    while i < len(command):
        char = command[i]
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "$" and i + 1 < len(command) and command[i + 1] == "(":
            # Ignore redirection/pipe characters inside $(...).
            depth = 0
            j = i + 1
            while j < len(command):
                if command[j] == "(":
                    depth += 1
                elif command[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            i = j
        elif char in "|;<>\r\n&":
            return command[:i].rstrip()
        i += 1
    return command


def parse_curl(command: str) -> Target:
    """Recognize method, URL, headers, cookies and body from a curl command."""
    text = _strip_curl_pipeline(command.strip())
    # Backslash-newline is a shell line continuation, not a token separator.
    # Curly-brace / bracket substitution is sometimes how "Copy as cURL" is
    # formatted; unwrap it only around the whole command.
    if re.fullmatch(r"(?s)\{\s*curl\.exe.*\}|\{\s*curl\s.*\}", text):
        text = text[1:-1].strip()
    text = re.sub(r"(?:\\|`)\r?\n[ \t]*", " ", text)
    try:
        tokens = shlex.split(text, posix=True)
    except ValueError as exc:
        raise RequestInputError("curl 命令的引号不匹配：%s" % exc) from exc
    if not tokens or tokens[0].lower() not in ("curl", "curl.exe"):
        raise RequestInputError("不是 curl 命令")
    url: Optional[str] = None
    headers: List[Tuple[str, str]] = []
    data_parts: List[str] = []
    cookie_parts: List[str] = []
    explicit_method: Optional[str] = None
    get_mode = False
    json_mode = False

    ignored_long_values = {
        "--connect-timeout", "--max-time", "--retry", "--retry-delay", "--proxy", "--proxy-user",
        "--cacert", "--capath", "--cert", "--key", "--cert-type", "--output", "--dump-header",
        "--trace", "--trace-ascii", "--write-out", "--interface", "--dns-servers", "--resolve",
        "--connect-to", "--oauth2-bearer", "--aws-sigv4", "--cookie-jar", "--user-agent",
        "--referer", "--range", "--limit-rate", "--max-redirs", "--unix-socket", "--config",
        "--proto", "--proto-redir", "--cert-status", "--expect100-timeout", "--keepalive-time",
        "--local-port", "--noproxy", "--preproxy", "--socks4", "--socks4a", "--socks5",
        "--socks5-hostname", "--tls-max", "--ciphers", "--pass", "--login-options",
    }
    ignored_long_flags = {
        "--compressed", "--insecure", "--silent", "--show-error", "--location", "--location-trusted",
        "--include", "--verbose", "--http1.0", "--http1.1", "--http2", "--http2-prior-knowledge",
        "--fail", "--fail-with-body", "--no-keepalive", "--path-as-is", "--tlsv1.2", "--tlsv1.3",
        "--ipv4", "--ipv6", "--no-buffer", "--no-progress-meter", "--disable", "--globoff",
        "--raw", "--ssl", "--ssl-reqd", "--tr-encoding", "--styled-output",
    }

    i = 1
    end_options = False
    while i < len(tokens):
        token = tokens[i]
        if end_options:
            if url is None:
                url = token
            else:
                raise RequestInputError("curl 命令中出现了多个位置参数：%s" % token)
            i += 1
            continue
        if token == "--":
            end_options = True
            i += 1
            continue
        if token.startswith("--"):
            if "=" in token:
                opt, inline = token.split("=", 1)
            else:
                opt, inline = token, None

            def take_value(option: str) -> str:
                nonlocal i
                if inline is not None:
                    return inline
                if i + 1 >= len(tokens):
                    raise RequestInputError("curl 选项 %s 缺少参数" % option)
                i += 1
                return tokens[i]

            if opt in ("--data", "--data-ascii", "--data-binary", "--data-raw"):
                data_parts.append(_data_value(opt, take_value(opt)))
            elif opt == "--json":
                data_parts.append(_data_value(opt, take_value(opt)))
                json_mode = True
            elif opt == "--data-urlencode":
                data_parts.append(_urlencode_data(take_value(opt)))
            elif opt in ("--request",):
                explicit_method = take_value(opt).upper()
            elif opt == "--get":
                get_mode = True
            elif opt == "--header":
                headers.append(_parse_header_arg(take_value(opt)))
            elif opt == "--cookie":
                cookie = take_value(opt)
                if not cookie.strip():
                    raise RequestInputError("curl --cookie 的值为空")
                if "=" in cookie:
                    cookie_parts.append(cookie.strip())
                else:
                    file_hint = "（看起来是 Cookie 文件，不是 Cookie 字符串）" if cookie.endswith(".txt") else ""
                    raise RequestInputError(
                        "暂不支持从文件读取 Cookie：--cookie %s%s；请用 -b 'name=value' 或 -H 'Cookie: name=value' 粘贴实际 Cookie"
                        % (cookie.strip(), file_hint)
                    )
            elif opt == "--url":
                value = take_value(opt)
                if url is not None:
                    raise RequestInputError("curl 命令中只能有一个 URL")
                url = value
            elif opt == "--head":
                explicit_method = "HEAD"
            elif opt in ("--form", "--form-string"):
                raise RequestInputError("暂不支持 multipart/form-data 的 curl -F/--form 请求")
            elif opt in ignored_long_values:
                take_value(opt)
            elif opt in ignored_long_flags:
                pass
            elif opt in ("--help", "--version", "--manual"):
                raise RequestInputError("请粘贴完整的目标 curl 命令，而不是 %s" % opt)
            elif opt in ("--user",):
                take_value(opt)
            else:
                raise RequestInputError("curl 命令包含暂不支持的选项：%s" % opt)
            i += 1
            continue

        if token.startswith("-") and token != "-":
            rest = token[1:]
            if not rest:
                raise RequestInputError("curl 选项格式无效：%s" % token)
            # Flags without values may be combined, e.g. -sS or -kL.
            if len(rest) > 1 and rest[0] not in "XHdbAeumocxFG" and all(ch in "sSkLivfI046qG" for ch in rest):
                for ch in rest:
                    if ch == "G":
                        get_mode = True
                    elif ch == "I":
                        explicit_method = "HEAD"
                i += 1
                continue
            opt = rest[0]
            attached = rest[1:]
            if opt in "XHdbAeumocxF":
                if attached:
                    value = attached
                else:
                    if i + 1 >= len(tokens):
                        raise RequestInputError("curl 选项 -%s 缺少参数" % opt)
                    i += 1
                    value = tokens[i]
                if opt == "X":
                    explicit_method = value.upper()
                elif opt == "H":
                    headers.append(_parse_header_arg(value))
                elif opt == "d":
                    data_parts.append(_data_value("-d", value))
                elif opt == "b":
                    if not value.strip():
                        raise RequestInputError("curl -b 的 Cookie 值为空")
                    if "=" in value:
                        cookie_parts.append(value.strip())
                    else:
                        raise RequestInputError(
                            "暂不支持从文件读取 Cookie：-b %s；请用 -b 'name=value' 或 -H 'Cookie: name=value' 粘贴实际 Cookie"
                            % value.strip()
                        )
                elif opt == "F":
                    raise RequestInputError("暂不支持 multipart/form-data 的 curl -F/--form 请求")
                # A/e/u/m/o/c/x are ignored session/transport options.
            elif all(ch in "sSkLivfI046qG" for ch in rest):
                for ch in rest:
                    if ch == "G":
                        get_mode = True
                    elif ch == "I":
                        explicit_method = "HEAD"
            else:
                raise RequestInputError("curl 命令包含暂不支持或无效的选项：%s" % token)
            i += 1
            continue

        # A positional argument is the URL (curl also accepts unquoted URLs).
        if url is None:
            url = token
        else:
            raise RequestInputError("curl 命令中出现了未预期的额外参数：%s" % token)
        i += 1

    if url is None:
        raise RequestInputError("curl 命令中没有找到 URL")
    method = explicit_method or ("POST" if data_parts else "GET")
    if method not in ("GET", "POST"):
        raise RequestInputError("curl 命令的请求方法为 %s；目前只支持 GET 和 POST" % method)
    data = "&".join(data_parts) if data_parts else None
    if get_mode and data is not None:
        base = url.split("#", 1)[0]
        encoded = "&".join(
            (_urlencode_data(part) if " " in part else part)
            for part in data.split("&")
        )
        separator = "" if base.endswith(("?", "&")) else ("&" if "?" in base else "?")
        url = base + separator + encoded
        data = None
        if explicit_method is None:
            method = "GET"
        elif method == "HEAD":
            raise RequestInputError("目前只支持 GET 和 POST 请求")
    elif data is not None and method == "GET":
        raise RequestInputError(
            "curl 用 -X GET 发送请求体的情况暂不支持；可用 -G 把数据放入 URL 查询参数",
            code="get_body",
        )
    has_header_ct = any(name.lower() == "content-type" for name, _ in headers)
    header_json = any(
        name.lower() == "content-type" and "json" in value.lower() for name, value in headers
    )
    if data is not None and (json_mode or header_json) and not has_header_ct:
        headers.append(("Content-Type", _JSON_TYPE))
    cookie = "; ".join(cookie_parts) if cookie_parts else None
    return build_target(url, method=method, body=data, cookie=cookie, headers=headers)


def parse_raw_http(raw: str, *, default_scheme: Optional[str] = None) -> Target:
    """Recognize a raw HTTP/1.x request with headers and optional body."""
    normalized = raw.replace("\r\r\n", "\r\n").replace("\r\n", "\n")
    if "\n\n" in normalized:
        head, body = normalized.split("\n\n", 1)
    else:
        head = normalized
        body = ""
    lines = [line.strip("\r") for line in head.split("\n") if line.strip("\r")]
    first = lines[0].strip().rstrip("\r") if lines else ""
    match = _RAW_REQUEST_LINE.match(first)
    if not match:
        raise RequestInputError("原始 HTTP 请求的第一行应类似 POST /api?id=1 HTTP/1.1")
    method = match.group(1).upper()
    request_target = match.group(2)
    if method not in ("GET", "POST"):
        raise RequestInputError("原始请求的请求方法为 %s；目前只支持 GET 和 POST" % method)
    host: Optional[str] = None
    headers: List[Tuple[str, str]] = []
    cookie_parts: List[str] = []
    content_length: Optional[int] = None
    for line in lines[1:]:
        if not line.strip():
            continue
        if line[0] in " \t":
            raise RequestInputError("暂不支持折行的 HTTP 请求头")
        if ":" not in line:
            raise RequestInputError("原始请求头格式无效（应为 Name: Value）：%s" % line)
        name, value = line.split(":", 1)
        name, value = name.strip(), value.strip()
        if not _HEADER_NAME.fullmatch(name) or any(ch in value for ch in "\r\n\x00"):
            raise RequestInputError("原始请求头格式无效：%s" % line)
        low = name.lower()
        if low == "host":
            host = value
        elif low == "content-length":
            try:
                content_length = int(value)
            except ValueError as exc:
                raise RequestInputError("Content-Length 无效：%s" % value) from exc
            if content_length < 0:
                raise RequestInputError("Content-Length 不能为负数")
        elif low == "transfer-encoding":
            if "chunked" in value.lower():
                raise RequestInputError("暂不支持 chunked 编码的原始请求；请使用带 Content-Length 的请求")
        elif low in _MANAGED_HEADERS:
            continue
        elif low == "cookie":
            cookie_parts.append(value)
        else:
            headers.append((name, value))

    if request_target.lower().startswith(("http://", "https://")):
        url = request_target
    else:
        if not request_target.startswith("/"):
            raise RequestInputError("原始请求的目标应是 /path?query 或完整的 http(s) URL")
        if not host:
            raise RequestInputError("原始请求缺少 Host 请求头，无法确定目标主机")
        if any(ch in host for ch in " /\\\r\n\x00"):
            raise RequestInputError("原始请求的 Host 请求头无效：%s" % host)
        scheme = default_scheme
        if scheme is None:
            scheme = "http"
            if host.rsplit(":", 1)[-1] == "443" and not host.endswith("]"):
                scheme = "https"
            for name, value in headers:
                if name.lower() in ("origin", "referer"):
                    if value.lower().startswith("https://"):
                        scheme = "https"
                    elif value.lower().startswith("http://"):
                        scheme = "http"
        url = "%s://%s%s" % (scheme, host, request_target)
    cookie = "; ".join(cookie_parts) if cookie_parts else None
    if method == "GET":
        return build_target(url, method="GET", headers=headers, cookie=cookie)
    # Treat an empty POST body as absent (it may still have URL query parameters).
    body_arg = body if body.strip() else None
    return build_target(url, method="POST", body=body_arg, headers=headers, cookie=cookie)


def sanitize_raw_paste(raw: str) -> str:
    """Normalize a raw request copied from a browser/clipboard on Windows."""
    return raw.replace("\r\r\n", "\r\n").replace("\r\n", "\n")


def parse_raw_http_tolerant(raw: str, *, default_scheme: Optional[str] = None) -> Target:
    """Accept requests pasted without the blank line before the body.

    A browser copy may omit the blank-line separator when the selection is
    pasted into line-oriented prompts. If the last header is a Content-Type
    and the remaining lines are not headers, treat them as the body.
    """
    text = sanitize_raw_paste(raw)
    if "\n\n" in text:
        return parse_raw_http(text, default_scheme=default_scheme)
    lines = text.split("\n")
    try:
        return parse_raw_http(text, default_scheme=default_scheme)
    except RequestInputError as exc:
        message = str(exc)
    # No blank separator. Find where a JSON/form body begins after headers.
    if not looks_like_raw_http(lines[0]):
        raise RequestInputError(message)
    split_at: Optional[int] = None
    content_type_json = False
    for idx in range(1, len(lines)):
        line = lines[idx]
        if not line.strip():
            continue
        if line.lower().startswith("content-type:") and "json" in line.lower():
            content_type_json = True
        if line.lstrip().startswith(("{", "[")) and content_type_json:
            split_at = idx
            break
        if line and not line.startswith((" ", "\t")) and ":" not in line:
            split_at = idx
            break
    if split_at is None:
        raise RequestInputError(message)
    rebuilt = "\n".join(lines[:split_at]) + "\n\n" + "\n".join(lines[split_at:])
    return parse_raw_http(rebuilt, default_scheme=default_scheme)


def parse_target_text(raw: str) -> Target:
    """Recognize a complete single-value target (not for interactive body prompts)."""
    text = raw.strip()
    if not text:
        raise RequestInputError("目标不能为空")
    if looks_like_raw_http(text.splitlines()[0]):
        return parse_raw_http_tolerant(text)
    if looks_like_curl(text):
        return parse_curl(text)
    lower = text.lower()
    if lower.startswith("post "):
        rest = text[5:].strip()
        parts = rest.split(None, 1)
        if len(parts) == 1:
            return build_target(parts[0], method="POST")
        return build_target(parts[0], method="POST", body=parts[1])
    if lower.startswith("get "):
        return build_target(text[4:].strip(), method="GET")
    url_parts = text.split(None, 1)
    if len(url_parts) == 2 and url_parts[0].lower().startswith(("http://", "https://")):
        return build_target(url_parts[0], method="POST", body=url_parts[1])
    return parse_url(text)
