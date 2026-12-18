"""Parse a raw HTTP response packet pasted as a reference sample.

Only the status and body matter for the page-signal oracle. Headers such as
Date/Server naturally vary between requests and are deliberately ignored.
"""

from __future__ import annotations

import re
from typing import List, Tuple

from .models import ResponseReference

_RESPONSE_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s+(.*))?$", re.IGNORECASE)
_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class ResponseInputError(ValueError):
    pass


def looks_like_raw_http_response(first_line: str) -> bool:
    return bool(_RESPONSE_LINE.match(first_line.strip().rstrip("\r")))


def parse_raw_http_response(raw: str) -> ResponseReference:
    """Validate a response status line, headers, blank line and body."""
    text = raw.replace("\r\r\n", "\r\n").replace("\r\n", "\n")
    if "\n\n" not in text:
        raise ResponseInputError("响应参考包缺少响应头与正文之间的空行")
    head, body = text.split("\n\n", 1)
    lines = head.split("\n")
    first = lines[0].strip() if lines else ""
    match = _RESPONSE_LINE.match(first)
    if not match:
        raise ResponseInputError("响应参考包第一行应类似 HTTP/1.1 200 OK")
    status = int(match.group(1))
    reason = (match.group(2) or "").strip()
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if line[0] in " \t":
            # Obsolete header folding: append to the previous value.
            if not headers:
                raise ResponseInputError("响应参考包头格式无效：%s" % line)
            name, value = headers[-1]
            headers[-1] = (name, value + " " + line.strip())
            continue
        if ":" not in line:
            raise ResponseInputError("响应参考包头格式无效（应为 Name: Value）：%s" % line)
        name, value = line.split(":", 1)
        name, value = name.strip(), value.strip()
        if not _HEADER_NAME.fullmatch(name):
            raise ResponseInputError("响应参考包头名称无效：%r" % name)
        headers.append((name, value))
    content_type = ""
    for name, value in headers:
        low = name.lower()
        if low == "content-type":
            content_type = value.split(";", 1)[0].strip().lower()
        elif low == "transfer-encoding" and "chunked" in value.lower():
            raise ResponseInputError(
                "暂不支持 chunked 编码的响应参考包；可在 Burp/curl 中取解码后的响应正文，"
                "或只填写页面固定文字"
            )
    return ResponseReference(
        status=status,
        body=body,
        content_type=content_type,
        reason=reason,
        headers=tuple(headers),
    )
