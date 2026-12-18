"""Small data types shared by probing, reporting and extraction."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional, Tuple


class InjectionType(str, Enum):
    INTEGER = "integer"
    STRING = "string"
    ERROR = "error"
    BOOLEAN = "boolean"
    TIME = "time"
    AUTO = "auto"


TYPE_LABELS = {
    InjectionType.INTEGER: "整数型",
    InjectionType.STRING: "字符型（单引号/双引号）",
    InjectionType.ERROR: "报错注入",
    InjectionType.BOOLEAN: "布尔盲注",
    InjectionType.TIME: "时间盲注（MySQL/MariaDB）",
    InjectionType.AUTO: "不确定（自动识别）",
}

WRAPPER_LABELS = {
    "integer": "整数上下文",
    "single": "单引号字符上下文",
    "double": "双引号字符上下文",
}


class Outcome(str, Enum):
    CONFIRMED = "confirmed"
    NOT_CONFIRMED = "not_confirmed"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class InjectionPoint:
    """One selectable parameter value in a query string, form body or JSON body."""

    location: str  # query | form | json
    label: str  # e.g. GET 查询参数 / POST 表单参数 / POST JSON 字段
    name: str
    value: Any  # str, or int/float for a numeric JSON leaf
    slot: int = 0  # raw pair index for query/form
    path: Tuple[Any, ...] = ()  # field path for JSON
    position: int = 0  # one-based among all points in the request


@dataclass(frozen=True)
class HttpRequest:
    """Fully rendered request, with method, URL, headers and optional body."""

    method: str
    url: str
    body: Optional[str] = None
    headers: Tuple[Tuple[str, str], ...] = ()
    content_type: Optional[str] = None


@dataclass(frozen=True)
class Target:
    """A GET/POST request template with one selected injection point."""

    scheme: str
    netloc: str
    path: str
    params: Tuple[str, ...]
    index: int
    method: str = "GET"
    body: Optional[str] = None
    body_kind: Optional[str] = None  # form | json | None
    content_type: Optional[str] = None
    headers: Tuple[Tuple[str, str], ...] = ()
    points: Tuple[InjectionPoint, ...] = ()

    @property
    def point(self) -> InjectionPoint:
        return self.points[self.index]

    def _render_parts(self, value: Optional[str]) -> Tuple[str, Optional[str]]:
        from urllib.parse import quote, urlencode, urlunsplit

        pairs = list(self.params)
        body = self.body
        if value is not None:
            point = self.point
            if point.location == "query":
                pairs[point.slot] = urlencode(
                    [(point.name, value)], quote_via=quote, safe=""
                )
            elif point.location == "form":
                body_pairs = (self.body or "").split("&")
                body_pairs[point.slot] = urlencode(
                    [(point.name, value)], quote_via=quote, safe=""
                )
                body = "&".join(body_pairs)
            elif point.location == "json":
                import json

                document = json.loads(self.body or "{}")
                cursor: Any = document
                for key in point.path[:-1]:
                    cursor = cursor[key]
                # Preserve numeric JSON types when the injected payload itself
                # is a numeric literal; otherwise send a JSON string.
                replacement: Any = value
                if isinstance(point.value, (int, float)) and not isinstance(point.value, bool):
                    if isinstance(value, str):
                        import re

                        if re.fullmatch(r"-?\d{1,18}", value):
                            replacement = int(value)
                cursor[point.path[-1]] = replacement
                body = json.dumps(document, ensure_ascii=False, separators=(",", ":"))
            else:
                raise ValueError("不支持的注入参数位置：%s" % point.location)
        url = urlunsplit((self.scheme, self.netloc, self.path, "&".join(pairs), ""))
        return url, body

    def render(self, value: Optional[str] = None) -> str:
        return self._render_parts(value)[0]

    def build_request(self, value: Optional[str] = None) -> HttpRequest:
        url, body = self._render_parts(value)
        content_type = None
        if self.method == "POST":
            content_type = self.content_type
            if not content_type:
                content_type = (
                    "application/json"
                    if self.body_kind == "json"
                    else "application/x-www-form-urlencoded"
                )
        return HttpRequest(
            method=self.method,
            url=url,
            body=body if self.method == "POST" else None,
            headers=self.headers,
            content_type=content_type,
        )

    @property
    def original_url(self) -> str:
        return self.render(None)

    @property
    def method_label(self) -> str:
        if self.method != "POST":
            return "GET"
        if self.body_kind == "json":
            return "POST（JSON）"
        if self.body_kind == "form":
            return "POST（表单 application/x-www-form-urlencoded）"
        return "POST"

    @property
    def parameter_name(self) -> str:
        return self.point.name

    @property
    def original_value(self) -> Any:
        return self.point.value

    @property
    def parameter_position(self) -> int:
        """One-based position among all parameters, including query/body/duplicates."""
        return self.index + 1


@dataclass(frozen=True)
class Wrapper:
    """An injection context in which a complete boolean SQL condition fits."""

    name: str
    kind: str
    label: str
    sql: str
    base: str

    def render(self, condition: str) -> str:
        return self.sql.format(base=self.base, expr=condition)


@dataclass(frozen=True)
class ErrorProbe:
    name: str
    label: str
    payload: str


@dataclass
class ResponseView:
    status: int
    text: str
    content_type: str
    elapsed: float
    final_url: str


@dataclass(frozen=True)
class ResponseReference:
    """An HTTP response packet pasted by the user as a page signal sample."""

    status: int
    body: str
    content_type: str = ""
    reason: str = ""
    headers: Tuple[Tuple[str, str], ...] = ()


@dataclass
class RequestRecord:
    role: str
    payload: Optional[str]
    url: str
    status: int
    elapsed: float
    decision: str
    snippet: str = ""
    method: str = "GET"
    body: Optional[str] = None


@dataclass
class CandidateResult:
    confirmed: bool
    oracle: Any = None
    reason: str = ""
    evidence: list = field(default_factory=list)
    inconclusive: bool = False
    retry_kind: Optional[str] = None
    wrapper: Any = None
    evidence_start: int = 0


@dataclass
class Finding:
    requested_type: InjectionType
    outcome: Outcome
    reason: str
    actual_type: Optional[InjectionType] = None
    wrapper: Optional[Wrapper] = None
    oracle: Any = None
    evidence: list = field(default_factory=list)
    winning_evidence: list = field(default_factory=list)
    baseline: Optional[RequestRecord] = None
    baseline_error_keys: frozenset = field(default_factory=frozenset)
    retry_kind: Optional[str] = None
    time_summary: str = ""

    @property
    def confirmed(self) -> bool:
        return self.outcome is Outcome.CONFIRMED


@dataclass
class ExtractionResult:
    expression: str
    value: str = ""
    kind: str = "error"  # text | empty | null | incomplete | error
    complete: bool = False
    reason: str = ""
    requests: int = 0
