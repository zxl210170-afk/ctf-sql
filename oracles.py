"""Response normalization and the three truth channels."""

from __future__ import annotations

import difflib
import html as html_lib
import re
from html.parser import HTMLParser
from statistics import median
from typing import List, Optional, Sequence, Tuple

from .models import ResponseReference, ResponseView

_WS = re.compile(r"\s+")
_SKIP_TAGS = {"script", "style", "noscript", "template"}


class _VisibleHTML(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._stack: List[Tuple[str, bool]] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in _SKIP_TAGS:
            self._stack.append((tag, True))
            self._skip += 1
            return
        hidden = any(
            (name == "hidden" or (name == "aria-hidden" and value == "true"))
            for name, value in attrs
        )
        if hidden:
            self._stack.append((tag, True))
            self._skip += 1
        elif tag in {"br", "p", "div", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6"}:
            self._stack.append((tag, False))
            self.parts.append(" ")
        else:
            self._stack.append((tag, False))

    def handle_startendtag(self, tag: str, attrs) -> None:
        if tag not in _SKIP_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        # Tolerate malformed HTML: pop to the matching open element if present.
        for pos in range(len(self._stack) - 1, -1, -1):
            if self._stack[pos][0] == tag:
                for _, hidden in self._stack[pos:]:
                    if hidden:
                        self._skip -= 1
                del self._stack[pos:]
                break
        if tag not in _SKIP_TAGS:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self._skip == 0:
            self.parts.append(data)


def normalize_ws(text: str) -> str:
    return _WS.sub(" ", text).strip()


def normalize_marker(text: str) -> str:
    return normalize_ws(text)


def looks_like_html(view: ResponseView) -> bool:
    if "html" in view.content_type or "xml" in view.content_type:
        return True
    head = view.text.lstrip()[:256].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<body" in head


def visible_text(view: ResponseView) -> str:
    if not looks_like_html(view):
        return normalize_ws(view.text)
    parser = _VisibleHTML()
    try:
        parser.feed(view.text)
        parser.close()
    except Exception:
        # HTMLParser is forgiving; if it still fails, preserve raw data.
        return normalize_ws(view.text)
    return normalize_ws("".join(parser.parts))


def truncate(text: str, limit: int = 90) -> str:
    text = normalize_ws(text)
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 3)] + "..."


def diff_snippets(left: str, right: str, radius: int = 45) -> str:
    """A compact human-readable excerpt around the first visible difference."""
    left = normalize_ws(left)
    right = normalize_ws(right)
    if left == right:
        return "可见文字相同"
    if "\x00COND\x00" in left or "\x00COND\x00" in right:
        left = left.replace("\x00COND\x00", "⟨条件⟩")
        right = right.replace("\x00COND\x00", "⟨条件⟩")
    matcher = difflib.SequenceMatcher(None, left, right, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue

        def cut(text: str, start: int, end: int) -> str:
            a = max(0, start - radius)
            b = min(len(text), end + radius)
            return ("..." if a > 0 else "") + text[a:b] + ("..." if b < len(text) else "")

        return "真页面: %s | 假页面: %s" % (cut(left, i1, i2), cut(right, j1, j2))
    return "可见文字不同"


_ALERT_PATTERNS = (
    re.compile(r"\balert\s*\(\s*'((?:\\.|[^'\\])*)'\s*\)", re.I | re.S),
    re.compile(r'\balert\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)', re.I | re.S),
    re.compile(r"\balert\s*\(\s*`((?:\\.|[^`\\])*)`\s*\)", re.I | re.S),
)


def _js_unescape(value: str) -> str:
    escapes = {"n": "\n", "r": "\r", "t": "\t"}
    return re.sub(r"\\(.)", lambda match: escapes.get(match.group(1), match.group(1)), value)


def alert_messages(text: str) -> List[str]:
    """Messages shown by JavaScript alert(...) are visible to the user.

    They sit inside <script>, so the normal HTML visibility extraction skips
    them. Marker matching includes these explicit user-facing dialogs while
    still ignoring arbitrary script/hidden-field content.
    """
    messages: List[str] = []
    for pattern in _ALERT_PATTERNS:
        for match in pattern.finditer(text):
            message = normalize_ws(html_lib.unescape(_js_unescape(match.group(1))))
            if message and message not in messages:
                messages.append(message)
    return messages


def signal_text(view: ResponseView) -> str:
    """Text usable for explicit marker matching: page text plus alert dialogs."""
    parts: List[str] = []
    visible = visible_text(view)
    if visible:
        parts.append(visible)
    for message in alert_messages(view.text):
        if message not in parts:
            parts.append(message)
    return normalize_ws(" ".join(parts))


def reference_matches(view: ResponseView, reference: ResponseReference) -> bool:
    """Compare a live response with a pasted raw HTTP response sample.

    Status must agree. Headers such as Date/Server are ignored. Matching uses
    visible text, alert text, or the whole normalized body, so a script-only
    response (alert(...);history.back()) is still recognizable.
    """
    if view.status != reference.status:
        return False
    reference_view = ResponseView(
        status=reference.status,
        text=reference.body,
        content_type=reference.content_type,
        elapsed=0.0,
        final_url="pasted-response-reference",
    )
    reference_signal = signal_text(reference_view)
    view_signal = signal_text(view)
    if reference_signal and view_signal == reference_signal:
        return True
    if normalize_ws(reference.body) == normalize_ws(view.text):
        return True
    if len(reference_signal) >= 6 and reference_signal in view_signal:
        return True
    return False


class MarkerOracle:
    """A page truth channel anchored by fixed text or a pasted response."""

    kind = "marker"
    repeatable = True

    def __init__(self, true_marker, false_marker):
        # Either side may be a fixed-text string or a ResponseReference.
        self.true_marker = true_marker
        self.false_marker = false_marker
        # For a one-sided signal the other side is learned from the control
        # responses (1=1 / 1=2): the expected HTTP status of the unknown side.
        self.other_status: Optional[int] = None
        self.last_error = ""
        self._calibrated_true_status: Optional[int] = None
        self._calibrated_false_status: Optional[int] = None

    @property
    def one_sided(self) -> bool:
        return bool(self.true_marker) != bool(self.false_marker)

    @staticmethod
    def _is_reference(signal) -> bool:
        return isinstance(signal, ResponseReference)

    @classmethod
    def _matches(cls, signal, view: ResponseView) -> bool:
        if not signal:
            return False
        if cls._is_reference(signal):
            return reference_matches(view, signal)
        return signal in signal_text(view)

    @classmethod
    def _side_name(cls, signal) -> str:
        return "页面响应参考包" if cls._is_reference(signal) else "固定文字"

    def calibrate(self, true_view: ResponseView, false_view: ResponseView) -> bool:
        """Check supplied signal(s) against known-true/false controls.

        With only one side supplied, remember the HTTP status of the control
        response on the unknown side. That side is later recognized by the
        absence of the known signal AND that status, never by absence alone.
        """
        self.other_status = None
        self.last_error = ""
        self._calibrated_true_status = true_view.status
        self._calibrated_false_status = false_view.status
        if not self.true_marker and not self.false_marker:
            self.last_error = "没有提供固定文字标记或响应参考包"
            return False
        if self.true_marker and not self._matches(self.true_marker, true_view):
            self.last_error = "条件为真（1=1）的页面没有匹配你填写的真%s" % self._side_name(self.true_marker)
            return False
        if self.false_marker and not self._matches(self.false_marker, false_view):
            self.last_error = "条件为假（1=2）的页面没有匹配你填写的假%s" % self._side_name(self.false_marker)
            return False
        if self.true_marker and self.false_marker:
            if self._matches(self.false_marker, true_view) or self._matches(self.true_marker, false_view):
                self.last_error = "真、假判定信号出现在同一页面（或同一个响应同时匹配两边），无法区分真/假"
                return False
            return True
        if self.false_marker:
            # Only the false side is known. A true page must not match it.
            if self._matches(self.false_marker, true_view):
                self.last_error = "条件为真（1=1）的页面仍然匹配假判定信号，无法用单边假信号区分"
                return False
            self.other_status = true_view.status
            return True
        # Only the true side is known. The false page must not match it.
        if self._matches(self.true_marker, false_view):
            self.last_error = "条件为假（1=2）的页面仍然匹配真判定信号，无法用单边真信号区分"
            return False
        self.other_status = false_view.status
        return True

    def classify(self, view: ResponseView, condition: Optional[str] = None) -> str:
        # A database error (even one carrying the marker text) is never proof
        # of a SQL truth value. In extraction this forces an explicit stop
        # instead of turning an invalid expression into a fake "true".
        if error_signatures(view):
            return "unknown"
        if self.true_marker and self.false_marker:
            has_true = self._matches(self.true_marker, view)
            has_false = self._matches(self.false_marker, view)
            if has_true and not has_false:
                return "true"
            if has_false and not has_true:
                return "false"
            return "unknown"
        if self.false_marker:
            if self._matches(self.false_marker, view):
                return "false" if view.status == self._calibrated_false_status else "unknown"
            if self.other_status is not None and view.status == self.other_status:
                return "true"
            return "unknown"
        if self.true_marker:
            if self._matches(self.true_marker, view):
                return "true" if view.status == self._calibrated_true_status else "unknown"
            if self.other_status is not None and view.status == self.other_status:
                return "false"
            return "unknown"
        return "unknown"

    def decision(self, verdict: str) -> str:
        if verdict == "unknown" and getattr(self, "last_error", ""):
            return self.last_error
        if self.false_marker and not self.true_marker:
            if verdict == "false":
                return "命中条件为假时的判定信号"
            if verdict == "true":
                return "未命中假判定信号，且 HTTP 状态码与真对照一致（真侧为对照推断）"
            return "假判定信号未命中但状态码与已校准真对照不一致，或出现数据库报错，无法判定"
        if self.true_marker and not self.false_marker:
            if verdict == "true":
                return "命中条件为真时的判定信号"
            if verdict == "false":
                return "未命中真判定信号，且 HTTP 状态码与假对照一致（假侧为对照推断）"
            return "真判定信号未命中但状态码与已校准假对照不一致，或出现数据库报错，无法判定"
        if verdict == "true":
            return "命中条件为真时的判定信号，且未命中假判定信号"
        if verdict == "false":
            return "命中条件为假时的判定信号，且未命中真判定信号"
        return "真/假判定信号同时匹配、同时未匹配，或出现数据库报错，无法判定"

    @staticmethod
    def _describe_spec(signal) -> str:
        if isinstance(signal, ResponseReference):
            body_len = len(signal.body.encode("utf-8"))
            return "HTTP %d 响应参考包（%d 字节正文）" % (signal.status, body_len)
        return "「%s」" % signal

    def describe(self) -> str:
        false_is_ref = self._is_reference(self.false_marker)
        true_is_ref = self._is_reference(self.true_marker)
        if self.false_marker and not self.true_marker:
            if self.one_sided and false_is_ref:
                return (
                    "响应参考包（仅提供假响应参考包：%s；真侧由对照推断：未匹配该包且状态码与 1=1 对照一致）"
                    % self._describe_spec(self.false_marker)
                )
            return (
                "固定文字标记（仅提供假标记：%s；真侧由对照推断：未出现假标记且状态码与 1=1 对照一致）"
                % self.false_marker
            )
        if self.true_marker and not self.false_marker:
            if self.one_sided and true_is_ref:
                return (
                    "响应参考包（仅提供真响应参考包：%s；假侧由对照推断：未匹配该包且状态码与 1=2 对照一致）"
                    % self._describe_spec(self.true_marker)
                )
            return (
                "固定文字标记（仅提供真标记：%s；假侧由对照推断：未出现真标记且状态码与 1=2 对照一致）"
                % self.true_marker
            )
        if true_is_ref or false_is_ref:
            return "页面判定信号（真：%s；假：%s）" % (
                self._describe_spec(self.true_marker), self._describe_spec(self.false_marker)
            )
        return "固定文字标记（真：%s；假：%s）" % (self.true_marker, self.false_marker)

    def is_new_error(self, view: ResponseView, baseline_keys) -> List[str]:
        return [s.label for s in error_signatures(view) if s.key not in baseline_keys]


class SignatureOracle:
    kind = "signature"
    repeatable = True

    def __init__(self, true_view: ResponseView, false_view: ResponseView):
        self.true_condition: Optional[str] = None
        self.false_condition: Optional[str] = None
        self.true_signature = (true_view.status, visible_text(true_view))
        self.false_signature = (false_view.status, visible_text(false_view))
        self.difference = self._difference()

    def calibrate_conditions(self, true_condition: str, false_condition: str) -> None:
        """Forget literal predicates echoed by the app when comparing signatures.

        Otherwise a page that merely reflects its query string can look like
        a controllable truth channel (two different texts, same each time).
        """
        self.true_condition = normalize_ws(true_condition)
        self.false_condition = normalize_ws(false_condition)
        # The views were not retained, so recover signatures from the already
        # normalized strings. This runs before the wrapper's first classify.
        self.true_signature = (self.true_signature[0], self._redact(self.true_signature[1], self.true_condition))
        self.false_signature = (self.false_signature[0], self._redact(self.false_signature[1], self.false_condition))
        self.difference = self._difference()

    @staticmethod
    def _redact(text: str, condition: Optional[str]) -> str:
        if condition:
            return text.replace(condition, "\x00COND\x00")
        return text

    def _difference(self) -> str:
        (ts, tt), (fs, ft) = self.true_signature, self.false_signature
        if ts != fs:
            return "HTTP 状态码不同：真 %d / 假 %d；%s" % (ts, fs, diff_snippets(tt, ft))
        return diff_snippets(tt, ft)

    def classify(self, view: ResponseView, condition: Optional[str] = None) -> str:
        text = self._redact(visible_text(view), normalize_ws(condition) if condition else None)
        signature = (view.status, text)
        if signature == self.true_signature:
            return "true"
        if signature == self.false_signature:
            return "false"
        return "unknown"

    def decision(self, verdict: str) -> str:
        if verdict == "true":
            return "页面签名与已校准的真原型一致"
        if verdict == "false":
            return "页面签名与已校准的假原型一致"
        return "页面签名与已校准的真/假原型都不一致"

    def describe(self) -> str:
        return "自动比较可见文字与状态码；差异：%s" % self.difference

    def is_new_error(self, view: ResponseView, baseline_keys) -> List[str]:
        return [s.label for s in error_signatures(view) if s.key not in baseline_keys]


class TimeOracle:
    kind = "time"
    repeatable = False
    FAST_FRACTION = 0.40
    DELAY_FRACTION = 0.55

    def __init__(self, baseline_median: float, idle_median: float, sleep_seconds: float):
        self.baseline_median = baseline_median
        self.idle_median = idle_median
        self.sleep_seconds = sleep_seconds
        self.fast_limit = idle_median + sleep_seconds * self.FAST_FRACTION
        self.delayed_limit = idle_median + sleep_seconds * self.DELAY_FRACTION

    def classify_elapsed(self, elapsed: float) -> str:
        if elapsed <= self.fast_limit:
            return "false"
        if elapsed >= self.delayed_limit:
            return "true"
        return "unknown"

    def classify(self, view: ResponseView, condition: Optional[str] = None) -> str:
        return self.classify_elapsed(view.elapsed)

    def decision(self, verdict: str) -> str:
        if verdict == "true":
            return "耗时达到已校准的延时区"
        if verdict == "false":
            return "耗时处于已校准的快速区"
        return "耗时落在真/假阈值之间，无法判定"

    def describe(self) -> str:
        return (
            "耗时判定：原始基线中位数 %.3fs；不休眠对照中位数 %.3fs；休眠 %.3fs；"
            "<= %.3fs 判假，>= %.3fs 判真"
            % (
                self.baseline_median,
                self.idle_median,
                self.sleep_seconds,
                self.fast_limit,
                self.delayed_limit,
            )
        )

    def is_new_error(self, view: ResponseView, baseline_keys) -> List[str]:
        return [s.label for s in error_signatures(view) if s.key not in baseline_keys]


# Specific database error fingerprints. Generic words such as "error" are not
# evidence by themselves: ordinary pages or baseline errors would be false hits.
_ERROR_PATTERNS = [
    ("mysql_syntax", "MySQL/MariaDB 语法报错", re.compile(r"you have an error in your sql syntax", re.I)),
    ("mysql_exception", "MySQL/MariaDB 驱动报错", re.compile(r"mysqli_sql_exception|mysql_(?:query|fetch_\w+|num_rows)\(\)|mysqlnd", re.I)),
    ("mysql_unknown_column", "MySQL 未知列报错", re.compile(r"unknown column '[^']+' in", re.I)),
    ("sqlite_syntax", "SQLite 语法报错", re.compile(r'near\s+"[^"]*"\s*:\s*syntax error', re.I)),
    ("sqlite_message", "SQLite 引擎报错", re.compile(r"sqlite3?::(?:error|exception)|sqlite3?\.(?:operational|programming|database|integrity)\w*|no such (?:table|column):|incomplete input", re.I)),
    ("postgres_syntax", "PostgreSQL 语法报错", re.compile(r"syntax error at or near|unterminated quoted string at or near|invalid input syntax for|current transaction is aborted", re.I)),
    ("mssql_syntax", "SQL Server 语法报错", re.compile(r"microsoft ole db provider for (?:sql server|odbc)|odbc sql server driver|unclosed quotation mark after the character string|incorrect syntax near", re.I)),
    ("mssql_message", "SQL Server 驱动报错", re.compile(r"\bmsg \d+, level \d+, state \d+", re.I)),
    ("oracle_error", "Oracle 报错", re.compile(r"\bora-\d{5}\b|quoted string not properly terminated|ora_jdbc|oracle\.jdbc", re.I)),
    ("sqlstate", "SQLSTATE 驱动报错", re.compile(r"\bsqlstate\[\w+\]|sqlstate\s*[:=]\s*['\"]?\w+", re.I)),
]


class ErrorSignature:
    def __init__(self, key: str, label: str, snippet: str):
        self.key = key
        self.label = label
        self.snippet = snippet


def error_signatures(view: ResponseView) -> List[ErrorSignature]:
    # Prefer rendered visible text so hidden fields, comments, attributes and
    # scripts carrying attacker-controlled strings cannot spoof a SQL error.
    rendered = normalize_ws(visible_text(view))
    text = rendered
    found: List[ErrorSignature] = []
    for key, label, pattern in _ERROR_PATTERNS:
        match = pattern.search(rendered)
        if match:
            start, end = match.span()
            snippet = text[max(0, start - 30): min(len(text), end + 70)]
            found.append(ErrorSignature(key, label, snippet))
    return found


def median_or_none(values: Sequence[float]) -> Optional[float]:
    return median(list(values)) if values else None
