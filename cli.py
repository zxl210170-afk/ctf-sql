"""Chinese interactive terminal front end for GET and POST SQLi testing."""

from __future__ import annotations

import argparse
import math
import re
import sys
from dataclasses import replace
from pathlib import Path
from typing import Callable, Optional, TextIO

from . import __version__
from .client import HttpClient
from .clipboard import read_clipboard_text
from .detector import Detector, normalize_page_signal, validate_markers
from .extractor import Extractor
from .models import (
    TYPE_LABELS,
    Finding,
    InjectionType,
    Outcome,
    RequestRecord,
    ResponseReference,
    Target,
)
from .oracles import alert_messages, normalize_marker
from .presets import PRESETS, SqlPreset, build_preset_expression
from .request_parser import (
    RequestInputError,
    build_target,
    looks_like_curl,
    looks_like_raw_http,
    parse_curl,
    parse_raw_http,
    parse_raw_http_tolerant,
)
from .response_parser import (
    ResponseInputError,
    looks_like_raw_http_response,
    parse_raw_http_response,
)

MENU_CHOICES = {
    "1": InjectionType.INTEGER,
    "2": InjectionType.STRING,
    "3": InjectionType.ERROR,
    "4": InjectionType.BOOLEAN,
    "5": InjectionType.TIME,
    "6": InjectionType.AUTO,
}
YES = {"y", "yes", "是"}
RAW_END = "::END::"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sqli_helper",
        description="终端 SQL 注入小助手（GET/POST）：整数型、字符型、报错、布尔盲注、时间盲注。仅用于自有靶场或已获授权目标。",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    parser.add_argument("--timeout", type=float, default=10.0, help="单个请求的超时秒数（默认 10）")
    parser.add_argument("--interval", type=float, default=0.05, help="相邻请求的最小间隔秒数（默认 0.05）")
    parser.add_argument("--max-length", type=int, default=256, help="取值时结果长度上限（默认 256）")
    parser.add_argument("--sleep-seconds", type=float, default=2.0, help="时间盲注默认休眠秒数（默认 2）")
    parser.add_argument("--cookie", default=None, help="随每个请求发送的 Cookie 请求头")
    parser.add_argument("--insecure", action="store_true", help="跳过 HTTPS 证书校验（仅用于明确可信的靶场）")
    return parser


def _positive_finite(name: str, value: float) -> None:
    if not math.isfinite(value) or value <= 0:
        raise ValueError("%s 必须是大于 0 的有限数值" % name)


def validate_args(args: argparse.Namespace) -> None:
    _positive_finite("--timeout", args.timeout)
    if not math.isfinite(args.interval) or args.interval < 0:
        raise ValueError("--interval 必须是大于或等于 0 的有限数值")
    if args.max_length < 1:
        raise ValueError("--max-length 必须至少为 1")
    _positive_finite("--sleep-seconds", args.sleep_seconds)
    if args.cookie is not None and any(ch in args.cookie for ch in "\r\n\x00"):
        raise ValueError("--cookie 不能包含换行或空字节")


class InputEnded(Exception):
    pass


class App:
    def __init__(
        self,
        args: argparse.Namespace,
        *,
        reader: Optional[Callable[[str], str]] = None,
        out: Optional[TextIO] = None,
        client: Optional[HttpClient] = None,
        clipboard_reader: Optional[Callable[[], str]] = None,
    ):
        self.args = args
        self.reader = reader or input
        self.out = out or sys.stdout
        self.clipboard_reader = clipboard_reader or read_clipboard_text
        self.client = client or HttpClient(
            timeout=args.timeout,
            interval=args.interval,
            cookie=args.cookie,
            insecure=args.insecure,
        )

    def write(self, text: str = "") -> None:
        print(text, file=self.out, flush=True)

    def ask(self, prompt: str) -> str:
        try:
            return self.reader(prompt)
        except EOFError as exc:
            raise InputEnded() from exc

    # ------------------------------------------------------------------ menu
    def _print_menu(self) -> None:
        self.write()
        self.write("SQL 注入小助手（仅限自有靶场或已获授权目标）")
        self.write("请选择注入类型：")
        self.write("  1. 整数型")
        self.write("  2. 字符型（单引号/双引号）")
        self.write("  3. 报错注入")
        self.write("  4. 布尔盲注（按页面差异判定）")
        self.write("  5. 时间盲注（MySQL/MariaDB）")
        self.write("  6. 不确定（自动识别）")
        self.write("  0. 退出")

    # ------------------------------------------------------ request input
    def _choose_target(self) -> Optional[Target]:
        while True:
            raw = self.ask("请输入目标 URL 或完整请求（支持粘贴 curl / 原始 HTTP；直接回车返回菜单）: ").strip()
            if not raw:
                return None
            first_line = raw.splitlines()[0]
            if looks_like_curl(first_line):
                if "\n" not in raw:
                    raw = self._read_curl_lines(raw)
                try:
                    target = parse_curl(raw)
                except RequestInputError as exc:
                    self.write("请求无效：%s" % exc)
                    self.write("请粘贴完整的一行 curl 命令，或直接输入 URL。")
                    continue
                return self._select_point(target)
            if looks_like_raw_http(first_line):
                raw_request = raw if "\n" in raw else self._read_raw_request(raw)
                if raw_request is None:
                    continue
                try:
                    target = parse_raw_http_tolerant(raw_request)
                except RequestInputError as exc:
                    self.write("请求无效：%s" % exc)
                    continue
                return self._select_point(target)
            explicit = self._parse_explicit_post(raw)
            if explicit is not None:
                url, body = explicit
                if body is None:
                    body = self.ask("请输入 POST 请求体（例如 username=admin&password=1；直接回车返回菜单）: ").strip()
                    if not body:
                        continue
                try:
                    target = build_target(url, method="POST", body=body)
                except RequestInputError as exc:
                    self.write("请求无效：%s" % exc)
                    continue
                return self._select_point(target)
            if raw.lower().startswith("get "):
                raw = raw[4:].strip()
            try:
                target = build_target(raw, method="GET")
            except RequestInputError as exc:
                if exc.code == "no_query":
                    target = self._collect_post_without_query(raw)
                    if target is None:
                        continue
                    return self._select_point(target)
                if exc.code == "get_body":
                    self.write("URL 无效：%s" % exc)
                    self.write("如果这是 POST：请输入  POST URL 回车，再输入请求体；或粘贴完整 curl/原始 HTTP 请求。")
                    continue
                self.write("URL 无效：%s" % exc)
                continue
            return self._select_point(target)

    def _read_curl_lines(self, first_line: str) -> str:
        """Collect further terminal lines of a multi-line pasted curl command."""
        text = first_line
        while text.rstrip().endswith(("\\", "`")) and text.count("\n") < 200:
            try:
                following = self.ask("")
            except InputEnded:
                break
            text += "\n" + following
            if not following.rstrip().endswith(("\\", "`")):
                break
        return text

    def _read_raw_request(self, first_line: str) -> Optional[str]:
        """Collect the rest of a raw HTTP request, ending at a ::END:: line."""
        self.write("已识别为原始 HTTP 请求。请粘贴第一行之后的内容（请求头、空行、请求体）。")
        self.write("粘贴完成后，另起一行输入 %s 并回车。" % RAW_END)
        lines = [first_line.splitlines()[0]]
        while True:
            try:
                line = self.ask("")
            except InputEnded:
                if len(lines) > 1:
                    self.write("输入已结束，按已收到的内容解析原始请求。")
                    break
                raise
            if line.strip() == RAW_END:
                break
            lines.append(line.rstrip("\r"))
            if len(lines) > 5000:
                self.write("原始请求内容过长，已放弃。")
                return None
        return "\r\n".join(lines)

    def _parse_explicit_post(self, raw: str) -> Optional[tuple[str, Optional[str]]]:
        """Recognize 'POST url [body]' or 'url body' shorthand."""
        text = raw.strip()
        if text.lower().startswith("post "):
            parts = text[5:].strip().split(None, 1)
            if not parts:
                self.write("POST 后面需要 URL。")
                return None
            return parts[0], (parts[1] if len(parts) > 1 else None)
        parts = text.split(None, 1)
        if len(parts) == 2 and parts[0].lower().startswith(("http://", "https://")):
            return parts[0], parts[1].strip()
        return None

    def _collect_post_without_query(self, raw_url: str) -> Optional[Target]:
        self.write("这个地址没有查询参数。可能是 POST 接口，或需要完整请求。")
        self.write("  1. 普通表单 POST（application/x-www-form-urlencoded）")
        self.write("  2. JSON POST（application/json）")
        self.write("  3. 我已抓到完整的 POST 请求（curl 或原始 HTTP，可含固定参数）")
        self.write("  0. 返回")
        while True:
            choice = self.ask("请选择请求体格式（直接回车返回菜单）: ").strip().lower()
            if choice in ("", "0"):
                return None
            if choice in ("1", "form", "f", "表单"):
                mode = "form"
            elif choice in ("2", "json", "j"):
                mode = "json"
            elif choice in ("3", "curl", "raw", "抓包"):
                return None
            else:
                self.write("请输入 1、2、3 或 0。")
                continue
            prompt = (
                "请输入 POST JSON 请求体（例如 {\"username\":\"admin\",\"password\":\"1\"}；直接回车返回菜单）: "
                if mode == "json"
                else "请输入 POST 表单请求体（例如 username=admin&password=1；直接回车返回菜单）: "
            )
            body = self.ask(prompt).strip()
            if not body:
                return None
            try:
                return build_target(raw_url, method="POST", body=body, content_type=(
                    "application/json" if mode == "json" else None
                ))
            except RequestInputError as exc:
                self.write("请求无效：%s" % exc)

    def _select_point(self, target: Target) -> Optional[Target]:
        points = target.points
        if len(points) == 1:
            return target
        self.write("检测到 %s 请求，共有 %d 个可选参数/字段：" % (target.method_label, len(points)))
        for pos, point in enumerate(points, 1):
            value = str(point.value)
            if len(value) > 60:
                value = value[:60] + "..."
            self.write("  %d. [%s] %s = %s" % (pos, point.label, point.name, value if value else "(空)"))
        while True:
            choice = self.ask("请输入参数编号（直接回车返回菜单）: ").strip()
            if not choice:
                return None
            if choice.isdigit() and 1 <= int(choice) <= len(points):
                return replace(target, index=int(choice) - 1)
            self.write("请输入 1 到 %d 之间的编号。" % len(points))

    # ------------------------------------------------------------ prompts
    def _prompt_markers(self, *, force: bool = False):
        if not force:
            self.write("可以填写固定文字，也可以直接粘贴该情况下抓到的完整 HTTP 响应包（从 HTTP/1.1 200 OK 那一行开始）。")
            self.write("只知道一侧时只填那一项（例如只粘贴假响应包）；两项都留空则自动比较页面。")
            self.write("整段粘贴后回车只换行/不提交时：先把响应复制到剪贴板，在此输入 !clip 回车；或存成文本文件后输入 @文件路径。")
            self.write("注意：失败页（例如 Invalid username or password）的响应包填在“条件为假”，成功/为真页填在“条件为真”。")
        else:
            self.write("至少填写一侧固定文字或响应参考包；不知道的一侧留空，由 1=1 / 1=2 对照响应推断。")
            self.write("整段粘贴卡住时可在提示处输入 !clip 从剪贴板读响应包，或 @文件路径；失败页填“条件为假”那一项。")
        while True:
            first = self._ask_page_signal(
                "条件为真（成功/为真页面，不是失败页）时的固定文字或完整 HTTP 响应包（留空=不提供）: "
            )
            second = self._ask_page_signal(
                "条件为假（失败页；失败响应包填这里）时的固定文字或完整 HTTP 响应包（留空=不提供）: "
            )
            if not first and not second and not force:
                return "", ""
            if not first and not second and force:
                self.write("至少填写一项：固定文字或响应参考包；只知道哪一侧就填哪一侧。")
                continue
            first = normalize_page_signal(first)
            second = normalize_page_signal(second)
            try:
                validate_markers(first, second)
            except ValueError as exc:
                self.write("%s，请重新输入。" % exc)
                continue
            return first, second

    def _read_raw_response(self, first_line: str) -> str:
        """Collect a response whose first line was submitted by input()."""
        self.write("检测到 HTTP 响应参考包；如果终端只提交了第一行，请继续粘贴剩余响应头、空行和正文。")
        lines = [first_line.rstrip("\r")]
        content_length: Optional[int] = None
        while True:
            line = self.ask("").rstrip("\r")
            if line == "":
                lines.append("")
                break
            lines.append(line)
            match = re.match(r"(?i)^content-length\s*:\s*(\d+)\s*$", line.strip())
            if match:
                content_length = int(match.group(1))
        if content_length is not None:
            if content_length == 0:
                return "\n".join(lines) + "\n"
            body_lines = []
            body_bytes = b""
            while len(body_bytes) < content_length:
                line = self.ask("")
                body_lines.append(line)
                body_bytes = "\n".join(body_lines).encode("utf-8")
            return "\n".join(lines) + "\n" + "\n".join(body_lines)
        self.write("响应头里没有 Content-Length；请继续粘贴正文，结束后单独一行输入 %s。" % RAW_END)
        body_lines = []
        while True:
            line = self.ask("")
            if line.strip() == RAW_END:
                break
            body_lines.append(line)
        return "\n".join(lines) + "\n" + "\n".join(body_lines)

    def _ask_page_signal(self, prompt: str):
        """Read a single-line fixed text or a multi-line raw HTTP response."""
        while True:
            first = self.ask(prompt).strip()
            if not first:
                return ""
            command = first.lower()
            if command in ("!clip", "！clip"):
                try:
                    raw = (self.clipboard_reader() or "").strip()
                except Exception as exc:
                    self.write("无法读取剪贴板：%s" % exc)
                    continue
                if not raw or not looks_like_raw_http_response(raw.splitlines()[0].strip()):
                    self.write("剪贴板里不是以 HTTP/1.1 200 OK 开头的完整响应包。请复制包含状态行和正文的完整响应；也可直接输入固定文字。")
                    continue
                reference = self._parse_response_reference(raw)
                if reference is not None:
                    return reference
                continue
            if first.startswith("@"):
                path_text = first[1:].strip()
                if (
                    len(path_text) >= 2
                    and path_text[0] == path_text[-1]
                    and path_text[0] in "'\""
                ):
                    path_text = path_text[1:-1]
                if not path_text:
                    self.write("请在 @ 后输入响应文件路径，例如 @C:\\tmp\\false.txt")
                    continue
                try:
                    # newline="" preserves CRLF bytes as text; universal-newline
                    # translation would turn copied CRLF responses into blank
                    # lines and break header parsing.
                    with Path(path_text).expanduser().open(
                        "r", encoding="utf-8-sig", newline=""
                    ) as handle:
                        raw = handle.read().strip()
                except (OSError, UnicodeError) as exc:
                    self.write("无法读取响应文件：%s" % exc)
                    continue
                if not raw or not looks_like_raw_http_response(raw.splitlines()[0].strip()):
                    self.write("文件不是以 HTTP/1.1 200 OK 开头的完整响应包：%s" % path_text)
                    continue
                reference = self._parse_response_reference(raw)
                if reference is not None:
                    return reference
                continue
            if not looks_like_raw_http_response(first.splitlines()[0].strip()):
                return first
            raw = first if "\n" in first else self._read_raw_response(first)
            reference = self._parse_response_reference(raw)
            if reference is not None:
                return reference

    def _parse_response_reference(self, raw: str):
        try:
            reference = parse_raw_http_response(raw)
        except ResponseInputError as exc:
            self.write("响应参考包无效：%s。请从 HTTP/1.1 200 OK 状态行开始重新粘贴完整响应。" % exc)
            return None
        alerts = alert_messages(reference.body)
        extra = "；检测到弹窗文字：%s" % " / ".join(alerts) if alerts else ""
        self.write(
            "已读取响应参考包：HTTP %d，Content-Type %s，正文 %d 字节%s。"
            % (
                reference.status,
                reference.content_type or "(未提供)",
                len(reference.body.encode("utf-8")),
                extra,
            )
        )
        return reference

    def _prompt_error_marker(self, *, force: bool = False) -> str:
        while True:
            self.write(
                "可填写只在数据库报错时出现的固定文字；留空则由工具匹配常见数据库报错特征。"
                if not force
                else "请输入只在数据库报错时出现的固定文字。"
            )
            marker = normalize_marker(self.ask("报错时页面固定出现的文字: ").strip())
            if not marker and not force:
                return ""
            if not marker:
                self.write("必须填写报错文字。")
                continue
            return marker

    def _prompt_sleep(self) -> float:
        default = self.args.sleep_seconds
        if default + 0.5 >= self.client.timeout:
            self.write(
                "提示：休眠 %.3g 秒接近请求超时 %.3g 秒；建议加大 --timeout 或减小休眠时间。"
                % (default, self.client.timeout)
            )
        while True:
            raw = self.ask("请输入时间盲注的休眠秒数（直接回车使用 %.3g 秒）: " % default).strip()
            if not raw:
                seconds = default
            else:
                try:
                    seconds = float(raw)
                except ValueError:
                    self.write("请输入大于 0 的秒数，例如 2。")
                    continue
            if not math.isfinite(seconds) or seconds <= 0 or seconds > 60:
                self.write("休眠秒数必须大于 0 且不超过 60。")
                continue
            if seconds + 0.5 >= self.client.timeout:
                self.write(
                    "休眠 %.3g 秒与请求超时 %.3g 秒过于接近，无法可靠区分延时；请减小休眠秒数或退出后加大 --timeout。"
                    % (seconds, self.client.timeout)
                )
                continue
            return seconds

    # ----------------------------------------------------------- detection
    def _detect(
        self,
        requested: InjectionType,
        target: Target,
        *,
        true_marker: str = "",
        false_marker: str = "",
        error_marker: str = "",
        sleep_seconds: Optional[float] = None,
    ) -> Finding:
        detector = Detector(
            self.client,
            target,
            sleep_seconds=sleep_seconds or self.args.sleep_seconds,
            progress=self.write,
        )
        if requested in (InjectionType.INTEGER, InjectionType.STRING, InjectionType.BOOLEAN):
            return detector.detect(requested, true_marker=true_marker, false_marker=false_marker)
        if requested is InjectionType.ERROR:
            return detector.detect(requested, error_marker=error_marker)
        if requested is InjectionType.TIME:
            return detector.detect(requested)
        return detector.detect(
            requested,
            true_marker=true_marker,
            false_marker=false_marker,
            error_marker=error_marker,
        )

    @staticmethod
    def _actual_label(finding: Finding) -> str:
        wrapper_kind = getattr(finding.wrapper, "kind", "")
        actual = finding.actual_type
        if actual is InjectionType.INTEGER:
            label = "整数型"
        elif actual is InjectionType.STRING:
            label = "字符型（%s）" % ("单引号" if wrapper_kind == "single" else "双引号")
        elif actual is InjectionType.BOOLEAN:
            context = {"integer": "整数上下文", "single": "单引号上下文", "double": "双引号上下文"}.get(
                wrapper_kind, wrapper_kind
            )
            label = "布尔盲注（页面差异，%s）" % context
        elif actual is InjectionType.TIME:
            label = "时间盲注（MySQL/MariaDB）"
        else:
            label = "报错注入（数据库报错被返回）"
        if finding.requested_type is InjectionType.AUTO:
            label += " [自动识别]"
        return label

    def _print_record(self, title: str, record: RequestRecord) -> None:
        self.write("%s：%s %s" % (title, record.method, record.url))
        if record.body is not None:
            self.write("  请求体：%s" % record.body)

    def _print_evidence(self, finding: Finding, target: Target) -> None:
        winning = finding.winning_evidence or finding.evidence
        self.write("请求方法：%s" % target.method_label)
        if finding.actual_type is InjectionType.ERROR:
            hits = [
                record
                for record in winning
                if record.decision.startswith("出现基线不存在的新报错")
                or record.decision.startswith("命中新增报错文字")
            ]
            for record in hits:
                self.write("命中探测：%s" % record.role)
                self.write("  载荷：%s" % record.payload)
                self._print_record("  请求", record)
                self.write("  证据：%s" % record.snippet)
                self.write("  判定：%s" % record.decision)
            return
        if finding.wrapper is not None:
            self.write("载荷写法：%s" % finding.wrapper.label)
            self.write("  模板：%s" % finding.wrapper.sql.format(base=finding.wrapper.base, expr="条件"))
        if finding.actual_type is InjectionType.TIME:
            true_rec = next((r for r in winning if r.role == "时间预检：休眠真控 1=1"), None)
            false_rec = next((r for r in winning if r.role == "不休眠假控 1=2"), None)
            if true_rec:
                self.write("真控载荷：%s" % true_rec.payload)
                self._print_record("  真控请求", true_rec)
            if false_rec:
                self.write("假控载荷：%s" % false_rec.payload)
                self._print_record("  假控请求", false_rec)
            self.write("耗时校准：%s" % finding.time_summary)
            return
        true_rec = next((r for r in winning if r.role == "真条件 1=1"), None)
        false_rec = next((r for r in winning if r.role == "假条件 1=2"), None)
        if true_rec:
            self.write("真载荷（1=1）：%s" % true_rec.payload)
            self._print_record("  真条件请求", true_rec)
        if false_rec:
            self.write("假载荷（1=2）：%s" % false_rec.payload)
            self._print_record("  假条件请求", false_rec)
        oracle = finding.oracle
        if getattr(oracle, "one_sided", False):
            false_signal = getattr(oracle, "false_marker", "")
            if false_signal and isinstance(false_signal, ResponseReference):
                self.write("单边判定：假侧使用你粘贴的 HTTP 响应参考包；真侧由未匹配该包 + 与 1=1 对照相同的 HTTP 状态码推断。")
            elif false_signal:
                self.write("单边判定：假侧使用你的固定文字；真侧由未出现假文字 + 与 1=1 对照相同的 HTTP 状态码推断。")
            else:
                true_signal = getattr(oracle, "true_marker", "")
                if true_signal and isinstance(true_signal, ResponseReference):
                    self.write("单边判定：真侧使用你粘贴的 HTTP 响应参考包；假侧由未匹配该包 + 与 1=2 对照相同的 HTTP 状态码推断。")
                else:
                    self.write("单边判定：真侧使用你的固定文字；假侧由未出现真文字 + 与 1=2 对照相同的 HTTP 状态码推断。")
        self.write("独立复核条件：2=2（真）与 2=3（假），已通过重复与复核。")

    def _print_finding(self, finding: Finding, target: Target) -> None:
        self.write()
        self.write("========== 探测结果 ==========")
        if finding.baseline is not None:
            self.write("原始响应：HTTP %d（共 %d 次请求，方法 %s）" % (
                finding.baseline.status, len(finding.evidence), target.method
            ))
        if not finding.confirmed:
            if finding.outcome is Outcome.INCONCLUSIVE:
                self.write("结论：不确定（探测未能获得足够证据）")
            else:
                self.write("结论：未确认可注入")
            self.write("原因：%s" % finding.reason)
            self.write("注意：未确认不代表目标安全；可能是类型不符、判定信号不明显或网络限制。")
            return
        self.write("结论：已确认可注入")
        self.write("实际类型：%s" % self._actual_label(finding))
        if finding.oracle is not None:
            self.write("判定依据：%s" % finding.oracle.describe())
        self.write("确认说明：%s" % finding.reason)
        self._print_evidence(finding, target)

    # ------------------------------------------------------------- retry
    def _offer_retry(
        self,
        requested: InjectionType,
        target: Target,
        finding: Finding,
        markers: tuple[str, str],
        error_marker: str,
        sleep_seconds: Optional[float],
    ) -> tuple[bool, tuple[str, str], str, Optional[float]]:
        kind = finding.retry_kind
        if kind not in ("markers", "error_marker"):
            return False, markers, error_marker, sleep_seconds
        if kind == "markers":
            answer = self.ask("是否重新填写固定文字后探测？(y/N): ").strip().lower()
            if answer not in YES:
                return False, markers, error_marker, sleep_seconds
            self.write("重新填写两侧；只知道一侧就留空另一侧。")
            return True, self._prompt_markers(force=True), error_marker, sleep_seconds
        answer = self.ask("是否换一段报错时固定出现的文字后重新探测？(y/N): ").strip().lower()
        if answer not in YES:
            return False, markers, error_marker, sleep_seconds
        return True, markers, self._prompt_error_marker(force=True), sleep_seconds

    def _print_presets(self) -> None:
        self.write("内置常用表达式（MySQL/MariaDB；仍然使用当前已确认的注入通道逐字符取值）：")
        for number, preset in enumerate(PRESETS, 1):
            hint = "  — %s" % preset.hint if preset.hint else ""
            self.write("  %2d. %s%s" % (number, preset.label, hint))
        self.write("  0. 返回，自己输入 SQL 表达式")

    def _pick_preset_expression(self) -> Optional[str]:
        """Show the preset menu and return a chosen expression, or None to go back."""
        while True:
            self._print_presets()
            choice = self.ask("请输入内置表达式编号（直接回车或 0 返回）: ").strip()
            if not choice or choice == "0":
                return None
            if not choice.isdigit() or not (1 <= int(choice) <= len(PRESETS)):
                self.write("请输入 1 到 %d 之间的编号，或 0 返回。" % len(PRESETS))
                continue
            preset = PRESETS[int(choice) - 1]
            if preset.expression is not None:
                self.write("已选择内置表达式（%s）：%s" % (preset.label, preset.expression))
                return preset.expression
            if preset.argument_kind == "table":
                table = self.ask("请输入表名（字母/数字/下划线/$；直接回车返回编号列表）: ").strip()
                if not table:
                    continue
                try:
                    expression = build_preset_expression(preset, table=table)
                except ValueError as exc:
                    self.write("%s" % exc)
                    continue
                self.write("已选择内置表达式（%s）：%s" % (preset.label, expression))
                return expression
            # table_columns: ask for table and comma-separated columns.
            table = self.ask("请输入表名（字母/数字/下划线/$；直接回车返回编号列表）: ").strip()
            if not table:
                continue
            columns = self.ask("请输入要显示的列名，英文逗号分隔（如 id,username,password；直接回车返回编号列表）: ").strip()
            if not columns:
                continue
            try:
                expression = build_preset_expression(preset, table=table, columns=columns)
            except ValueError as exc:
                self.write("%s" % exc)
                continue
            self.write("已选择内置表达式（%s）：%s" % (preset.label, expression))
            return expression

    def _read_expression(self) -> Optional[str]:
        while True:
            raw = self.ask("SQL 标量表达式（? 查看内置表达式，直接回车返回菜单）: ").strip()
            if not raw:
                return None
            if raw in ("?", "？", "list", "ls"):
                expression = self._pick_preset_expression()
                if expression is not None:
                    return expression
                continue
            return raw

    def _extract_loop(self, target: Target, finding: Finding) -> None:
        answer = self.ask("是否输入一个 SQL 标量表达式继续取值？(y/N): ").strip().lower()
        if answer not in YES:
            self.write("已结束本次验证。")
            return
        self.write("请输入单个标量 SQL 表达式，例如 database() 或 (SELECT flag FROM flag LIMIT 1)。")
        self.write("输入 ? 可选择内置常用表达式（当前库名、版本、表名、列名、指定表数据等）。")
        self.write("取值只还原可打印 ASCII（32~126）；空字符串、NULL 和错误表达式会分别报告。")
        while True:
            expression = self._read_expression()
            if expression is None:
                return
            extractor = Extractor(
                self.client,
                target,
                finding,
                max_length=self.args.max_length,
                progress=self.write,
            )
            result = extractor.extract(expression)
            self.write()
            if result.kind == "text":
                self.write("提取结果（完整，%d 个字符）：%s" % (len(result.value), result.value))
            elif result.kind == "empty":
                self.write("提取结果（完整）：(空字符串)")
            elif result.kind == "null":
                self.write("提取结果：NULL")
            elif result.kind == "incomplete" and result.value:
                self.write("提取未完成：%s" % result.reason)
                self.write("已取到的前缀（不完整，不可当作完整结果）：%s" % result.value)
            elif result.kind == "incomplete":
                self.write("提取未完成：%s" % result.reason)
                self.write("尚未取到可信的字符。")
            else:
                self.write("未能提取：%s" % result.reason)
            self.write("本次取值发送了 %d 个请求。" % result.requests)

    # ------------------------------------------------------------- handle
    def _handle(self, requested: InjectionType, target: Target) -> None:
        markers = ("", "")
        error_marker = ""
        sleep_seconds: Optional[float] = None
        self.write()
        self.write("已选择：%s" % TYPE_LABELS[requested])
        self.write("请求方法：%s" % target.method_label)
        point = target.point
        self.write("注入点：[%s] %s（第 %d 个可选参数），原始值：%s" % (
            point.label, point.name, target.parameter_position,
            str(target.original_value) if str(target.original_value) else "(空)",
        ))
        if requested in (InjectionType.INTEGER, InjectionType.STRING, InjectionType.BOOLEAN, InjectionType.AUTO):
            markers = self._prompt_markers()
        if requested is InjectionType.ERROR:
            error_marker = self._prompt_error_marker()
        elif requested is InjectionType.AUTO:
            error_marker = self._prompt_error_marker()
        elif requested is InjectionType.TIME:
            sleep_seconds = self._prompt_sleep()
        if requested is InjectionType.TIME:
            sleep_seconds = sleep_seconds if sleep_seconds is not None else self.args.sleep_seconds
        while True:
            self.write("开始探测：%s %s" % (target.method, target.original_url))
            original = target.build_request()
            if original.body is not None:
                self.write("原始请求体：%s" % original.body)
            finding = self._detect(
                requested,
                target,
                true_marker=markers[0],
                false_marker=markers[1],
                error_marker=error_marker,
                sleep_seconds=sleep_seconds,
            )
            self._print_finding(finding, target)
            if finding.confirmed:
                if finding.oracle is not None and finding.wrapper is not None:
                    self._extract_loop(target, finding)
                else:
                    self.write("报错注入验证仅展示报错证据；首版不自动提取数据。")
                return
            again, markers, error_marker, sleep_seconds = self._offer_retry(
                requested, target, finding, markers, error_marker, sleep_seconds
            )
            if not again:
                return
            self.write("已更新判定文字，重新开始探测。")
            if requested is InjectionType.TIME:
                sleep_seconds = self._prompt_sleep()

    def _handle_with_interrupt(self, requested: InjectionType, target: Target) -> None:
        try:
            self._handle(requested, target)
        except KeyboardInterrupt:
            self.write()
            self.write("已中止本次探测。")

    def _run_loop(self) -> int:
        self.write("提示：本工具只应用于你自己的靶场、练习环境或已明确获得授权的 CTF 题目。")
        while True:
            self._print_menu()
            choice = self.ask("请输入编号: ").strip().lower()
            if choice in ("0", "q", "quit", "exit", "退出"):
                self.write("已退出。")
                return 0
            if choice not in MENU_CHOICES:
                self.write("无效选项，请输入 0 到 6 之间的编号。")
                continue
            target = self._choose_target()
            if target is None:
                continue
            self._handle_with_interrupt(MENU_CHOICES[choice], target)

    def run(self) -> int:
        try:
            return self._run_loop()
        except InputEnded:
            self.write()
            self.write("输入结束，已退出。")
            return 0
        except KeyboardInterrupt:
            self.write()
            self.write("已中止。")
            return 130


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_args(args)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        return App(args).run()
    except KeyboardInterrupt:
        print("\n已中止。", flush=True)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
