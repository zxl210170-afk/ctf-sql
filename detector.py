"""Calibration, five basic techniques, and conservative confirmation."""

from __future__ import annotations

from statistics import median
from typing import List, Optional, Tuple

from .client import HttpClient
from .models import (
    TYPE_LABELS,
    WRAPPER_LABELS,
    CandidateResult,
    ErrorProbe,
    Finding,
    InjectionType,
    Outcome,
    RequestRecord,
    ResponseReference,
    ResponseView,
    Target,
    Wrapper,
)
from .oracles import (
    MarkerOracle,
    SignatureOracle,
    TimeOracle,
    error_signatures,
    normalize_marker,
    signal_text,
    truncate,
    visible_text,
)
from .payloads import (
    CONDITION_PAIRS,
    error_probes,
    integer_wrappers,
    mysql_if,
    page_wrappers,
    string_wrappers,
    time_wrappers,
)
from .runner import ProbeAborted, ProbeRunner


class _Unstable(Exception):
    """Calibration started but could not be reproduced."""


def validate_markers(true_marker, false_marker) -> None:
    if not true_marker and not false_marker:
        raise ValueError("固定文字标记至少提供一项")
    if (
        isinstance(true_marker, str)
        and isinstance(false_marker, str)
        and true_marker
        and false_marker
        and (
            true_marker == false_marker
            or true_marker in false_marker
            or false_marker in true_marker
        )
    ):
        raise ValueError("真标记与假标记不能相同或互相包含")


def normalize_page_signal(signal):
    """Keep a parsed response reference; normalize plain fixed text."""
    if isinstance(signal, ResponseReference):
        return signal
    return normalize_marker(signal or "")


class Detector:
    def __init__(
        self,
        client: HttpClient,
        target: Target,
        *,
        sleep_seconds: float = 2.0,
        progress=None,
        max_requests: int = 240,
    ):
        self.client = client
        self.target = target
        self.sleep_seconds = float(sleep_seconds)
        self.progress = progress or (lambda message: None)
        self.max_requests = max_requests
        self.evidence: List[RequestRecord] = []
        self._marker_rejection = ""

    def _page_actual_type(self, requested: InjectionType, wrapper: Wrapper) -> InjectionType:
        if requested is InjectionType.BOOLEAN:
            return InjectionType.BOOLEAN
        if requested is InjectionType.INTEGER:
            return InjectionType.INTEGER
        if requested is InjectionType.STRING:
            return InjectionType.STRING
        return InjectionType.INTEGER if wrapper.kind == "integer" else InjectionType.STRING

    @staticmethod
    def _finish_rec(record: RequestRecord, oracle, view: ResponseView, verdict: str) -> None:
        record.decision = oracle.decision(verdict)
        if verdict in ("true", "false"):
            record.snippet = truncate(signal_text(view))

    def _try_page_wrapper(
        self,
        runner: ProbeRunner,
        wrapper: Wrapper,
        true_marker,
        false_marker,
        baseline_error_keys: frozenset = frozenset(),
    ) -> Optional[object]:
        """Return a calibrated page oracle, None to reject, or raise _Unstable."""
        if true_marker or false_marker:
            oracle = MarkerOracle(true_marker, false_marker)
        else:
            oracle = None
        t1, f1 = CONDITION_PAIRS[0]
        tv, trec = runner.get("真条件 " + t1, wrapper.render(t1))
        fv, frec = runner.get("假条件 " + f1, wrapper.render(f1))

        # A syntax/driver error is not a calibrated truth channel. Its wording
        # often echoes the changing condition, which must not look like a
        # reliable page difference (and produces false positives on bad types).
        # This guard also applies to user-chosen markers: a SQL error response
        # must not be sold as proof of a boolean truth channel.
        if error_signatures(tv) or error_signatures(fv):
            trec.decision = "候选写法出现数据库报错，不能作为页面真/假通道"
            frec.decision = "候选写法出现数据库报错，不能作为页面真/假通道"
            if oracle is not None:
                self._marker_rejection = "候选写法出现数据库报错，不能作为页面真/假通道"
            return None

        if oracle is not None:
            if not oracle.calibrate(tv, fv):
                self._marker_rejection = oracle.last_error
                trec.decision = "文字标记校准失败：%s" % oracle.last_error
                frec.decision = "文字标记校准失败：%s" % oracle.last_error
                trec.snippet = truncate(signal_text(tv))
                frec.snippet = truncate(signal_text(fv))
                return None
            t_verdict = oracle.classify(tv, t1)
            f_verdict = oracle.classify(fv, f1)
            self._finish_rec(trec, oracle, tv, t_verdict)
            self._finish_rec(frec, oracle, fv, f_verdict)
            if t_verdict != "true" or f_verdict != "false":
                trec.decision = "未满足：真载荷必须判真、假载荷必须判假（%s）" % oracle.decision(t_verdict)
                frec.decision = "未满足：真载荷必须判真、假载荷必须判假（%s）" % oracle.decision(f_verdict)
                trec.snippet = truncate(visible_text(tv))
                frec.snippet = truncate(visible_text(fv))
                return None
        else:
            if (tv.status, visible_text(tv)) == (fv.status, visible_text(fv)):
                trec.decision = "真/假条件得到的页面签名相同，此候选不成立"
                trec.snippet = truncate(visible_text(tv))
                frec.decision = "真/假条件得到的页面签名相同，此候选不成立"
                frec.snippet = truncate(visible_text(fv))
                return None
            oracle = SignatureOracle(tv, fv)
            oracle.calibrate_conditions(t1, f1)
            if oracle.true_signature == oracle.false_signature:
                # Once the literal predicate echoed by the page is removed,
                # nothing observable remains. This is reflection, not a
                # controllable SQL truth channel.
                trec.decision = "去掉页面回显的条件文字后，真/假页面相同，此候选不成立"
                frec.decision = "去掉页面回显的条件文字后，真/假页面相同，此候选不成立"
                trec.snippet = truncate(visible_text(tv))
                frec.snippet = truncate(visible_text(fv))
                return None
            self._finish_rec(trec, oracle, tv, "true")
            self._finish_rec(frec, oracle, fv, "false")

        # Reproduce the first observation before trusting this wrapper.
        for role_prefix, tcond, fcond in (
            ("重复", t1, f1),
            ("复核", CONDITION_PAIRS[1][0], CONDITION_PAIRS[1][1]),
        ):
            tv2, trec2 = runner.get("%s真条件 %s" % (role_prefix, tcond), wrapper.render(tcond))
            fv2, frec2 = runner.get("%s假条件 %s" % (role_prefix, fcond), wrapper.render(fcond))
            t_verdict2 = oracle.classify(tv2, tcond)
            f_verdict2 = oracle.classify(fv2, fcond)
            self._finish_rec(trec2, oracle, tv2, t_verdict2)
            self._finish_rec(frec2, oracle, fv2, f_verdict2)
            if t_verdict2 != "true" or f_verdict2 != "false":
                raise _Unstable(
                    "%s条件 %s/%s 时无法重现真/假差异；页面可能含动态噪声，未确认注入"
                    % (role_prefix, tcond, fcond)
                )
        return oracle

    def _page_attempt(
        self,
        runner: ProbeRunner,
        requested_kind: str,
        true_marker="",
        false_marker="",
    ) -> CandidateResult:
        try:
            validate_markers(true_marker, false_marker)
        except ValueError:
            if true_marker or false_marker:
                return CandidateResult(
                    False, reason="判定信号无效：固定文字不能与另一侧相同或互相包含；响应参考包需可解析",
                    retry_kind="markers",
                )
        using_markers = bool(true_marker or false_marker)
        self._marker_rejection = ""
        unstable_reason: Optional[str] = None
        baseline_error_keys = getattr(self, "_baseline_error_keys", frozenset())
        original = str(self.target.original_value)
        for wrapper in page_wrappers(original, requested_kind=requested_kind):
            attempt_start = len(self.evidence)
            try:
                oracle = self._try_page_wrapper(
                    runner, wrapper, true_marker, false_marker, baseline_error_keys
                )
            except _Unstable as exc:
                # Keep searching other contexts; a different closure may be
                # stable even when this one reflects the payload or is noisy.
                unstable_reason = str(exc)
                if using_markers:
                    # A marker the user promised would appear did not. Other
                    # contexts with the same promise cannot fix that delivery.
                    reason = self._marker_rejection or str(exc)
                    return CandidateResult(
                        False,
                        reason=reason + ("；页面可能含动态噪声" if not self._marker_rejection else ""),
                        evidence=self.evidence,
                        retry_kind="markers",
                        inconclusive=not bool(self._marker_rejection),
                    )
                continue
            if oracle is not None:
                return CandidateResult(
                    True,
                    oracle=oracle,
                    reason="两组独立条件均重现真/假差异，已通过重复与复核（%s）" % WRAPPER_LABELS.get(wrapper.kind, wrapper.kind),
                    evidence=self.evidence,
                    wrapper=wrapper,
                    evidence_start=attempt_start,
                )
        if unstable_reason is not None:
            if using_markers:
                return CandidateResult(
                    False,
                    reason=unstable_reason + "；页面可能含动态噪声，未确认注入",
                    evidence=self.evidence,
                    retry_kind="markers",
                    inconclusive=True,
                )
            return CandidateResult(
                False,
                reason=unstable_reason,
                evidence=self.evidence,
                inconclusive=True,
                retry_kind=None if using_markers else "markers",
            )
        reason = "所有候选闭合方式均未能稳定区分真条件和假条件"
        if using_markers and self._marker_rejection:
            reason = "你填写的固定文字标记无法构成有效判定通道：%s" % self._marker_rejection
            retry_kind: Optional[str] = "markers"
        elif not using_markers:
            reason += "；如果页面确实只有细微的文字真假差异，请补填两段固定文字"
            retry_kind = "markers"
        else:
            reason += "；请检查填写的是否为页面真实可见的固定文字（只知道一侧时只填那一项）"
            retry_kind = "markers"
        return CandidateResult(
            False,
            reason=reason,
            evidence=self.evidence,
            retry_kind=retry_kind,
            inconclusive=using_markers and not bool(self._marker_rejection),
        )

    def _error_attempt(
        self,
        runner: ProbeRunner,
        baseline: ResponseView,
        baseline_keys: frozenset,
        error_marker: str,
    ) -> CandidateResult:
        baseline_text = visible_text(baseline)
        if error_marker and error_marker in baseline_text:
            return CandidateResult(
                False,
                reason="原始页面已经包含该报错文字，不能作为新增报错证据；请换一段只在报错时出现的文字",
                evidence=self.evidence,
                retry_kind="error_marker",
            )
        hits: List[Tuple[ErrorProbe, List[str], str]] = []
        for probe in error_probes(str(self.target.original_value)):
            view, record = runner.get("报错探测：" + probe.label, probe.payload)
            text = visible_text(view)
            if error_marker:
                if error_marker in text:
                    record.decision = "命中新增报错文字：%s" % error_marker
                    record.snippet = truncate(text, 200)
                    hits.append((probe, ["用户标记"], error_marker))
                else:
                    record.decision = "未命中报错文字"
                    record.snippet = truncate(text)
            else:
                new = [s for s in error_signatures(view) if s.key not in baseline_keys]
                if new:
                    labels = [s.label for s in new]
                    record.decision = "出现基线不存在的新报错：" + "、".join(labels)
                    record.snippet = truncate(text, 200)
                    hits.append((probe, labels, new[0].snippet))
                else:
                    record.decision = "未发现新增数据库报错特征"
                    record.snippet = truncate(text)
        if len(hits) >= 2:
            details = "；".join("%s → %s" % (p.label, "、".join(labels)) for p, labels, _ in hits)
            return CandidateResult(
                True,
                oracle=None,
                wrapper=None,
                reason="%d 种不同畸形探测出现新增报错（%s）" % (len(hits), details),
                evidence=self.evidence,
            )
        if len(hits) == 1:
            return CandidateResult(
                False,
                reason="仅 1 种畸形探测出现新增报错（%s → %s）；需至少 2 种才确认"
                % (hits[0][0].label, hits[0][2]),
                evidence=self.evidence,
                inconclusive=True,
                retry_kind=None if error_marker else "error_marker",
            )
        return CandidateResult(
            False,
            reason="%d 种畸形探测均未发现新增数据库报错特征" % len(error_probes(str(self.target.original_value))),
            evidence=self.evidence,
            retry_kind=None if error_marker else "error_marker",
        )

    def _try_time_wrapper(
        self,
        runner: ProbeRunner,
        wrapper: Wrapper,
        baseline_samples: List[float],
    ) -> Optional[TimeOracle]:
        sleep = self.sleep_seconds
        start_index = len(self.evidence)
        view, record = runner.get(
            "时间预检：休眠真控 1=1", wrapper.render(mysql_if("1=1", sleep))
        )
        provisional_idle = median(baseline_samples)
        provisional_limit = provisional_idle + sleep * TimeOracle.FAST_FRACTION
        if view.elapsed <= provisional_limit:
            record.decision = "休眠条件未达到快速区以上的延时（%.3fs）；此闭合不用于时间盲注" % view.elapsed
            return None

        true_times = [view.elapsed]
        false_times: List[float] = []
        sequence = [
            ("false", "1=2", "不休眠假控 1=2"),
            ("true", "1=1", "休眠真控 1=1（复测一）"),
            ("false", "1=2", "不休眠假控 1=2（复测）"),
            ("true", "1=1", "休眠真控 1=1（复测二）"),
            ("false", "1=2", "不休眠假控 1=2（再次复测）"),
        ]
        for role, cond, role_name in sequence:
            measured, rec = runner.get(role_name, wrapper.render(mysql_if(cond, sleep)))
            if role == "true":
                true_times.append(measured.elapsed)
            else:
                false_times.append(measured.elapsed)

        idle_median = median(baseline_samples + false_times)
        oracle = TimeOracle(median(baseline_samples), idle_median, sleep)
        for rec in self.evidence[start_index:]:
            verdict = oracle.classify_elapsed(rec.elapsed)
            rec.decision = oracle.decision(verdict) + "（%.3fs）" % rec.elapsed

        if any(value > oracle.fast_limit for value in baseline_samples):
            raise _Unstable("原始请求耗时波动过大（%s），无法建立可靠的时间阈值"
                            % " / ".join("%.3fs" % x for x in baseline_samples))
        if any(value > oracle.fast_limit for value in false_times):
            raise _Unstable("不休眠对照出现偏高耗时（%s），无法建立可靠的时间阈值"
                            % " / ".join("%.3fs" % x for x in false_times))
        delayed_count = sum(1 for value in true_times if value >= oracle.delayed_limit)
        if delayed_count < 2 or median(true_times) < oracle.delayed_limit:
            raise _Unstable("休眠真控耗时未稳定进入延时区（%s），未确认时间盲注"
                            % " / ".join("%.3fs" % x for x in true_times))

        # Independent second pair of constant conditions through the same delay.
        tv, trec = runner.get("复核：休眠真控 2=2", wrapper.render(mysql_if("2=2", sleep)))
        fv, frec = runner.get("复核：不休眠假控 2=3", wrapper.render(mysql_if("2=3", sleep)))
        tv_verdict = oracle.classify(tv)
        fv_verdict = oracle.classify(fv)
        trec.decision = oracle.decision(tv_verdict) + "（%.3fs）" % tv.elapsed
        frec.decision = oracle.decision(fv_verdict) + "（%.3fs）" % fv.elapsed
        if tv_verdict != "true" or fv_verdict != "false":
            raise _Unstable("独立条件 2=2 / 2=3 未重现延时差异，未确认时间盲注")
        return oracle

    def _time_attempt(self, runner: ProbeRunner, baseline: RequestRecord) -> CandidateResult:
        baseline_samples = [baseline.elapsed]
        try:
            for _ in range(2):
                view, rec = runner.get("重复原始基线", None)
                rec.decision = "原始请求（未注入）返回 HTTP %d，仅用于耗时基线" % view.status
                baseline_samples.append(view.elapsed)
            tolerance = max(0.20, self.sleep_seconds * 0.35)
            if max(baseline_samples) - min(baseline_samples) > tolerance:
                return CandidateResult(
                    False,
                    reason="原始请求的耗时波动过大（%s），无法可靠判断时间差异；未确认"
                    % " / ".join("%.3fs" % x for x in baseline_samples),
                    evidence=self.evidence,
                    inconclusive=True,
                )
            for wrapper in time_wrappers(str(self.target.original_value)):
                attempt_start = len(self.evidence)
                try:
                    oracle = self._try_time_wrapper(runner, wrapper, baseline_samples)
                except _Unstable as exc:
                    return CandidateResult(False, reason=str(exc), evidence=self.evidence, inconclusive=True)
                if oracle is not None:
                    return CandidateResult(
                        True,
                        oracle=oracle,
                        wrapper=wrapper,
                        reason="基线、休眠真控与不休眠假控交替采样可重现；独立条件组复核通过（%s）"
                        % WRAPPER_LABELS.get(wrapper.kind, wrapper.kind),
                        evidence=self.evidence,
                        evidence_start=attempt_start,
                    )
        except ProbeAborted as exc:
            return CandidateResult(False, reason="时间盲注探测中止：%s" % exc, evidence=self.evidence, inconclusive=True)
        return CandidateResult(
            False,
            reason="没有闭合方式能让休眠条件稳定增加响应时间；目标可能不是 MySQL/MariaDB、禁用了 SLEEP，或不存在注入",
            evidence=self.evidence,
            retry_kind=None,
        )

    def _confirmed_finding(
        self,
        requested: InjectionType,
        actual: InjectionType,
        candidate: CandidateResult,
    ) -> Finding:
        return Finding(
            requested_type=requested,
            outcome=Outcome.CONFIRMED,
            reason=candidate.reason,
            actual_type=actual,
            wrapper=candidate.wrapper,
            oracle=candidate.oracle,
            evidence=self.evidence,
            winning_evidence=self.evidence[candidate.evidence_start:],
            baseline=self.evidence[0] if self.evidence else None,
        )

    def detect(
        self,
        requested: InjectionType,
        *,
        true_marker: Optional[object] = None,
        false_marker: Optional[object] = None,
        error_marker: Optional[str] = None,
    ) -> Finding:
        true_marker = normalize_page_signal(true_marker)
        false_marker = normalize_page_signal(false_marker)
        error_marker = normalize_marker(error_marker or "")
        if requested in (InjectionType.INTEGER, InjectionType.STRING, InjectionType.BOOLEAN):
            using_markers = bool(true_marker or false_marker)
            if using_markers:
                try:
                    validate_markers(true_marker, false_marker)
                except ValueError as exc:
                    return Finding(requested, Outcome.INCONCLUSIVE, str(exc), retry_kind="markers")
        runner = ProbeRunner(self.client, self.target, self.evidence, limit=self.max_requests)
        finding = Finding(requested, Outcome.INCONCLUSIVE, "", evidence=self.evidence)
        try:
            baseline_view, baseline_record = runner.get("原始页面（未注入）", None)
        except ProbeAborted as exc:
            finding.reason = "基线请求失败，未作任何注入结论：%s" % exc
            finding.baseline = self.evidence[-1] if self.evidence else None
            return finding
        baseline_record.decision = "原始请求（未注入）返回 HTTP %d" % baseline_view.status
        baseline_record.snippet = truncate(visible_text(baseline_view))
        finding.baseline = baseline_record
        baseline_keys = frozenset(sig.key for sig in error_signatures(baseline_view))
        finding.baseline_error_keys = baseline_keys
        self._baseline_error_keys = baseline_keys

        def not_confirmed(reasons: List[str], retry_kind: Optional[str], inconclusive: bool) -> Finding:
            finding.outcome = Outcome.INCONCLUSIVE if inconclusive else Outcome.NOT_CONFIRMED
            finding.reason = reasons if isinstance(reasons, str) else "；".join(r for r in reasons if r)
            finding.retry_kind = retry_kind
            return finding

        try:
            if requested in (InjectionType.INTEGER, InjectionType.STRING, InjectionType.BOOLEAN):
                candidate = self._page_attempt(runner, requested.value, true_marker, false_marker)
                if not candidate.confirmed:
                    return not_confirmed([candidate.reason], candidate.retry_kind, candidate.inconclusive)
                actual = self._page_actual_type(requested, candidate.wrapper)
                finding = self._confirmed_finding(requested, actual, candidate)
                return finding

            if requested is InjectionType.ERROR:
                candidate = self._error_attempt(runner, baseline_view, baseline_keys, error_marker)
                if not candidate.confirmed:
                    return not_confirmed([candidate.reason], candidate.retry_kind, candidate.inconclusive)
                return self._confirmed_finding(requested, InjectionType.ERROR, candidate)

            if requested is InjectionType.TIME:
                candidate = self._time_attempt(runner, baseline_record)
                if not candidate.confirmed:
                    return not_confirmed([candidate.reason], candidate.retry_kind, candidate.inconclusive)
                finding = self._confirmed_finding(requested, InjectionType.TIME, candidate)
                finding.time_summary = candidate.oracle.describe()
                return finding

            # AUTO: fast, non-delaying channels first; time-based probing last.
            # A reproducible page difference is a boolean-blind channel. The
            # wrapper records whether its SQL context is numeric, single-quoted
            # or double-quoted, so the report never pretends to distinguish
            # those contexts from the symptom alone.
            self.progress("自动识别：正在检查可由逻辑条件控制的页面差异…")
            page_result = self._page_attempt(runner, "all", true_marker, false_marker)
            if page_result.confirmed:
                finding = self._confirmed_finding(InjectionType.AUTO, InjectionType.BOOLEAN, page_result)
                finding.reason += "；由自动识别推断为布尔盲注（%s）" % WRAPPER_LABELS.get(page_result.wrapper.kind, page_result.wrapper.kind)
                return finding
            if page_result.inconclusive and page_result.retry_kind == "markers":
                # A page that cannot serve as a stable truth channel makes
                # error/time verdicts on the same page unreliable too. Ask for
                # user markers rather than spending many delay probes.
                return not_confirmed([page_result.reason], "markers", True)
            reasons: List[str] = ["页面差异：%s" % page_result.reason]
            inconclusive = page_result.inconclusive
            retry_kind = page_result.retry_kind

            self.progress("自动识别：正在检查新增数据库报错…")
            error_result = self._error_attempt(runner, baseline_view, baseline_keys, error_marker)
            if error_result.confirmed:
                finding = self._confirmed_finding(InjectionType.AUTO, InjectionType.ERROR, error_result)
                finding.reason += "；由自动识别推断为报错注入"
                return finding
            reasons.append("报错注入：%s" % error_result.reason)
            inconclusive = inconclusive or error_result.inconclusive
            retry_kind = retry_kind or error_result.retry_kind

            self.progress("自动识别：快速类型未确认，最后检查时间盲注（可能较慢）…")
            time_result = self._time_attempt(runner, baseline_record)
            if time_result.confirmed:
                finding = self._confirmed_finding(InjectionType.AUTO, InjectionType.TIME, time_result)
                finding.reason += "；快速通道未确认，最后检查时间盲注成功，由自动识别推断为时间盲注"
                finding.time_summary = time_result.oracle.describe()
                return finding
            reasons.append("时间盲注：%s" % time_result.reason)
            inconclusive = inconclusive or time_result.inconclusive
            retry_kind = retry_kind or time_result.retry_kind
            return not_confirmed(reasons, retry_kind, inconclusive)
        except ProbeAborted as exc:
            finding.outcome = Outcome.INCONCLUSIVE
            finding.reason = "探测中止（未知，不能当作不存在注入）：%s" % exc
            return finding
