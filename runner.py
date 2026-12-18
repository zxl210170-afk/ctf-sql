"""Throttled request runner with evidence logging and a hard request budget."""

from __future__ import annotations

from typing import List, Optional, Tuple

from .client import FetchError, HttpClient
from .models import RequestRecord, ResponseView, Target


class ProbeAborted(Exception):
    """Raised when an observation is impossible (not when a condition is false)."""


class ProbeRunner:
    def __init__(
        self,
        client: HttpClient,
        target: Target,
        evidence: Optional[List[RequestRecord]] = None,
        *,
        limit: int = 240,
    ):
        self.client = client
        self.target = target
        self.evidence = evidence if evidence is not None else []
        self.limit = limit
        self.count = 0

    def send(
        self, role: str, payload: Optional[str]
    ) -> Tuple[ResponseView, RequestRecord]:
        request_spec = self.target.build_request(payload)
        if self.count >= self.limit:
            self.evidence.append(RequestRecord(
                role=role, payload=payload, url=request_spec.url, status=0, elapsed=0.0,
                decision="未发送：达到本次探测的请求次数上限（%d）" % self.limit,
                method=request_spec.method, body=request_spec.body,
            ))
            raise ProbeAborted("已达到本次探测的请求次数上限（%d），已停止" % self.limit)
        self.count += 1
        try:
            view = self.client.fetch(request_spec)
        except FetchError as exc:
            record = RequestRecord(
                role=role,
                payload=payload,
                url=request_spec.url,
                status=0,
                elapsed=0.0,
                decision="未观察到条件（%s），不能当作假" % exc,
                method=request_spec.method,
                body=request_spec.body,
            )
            self.evidence.append(record)
            raise ProbeAborted("%s：%s（未知，不能当作假）" % (role, exc)) from exc
        record = RequestRecord(
            role=role,
            payload=payload,
            url=request_spec.url,
            status=view.status,
            elapsed=view.elapsed,
            decision="已收到响应",
            method=request_spec.method,
            body=request_spec.body,
        )
        self.evidence.append(record)
        return view, record

    def get(
        self, role: str, payload: Optional[str]
    ) -> Tuple[ResponseView, RequestRecord]:
        """Compatibility alias: 'get' here means 'ask a probe', not HTTP GET."""
        return self.send(role, payload)
