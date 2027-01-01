"""In-process Prometheus-compatible metrics for rag-guard.

The registry is intentionally dependency-free.  It tracks counters, gauges and
histograms used by ``Guard`` without requiring a Prometheus client package.
"""

from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

_BUCKET_BOUNDS = (
    0.00005,
    0.0001,
    0.00025,
    0.0005,
    0.001,
    0.0025,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    float("inf"),
)


def _label_key(labels: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple(sorted((str(k), str(v)) for k, v in labels.items()))


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


@dataclass
class _Histogram:
    buckets: tuple[float, ...] = _BUCKET_BOUNDS
    counts: dict[tuple[tuple[str, str], ...], list[int]] = field(default_factory=dict)
    sums: dict[tuple[tuple[str, str], ...], float] = field(default_factory=dict)
    totals: dict[tuple[tuple[str, str], ...], int] = field(default_factory=dict)

    def observe(self, value: float, labels: Mapping[str, str]) -> None:
        key = _label_key(labels)
        counts = self.counts.setdefault(key, [0] * len(self.buckets))
        for index, bound in enumerate(self.buckets):
            if value <= bound:
                counts[index] += 1
                break
        self.sums[key] = self.sums.get(key, 0.0) + float(value)
        self.totals[key] = self.totals.get(key, 0) + 1


class MetricsRegistry:
    """Thread-safe in-memory registry with text exposition."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counters: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._gauges: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._histograms: dict[str, _Histogram] = {}
        self._help: dict[str, str] = {}
        self._type: dict[str, str] = {}

    def _register(self, name: str, help_text: str, kind: str) -> None:
        if name in self._type and self._type[name] != kind:
            raise ValueError(f"metric {name!r} already registered as {self._type[name]}")
        self._help[name] = help_text
        self._type[name] = kind

    def inc(self, name: str, value: float = 1.0, labels: Mapping[str, str] | None = None) -> None:
        if value < 0:
            raise ValueError("counter increments must be non-negative")
        labels = labels or {}
        with self._lock:
            self._register(name, "rag-guard counter", "counter")
            key = _label_key(labels)
            self._counters[name][key] = self._counters[name].get(key, 0.0) + value

    def set_gauge(self, name: str, value: float, labels: Mapping[str, str] | None = None) -> None:
        labels = labels or {}
        with self._lock:
            self._register(name, "rag-guard gauge", "gauge")
            self._gauges[name][_label_key(labels)] = float(value)

    def observe(self, name: str, value: float, labels: Mapping[str, str] | None = None) -> None:
        labels = labels or {}
        with self._lock:
            self._register(name, "rag-guard histogram", "histogram")
            histogram = self._histograms.setdefault(name, _Histogram())
            histogram.observe(value, labels)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "counters": {
                    name: {
                        "labels": [dict(key) for key in values],
                        "values": list(values.values()),
                    }
                    for name, values in self._counters.items()
                },
                "gauges": {
                    name: {
                        "labels": [dict(key) for key in values],
                        "values": list(values.values()),
                    }
                    for name, values in self._gauges.items()
                },
                "histograms": {
                    name: {
                        "buckets": list(hist.buckets),
                        "series": [
                            {
                                "labels": dict(key),
                                "bucket_counts": counts,
                                "sum": hist.sums[key],
                                "count": hist.totals[key],
                            }
                            for key, counts in hist.counts.items()
                        ],
                    }
                    for name, hist in self._histograms.items()
                },
            }

    def render_prometheus(self) -> str:
        lines: list[str] = []
        with self._lock:
            names = sorted(set(self._help))
            for name in names:
                kind = self._type[name]
                lines.append(f"# HELP {name} {self._help[name]}")
                lines.append(f"# TYPE {name} {kind}")
                if kind == "counter":
                    for key, value in sorted(self._counters[name].items()):
                        label_text = _format_labels(key)
                        lines.append(f"{name}{label_text} {_format_number(value)}")
                elif kind == "gauge":
                    for key, value in sorted(self._gauges[name].items()):
                        label_text = _format_labels(key)
                        lines.append(f"{name}{label_text} {_format_number(value)}")
                else:
                    hist = self._histograms[name]
                    for key in sorted(hist.counts):
                        labels = dict(key)
                        cumulative = 0
                        for bound, count in zip(hist.buckets, hist.counts[key]):
                            cumulative += count
                            bucket_labels = dict(labels)
                            bucket_labels["le"] = "+Inf" if bound == float("inf") else _format_number(bound)
                            lines.append(
                                f"{name}_bucket{_format_labels(tuple(sorted(bucket_labels.items())))} "
                                f"{_format_number(cumulative)}"
                            )
                        lines.append(f"{name}_sum{_format_labels(key)} {_format_number(hist.sums[key])}")
                        lines.append(f"{name}_count{_format_labels(key)} {hist.totals[key]}")
        return "\n".join(lines) + "\n"


def _format_labels(labels: Sequence[tuple[str, str]]) -> str:
    if not labels:
        return ""
    return "{" + ",".join(f'{name}="{_escape_label(value)}"' for name, value in labels) + "}"


def _format_number(value: float) -> str:
    if isinstance(value, int) or value.is_integer():
        return str(int(value))
    return repr(value)


class GuardMetrics:
    """Convenience facade for Guard instrumentation."""

    def __init__(self, registry: MetricsRegistry | None = None) -> None:
        self.registry = registry or MetricsRegistry()

    def tool_call(self, *, tool: str, decision: str, code: str, duration_seconds: float) -> None:
        labels = {"tool": tool, "decision": decision, "code": code}
        self.registry.inc("rag_guard_tool_calls_total", labels=labels)
        self.registry.observe("rag_guard_tool_call_duration_seconds", duration_seconds, labels={"tool": tool})

    def scan(self, *, source: str, result: str, rule: str = "", duration_seconds: float = 0.0) -> None:
        labels = {"source": source, "result": result}
        if rule:
            labels["rule"] = rule
        self.registry.inc("rag_guard_scans_total", labels=labels)
        self.registry.observe("rag_guard_scan_duration_seconds", duration_seconds, labels={"source": source})

    def dlp_redaction(self, *, source: str, count: int) -> None:
        self.registry.inc("rag_guard_dlp_redactions_total", count, labels={"source": source})

    def audit_event(self, *, event: str, outcome: str) -> None:
        self.registry.inc("rag_guard_audit_events_total", labels={"event": event, "outcome": outcome})
