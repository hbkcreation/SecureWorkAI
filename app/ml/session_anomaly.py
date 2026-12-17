"""Local Outlier Factor on completed local flows. No model files or identifiers."""
from __future__ import annotations

import logging
import math
import threading
from collections import deque
from dataclasses import dataclass, replace
from queue import Empty, Full, Queue
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.security.flow_aggregator import CompletedFlow

logger = logging.getLogger(__name__)
BASELINE = 64
MIN_DISTINCT = 4
LIMIT = 2048


@dataclass(frozen=True)
class Snapshot:
    phase: str = "Off"
    learned: int = 0
    scored: int = 0
    unusual: int = 0
    skipped: int = 0
    threshold: float | None = None
    recent: tuple[str, ...] = ()
    last_review: str = ""

    @property
    def running(self) -> bool:
        return self.phase in ("Learning", "Fitting", "Scoring")


def vector(flow: CompletedFlow) -> tuple[float, ...]:
    """Identical transforms for fit and score. No addresses, ports or payloads."""
    counts = (flow.source_packets, flow.destination_packets,
              flow.source_bytes, flow.destination_bytes)
    if any(type(v) is not int or v < 0 for v in counts):
        raise ValueError("Invalid aggregate")
    if (flow.packet_count != sum(counts[:2]) or flow.total_bytes != sum(counts[2:])
            or flow.packet_count < 1 or flow.total_bytes < 1):
        raise ValueError("Inconsistent totals")
    duration = flow.last_seen - flow.first_seen
    if not math.isfinite(duration) or duration < 0:
        raise ValueError("Invalid duration")
    protocol = flow.protocol.upper()
    return (
        math.log1p(duration * 1000),
        *(math.log1p(v) for v in counts),
        math.log1p(flow.total_bytes / flow.packet_count),
        flow.source_packets / flow.packet_count,
        flow.source_bytes / flow.total_bytes,
        float(protocol == "TCP"), float(protocol == "UDP"),
    )


class SessionAnomaly:
    """Bounded single worker. A stopped worker cannot publish into a new session."""

    def __init__(self):
        self._lock = threading.Lock()
        self._state = Snapshot()
        self._queue = None
        self._thread = None

    def snapshot(self) -> Snapshot:
        with self._lock:
            return self._state

    def start(self):
        with self._lock:
            if self._queue is not None:
                return
            self._state = Snapshot(phase="Learning")
            self._queue = Queue(maxsize=LIMIT)
            self._thread = threading.Thread(target=self._run, args=(self._queue,),
                                            name="flow-anomaly", daemon=True)
            self._thread.start()

    def stop(self):
        with self._lock:
            thread = self._thread
            self._queue = self._thread = None
            self._state = Snapshot()
        if thread:
            thread.join(timeout=0.25)

    def submit(self, flow: CompletedFlow):
        with self._lock:
            if self._queue is None:
                return
            try:
                if flow.finalized_reason != "idle_timeout":
                    raise ValueError("Incomplete flow")
                kind = flow.protocol.upper()
                self._queue.put_nowait((vector(flow), kind if kind in ("TCP", "UDP") else "Other",
                                        flow.packet_count, flow.total_bytes))
            except (Full, TypeError, ValueError, OverflowError, AttributeError):
                self._state = replace(self._state, skipped=self._state.skipped + 1)

    def _publish(self, queue, **values) -> bool:
        with self._lock:
            if self._queue is not queue:
                return False
            self._state = replace(self._state, **values)
            return True

    def _run(self, queue):
        baseline = deque(maxlen=BASELINE)
        recent = deque(maxlen=5)
        scored = unusual = 0
        last_review = ""
        model = None
        try:
            while self._publish(queue):
                try:
                    row = queue.get(timeout=0.12)
                except Empty:
                    continue
                if model is None:
                    baseline.append(row[0])
                    ready = len(baseline) == BASELINE and len(set(baseline)) >= MIN_DISTINCT
                    if not self._publish(queue, learned=len(baseline),
                                         phase="Fitting" if ready else "Learning"):
                        return
                    if not ready:
                        continue
                    from sklearn.neighbors import LocalOutlierFactor

                    # Fit only the baseline. Novelty scoring compares each subsequent
                    # flow with local density among its nearest baseline neighbours.
                    model = LocalOutlierFactor(n_neighbors=12, novelty=True,
                                               algorithm="kd_tree", n_jobs=1)
                    model.fit(list(baseline))
                    # Typical scores are near one. This is a review heuristic,
                    # not a calibrated attack probability or false-positive rate.
                    threshold = max(1.8, float(max(-model.negative_outlier_factor_)))
                    baseline.clear()
                    if not self._publish(queue, phase="Scoring", threshold=threshold):
                        return
                    continue

                batch = [row]
                for _ in range(127):
                    try:
                        batch.append(queue.get_nowait())
                    except Empty:
                        break
                scores = -model.score_samples([item[0] for item in batch])
                for (_, kind, packets, size), score in zip(batch, scores, strict=True):
                    scored += 1
                    flag = score > threshold
                    unusual += int(flag)
                    summary = (
                        f"#{scored}   {kind}   {packets:,} packets   {size:,} bytes   "
                        f"Score {score:.3f}   {'Review' if flag else 'Within baseline'}"
                    )
                    recent.appendleft(summary)
                    if flag:
                        last_review = summary
                if not self._publish(queue, scored=scored, unusual=unusual,
                                     recent=tuple(recent), last_review=last_review):
                    return
        except Exception:
            logger.exception("Live flow anomaly scoring stopped")
            with self._lock:
                if self._queue is queue:
                    self._queue = None
                    self._state = replace(self._state, phase="Error")
