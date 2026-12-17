"""Rule-based live intrusion detection over payload-free packet metadata.

This is NOT the machine-learning model (which stays gated, see README). It applies
three transparent heuristics to live PacketRecord metadata:

* PORT_SCAN   - one source touches >= scan_ports distinct destination ports of a host within the window
* SYN_FLOOD   - >= syn_threshold bare SYN packets (no ACK) from one source to one host within the window
* HIGH_RATE   - >= rate_threshold packets from one source within the window

Alerts are signals, not proof of compromise. Thresholds are conservative defaults
and should be tuned per network. Repeat alerts for the same rule/source/target are
suppressed for `cooldown` seconds.
"""
from __future__ import annotations

import threading
from collections import Counter, OrderedDict, deque
import math
from dataclasses import dataclass

from app.security.network_monitor import PacketRecord
from app.security.traffic_filters import is_noise_destination


@dataclass(frozen=True)
class RuleAlert:
    timestamp: float
    rule: str
    severity: str
    source_ip: str
    target_ip: str
    detail: str


class ProtocolCounter:
    """Thread-safe packet counts by protocol for the dashboard pie chart."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: Counter[str] = Counter()

    def add(self, packet: PacketRecord) -> None:
        with self._lock:
            self._counts[(packet.protocol or "OTHER").upper()] += 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counts)

    def reset(self) -> None:
        with self._lock:
            self._counts.clear()


class RuleBasedIDS:
    def __init__(self, window: float = 10.0, scan_ports: int = 20, syn_threshold: int = 100,
                 rate_threshold: int = 2000, cooldown: float = 30.0, max_alerts: int = 500, max_keys: int = 4096) -> None:
        if min(max_keys, max_alerts, scan_ports, syn_threshold, rate_threshold, window) <= 0 or cooldown < 0:
            raise ValueError("Invalid rule limits")
        self.max_keys = max_keys
        self.evictions = 0
        self.invalid_times = 0
        self._clock = None
        self.window, self.scan_ports = window, scan_ports
        self.syn_threshold, self.rate_threshold, self.cooldown = syn_threshold, rate_threshold, cooldown
        self._lock = threading.Lock()
        self._ports = OrderedDict()
        self._syns = OrderedDict()
        self._rate = OrderedDict()
        self._last_alert = OrderedDict()
        self._alerts: deque[RuleAlert] = deque(maxlen=max_alerts)
        self.active = False
        self.packets_checked = 0
        self._alert_total = 0
        self.on_alert = None
        self._last_prune = 0.0

    def start(self) -> None:
        with self._lock:
            self.active = True

    def stop(self) -> None:
        with self._lock:
            self.active = False
            for table in (self._ports,self._syns,self._rate,self._last_alert):
                table.clear()
            self._clock = None
            self._last_prune = 0.0

    @property
    def alerts(self) -> tuple[RuleAlert, ...]:
        with self._lock:
            return tuple(self._alerts)

    @property
    def alert_count(self) -> int:
        """Total alerts raised so far (cheap: no copying)."""
        return self._alert_total

    def alerts_since(self, index: int) -> tuple[RuleAlert, ...]:
        """Alerts raised after the first `index` (by total count), without copying the whole history."""
        with self._lock:
            n = min(max(self._alert_total - index, 0), len(self._alerts))
            return tuple(self._alerts)[-n:] if n else ()

    def _bucket(self, table, key, limit=None):
        if key not in table:
            if len(table) >= self.max_keys:
                table.popitem(last=False)
                self.evictions += 1
            table[key] = deque(maxlen=limit) if limit else OrderedDict()
        table.move_to_end(key)
        return table[key]

    def _prune(self, now):
        cutoff = now - self.window
        for table in (self._syns, self._rate):
            for key in [k for k,q in table.items() if not q or q[-1] < cutoff]:
                del table[key]
        for key in [k for k,q in self._ports.items() if not q or next(reversed(q.values())) < cutoff]:
            del self._ports[key]
        for key in [k for k,t in self._last_alert.items() if now-t > self.cooldown]:
            del self._last_alert[key]

    def process_packet(self, p: PacketRecord) -> None:
        """Packet-monitor callback; a no-op while stopped."""
        with self._lock:
            if not self.active:
                return
            self.packets_checked += 1
            if is_noise_destination(p.destination_ip):
                return  # discovery chatter (multicast/broadcast) is not an attack
            now = p.timestamp
            if not math.isfinite(now) or (self._clock is not None and now < self._clock):
                self.invalid_times += 1
                return
            self._clock = now
            cutoff = now - self.window
            if now - self._last_prune > max(self.window, 5.0):
                self._last_prune = now
                self._prune(now)
            src, dst = p.source_ip, p.destination_ip

            r = self._bucket(self._rate, src, self.rate_threshold)
            r.append(now)
            self._trim(r, cutoff)
            if len(r) >= self.rate_threshold:
                self._emit(now, "HIGH_RATE", "medium", src, dst, f"At least {len(r)} packets in {self.window:.0f}s")

            flags = (p.tcp_flags or "").upper()
            if p.protocol and p.protocol.upper() == "TCP":
                if p.destination_port is not None:
                    # Only the most recent distinct ports up to the threshold matter.
                    ports = self._bucket(self._ports, (src,dst))
                    ports[p.destination_port] = now
                    ports.move_to_end(p.destination_port)
                    while len(ports) > self.scan_ports or next(iter(ports.values())) < cutoff:
                        ports.popitem(last=False)
                    if len(ports) >= self.scan_ports:
                        self._emit(now, "PORT_SCAN", "high", src, dst, f"At least {len(ports)} distinct ports in {self.window:.0f}s")
                if "S" in flags and "A" not in flags:
                    sq = self._bucket(self._syns, (src,dst), self.syn_threshold)
                    sq.append(now)
                    self._trim(sq, cutoff)
                    if len(sq) >= self.syn_threshold:
                        self._emit(now, "SYN_FLOOD", "critical", src, dst, f"At least {len(sq)} SYN packets without ACK in {self.window:.0f}s")

    @staticmethod
    def _trim(q: deque, cutoff: float) -> None:
        while q and q[0] < cutoff:
            q.popleft()

    def _emit(self, now, rule, severity, src, dst, detail) -> None:
        key = (rule, src, dst)
        if now - self._last_alert.get(key, -1e18) < self.cooldown:
            return
        if key not in self._last_alert and len(self._last_alert) >= self.max_keys:
            self._last_alert.popitem(last=False)
            self.evictions += 1
        self._last_alert[key] = now
        self._last_alert.move_to_end(key)
        self._alerts.append(RuleAlert(now, rule, severity, src, dst, detail))
        self._alert_total += 1
        if self.on_alert:
            self.on_alert(self._alerts[-1])
