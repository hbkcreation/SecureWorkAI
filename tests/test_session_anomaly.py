"""No live adapter, account, model artifact or outgoing alert needed."""
import os
import time
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from app.ml.session_anomaly import BASELINE, SessionAnomaly, vector
from app.security.flow_aggregator import LiveFlowAggregator
from app.security.network_monitor import PacketRecord


def replay(aggregate):
    # Each TCP conversation has its own source port. A later packet expires
    # all the idle flows using the same aggregator used by the capture thread.
    for i in range(BASELINE + 8):
        for n in range(1 + i % 6 if i != BASELINE else 250):
            aggregate.process_packet(PacketRecord(
                100.0 + i * 0.1 + n * 0.0001, "192.0.2.1", "192.0.2.2",
                "TCP", 2000 + i, 443, 1400 if i == BASELINE else 100 + i % 9,
            ))
    return aggregate.process_packet(PacketRecord(
        155.0, "192.0.2.1", "192.0.2.2", "UDP", 8000, 53, 45,
    ))


def wait_for(detector, check):
    end = time.monotonic() + 25
    while time.monotonic() < end:
        snap = detector.snapshot()
        if check(snap):
            return snap
        time.sleep(.02)
    raise AssertionError(detector.snapshot())


class LiveAnomalyTests(unittest.TestCase):
    def test_scoring_and_reset(self):
        model = SessionAnomaly()
        self.addCleanup(model.stop)
        model.start()
        flows = replay(LiveFlowAggregator(on_flow_completed=model.submit))
        result = wait_for(model, lambda s: s.scored == 8)
        self.assertEqual(result.learned, BASELINE)
        self.assertEqual(result.phase, "Scoring")
        self.assertGreaterEqual(result.unusual, 1)
        self.assertLess(result.unusual, 8)
        self.assertIn("250 packets", result.last_review)
        self.assertNotIn("192.0.2", repr(result))
        self.assertEqual(vector(flows[0]), vector(replace(flows[0], source_ip="192.0.2.99", source_port=11)))
        model.stop()
        model.submit(flows[0])
        self.assertFalse(model.snapshot().running)
        self.assertFalse(model.snapshot().recent)
        model.start()
        self.assertEqual(model.snapshot().learned, 0)

    def test_partial_invalid_and_uniform(self):
        model = SessionAnomaly()
        self.addCleanup(model.stop)
        model.start()
        flow = replay(LiveFlowAggregator())[0]
        model.submit(replace(flow, finalized_reason="capacity_eviction"))
        model.submit(replace(flow, last_seen=float("nan")))
        model.submit(replace(flow, total_bytes=-5))
        for _ in range(BASELINE + 1):
            model.submit(flow)
        snap = wait_for(model, lambda s: s.learned == BASELINE)
        self.assertEqual((snap.phase, snap.skipped, snap.scored), ("Learning", 3, 0))

    def test_dashboard_capture_permissions_and_controls(self):
        import test_dashboard_alert_mode as fixtures
        fixtures.DashboardAlertModeTests.setUpClass()
        fixture = fixtures.DashboardAlertModeTests("test_attack_shows_banner_dialog_and_emails_once")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        d = fixture.d
        deadline = time.monotonic() + 15
        while d._network_action_busy:
            fixture.qapp.processEvents()
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.005)
        rights = Mock()
        rights.has_permission.return_value = False
        with patch.object(d, "identity_service", rights), patch.object(d, "identity_session", object()), \
             patch.object(d, "_monitoring_session_id", "test"), patch.object(d.network_monitor, "is_active", return_value=True):
            d._capture_started(None)
            d._refresh_live_ml()
            self.assertFalse(d.live_ml.snapshot().running)
            self.assertFalse(d.live_button.isEnabled())
            rights.has_permission.return_value = True
            d._capture_started(None)
            d._refresh_live_ml()
            self.assertTrue(d.live_ml.snapshot().running)
            replay(d.flow_aggregator)
            wait_for(d.live_ml, lambda s: s.scored == 8)
            d._refresh_live_ml()
            self.assertIn("Scored 8", d.live_summary.text())
            self.assertIn("scoring", d.chip_ml.text())
            self.assertFalse(d.ids_service.compatibility.live_prediction_enabled)
            self.assertFalse(d.ml_analyzer.active)
            d.live_button.click()
            self.assertFalse(d.live_ml.snapshot().running)
            d.live_button.click()
            self.assertTrue(d.live_ml.snapshot().running)
            rights.has_permission.return_value = False
            d._live_permission_check = 0
            d._refresh_live_ml()
            self.assertFalse(d.live_ml.snapshot().running)
