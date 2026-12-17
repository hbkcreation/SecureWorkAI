import unittest
from app.security.rule_ids import RuleBasedIDS
from app.security.feature_compatibility import FeatureCompatibilityReport, MODEL_FEATURES
from app.security.network_monitor import PacketRecord


def sample(t,port,src="192.0.2.1"):
    return PacketRecord(t,src,"198.51.100.4","TCP",5000,port,64)


class RuleLimits(unittest.TestCase):
    def test_duplicates_time_and_session_boundaries(self):
        ids=RuleBasedIDS(scan_ports=3,rate_threshold=4,max_keys=3)
        ids.start()
        for t in range(30):
            ids.process_packet(sample(t,80))
        self.assertEqual(len(ids._rate["192.0.2.1"]),4)
        ids.process_packet(sample(30,81))
        ids.process_packet(sample(31,82))
        ids.process_packet(sample(31,83))
        self.assertEqual(sum(a.rule=="PORT_SCAN" for a in ids.alerts),1)
        for bad in (30,float("nan")):
            ids.process_packet(sample(bad,84))
        self.assertEqual(ids.invalid_times,2)
        ids.stop()
        self.assertFalse(ids._ports)
        ids.start()
        for i in range(1,10):
            ids.process_packet(sample(i,80,f"192.0.2.{i}"))
        self.assertLessEqual(len(ids._ports),3)
        self.assertGreater(ids.evictions,0)

    def test_truncated_or_reordered_gate_fails(self):
        for fields in (MODEL_FEATURES[:2], MODEL_FEATURES[::-1], ()):
            with self.assertRaises(ValueError):
                FeatureCompatibilityReport(required_features=fields)
