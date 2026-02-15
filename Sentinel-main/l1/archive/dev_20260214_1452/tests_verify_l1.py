import sys
import os
import math
import time
import unittest
import numpy as np
import threading
import queue
from unittest.mock import MagicMock

# Add repo root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from l1.feature_extractor import compute_features, PacketRecord, FlowAggregator, FlowKey, _entropy, FlowWindow, FEATURE_NAMES
from l1.infer_service import run_infer_loop

class TestL1Verification(unittest.TestCase):
    def test_entropy_math(self):
        print("\n[Test] Entropy Math")
        # p*log(p) check
        # Dist: [10, 10, 10, 10] -> p=0.25 -> -4 * (0.25 * log2(0.25)) = -1 * (-2) = 2.0
        counts = {"a": 10, "b": 10, "c": 10, "d": 10}
        total = 40
        e = _entropy(counts, total)
        print(f"  Entropy for uniform 4 items: {e}")
        self.assertAlmostEqual(e, 2.0)
        
        # Dist: [40] -> p=1.0 -> 0
        counts = {"a": 40}
        e = _entropy(counts, total)
        print(f"  Entropy for single item: {e}")
        self.assertAlmostEqual(e, 0.0)

    def test_variance_math(self):
        print("\n[Test] Variance Math")
        # Variance of [1, 2, 3] -> mean=2, var=((1-2)^2 + (2-2)^2 + (3-2)^2)/3 = (1+0+1)/3 = 2/3 ~= 0.666
        # The code calculates population variance.
        records = [
            PacketRecord(ts=0.001, size=100, protocol=6, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=1, dst_port=2, tcp_flags=0),
            PacketRecord(ts=0.002, size=100, protocol=6, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=1, dst_port=2, tcp_flags=0),
            PacketRecord(ts=0.003, size=100, protocol=6, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=1, dst_port=2, tcp_flags=0),
        ]
        feats = compute_features(records, 100.0)
        # inter_arrival_variance is in scaled units (x 1e6)
        # Inter-arrivals: [0.001, 0.001] -> mean=0.001, var=0
        print(f"  Inter-arrival variance (constant): {feats['inter_arrival_variance']}")
        self.assertAlmostEqual(feats['inter_arrival_variance'], 0.0)

        records[2].ts = 0.004 # IA: [0.001, 0.002] -> mean=0.0015. Var=((0.0005)^2 + (-0.0005)^2)/2 = (2.5e-7 + 2.5e-7)/2 = 2.5e-7
        feats = compute_features(records, 100.0)
        # Feature scales by 1e6. So expected var * 1e6 = 0.25
        print(f"  Inter-arrival variance (variable): {feats['inter_arrival_variance']}")
        self.assertAlmostEqual(feats['inter_arrival_variance'], 0.25)

    def test_window_expiration(self):
        print("\n[Test] Window Expiration")
        # Aggregator should emit after idle_multiplier * window_ms
        agg = FlowAggregator(window_ms=100.0, idle_multiplier=3.0) # 300ms threshold
        r1 = PacketRecord(ts=1.0, size=100, protocol=6, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=1, dst_port=2, tcp_flags=0)
        agg.add_packet(r1, now_ts=1.0)
        
        # Advance time to 1.2s (delta 200ms) -> No eviction
        agg.periodic_evict(now_ts=1.2)
        self.assertTrue(agg.out_queue.empty())
        
        # Advance time to 1.35s (delta 350ms) -> Eviction
        agg.periodic_evict(now_ts=1.35)
        self.assertFalse(agg.out_queue.empty())
        fw = agg.out_queue.get()
        print(f"  Window emitted after {fw.last_ts - fw.first_ts}s duration (one packet)")
        self.assertEqual(fw.packet_count, 1)

    def test_sensitivity(self):
        print("\n[Test] Sensitivity")
        # Pattern A: Constant rate, fixed size
        recs_a = []
        for i in range(10):
            recs_a.append(PacketRecord(ts=i*0.01, size=100, protocol=6, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=1000+i, dst_port=80, tcp_flags=2))
        
        # Pattern B: Burst, variable size, random ports
        recs_b = []
        for i in range(10):
            recs_b.append(PacketRecord(ts=i*0.001, size=100+i*10, protocol=17, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=5000+i, dst_port=53, tcp_flags=0))
            
        feats_a = compute_features(recs_a, 100.0)
        feats_b = compute_features(recs_b, 100.0)
        
        print("  Feature Comparison:")
        for k in feats_a:
            print(f"    {k}: A={feats_a[k]:.4f}, B={feats_b[k]:.4f}")
            
        self.assertNotEqual(feats_a['pps'], feats_b['pps'])
        self.assertNotEqual(feats_a['protocol_entropy'], feats_b['protocol_entropy']) # TCP vs UDP
        self.assertEqual(feats_a['tcp_flags_entropy'], 0.0) # All SYN

    def test_feature_vector_length(self):
        print("\n[Test] Feature Vector Length")
        recs = [PacketRecord(ts=0, size=100, protocol=6, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=1, dst_port=2, tcp_flags=0)]
        feats = compute_features(recs, 100.0)
        # Mock FlowWindow
        fw = FlowWindow(FlowKey("1","2",1,2,6), feats, 1, 100, 0, 0)
        vec = fw.to_feature_vector()
        print(f"  Feature Vector length: {len(vec)}")
        self.assertEqual(len(vec), 20)

    def test_proxy_integration_logic(self):
        print("\n[Test] Proxy Integration Logic")
        
        model = MagicMock()
        model.predict_proba.return_value = np.array([[0.1, 0.9]]) # 0.9 confidence malicious
        
        controller = MagicMock()
        controller.add_ip_rule.return_value = True
        
        in_queue = queue.Queue()
        fw = FlowWindow(FlowKey("1.2.3.4","2.2.2.2",1,2,6), {k:0.0 for k in FEATURE_NAMES}, 1, 100, 0, 0)
        in_queue.put(fw)
        
        stop_event = threading.Event()
        
        t = threading.Thread(target=run_infer_loop, args=(model, {"min":[0]*20, "range":[1]*20}, in_queue, 0.5, controller), kwargs={"stop_event": stop_event})
        t.start()
        time.sleep(0.5)
        stop_event.set()
        t.join()
        
        print("  Checking if add_ip_rule was called for malicious verdict")
        controller.add_ip_rule.assert_called_with("1.2.3.4", 1) # 1 is ACTION_DROP usually

        # Test Benign
        print("  Checking benign verdict")
        model.predict_proba.return_value = np.array([[0.9, 0.1]]) # Benign
        controller.reset_mock()
        in_queue.put(fw)
        stop_event = threading.Event()
        t = threading.Thread(target=run_infer_loop, args=(model, {"min":[0]*20, "range":[1]*20}, in_queue, 0.5, controller), kwargs={"stop_event": stop_event})
        t.start()
        time.sleep(0.5)
        stop_event.set()
        t.join()
        
        controller.add_ip_rule.assert_not_called()
        print("  add_ip_rule NOT called for benign verdict")

if __name__ == '__main__':
    unittest.main()
