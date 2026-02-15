#!/usr/bin/env python3
"""Basic AF_PACKET capture tests: raw parser, one-packet flow window, backend present."""
from __future__ import annotations

import os
import queue
import struct
import sys
import tempfile
import unittest

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from l1.feature_extractor import (
    FlowAggregator,
    PacketRecord,
    parse_packet_from_raw,
    run_pcap_feed,
)
from l1.af_packet_capture import CAPTURE_BACKEND


def _build_eth_ip_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, syn: bool = True) -> bytes:
    """Build Ethernet + IPv4 + TCP (no checksums)."""
    src_parts = [int(x) for x in src_ip.split(".")]
    dst_parts = [int(x) for x in dst_ip.split(".")]
    eth = bytes(12) + struct.pack("!H", 0x0800)
    ip = (
        struct.pack("!BBHHHBBH", 0x45, 0, 0, 0, 0, 64, 6, 0)
        + bytes(src_parts)
        + bytes(dst_parts)
    )
    flags = 0x02 if syn else 0x10
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 0, 0, 0)
    return eth + ip + tcp


class TestAfPacketCaptureBasic(unittest.TestCase):
    def test_capture_backend_is_af_packet_v3(self) -> None:
        self.assertEqual(CAPTURE_BACKEND, "af_packet_v3")

    def test_parse_packet_from_raw_produces_packet_record(self) -> None:
        raw = _build_eth_ip_tcp("192.168.1.10", "10.0.0.1", 40000, 80, syn=True)
        rec = parse_packet_from_raw(1000.0, raw)
        self.assertIsNotNone(rec)
        self.assertIsInstance(rec, PacketRecord)
        self.assertEqual(rec.src_ip, "192.168.1.10")
        self.assertEqual(rec.dst_ip, "10.0.0.1")
        self.assertEqual(rec.src_port, 40000)
        self.assertEqual(rec.dst_port, 80)
        self.assertEqual(rec.protocol, 6)
        self.assertEqual(rec.tcp_flags, 2)

    def test_no_memory_copy_on_parse(self) -> None:
        """Parser must work from memoryview without converting to bytes."""
        buf = bytearray(_build_eth_ip_tcp("192.168.1.10", "10.0.0.1", 40000, 80))
        mv = memoryview(buf)
        rec = parse_packet_from_raw(1000.0, mv)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.src_ip, "192.168.1.10")
        self.assertEqual(rec.size, len(mv))
        self.assertIsInstance(mv, memoryview)
        self.assertNotIsInstance(mv, bytes)

    def test_one_packet_into_aggregator_produces_flow_window(self) -> None:
        raw = _build_eth_ip_tcp("192.168.1.10", "10.0.0.1", 40000, 80)
        rec = parse_packet_from_raw(1000.0, raw)
        self.assertIsNotNone(rec)
        q: queue.Queue = queue.Queue()
        agg = FlowAggregator(window_ms=100.0, out_queue=q)
        agg.add_packet(rec)
        agg.flush()
        self.assertGreaterEqual(q.qsize(), 1)
        fw = q.get_nowait()
        self.assertEqual(fw.flow_key.src_ip, "192.168.1.10")
        self.assertEqual(fw.flow_key.dst_port, 80)
        self.assertEqual(len(fw.features), 20)

    def test_pcap_feed_from_raw_pcap_produces_flow_window(self) -> None:
        raw_pkt = _build_eth_ip_tcp("192.168.1.10", "10.0.0.1", 40000, 80)
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            pcap_path = f.name
        try:
            with open(pcap_path, "wb") as f:
                f.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
                f.write(struct.pack(">IIII", 1000, 0, len(raw_pkt), len(raw_pkt)))
                f.write(raw_pkt)
            q = queue.Queue()
            agg = FlowAggregator(window_ms=100.0, out_queue=q)
            run_pcap_feed(pcap_path, agg, realtime=False)
            self.assertGreaterEqual(q.qsize(), 1)
            fw = q.get_nowait()
            self.assertEqual(fw.flow_key.src_ip, "192.168.1.10")
            self.assertEqual(len(fw.features), 20)
        finally:
            if os.path.isfile(pcap_path):
                os.unlink(pcap_path)

    def test_run_live_capture_fails_on_non_linux(self) -> None:
        if sys.platform == "linux":
            self.skipTest("Linux: real capture would need root")
        from l1.af_packet_capture import run_live_capture_af_packet
        agg = FlowAggregator(window_ms=100.0, out_queue=queue.Queue())
        with self.assertRaises(SystemExit):
            run_live_capture_af_packet("lo", agg)
