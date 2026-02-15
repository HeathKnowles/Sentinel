#!/usr/bin/env python3
"""AF_PACKET ring init tests: params valid, mmap length, clean close."""
from __future__ import annotations

import mmap as mmap_module
import os
import socket
import struct
import sys
import unittest

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from l1.af_packet_capture import (
    TP_BLOCK_SIZE,
    TP_FRAME_SIZE,
    TP_BLOCK_NR,
    get_ring_config,
)

SOL_PACKET = 263
PACKET_VERSION = 10
PACKET_RX_RING = 5
TPACKET_V3 = 2


class TestAfPacketRingInit(unittest.TestCase):
    def test_ring_config_returns_positive_values(self) -> None:
        block_size, frame_size, ring_size = get_ring_config()
        self.assertGreater(block_size, 0)
        self.assertGreater(frame_size, 0)
        self.assertGreater(ring_size, 0)
        self.assertEqual(ring_size, block_size * TP_BLOCK_NR)

    def test_ring_params_consistent(self) -> None:
        block_size, frame_size, ring_size = get_ring_config()
        self.assertEqual(block_size, TP_BLOCK_SIZE)
        self.assertEqual(frame_size, TP_FRAME_SIZE)
        self.assertEqual(ring_size, TP_BLOCK_SIZE * TP_BLOCK_NR)
        frame_nr = (block_size * TP_BLOCK_NR) // frame_size
        self.assertGreater(frame_nr, 0)

    def test_ring_init_and_close_on_linux(self) -> None:
        if sys.platform != "linux":
            self.skipTest("Linux only")
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        except OSError:
            self.skipTest("AF_PACKET not available (e.g. no root)")
        sock.setsockopt(SOL_PACKET, PACKET_VERSION, TPACKET_V3)
        block_size, frame_size, _ = get_ring_config()
        block_nr = TP_BLOCK_NR
        frame_nr = (block_size * block_nr) // frame_size
        req3 = struct.pack("IIIIIII", block_size, block_nr, frame_size, frame_nr, 0, 0, 0)
        try:
            sock.setsockopt(SOL_PACKET, PACKET_RX_RING, req3)
        except OSError as e:
            sock.close()
            self.skipTest(f"PACKET_RX_RING: {e}")
        try:
            ring = mmap_module.mmap(
                sock.fileno(), block_size * block_nr,
                mmap_module.MAP_SHARED, mmap_module.PROT_READ,
            )
            self.assertGreater(len(ring), 0)
            ring.close()
        finally:
            sock.close()
