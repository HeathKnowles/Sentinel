"""
Zero-copy AF_PACKET capture backend (TPACKET_V3, PACKET_RX_RING, mmap).
Linux only. Fails loudly if AF_PACKET not supported; no fallback.
"""
from __future__ import annotations

import logging
import mmap
import os
import select
import socket
import struct
import sys
import threading
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from l1.feature_extractor import FlowAggregator

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

logger = logging.getLogger(__name__)

CAPTURE_BACKEND = "af_packet_v3"

# Linux AF_PACKET TPACKET_V3
SOL_PACKET = 263
PACKET_RX_RING = 5
PACKET_VERSION = 10
TPACKET_V3 = 2
TP_STATUS_USER = 1
TP_STATUS_KERNEL = 0
ETH_P_ALL = 3

# tpacket_req3
TP_BLOCK_SIZE = 1 << 22   # 4 MiB per block
TP_FRAME_SIZE = 1 << 12   # 4096 bytes per frame
TP_BLOCK_NR = 64
TP_FRAME_NR = (TP_BLOCK_SIZE * TP_BLOCK_NR) // TP_FRAME_SIZE

# tpacket_block_desc: version(4), offset_to_priv(4), hdr: block_status(4), num_pkts(4),
# offset_to_first_pkt(4), blk_len(4), seq_num(8), ts_first_pkt(8), ts_last_pkt(8)
BLOCK_DESC_SIZE = 4 + 4 + 4 + 4 + 4 + 4 + 8 + 8 + 8  # 48
# tpacket3_hdr: next_offset(4), sec(4), nsec(4), snaplen(4), len(4), status(4), mac(2), net(2), hv1(8), pad(8)
TP3_HDR_SIZE = 4 + 4 + 4 + 4 + 4 + 4 + 2 + 2 + 8 + 8  # 44, kernel aligns to 16 -> 48


def _feed_packet(ts: float, raw: memoryview, aggregator: "FlowAggregator") -> None:
    from l1.feature_extractor import parse_packet_from_raw
    rec = parse_packet_from_raw(ts, raw)
    if rec is not None:
        aggregator.add_packet(rec)


def _ring_init_fail(msg: str) -> None:
    logger.critical("AF_PACKET ring init failed: %s", msg)
    print(f"L1 FATAL: {msg}", file=sys.stderr)
    sys.exit(1)


def run_live_capture_af_packet(
    interface: str,
    aggregator: "FlowAggregator",
    stop_event: Optional[threading.Event] = None,
    block_size: int = TP_BLOCK_SIZE,
    frame_size: int = TP_FRAME_SIZE,
    block_nr: int = TP_BLOCK_NR,
) -> None:
    """
    Bind to interface, set up TPACKET_V3 RX ring, mmap, poll, feed aggregator.
    No recv() loop. Fails at startup if not Linux or ring init fails.
    """
    if sys.platform != "linux":
        _ring_init_fail("AF_PACKET requires Linux; no fallback.")
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    except OSError as e:
        _ring_init_fail(f"AF_PACKET socket: {e}")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((interface, 0))
    except OSError as e:
        sock.close()
        _ring_init_fail(f"Bind {interface}: {e}")
    # TPACKET_V3
    try:
        sock.setsockopt(SOL_PACKET, PACKET_VERSION, TPACKET_V3)
    except OSError as e:
        sock.close()
        _ring_init_fail(f"PACKET_VERSION TPACKET_V3: {e}")
    frame_nr = (block_size * block_nr) // frame_size
    req3 = struct.pack("IIIIIII", block_size, block_nr, frame_size, frame_nr, 0, 0, 0)
    try:
        sock.setsockopt(SOL_PACKET, PACKET_RX_RING, req3)
    except OSError as e:
        sock.close()
        _ring_init_fail(f"PACKET_RX_RING: {e}")
    try:
        ring = mmap.mmap(sock.fileno(), block_size * block_nr, mmap.MAP_SHARED, mmap.PROT_READ)
    except OSError as e:
        sock.close()
        _ring_init_fail(f"mmap ring: {e}")
    if len(ring) == 0:
        ring.close()
        sock.close()
        _ring_init_fail("mmap returned zero length")
    ring_size = block_size * block_nr
    logger.info(
        "capture_backend = %s block_size = %s frame_size = %s ring_size = %s",
        CAPTURE_BACKEND, block_size, frame_size, ring_size,
    )
    try:
        _capture_loop(ring, block_size, block_nr, aggregator, sock, stop_event)
    finally:
        ring.close()
        sock.close()


def _capture_loop(
    ring: mmap.mmap,
    block_size: int,
    block_nr: int,
    aggregator: "FlowAggregator",
    sock: socket.socket,
    stop_event: Optional[threading.Event],
) -> None:
    poller = select.poll()
    poller.register(sock.fileno(), select.POLLIN)
    while True:
        if stop_event and stop_event.is_set():
            break
        ready = poller.poll(timeout=500)
        if not ready:
            continue
        for fd, _ in ready:
            if fd != sock.fileno():
                continue
            for blk_idx in range(block_nr):
                blk_start = blk_idx * block_size
                # tpacket_block_desc: version(4), offset_to_priv(4), then tpacket_hdr_v1
                status = struct.unpack_from("I", ring, blk_start + 8)[0]
                if status != TP_STATUS_USER:
                    continue
                num_pkts = struct.unpack_from("I", ring, blk_start + 12)[0]
                off_first = struct.unpack_from("I", ring, blk_start + 16)[0]
                pos = blk_start + off_first
                for _ in range(num_pkts):
                    if pos < blk_start or pos + TP3_HDR_SIZE > blk_start + block_size:
                        break
                    next_off = struct.unpack_from("I", ring, pos)[0]
                    tp_sec = struct.unpack_from("I", ring, pos + 4)[0]
                    tp_nsec = struct.unpack_from("I", ring, pos + 8)[0]
                    tp_snaplen = struct.unpack_from("I", ring, pos + 12)[0]
                    tp_mac = struct.unpack_from("H", ring, pos + 24)[0]
                    ts = float(tp_sec) + float(tp_nsec) * 1e-9
                    payload_start = pos + tp_mac
                    payload_end = min(payload_start + tp_snaplen, blk_start + block_size)
                    if payload_end > payload_start:
                        raw = memoryview(ring)[payload_start:payload_end]
                        _feed_packet(ts, raw, aggregator)
                    if next_off == 0:
                        break
                    pos += next_off
                struct.pack_into("I", ring, blk_start + 8, TP_STATUS_KERNEL)


def get_ring_config() -> tuple[int, int, int]:
    """Return (block_size, frame_size, ring_size) for tests/logging."""
    ring_size = TP_BLOCK_SIZE * TP_BLOCK_NR
    return TP_BLOCK_SIZE, TP_FRAME_SIZE, ring_size
