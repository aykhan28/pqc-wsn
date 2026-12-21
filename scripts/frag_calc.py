#!/usr/bin/env python3
"""Exact IEEE 802.15.4 frame counts for PQC handshake messages.

Computes, for every handshake message defined in docs/ARCHITECTURE.md, the number
of IEEE 802.15.4 frames needed under two transports:

  * 6LoWPAN: one UDP datagram per message, fragmented per RFC 4944
    (FRAG1 = 4 B header, FRAGN = 5 B header, offsets in 8-octet units,
    datagram_size field of 11 bits -> datagrams above 2047 B must be split
    into several UDP datagrams by the application);
  * PQ-Frag: application-layer chunking so that every chunk travels in exactly
    one unfragmented 802.15.4 frame (6 B PQ-Frag header per chunk).

All header assumptions are explicit constants below. Output is Markdown.

Usage:
    python scripts/frag_calc.py [--addr long|short] [--llsec none|ccm8]
"""

from __future__ import annotations

import argparse
import math
from dataclasses import dataclass

PHY_PSDU_MAX = 127            # aMaxPhyPacketSize (octets)
FCS = 2                       # 16-bit CRC
MAC_BASE = 2 + 1 + 2          # frame control + sequence number + destination PAN ID
ADDR = {"long": 8, "short": 2}  # per address, PAN ID compression on
LLSEC = {"none": 0, "ccm8": 6 + 8}  # aux security header (sec ctrl, frame ctr, key idx) + 8 B MIC

FRAG1_HDR = 4
FRAGN_HDR = 5
DGRAM_SIZE_MAX = 2047         # 11-bit datagram_size field (RFC 4944)
PQFRAG_HDR = 6

# (compressed, uncompressed) IPv6 + extension + UDP header bytes.
HEADERS = {
    # IPHC 2 B, link-local addresses elided, UDP NHC 1 B + 4-bit ports 1 B + checksum 2 B.
    "1-hop": (2 + 4, 40 + 8),
    # IPHC 2 + CID 1 + inline 64-bit src/dst IIDs 16 + RPL RPI hop-by-hop (NHC) 8 + UDP 4.
    "multi-hop": (2 + 1 + 16 + 8 + 4, 40 + 8 + 8),
}

# FIPS 203 / FIPS 204 object sizes (bytes).
MLKEM = {512: (800, 768), 768: (1184, 1088), 1024: (1568, 1568)}  # (pk, ct)
MLDSA44_SIG = 2420

HS_HDR = 6       # ver|type, suite, session_id(2), policy_epoch(2)
NODE_ID = 2
OFFER = 1
NONCE = 16
TAG = 16         # HMAC-SHA-256 truncated to 128 bits


@dataclass(frozen=True)
class Message:
    protocol: str
    level: int
    name: str
    size: int


def messages(static_level: int = 512) -> list[Message]:
    """Handshake message sizes for KEM-Auth and the ML-KEM + ML-DSA-44 baseline."""
    out: list[Message] = []
    ct_s = MLKEM[static_level][1]
    for lvl, (pk, ct) in MLKEM.items():
        out += [
            Message("KEM-Auth", lvl, "M1 KA_INIT", HS_HDR + NODE_ID + OFFER + NONCE + pk + ct_s),
            Message("KEM-Auth", lvl, "M2 KA_RESP", HS_HDR + NONCE + ct + ct_s + TAG),
            Message("KEM-Auth", lvl, "M3 KA_FIN", HS_HDR + TAG),
            Message("KEM+ML-DSA", lvl, "M1 SIG_INIT", HS_HDR + NODE_ID + OFFER + NONCE + pk),
            Message("KEM+ML-DSA", lvl, "M2 SIG_RESP", HS_HDR + NONCE + ct + MLDSA44_SIG + TAG),
            Message("KEM+ML-DSA", lvl, "M3 SIG_FIN", HS_HDR + MLDSA44_SIG + TAG),
        ]
    return out


def link_payload(addr: str, llsec: str) -> int:
    """Octets available to 6LoWPAN inside one 802.15.4 frame."""
    return PHY_PSDU_MAX - FCS - MAC_BASE - 2 * ADDR[addr] - LLSEC[llsec]


def frames_6lowpan_dgram(payload: int, avail: int, hc: int, hu: int) -> int:
    """Frames for one UDP datagram carrying `payload` bytes (RFC 4944)."""
    if hc + payload <= avail:
        return 1
    # Mirrors Contiki-NG os/net/ipv6/sicslowpan.c (uncompressed headers are a
    # multiple of 8, so only the IPv6 payload share is aligned):
    # FRAG1 carries the compressed headers + an 8-aligned payload share,
    # middle FRAGNs carry 8-aligned shares, the last FRAGN need not be aligned.
    del hu
    frag1 = (avail - hc - FRAG1_HDR) & ~7
    fragn = (avail - FRAGN_HDR) & ~7
    last = avail - FRAGN_HDR
    middle = max(payload - frag1 - last, 0)
    return 2 + (1 + (middle - 1) // fragn if middle > 0 else 0)


def frames_6lowpan(payload: int, avail: int, hc: int, hu: int) -> tuple[int, int]:
    """(frames, datagrams); messages above the 11-bit limit are split evenly."""
    max_udp = DGRAM_SIZE_MAX - hu
    n_dgram = math.ceil(payload / max_udp)
    base, extra = divmod(payload, n_dgram)
    sizes = [base + (1 if i < extra else 0) for i in range(n_dgram)]
    return sum(frames_6lowpan_dgram(s, avail, hc, hu) for s in sizes), n_dgram


def frames_pqfrag(payload: int, avail: int, hc: int) -> tuple[int, int]:
    """(frames, chunk payload size) for PQ-Frag single-frame chunks."""
    chunk = avail - hc - PQFRAG_HDR
    return math.ceil(payload / chunk), chunk


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--addr", choices=ADDR, default="long")
    ap.add_argument("--llsec", choices=LLSEC, default="none")
    ap.add_argument("--static-level", type=int, choices=MLKEM, default=512)
    a = ap.parse_args()

    avail = link_payload(a.addr, a.llsec)
    print(f"Assumptions: {a.addr} MAC addresses, link-layer security {a.llsec}, "
          f"static KEM ML-KEM-{a.static_level}; 6LoWPAN payload per frame = {avail} B")
    for scope, (hc, hu) in HEADERS.items():
        _, chunk = frames_pqfrag(1, avail, hc)
        print(f"\n### {scope} (compressed headers {hc} B, uncompressed {hu} B, "
              f"PQ-Frag chunk {chunk} B)\n")
        print("| Protocol | ML-KEM | Message | Bytes | 6LoWPAN frames (datagrams) | PQ-Frag frames |")
        print("|---|---|---|---:|---:|---:|")
        totals: dict[tuple[str, int], list[int]] = {}
        for m in messages(a.static_level):
            f6, nd = frames_6lowpan(m.size, avail, hc, hu)
            fp, _ = frames_pqfrag(m.size, avail, hc)
            t = totals.setdefault((m.protocol, m.level), [0, 0, 0])
            t[0] += m.size; t[1] += f6; t[2] += fp
            print(f"| {m.protocol} | {m.level} | {m.name} | {m.size} | {f6} ({nd}) | {fp} |")
        print("\n| Protocol | ML-KEM | Total bytes | Total 6LoWPAN frames | Total PQ-Frag frames |")
        print("|---|---|---:|---:|---:|")
        for (proto, lvl), (b, f6, fp) in totals.items():
            print(f"| {proto} | {lvl} | {b} | {f6} | {fp} |")


if __name__ == "__main__":
    main()
