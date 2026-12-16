#!/usr/bin/env python3
"""Writes a pcap of UDP connections to 192.0.2.111 port 500 (an exposed VPN endpoint): FROM:BACK pairs, one connection
per address, BACK being how many packets the endpoint sends back. Usage: make_flow_pcap.py OUT 203.0.113.7:1 ..."""
import struct
import sys


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def pkt(src, dst, sp, dp, payload):
    udp = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes(map(int, src.split("."))),
                     bytes(map(int, dst.split("."))))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + udp


with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    t = 1700000000
    for i, arg in enumerate(sys.argv[2:]):
        src, back = arg.split(":")
        sp, n = 40000 + i, int(back)
        frames = [pkt(src, "192.0.2.111", sp, 500, b"q" * 40)]
        for k in range(n):   # each answer, and the next question after it
            frames.append(pkt("192.0.2.111", src, 500, sp, b"a" * 60))
            if k < n - 1:
                frames.append(pkt(src, "192.0.2.111", sp, 500, b"q" * 40))
        for k, fr in enumerate(frames):
            f.write(struct.pack("<IIII", t, k * 1000, len(fr), len(fr)) + fr)
        t += 1
