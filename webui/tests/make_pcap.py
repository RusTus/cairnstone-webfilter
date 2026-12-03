#!/usr/bin/env python3
"""Writes a one-packet pcap: a DNS lookup of NAME from SRC to 192.0.2.53. Usage: make_pcap.py OUT NAME SRC"""
import struct
import sys

out, name, src = sys.argv[1], sys.argv[2], sys.argv[3]


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(
    bytes([len(x)]) + x for x in name.encode().split(b".")) + b"\0\x00\x01\x00\x01"
udp = struct.pack("!HHHH", 40000, 53, 8 + len(q), 0) + q
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes(map(int, src.split("."))),
                 bytes([192, 0, 2, 53]))
ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
frame = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + udp
with open(out, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    f.write(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)) + frame)
