#!/usr/bin/env python3
"""Writes captures of made-up IGMP and SCTP packets with every kind of message, for compare.py.

    spec/made_up.py FOLDER [seed]

Public captures have few of these. This shares no code with the library, and compare.py then asks
tshark about the same packets. One in ten has a wrong checksum.
"""
import pathlib, random, struct, sys

TABLE = []
for n in range(256):
    for _ in range(8):
        n = n >> 1 ^ (0x82F63B78 if n & 1 else 0)
    TABLE.append(n)


def crc32c(b):
    c = 0xFFFFFFFF
    for x in b:
        c = c >> 8 ^ TABLE[(c ^ x) & 255]
    return c ^ 0xFFFFFFFF


def checksum(b):
    b += bytes(len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def pad(b):
    return b + bytes(-len(b) % 4)


class Maker:
    def __init__(self, seed):
        self.r = random.Random(seed)

    def n(self, bits):
        return self.r.getrandbits(bits)

    def some(self, most, size):
        return self.r.randbytes(size * self.r.randrange(most + 1))

    def ip(self, protocol, body):
        h = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), self.n(16), 0, 64, protocol, 0)
        h += bytes([10, 0, 0, self.r.randrange(1, 9), 224, 0, 0, self.r.randrange(1, 9)])
        return h[:10] + struct.pack("!H", checksum(h)) + h[12:] + body

    def igmp(self):
        kind = self.r.choice([0x11, 0x11, 0x11, 0x12, 0x16, 0x17, 0x22, 0x22, 0x22])
        group = bytes([239, 1]) + self.r.randbytes(2)
        if kind == 0x22:
            records = [struct.pack("!BBH", self.r.randrange(1, 7), len(x) // 4, len(s) // 4)
                       + bytes([239, 2]) + self.r.randbytes(2) + s + x
                       for s, x in ((self.some(4, 4), self.some(self.r.choice([0, 0, 2]), 4))
                                    for _ in range(self.r.randrange(5)))]
            b = struct.pack("!BBHHH", kind, 0, 0, 0, len(records)) + b"".join(records)
        else:
            b = struct.pack("!BBH", kind, self.n(8) if kind == 0x11 else 0, 0) + group
            if kind == 0x11 and self.n(1):
                s = self.some(5, 4)
                b += struct.pack("!BBH", self.n(4), self.n(8), len(s) // 4) + s
        s = checksum(b) ^ (self.r.randrange(10) == 0)
        return self.ip(2, b[:2] + struct.pack("!H", s) + b[4:])

    def items(self, kinds):
        out = b""
        for _ in range(self.r.randrange(4)):
            kind, size = self.r.choice(kinds)
            value = self.r.randbytes(self.r.randrange(1, 20) if size is None else size)
            # The padding of the last one isn't part of the chunk.
            out = pad(out) + struct.pack("!HH", kind, 4 + len(value)) + value
        return out

    def chunk(self):
        kind = self.r.choice([0, 0, 0, 1, 2, 3, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 64, 64,
                              128, 130, 192, 193, 194, 0x3f])
        flags = self.n(4) if kind in (0, 64) else self.n(1) if kind in (6, 14) else 0
        r, n = self.r, self.n
        starts = [(5, 4), (6, 16), (7, None), (9, 4), (0x8000, 0), (0xC000, 0), (0x8002, None)]
        causes = [(1, 4), (3, 4), (4, 0), (9, 4), (12, None), (13, None)]
        if kind in (0, 64):
            v = struct.pack("!IHHI", n(32), n(16), n(16) if kind == 0 else 0, n(32))
            v += (n(32).to_bytes(4, "big") if kind else b"") + r.randbytes(r.randrange(1, 40))
        elif kind in (1, 2):
            v = struct.pack("!IIHHI", n(32) | 1, n(32), n(16) | 1, n(16) | 1, n(32))
            v += self.items(starts)
        elif kind == 3:
            gaps, twice, at = [], self.some(3, 4), 1
            for _ in range(r.randrange(4)):
                low = at + r.randrange(1, 9)
                at = low + r.randrange(9)
                gaps.append(struct.pack("!HH", low, at))
            v = struct.pack("!IIHH", n(31), n(32), len(gaps), len(twice) // 4)
            v += b"".join(gaps) + twice
        elif kind in (4, 5):
            v = struct.pack("!HH", 1, 12) + r.randbytes(8)
        elif kind in (6, 9):
            v = self.items(causes)
        elif kind in (7, 12, 13):
            v = r.randbytes(4)
        elif kind == 10:
            v = r.randbytes(r.randrange(1, 50))
        elif kind == 15:
            v = struct.pack("!HH", n(16), 1) + r.randbytes(20)
        elif kind in (128, 193):
            v = r.randbytes(4) + (struct.pack("!HH", 5, 8) + r.randbytes(4) if kind == 193 else b"")
        elif kind == 130:
            v = struct.pack("!HH", 16, 12) + r.randbytes(4) + struct.pack("!I", r.randrange(7))
        elif kind in (192, 194):
            v = r.randbytes(4) + self.some(4, 4 if kind == 192 else 8)
        else:
            v = b"" if kind in (8, 11, 14) else r.randbytes(r.randrange(20))
        return struct.pack("!BBH", kind, flags, 4 + len(v)) + v

    def sctp(self):
        b = struct.pack("!HHII", 40000 + self.n(8), 40000 + self.n(8), self.n(32), 0)
        b += b"".join(pad(self.chunk()) for _ in range(self.r.randrange(1, 5)))
        s = crc32c(b) ^ (self.r.randrange(10) == 0)
        return self.ip(132, b[:8] + struct.pack("<I", s) + b[12:])


def main():
    folder, seed = pathlib.Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 1
    folder.mkdir(parents=True, exist_ok=True)
    for name in ("igmp", "sctp"):
        m = Maker(seed)
        frames = [getattr(m, name)() for _ in range(5000)]
        out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
        for i, f in enumerate(frames):
            out += struct.pack("<IIII", i + 1, 0, len(f), len(f)) + f
        (folder / f"{name}.pcap").write_bytes(out)


if __name__ == "__main__":
    main()
