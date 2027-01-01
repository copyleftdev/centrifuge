#!/usr/bin/env python3
"""Writes captures of made-up IGMP, SCTP, DHCP, DHCPv6 and NTP messages, for compare.py.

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

    def udp(self, source, target, body):
        return self.ip(17, struct.pack("!HHHH", source, target, 8 + len(body), 0) + body)

    def word(self, most=12):
        return "".join(self.r.choices("abcdefghij0123-", k=self.r.randrange(1, most))).encode()

    def dhcp_option(self):
        r, n = self.r, self.n
        addresses = lambda: r.randbytes(4 * r.randrange(1, 4))
        routes = b"".join(bytes([k]) + r.randbytes((k + 7) // 8 + 4)
                          for k in r.choices(range(33), k=r.randrange(1, 4)))
        relay = b"".join(bytes([k, len(w)]) + w for k, w in
                         [(r.choice([1, 2, 6]), self.word()) for _ in range(r.randrange(1, 4))])
        kind, value = r.choice([
            (1, r.randbytes(4)), (2, r.randbytes(4)), (3, addresses()), (6, addresses()),
            (12, self.word()), (12, self.word() + b"\0"), (15, self.word()), (19, bytes([n(1)])),
            (26, r.randbytes(2)), (28, r.randbytes(4)), (33, r.randbytes(8 * r.randrange(1, 3))),
            (42, addresses()), (44, addresses()), (46, bytes([r.choice([1, 2, 4, 8])])),
            (50, r.randbytes(4)), (51, r.randbytes(4)), (54, r.randbytes(4)),
            (55, bytes(r.choices(range(1, 255), k=r.randrange(1, 20)))), (56, self.word()),
            (57, r.randbytes(2)), (58, r.randbytes(4)), (59, r.randbytes(4)), (60, self.word()),
            (61, b"\1" + r.randbytes(6)), (66, self.word()), (67, self.word()), (82, relay),
            (91, r.randbytes(4)), (108, r.randbytes(4)), (116, bytes([n(1)])), (121, routes),
            (161, self.word(60))])
        return bytes(n(2) == 0) + bytes([kind, len(value)]) + value

    def dhcp_options(self, room):
        out = b""
        for _ in range(self.r.randrange(10)):
            o = self.dhcp_option()
            if len(out) + len(o) < room:
                out += o
        return out

    def dhcp(self):
        r, n = self.r, self.n
        b = bytes([r.randrange(1, 3), 1, 6, n(4)]) + r.randbytes(4) + struct.pack("!HH", n(8), n(1) << 15)
        b += r.randbytes(16) + r.randbytes(6) + bytes(10)
        # Options may also be in the two fields for names.
        inside = n(2) if n(1) else 0
        server = self.dhcp_options(64) + b"\xff" if inside & 2 else self.word() if n(1) else b""
        file = self.dhcp_options(128) + b"\xff" if inside & 1 else self.word() if n(1) else b""
        b += server.ljust(64, b"\0") + file.ljust(128, b"\0") + bytes.fromhex("63825363")
        b += bytes([53, 1, r.randrange(1, 9)]) + self.dhcp_options(1000)
        b += (bytes([52, 1, inside]) if inside else b"") + b"\xff" + bytes(r.randrange(9))
        return self.udp(*r.choice([(67, 68), (68, 67), (67, 67)]), b)

    def duid(self):
        r = self.r
        return r.choice([b"\0\1\0\1" + r.randbytes(10), b"\0\2" + r.randbytes(r.randrange(5, 20)),
                         b"\0\3\0\1" + r.randbytes(6), b"\0\4" + r.randbytes(16)])

    def dhcpv6_option(self, kinds):
        r = self.r
        kind = r.choice(kinds)
        inside = lambda kinds: b"".join(self.dhcpv6_option(kinds) for _ in range(r.randrange(3)))
        status = r.choice([0, 1, 2, 3, 4, 5, 6]).to_bytes(2, "big")
        status += self.word() if r.randrange(2) else b""
        names = b"".join(b"".join(bytes([len(w)]) + w for w in (self.word(), self.word())) + b"\0"
                         for _ in range(r.randrange(1, 3)))
        value = {1: self.duid, 2: self.duid, 3: lambda: r.randbytes(12) + inside([5, 13]),
                 4: lambda: r.randbytes(4) + inside([5, 13]),
                 5: lambda: r.randbytes(24) + inside([13]),
                 6: lambda: r.randbytes(2 * r.randrange(1, 6)), 7: lambda: r.randbytes(1),
                 8: lambda: r.randbytes(2), 13: lambda: status, 14: lambda: b"",
                 23: lambda: r.randbytes(16 * r.randrange(1, 4)), 24: lambda: names,
                 25: lambda: r.randbytes(12) + inside([26, 13]),
                 26: lambda: r.randbytes(8) + bytes([r.randrange(129)]) + r.randbytes(16)
                 + inside([13])}[kind]()
        return struct.pack("!HH", kind, len(value)) + value

    def dhcpv6(self):
        r = self.r
        b = bytes([r.randrange(1, 12)]) + r.randbytes(3)
        for _ in range(r.randrange(8)):
            b += self.dhcpv6_option([1, 2, 3, 4, 6, 7, 8, 13, 14, 23, 24, 25])
        for hops in range(r.randrange(4)):
            b = bytes([r.choice([12, 13]), hops]) + r.randbytes(32) + struct.pack("!HH", 9, len(b)) + b
        return self.udp(547, 547, b)

    def ntp(self):
        r, n = self.r, self.n
        version, mode = r.choice([3, 4]), r.choice([1, 2, 3, 4, 5, 6])
        if mode == 6:
            data = pad(self.word(40))
            return self.udp(123, 123, struct.pack("!BBHHHHH", 2 << 3 | 6, n(3) << 5 | 31, n(16), 0,
                                                  n(16), n(9) * 4, len(data)) + data)
        b = bytes([n(2) << 6 | version << 3 | mode, r.randrange(17)]) + r.randbytes(14)
        b += b"".join(r.choice([bytes(8), r.randbytes(8), r.randbytes(8)]) for _ in range(4))
        if version == 4:
            for _ in range(r.randrange(4)):
                size = 4 * r.randrange(7, 20)
                b += struct.pack("!HH", r.choice([0x104, 0x204, 0x304, 0x404]), size)
                b += r.randbytes(size - 4)
        b += r.randbytes(4 + r.choice([16, 20])) if n(1) else b""
        return self.udp(123, 123, b)


def main():
    folder, seed = pathlib.Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 1
    folder.mkdir(parents=True, exist_ok=True)
    for name in ("igmp", "sctp", "dhcp", "dhcpv6", "ntp"):
        m = Maker(seed)
        frames = [getattr(m, name)() for _ in range(5000)]
        out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
        for i, f in enumerate(frames):
            out += struct.pack("<IIII", i + 1, 0, len(f), len(f)) + f
        (folder / f"{name}.pcap").write_bytes(out)


if __name__ == "__main__":
    main()
