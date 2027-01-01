#!/usr/bin/env python3
"""Checks HTTP/2 with made-up connections that do what real programs rarely do.

    spec/made_up_http2.py WORK [seed]

They have padding, priorities, pushes, blocks cut anywhere, tables that change, secret
fields, and every way to write a field. The writer here shares only the Huffman code with the library,
which comes from the RFC. What examples/talk says has to be what tshark says.
"""
import pathlib, random, re, struct, subprocess, sys

from made_up import checksum
from real_talk import ROOT, ask_tshark, read

CONNECTIONS, PORT = 200, 82


def numbers(name):
    text = (ROOT / "src/hpack_tables.blood").read_text()
    body = re.search(rf"^const {name}: .*?\[\n(.*?)^\]", text, re.M | re.S)[1]
    return [int(x) for x in re.findall(r"-?\d+", body)]


def huffman():
    symbols, limits, bases = map(numbers, ("HUFFMAN_SYMBOLS", "HUFFMAN_LIMITS", "HUFFMAN_BASES"))
    codes = {}
    for place, symbol in enumerate(symbols):
        size = next(n for n in range(5, 31)
                    if place >= bases[n] and place - bases[n] << 32 - n < limits[n])
        codes[symbol] = f"{place - bases[size]:0{size}b}"
    return codes


HUFFMAN = huffman()
FIXED = [(b":method", b"GET"), (b":path", b"/")]


def number(first, bits, n):
    most = (1 << bits) - 1
    if n < most:
        return bytes([first | n])
    out, n = [first | most], n - most
    while n >= 128:
        out.append(n % 128 + 128)
        n //= 128
    return bytes(out + [n])


class Side:
    """One direction, with the table of its encoder."""

    def __init__(self, r, allowed):
        self.r, self.allowed, self.most = r, allowed, 4096
        self.table, self.out = [], []

    def string(self, s):
        if self.r.random() < 0.5:
            return number(0, 7, len(s)) + s
        bits = "".join(HUFFMAN[c] for c in s)
        bits += "1" * (-len(bits) % 8)
        b = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
        return number(128, 7, len(b)) + b

    def fit(self):
        while sum(len(n) + len(v) + 32 for n, v in self.table) > self.most:
            self.table.pop()

    def field(self, name, value):
        ways = [i for i, x in enumerate(self.table) if x == (name, value)]
        if ways and self.r.random() < 0.8:
            return number(128, 7, 62 + self.r.choice(ways))
        first, bits = self.r.choice([(0, 4), (16, 4), (64, 6), (64, 6)])
        names = [i for i, x in enumerate(self.table) if x[0] == name]
        b = number(first, bits, 62 + self.r.choice(names)) if names and self.r.random() < 0.7 \
            else bytes([first]) + self.string(name)
        b += self.string(value)
        if first == 64:
            self.table.insert(0, (name, value))
            self.fit()
        return b

    def block(self, special):
        r, b = self.r, b""
        if r.random() < 0.2:
            self.most = r.choice([0, 100, 4096, self.allowed, r.randrange(self.allowed + 1)])
            self.fit()
            b = number(32, 5, self.most)
        # tshark writes a backslash as two, and the other one separates the values here.
        letters = [c for c in range(33, 127) if chr(c) not in "\\@"]
        for name, value in special:
            b += self.field(name, value)
        for _ in range(r.randrange(12)):
            value = bytes(r.choices(letters, k=r.choice([0, 5, 20, 20, 300])))
            b += self.field(b"x-%d" % r.randrange(20), r.choice([value, b"same", b"other"]))
        return b

    def frame(self, kind, flags, stream, data):
        self.out.append(struct.pack("!I", len(data))[1:] + bytes([kind, flags])
                        + struct.pack("!I", stream) + data)

    def pad(self, flags, data, room=True):
        if self.r.random() < 0.6 or not room:
            return flags, data
        n = self.r.choice([0, 1, 30, 255])
        return flags | 8, bytes([n]) + data + bytes(n)

    def head(self, stream, special, end, promised=None):
        r, b = self.r, self.block(special)
        cuts = sorted(r.randrange(len(b) + 1) for _ in range(r.choice([0, 0, 1, 3])))
        parts = [b[i:j] for i, j in zip([0] + cuts, cuts + [len(b)])]
        flags, data = (1 if end else 0) | (0 if len(parts) > 1 else 4), parts[0]
        if promised:
            flags, data = flags & 4, struct.pack("!I", promised) + data
        elif r.random() < 0.3:
            flags, data = flags | 32, struct.pack("!IB", r.randrange(3), r.randrange(256)) + data
        self.frame(5 if promised else 1, *self.order(flags, data, stream))
        for i, part in enumerate(parts[1:], 2):
            self.frame(9, 4 if i == len(parts) else 0, stream, part)

    def order(self, flags, data, stream):
        flags, data = self.pad(flags, data)
        return flags, stream, data

    def body(self, stream):
        r = self.r
        pieces = r.randrange(1, 4)
        for i in range(pieces):
            data = r.randbytes(r.choice([0, 1, 500, 5000]))
            self.frame(0, *self.order(i == pieces - 1, data, stream))

    def noise(self):
        r = self.r
        kind = r.choice([2, 3, 6, 7, 8, 8])
        stream = 2 * r.randrange(1, 50) + 1
        if kind == 2:
            self.frame(2, 0, stream, struct.pack("!IB", r.randrange(9), r.randrange(256)))
        elif kind == 3:
            self.frame(3, 0, stream, struct.pack("!I", r.randrange(14)))
        elif kind == 6:
            self.frame(6, r.randrange(2), 0, r.randbytes(8))
        elif kind == 7:
            self.frame(7, 0, 0, struct.pack("!II", stream, r.randrange(14)) + b"text")
        else:
            self.frame(8, 0, r.choice([0, stream]), struct.pack("!I", r.randrange(1, 2**31)))


def connection(r):
    """Turns of bytes, first of the client."""
    allowed = [r.choice([4096, 8192, 65536]) for _ in range(2)]
    client, server = Side(r, allowed[1]), Side(r, allowed[0])
    turns = []

    def turn(side):
        turns.append((side is server, b"".join(side.out)))
        side.out = []

    client.out.append(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    for side, size in ((client, allowed[0]), (server, allowed[1])):
        side.frame(4, 0, 0, struct.pack("!HIHI", 1, size, 4, r.randrange(2**31)))
        turn(side)
    # Before this, tshark doesn't let them use a larger table.
    for side in (client, server):
        side.frame(4, 1, 0, b"")
        turn(side)
    for n in range(r.randrange(1, 12)):
        stream, end = 2 * n + 1, r.random() < 0.5
        path = b"/%d" % r.randrange(5)
        client.head(stream, [(b":method", b"GET"), (b":scheme", b"http"), (b":path", path)], end)
        if not end:
            client.body(stream)
        client.noise()
        turn(client)
        if r.random() < 0.3:
            server.head(stream, [(b":method", b"GET"), (b":scheme", b"http"), (b":path", path),
                                 (b":authority", b"a")], False, promised=2 * n + 2)
        server.head(stream, [(b":status", r.choice([b"200", b"404"]))], False)
        server.body(stream)
        server.noise()
        turn(server)
    return turns


def capture(r):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)]

    def packet(back, port, seq, ack, flags, data=b""):
        ends = [(bytes([10, 0, 0, 1]), port), (bytes([10, 0, 0, 2]), PORT)]
        (source, a), (target, b) = ends[::-1] if back else ends
        t = struct.pack("!HHIIBBHHH", a, b, seq, ack, 80, flags, 65535, 0, 0)
        pseudo = source + target + struct.pack("!HH", 6, len(t) + len(data))
        t = t[:16] + struct.pack("!H", checksum(pseudo + t + data)) + t[18:]
        h = struct.pack("!BBHHHBBH", 69, 0, 40 + len(data), 0, 0, 64, 6, 0) + source + target
        h = h[:10] + struct.pack("!H", checksum(h)) + h[12:]
        b = h + t + data
        out.append(struct.pack("<IIII", 0, 0, len(b), len(b)) + b)

    for port in range(10_000, 10_000 + CONNECTIONS):
        seq = [1000, 5000]
        packet(0, port, seq[0], 0, 2)
        packet(1, port, seq[1], seq[0] + 1, 18)
        seq = [1001, 5001]
        packet(0, port, *seq, 16)
        for back, data in connection(r):
            at = 0
            while at < len(data):
                part = data[at:at + r.choice([1, 40, 700, 1400, 1400])]
                packet(back, port, seq[back], seq[1 - back], 24, part)
                seq[back] += len(part)
                at += len(part)
        packet(0, port, *seq, 17)
        packet(1, port, seq[1], seq[0] + 1, 17)
    return b"".join(out)


def main():
    work, seed = pathlib.Path(sys.argv[1]).resolve(), int(sys.argv[2]) if len(sys.argv) > 2 else 1
    work.mkdir(parents=True, exist_ok=True)
    (work / "http2.pcap").write_bytes(capture(random.Random(seed)))
    exe = str(work / "talk")
    subprocess.run(["nice", "-n", "19", "blood", "build", "centrifuge_talk.main", "-o", exe],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    out = subprocess.run([exe, str(work / "http2.pcap")], check=True, capture_output=True,
                         text=True)
    lines = [x.split("\t") for x in out.stdout.split("\n") if x and not x.startswith("file\t")]
    names = sorted({x[0] for x in lines if "." in x[0]})
    mine, theirs = read(lines), read(ask_tshark(work, "http2", names))
    values = wrong = 0
    for key in sorted(k for k in set(mine) | set(theirs) if "." in k[2]):
        a, b = ([x for x in y.get(key, []) if x] for y in (mine, theirs))
        values += len(b)
        if a != b:
            wrong += 1
            at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            if wrong <= 12:
                print(key, len(a), len(b), "at", at, str(a[at:at + 3])[:150],
                      str(b[at:at + 3])[:150])
    strange = [x for x in lines if x[0] in ("fault", "hole", "malformed")]
    print(f"{values} equal values of {len(names)} fields in {CONNECTIONS} connections, "
          f"{wrong} lists that differ", strange[:3])
    sys.exit(1 if wrong or strange else 0)


if __name__ == "__main__":
    main()
