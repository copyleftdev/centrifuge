#!/usr/bin/env python3
"""Compares examples/talk with tshark on QUIC connections that are made up here.

    spec/made_up_quic.py WORK [seed]

Real programs rarely do what these do: version 2, a change of version, hellos cut anywhere and sent
in any order or twice, long lists of acknowledged packets, counts of marks, and the end of a
connection with a reason. This shares no code with the library. It needs the Python package
"cryptography".
"""
import pathlib, random, struct, subprocess, sys

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import real_quic

V1, V2 = 1, 0x6B3343CF
SALT = {V1: "38762cf7f55934b34d179ae6a4c80cadccbb7f0a",
        V2: "0dede3def700a6db819381be6e269dcbf9bd2ed9"}
RETRY = {V1: ("be0c690b9f66575a1d766b54e368c84e", "461599d35d632bf2239825bb"),
         V2: ("8fb4b01b56ac48e260fbcbcead7ccc92", "d86969bc2d7c6d9990efb04a")}


def mac(key, data):
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def expand(secret, label, size):
    label = b"tls13 " + label
    # One block of 32 bytes is enough for all of them.
    return mac(secret, struct.pack("!HB", size, len(label)) + label + b"\0\1")[:size]


def keys(version, name, server):
    first = mac(bytes.fromhex(SALT[version]), name)
    secret = expand(first, b"server in" if server else b"client in", 32)
    q = b"quicv2 " if version == V2 else b"quic "
    return [expand(secret, q + label, n) for label, n in ((b"key", 16), (b"iv", 12), (b"hp", 16))]


def varint(n, r=None):
    size = next(i for i in range(4) if n < 1 << (8 << i) - 2)
    # Most numbers may be longer than they have to.
    if r and r.randrange(5) == 0:
        size = r.randrange(size, 4)
    return (n | size << (8 << size) - 2).to_bytes(1 << size, "big")


def first_packet(r, version, name, server, target, source, token, number, frames):
    width = r.randrange(1, 5) if number < 100 else 4
    first = (0xD0 if version == V2 else 0xC0) | width - 1
    frames += bytes(max(0, 20 - len(frames)))
    h = bytes([first]) + struct.pack("!I", version) + bytes([len(target)]) + target
    h += bytes([len(source)]) + source
    h += b"" if token is None else varint(len(token), r) + token
    h += varint(width + len(frames) + 16, r)
    at = len(h)
    h += number.to_bytes(width, "big")
    key, nonce, hide = keys(version, name, server)
    nonce = (int.from_bytes(nonce, "big") ^ number).to_bytes(12, "big")
    b = bytearray(h + AESGCM(key).encrypt(nonce, frames, h))
    mask = Cipher(algorithms.AES(hide), modes.ECB()).encryptor().update(bytes(b[at + 4:at + 20]))
    b[0] ^= mask[0] & 15
    for i in range(width):
        b[at + i] ^= mask[1 + i]
    return bytes(b)


def retry(version, before, target, source, token):
    b = bytes([0xC0 if version == V2 else 0xF0]) + struct.pack("!I", version)
    b += bytes([len(target)]) + target + bytes([len(source)]) + source + token
    key, nonce = (bytes.fromhex(x) for x in RETRY[version])
    return b + AESGCM(key).encrypt(nonce, b"", bytes([len(before)]) + before + b)


def extension(kind, data):
    return struct.pack("!HH", kind, len(data)) + data


def hello(r, source, i):
    name = f"{'x' * r.randrange(60)}{i}.test".encode()
    numbers = [1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 32]
    limits = [(k, varint(r.getrandbits(r.choice([5, 13, 29]))))
              for k in r.sample(numbers, r.randrange(12))]
    p = [varint(k) + varint(len(v)) + v for k, v in limits
         + [(15, source), (12, b""), (17, struct.pack("!III", V1, V2, V1))]]
    r.shuffle(p)
    x = extension(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    x += extension(16, b"\0\3\2h3") + extension(43, b"\2\3\4") + extension(57, b"".join(p))
    if r.randrange(2):
        x += extension(51, struct.pack("!HHH", 1204, 4588, 1200) + r.randbytes(1200))
    b = b"\3\3" + r.randbytes(32) + b"\0" + b"\0\2\x13\1" + b"\1\0" + struct.pack("!H", len(x)) + x
    return b"\1" + len(b).to_bytes(3, "big") + b


def answer(r):
    x = extension(43, b"\3\4") + extension(51, struct.pack("!HH", 29, 32) + r.randbytes(32))
    b = b"\3\3" + r.randbytes(32) + b"\0\x13\1\0" + struct.pack("!H", len(x)) + x
    return b"\2" + len(b).to_bytes(3, "big") + b


def ack(r):
    top = r.randrange(1 << 20, 1 << 29)
    left, first = top, r.randrange(50)
    left -= first
    ranges = b""
    count = r.randrange(12)
    for _ in range(count):
        gap, size = r.randrange(300), r.randrange(300)
        ranges += varint(gap, r) + varint(size, r)
    b = varint(top, r) + varint(r.randrange(9000), r) + varint(count, r) + varint(first, r) + ranges
    if r.randrange(2):
        return b"\3" + b + b"".join(varint(r.randrange(20000), r) for _ in range(3))
    return b"\2" + b


def extra(r):
    return r.choice([b"", b"", b"\1", bytes(r.randrange(1, 9)), ack(r)])


def pieces(r, message):
    cuts = sorted(r.sample(range(1, len(message)), r.randrange(min(8, len(message) - 1))))
    out = [(a, message[a:b]) for a, b in zip([0] + cuts, cuts + [len(message)])]
    if r.randrange(2):
        r.shuffle(out)
    return [b"\6" + varint(a, r) + varint(len(d), r) + d for a, d in out]


def connection(r, i):
    """Who sends each datagram, and what."""
    version = r.choice([V1, V2])
    # tshark finds connections by these names, so they have to be different.
    name, source = r.randbytes(r.randrange(8, 21)), r.randbytes(r.randrange(6, 21))
    server, token, number = r.randbytes(r.randrange(6, 21)), b"", 0
    said, out = hello(r, source, i), []
    target = name
    if r.randrange(4) == 0:
        # One packet, so that there is only one retry.
        b = first_packet(r, version, name, False, name, source, b"", 0, pieces(r, said)[0])
        out.append((0, b))
        new, token, number = r.randbytes(r.randrange(6, 21)), r.randbytes(r.randrange(1, 90)), 1
        out.append((1, retry(version, name, source, new, token)))
        name = target = new
    parts = pieces(r, said)
    while parts:
        n = r.randrange(1, 5)
        frames = b"".join(p + extra(r) for p in parts[:n])
        del parts[:n]
        b = first_packet(r, version, name, False, target, source, token, number, frames)
        number += r.choice([1, 1, 1, 30])
        out.append((0, b))
    chosen = version if r.randrange(4) else V1 + V2 - version
    frames = ack(r) + b"".join(p + extra(r) for p in pieces(r, answer(r)))
    b = first_packet(r, chosen, name, True, source, server, b"", 0, frames)
    kind = 0xF0 if chosen == V2 else 0xE0
    data = r.randbytes(r.randrange(20, 60))
    b += bytes([kind]) + struct.pack("!I", chosen) + bytes([len(source)]) + source
    b += bytes([len(server)]) + server + varint(len(data), r) + data
    out.append((1, b))
    reason = b"bye" * r.randrange(4)
    frames = ack(r) if r.randrange(2) else (
        b"\x1c" + varint(r.choice([0, 7, 0x128]), r) + varint(r.choice([0, 6]), r)
        + varint(len(reason)) + reason)
    out.append((0, first_packet(r, chosen, name, False, server, source, token, number, frames)))
    return out


def main():
    work, seed = pathlib.Path(sys.argv[1]).resolve(), int(sys.argv[2]) if len(sys.argv) > 2 else 1
    work.mkdir(parents=True, exist_ok=True)
    r, count = random.Random(seed), 2000
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
    talks = [(i, connection(r, i)) for i in range(count)]
    frame = 0
    for i, talk in talks:
        for side, b in talk:
            ports = (20_000 + i, 443) if side == 0 else (443, 20_000 + i)
            h = struct.pack("!BBHHHBBH4B4B", 0x45, 0, 28 + len(b), 1, 0, 64, 17, 0,
                            10, 0, 0, 1 + side, 10, 0, 0, 2 - side)
            f = h + struct.pack("!HHHH", *ports, 8 + len(b), 0) + b
            out += struct.pack("<IIII", frame, 0, len(f), len(f)) + f
            frame += 1
    path = work / "quic.pcap"
    path.write_bytes(out)
    exe = str(work / "talk")
    subprocess.run(["nice", "-n", "19", "blood", "build", "centrifuge_talk.main", "-o", exe],
                   cwd=real_quic.ROOT, check=True, stdout=subprocess.DEVNULL)
    sys.exit(1 if real_quic.compare(exe, path, count) else 0)


main()
