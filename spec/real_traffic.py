#!/usr/bin/env python3
"""Checks reassembly against real connections of the Linux kernel over a bad link.

    spec/real_traffic.py WORK [seed]

In a container without network, programs send each other data over a loopback device that loses,
delays and repeats packets, while tcpdump captures it. What examples/follow makes of the capture has
to be what the programs received, byte for byte. Then the same with frames taken out of the capture,
where every missing byte has to be reported as a hole. It needs an image with tcpdump, iproute2,
ethtool and python3, named in the NET environment variable.
"""
import collections, hashlib, os, pathlib, random, socket, struct, subprocess, sys, threading, time

IMAGE = os.environ.get("NET", "centrifuge-net")
ROOT = pathlib.Path(__file__).resolve().parent.parent
PAIRS, PACKETS = 24, 40


def blob(seed, n):
    return random.Random(seed).randbytes(n)


def inside(seed):
    """Runs in the container. Prints what every program received."""
    sh = lambda c: subprocess.run(c, shell=True, check=True, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
    sh("ip link set lo up mtu 1500")
    sh("ethtool -K lo gso off tso off gro off tx off rx off || true")
    dump = subprocess.Popen(["tcpdump", "-i", "lo", "-B", "65536", "-s", "0", "-U", "-w",
                             "/w/real.pcap", "tcp or udp or ip[6:2] & 0x3fff != 0 or ip6[6] == 44"],
                            stderr=subprocess.DEVNULL)
    time.sleep(1)
    sh("tc qdisc add dev lo root netem delay 3ms 2ms loss 3% duplicate 2%")
    lines, pick = [], random.Random(seed)

    def read_all(c):
        h, n = hashlib.sha256(), 0
        while b := c.recv(65536):
            h.update(b)
            n += len(b)
        return f"{n} {h.hexdigest()}"

    def pair(i):
        six = i % 2
        a = socket.socket(socket.AF_INET6 if six else socket.AF_INET)
        a.bind(("::1" if six else "127.0.0.1", 20000 + i))
        a.listen()
        c = socket.socket(a.family)
        c.connect(a.getsockname()[:2])
        d, _ = a.accept()
        sizes = [random.Random(seed * 99 + 2 * i + k).randrange(1, 400_000) for k in (0, 1)]

        def send(s, k):
            s.sendall(blob(seed * 1000 + 2 * i + k, sizes[k]))
            s.shutdown(socket.SHUT_WR)
        ts = [threading.Thread(target=send, args=x) for x in ((c, 0), (d, 1))]
        got = {}
        ts += [threading.Thread(target=lambda s=s, k=k: got.update({k: read_all(s)}))
               for s, k in ((d, 0), (c, 1))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        lines.extend(f"tcp {20000 + i} {k} {got[k]}" for k in (0, 1))
    threads = [threading.Thread(target=pair, args=(i,)) for i in range(PAIRS)]
    [t.start() for t in threads]
    for i in range(PACKETS):
        six = i % 2
        r = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_DGRAM)
        r.bind(("::1" if six else "127.0.0.1", 30000 + i))
        r.settimeout(0.5)
        socket.socket(r.family, socket.SOCK_DGRAM).sendto(
            blob(seed * 7777 + i, pick.randrange(1_500, 30_000)), r.getsockname()[:2])
        try:
            lines.append(f"udp {30000 + i} " + hashlib.sha256(r.recv(65536)).hexdigest())
        except socket.timeout:
            lines.append(f"udp {30000 + i} lost")
    [t.join() for t in threads]
    time.sleep(1)
    dump.terminate()
    dump.wait()
    sh("chmod a+rw /w/real.pcap")
    print("\n".join(lines))


def follow(exe, path):
    """The bytes of each direction by server port, the holes, and the packets by target port."""
    out = subprocess.run([exe, path], capture_output=True, check=True, text=True).stdout
    ends, data, holes, packets = {}, collections.defaultdict(dict), collections.Counter(), {}
    notes = collections.Counter()
    for line in out.split("\n"):
        w = line.split(" ")
        if w[0] == "open":
            port, server = (int(w[3]), int(w[2])) if int(w[3]) < int(w[4]) else (
                int(w[4]), 1 - int(w[2]))
            ends[w[1]] = (port, server)
        elif w[0] in ("data", "hole"):
            port, server = ends[w[1]]
            k = 1 if int(w[2]) == server else 0
            known = data[port, k]
            assert int(w[3]) == sum(map(len, known.values())) + holes[port, k], line[:80]
            if w[0] == "data":
                known[int(w[3])] = bytes.fromhex(w[4])
            else:
                holes[port, k] += int(w[4])
        elif w[0] == "packet":
            b = bytes.fromhex(w[1])
            at = 20 if b[0] >> 4 == 4 else 40
            if (b[9] if at == 20 else b[6]) == 17:
                port, n = struct.unpack_from("!HH", b, at + 2)
                packets[port] = b[at + 8:at + n]
        elif w[0] == "note":
            notes[w[2]] += 1
        elif w[0] == "refused":
            notes[line] += 1
    assert len(ends) == PAIRS, f"{len(ends)} connections"
    return data, holes, packets, notes


def end_of(frame):
    """The direction that this frame ends, or None. Loopback frames have an Ethernet header."""
    six = frame[12:14] == b"\x86\xdd"
    at = 54 if six else 34
    if frame[20 if six else 23] != 6 or (not six and frame[20] & 0x1f | frame[21]):
        return None
    source, target = struct.unpack_from("!HH", frame, at)
    if not frame[at + 13] & 1:
        return None
    return (source, 1) if source < target else (target, 0)


def main():
    work, seed = pathlib.Path(sys.argv[1]).resolve(), int(sys.argv[2]) if len(sys.argv) > 2 else 1
    work.mkdir(parents=True, exist_ok=True)
    exe = str(work / "follow")
    subprocess.run(["nice", "-n", "19", "blood", "build", "centrifuge_follow.main", "-o", exe],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    truth = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cap-add", "NET_ADMIN", "--cpus", "2",
         "-v", f"{work}:/w", "-v", f"{__file__}:/t.py:ro", IMAGE, "python3", "/t.py", "--inside",
         str(seed)], check=True, capture_output=True, text=True).stdout.split("\n")
    data, holes, packets, notes = follow(exe, str(work / "real.pcap"))
    total = whole = 0
    for w in (x.split(" ") for x in truth if x):
        if w[0] == "tcp":
            b = b"".join(data[int(w[1]), int(w[2])].values())
            assert f"{len(b)} {hashlib.sha256(b).hexdigest()}" == f"{w[3]} {w[4]}", w
            total += len(b)
        elif w[2] != "lost":
            assert hashlib.sha256(packets[int(w[1])]).hexdigest() == w[2], w
            whole += 1
    assert not holes and not notes["conflict"] and not notes["dropped"], (holes, notes)
    print(f"as sent: {2 * PAIRS} directions, {total} bytes; {whole} packets from fragments",
          dict(notes))

    kept, lost = set(), set()
    raw, pick, out, at, gone = (work / "real.pcap").read_bytes(), random.Random(seed), [], 24, 0
    out.append(raw[:24])
    while at < len(raw):
        n = 16 + struct.unpack_from("<I", raw, at + 8)[0]
        if n > 600 and pick.random() < 0.01:
            gone += 1
            lost.add(end_of(raw[at + 16:at + n]))
        else:
            kept.add(end_of(raw[at + 16:at + n]))
            out.append(raw[at:at + n])
        at += n
    (work / "holes.pcap").write_bytes(b"".join(out))
    some, holes, _, notes = follow(exe, str(work / "holes.pcap"))
    for key, parts in some.items():
        sent = b"".join(data[key].values())
        for place, b in parts.items():
            assert sent[place:place + len(b)] == b, (key, place)
        # An end that was never captured is acknowledged like one more byte.
        extra = 1 if key in lost - kept else 0
        found = sum(map(len, parts.values())) + holes[key]
        assert found == len(sent) + extra, (key, holes[key], found, len(sent), extra)
    assert not notes["conflict"] and not notes["dropped"], notes
    print(f"without {gone} frames: the same bytes, and {sum(holes.values())} reported missing")


if sys.argv[1] == "--inside":
    inside(int(sys.argv[2]))
else:
    main()
