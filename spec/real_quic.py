#!/usr/bin/env python3
"""Checks QUIC against real programs, over a good link and over a bad one.

    spec/real_quic.py WORK
    spec/real_quic.py WORK CAPTURE...

In a container without network, curl and OpenSSL talk HTTP/3 to nginx over a loopback device, while
tcpdump captures it. What examples/talk says has to be what tshark says, which opens the first
packets on its own. Every hello of a client has to come out, with the name that it asked for. Over
the bad link, which loses, delays and repeats packets, the same. With captures, those are compared.
It needs the same image as real_talk.py.
"""
import collections, os, pathlib, shutil, subprocess, sys, threading, time

IMAGE = os.environ.get("WEB", "centrifuge-web")
TSHARK = os.environ.get("TSHARK", "centrifuge-tshark")
ROOT = pathlib.Path(__file__).resolve().parent.parent
JOBS = 24
NGINX = """
worker_processes 1; error_log /dev/null; pid /tmp/nginx.pid; events { worker_connections 512; }
http {
  access_log off; root /tmp/www; ssl_certificate /tmp/one.pem; ssl_certificate_key /tmp/key.pem;
  client_body_temp_path /tmp/b; proxy_temp_path /tmp/p; fastcgi_temp_path /tmp/f;
  uwsgi_temp_path /tmp/u; scgi_temp_path /tmp/s;
  server { listen 443 quic reuseport; }
  server { listen 4433 quic reuseport; quic_retry on; }
  server { listen 4434 quic reuseport; ssl_ecdh_curve secp384r1; }
}
"""


def inside():
    """Runs in the container."""
    sh = lambda c: subprocess.run(c, shell=True, check=True, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
    pathlib.Path("/tmp/www").mkdir()
    pathlib.Path("/tmp/www/0").write_bytes(b"x" * 30_000)
    pathlib.Path("/tmp/nginx.conf").write_text(NGINX)
    sh("cd /tmp; openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out one.pem -days 9 "
       "-subj /CN=small.test; chmod 755 /tmp/www; nginx -c /tmp/nginx.conf")
    sh("ip link set lo up mtu 1500; ethtool -K lo gso off tso off gro off tx off rx off || true")
    record("good")
    sh("tc qdisc add dev lo root netem delay 2ms 1ms loss 4% duplicate 3%")
    record("bad")
    sh("chmod a+rw /w/*.pcap")


def record(name):
    dump = subprocess.Popen(["tcpdump", "-i", "lo", "-B", "65536", "-s", "0", "-U", "-w",
                             f"/w/{name}.pcap", "udp"], stderr=subprocess.DEVNULL)
    time.sleep(1)
    jobs = []
    for i in range(JOBS):
        port = [443, 4433, 4434][i % 3]
        host = f"{'long-' * (i % 4 * 11)}n{i}.test".replace("-long-long-long-long-", "-l.l.l.l-")
        # The default has a key that fills a packet by itself. These others are small.
        curves = "X25519:P-384" if i % 4 == 1 else ""
        if i % 4 == 3:
            jobs.append(f"(sleep 0.3; echo) | openssl s_client -quic -alpn h3 -connect "
                        f"127.0.0.1:{port} -servername {host}")
        else:
            jobs.append(f"curl -sk -o /dev/null --http3-only --max-time 8 "
                        f"{'--curves ' + curves if curves else ''} "
                        f"--resolve {host}:{port}:127.0.0.1 https://{host}:{port}/0")
    threads = [threading.Thread(target=lambda j=j: subprocess.run(
        j, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20))
        for j in jobs]
    [x.start() for x in threads]
    [x.join() for x in threads]
    time.sleep(1)
    dump.terminate()
    dump.wait()


def read(lines):
    """The values of every field, by who said them."""
    out = collections.defaultdict(list)
    for name, source, target, value in lines:
        out[int(source), int(target), name].append(value)
    return out


def ask_tshark(path, names, ports):
    args = " ".join(f"-e {n}" for n in names)
    as_quic = " ".join(f"-d udp.port=={p},quic" for p in sorted(ports))
    run = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cpus", "2", "-v",
         f"{path.parent}:/w:ro", "--entrypoint", "sh", TSHARK, "-c",
         f"tshark -n -r /w/{path.name} {as_quic} -Y quic -T fields -E separator=/t "
         f"-E aggregator=@ -e udp.srcport -e udp.dstport {args}"],
        check=True, capture_output=True, text=True)
    for line in run.stdout.split("\n"):
        cells = line.split("\t")
        for name, cell in zip(names, cells[2:]):
            for value in cell.split("@") if cell else []:
                yield name, cells[0], cells[1], value


def compare(exe, path, hosts):
    out = subprocess.run([exe, str(path)], check=True, capture_output=True, text=True)
    lines = [x.split("\t") for x in out.stdout.split("\n") if x and not x.startswith("file\t")]
    names = sorted({x[0] for x in lines if "." in x[0]})
    mine = read(lines)
    theirs = read(ask_tshark(path, names, {min(int(x[1]), int(x[2])) for x in lines}))
    wrong = values = more = 0
    # A hello in two datagrams gets two retries. Clients ignore the second (RFC 9000, 17.2.5.2), but
    # tshark changes its keys again, and can't open anything after that.
    lost = {k[:2] for k in mine if k[2] == "ignored"}
    lost |= {k[::-1] for k in lost}
    for key in sorted(k for k in set(mine) | set(theirs) if "." in k[2]):
        if key[:2] in lost:
            continue
        # tshark has nothing where something is empty.
        a, b = [x for x in mine.get(key, []) if x], theirs.get(key, [])
        b = [x for x in b if x != "<MISSING>"]
        # Clients soon use another name, which they got in secret. tshark then shows none, and here
        # it is taken to be as long as the one before. Late packets can still have the old one.
        sizes = {len(x) for x in mine.get((key[1], key[0], "quic.scid"), [])}
        rest = iter(a)
        if key[2] == "quic.dcid" and {len(x) for x in a[1:]} <= sizes | {len(a[0])} and (
                all(x in rest for x in b)):
            more += len(a) - len(b)
            a = b
        values += len(b)
        if a != b:
            wrong += 1
            at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            if wrong <= 12:
                print(key, len(a), len(b), "at", at, str(a[at:at + 3])[:150],
                      str(b[at:at + 3])[:150])
    others = collections.Counter(x[0] for x in lines if "." not in x[0])
    seen = {v for k, x in mine.items() if k[2] == "server" for v in x}
    print(f"{path.name}: {values} equal values of {len(names)} fields, {wrong} lists that differ, "
          f"{more} names that tshark doesn't show, {len(lost) // 2} connections not compared")
    print("  ", dict(others), len(seen), "names")
    strange = others["fault"] or others["not opened"] or others["conflict"] or len(seen) < hosts
    if wrong or strange:
        shutil.copy(path, pathlib.Path(exe).parent / f"differs-quic-{time.time_ns()}.pcap")
    return bool(wrong or strange)


def main():
    work = pathlib.Path(sys.argv[1]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    exe = str(work / "talk")
    subprocess.run(["nice", "-n", "19", "blood", "build", "centrifuge_talk.main", "-o", exe],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    given = [pathlib.Path(p).resolve() for p in sys.argv[2:]]
    if given:
        sys.exit(1 if sum(compare(exe, p, 0) for p in given) else 0)
    # With more than one core the capture itself can be out of order.
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--cap-add", "NET_ADMIN",
                    "--cpuset-cpus", "0", "-v", f"{work}:/w", "-v", f"{__file__}:/t.py:ro", IMAGE,
                    "python3", "/t.py", "--inside"], check=True)
    sys.exit(1 if sum(compare(exe, work / f"{n}.pcap", JOBS) for n in ("good", "bad")) else 0)


if __name__ == "__main__":
    inside() if sys.argv[1] == "--inside" else main()
