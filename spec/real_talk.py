#!/usr/bin/env python3
"""Checks TLS, HTTP/1 and HTTP/2 against real programs, over a good link and over a bad one.

    spec/real_talk.py WORK [seed]

In a container without network, curl, OpenSSL and a few lines of Python talk to nginx over a
loopback device, while tcpdump captures it. What examples/talk says has to be what tshark says, and
the bodies have to be the files that nginx has. Then the same again while the device loses, delays
and repeats packets. tshark gives up on some connections there, so what it says has to be how ours
starts. Both need every certificate and every body. It needs an image with
nginx, curl, openssl, tcpdump, iproute2, ethtool and python3, named in the WEB environment variable.
"""
import collections, os, pathlib, random, shutil, socket, subprocess, sys, threading, time, zlib

IMAGE = os.environ.get("WEB", "centrifuge-web")
TSHARK = os.environ.get("TSHARK", "centrifuge-tshark")
ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = 12
NGINX = """
worker_processes 1; error_log /dev/null; pid /tmp/nginx.pid;
events { worker_connections 512; }
http {
  access_log off; default_type text/plain; client_max_body_size 50m;
  client_body_temp_path /tmp/b; proxy_temp_path /tmp/p; fastcgi_temp_path /tmp/f;
  uwsgi_temp_path /tmp/u; scgi_temp_path /tmp/s; keepalive_timeout 5;
  server {
    listen 80; root /tmp/www;
    location /zip/ { alias /tmp/www/; gzip on; gzip_types *; gzip_min_length 1; }
    location /say { return 200 "said\\n"; }
    location /gone { return 204; }
    location /moved { return 301 /0; }
  }
  server {
    listen 82; http2 on; root /tmp/www; large_client_header_buffers 8 64k;
    location /say { return 200 "said\\n"; }
    location /gone { return 204; }
    location /put/ { root /tmp; dav_methods PUT; }
    location /wide { return 200 "wide"; WIDE }
  }
  ssl_certificate /tmp/chain.pem; ssl_certificate_key /tmp/key.pem;
  server { listen 443 ssl; server_name small.test; root /tmp/www;
           ssl_protocols TLSv1.2 TLSv1.3; }
  server { listen 444 ssl; root /tmp/www; ssl_protocols TLSv1.3; ssl_ecdh_curve secp384r1; }
  server { listen 445 ssl; ssl_reject_handshake on; }
  server { listen 446 ssl; root /tmp/www; ssl_protocols TLSv1.2;
           ssl_client_certificate /tmp/one.pem;
           ssl_verify_client optional; }
}
"""


def blob(n):
    return random.Random(n).randbytes(random.Random(n).choice([0, 1, 700, 9000, 120_000]) + 7 * n)


def inside(seed):
    """Runs in the container."""
    sh = lambda c: subprocess.run(c, shell=True, check=True, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
    pathlib.Path("/tmp/www").mkdir()
    for i in range(FILES):
        pathlib.Path(f"/tmp/www/{i}").write_bytes(blob(i))
    pathlib.Path("/tmp/put").mkdir()
    pathlib.Path("/tmp/put").chmod(0o777)
    pathlib.Path("/tmp/up").write_bytes(random.Random(seed).randbytes(1_500_000))
    pathlib.Path("/tmp/nginx.conf").write_text(NGINX.replace(
        "WIDE", "".join(f"add_header X-{i} {str(i) * 3000};" for i in range(9))))
    sh("cd /tmp; openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out one.pem -days 9 "
       "-subj /CN=small.test; for i in $(seq 24); do cat one.pem; done > chain.pem; "
       "chmod 755 /tmp/www; nginx -c /tmp/nginx.conf")
    sh("ip link set lo up mtu 1500; ethtool -K lo gso off tso off gro off tx off rx off || true")
    record("good")
    sh("tc qdisc add dev lo root netem delay 2ms 1ms loss 2% duplicate 1%")
    record("bad")
    sh("chmod a+rw /w/*.pcap")


def record(name):
    dump = subprocess.Popen(["tcpdump", "-i", "lo", "-B", "65536", "-s", "0", "-U", "-w",
                             f"/w/{name}.pcap", "tcp"], stderr=subprocess.DEVNULL)
    time.sleep(1)
    u, t = "http://127.0.0.1", "curl -sk -o /dev/null"
    many = " ".join(f"-o /dev/null {u}/{i}" for i in range(FILES))
    h, many2 = f"{t} --http2-prior-knowledge", many.replace(u, f"{u}:82")
    site = "--resolve small.test:443:127.0.0.1 https://small.test"
    jobs = [f"curl -s {many}", f"{t} -I {u}/3 --next {t[5:]} {u}/4", f"{t} -r 5-99 {u}/4 {u}/2",
            f"{t} {u}/gone -o /dev/null {u}/moved", f"{t} --compressed {u}/zip/4 {u}/zip/3",
            f"{t} --http1.0 --compressed {u}/zip/4", f"{t} --data-binary @/tmp/up {u}/say",
            f"{t} -H 'Transfer-Encoding: chunked' --data-binary @/tmp/up {u}/say",
            f"{t} -T /tmp/www/4 {u}/say",
            f"{t} -H 'If-Modified-Since: Fri, 01 Jan 2038 00:00:00 GMT' {u}/4 {u}/2",
            f"{t} {site}/4", f"{t} --tls-max 1.2 {site}/4", f"{t} --http1.1 {site}/3",
            f"{t} --tls-max 1.2 --ciphers ECDHE-RSA-AES128-GCM-SHA256 {site}/3",
            f"{t} --curves X25519:P-384 https://127.0.0.1:444/4", f"{t} https://127.0.0.1:445/",
            f"{t} --tlsv1.3 https://127.0.0.1:446/", f"{t} https://127.0.0.1:446/4",
            f"{t} --cert /tmp/one.pem --key /tmp/key.pem https://127.0.0.1:446/4",
            f"{h} -Z {many2}", f"{h} {many2}", f"{h} -I {u}:82/3 --next {h[5:]} {u}:82/4",
            f"{h} -T /tmp/up {u}:82/put/up --next {h[5:]} {u}:82/gone",
            f"{h} -T /tmp/www/4 {u}:82/put/4", f"{h} {u}:82/say",
            f"{h} {u}:82/wide -o /dev/null {u}:82/wide",
            f"{h} -H 'X-Long: {'long ' * 5000}end' {u}:82/3 -o /dev/null {u}:82/2",
            f"timeout 0.2 {h} --limit-rate 20k {u}:82/4", f"{h} -Z -I {many2}",
            "echo | openssl s_client -connect 127.0.0.1:443 -tls1_2 -reconnect",
            "echo | openssl s_client -connect 127.0.0.1:443 -servername small.test "
            "-alpn h2,http/1.1"]
    threads = [threading.Thread(target=lambda j=j: subprocess.run(
        j, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)) for j in jobs]
    threads.append(threading.Thread(target=pipeline))
    [x.start() for x in threads]
    [x.join() for x in threads]
    time.sleep(1)
    dump.terminate()
    dump.wait()


def pipeline():
    """Asks for everything at once, with a HEAD in the middle."""
    s = socket.create_connection(("127.0.0.1", 80))
    ask = lambda m, i, x="": f"{m} /{i} HTTP/1.1\r\nHost: pipe\r\nX-Empty:\r\n{x}\r\n".encode()
    s.sendall(b"".join(ask("HEAD" if i % 3 == 1 else "GET", i) for i in range(FILES - 1))
              + ask("GET", FILES - 1, "Connection: close\r\n"))
    while s.recv(65536):
        pass


def read(lines):
    """The values of every field, by who said them."""
    out = collections.defaultdict(list)
    for name, source, target, value in lines:
        out[int(source), int(target), name].append(value)
    return out


def ask_tshark(work, name, names):
    args = " ".join(f"-e {n}" for n in names + ["tls.record.opaque_type"])
    run = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cpus", "2", "-v", f"{work}:/w:ro",
         "--entrypoint", "sh", TSHARK, "-c",
         f"tshark -n -r /w/{name}.pcap -o tcp.reassemble_out_of_order:TRUE "
         "-o tcp.check_checksum:TRUE "
         "-d tcp.port==444-446,tls -d tcp.port==82,http2 -o http.decompress_body:FALSE "
         f"-T fields -E separator=/t -E aggregator=@ -e tcp.srcport -e tcp.dstport {args}"],
        check=True, capture_output=True, text=True)
    for line in run.stdout.split("\n"):
        cells = line.split("\t")
        for name, cell in zip(names + ["tls.record.content_type"], cells[2:]):
            for value in cell.split("@") if cell else []:
                value = value.removesuffix("\\r\\n").rstrip() if name.endswith(".line") else value
                yield name, cells[0], cells[1], value


def check_bodies(mine, up):
    """Every body against the file it came from, and how many there were."""
    count = collections.Counter()
    for (source, target, name), uris in list(mine.items()):
        if name != "http.request.uri":
            continue
        codes = [c for c in mine[target, source, "http.response.code"] if c != "100"]
        bodies, methods = mine[target, source, "body"], mine[source, target, "http.request.method"]
        # An answer that only says to go on has an empty body of its own.
        skip = mine[target, source, "http.response.code"].count("100")
        bodies = bodies[skip:]
        assert len(uris) == len(codes) == len(bodies) == len(methods), (uris, codes, bodies)
        for method, body in zip(methods, mine[source, target, "body"], strict=True):
            sent = {"POST": up, "PUT": blob(4)}.get(method, b"")
            assert body == f"{len(sent)} {zlib.crc32(sent)}", (method, body)
            count["uploads the same as the file"] += method in ("POST", "PUT")
        for uri, code, body, method in zip(uris, codes, bodies, methods):
            n, crc = map(int, body.split())
            if method == "HEAD" or code in ("204", "304"):
                assert n == 0, (uri, body)
                count["without a body"] += 1
            elif uri[1:].isdigit() and code == "200":
                b = blob(int(uri[1:]))
                assert (n, crc) == (len(b), zlib.crc32(b)), (uri, body, len(b))
                count["the same as the file"] += 1
            else:
                count["others"] += 1
    return dict(count)


def check_streams(mine, up):
    """The same for HTTP/2, where every stream has one request and one answer."""
    count = collections.Counter()
    for (source, target, name), paths in list(mine.items()):
        if name != "h2:path":
            continue
        by_stream = lambda a, b, n: dict(x.split(" ", 1) for x in mine.get((a, b, n), []))
        methods, sent = by_stream(source, target, "h2:method"), by_stream(source, target, "h2-body")
        codes, got = by_stream(target, source, "h2:status"), by_stream(target, source, "h2-body")
        for stream, path in (x.split(" ") for x in paths):
            method = methods[stream]
            body = {"/put/up": up, "/put/4": blob(4)}.get(path, b"")
            assert sent[stream] == f"{len(body)} {zlib.crc32(body)}", (path, sent[stream])
            count["uploads the same as the file"] += method == "PUT"
            if stream not in got:
                count["given up"] += 1
                continue
            if method == "HEAD" or codes[stream] in ("201", "204"):
                body = b""
            elif path[1:].isdigit():
                body = blob(int(path[1:]))
            else:
                body = {"/wide": b"wide", "/say": b"said\n"}[path]
            assert got[stream] == f"{len(body)} {zlib.crc32(body)}", (path, got[stream])
            count["right"] += 1
    # One transfer is stopped in the middle, on purpose.
    assert count["right"] > 40 and count["given up"] <= 1, count
    return dict(count)


def main():
    work, seed = pathlib.Path(sys.argv[1]).resolve(), int(sys.argv[2]) if len(sys.argv) > 2 else 1
    work.mkdir(parents=True, exist_ok=True)
    exe = str(work / "talk")
    subprocess.run(["nice", "-n", "19", "blood", "build", "centrifuge_talk.main", "-o", exe],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    # With more than one core the capture itself can be out of order, and tshark gives up there too.
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cap-add", "NET_ADMIN",
         "--cpuset-cpus", "0",
         "-v", f"{work}:/w", "-v", f"{__file__}:/t.py:ro", IMAGE, "python3", "/t.py", "--inside",
         str(seed)], check=True)
    up = random.Random(seed).randbytes(1_500_000)
    sys.exit(1 if compare(exe, work, "good", up) | compare(exe, work, "bad", up) else 0)


def compare(exe, work, name, up):
    out = subprocess.run([exe, str(work / f"{name}.pcap")], check=True, capture_output=True,
                         text=True)
    lines = [x.split("\t") for x in out.stdout.split("\n") if x and not x.startswith("file\t")]
    names = sorted({x[0] for x in lines if "." in x[0]})
    mine = read(x for x in lines)
    theirs = read(ask_tshark(work, name, names))
    wrong = values = short = 0
    # tshark takes the answer to HEAD in a pipeline for one with a body, and then loses its way.
    # Here those answers are only checked by their bodies.
    lost = {k[:2][::-1] for k, v in mine.items() if "Host: pipe" in v}
    assert len(lost) == 1
    for key in sorted(k for k in set(mine) | set(theirs) if "." in k[2]):
        if key[:2] in lost:
            continue
        # tshark repeats the target of a request in the answer.
        if key[2] == "http.request.uri" and (*key[:2], "http.response.code") in theirs:
            continue
        # The same field is in messages of the server that aren't read here.
        if key[2] == "tls.handshake.sig_hash_alg" and (*key[:2], "chosen") in mine:
            continue
        # tshark has nothing where something is empty.
        # So is one in the proof of a client that it has the key of its certificate.
        if key[2] == "tls.handshake.sig_hash_alg" and "15" in mine[*key[:2], "tls.handshake.type"]:
            theirs[key].pop()
        a, b = [x.rstrip() for x in mine.get(key, []) if x], theirs.get(key, [])
        values += len(b)
        short += len(a) - len(b)
        if a != b and (name == "good" or a[:len(b)] != b):
            wrong += 1
            at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            if wrong <= 12:
                print(key, len(a), len(b), "at", at, str(a[at:at + 3])[:150],
                      str(b[at:at + 3])[:150])
    print(f"{name}: {values} equal values of {len(names)} fields, {wrong} lists that differ, "
          f"{short} values that tshark doesn't have")
    others = collections.Counter(x[0] for x in lines if "." not in x[0])
    print("bodies", check_bodies(mine, up), dict(others))
    print("http/2 bodies", check_streams(mine, up))
    versions = collections.Counter(x[3] for x in lines if x[0] == "chosen")
    chains = [len(v) for k, v in mine.items() if k[2] == "tls.handshake.certificate"]
    print("versions", dict(versions), "certificates", chains)
    strange = others["fault"] or others["hole"] or set(chains) != {1, 24}
    if wrong or strange:
        # The next run writes over this one.
        shutil.copy(work / f"{name}.pcap", work / f"differs-{int(time.time())}.pcap")
    return bool(wrong or strange)


if __name__ == "__main__":
    if sys.argv[1] == "--inside":
        inside(int(sys.argv[2]))
    else:
        main()
