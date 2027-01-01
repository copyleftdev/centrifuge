#!/usr/bin/env python3
"""Plants one mistake at a time in a copy of the library, and says which ones the tests catch.

    spec/mistakes.py [filter]
"""
import concurrent.futures, os, pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Few by default, as somebody may be using this computer.
CORES = int(os.environ.get("CORES", "4"))
MISTAKES = [
    ("ethernet lengths taken for types", "link.blood", "u16 = 1_500", "u16 = 1_400"),
    ("vlan id with the drop bit", "link.blood", "& 0x0fff }", "& 0x1fff }"),
    ("ipv4 header length unchecked", "ip.blood", "|| size < IPV4_SIZE", "|| size < 4"),
    ("option length may be 0", "ip.blood", "if size < 2 { fail", "if size < 0 { fail"),
    ("option may pass the header", "ip.blood", "if size > raw.len() - at { fail",
     "if size > 60 { fail"),
    ("tcp options go on after the end", "transport.blood", "|| o.raw[o.at] == 0 { return .None }",
     "{ return .None }"),
    ("any length for window scale", "transport.blood", "3 if n == 1 =>", "3 if n >= 1 =>"),
    ("dns pointer to itself", "dns.blood", "if to >= n.start", "if to > n.start"),
    ("dns name of any length", "dns.blood", "if n.size > NAME_MAX", "if n.size > 9_000"),
    ("dots in labels not escaped", "dns.blood", "if c == '.' || c == '\\\\'", "if c == '\\\\'"),
    ("record data may be left over", "dns_data.blood", "if t.at != t.end {", "if t.at > t.end {"),
    ("record data past the message", "dns.blood", "if end > r.raw.len() {", "if end > 99_999 {"),
    ("padding counted as payload", "spin.blood", "if !l.cut { l.end = l.at + size }", ""),
    ("cut and wrong mixed up", "spin.blood", "why is .Short && cut", "why is .Short"),
    ("cut payload taken for none", "spin.blood",
     "if u.length() != 0 { l.limit(u.length().to_u64()) }\n"
     "            if l.body == l.end && !l.cut", "if u.length() != 0 { l.limit(u.length().to_u64()) }\n"
     "            if l.body == l.end"),
    ("one layer too many", "spin.blood", "for _ in 0..LAYERS_MAX {", "for _ in 0..=LAYERS_MAX {"),
    ("checksum forgets the odd byte", "checksum.blood",
     "if at < b.len() { total += b[at].to_u64() }", ""),
    ("checksum forgets the wide part's top", "checksum.blood",
     "acc = std.simd.u64x4.wrapping_add(acc, v >> down)", "acc = acc | (v >> down) & low"),
    ("pseudo header without the length", "checksum.blood", ".add_u16(length.to_u16())", ""),
    ("a started checksum is bad", "verify.blood", "{ .Started } else", "{ .Bad } else"),
    ("ipv6 text: last gap wins", "text.blood", "i + 1 - start > size", "i + 1 - start >= size"),
    ("ipv6 text: one zero shortened", "text.blood", "let size: u64 = 1", "let size: u64 = 0"),
    ("capture frame past the file", "capture.blood", "if size > left - header {", "if size > 99_999 {"),
    ("pcapng interface unchecked", "capture.blood", "if n >= c.interfaces.len() {",
     "if n > c.interfaces.len() {"),
    ("fragments: conflicts pass", "fragments.blood", "if !here.eq(sent) { return .Some(.Conflict) }",
     ""),
    ("fragments: refused ones start again", "fragments.blood",
     "f.making[n].refused = problem", "f.making[n].used = false"),
    ("fragments: ipv6 may overlap", "fragments.blood", "if p.six && seen != 0", "if seen > 99_999"),
    ("fragments: no end needed", "fragments.blood", "if !m.ended || ", "if "),
    ("fragments: data after the end", "fragments.blood",
     "if m.ended && to > m.reach { return .Some(.Conflict) }", ""),
    ("fragments: an end before the data", "fragments.blood",
     "if !p.more && m.reach > to { return .Some(.Conflict) }", ""),
    ("fragments: header not counted", "fragments.blood", "if length > PACKET_MAX {",
     "if m.reach > PACKET_MAX {"),
    ("fragments: cut ones pass", "fragments.blood", "if l.end - l.at != length {",
     "if l.end - l.at > length {"),
    ("fragments: never too old", "fragments.blood",
     "if now <= since || now - since <= f.life { return i }", "return i"),
    ("fragments: old marks stay", "fragments.blood",
     "for w in best * WORDS..(best + 1) * WORDS { f.marks[w] = 0 }", ""),
    ("streams: the last bytes win", "streams.blood", "if r.from > at { s.write(d, b, from, at, r.from) }",
     "s.write(d, b, from, at, std.num.min(end, r.to))"),
    ("streams: no conflict with later bytes", "streams.blood",
     "if s.differs(d, b, from, r.from, r.to) { turn.conflict = true }", ""),
    ("streams: no conflict with old bytes", "streams.blood",
     "if !alive && d.buffer != NONE {", "if false {"),
    ("streams: a hole at once", "streams.blood", "PATIENCE: u64 = 3", "PATIENCE: u64 = 0"),
    ("streams: a hole never", "streams.blood", "PATIENCE: u64 = 3", "PATIENCE: u64 = 9_999"),
    ("streams: a hole up to the acknowledgement", "streams.blood",
     "if d.count > 0 { std.num.min(d.ranges[0].from, end) } else { end }", "end"),
    ("streams: the end counts as data", "streams.blood",
     "if d.fin != 0 { std.num.min(d.acked, d.fin) } else { d.acked }", "d.acked"),
    ("streams: settling forgets what is held", "streams.blood",
     "if d.count > 0 { end = std.num.max(end, d.ranges[d.count - 1].from) }", ""),
    ("streams: any reset", "streams.blood", "|| (at >= d.next && at <= d.next + s.window)",
     "|| at > 0"),
    ("streams: any new start", "streams.blood", "    closed\n}", "    true\n}"),
    ("streams: no new start", "streams.blood", "return c.doubted && g.acknowledged == c.doubt",
     "return false"),
    ("streams: room is never made", "streams.blood", "if end - d.base <= size { return }",
     "if end > 0 { return }"),
    ("streams: buffers aren't given back", "streams.blood",
     "s.owners[d.buffer.to_u64()] = NONE\n    s.all[flow]", "s.all[flow]"),
    ("streams: ranges aren't joined", "streams.blood",
     "while high < d.count && d.ranges[high].from <= r.to {", "while false {"),
    ("streams: wrong checksums pass", "streams.blood",
     "if tube.check(frame, i) is .Bad { return .BadSum }", ""),
    ("streams: both ends are one", "streams.blood", ".Some((key, if second { 1 } else { 0 }))",
     ".Some((key, 0))"),
    ("tunnel: mpls label shifted", "tunnel.blood", "load_u24_be(m.raw, 0) >> 4",
     "load_u24_be(m.raw, 0) >> 3"),
    ("tunnel: gre routing takes no room", "tunnel.blood",
     "if flags & (GRE_SUM | GRE_ROUTING) != 0 { size += 4 }",
     "if flags & GRE_SUM != 0 { size += 4 }"),
    ("tunnel: gre routes aren't passed", "tunnel.blood",
     "if flags & GRE_ROUTING != 0 { size = after_routes(b, size)? }", ""),
    ("tunnel: gre sequence before the key", "tunnel.blood",
     "g.key_at() + (if g.has(GRE_KEY) { 4 } else { 0 })", "g.key_at()"),
    ("tunnel: any gre version", "tunnel.blood", "if flags & 7 > 1 {", "if flags & 7 > 7 {"),
    ("tunnel: gre acknowledges in version 0", "tunnel.blood",
     "if g.version() != 1 || !g.has(GRE_ACK)", "if !g.has(GRE_ACK)"),
    ("tunnel: vxlan without a network", "tunnel.blood", "if b[0] & 8 == 0 {", "if false {"),
    ("tunnel: any geneve version", "tunnel.blood", "if b[0] >> 6 != 0 {", "if false {"),
    ("tunnel: geneve option too long", "tunnel.blood",
     "if end > o.raw.len() { fail Fault { why: .Short, at: at + 3 } }",
     "if end > o.raw.len() { end = o.raw.len() }"),
    ("tunnel: any gre key is a network", "tunnel.blood", "g.kind() == ETHERNET_BRIDGED && ", ""),
    ("tunnel: nvgre flow is in the network", "tunnel.blood", ".Some(k >> 8)", ".Some(k)"),
    ("tunnel: pptp keeps the padding", "spin.blood",
     "if g.call() is .Some(c) { l.limit(g.size() + c.0.to_u64()) }", ""),
    ("tunnel: the source port counts", "spin.blood", "by_port(u.target())", "by_port(u.source())"),
    ("tunnel: nothing is something", "spin.blood",
     "if l.body == l.end && !l.cut && !stack { return halt(.End) }", ""),
    ("tunnel: an mpls stack may just end", "spin.blood", "!l.cut && !stack", "!l.cut"),
    ("tunnel: mpls below isn't looked at", "spin.blood",
     "4 if b[MPLS_SIZE] & 15 >= 5 => go(.Ipv4)", "4 => go(.Ipv4)"),
    ("tunnel: mpls labels 0 and 2 are like others", "spin.blood", "        2 => go(.Ipv6)\n", ""),
    ("tunnel: gre sum isn't checked", "verify.blood", ".Icmp | .Igmp | .Gre => good(checksum(b) == 0)",
     ".Gre => .Good\n        .Icmp | .Igmp => good(checksum(b) == 0)"),
    ("tunnel: innermost is outermost", "spin.blood",
     "i -= 1; if t.rows[i].kind == kind { return .Some(t.layer(i)) }",
     "i -= 1; if t.rows[i].kind == kind { return t.find(kind) }"),
    ("tunnel: streams mix networks", "streams.blood",
     "put_network(mut key, tube.network(frame, n))", ""),
    ("tunnel: ipv4 fragments mix networks", "fragments.blood",
     "    put_network(mut key, network)\n", ""),
    ("tunnel: a whole packet loses its network", "fragments.blood", "tube.around = f.network", ""),
    ("tunnel: the network stays for the next frame", "spin.blood",
     "    tube.around = .None\n", ""),
    ("message: igmp 1 is 2", "igmp.blood", "if i.raw[1] == 0 { 1 } else { 2 }", "2"),
    ("message: igmp queries of any size", "igmp.blood",
     "if b[0] == IGMP_QUERY && b.len() > IGMP_SIZE { expect_bytes(b, IGMP_QUERY3_SIZE)? }", ""),
    ("message: a cut query is an older one", "spin.blood",
     "if l.cut { expect_bytes(b, IGMP_QUERY3_SIZE)? }", ""),
    ("message: long igmp times are plain", "igmp.blood", "if x < 128 { return",
     "if x < 255 { return"),
    ("message: igmp 2 has long times", "igmp.blood", "2 => .Some(i.raw[1].to_u64())",
     "2 => .Some(long_number(i.raw[1]))"),
    ("message: igmp extra isn't passed", "igmp.blood",
     "let end = extra + 4 * r.raw[at + 1].to_u64()", "let end = extra"),
    ("message: igmp records never end", "igmp.blood", "    r.left -= 1\n", ""),
    ("message: other igmp is known", "spin.blood", "if g.version() is .None {", "if false {"),
    ("message: igmp sum isn't checked", "verify.blood", ".Icmp | .Igmp | .Gre =>",
     ".Igmp => .Good\n        .Icmp | .Gre =>"),
    ("message: sctp sum in the other order", "sctp.blood", "b[SCTP_SIZE..]).swap_bytes()",
     "b[SCTP_SIZE..])"),
    ("message: sctp sum covers itself", "sctp.blood",
     "std.hash.crc32c_from(std.hash.crc32c(b[..8]), zero)", "std.hash.crc32c(b[..12])"),
    ("message: sctp without a sum is bad", "verify.blood", "if sum == 0 { .Absent } else { .Bad }",
     ".Bad"),
    ("message: sctp padding stays", "sctp.blood", "(end + 3) / 4 * 4", "end"),
    ("message: sctp length may be 0", "sctp.blood",
     "if length < CHUNK_SIZE { fail Fault { why: .Value, at: at + 2 } }",
     "if length < CHUNK_SIZE { length = CHUNK_SIZE }"),
    ("message: sctp items go past their chunk", "sctp.blood",
     "at: c.at + CHUNK_SIZE + fixed, end: c.end }",
     "at: c.at + CHUNK_SIZE + fixed, end: c.raw.len() }"),
    ("message: sctp fixed parts may be missing", "sctp.blood",
     "if c.end - c.at - CHUNK_SIZE < size {", "if c.end - c.at < size {"),
    ("message: sctp gaps and repeats are one", "sctp.blood",
     "let middle = at + 12 + blocks", "let middle = at + 12"),
    ("message: sctp first and last swapped", "sctp.blood", "first, last: c.flags & 1 != 0",
     "first, last: first"),
    ("message: sctp pieces have a protocol", "sctp.blood",
     "if long && !first { .None } else { .Some(last) }", ".Some(last)"),
    ("message: sctp pairs of any size", "sctp.blood", "if (c.end - at - 4) % unit != 0 {",
     "if false {"),
]


def attempt(mistake):
    name, file, old, new = mistake
    with tempfile.TemporaryDirectory(prefix="centrifuge-") as folder:
        copy = pathlib.Path(folder) / "centrifuge"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", ".cache", "examples",
                                                                  "workspace.blood"))
        path = copy / "src" / file
        text = path.read_text()
        if text.count(old) != 1:
            return name, f"NOT PLANTED: found {text.count(old)} times"
        path.write_text(text.replace(old, new))
        run = subprocess.run(["nice", "-n", "19", "blood", "test"], cwd=copy, text=True,
                             capture_output=True, timeout=600, env=os.environ | {
                                 "BLOOD_JOBS": "1", "BLOOD_TEST_TIMEOUT_MS": "10000"})
        out = run.stdout + run.stderr
        if run.returncode == 0:
            return name, "MISSED"
        # A loop without end is caught by the time limit.
        if "fail cases" in out or "timeout cases" in out:
            return name, "caught"
        return name, "NOT RUN: " + " ".join(out.split())[:200]


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    chosen = [m for m in MISTAKES if only in m[0]]
    wrong = 0
    # A test that always fails would seem to catch everything.
    same = "namespace centrifuge\n"
    if attempt(("none", "link.blood", same, same))[1] != "MISSED":
        sys.exit("the tests fail without any mistake")
    with concurrent.futures.ThreadPoolExecutor(CORES) as pool:
        for name, result in pool.map(attempt, chosen):
            wrong += result != "caught"
            print(f"{result:8} {name}", flush=True)
    print(f"{len(chosen) - wrong} of {len(chosen)} caught")
    sys.exit(1 if wrong else 0)


main()
