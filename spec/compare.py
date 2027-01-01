#!/usr/bin/env python3
"""Compares every field that examples/spin prints with what Wireshark's tshark has for it.

    spec/compare.py CAPTURES WORK [filter]

CAPTURES is a folder of capture files. WORK keeps tshark's answers, so only the first run is slow.
tshark runs in a container without network, from the image in the TSHARK environment variable.

Each frame ends up in one of these groups:
  same     every field has the same values
  deeper   we stopped at a protocol we don't know, and agree on everything before it
  partial  we refused a header that is broken or cut, and agree on everything before it
  other    tshark means something else by a field, for a reason that `explain` gives
  differs  anything else, and each one is to be explained or fixed
"""
import calendar, collections, hashlib, os, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMAGE = os.environ.get("TSHARK", "centrifuge-tshark")
BLOOD = os.environ.get("BLOOD", "blood")
JOIN = "\x1f"
# Each packet by itself, as the library sees them, and no guesses from ports that were negotiated.
OPTIONS = """ip.defragment:FALSE ipv6.defragment:FALSE tcp.desegment_tcp_streams:FALSE
ip.check_checksum:TRUE tcp.check_checksum:TRUE udp.check_checksum:TRUE
tcp.relative_sequence_numbers:FALSE tcp.analyze_sequence_numbers:FALSE
sctp.checksum:crc-32c sctp.relative_tsns:FALSE sctp.reassembly:FALSE""".split()


def fields():
    names = set()
    for f in (ROOT / "examples/spin/src").glob("*.blood"):
        names |= set(re.findall(r'"((?:frame|eth|vlan|llc|sll|arp|ipv?6?|ah|tcp|udp|dns|icmp|mpls|gre|vxlan'
                                r'|geneve|igmp|sctp|dhcp|dhcpv6|ntp|quic)'
                                r'\.[a-z0-9_.]+)"', f.read_text()))
    for n in ("icmp", "icmpv6"):
        names |= {f"{n}.type", f"{n}.code", f"{n}.checksum", f"{n}.checksum.status"}
    for n in ("init", "initack"):
        names |= {f"sctp.{n}_{x}" for x in ("initiate_tag", "credit", "nr_out_streams",
                                            "nr_in_streams", "initial_tsn")}
    names |= {"icmpv6.echo.identifier", "icmpv6.echo.sequence_number"}
    return sorted(names)


def run_tshark(captures, work, files, names):
    todo = [f for f in files if not (work / (f.name + ".tsv")).exists()]
    if not todo:
        return
    args = " ".join(f"-o {o}" for o in OPTIONS) + " -e frame.protocols "
    args += " ".join(f"-e {n}" for n in names)
    one = ('f=$1; tshark -n -r "/c/$f" -T fields -E separator=/t -E quote=n '
           f'-E occurrence=a -E "aggregator={JOIN}" {args} > "/w/$f.tmp" 2> "/w/$f.err"; '
           'if grep -qE "specifies unknown|fields aren.t valid" "/w/$f.err"; then cat "/w/$f.err"; exit 255; fi; '
           'mv "/w/$f.tmp" "/w/$f.tsv"')
    script = """printf '%s\\0' "$@" | ONE='""" + one.replace("'", "'\\''")
    script += """' xargs -0 -n 1 -P 3 sh -c 'eval "$ONE"' sh"""
    for i in range(0, len(todo), 200):
        subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--cpus", "3", "--user",
             f"{os.getuid()}:{os.getgid()}", "-v", f"{captures}:/c:ro", "-v", f"{work}:/w",
             "--entrypoint", "sh", IMAGE, "-c", script, "sh"] + [f.name for f in todo[i:i + 200]],
            check=True)


def read_theirs(path, names):
    frames = []
    for line in path.read_text(errors="replace").split("\n")[:-1]:
        cells = line.split("\t")
        frames.append((cells[0], {n: c.split(JOIN) for n, c in zip(names, cells[1:]) if c}))
    return frames


def read_ours(text):
    files = {}
    for line in text.split("\n"):
        if line.startswith("file "):
            frames = files.setdefault(pathlib.Path(line[5:]).name, [])
        elif line.startswith("frame "):
            got, stops = collections.defaultdict(list), []
            for cell in line.split("\t")[1:]:
                name, value = cell.split("=", 1)
                if name in ("stop", "fault"):
                    stops.append(value if name == "stop" else "fault " + value)
                elif name not in ("layer", "quoted"):
                    got[name].append(value)
            frames.append((stops, dict(got)))
    return files


def since_1970(text):
    """Nanoseconds, or "NULL" for a time that isn't known."""
    m = re.fullmatch(r"(\w{3}) +(\d+), (\d+) (\d+):(\d+):(\d+)\.(\d{9}) UTC", text)
    if not m:
        return text
    month = "JanFebMarAprMayJunJulAugSepOctNovDec".index(m[1]) // 3 + 1
    day = calendar.timegm((int(m[3]), month, int(m[2]), int(m[4]), int(m[5]), int(m[6])))
    return str(day * 10**9 + int(m[7]))


def normal(name, value):
    if name in ("ntp.reftime", "ntp.org", "ntp.rec", "ntp.xmt"):
        return since_1970(value)
    # tshark doubles every backslash in its output.
    return "." if value == "<Root>" else value.replace("\\\\", "\\")


def comparable(name, values, got):
    """Without what tshark shows under the same name though it is something else."""
    mode = got.get("ntp.flags.mode")
    if name == "dhcp.option.type":
        # Padding and the mark at the end.
        return [v for v in values if v not in ("0", "255")]
    if name == "ntp.flags.li" and mode == ["6"]:
        # Messages for control have no clock, and these bits are always 0.
        return []
    if name == "ntp.ctrl.associd" and mode == ["6"]:
        # The others are in the data, whose form depends on the program.
        return values[:1]
    if name in ("ntp.ppoll", "ntp.stratum", "ntp.precision") and mode == ["7"]:
        # Of the clocks in a list, whose form depends on the program.
        return []
    if name == "quic.dcid":
        # Short packets don't say how long this is. tshark has it from other packets.
        return values[:sum(n != "0" for n in got.get("quic.dcil", []))]
    return values


def explain(name, mine, theirs, protocols, got, stops):
    """Why a difference isn't a mistake here, or None."""
    chain = protocols.split(":")
    if not protocols:
        return "the packet isn't of the kind that the file says"
    if chain[:2] == ["eth", "eth"]:
        return "Cisco ISL, which looks like Ethernet"
    if name in ("vlan.dei", "vlan.etype", "vlan.id", "vlan.priority") and "ieee8021ad" in chain:
        return "tshark has other names for these fields in 802.1ad tags"
    if name == "dns.qry.name" and "<Name too long>" in theirs:
        return "a name with a pointer that goes forward, which is refused here"
    if name.startswith("dhcp.") and "52" in got.get("dhcp.option.type", []) and (
            sorted(mine) == sorted(theirs)):
        return "tshark reads options in the server's name before those in the file (RFC 2131, 4.1)"
    if name == "igmp.qqic" and mine == [str(c if c < 128 else (c & 15 | 16) << (c >> 4 & 7) + 3)
                                        for c in map(int, theirs)]:
        return "tshark shows the coded byte, and here it is in seconds as in RFC 3376, 4.1.7"
    if name == "ip.opt.type" and any(s.startswith("fault") for s in stops):
        return "a broken option of a kind that tshark doesn't know"
    if name == "ip.opt.type" and [x for x in theirs if x != "0"] == mine:
        return "the end of the options isn't an option here"
    if name == "ip.len" and [x for x in mine if x != "0"] == theirs[:len(mine)][1:]:
        return "tshark works out a length of 0"
    if name.endswith("checksum.status") and len(mine) > 1 and mine[0] == theirs[0]:
        return "tshark doesn't check packets quoted in ICMP"
    if name.endswith("checksum.status") and mine == ["2"] and (
            int(got.get("ip.len", ["0"])[0]) > int(got["frame.len"][0])):
        return "tshark also sums packets with a length that can't be"
    if name.endswith("checksum.status") and mine == ["0"] and theirs == ["2"]:
        return "the whole message is here, though the frame was cut"
    if "0" in got.get("ip.len", []) + got.get("ipv6.plen", []):
        return "a packet with length 0, which is read up to the end of the frame here"
    if name == "quic.packet_length" and int(got["frame.len"][0]) > int(got["frame.cap_len"][0]):
        return "tshark counts bytes that the capture doesn't have"
    if name == "frame.time_epoch" and (theirs[0][0] == "-" or "(" in theirs[0]
                                       or abs(float(mine[0]) - float(theirs[0])) >= 1):
        return "the file has a time that can't be"
    if "Unknown" in stops[0] and not got.get("eth.dst") and name in ("frame.cap_len", "frame.len"):
        return "a link type that isn't parsed here"
    return None


def judge(ours, theirs, names):
    stops, got = ours
    protocols, want = theirs
    wrong, reasons = [], []
    for n in names:
        a = got.get(n, [])
        b = comparable(n, [normal(n, v) for v in want.get(n, [])], got)
        if a != b:
            reason = explain(n, a, b, protocols, got, stops)
            if reason:
                reasons.append(reason)
            else:
                wrong.append((n, a, b))
    if reasons and not wrong:
        return "other", [(r, 0, 0) for r in reasons]
    if not wrong:
        return "same", wrong
    if all(a == b[:len(a)] for _, a, b in wrong):
        last = stops[-1]
        if any(s.startswith("fault") or "Bad" in s or "Cut" in s for s in stops):
            return "partial", wrong
        if "Unknown" in last or "Data" in last or "Partial" in last or "Fragment" in last:
            return "deeper", wrong
    return "differs", wrong


def main():
    captures, work = (pathlib.Path(a).resolve() for a in sys.argv[1:3])
    only = sys.argv[3] if len(sys.argv) > 3 else ""
    work.mkdir(parents=True, exist_ok=True)
    files = sorted(f for f in captures.iterdir()
                   if re.search(r"\.p?cap(ng)?$", f.name) and only in f.name)
    names = fields()
    # Answers are only good for the fields that were asked for.
    work = work / hashlib.sha256(" ".join(names + OPTIONS).encode()).hexdigest()[:12]
    work.mkdir(exist_ok=True)
    run_tshark(captures, work, files, names)
    exe = work / "spin"
    subprocess.run(["nice", "-n", "19", BLOOD, "build", "centrifuge_spin.main", "-o", str(exe)],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    out = subprocess.run(["nice", "-n", "19", str(exe)] + [str(f) for f in files],
                         capture_output=True)
    if out.returncode:
        print("spin ended with", out.returncode, out.stderr.decode()[-2000:])
    ours = read_ours(out.stdout.decode())
    groups, kinds, values, shown, why = (collections.Counter() for _ in range(5))
    missing, unread = [], 0
    for f in files:
        theirs = read_theirs(work / (f.name + ".tsv"), names)
        mine = ours.get(f.name, [])
        if not theirs and re.search("doesn.t support|damaged|corrupt",
                                    (work / (f.name + ".err")).read_text()):
            unread += 1
        elif len(mine) != len(theirs):
            missing.append(f"{f.name}: {len(mine)} frames here, {len(theirs)} in tshark")
        for i, (a, b) in enumerate(zip(mine, theirs)):
            group, wrong = judge(a, b, names)
            groups[group] += 1
            bad = {n for n, _, _ in wrong}
            if group == "other":
                why.update({n for n, _, _ in wrong})
            for n, v in a[1].items():
                if n not in bad:
                    values[n] += len(v)
            if group != "differs":
                continue
            n, x, y = next((w for w in wrong if w[1] != w[2][:len(w[1])]), wrong[0])
            kinds[n] += 1
            shown[n] += 1
            if shown[n] <= int(os.environ.get("SHOW", "3")):
                print(f"{f.name} #{i + 1} {n}: here {x[:6]} tshark {y[:6]} | {a[0]} | {b[0]}")
    print(f"{len(files)} files", dict(groups))
    print(f"{sum(values.values())} equal values of {len(values)} fields")
    print("fields never seen:", " ".join(n for n in names if not values[n]))
    for reason, n in why.most_common():
        print(f"  {n} frames: {reason}")
    print("first difference by field:", dict(kinds.most_common(30)))
    print(f"{unread} files that tshark can't read")
    print(f"{len(missing)} files with another number of frames")
    for m in missing[:int(os.environ.get("SHOW", "3")) * 4]:
        print("  ", m)
    sys.exit(1 if groups["differs"] or missing else 0)


main()
