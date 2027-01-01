#!/usr/bin/env python3
"""Writes src/quic_examples_tests.blood from the sample packets in the RFCs of QUIC 1 and 2.

    spec/quic_examples.py rfc9001.txt rfc9369.txt
"""
import pathlib, re, sys

OUT = pathlib.Path(__file__).resolve().parent.parent / "src" / "quic_examples_tests.blood"


def after(text, mark):
    """The first block of hexadecimal digits behind a line that ends with this."""
    rest = text[text.index(mark) + len(mark):]
    block = re.match(r"\s*((?:[0-9a-f]{2,}[ \n]+|\n)+)", rest)
    return "".join(block[1].split())


def samples(path):
    text = pathlib.Path(path).read_text()
    text = text[text.rindex("Appendix A.  Sample Packet Protection"):]
    client = after(text, "The resulting protected packet is:")
    server = after(text, "The final protected packet is then:")
    retry = after(text, re.search(r"included in the final Retry\s+packet:", text)[0])
    hello = after(text, "frames to make a 1162-byte payload:")
    answer = after(text, re.search(r"a\s+CRYPTO\s+frame,\s+and\s+no\s+PADDING\s+frames:", text)[0])
    return client, server, retry, hello, answer


def blob(name, data):
    rows = [data[i:i + 88] for i in range(0, len(data), 88)]
    return f"fn {name}() -> Vec<u8> {{\n    hex(\"" + "\n        ".join(rows) + "\")\n}\n"


one, two = samples(sys.argv[1]), samples(sys.argv[2])
assert one[3] == two[3] and one[4] == two[4], "the messages inside are the same"
assert len(one[0]) == len(two[0]) == 2400 and len(one[1]) == len(two[1]) == 270, [
    len(x) for x in one + two]
parts = ["/// The sample packets of RFC 9001 and 9369. Made by spec/quic_examples.py.\n"
         "namespace centrifuge.quic_examples_tests\n",
         """fn hex(text: str) -> Vec<u8> {
    let out: Vec<u8> = []
    let high: Option<u8> = .None
    for c in std.bytes.of_str(text) {
        if c == ' ' || c == '\\n' { continue }
        let digit: u8 = if c >= 'a' { c - 'a' + 10 } else { c - '0' }
        high = if high is .Some(h) { out.push(h * 16 + digit); .None } else { .Some(digit) }
    }
    out
}
"""]
for n, s in (("1", one), ("2", two)):
    parts += [blob(f"client_{n}", s[0]), blob(f"server_{n}", s[1]), blob(f"retry_{n}", s[2])]
parts += [blob("hello", one[3]), blob("answer", one[4])]
OUT.write_text("\n".join(parts))
print("written", OUT)
