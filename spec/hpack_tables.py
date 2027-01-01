#!/usr/bin/env python3
"""Writes src/hpack_tables.blood and src/hpack_examples_tests.blood from the text of RFC 7541.

    spec/hpack_tables.py rfc7541.txt
"""
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEXT = pathlib.Path(sys.argv[1]).read_text()


def rows(values, per):
    return "\n".join("    " + ", ".join(map(str, values[i:i + per]))
                     for i in range(0, len(values), per))


def const(name, kind, values, per=16):
    return f"const {name}: [{kind}; {len(values)}] = [\n{rows(values, per)}\n]\n"


def static_table():
    part = TEXT[TEXT.index("| 1     | :authority"):TEXT.index("Appendix B.  Huffman Code\n\n")]
    found = re.findall(r"^ *\| (\d+) +\| (\S+) +\| (.*?) *\|$", part, re.M)
    assert [int(x[0]) for x in found] == list(range(1, 62))
    text, ends = "", [0]
    for _, name, value in found:
        text += name
        ends.append(len(text))
        text += value
        ends.append(len(text))
    joined = "\n".join("    " + ", ".join(str(ord(c)) for c in text[i:i + 18])
                       for i in range(0, len(text), 18))
    return (f"/// The names and values of the static table, without anything between them.\n"
            f"const STATIC_TEXT: [u8; {len(text)}] = [\n{joined}\n]\n"
            f"/// Where each name and value ends in it. Number 1 starts at the first.\n"
            + const("STATIC_ENDS", "u16", ends))


def huffman():
    part = TEXT[TEXT.index("Appendix B.  Huffman Code\n\n"):TEXT.index("Appendix C.  Examples\n\n")]
    found = re.findall(r"\(([ \d]{3})\)  (\|?[01|]+) +([0-9a-f]+)  \[([ \d]+)\]", part)
    codes = []
    for symbol, bits, code, size in found:
        bits = bits.replace("|", "")
        assert int(bits, 2) == int(code, 16) and len(bits) == int(size)
        codes.append((len(bits), int(code, 16), int(symbol)))
    assert sorted(x[2] for x in codes) == list(range(257))
    codes.sort()
    assert codes[-1] == (30, 2**30 - 1, 256)
    limits, bases, n, code = [], [], 0, 0
    for size in range(31):
        these = [x for x in codes if x[0] == size]
        code *= 2
        # Codes of one length follow each other, and the next length goes on behind them.
        assert [x[1] for x in these] == list(range(code, code + len(these)))
        bases.append(n - code)
        code += len(these)
        n += len(these)
        limits.append(code << (32 - size))
    short = [0] * 256
    for size, code, symbol in codes:
        for i in range(1 << (8 - size) if size <= 8 else 0):
            short[code << (8 - size) | i] = symbol << 8 | size
    return ("/// The symbols in the order of their codes. The last code, for the end, isn't here.\n"
            + const("HUFFMAN_SYMBOLS", "u8", [x[2] for x in codes[:-1]])
            + "/// For each length, the first 32 bits that are too high for a code of that length.\n"
            + const("HUFFMAN_LIMITS", "u64", limits, 7)
            + "/// For each length, what to add to a code to get its place in the symbols.\n"
            + const("HUFFMAN_BASES", "i64", bases, 7)
            + "/// For the next 8 bits, a symbol shifted by 8 and its length, if it is that short.\n"
            + const("HUFFMAN_SHORT", "u16", short, 12))


def examples():
    """The blocks of C.3 to C.6, with the fields that come out and the size of the table then."""
    part = TEXT[TEXT.index("Appendix C.  Examples\n\n"):]
    part = part[part.index("C.3.  Request Examples without"):]
    part = part[:part.index("Acknowledgments")]
    # Lines that only separate pages.
    part = re.sub(r"\n\n\nPeon & Ruellan.*?\n\f?\n?RFC 7541.*?\n\n\n?", "\n", part, flags=re.S)
    out = ["/// The examples of RFC 7541, C.3 to C.6, written by spec/hpack_tables.py.",
           "namespace centrifuge.hpack_examples_tests", "",
           "/// A block, its fields in lines, and the size of the table behind it.",
           "pub struct Example { pub group: u64, pub block: str, pub fields: str, pub size: u64 }",
           "", "pub fn all() -> Vec<Example> {", "    ["]
    count = 0
    for m in re.finditer(r"^C\.([3-6])\.[1-3]\.  .*?(?=^C\.\d|\Z)", part, re.M | re.S):
        body = m[0]
        dump = body[body.index("Hex dump of encoded data:"):body.index("Decoding process:")]
        found = re.findall(r"^   ([0-9a-f ]{2,40}?) +\|", dump, re.M)
        block = "".join(found).replace(" ", "")
        size = int(re.findall(r"Table size: +(\d+)", body)[-1])
        fields = body[body.index("Decoded header list:"):].split("\n", 2)[2]
        lines = []
        for line in fields.split("\n"):
            if line.startswith("   ") and line.strip():
                text = line[3:]
                # A long value goes on in the next line.
                if re.match(r":?[a-z-]+: ", text):
                    lines.append(text.strip())
                else:
                    lines[-1] += text.strip() if lines[-1].endswith("=") else " " + text.strip()
        assert max(map(len, lines)) < 76
        cut = [block[i:i + 76] for i in range(0, len(block), 76)]
        out += ["        Example {", f"            group: {m[1]}, size: {size}",
                "            block: std.text.join([",
                *[f'                "{x}"' for x in cut], '            ], "")',
                "            fields: std.text.join([",
                *[f'                "{x}\\n"' for x in lines], '            ], "")', "        }"]
        count += 1
    assert count == 12, count
    return "\n".join(out + ["    ]", "}"]) + "\n"


(ROOT / "src/hpack_tables.blood").write_text(
    "/// The tables of RFC 7541, written by spec/hpack_tables.py from its text.\n"
    "namespace centrifuge\n\n" + static_table() + "\n" + huffman())
(ROOT / "src/hpack_examples_tests.blood").write_text(examples())
