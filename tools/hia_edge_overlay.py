#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate an isolated HIA compiler with direct parallel copies on disjoint edges."""
import argparse
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_link_disjoint_overlay as parent

PROFILE = "hepta.hia.program.edge.v1"
COMPILER_PROFILE = "hepta.hia.edge-compiler.v1"
once = parent.once

HELPER = '''
def disjoint_edge(w:mutbuf, bb:u64, n:u64) -> u64:
    if get(w, 744) == 0:
        return 0
    i = 0
    while i < n:
        src = get(w, ARGS + i * 8)
        j = 0
        while j < n:
            if src == get(w, bb + 32 + j * 16):
                return 0
            j = j + 1
        i = i + 1
    return 1
'''


def source(gen, author):
    text, words, mapping, _ = parent.source(gen, author)
    assert "get(w, 744)" not in text and "put(w, 744," not in text
    text = once(text, "        put(w, 736, 0)\n", f"""        put(w, 736, 0)
        put(w, 744, 0)
        if get(w, 8) == @{PROFILE}@:
            put(w, 744, 1)
""")
    for token, extra in ((parent.PROFILE, PROFILE), (parent.COMPILER_PROFILE, COMPILER_PROFILE)):
        assert extra not in words and len(extra) <= 32
        words[extra] = max(words.values()) + 1
        text = once(text, f"if get(w, 8) == @{token}@:",
                    f"if get(w, 8) == @{token}@ or get(w, 8) == @{extra}@:")
        text = once(text, f"expect(s, w, @{token}@)", "expect(s, w, get(w, 8))")
    # Variable v has a private 16-byte slot. All word copies on one edge
    # can bypass scratch only when no destination is a source on that edge.
    # Even a single overlap retains the entire parallel-copy fallback.
    text = once(text, """            copy_argument(o, w, v, i, t)
            i = i + 1
        i = 0
        while i < n:
            v = get(w, bb + 32 + i * 16)
""", """            if direct == 0:
                copy_argument(o, w, v, i, t)
            else:
                dest = get(w, bb + 32 + i * 16)
                load_var(o, w, 0, v, 0)
                store_var(o, w, dest, 0)
                if t >= 6 and t <= 9:
                    load_var(o, w, 0, v, 1)
                    store_var(o, w, dest, 1)
            i = i + 1
        i = 0
        while i < n and direct == 0:
            v = get(w, bb + 32 + i * 16)
""")
    guard = "if b >= get(w, fbase + 16) or n != get(w, bb + 8):\n            return fail(w, 19)\n"
    text = once(text, guard, guard + "        direct = disjoint_edge(w, bb, n)\n")
    return text + HELPER, words, mapping


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    from tools.hia_selfhost_cli import _bytes
    text, words, mapping = source(gen, _bytes)
    with patch.multiple(gen, SOURCE=text, W=words, **mapping):
        doc, _ = gen.document()
    wire = render_assembly(doc).encode()
    head, tail = wire.split(b"\n", 1)
    assert head == b"hia-asm.v1 hepta.hia.program.v8 selfhost"
    assert len(doc["functions"]) <= 192
    assert sum(len(f["blocks"]) for f in doc["functions"]) <= 2048
    assert sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]) <= 10000
    args.output.mkdir(parents=True, exist_ok=False)
    for name, token in (("seed", parent.COMPILER_PROFILE), ("self", COMPILER_PROFILE)):
        result = f"hia-asm.v1 {token} selfhost_exec\n".encode() + tail
        assert len(result) <= 1048576
        (args.output / f"candidate-{name}.hepta").write_bytes(result)


if __name__ == "__main__":
    main()
