#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an isolated checked-subview compiler as ordinary native HIA source."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hia_link_views_overlay as views

PROFILE = "hepta.hia.program.subviews.v1"
COMPILER_PROFILE = "hepta.hia.subview-compiler.v1"
OPERATIONS = ("borrow.read_range", "borrow.mut_range")
CONTROLS = ("wrong-subview-pointer", "wrong-subview-length",
            "skip-subview-range-guard", "fresh-subview-root")
once = views.once

HELPERS = r'''
def subview_operation(w:mutbuf, op:u64, n:u64, a:u64, at:u64, t:u64) -> u64:
    if get(w, 200) != 5 or n != 3 or at < 6 or at > 8:
        return fail(w, 84)
    if variable(w, get(w, ARGS + 8)) != 2 or variable(w, get(w, ARGS + 16)) != 2:
        return fail(w, 84)
    if op == @borrow.read_range@:
        if t != 6:
            return fail(w, 84)
    else:
        if op != @borrow.mut_range@ or (at != 7 and at != 8) or t != 7:
            return fail(w, 84)
    return loan_borrow(w, a, t)

def subview_result(o:mutbuf, w:mutbuf, v:u64, a:u64) -> u64:
    offset = get(w, ARGS + 8)
    size = get(w, ARGS + 16)
    # A range is a reborrow of its source, never a fresh allocation root.
    loan_produce(w, v, a)
    # Offset <= extent, then count <= extent-offset. No overflowing sum.
    bulk_range_guard(o, w, a, offset, size)
    load_var(o, w, 0, size, 0)
    store_var(o, w, v, 1)
    load_var(o, w, 0, a, 0)
    load_var(o, w, 1, offset, 0)
    # add rax,rcx; jnc +2; ud2. Even an empty derived pointer must not wrap.
    emit_bytes(o, w, 3112727950655816, 7)
    return 0
'''


def source(gen, byte_author, control=None):
    text, words, mapping, rows = views.source(gen, byte_author)
    # New modes reuse the unchanged public ABI and prelink contract. Existing
    # headers keep their old operation set, capacities and emitted bytes.
    text = text.replace("get(w, 200) == 3", "(get(w, 200) == 3 or get(w, 200) == 5)")
    text = text.replace("get(w, 200) != 3", "(get(w, 200) != 3 and get(w, 200) != 5)")
    text = text.replace("get(w, 200) == 4", "(get(w, 200) == 4 or get(w, 200) == 6)")
    begin = text.index("        if get(w, 8) == @hepta.hia.program.link-views.v1@:")
    end = text.index("        if get(w, 32) != 0:\n", begin)
    previous = text[begin:end]
    header = '''        if get(w, 8) == @hepta.hia.program.subviews.v1@:
            put(w, 200, 5)
            expect(s, w, @hepta.hia.program.subviews.v1@)
        else:
            if get(w, 8) == @hepta.hia.subview-compiler.v1@:
                put(w, 200, 6)
                put(w, 704, 192)
                put(w, 712, 2048)
                put(w, 720, 10000)
                put(w, 728, 16000)
                expect(s, w, @hepta.hia.subview-compiler.v1@)
            else:
'''
    text = text[:begin] + header + "".join("        " + line for line in previous.splitlines(keepends=True)) + text[end:]
    text = once(text, "and op != @borrow.mut@ and op != @call@",
                "and op != @borrow.mut@ and op != @borrow.read_range@ and op != @borrow.mut_range@ and op != @call@")
    anchor = "                if op >= @borrow.read@ and op <= @loan.end@:\n"
    begin = text.index(anchor)
    end = text.index("    if t != 0:\n", begin)
    previous = text[begin:end]
    text = text[:begin] + '''                if op == @borrow.read_range@ or op == @borrow.mut_range@:
                    subview_operation(w, op, n, a, at, t)
                else:
''' + "".join("    " + line for line in previous.splitlines(keepends=True)) + text[end:]
    text = once(text, "        if get(w, 256) == 0:\n            store_var(o, w, v, 0)\n",
                '''        if op == @borrow.read_range@ or op == @borrow.mut_range@:
            subview_result(o, w, v, a)
        if get(w, 256) == 0:
            store_var(o, w, v, 0)
''')
    text = once(text, "def instruction_effects(op:u64) -> u64:\n",
                "def instruction_effects(op:u64) -> u64:\n    if op == @borrow.read_range@ or op == @borrow.mut_range@:\n        return 8\n")
    helpers = HELPERS
    if control == "wrong-subview-pointer":
        helpers = once(helpers, "    load_var(o, w, 1, offset, 0)\n", "    emit_bytes(o, w, 13185352, 3)\n")
    if control == "wrong-subview-length":
        helpers = once(helpers, "    load_var(o, w, 0, size, 0)\n", "    load_var(o, w, 0, a, 1)\n")
    if control == "skip-subview-range-guard":
        helpers = once(helpers, "    bulk_range_guard(o, w, a, offset, size)\n", "")
    if control == "fresh-subview-root":
        helpers = once(helpers, "    loan_produce(w, v, a)\n", "    loan_produce(w, v, a)\n    put(w, CAPBASE + v * 24, v)\n")
    assert control is None or control in CONTROLS
    text += helpers
    for word in (PROFILE, COMPILER_PROFILE, *OPERATIONS):
        assert word not in words
        words[word] = max(words.values()) + 1
    return text, words, mapping, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--control", choices=CONTROLS)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    from tools.hia_selfhost_cli import _bytes
    args.output.mkdir(parents=True, exist_ok=False)
    text, words, mapping, rows = source(gen, _bytes, args.control)
    with patch.multiple(gen, SOURCE=text, W=words, **mapping):
        doc, names = gen.document()
    wire = render_assembly(doc).encode()
    assert wire.startswith(b"hia-asm.v1 hepta.hia.program.v8 selfhost\n")
    seed = wire.replace(b"hepta.hia.program.v8 selfhost\n", b"hepta.hia.program.v8 selfhost_exec\n", 1)
    successor = wire.replace(b"hepta.hia.program.v8 selfhost\n", (COMPILER_PROFILE + " selfhost_exec\n").encode(), 1)
    (args.output / "authoring-source.txt").write_text(text)
    (args.output / "candidate-core.hepta").write_bytes(wire)
    (args.output / "candidate-seed.hepta").write_bytes(seed)
    (args.output / "candidate-self.hepta").write_bytes(successor)
    shape = dict(functions=len(doc["functions"]), blocks=sum(len(f["blocks"]) for f in doc["functions"]),
                 instructions=sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),
                 source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
                 seed_sha256=hashlib.sha256(seed).hexdigest(), candidate_self_sha256=hashlib.sha256(successor).hexdigest(),
                 authoring_sha256=hashlib.sha256(text.encode()).hexdigest(), private_layout=rows,
                 function_names=names, compiled_control=args.control, machine_code_authored_by_python=False)
    (args.output / "authoring-report.json").write_text(json.dumps(shape, indent=2, sort_keys=True) + "\n")
    assert shape["functions"] <= 192 and shape["blocks"] <= 2048 and shape["instructions"] <= 10000 and len(wire) <= 1048576, shape
    print(json.dumps({key: shape[key] for key in ("functions", "blocks", "instructions", "source_bytes", "source_sha256")}))


if __name__ == "__main__":
    main()
