#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate constant-disjoint sibling-view compiler in ordinary HIA."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hia_link_subviews_overlay as subviews

PROFILE = "hepta.hia.program.disjoint.v1"
COMPILER_PROFILE = "hepta.hia.disjoint-compiler.v1"
COMPILER_INSTRUCTIONS = 10000
CONTROLS = ("ignore-static-overlap", "nonliteral-proof", "skip-static-overflow",
            "fresh-disjoint-root", "ignore-parent-loans", "wrong-subview-pointer",
            "skip-subview-range-guard", "skip-proof-reset")
once = subviews.once

HELPERS = r'''
def disjoint_record(w:mutbuf, v:u64, offset:u64, size:u64) -> u64:
    left = PROOF_BASE + offset * 24
    right = PROOF_BASE + size * 24
    if get(w, left) != 1 or get(w, right) != 1:
        return 0
    start = get(w, left + 8)
    count = get(w, right + 8)
    if count > 18446744073709551615 - start:
        return fail(w, 85)
    target = PROOF_BASE + v * 24
    put(w, target, 2)
    put(w, target + 8, start)
    put(w, target + 16, start + count)
    return 0

def disjoint_pair(w:mutbuf, left:u64, right:u64, parent:u64) -> u64:
    if get(w, 736) != 1 or parent == 0:
        return 0
    a = PROOF_BASE + left * 24
    b = PROOF_BASE + right * 24
    if get(w, a) != 2 or get(w, b) != 2 or get(w, CAPBASE + right * 24 + 8) != parent:
        return 0
    start_a = get(w, a + 8)
    end_a = get(w, a + 16)
    start_b = get(w, b + 8)
    end_b = get(w, b + 16)
    if start_a == end_a or start_b == end_b or end_a <= start_b or end_b <= start_a:
        return 1
    return 0
'''


def source(gen, byte_author, control=None):
    assert control is None or control in CONTROLS
    text, words, mapping, rows = subviews.source(gen, byte_author)
    # Retain all existing capacities. No old mode changes and no target
    # assembly or executable bytes are patched.
    begin = text.index("        if get(w, 8) == @hepta.hia.program.subviews.v1@:")
    end = text.index("        if get(w, 32) != 0:\n", begin)
    previous = text[begin:end]
    header = f'''        if get(w, 8) == @{COMPILER_PROFILE}@:
            put(w, 200, 6)
            put(w, 704, 192)
            put(w, 712, 2048)
            put(w, 720, {COMPILER_INSTRUCTIONS})
            put(w, 728, 16000)
            expect(s, w, @{COMPILER_PROFILE}@)
        else:
'''
    header = f'''        put(w, 736, 0)
        if get(w, 8) == @{PROFILE}@:
            put(w, 200, 5)
            put(w, 736, 1)
            expect(s, w, @{PROFILE}@)
        else:
''' + "".join("    " + line for line in header.splitlines(keepends=True))
    depth = "        "
    text = text[:begin] + header + "".join(depth + line for line in previous.splitlines(keepends=True)) + text[end:]
    proof = (rows[-1][2] + 15) & ~15
    assert proof + 2048 * 24 <= 2 << 20
    rows = [*rows, ("DISJOINT_PROOF", proof, proof + 2048 * 24)]
    # SSA definitions are unique within each function. Clear every proof
    # slot on every function/pass, including when workspace starts dirty.
    text = once(text, "    fill_range(w, VBASE, 32768, 0)\n",
                f"    fill_range(w, VBASE, 32768, 0)\n    if get(w, 736) == 1:\n        fill_range(w, {proof}, 49152, 0)\n")
    text = once(text, "        x = scalar_literal(s, w, t)\n", f'''        x = scalar_literal(s, w, t)
        if get(w, 736) == 1 and t == 2:
            put(w, {proof} + v * 24, 1)
            put(w, {proof} + v * 24 + 8, x)
''')
    text = once(text, "def loan_borrow(w:mutbuf, a:u64, t:u64) -> u64:\n",
                "def loan_borrow(w:mutbuf, a:u64, t:u64, proposed:u64) -> u64:\n")
    text = text.replace("loan_borrow(w, a, t)", "loan_borrow(w, a, t, 0)")
    old = """                if t == 7 or get(w, VBASE + i * 16) == 7:
                    return fail(w, 62)
"""
    text = once(text, old, """                if t == 7 or get(w, VBASE + i * 16) == 7:
                    if proposed == 0 or disjoint_pair(w, proposed - 1, i, a + 1) == 0:
                        return fail(w, 62)
""")
    old = """                    if variable(w, v) >= 7 or variable(w, other) >= 7:
                        return fail(w, 62)
"""
    text = once(text, old, """                    if variable(w, v) >= 7 or variable(w, other) >= 7:
                        if disjoint_pair(w, v, other, get(w, CAPBASE + v * 24 + 8)) == 0:
                            return fail(w, 62)
""")
    start = text.index("def subview_operation(")
    end = text.index("\ndef subview_result(", start)
    operation = text[start:end]
    operation = once(operation, "    return loan_borrow(w, a, t, 0)\n", """    if get(w, 736) == 1:
        value = get(w, 296)
        disjoint_record(w, value, get(w, ARGS + 8), get(w, ARGS + 16))
        return loan_borrow(w, a, t, value + 1)
    return loan_borrow(w, a, t, 0)
""")
    text = text[:start] + operation + text[end:]
    # This profile intentionally keeps derived loans inside one block.
    # Root parameters may still traverse the existing checked CFG rules.
    text = once(text, "def loan_transfer(w:mutbuf, bid:u64, n:u64) -> u64:\n    if get(w, 264) == 0:\n        return 0\n",
                "def loan_transfer(w:mutbuf, bid:u64, n:u64) -> u64:\n    if get(w, 264) == 0:\n        return 0\n    if get(w, 736) == 1 and get(w, 280) != 0:\n        return fail(w, 85)\n")
    text = once(text, "def returned_loan(w:mutbuf, v:u64, origin:u64) -> u64:\n",
                "def returned_loan(w:mutbuf, v:u64, origin:u64) -> u64:\n    if get(w, 736) == 1:\n        return fail(w, 85)\n")
    helpers = HELPERS.replace("PROOF_BASE", str(proof))
    if control == "ignore-static-overlap":
        helpers = once(helpers, "    if start_a == end_a or start_b == end_b or end_a <= start_b or end_b <= start_a:\n", "    if 1 == 1:\n")
    if control == "nonliteral-proof":
        helpers = once(helpers, "    if get(w, left) != 1 or get(w, right) != 1:\n        return 0\n", "")
    if control == "skip-static-overflow":
        helpers = once(helpers, "    if count > 18446744073709551615 - start:\n        return fail(w, 85)\n", "")
    if control == "fresh-disjoint-root":
        text = once(text, "    loan_produce(w, v, a)\n    # Offset <= extent,", "    loan_produce(w, v, a)\n    put(w, CAPBASE + v * 24, v)\n    # Offset <= extent,")
    if control == "ignore-parent-loans":
        text = once(text, "def loan_access(w:mutbuf, v:u64) -> u64:\n", "def loan_access(w:mutbuf, v:u64) -> u64:\n    if get(w, 736) == 1:\n        return 0\n")
    if control == "wrong-subview-pointer":
        text = once(text, "    load_var(o, w, 0, a, 0)\n    load_var(o, w, 1, offset, 0)\n    # add rax,rcx;",
                    "    load_var(o, w, 0, a, 0)\n    emit_bytes(o, w, 13185352, 3)\n    # add rax,rcx;")
    if control == "skip-subview-range-guard":
        text = once(text, "    bulk_range_guard(o, w, a, offset, size)\n", "")
    if control == "skip-proof-reset":
        text = once(text, f"    if get(w, 736) == 1:\n        fill_range(w, {proof}, 49152, 0)\n", "")
    text += helpers
    for word in (PROFILE, COMPILER_PROFILE):
        assert word not in words and len(word) <= 32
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
    for name, data in (("authoring-source.txt", text.encode()), ("candidate-core.hepta", wire),
                       ("candidate-seed.hepta", seed), ("candidate-self.hepta", successor)):
        (args.output / name).write_bytes(data)
    shape = dict(functions=len(doc["functions"]), blocks=sum(len(f["blocks"]) for f in doc["functions"]),
                 instructions=sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),
                 source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
                 seed_sha256=hashlib.sha256(seed).hexdigest(), candidate_self_sha256=hashlib.sha256(successor).hexdigest(),
                 authoring_sha256=hashlib.sha256(text.encode()).hexdigest(), private_layout=rows,
                 function_names=names, compiled_control=args.control,
                 machine_code_authored_by_python=False)
    (args.output / "authoring-report.json").write_text(json.dumps(shape, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: shape[key] for key in ("functions", "blocks", "instructions", "source_bytes", "source_sha256")}), flush=True)
    assert shape["functions"] <= 192 and shape["blocks"] <= 2048
    assert shape["instructions"] <= COMPILER_INSTRUCTIONS
    assert len(wire) <= 1048576


if __name__ == "__main__":
    main()
