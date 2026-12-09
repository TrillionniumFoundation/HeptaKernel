#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the isolated shared-atomic-view compiler as ordinary native HIA.

atomicbuf is a distinct, copyable, synchronous atomic capability. It is not a
mutable loan, and the inherited exclusive-loan rules are never relaxed. This
minimal target profile excludes every ordinary buffer type, so its public and
internal calls cannot mix atomic access with non-atomic borrowed access.
"""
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

PROFILE = "hepta.hia.program.atomics.v1"
COMPILER_PROFILE = "hepta.hia.atomic-compiler.v1"
CONTROLS = ("wrong-old", "wrong-desired", "wrong-width", "unlocked-cas",
            "skip-pointer-alignment", "skip-length-alignment", "skip-minimum-length",
            "skip-pointer-wrap", "skip-offset-alignment", "skip-range",
            "wrong-call-length", "wrong-export-length", "wrong-internal-length",
            "wrong-edge-length", "wrong-tail-length", "skip-profile-reset",
            "wrong-contract")
once = views.once

HELPER = r'''
def atomic_cmpxchg(o:mutbuf, w:mutbuf, count:u64, result:u64) -> u64:
    if get(w, 736) != 1 or count != 4 or result != 1 or get(w, 288) != 1:
        return fail(w, 86)
    view = get(w, ARGS)
    offset = get(w, ARGS + 8)
    expected = get(w, ARGS + 16)
    desired = get(w, ARGS + 24)
    if variable(w, view) != 17 or variable(w, offset) != 2 or variable(w, expected) != 1 or variable(w, desired) != 1:
        return fail(w, 86)
    # Every admission guard precedes the first shared-memory instruction.
    # RDX=base, RCX=length, RAX=offset, R9=checked exclusive endpoint.
    load_var(o, w, 2, view, 0)
    load_var(o, w, 1, view, 1)
    load_var(o, w, 0, offset, 0)
    # test dl,7; je +2; ud2
    emit_bytes(o, w, 3112727954834166, 7)
    # test cl,7; je +2; ud2
    emit_bytes(o, w, 3112727954833910, 7)
    # cmp rcx,8; jae +2; ud2
    emit_bytes(o, w, 796858352162931528, 8)
    # mov r9,rdx; add r9,rcx; jnc +2; ud2
    emit_bytes(o, w, 221007370619209, 6)
    emit_bytes(o, w, 185533043, 4)
    # test al,7; je +2; ud2
    emit_bytes(o, w, 12159093573544, 6)
    # sub rcx,8; cmp rax,rcx; jbe +2; ud2
    emit_bytes(o, w, 149521224, 4)
    emit_bytes(o, w, 3112728001001800, 7)
    # add rdx,rax. The checks prove base+offset+8 <= base+length <= U64_MAX.
    emit_bytes(o, w, 12714312, 3)
    load_var(o, w, 0, expected, 0)
    load_var(o, w, 1, desired, 0)
    # lock cmpxchg qword ptr [rdx],rcx; RAX is the actual observed old u64.
    emit_bytes(o, w, 45920241904, 5)
    return 0
'''


def source(gen, byte_author, control=None):
    assert control is None or control in CONTROLS
    text, words, mapping, rows = views.source(gen, byte_author)
    begin = text.index("        if get(w, 8) == @hepta.hia.program.link-views.v1@:")
    end = text.index("        if get(w, 32) != 0:\n", begin)
    retained = text[begin:end]
    header = f'''        put(w, 736, 0)
        if get(w, 8) == @{PROFILE}@:
            put(w, 200, 3)
            put(w, 736, 1)
            expect(s, w, @{PROFILE}@)
        else:
            if get(w, 8) == @{COMPILER_PROFILE}@:
                put(w, 200, 4)
                put(w, 704, 192)
                put(w, 712, 2048)
                put(w, 720, 10000)
                put(w, 728, 16000)
                expect(s, w, @{COMPILER_PROFILE}@)
            else:
'''
    text = text[:begin] + header + "".join("        " + line for line in retained.splitlines(keepends=True)) + text[end:]
    text = once(text, "    if v >= 2048 or t == 0 or t > 16:\n", "    if v >= 2048 or t == 0 or t > 17 or (t == 17 and get(w, 736) != 1):\n")
    text = once(text, "def read_type(s:readbuf, w:mutbuf) -> u64:\n", '''def read_type(s:readbuf, w:mutbuf) -> u64:
    if get(w, 8) == @atomicbuf@:
        next_token(s, w)
        if get(w, 736) != 1:
            return fail(w, 86)
        return 17
    if get(w, 736) == 1 and get(w, 8) >= @readbuf@ and get(w, 8) <= @chain@:
        return fail(w, 86)
''')
    # Atomic descriptors only arise as parameters and CFG transfers. No
    # instruction constructs one; result-type admission also excludes tag17.
    text = once(text, "    t = get(w, 304)\n    expect(s, w, 61)\n", "    t = get(w, 304)\n    if t == 17:\n        return fail(w, 86)\n    expect(s, w, 61)\n")
    text = once(text, "    if op == @select@:\n", "    if op == @atomic.cmpxchg64@:\n        return atomic_cmpxchg(o, w, n, t)\n    if op == @select@:\n")
    text = once(text, "def instruction_effects(op:u64) -> u64:\n", "def instruction_effects(op:u64) -> u64:\n    if op == @atomic.cmpxchg64@:\n        return 46\n")
    old = '''        if token != @alloc@:
            if token < @read@ or token > @trap@:
                return fail(w, 65)
            flag = 2 << (token - @read@)
'''
    text = once(text, old, '''        if token == @atomic@:
            if get(w, 736) != 1:
                return fail(w, 86)
            flag = 32
        else:
            if token != @alloc@:
                if token < @read@ or token > @trap@:
                    return fail(w, 65)
                flag = 2 << (token - @read@)
''')
    # These are descriptor-width decisions, not ownership/loan decisions.
    # Keep resource_type(), loan_call(), loan_transfer(), and loan_access()
    # unchanged. Tag17 is shared and can appear more than once in a call/edge.
    width_sites = (
        ("            if t >= 6 and t <= 9:\n                mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16 + 8)", "            if (t >= 6 and t <= 9) or t == 17:\n                mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16 + 8)"),
        ("        if t >= 6 and t <= 9:\n            mem(o, w, 139, 0, 7, i * 16 + 8)", "        if (t >= 6 and t <= 9) or t == 17:\n            mem(o, w, 139, 0, 7, i * 16 + 8)"),
        ("    if t >= 6 and t <= 9:\n        load_var(o, w, 0, v, 1)", "    if (t >= 6 and t <= 9) or t == 17:\n        load_var(o, w, 0, v, 1)"),
        ("                        if resource_type(get(w, fb + 48 + i * 8)) == 1:", "                        if resource_type(get(w, fb + 48 + i * 8)) == 1 or get(w, fb + 48 + i * 8) == 17:"),
        ("    if t == 6 or t == 7:\n        return 1\n    if scalar_type(t)", "    if t == 6 or t == 7 or t == 17:\n        return 1\n    if scalar_type(t)"),
        ("        if t == 6 or t == 7:\n            words = words + 1", "        if t == 6 or t == 7 or t == 17:\n            words = words + 1"),
        ("        if typ == 6 or typ == 7:\n            load_var(o, w, 0, arg, 1)", "        if typ == 6 or typ == 7 or typ == 17:\n            load_var(o, w, 0, arg, 1)"),
        ("        if typ == 6 or typ == 7:\n            view_from_register(o, w, lane)", "        if typ == 6 or typ == 7 or typ == 17:\n            view_from_register(o, w, lane)"),
    )
    for old, new in width_sites:
        text = once(text, old, new)
    old_magic = int.from_bytes(b"HIALVW01", "little")
    new_magic = int.from_bytes(b"HIALAV01", "little")
    text = once(text, f"        emit8(o, w, {old_magic})\n", f"        if get(w, 736) == 1:\n            emit8(o, w, {new_magic})\n        else:\n            emit8(o, w, {old_magic})\n")
    text = once(text, "    if get(w, 200) == 3:\n        emit8(o, w, 1)\n", "    if get(w, 200) == 3:\n        if get(w, 736) == 1:\n            emit8(o, w, 2)\n        else:\n            emit8(o, w, 1)\n")
    helper = HELPER
    controls = {
        "wrong-old": ("    emit_bytes(o, w, 45920241904, 5)\n", "    emit_bytes(o, w, 45920241904, 5)\n    emit_bytes(o, w, 12595528, 3)\n"),
        "wrong-desired": ("    emit_bytes(o, w, 45920241904, 5)\n", "    emit_bytes(o, w, 32605000, 4)\n    emit_bytes(o, w, 45920241904, 5)\n"),
        "wrong-width": ("    emit_bytes(o, w, 45920241904, 5)\n", "    emit_bytes(o, w, 179376112, 4)\n"),
        "unlocked-cas": ("    emit_bytes(o, w, 45920241904, 5)\n", "    emit_bytes(o, w, 179375944, 4)\n"),
        "skip-pointer-alignment": ("    emit_bytes(o, w, 3112727954834166, 7)\n", ""),
        "skip-length-alignment": ("    emit_bytes(o, w, 3112727954833910, 7)\n", ""),
        "skip-minimum-length": ("    emit_bytes(o, w, 796858352162931528, 8)\n", ""),
        "skip-pointer-wrap": ("    emit_bytes(o, w, 185533043, 4)\n", ""),
        "skip-offset-alignment": ("    emit_bytes(o, w, 12159093573544, 6)\n", ""),
        "skip-range": ("    emit_bytes(o, w, 3112728001001800, 7)\n", ""),
    }
    if control in controls:
        helper = once(helper, *controls[control])
    text += helper
    mutations = {
        "wrong-call-length": ("            load_var(o, w, 0, arg, 1)\n", "            load_var(o, w, 0, arg, 0)\n"),
        "wrong-export-length": ("            view_from_register(o, w, lane)\n", "            view_from_register(o, w, lane - 1)\n"),
        "wrong-internal-length": ("        load_var(o, w, 0, v, 1)\n        mem(o, w, 137, 0, 5, 0 - frame(w) + i * 16 + 8)\n", "        load_var(o, w, 0, v, 0)\n        mem(o, w, 137, 0, 5, 0 - frame(w) + i * 16 + 8)\n"),
        "wrong-edge-length": ("                mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16 + 8)\n                store_var(o, w, v, 1)", "                mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16)\n                store_var(o, w, v, 1)"),
        "wrong-tail-length": ("                            mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16 + 8)\n", "                            mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16)\n"),
        "skip-profile-reset": ("        put(w, 736, 0)\n", ""),
        "wrong-contract": ("            emit8(o, w, 2)\n        else:\n            emit8(o, w, 1)\n", "            emit8(o, w, 1)\n        else:\n            emit8(o, w, 1)\n"),
    }
    if control in mutations:
        text = once(text, *mutations[control])
    for word in (PROFILE, COMPILER_PROFILE, "atomicbuf", "atomic", "atomic.cmpxchg64"):
        assert word not in words
        words[word] = max(words.values()) + 1
    return text, words, mapping, [*rows, ("ATOMIC_PROFILE_FLAG", 736, 744)]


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
                 function_names=names, compiled_control=args.control,
                 machine_code_authored_by_python=False, atomic_type=17, atomic_contract=2)
    (args.output / "authoring-report.json").write_text(json.dumps(shape, indent=2, sort_keys=True) + "\n")
    assert shape["functions"] <= 192 and shape["blocks"] <= 2048 and shape["instructions"] <= 10000 and len(wire) <= 1048576, shape
    print(json.dumps({key: shape[key] for key in ("functions", "blocks", "instructions", "source_bytes", "source_sha256")}))


if __name__ == "__main__":
    main()
