#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the separate typed borrowed-view linker compiler as ordinary HIA."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hia_link_scalar_overlay as scalar

PROFILE = "hepta.hia.program.link-views.v1"
COMPILER_PROFILE = "hepta.hia.view-link-compiler.v1"
once = scalar.once


HELPERS = r'''
def view_parameter(t:u64) -> u64:
    if t == 6 or t == 7:
        return 1
    if scalar_type(t) == 1 and t != 16:
        return 1
    return 0

def view_signature(w:mutbuf, params:u64, count:u64) -> u64:
    if count > 6:
        return fail(w, 83)
    i = 0
    words = 0
    t = 0
    while i < count:
        t = get(w, params + i * 8)
        if view_parameter(t) != 1:
            return fail(w, 83)
        words = words + 1
        if t == 6 or t == 7:
            words = words + 1
        if words > 6:
            return fail(w, 83)
        i = i + 1
    return 0

def view_to_register(o:mutbuf, w:mutbuf, lane:u64) -> u64:
    if lane == 0:
        emit_bytes(o, w, 13076808, 3)
    if lane == 1:
        emit_bytes(o, w, 13011272, 3)
    if lane == 2:
        emit_bytes(o, w, 12749128, 3)
    if lane == 3:
        emit_bytes(o, w, 12683592, 3)
    if lane == 4:
        emit_bytes(o, w, 12618057, 3)
    if lane == 5:
        emit_bytes(o, w, 12683593, 3)
    return 0

def view_from_register(o:mutbuf, w:mutbuf, lane:u64) -> u64:
    if lane == 0:
        emit_bytes(o, w, 16288072, 3)
    if lane == 1:
        emit_bytes(o, w, 15763784, 3)
    if lane == 2:
        emit_bytes(o, w, 13666632, 3)
    if lane == 3:
        emit_bytes(o, w, 13142344, 3)
    if lane == 4:
        emit_bytes(o, w, 12618060, 3)
    if lane == 5:
        emit_bytes(o, w, 13142348, 3)
    return 0

def view_link_call(s:readbuf, o:mutbuf, w:mutbuf, index:u64, count:u64) -> u64:
    if get(w, 200) != 3 or index >= get(w, 672):
        return fail(w, 83)
    record = IMPORT_BASE + index * 160
    if count != get(w, record + 24) or get(w, 288) != get(w, record + 40) or get(w, 304) != get(w, record + 32):
        return fail(w, 83)
    require_effects(w, get(w, record + 48))
    view_signature(w, record + 64, count)
    i = 0
    lane = 0
    arg = 0
    typ = 0
    while i < count:
        arg = get(w, ARGS + i * 8)
        typ = get(w, record + 64 + i * 8)
        if variable(w, arg) != typ:
            return fail(w, 83)
        load_var(o, w, 0, arg, 0)
        normalize(o, w, typ)
        view_to_register(o, w, lane)
        lane = lane + 1
        if typ == 6 or typ == 7:
            load_var(o, w, 0, arg, 1)
            view_to_register(o, w, lane)
            lane = lane + 1
        i = i + 1
    if get(w, 40) != 0:
        return 0
    put(w, record + 56, get(w, record + 56) + 1)
    if get(w, 48) > 0:
        put(w, 680, get(w, 680) + 1)
        emit(o, w, 232)
        relocation(o, w, 5, index)
    if get(w, 288) == 1:
        typ = get(w, 304)
        normalize(o, w, typ)
        define(w, get(w, 296), typ)
        if get(w, 40) != 0:
            return 0
        store_var(o, w, get(w, 296), 0)
    expect(s, w, 10)
    return 0

def view_export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:
    f = get(w, record + 24)
    fb = FBASE + f * FSTRIDE
    count = get(w, fb + 24)
    frame_size = (count + 4) * 16
    put(w, record + 32, get(w, 56))
    emit_bytes(o, w, 3850979413, 4)
    emit_bytes(o, w, 15499592, 3)
    emit4(o, w, frame_size)
    i = 0
    lane = 0
    typ = 0
    while i < count:
        typ = get(w, fb + 48 + i * 8)
        view_from_register(o, w, lane)
        normalize(o, w, typ)
        mem(o, w, 137, 0, 5, 0 - frame_size + i * 16)
        lane = lane + 1
        if typ == 6 or typ == 7:
            view_from_register(o, w, lane)
            mem(o, w, 137, 0, 5, 0 - frame_size + i * 16 + 8)
            lane = lane + 1
        i = i + 1
    mem(o, w, 141, 7, 5, 0 - frame_size)
    mem(o, w, 141, 6, 5, 18446744073709551552)
    emit(o, w, 232)
    relocation(o, w, 1, f)
    if get(w, fb + 184) == 0:
        emit_bytes(o, w, 49201, 2)
    else:
        mem(o, w, 139, 0, 5, 18446744073709551552)
        normalize(o, w, get(w, fb + 32))
    emit_bytes(o, w, 50121, 2)
    put(w, record + 40, get(w, 56) - get(w, record + 32))
    return 0
'''


def source(gen, byte_author, control=None):
    text, words, mapping, rows = scalar.source(gen, byte_author)
    anchor = "        if get(w, 8) == @hepta.hia.program.link-scalar.v1@:"
    text = once(text, anchor, '''        if get(w, 8) == @hepta.hia.program.link-views.v1@:
            put(w, 200, 3)
            expect(s, w, @hepta.hia.program.link-views.v1@)
        else:
            if get(w, 8) == @hepta.hia.view-link-compiler.v1@:
                put(w, 200, 4)
                put(w, 704, 192)
                put(w, 712, 2048)
                put(w, 720, 10000)
                put(w, 728, 16000)
                expect(s, w, @hepta.hia.view-link-compiler.v1@)
            else:
                if get(w, 8) == @hepta.hia.program.link-scalar.v1@:''')
    begin = text.index("                if get(w, 8) == @hepta.hia.program.link-scalar.v1@:")
    last = "                expect(s, w, @hepta.hia.program.v8@)\n"
    end = text.index(last, begin) + len(last)
    # The retained scalar/Core branch is nested two additional levels.
    prefix, branch, suffix = text[:begin], text[begin:end], text[end:]
    lines = branch.splitlines(keepends=True)
    text = prefix + lines[0] + "".join("        " + line if line.strip() else line for line in lines[1:]) + suffix
    for old, new in (
        ("        read_exports(s, w)\n", "        if get(w, 200) == 3 and get(w, 232) != 1:\n            return 4294967295\n        read_exports(s, w)\n"),
        ("        if get(w, 200) == 1:\n            if get(w, 232)", "        if get(w, 200) == 1 or get(w, 200) == 3:\n            if get(w, 232)"),
        ("        if get(w, 200) == 2 and get(w, 640) != 0:", "        if (get(w, 200) == 2 or get(w, 200) == 4) and get(w, 640) != 0:"),
        ("        if get(w, 200) == 1:\n            if lookup_identifier", "        if get(w, 200) == 1 or get(w, 200) == 3:\n            if lookup_identifier"),
        ("                if get(w, 200) == 1:\n                    external", "                if get(w, 200) == 1 or get(w, 200) == 3:\n                    external"),
        ("            if x >= 256 and get(w, 200) == 1:", "            if x >= 256 and (get(w, 200) == 1 or get(w, 200) == 3):"),
        ("def link_call(s:readbuf, o:mutbuf, w:mutbuf, index:u64, count:u64) -> u64:\n", "def link_call(s:readbuf, o:mutbuf, w:mutbuf, index:u64, count:u64) -> u64:\n    if get(w, 200) == 3:\n        return view_link_call(s, o, w, index, count)\n"),
        ("def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:\n", "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:\n    if get(w, 200) == 3:\n        return view_export_wrapper(o, w, record)\n"),
        ("    if get(w, 200) == 1:\n        return link_finish", "    if get(w, 200) == 1 or get(w, 200) == 3:\n        return link_finish"),
    ):
        text = once(text, old, new)
    text = once(text, "            if scalar_type(typ) != 1 or typ == 16:\n                return fail(w, 80)", '''            if get(w, 200) == 3:
                if view_parameter(typ) != 1:
                    return fail(w, 83)
            else:
                if scalar_type(typ) != 1 or typ == 16:
                    return fail(w, 80)''')
    text = once(text, "        put(w, record + 24, arity)\n", "        put(w, record + 24, arity)\n        if get(w, 200) == 3:\n            view_signature(w, record + 64, arity)\n")
    text = once(text, "        j = 0\n        while j < get(w, fb + 24):\n            if scalar_type(get(w, fb + 48 + j * 8)) == 0 or get(w, fb + 48 + j * 8) == 16:\n                return fail(w, 68)\n            j = j + 1", '''        if get(w, 200) == 3:
            view_signature(w, fb + 48, get(w, fb + 24))
        else:
            j = 0
            while j < get(w, fb + 24):
                if scalar_type(get(w, fb + 48 + j * 8)) == 0 or get(w, fb + 48 + j * 8) == 16:
                    return fail(w, 68)
                j = j + 1''')
    magic = int.from_bytes(b"HIALNK01", "little")
    text = once(text, f"    emit8(o, w, {magic})\n", f"    if get(w, 200) == 3:\n        emit8(o, w, {int.from_bytes(b'HIALVW01', 'little')})\n    else:\n        emit8(o, w, {magic})\n")
    text = once(text, "    emit8(o, w, calls)\n    emit8(o, w, 0)\n", "    emit8(o, w, calls)\n    if get(w, 200) == 3:\n        emit8(o, w, 1)\n    else:\n        emit8(o, w, 0)\n")
    values, _ = scalar.layout(gen)
    helpers = HELPERS.replace("IMPORT_BASE", str(values["IMPORTS"]))
    if control == "wrong-call-length":
        helpers = once(helpers, "            load_var(o, w, 0, arg, 1)\n", "            load_var(o, w, 0, arg, 0)\n")
    if control == "wrong-export-length":
        helpers = once(helpers, "            view_from_register(o, w, lane)\n", "            view_from_register(o, w, lane - 1)\n")
    text += helpers
    if control == "wrong-contract":
        text = once(text, "    if get(w, 200) == 3:\n        emit8(o, w, 1)\n", "    if get(w, 200) == 3:\n        emit8(o, w, 2)\n")
    if control == "wrong-view-type":
        text = once(text, "            emit8(o, w, get(w, params + i * 8))\n", "            if get(w, 200) == 3 and get(w, params + i * 8) == 7:\n                emit8(o, w, 6)\n            else:\n                emit8(o, w, get(w, params + i * 8))\n")
    if control == "overflow-register-lanes":
        text = once(text, "            emit8(o, w, get(w, params + i * 8))\n", "            if get(w, 200) == 3 and get(w, params + i * 8) == 1:\n                emit8(o, w, 6)\n            else:\n                emit8(o, w, get(w, params + i * 8))\n")
    if control == "wrong-relocation-addend":
        anchor = """                emit8(o, w, ((get(w, FIXBASE + i * 24 + 16) + count + 2) << 32) | 4)
                emit8(o, w, 18446744073709551612)"""
        text = once(text, anchor, anchor.replace("18446744073709551612", "18446744073709551611"))
    if control == "wrong-metadata-call-count":
        text = once(text, "        calls = get(w, record + 56)\n", "        calls = get(w, record + 56) + 1\n")
    if control == "skip-import-loans":
        text = once(text, "            loan_call(w, n)\n", "            if get(w, 200) != 3:\n                loan_call(w, n)\n")
    for word in (PROFILE, COMPILER_PROFILE):
        assert word not in words
        words[word] = max(words.values()) + 1
    return text, words, mapping, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--control", choices=("wrong-call-length", "wrong-export-length", "wrong-contract", "wrong-view-type", "skip-import-loans", "overflow-register-lanes", "wrong-relocation-addend", "wrong-metadata-call-count"))
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    from tools.hia_selfhost_cli import _bytes
    args.output.mkdir(exist_ok=False)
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
                 machine_code_authored_by_python=False)
    assert shape["functions"] <= 192 and shape["blocks"] <= 2048 and shape["instructions"] <= 10000 and len(wire) <= 1048576, shape
    (args.output / "authoring-report.json").write_text(json.dumps(shape, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: shape[key] for key in ("functions", "blocks", "instructions", "source_bytes", "source_sha256")}))


if __name__ == "__main__":
    main()
