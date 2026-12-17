#!/usr/bin/env python3
"""Author ordinary HIA compiler source; never create or patch machine code."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

PROFILE = "hepta.hia.program.link-scalar.v1"
COMPILER_PROFILE = "hepta.hia.link-compiler.v1"


def once(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new, 1)


def layout(gen):
    cursor = gen.FBASE
    rows = [("state", 0, cursor)]
    values = {}
    def reserve(name, size):
        nonlocal cursor
        cursor = (cursor + 15) & ~15
        values[name] = cursor
        rows.append((name, cursor, cursor + size))
        cursor += size
    reserve("FBASE", 192 * gen.FSTRIDE)
    reserve("BBASE", 2048 * gen.BSTRIDE)
    reserve("VBASE", 2048 * 16)
    reserve("ARGS", 1024)
    reserve("FIXBASE", 16000 * 24)
    reserve("CBASE", 192 * 192)
    reserve("CSTATE", 192 * 8)
    reserve("CAPBASE", 2048 * 24)
    reserve("KBASE", 2048)
    reserve("CAPTMP", 16)
    reserve("QBASE", 256 * 8)
    reserve("ORIGINBASE", 2048)
    reserve("BLOCKORIGIN", 2048 * 16)
    reserve("VALUE_NAMES", 2048 * 24)
    reserve("BLOCK_NAMES", 256 * 24)
    reserve("EXPORTS", 128 * 48)
    reserve("IMPORTS", 64 * 160)
    assert cursor < 2 << 20
    return values, rows


HELPERS = r'''
def link_read_imports(s:readbuf, w:mutbuf) -> u64:
    put(w, 672, 0)
    put(w, 680, 0)
    count = 0
    record = 0
    arity = 0
    typ = 0
    results = 0
    effect = 0
    while get(w, 8) == @import@ and get(w, 40) == 0:
        if count >= 64:
            return fail(w, 80)
        next_token(s, w)
        separated(w)
        if get(w, 32) != 0:
            return fail(w, 80)
        identifier(s, w)
        if get(w, 40) != 0:
            return 0
        if export_loader_hook(s, get(w, 456), get(w, 464)) == 1:
            return fail(w, 80)
        if lookup_identifier(s, w, IMPORT_BASE, 160, count) != count:
            return fail(w, 80)
        record = IMPORT_BASE + count * 160
        fill_range(w, record, 160, 0)
        put(w, record, get(w, 456))
        put(w, record + 8, get(w, 464))
        put(w, record + 16, get(w, 472))
        next_token(s, w)
        adjacent(w)
        expect(s, w, 40)
        arity = 0
        while get(w, 8) != 41 and get(w, 40) == 0:
            if arity >= 6:
                return fail(w, 80)
            typ = read_type(s, w)
            if scalar_type(typ) != 1 or typ == 16:
                return fail(w, 80)
            put(w, record + 64 + arity * 8, typ)
            arity = arity + 1
            if get(w, 8) != 41:
                expect(s, w, 44)
                if get(w, 8) == 41:
                    return fail(w, 80)
        expect(s, w, 41)
        put(w, record + 24, arity)
        expect(s, w, 45)
        adjacent(w)
        expect(s, w, 62)
        expect(s, w, 40)
        results = 0
        typ = 0
        if get(w, 8) != 41:
            typ = read_type(s, w)
            if scalar_type(typ) != 1:
                return fail(w, 80)
            results = 1
        expect(s, w, 41)
        put(w, record + 32, typ)
        put(w, record + 40, results)
        separated(w)
        expect(s, w, @effects@)
        adjacent(w)
        expect(s, w, 40)
        effect = parse_effects(s, w)
        if (effect & 1) != 0:
            return fail(w, 80)
        put(w, record + 48, effect)
        expect(s, w, 10)
        count = count + 1
        put(w, 672, count)
        account_nodes(w, 8 + arity)
    return 0

def link_call(s:readbuf, o:mutbuf, w:mutbuf, index:u64, count:u64) -> u64:
    if get(w, 200) != 1 or index >= get(w, 672):
        return fail(w, 81)
    record = IMPORT_BASE + index * 160
    if count != get(w, record + 24) or get(w, 288) != get(w, record + 40) or get(w, 304) != get(w, record + 32):
        return fail(w, 81)
    require_effects(w, get(w, record + 48))
    i = 0
    arg = 0
    typ = 0
    while i < count:
        arg = get(w, ARGS + i * 8)
        typ = get(w, record + 64 + i * 8)
        if variable(w, arg) != typ:
            return fail(w, 81)
        load_var(o, w, 0, arg, 0)
        normalize(o, w, typ)
        if i == 0:
            emit_bytes(o, w, 13076808, 3)
        if i == 1:
            emit_bytes(o, w, 13011272, 3)
        if i == 2:
            emit_bytes(o, w, 12749128, 3)
        if i == 3:
            emit_bytes(o, w, 12683592, 3)
        if i == 4:
            emit_bytes(o, w, 12618057, 3)
        if i == 5:
            emit_bytes(o, w, 12683593, 3)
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

def link_abi_record(s:readbuf, o:mutbuf, w:mutbuf, kind:u64, record:u64, symbol:u64) -> u64:
    arity = 0
    result = 0
    effect = 0
    params = 0
    calls = 0
    if kind == 1:
        arity = get(w, record + 24)
        result = get(w, record + 32)
        effect = get(w, record + 48)
        params = record + 64
        calls = get(w, record + 56)
        if calls == 0:
            return fail(w, 82)
    else:
        f = FBASE + get(w, record + 24) * FSTRIDE
        arity = get(w, f + 24)
        result = get(w, f + 32)
        effect = get(w, f + 176)
        params = f + 48
    emit8(o, w, kind)
    emit8(o, w, get(w, record + 8))
    emit8(o, w, arity)
    emit8(o, w, result)
    emit8(o, w, effect)
    i = 0
    while i < 16:
        if i < arity:
            emit8(o, w, get(w, params + i * 8))
        else:
            emit8(o, w, 0)
        i = i + 1
    i = 0
    while i < 128:
        if i < get(w, record + 8):
            emit(o, w, byte(s, get(w, record) + i))
        else:
            emit(o, w, 0)
        i = i + 1
    emit8(o, w, symbol)
    emit8(o, w, calls)
    emit8(o, w, 0)
    return 0

def link_finish(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    if get(w, 48) == 0:
        return 0
    if get(w, 344) != 0:
        return fail(w, 82)
    count = get(w, 648)
    imports = get(w, 672)
    i = 0
    record = 0
    while i < count:
        export_wrapper(o, w, EXPORT_BASE + i * 48)
        i = i + 1
    text = get(w, 56) - 64
    align8(o, w)
    symbols = get(w, 56)
    emit8(o, w, 0)
    emit8(o, w, 0)
    emit8(o, w, 0)
    emit8(o, w, 281487861612544)
    emit8(o, w, 0)
    emit8(o, w, 0)
    string_size = 1
    i = 0
    while i < count:
        record = EXPORT_BASE + i * 48
        emit8(o, w, 281552286121984 + string_size)
        emit8(o, w, get(w, record + 32) - 64)
        emit8(o, w, get(w, record + 40))
        string_size = string_size + get(w, record + 8) + 1
        i = i + 1
    i = 0
    while i < imports:
        record = IMPORT_BASE + i * 160
        emit8(o, w, 77309411328 + string_size)
        emit8(o, w, 0)
        emit8(o, w, 0)
        string_size = string_size + get(w, record + 8) + 1
        i = i + 1
    strings = get(w, 56)
    emit(o, w, 0)
    i = 0
    j = 0
    while i < count + imports:
        record = EXPORT_BASE + i * 48
        if i >= count:
            record = IMPORT_BASE + (i - count) * 160
        j = 0
        while j < get(w, record + 8):
            emit(o, w, byte(s, get(w, record) + j))
            j = j + 1
        emit(o, w, 0)
        i = i + 1
    names = get(w, 56)
    LINK_SECTION_NAMES
    align8(o, w)
    relocs = get(w, 56)
    i = 0
    if get(w, 48) == 1:
        while i < get(w, 680):
            emit8(o, w, 0)
            emit8(o, w, 0)
            emit8(o, w, 0)
            i = i + 1
    else:
        while i < get(w, 224):
            if get(w, FIXBASE + i * 24 + 8) == 5:
                emit8(o, w, get(w, FIXBASE + i * 24) - 64)
                emit8(o, w, ((get(w, FIXBASE + i * 24 + 16) + count + 2) << 32) | 4)
                emit8(o, w, 18446744073709551612)
            i = i + 1
    abi = get(w, 56)
    emit8(o, w, LINK_MAGIC)
    emit8(o, w, 1)
    emit8(o, w, count + imports)
    emit8(o, w, 320)
    i = 0
    while i < count:
        link_abi_record(s, o, w, 2, EXPORT_BASE + i * 48, i + 2)
        i = i + 1
    i = 0
    while i < imports:
        link_abi_record(s, o, w, 1, IMPORT_BASE + i * 160, count + i + 2)
        i = i + 1
    headers = get(w, 56)
    if get(w, 48) == 2:
        put(o, 40, headers)
        write4(o, 60, 262152)
    elf_section(o, w, 0, 0, 0, 0, 0, 0, 0)
    elf_section(o, w, 4294967297, 6, 64, text, 0, 16, 0)
    elf_section(o, w, 8589934599, 0, symbols, (count + imports + 2) * 24, 8589934595, 8, 24)
    elf_section(o, w, 12884901903, 0, strings, string_size, 0, 1, 0)
    elf_section(o, w, 12884901911, 0, names, LINK_NAMES_SIZE, 0, 1, 0)
    elf_section(o, w, 4294967329, 0, names + LINK_NAMES_SIZE, 0, 0, 1, 0)
    elf_section(o, w, 17179869233, 0, relocs, get(w, 680) * 24, 4294967298, 8, 24)
    elf_section(o, w, 4294967356, 0, abi, 32 + (count + imports) * 320, 0, 8, 0)
    return 0
'''


def source(gen, _bytes):
    values, rows = layout(gen)
    text = gen.SOURCE
    text = once(text, "if n < 1048576:", "if n < 2097152:")
    mmap = "31 ff be 00 00 30 00 ba 03 00 00 00 41 ba 22 00 00 00 49 c7 c0 ff ff ff ff 45 31 c9 b8 09 00 00 00 0f 05 48 3d 01 f0 ff ff"
    text = once(text, _bytes(mmap), _bytes(mmap.replace("be 00 00 30 00", "be 00 00 40 00")))
    call = "4c 89 e7 4c 89 ee 49 8d 94 24 00 00 10 00 b9 00 00 10 00 4d 8d 84 24 00 00 20 00 41 b9 00 00 10 00 e8"
    text = once(text, _bytes(call), _bytes(call.replace("41 b9 00 00 10 00", "41 b9 00 00 20 00")))
    text = once(text, "fill_range(w, CBASE, 17408, 0)", "fill_range(w, CBASE, 38400, 0)")
    text = once(text, "fill_range(w, KBASE, 1536, 0)", "fill_range(w, KBASE, 2048, 0)")
    for old, new in (("f != get(w, 64) or f >= 128", "f != get(w, 64) or f >= get(w, 704)"),
                     ("if f >= 128:", "if f >= get(w, 704):"),
                     ("if x >= 128:", "if x >= get(w, 704):"),
                     ("CBASE + get(w, 72) * 128 + x", "CBASE + get(w, 72) * 192 + x"),
                     ("while target < 128:", "while target < get(w, 704):"),
                     ("CBASE + f * 128 + target", "CBASE + f * 192 + target"),
                     ("get(w, 80) >= 1536", "get(w, 80) >= get(w, 712)"),
                     ("bid >= 1536", "bid >= get(w, 712)"),
                     ("get(w, 112) >= MAX_INSTRUCTIONS", "get(w, 112) >= get(w, 720)"),
                     ("n >= MAX_RELOCATIONS", "n >= get(w, 728)")):
        text = once(text, old, new)
    text = once(text, "        expect(s, w, @hepta.hia.program.v8@)", '''        put(w, 704, 128)
        put(w, 712, 1536)
        put(w, 720, 8192)
        put(w, 728, 12000)
        if get(w, 8) == @hepta.hia.program.link-scalar.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.link-scalar.v1@)
        else:
            if get(w, 8) == @hepta.hia.link-compiler.v1@:
                put(w, 200, 2)
                put(w, 704, 192)
                put(w, 712, 2048)
                put(w, 720, 10000)
                put(w, 728, 16000)
                expect(s, w, @hepta.hia.link-compiler.v1@)
            else:
                expect(s, w, @hepta.hia.program.v8@)''')
    text = once(text, "        read_exports(s, w)", '''        read_exports(s, w)
        if get(w, 200) == 1:
            if get(w, 232) != 1 or get(w, 640) != 1:
                return 4294967295
            link_read_imports(s, w)
        if get(w, 200) == 2 and get(w, 640) != 0:
            return 4294967295''')
    text = once(text, "    effects = parse_effects(s, w)", '''    effects = parse_effects(s, w)
    if get(w, 200) != 0 and (effects & 1) != 0:
        return fail(w, 80)''')
    text = once(text, "    if definition == 1:\n        f = get(w, 64)", '''    if definition == 1:
        if get(w, 200) == 1:
            if lookup_identifier(s, w, IMPORT_BASE, 160, get(w, 672)) != get(w, 672):
                return fail(w, 80)
        f = get(w, 64)''')
    text = once(text, "            if f == get(w, 1024):\n                return fail(w, 23)", '''            if f == get(w, 1024):
                if get(w, 200) == 1:
                    external = lookup_identifier(s, w, IMPORT_BASE, 160, get(w, 672))
                    if external < get(w, 672):
                        next_token(s, w)
                        return 256 + external
                return fail(w, 23)''')
    text = once(text, "            expect(s, w, 125)\n            if x >= get(w, 704):", '''            expect(s, w, 125)
            if x >= 256 and get(w, 200) == 1:
                return link_call(s, o, w, x - 256, n)
            if x >= get(w, 704):''')
    text = once(text, "        if kind != 3:", "        if kind != 3 and kind != 5:")
    text = once(text, "        fb = FBASE + f * FSTRIDE\n        if get(w, fb + 184) > 1:", '''        fb = FBASE + f * FSTRIDE
        if get(w, 200) == 1 and get(w, fb + 24) > 6:
            return fail(w, 80)
        if get(w, fb + 184) > 1:''')
    text = once(text, "def exports_finish(s:readbuf, o:mutbuf, w:mutbuf) -> u64:\n", '''def exports_finish(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    if get(w, 200) == 1:
        return link_finish(s, o, w)
''')
    for old, key in ((955152, "VALUE_NAMES"), (1004304, "BLOCK_NAMES"), (1010448, "EXPORTS")):
        assert str(old) in text
        text = text.replace(str(old), str(values[key]))
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
    assert names.index(b".hia.abi") == 60
    helpers = HELPERS.replace("LINK_SECTION_NAMES", "\n    ".join(
        f"emit_bytes(o, w, {int.from_bytes(names[i:i+8], 'little')}, {len(names[i:i+8])})"
        for i in range(0, len(names), 8)))
    helpers = helpers.replace("LINK_NAMES_SIZE", str(len(names))).replace("LINK_MAGIC", str(int.from_bytes(b"HIALNK01", "little")))
    text += helpers
    text = text.replace("IMPORT_BASE", str(values["IMPORTS"])).replace("EXPORT_BASE", str(values["EXPORTS"]))
    words = dict(gen.W)
    for word in (PROFILE, COMPILER_PROFILE, "import"):
        assert word not in words
        words[word] = max(words.values()) + 1
    mapping = {key: value for key, value in values.items() if hasattr(gen, key)}
    return text, words, mapping, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="Clean locked Core Hepta checkout")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--control", choices=("wrong-relocation-addend", "wrong-metadata-symbol", "wrong-metadata-name", "wrong-metadata-call-count"))
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    from tools.hia_selfhost_cli import _bytes
    args.output.mkdir(exist_ok=False)
    text, words, mapping, rows = source(gen, _bytes)
    if args.control == "wrong-relocation-addend":
        anchor = """                emit8(o, w, ((get(w, FIXBASE + i * 24 + 16) + count + 2) << 32) | 4)
                emit8(o, w, 18446744073709551612)"""
        text = once(text, anchor, anchor.replace("18446744073709551612", "18446744073709551611"))
    if args.control == "wrong-metadata-symbol":
        text = once(text, "    emit8(o, w, symbol)\n", "    emit8(o, w, symbol + 1)\n")
    if args.control == "wrong-metadata-name":
        anchor = """        if i < get(w, record + 8):
            emit(o, w, byte(s, get(w, record) + i))
        else:
            emit(o, w, 0)"""
        text = once(text, anchor, anchor.replace("emit(o, w, byte(s, get(w, record) + i))", "emit(o, w, byte(s, get(w, record) + i) ^ 1)"))
    if args.control == "wrong-metadata-call-count":
        text = once(text, "        calls = get(w, record + 56)\n", "        calls = get(w, record + 56) + 1\n")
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
                 candidate_self_sha256=hashlib.sha256(successor).hexdigest(),
                 authoring_sha256=hashlib.sha256(text.encode()).hexdigest(), private_layout=rows, function_names=names,
                 compiled_control=args.control,
                 base_commit="f33d8da316de8fdf27b504371f1a5310997ff548", machine_code_authored_by_python=False)
    assert shape["functions"] <= 192 and shape["blocks"] <= 2048 and shape["instructions"] <= 10000 and len(wire) <= 1048576, shape
    (args.output / "authoring-report.json").write_text(json.dumps(shape, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: shape[key] for key in ("functions", "blocks", "instructions", "source_bytes", "source_sha256")}))


if __name__ == "__main__":
    main()
