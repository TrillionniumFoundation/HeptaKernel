#!/usr/bin/env python3
"""Author a closed ordinary HIA ELF/signature prelink gate, not machine bytes."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


SOURCE = r'''
def compile(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(o) != 256 or length(w) != 65536:
        return 1
    if length(s) < 32 or length(s) > 16777216:
        return 2
    if uint(s, 0, 8) != LIST_MAGIC:
        return 2
    count = uint(s, 8, 8)
    if count == 0 or count > 16 or within(length(s), 16, count * 16) == 0:
        return 2
    fill_range(w, 0, 65536, 0)
    put(w, 16, count)
    cursor = 16 + count * 16
    i = 0
    start = 0
    size = 0
    result = 0
    while i < count:
        start = uint(s, 16 + i * 16, 8)
        size = uint(s, 24 + i * 16, 8)
        if start != cursor or size < 64 or size > 1048576 or within(length(s), start, size) == 0:
            return 2
        result = object_header(s, w, 256 + i * 192, start, size)
        if result != 0:
            return result
        cursor = cursor + size
        i = i + 1
    if cursor != length(s):
        return 2
    result = resolve(s, w)
    if result != 0:
        return result
    result = topology(w)
    if result != 0:
        return result
    fill_range(o, 0, 256, 0)
    put(o, 0, OK_MAGIC)
    put(o, 8, count)
    put(o, 16, get(w, 0))
    put(o, 24, get(w, 8))
    i = 0
    while i < count:
        put(o, 32 + i * 8, get(w, 42000 + i * 8))
        i = i + 1
    return 0

def within(total:u64, start:u64, size:u64) -> u64:
    if start <= total:
        if size <= total - start:
            return 1
    return 0

def uint(s:readbuf, at:u64, size:u64) -> u64:
    if size > 8 or within(length(s), at, size) == 0:
        return 0
    value = 0
    i = 0
    while i < size:
        value = value | (byte(s, at + i) << (i * 8))
        i = i + 1
    return value

def get(w:mutbuf, at:u64) -> u64:
    value = 0
    i = 0
    while i < 8:
        value = value | (byte(w, at + i) << (i * 8))
        i = i + 1
    return value

def put(w:mutbuf, at:u64, value:u64) -> u64:
    i = 0
    while i < 8:
        store(w, at + i, (value >> (i * 8)) & 255)
        i = i + 1
    return 0

def zeros(s:readbuf, at:u64, size:u64) -> u64:
    if within(length(s), at, size) == 0:
        return 0
    i = 0
    while i < size:
        if byte(s, at + i) != 0:
            return 0
        i = i + 1
    return 1

def section(s:readbuf, at:u64, name:u64, typ:u64, flags:u64, offset:u64, size:u64, link:u64, info:u64, alignment:u64, stride:u64) -> u64:
    if uint(s, at, 4) != name or uint(s, at + 4, 4) != typ:
        return 0
    if uint(s, at + 8, 8) != flags or uint(s, at + 16, 8) != 0:
        return 0
    if uint(s, at + 24, 8) != offset or uint(s, at + 32, 8) != size:
        return 0
    if uint(s, at + 40, 4) != link or uint(s, at + 44, 4) != info:
        return 0
    if uint(s, at + 48, 8) != alignment or uint(s, at + 56, 8) != stride:
        return 0
    return 1

def object_header(s:readbuf, w:mutbuf, row:u64, start:u64, size:u64) -> u64:
    if uint(s, start, 8) != 282584257676671 or uint(s, start + 8, 8) != 0:
        return 3
    if uint(s, start + 16, 8) != 4299030529 or zeros(s, start + 24, 16) == 0:
        return 3
    if uint(s, start + 48, 8) != 274877906944 or uint(s, start + 56, 8) != 1125934270775296:
        return 3
    sh = uint(s, start + 40, 8)
    if within(size, sh, 512) == 0 or sh + 512 != size:
        return 3
    sh = sh + start
    if zeros(s, sh, 64) == 0:
        return 4
    put(w, row, start)
    put(w, row + 8, size)
    put(w, row + 16, start + 64)
    put(w, row + 24, uint(s, sh + 96, 8))
    put(w, row + 32, start + uint(s, sh + 152, 8))
    put(w, row + 48, start + uint(s, sh + 216, 8))
    put(w, row + 56, uint(s, sh + 224, 8))
    put(w, row + 64, start + uint(s, sh + 408, 8))
    put(w, row + 72, uint(s, sh + 416, 8))
    put(w, row + 80, start + uint(s, sh + 472, 8))
    put(w, row + 96, get(w, 0))
    if get(w, row + 24) == 0 or within(size, 64, get(w, row + 24)) == 0:
        return 4
    if within(size, uint(s, sh + 152, 8), uint(s, sh + 160, 8)) == 0:
        return 4
    if within(size, uint(s, sh + 216, 8), get(w, row + 56)) == 0:
        return 4
    if within(size, uint(s, sh + 408, 8), get(w, row + 72)) == 0:
        return 4
    if within(size, uint(s, sh + 472, 8), uint(s, sh + 480, 8)) == 0:
        return 4
    if uint(s, sh + 480, 8) < 32:
        return 5
    if uint(s, get(w, row + 80), 8) != ABI_MAGIC or uint(s, get(w, row + 80) + 8, 8) != 1:
        return 5
    if uint(s, get(w, row + 80) + 24, 8) != 320:
        return 5
    put(w, row + 88, uint(s, get(w, row + 80) + 16, 8))
    if get(w, row + 88) == 0 or get(w, row + 88) > 192 or get(w, row + 88) > 1024 - get(w, 0):
        return 5
    if uint(s, sh + 480, 8) != 32 + get(w, row + 88) * 320:
        return 5
    put(w, row + 40, get(w, row + 88) + 2)
    result = object_sections(s, w, row, sh)
    if result != 0:
        return result
    result = object_records(s, w, row)
    if result != 0:
        return result
    result = object_relocations(s, w, row)
    if result != 0:
        return result
    put(w, 0, get(w, 0) + get(w, row + 88))
    return 0

def object_sections(s:readbuf, w:mutbuf, row:u64, sh:u64) -> u64:
    base = get(w, row)
    if section(s, sh + 64, 1, 1, 6, 64, get(w, row + 24), 0, 0, 16, 0) == 0:
        return 4
    if get(w, row + 32) - base != (64 + get(w, row + 24) + 7) & 18446744073709551608:
        return 4
    if zeros(s, base + 64 + get(w, row + 24), get(w, row + 32) - base - 64 - get(w, row + 24)) == 0:
        return 4
    if section(s, sh + 128, 7, 2, 0, get(w, row + 32) - base, get(w, row + 40) * 24, 3, 2, 8, 24) == 0:
        return 4
    if get(w, row + 48) != get(w, row + 32) + get(w, row + 40) * 24:
        return 4
    if get(w, row + 56) == 0 or section(s, sh + 192, 15, 3, 0, get(w, row + 48) - base, get(w, row + 56), 0, 0, 1, 0) == 0:
        return 4
    names = get(w, row + 48) + get(w, row + 56)
    if within(get(w, row + 8), names - base, 69) == 0:
        return 4
    if section(s, sh + 256, 23, 3, 0, names - base, 69, 0, 0, 1, 0) == 0:
        return 4
    if section_names(s, names) == 0:
        return 4
    if section(s, sh + 320, 33, 1, 0, names - base + 69, 0, 0, 0, 1, 0) == 0:
        return 4
    if get(w, row + 64) - base != (names - base + 69 + 7) & 18446744073709551608:
        return 4
    if zeros(s, names + 69, get(w, row + 64) - names - 69) == 0:
        return 4
    if get(w, row + 72) > 8192 * 24:
        return 4
    if section(s, sh + 384, 49, 4, 0, get(w, row + 64) - base, get(w, row + 72), 2, 1, 8, 24) == 0:
        return 4
    if get(w, row + 80) != get(w, row + 64) + get(w, row + 72):
        return 4
    if section(s, sh + 448, 60, 1, 0, get(w, row + 80) - base, 32 + get(w, row + 88) * 320, 0, 0, 8, 0) == 0:
        return 4
    if sh != get(w, row + 80) + 32 + get(w, row + 88) * 320:
        return 4
    if zeros(s, get(w, row + 32), 24) == 0:
        return 6
    if uint(s, get(w, row + 32) + 24, 8) != 281487861612544 or zeros(s, get(w, row + 32) + 32, 16) == 0:
        return 6
    return 0

def scalar(typ:u64, parameter:u64) -> u64:
    if typ >= 1 and typ <= 5:
        return 1
    if typ >= 10 and typ <= 15:
        return 1
    if parameter == 0 and (typ == 0 or typ == 16):
        return 1
    return 0

def object_records(s:readbuf, w:mutbuf, row:u64) -> u64:
    i = 0
    cursor = 1
    imports = 0
    exports = 0
    r = 0
    sym = 0
    result = 0
    if byte(s, get(w, row + 48)) != 0:
        return 6
    while i < get(w, row + 88):
        r = get(w, row + 80) + 32 + i * 320
        sym = get(w, row + 32) + (i + 2) * 24
        result = record(s, w, row, r, sym, cursor, i)
        if result != 0:
            return result
        if uint(s, r, 8) == 1:
            imports = imports + 1
        else:
            if imports != 0:
                return 5
            exports = exports + 1
        if imports > 64 or exports > 128:
            return 5
        put(w, 4096 + (get(w, row + 96) + i) * 32, r)
        put(w, 4104 + (get(w, row + 96) + i) * 32, row)
        cursor = cursor + uint(s, r + 8, 8) + 1
        i = i + 1
    if exports == 0 or cursor != get(w, row + 56):
        return 5
    return 0

def record(s:readbuf, w:mutbuf, row:u64, r:u64, sym:u64, cursor:u64, local:u64) -> u64:
    kind = uint(s, r, 8)
    size = uint(s, r + 8, 8)
    arity = uint(s, r + 16, 8)
    if (kind != 1 and kind != 2) or size == 0 or size > 128 or arity > 6:
        return 5
    if scalar(uint(s, r + 24, 8), 0) == 0 or (uint(s, r + 32, 8) & 18446744073709551601) != 0:
        return 5
    if uint(s, r + 296, 8) != local + 2 or uint(s, r + 312, 8) != 0:
        return 5
    if within(get(w, row + 56), cursor, size + 1) == 0:
        return 6
    if uint(s, sym, 4) != cursor or uint(s, sym + 4, 2) != 18:
        return 6
    if zeros(s, r + 168 + size, 128 - size) == 0:
        return 5
    if loader_hook(s, r) != 0:
        return 5
    if kind == 1:
        if uint(s, r + 304, 8) == 0 or uint(s, r + 304, 8) > 8192:
            return 5
        if uint(s, sym + 6, 2) != 0 or zeros(s, sym + 8, 16) == 0:
            return 6
    else:
        if uint(s, r + 304, 8) != 0 or uint(s, sym + 6, 2) != 1:
            return 6
        if uint(s, sym + 16, 8) == 0 or within(get(w, row + 24), uint(s, sym + 8, 8), uint(s, sym + 16, 8)) == 0:
            return 6
    i = 0
    value = 0
    while i < 16:
        value = uint(s, r + 40 + i * 8, 8)
        if i < arity:
            if scalar(value, 1) == 0:
                return 5
        else:
            if value != 0:
                return 5
        i = i + 1
    i = 0
    while i < size:
        value = byte(s, r + 168 + i)
        if value != byte(s, get(w, row + 48) + cursor + i):
            return 6
        if (value < 65 or value > 90) and (value < 97 or value > 122) and value != 95:
            if i == 0 or value < 48 or value > 57:
                return 5
        i = i + 1
    if byte(s, get(w, row + 48) + cursor + size) != 0:
        return 6
    return 0

def object_relocations(s:readbuf, w:mutbuf, row:u64) -> u64:
    at = 0
    previous = 0
    offset = 0
    symbol = 0
    r = 0
    while at < get(w, row + 72):
        if within(get(w, row + 72), at, 24) == 0:
            return 7
        offset = uint(s, get(w, row + 64) + at, 8)
        symbol = uint(s, get(w, row + 64) + at + 12, 4)
        if uint(s, get(w, row + 64) + at + 8, 4) != 4 or uint(s, get(w, row + 64) + at + 16, 8) != 18446744073709551612:
            return 7
        if symbol < 2 or symbol >= get(w, row + 40) or offset == 0 or within(get(w, row + 24), offset, 4) == 0:
            return 7
        if at != 0 and offset <= previous + 3:
            return 7
        if byte(s, get(w, row + 16) + offset - 1) != 232 or uint(s, get(w, row + 16) + offset, 4) != 0:
            return 7
        r = get(w, row + 80) + 32 + (symbol - 2) * 320
        if uint(s, r, 8) != 1:
            return 7
        r = 4096 + (get(w, row + 96) + symbol - 2) * 32
        put(w, r + 24, get(w, r + 24) + 1)
        put(w, 8, get(w, 8) + 1)
        previous = offset
        at = at + 24
    at = 0
    while at < get(w, row + 88):
        r = 4096 + (get(w, row + 96) + at) * 32
        if get(w, r + 24) != uint(s, get(w, r) + 304, 8):
            return 7
        at = at + 1
    return 0

def same_name(s:readbuf, first:u64, second:u64) -> u64:
    size = uint(s, first + 8, 8)
    if size != uint(s, second + 8, 8):
        return 0
    i = 0
    while i < size:
        if byte(s, first + 168 + i) != byte(s, second + 168 + i):
            return 0
        i = i + 1
    return 1

def same_signature(s:readbuf, first:u64, second:u64) -> u64:
    i = 16
    while i < 168:
        if uint(s, first + i, 8) != uint(s, second + i, 8):
            return 0
        i = i + 8
    return 1

def resolve(s:readbuf, w:mutbuf) -> u64:
    i = 0
    j = 0
    first = 0
    second = 0
    found = 0
    while i < get(w, 0):
        first = get(w, 4096 + i * 32)
        found = 0
        j = 0
        while j < get(w, 0):
            second = get(w, 4096 + j * 32)
            if uint(s, second, 8) == 2 and same_name(s, first, second) == 1:
                if found != 0:
                    return 9
                found = j + 1
            j = j + 1
        if uint(s, first, 8) == 1:
            if found == 0:
                return 10
            second = get(w, 4096 + (found - 1) * 32)
            if same_signature(s, first, second) == 0:
                return 8
            put(w, 4112 + i * 32, found)
            first = (get(w, 4104 + i * 32) - 256) >> 6
            second = (get(w, 4104 + (found - 1) * 32) - 256) >> 6
            # Object stride is 192, so these quotients are three times indices.
            j = 0
            while j < get(w, 16):
                if first == j * 3:
                    found = 0
                    while found < get(w, 16):
                        if second == found * 3:
                            store(w, 40960 + j * 16 + found, 1)
                        found = found + 1
                j = j + 1
        i = i + 1
    return 0

def topology(w:mutbuf) -> u64:
    finished = 0
    changed = 0
    i = 0
    j = 0
    ready = 0
    while finished < get(w, 16):
        changed = 0
        i = 0
        while i < get(w, 16):
            if byte(w, 41900 + i) == 0:
                ready = 1
                j = 0
                while j < get(w, 16):
                    if byte(w, 40960 + i * 16 + j) != 0 and byte(w, 41900 + j) == 0:
                        ready = 0
                    j = j + 1
                if ready == 1:
                    store(w, 41900 + i, 1)
                    put(w, 42000 + finished * 8, i)
                    finished = finished + 1
                    changed = 1
            i = i + 1
        if changed == 0:
            return 11
    return 0

def section_names(s:readbuf, at:u64) -> u64:
    SECTION_NAMES
    return 1

def loader_hook(s:readbuf, r:u64) -> u64:
    LOADER_NAMES
    return 0
'''


def build_document(text, gen):
    nodes = ast.parse(text).body
    names = gen._source_function_names(nodes)
    signatures = {n.name: ([p.annotation.id for p in n.args.args], n.returns.id) for n in nodes}
    total = gen.total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = gen.Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append(dict(name=names[node.name], params=[builder.param(x) for x in builder.params],
                              returns=[builder.returns], effects=["read", "write", "trap"],
                              entry="b0", blocks=builder.blocks))
    doc = gen.compact_authoring_cfg(dict(schema="hepta.hia.program.v8", module="selfhost_elf", functions=functions))
    return doc, names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    args.output.mkdir(exist_ok=False)
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
    checks = "\n    ".join(f"if uint(s, at + {i}, {len(names[i:i+8])}) != {int.from_bytes(names[i:i+8], 'little')}:\n        return 0"
                             for i in range(0, len(names), 8))
    text = SOURCE.replace("SECTION_NAMES", checks)
    blocked = ('abort','calloc','malloc','free','memset','memcpy','memmove','_init','_fini','__gmon_start__','__cxa_finalize','__dso_handle',
               '_ITM_registerTMCloneTable','_ITM_deregisterTMCloneTable')
    checks = []
    for name in blocked:
        raw = name.encode()
        compare = [f"uint(s, r + 8, 8) == {len(raw)}"]
        compare += [f"uint(s, r + {168+i}, {len(raw[i:i+8])}) == {int.from_bytes(raw[i:i+8], 'little')}" for i in range(0, len(raw), 8)]
        checks.append("if " + " and ".join(compare) + ":\n        return 1")
    text = text.replace("LOADER_NAMES", "\n    ".join(checks))
    for key, magic in (("LIST_MAGIC", b"HIALST01"), ("OK_MAGIC", b"HIALOK01"), ("ABI_MAGIC", b"HIALNK01")):
        text = text.replace(key, str(int.from_bytes(magic, "little")))
    doc, mapping = build_document(text, gen)
    wire = render_assembly(doc).encode()
    shape = dict(functions=len(doc["functions"]), blocks=sum(len(f["blocks"]) for f in doc["functions"]),
                 instructions=sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),
                 maximum_block_parameters=max(len(b["params"]) for f in doc["functions"] for b in f["blocks"]),
                 source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(), function_names=mapping,
                 machine_code_authored_by_python=False)
    (args.output / "prelink.hepta").write_bytes(wire)
    (args.output / "authoring-source.txt").write_text(text)
    (args.output / "authoring-report.json").write_text(json.dumps(shape, indent=2, sort_keys=True) + "\n")
    assert shape["functions"] <= 128 and shape["blocks"] <= 1536 and shape["instructions"] <= 8192
    assert shape["maximum_block_parameters"] <= 16, shape
    print(json.dumps(shape))


if __name__ == "__main__":
    main()
