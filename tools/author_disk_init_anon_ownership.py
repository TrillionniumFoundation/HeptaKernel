#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the read-only HIA ownership guard; emit no machine instructions."""
from __future__ import annotations
import argparse, ast, hashlib, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import author_hia_scalar_prelink as author

SOURCE = r'''
def compile(pool:readbuf, claim:readbuf, state:readbuf) -> u64:
    if length(pool) != 12288 or length(claim) != 12288 or length(state) != 4640:
        return 18446744073709551594
    if pool_header(pool) == 0:
        return 18446744073709551594
    used = word(pool, 32)
    if metadata(pool, 4416, used) == 0 or pristine(pool) == 0:
        return 18446744073709551594
    if claim_header(pool, claim) == 0 or book(state) == 0:
        return 18446744073709551594
    if metadata(claim, 320, used) == 0 or metadata(state, 0, used) == 0:
        return 18446744073709551611
    if layout(pool, 4416, claim, 320) == 0 or layout(pool, 4416, state, 0) == 0:
        return 18446744073709551611
    if zeros(state, used, 4096 - used) == 0:
        return 18446744073709551611
    if owners(claim, 0, claim, 320) == 0 or owners(claim, 0, state, 0) == 0:
        return 18446744073709551611
    if owners(state, 1, state, 0) == 0 or initial_indices(claim) == 0:
        return 18446744073709551611
    if separate(claim, state) == 0 or initial_counts(claim) == 0 or current_counts(state, claim) == 0:
        return 18446744073709551611
    return 0

def word(s:readbuf, at:u64) -> u64:
    value = 0
    i = 0
    while i < 8:
        value = value | (byte(s, at + i) << (i * 8))
        i = i + 1
    return value

def zeros(s:readbuf, at:u64, count:u64) -> u64:
    i = 0
    while i < count:
        if byte(s, at + i) != 0:
            return 0
        i = i + 1
    return 1
'''

SOURCE += r'''
def pool_header(pool:readbuf) -> u64:
    if word(pool, 0) != POOL_MAGIC or word(pool, 8) != 1:
        return 0
    if word(pool, 16) != 12587008 or word(pool, 24) != 67108864:
        return 0
    used = word(pool, 32)
    count = word(pool, 40)
    free = word(pool, 48)
    if used < 105 or used > 4027 or count == 0 or count > 32 or free < 6 or free > 13311:
        return 0
    if word(pool, 56) == 0 or word(pool, 56) > 128 or word(pool, 64) > 64:
        return 0
    if word(pool, 72) != word(pool, 64) + 1 or word(pool, 80) != 4096 or word(pool, 88) != 2:
        return 0
    if zeros(pool, 96, 32) == 0:
        return 0
    if word(pool, 4352) != 2 or zeros(pool, 4360, 24) == 0:
        return 0
    if word(pool, 4384) != 0 or word(pool, 4392) != free or word(pool, 4400) != 18446744073709551615:
        return 0
    return 1

def metadata(s:readbuf, at:u64, size:u64) -> u64:
    if size < 105 or size > 4096:
        return 0
    if word(s, at) != META_MAGIC or word(s, at + 8) != 1:
        return 0
    count = word(s, at + 16)
    if count == 0 or count > 32:
        return 0
    header = 32 + count * 8
    if header > size or word(s, at + 24) != header or word(s, at + 24 + count * 8) != size:
        return 0
    i = 0
    while i < count:
        lo = word(s, at + 24 + i * 8)
        hi = word(s, at + 32 + i * 8)
        if lo < header or hi < lo or hi > size or hi - lo < 65:
            return 0
        pages = word(s, at + lo + 8)
        base = word(s, at + lo + 16)
        free = word(s, at + lo + 32)
        if word(s, at + lo) != 3552580688320940353 or pages == 0 or pages > 13311:
            return 0
        if base < 12587008 or base >= 67108864 or base % 4096 != 0 or pages > (67108864 - base) // 4096:
            return 0
        if word(s, at + lo + 24) != 0 or free > pages or zeros(s, at + lo + 40, 24) == 0:
            return 0
        if hi - lo != 64 + (pages + 7) // 8:
            return 0
        used = 0
        bit = 0
        while bit < (hi - lo - 64) * 8:
            setbit = (byte(s, at + lo + 64 + bit // 8) >> (bit % 8)) & 1
            if bit >= pages and setbit != 0:
                return 0
            used = used + setbit
            bit = bit + 1
        if used + free != pages:
            return 0
        j = 0
        while j < i:
            other = word(s, at + 24 + j * 8)
            other_base = word(s, at + other + 16)
            other_end = other_base + word(s, at + other + 8) * 4096
            if base < other_end and other_base < base + pages * 4096:
                return 0
            j = j + 1
        i = i + 1
    return 1

def pristine(pool:readbuf) -> u64:
    count = word(pool, 4432)
    if count != word(pool, 40):
        return 0
    total = 0
    i = 0
    while i < count:
        at = 4416 + word(pool, 4440 + i * 8)
        pages = word(pool, at + 8)
        if word(pool, at + 32) != pages:
            return 0
        total = total + pages
        i = i + 1
    if total != word(pool, 48):
        return 0
    return 1
'''

SOURCE += r'''
def claim_header(pool:readbuf, claim:readbuf) -> u64:
    if word(claim, 0) != CLAIM_MAGIC or word(claim, 8) != 1:
        return 0
    if word(claim, 16) != 6 or word(claim, 24) != 4096 or word(claim, 32) != word(pool, 32):
        return 0
    if word(claim, 40) != word(pool, 40) or word(claim, 48) != word(pool, 48) or word(claim, 56) != word(pool, 48) - 6:
        return 0
    if word(claim, 64) != 1 or word(claim, 72) != 2 or word(claim, 80) != 12587008 or word(claim, 88) != 67108864:
        return 0
    if word(claim, 96) != 1073750016 or word(claim, 104) != 1073741824 or word(claim, 112) != 1073758208 or word(claim, 120) != 6356992:
        return 0
    if zeros(claim, 224, 32) == 0 or word(claim, 256) != 2 or zeros(claim, 264, 24) == 0:
        return 0
    if word(claim, 288) != 0 or word(claim, 296) != word(claim, 56) or word(claim, 304) != 18446744073709551615:
        return 0
    i = 0
    while i < 256:
        if byte(claim, i) != byte(claim, 8512 + i):
            return 0
        i = i + 1
    return 1

def book(state:readbuf) -> u64:
    if word(state, 4096) != BOOK_MAGIC or word(state, 4104) != 1 or word(state, 4112) == 0 or word(state, 4120) != 64:
        return 0
    i = 0
    while i < 64:
        pa = word(state, 4128 + i * 8)
        if pa != 0:
            if pa < 12587008 or pa >= 67108864 or pa % 4096 != 0:
                return 0
            j = 0
            while j < i:
                if pa == word(state, 4128 + j * 8):
                    return 0
                j = j + 1
        i = i + 1
    return 1

def layout(a:readbuf, ax:u64, b:readbuf, bx:u64) -> u64:
    count = word(a, ax + 16)
    i = 0
    while i < 32 + count * 8:
        if byte(a, ax + i) != byte(b, bx + i):
            return 0
        i = i + 1
    i = 0
    while i < count:
        offset = word(a, ax + 24 + i * 8)
        j = 0
        while j < 64:
            if j < 32 or j >= 40:
                if byte(a, ax + offset + j) != byte(b, bx + offset + j):
                    return 0
            j = j + 1
        i = i + 1
    return 1

def owner_at(s:readbuf, kind:u64, index:u64) -> u64:
    if kind == 0:
        return word(s, 128 + index * 8)
    return word(s, 4128 + index * 8)

def frame_arena(meta:readbuf, at:u64, pa:u64) -> u64:
    if pa < 12587008 or pa >= 67108864 or pa % 4096 != 0:
        return 18446744073709551615
    count = word(meta, at + 16)
    i = 0
    while i < count:
        offset = word(meta, at + 24 + i * 8)
        base = word(meta, at + offset + 16)
        end = base + word(meta, at + offset + 8) * 4096
        if pa >= base and pa < end:
            return i
        i = i + 1
    return 18446744073709551615
'''

SOURCE += r'''
def owners(source:readbuf, kind:u64, meta:readbuf, at:u64) -> u64:
    count = 64
    if kind == 0:
        count = 6
    i = 0
    while i < count:
        pa = owner_at(source, kind, i)
        if pa == 0:
            if kind == 0:
                return 0
        else:
            arena = frame_arena(meta, at, pa)
            if arena == 18446744073709551615:
                return 0
            offset = word(meta, at + 24 + arena * 8)
            page = (pa - word(meta, at + offset + 16)) // 4096
            if ((byte(meta, at + offset + 64 + page // 8) >> (page % 8)) & 1) == 0:
                return 0
            j = 0
            while j < i:
                if pa == owner_at(source, kind, j):
                    return 0
                j = j + 1
        i = i + 1
    return 1

def initial_indices(claim:readbuf) -> u64:
    i = 0
    while i < 6:
        pa = word(claim, 128 + i * 8)
        if frame_arena(claim, 320, pa) != word(claim, 176 + i * 8):
            return 0
        i = i + 1
    return 1

def separate(claim:readbuf, state:readbuf) -> u64:
    i = 0
    while i < 6:
        pa = word(claim, 128 + i * 8)
        j = 0
        while j < 64:
            if pa == word(state, 4128 + j * 8):
                return 0
            j = j + 1
        i = i + 1
    return 1

def count_frames(s:readbuf, kind:u64, base:u64, pages:u64) -> u64:
    count = 64
    if kind == 0:
        count = 6
    owners = 0
    i = 0
    while i < count:
        pa = owner_at(s, kind, i)
        if pa >= base and pa < base + pages * 4096:
            owners = owners + 1
        i = i + 1
    return owners

def initial_counts(claim:readbuf) -> u64:
    count = word(claim, 336)
    i = 0
    while i < count:
        at = 320 + word(claim, 344 + i * 8)
        pages = word(claim, at + 8)
        base = word(claim, at + 16)
        occupied = count_frames(claim, 0, base, pages)
        if occupied > pages or word(claim, at + 32) != pages - occupied:
            return 0
        i = i + 1
    return 1

def current_counts(state:readbuf, claim:readbuf) -> u64:
    count = word(state, 16)
    i = 0
    while i < count:
        at = word(state, 24 + i * 8)
        pages = word(state, at + 8)
        base = word(state, at + 16)
        occupied = count_frames(claim, 0, base, pages) + count_frames(state, 1, base, pages)
        if occupied > pages or word(state, at + 32) != pages - occupied:
            return 0
        i = i + 1
    return 1
'''


def render(hepta_root):
    sys.path.insert(0, str(Path(hepta_root).resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    text = SOURCE
    for key, value in {'POOL_MAGIC': b'HKPMM001', 'META_MAGIC': b'HKMA0001',
                       'CLAIM_MAGIC': b'HKUSR001', 'BOOK_MAGIC': b'HKVM0001'}.items():
        text = text.replace(key, str(int.from_bytes(value, 'little')))
    class PowerOfTwo(ast.NodeTransformer):
        def visit_BinOp(self, node):
            node = self.generic_visit(node)
            if isinstance(node.op, (ast.FloorDiv, ast.Mod)):
                assert isinstance(node.right, ast.Constant)
                divisor = node.right.value
                assert divisor > 0 and divisor & (divisor - 1) == 0
                operation = ast.RShift() if isinstance(node.op, ast.FloorDiv) else ast.BitAnd()
                literal = divisor.bit_length() - 1 if isinstance(node.op, ast.FloorDiv) else divisor - 1
                return ast.copy_location(ast.BinOp(node.left, operation, ast.Constant(literal)), node)
            return node
    text = ast.unparse(ast.fix_missing_locations(PowerOfTwo().visit(ast.parse(text))))+'\n'
    document, names = author.build_document(text, gen)
    for function in document['functions']:
        function['effects'] = ['read', 'trap']
    wire = render_assembly(document).encode()
    old = b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n'
    new = (b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
           b'exports(native_disk_init_anon_ownership)\n')
    assert wire.startswith(old) and names['compile'] == 'f0'
    wire = new + wire[len(old):]
    assert wire.count(b'fn f0(') == 1 and b'"function":"f0"' not in wire
    wire = wire.replace(b'fn f0(', b'fn native_disk_init_anon_ownership(', 1)
    shape = dict(functions=len(document['functions']),
        blocks=sum(len(f['blocks']) for f in document['functions']),
        instructions=sum(len(b['ops']) for f in document['functions'] for b in f['blocks']),
        maximum_block_parameters=max(len(b['params']) for f in document['functions'] for b in f['blocks']),
        source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
        authoring_sha256=hashlib.sha256(text.encode()).hexdigest(),
        readonly_target=True, machine_code_authored_by_python=False)
    assert shape['functions'] <= 128 and shape['blocks'] <= 1536 and shape['instructions'] <= 8192
    assert shape['maximum_block_parameters'] <= 16
    return wire, text, shape


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    wire, text, shape = render(args.root)
    (args.output/'disk_init_anon_ownership.hepta').write_bytes(wire)
    (args.output/'authoring-source.txt').write_text(text)
    (args.output/'authoring-report.json').write_text(json.dumps(shape, indent=2, sort_keys=True)+'\n')
    print(json.dumps(shape, sort_keys=True))


if __name__ == '__main__':
    main()
