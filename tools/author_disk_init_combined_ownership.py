#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the readonly HIA union guard for two 64-slot books and one PMM.

The original pool geometry, claim, metadata parser and six retained owners
remain unchanged. This author emits HIA source only, never machine code.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import author_disk_init_anon_ownership as original
import author_hia_scalar_prelink as author

EXPORT = 'native_disk_init_combined_ownership'
CHANGED_FUNCTIONS = ('book','compile','count_frames','owner_at','owners','separate')


def definitions(text):
    nodes = ast.parse(text).body
    assert all(isinstance(node,ast.FunctionDef) for node in nodes)
    return {node.name:ast.get_source_segment(text,node) for node in nodes}


def authoring_source():
    old = definitions(original.SOURCE)
    changed = dict(old)
    assert old['compile'].count('length(state) != 4640') == 1
    changed['compile'] = old['compile'].replace('length(state) != 4640','length(state) != 5184')
    changed['book'] = '''def book(state:readbuf) -> u64:
    which = 0
    while which < 2:
        at = 4096 + which * 544
        if word(state, at) != BOOK_MAGIC or word(state, at + 8) != 1 or word(state, at + 16) == 0 or word(state, at + 24) != 64:
            return 0
        which = which + 1
    i = 0
    while i < 128:
        pa = owner_at(state, 1, i)
        if pa != 0:
            if pa < 12587008 or pa >= 67108864 or pa % 4096 != 0:
                return 0
            j = 0
            while j < i:
                if pa == owner_at(state, 1, j):
                    return 0
                j = j + 1
        i = i + 1
    return 1'''
    changed['owner_at'] = '''def owner_at(s:readbuf, kind:u64, index:u64) -> u64:
    if kind == 0:
        return word(s, 128 + index * 8)
    if index < 64:
        return word(s, 4128 + index * 8)
    return word(s, 4672 + (index - 64) * 8)'''
    for name in ('owners','count_frames'):
        assert old[name].count('count = 64') == 1
        changed[name] = old[name].replace('count = 64','count = 128')
    assert old['separate'].count('while j < 64:') == 1
    assert old['separate'].count('word(state, 4128 + j * 8)') == 1
    changed['separate'] = old['separate'].replace('while j < 64:','while j < 128:').replace(
        'word(state, 4128 + j * 8)','owner_at(state, 1, j)')
    differences = sorted(name for name in old if changed[name] != old[name])
    assert differences == list(CHANGED_FUNCTIONS)
    unchanged = {name:hashlib.sha256(old[name].encode()).hexdigest()
        for name in old if name not in CHANGED_FUNCTIONS}
    assert len(old) == 17 and len(unchanged) == 11
    return '\n\n'.join(changed.values())+'\n', unchanged


def render(hepta_root):
    sys.path.insert(0,str(Path(hepta_root).resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    text, unchanged = authoring_source()
    for name,value in {'POOL_MAGIC':b'HKPMM001','META_MAGIC':b'HKMA0001',
        'CLAIM_MAGIC':b'HKUSR001','BOOK_MAGIC':b'HKVM0001'}.items():
        text = text.replace(name,str(int.from_bytes(value,'little')))
    class PowerOfTwo(ast.NodeTransformer):
        def visit_BinOp(self,node):
            node = self.generic_visit(node)
            if isinstance(node.op,(ast.FloorDiv,ast.Mod)):
                assert isinstance(node.right,ast.Constant)
                divisor=node.right.value
                assert divisor > 0 and divisor & (divisor-1) == 0
                operation=ast.RShift() if isinstance(node.op,ast.FloorDiv) else ast.BitAnd()
                literal=divisor.bit_length()-1 if isinstance(node.op,ast.FloorDiv) else divisor-1
                return ast.copy_location(ast.BinOp(node.left,operation,ast.Constant(literal)),node)
            return node
    text=ast.unparse(ast.fix_missing_locations(PowerOfTwo().visit(ast.parse(text))))+'\n'
    document,names=author.build_document(text,gen)
    for function in document['functions']:
        function['effects']=['read','trap']
    wire=render_assembly(document).encode()
    prefix=b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n'
    assert wire.startswith(prefix) and names['compile']=='f0'
    wire=(b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n'
        +wire[len(prefix):])
    assert wire.count(b'fn f0(')==1 and b'"function":"f0"' not in wire
    wire=wire.replace(b'fn f0(',b'fn '+EXPORT.encode()+b'(',1)
    shape=dict(functions=len(document['functions']),
        blocks=sum(len(f['blocks']) for f in document['functions']),
        instructions=sum(len(b['ops']) for f in document['functions'] for b in f['blocks']),
        maximum_block_parameters=max(len(b['params']) for f in document['functions'] for b in f['blocks']),
        source_bytes=len(wire),source_sha256=hashlib.sha256(wire).hexdigest(),
        authoring_sha256=hashlib.sha256(text.encode()).hexdigest(),
        readonly_target=True,machine_code_authored_by_python=False,
        original_author_sha256=hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest(),
        changed_functions=list(CHANGED_FUNCTIONS),unchanged_function_sha256=unchanged,
        logical_slots=128,book_slots=[64,64],physical_capacity_increased=False)
    assert shape['functions']<=128 and shape['blocks']<=1536 and shape['instructions']<=8192
    assert shape['maximum_block_parameters']<=16
    return wire,text,shape


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    wire,text,shape=render(args.root)
    (args.output/'disk_init_combined_ownership.hepta').write_bytes(wire)
    (args.output/'authoring-source.txt').write_text(text)
    (args.output/'authoring-report.json').write_text(json.dumps(shape,indent=2,sort_keys=True)+'\n')
    print(json.dumps(shape,sort_keys=True))


if __name__=='__main__':
    main()
