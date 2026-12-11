#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an isolated privileged borrowed-view call compiler in native HIA.

The published view/subview profiles keep their exact output format and effect
rules. This profile reuses their loan checks, register ABI and call lowering,
while recording privilege transitively in a distinct .hia.kabi contract.
Its only privileged external import is the exact published native_usercopy ABI.
It adds no hardware operation, pointer conversion or user-copy implementation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import hia_link_subviews_overlay as subviews

PROFILE = 'hepta.hia.program.kviews.v1'
COMPILER_PROFILE = 'hepta.hia.kview-compiler.v1'
MAGIC = b'HIAKVW01'
SECTION = '.hia.kabi'
CONTRACT = 2
once = subviews.once


def source(gen, byte_author):
    text, words, mapping, rows = subviews.source(gen, byte_author)
    text = text.replace('get(w, 200) == 5', '(get(w, 200) == 5 or get(w, 200) == 7)')
    text = text.replace('get(w, 200) != 5', '(get(w, 200) != 5 and get(w, 200) != 7)')
    text = text.replace('get(w, 200) == 6', '(get(w, 200) == 6 or get(w, 200) == 8)')
    begin = text.index('        if get(w, 8) == @hepta.hia.program.subviews.v1@:')
    end = text.index('        if get(w, 32) != 0:\n', begin)
    previous = text[begin:end]
    header = '''        if get(w, 8) == @hepta.hia.program.kviews.v1@:
            put(w, 200, 7)
            expect(s, w, @hepta.hia.program.kviews.v1@)
        else:
            if get(w, 8) == @hepta.hia.kview-compiler.v1@:
                put(w, 200, 8)
                put(w, 704, 192)
                put(w, 712, 2048)
                put(w, 720, 10000)
                put(w, 728, 16000)
                expect(s, w, @hepta.hia.kview-compiler.v1@)
            else:
'''
    text = text[:begin] + header + ''.join('        ' + line for line in previous.splitlines(keepends=True)) + text[end:]
    text = once(text, '''        flag = 1
        if token != @alloc@:
            if token < @read@ or token > @trap@:
                return fail(w, 65)
            flag = 2 << (token - @read@)
''', '''        flag = 1
        if token == @privilege@:
            if get(w, 200) != 7:
                return fail(w, 65)
            flag = 16
        else:
            if token != @alloc@:
                if token < @read@ or token > @trap@:
                    return fail(w, 65)
                flag = 2 << (token - @read@)
''')
    raw_name = b'native_usercopy'
    first, second = (int.from_bytes(raw_name[i:i+8], 'little') for i in (0, 8))
    text = once(text, '''        if (effect & 1) != 0:
            return fail(w, 80)
        put(w, record + 48, effect)
''', f'''        if (effect & 1) != 0:
            return fail(w, 80)
        if get(w, 200) == 7:
            raw_import = match(s, get(w, record), get(w, record + 8), {len(raw_name)}, {first}, {second}, 0, 0)
            if raw_import == 1:
                if arity != 3 or results != 1 or typ != 1 or effect != 30:
                    return fail(w, 85)
                if get(w, record + 64) != 1 or get(w, record + 72) != 7 or get(w, record + 80) != 1:
                    return fail(w, 85)
            else:
                if (effect & 16) != 0:
                    return fail(w, 85)
        put(w, record + 48, effect)
''')
    old_magic = f"        emit8(o, w, {int.from_bytes(b'HIALVW01', 'little')})\n"
    text = once(text, old_magic,
                '        if get(w, 200) == 7:\n'
                f'            emit8(o, w, {int.from_bytes(MAGIC, "little")})\n'
                '        else:\n    ' + old_magic)
    contract = '''    emit8(o, w, calls)
    if (get(w, 200) == 3 or (get(w, 200) == 5 or get(w, 200) == 7)):
        emit8(o, w, 1)
    else:
        emit8(o, w, 0)
'''
    text = once(text, contract, '''    emit8(o, w, calls)
    if get(w, 200) == 7:
        emit8(o, w, 2)
    else:
        if (get(w, 200) == 3 or (get(w, 200) == 5 or get(w, 200) == 7)):
            emit8(o, w, 1)
        else:
            emit8(o, w, 0)
''')
    old_names = b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0'
    new_names = old_names.replace(b'.hia.abi', SECTION.encode())
    assert old_names.index(b'.hia.abi') == new_names.index(SECTION.encode()) == 60

    def emissions(names):
        return '\n'.join(f'    emit_bytes(o, w, {int.from_bytes(names[i:i+8], "little")}, {len(names[i:i+8])})'
                         for i in range(0, len(names), 8)) + '\n'

    replacement = (f'    names_size = {len(old_names)}\n'
                   '    if get(w, 200) == 7:\n'
                   f'        names_size = {len(new_names)}\n' +
                   ''.join('    ' + line for line in emissions(new_names).splitlines(keepends=True)) +
                   '    else:\n' +
                   ''.join('    ' + line for line in emissions(old_names).splitlines(keepends=True)))
    text = once(text, emissions(old_names), replacement)
    text = once(text, f'    elf_section(o, w, 12884901911, 0, names, {len(old_names)}, 0, 1, 0)\n',
                '    elf_section(o, w, 12884901911, 0, names, names_size, 0, 1, 0)\n')
    text = once(text, f'    elf_section(o, w, 4294967329, 0, names + {len(old_names)}, 0, 0, 1, 0)\n',
                '    elf_section(o, w, 4294967329, 0, names + names_size, 0, 0, 1, 0)\n')
    for word in (PROFILE, COMPILER_PROFILE, 'privilege'):
        assert word not in words and len(word) <= 32
        words[word] = max(words.values()) + 1
    return text, words, mapping, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    from tools.hia_selfhost_cli import _bytes
    args.output.mkdir(parents=True, exist_ok=False)
    text, words, mapping, rows = source(gen, _bytes)
    with patch.multiple(gen, SOURCE=text, W=words, **mapping):
        document, names = gen.document()
    wire = render_assembly(document).encode()
    assert wire.startswith(b'hia-asm.v1 hepta.hia.program.v8 selfhost\n')
    seed = wire.replace(b'hepta.hia.program.v8 selfhost\n', b'hepta.hia.program.v8 selfhost_exec\n', 1)
    successor = wire.replace(b'hepta.hia.program.v8 selfhost\n',
                             (COMPILER_PROFILE + ' selfhost_exec\n').encode(), 1)
    (args.output / 'authoring-source.txt').write_text(text)
    (args.output / 'candidate-core.hepta').write_bytes(wire)
    (args.output / 'candidate-seed.hepta').write_bytes(seed)
    (args.output / 'candidate-self.hepta').write_bytes(successor)
    shape = dict(functions=len(document['functions']),
                 blocks=sum(len(function['blocks']) for function in document['functions']),
                 instructions=sum(len(block['ops']) for function in document['functions'] for block in function['blocks']),
                 source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
                 seed_sha256=hashlib.sha256(seed).hexdigest(), candidate_self_sha256=hashlib.sha256(successor).hexdigest(),
                 authoring_sha256=hashlib.sha256(text.encode()).hexdigest(), private_layout=rows,
                 function_names=names, machine_code_authored_by_python=False,
                 existing_profile_capacities_unchanged=True)
    (args.output / 'authoring-report.json').write_text(json.dumps(shape, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: shape[key] for key in ('functions', 'blocks', 'instructions', 'source_bytes', 'source_sha256')}), flush=True)
    assert shape['functions'] <= 192 and shape['blocks'] <= 2048 and shape['instructions'] <= 10000
    assert len(wire) <= 1048576


if __name__ == '__main__':
    main()
