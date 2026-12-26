#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the isolated, exact-terminal VM borrowed-view compiler in HIA.

All machine code is emitted by native HIA. Existing profiles retain their
capacities and metadata. The optional compiler-source bridge has no VM payload
mode and no privileged imports; it only admits the new bounded compiler source.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('VM-view source authoring requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import hia_link_disjoint_overlay as disjoint

PROFILE = 'hepta.hia.program.vmviews.v1'
COMPILER_PROFILE = 'hepta.hia.vmview-compiler.v1'
COMPILER_INSTRUCTIONS = 10240  # Full source measured at 10,159 instructions.
MAGIC, SECTION, CONTRACT = b'HIAVMW01', '.hia.vabi', 3
PRIVILEGED_IMPORTS = {
    'native_disk_init_anon_publish': (6, 7, 6),
    'native_disk_init_anon_zero': (6, 6, 6),
}
once = disjoint.once


def source(gen, byte_author, *, bridge=False):
    text, words, mapping, rows = disjoint.source(gen, byte_author)
    text = text.replace('get(w, 200) == 6', '(get(w, 200) == 6 or get(w, 200) == 10)')
    if not bridge:
        text = text.replace('get(w, 200) == 5', '(get(w, 200) == 5 or get(w, 200) == 9)')
        text = text.replace('get(w, 200) != 5', '(get(w, 200) != 5 and get(w, 200) != 9)')
    begin = text.index('        if get(w, 8) == @hepta.hia.program.disjoint.v1@:')
    end = text.index('        if get(w, 32) != 0:\n', begin)
    previous = text[begin:end]
    header = f'''        if get(w, 8) == @{COMPILER_PROFILE}@:
            put(w, 200, 10)
            put(w, 704, 192)
            put(w, 712, 2048)
            put(w, 720, {COMPILER_INSTRUCTIONS})
            put(w, 728, 16000)
            expect(s, w, @{COMPILER_PROFILE}@)
        else:
'''
    if not bridge:
        header = f'''        if get(w, 8) == @{PROFILE}@:
            put(w, 200, 9)
            put(w, 736, 1)
            expect(s, w, @{PROFILE}@)
        else:
''' + ''.join('    ' + line for line in header.splitlines(keepends=True))
    indent = '    ' if bridge else '        '
    text = text[:begin] + header + ''.join(indent + line for line in previous.splitlines(keepends=True)) + text[end:]
    if not bridge:
        text = once(text, '''        flag = 1
        if token != @alloc@:
            if token < @read@ or token > @trap@:
                return fail(w, 65)
            flag = 2 << (token - @read@)
''', '''        flag = 1
        if token == @privilege@:
            if get(w, 200) != 9:
                return fail(w, 65)
            flag = 16
        else:
            if token != @alloc@:
                if token < @read@ or token > @trap@:
                    return fail(w, 65)
                flag = 2 << (token - @read@)
''')
        checks = ['        if get(w, 200) == 9:', '            known_terminal = 0']
        for name, params in PRIVILEGED_IMPORTS.items():
            raw = name.encode()
            packed = ', '.join(str(int.from_bytes(raw[i:i + 8], 'little')) for i in range(0, 32, 8))
            checks += [f'            if match(s, get(w, record), get(w, record + 8), {len(raw)}, {packed}) == 1:',
                       '                known_terminal = 1',
                       '                if arity != 3 or results != 1 or typ != 1 or effect != 30:',
                       '                    return fail(w, 85)',
                       '                if ' + ' or '.join(f'get(w, record + {64 + i * 8}) != {t}' for i, t in enumerate(params)) + ':',
                       '                    return fail(w, 85)']
        checks += ['            if known_terminal == 0 and (effect & 16) != 0:',
                   '                return fail(w, 85)']
        anchor = '''        if (effect & 1) != 0:
            return fail(w, 80)
        put(w, record + 48, effect)
'''
        text = once(text, anchor, '''        if (effect & 1) != 0:
            return fail(w, 80)
''' + '\n'.join(checks) + '\n        put(w, record + 48, effect)\n')
        old_magic = f"        emit8(o, w, {int.from_bytes(b'HIALVW01', 'little')})\n"
        text = once(text, old_magic, '        if get(w, 200) == 9:\n'
                    f'            emit8(o, w, {int.from_bytes(MAGIC, "little")})\n'
                    '        else:\n    ' + old_magic)
        old_contract = '''    emit8(o, w, calls)
    if (get(w, 200) == 3 or (get(w, 200) == 5 or get(w, 200) == 9)):
        emit8(o, w, 1)
    else:
        emit8(o, w, 0)
'''
        text = once(text, old_contract, '''    emit8(o, w, calls)
    if get(w, 200) == 9:
        emit8(o, w, 3)
    else:
        if (get(w, 200) == 3 or (get(w, 200) == 5 or get(w, 200) == 9)):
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
                       '    if get(w, 200) == 9:\n'
                       f'        names_size = {len(new_names)}\n' +
                       ''.join('    ' + line for line in emissions(new_names).splitlines(keepends=True)) +
                       '    else:\n' + ''.join('    ' + line for line in emissions(old_names).splitlines(keepends=True)))
        text = once(text, emissions(old_names), replacement)
        text = once(text, f'    elf_section(o, w, 12884901911, 0, names, {len(old_names)}, 0, 1, 0)\n',
                    '    elf_section(o, w, 12884901911, 0, names, names_size, 0, 1, 0)\n')
        text = once(text, f'    elf_section(o, w, 4294967329, 0, names + {len(old_names)}, 0, 0, 1, 0)\n',
                    '    elf_section(o, w, 4294967329, 0, names + names_size, 0, 0, 1, 0)\n')
    for word in ((COMPILER_PROFILE,) if bridge else (PROFILE, COMPILER_PROFILE, 'privilege')):
        assert word not in words and len(word) <= 32
        words[word] = max(words.values()) + 1
    return text, words, mapping, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--bridge', action='store_true')
    parser.add_argument('--measure-only', action='store_true',
                        help='author and measure source without qualifying capacity or generating machine code')
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    from tools.hia_selfhost_cli import _bytes
    args.output.mkdir(parents=True, exist_ok=False)
    text, words, mapping, rows = source(gen, _bytes, bridge=args.bridge)
    with patch.multiple(gen, SOURCE=text, W=words, **mapping):
        document, names = gen.document()
    wire = render_assembly(document).encode()
    prefix = b'hepta.hia.program.v8 selfhost\n'
    assert wire.startswith(b'hia-asm.v1 ' + prefix)
    successor = wire.replace(prefix, (COMPILER_PROFILE + ' selfhost_exec\n').encode(), 1)
    seed = wire.replace(prefix, b'hepta.hia.program.v8 selfhost_exec\n', 1) if args.bridge else successor
    for name, data in (('authoring-source.txt', text.encode()), ('candidate-core.hepta', wire),
                       ('candidate-seed.hepta', seed), ('candidate-self.hepta', successor)):
        (args.output / name).write_bytes(data)
    shape = dict(functions=len(document['functions']),
                 blocks=sum(len(f['blocks']) for f in document['functions']),
                 instructions=sum(len(b['ops']) for f in document['functions'] for b in f['blocks']),
                 source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
                 seed_sha256=hashlib.sha256(seed).hexdigest(),
                 compiler_source_sha256=hashlib.sha256(successor).hexdigest(),
                 authoring_sha256=hashlib.sha256(text.encode()).hexdigest(),
                 private_layout=rows, function_names=names,
                 compiler_only_bridge=args.bridge, measurement_only=args.measure_only,
                 selected_new_compiler_instruction_limit=COMPILER_INSTRUCTIONS,
                 existing_profile_capacities_unchanged=True,
                 payload_instruction_limit=8192, machine_code_authored_by_python=False)
    (args.output / 'authoring-report.json').write_text(json.dumps(shape, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: shape[k] for k in ('functions', 'blocks', 'instructions', 'source_bytes', 'source_sha256')}), flush=True)
    assert shape['functions'] <= 192 and shape['blocks'] <= 2048 and len(wire) <= 1048576
    if not args.measure_only:
        assert shape['instructions'] <= (10000 if args.bridge else COMPILER_INSTRUCTIONS)


if __name__ == '__main__':
    main()
