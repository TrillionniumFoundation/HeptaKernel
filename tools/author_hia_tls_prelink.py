#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a HIA gate for original ordinary, TLS-call and TLS provider objects."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_hia_view_prelink24 as previous
from hia_link_scalar_overlay import once

SOURCE = ROOT / 'src/hia_tls_prelink.hepta'
PROFILES = {1: (b'.hia.abi', b'HIALVW01'), 7: (b'.hia.kbuf', b'HIAKBF01'),
            8: (b'.hia.ktls', b'HIAKTL01'), 9: (b'.hia.tcabi', b'HIATLC01')}
TERMINALS = (
    ('native_x86_tls_snapshot', 7, (7,), 1, 28),
    ('native_x86_tls_set_commit', 8, (6, 7, 3, 1), 1, 62),
    ('native_disk_init_usercopy', 7, (6, 6, 7), 1, 30),
)
PREFIX = b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0'


def equals(raw, root, offset):
    return ' and '.join(
        f'uint(s, {root} + {offset + i}, {len(raw[i:i+8])}) == '
        f'{int.from_bytes(raw[i:i+8], "little")}' for i in range(0, len(raw), 8))


def policies():
    parts = ['\ndef metadata_profile(s:readbuf, at:u64) -> u64:']
    for contract, (_, magic) in PROFILES.items():
        parts += [f'    if uint(s, at, 8) == {int.from_bytes(magic, "little")}:',
                  f'        return {contract}']
    parts += ['    return 0', '\ndef metadata_names_size(profile:u64) -> u64:']
    for contract, (section, _) in PROFILES.items():
        parts += [f'    if profile == {contract}:',
                  f'        return {len(PREFIX + section + bytes(1))}']
    parts += ['    return 0', '\ndef terminal(s:readbuf, r:u64) -> u64:']
    for index, (name, _, _, _, _) in enumerate(TERMINALS, 1):
        raw = name.encode()
        parts += [f'    if uint(s, r + 8, 8) == {len(raw)} and {equals(raw, "r", 168)}:',
                  f'        return {index}']
    parts += ['    return 0', '\ndef terminal_signature(s:readbuf, r:u64, which:u64) -> u64:']
    for index, (_, _, params, result, effects) in enumerate(TERMINALS, 1):
        checks = [f'uint(s, r + 16, 8) == {len(params)}',
                  f'uint(s, r + 24, 8) == {result}', f'uint(s, r + 32, 8) == {effects}']
        checks += [f'uint(s, r + {40 + 8 * i}, 8) == {value}' for i, value in enumerate(params)]
        parts += [f'    if which == {index}:', '        if ' + ' and '.join(checks) + ':',
                  '            return 1', '        return 0']
    parts += ['    return 0']
    parts.append('''
def record_policy(s:readbuf, r:u64, profile:u64) -> u64:
    kind = uint(s, r, 8)
    effects = uint(s, r + 32, 8)
    which = terminal(s, r)
    if profile == 1:
        if (effects & 48) == 0 and which == 0:
            return 1
        return 0
    if profile == 7 or profile == 8:
        if kind != 2 or terminal_signature(s, r, which) == 0:
            return 0
        if profile == 7 and (which == 1 or which == 3):
            return 1
        if profile == 8 and which == 2:
            return 1
        return 0
    if profile == 9:
        if uint(s, r + 24, 8) == 16:
            return 0
        if kind == 2:
            if which == 0:
                return 1
            return 0
        if which != 0:
            return terminal_signature(s, r, which)
        if (effects & 48) == 0:
            return 1
    return 0

def edge_policy(s:readbuf, caller:u64, provider:u64) -> u64:
    source = uint(s, caller + 312, 8)
    target = uint(s, provider + 312, 8)
    which = terminal(s, caller)
    if source == 1:
        if target == 1:
            return 1
        return 0
    if source == 9:
        if which == 2:
            if target == 8:
                return 1
            return 0
        if which == 1 or which == 3:
            if target == 7:
                return 1
            return 0
        if (target == 1 or target == 9) and (uint(s, caller + 32, 8) & 48) == 0:
            return 1
    return 0
''')
    parts += ['\ndef section_names(s:readbuf, at:u64, profile:u64) -> u64:']
    for contract, (section, _) in PROFILES.items():
        parts += [f'    if profile == {contract}:',
                  f'        if {equals(PREFIX + section + bytes(1), "at", 0)}:',
                  '            return 1', '        return 0']
    parts += ['    return 0']
    return '\n'.join(parts) + '\n'


def source():
    text = previous.source()
    text = once(text, str(int.from_bytes(b'HIALVS01', 'little')),
                str(int.from_bytes(b'HIATLS01', 'little')))
    text = once(text, str(int.from_bytes(b'HIALVO01', 'little')),
                str(int.from_bytes(b'HIATLO01', 'little')))
    text = once(text,
        f"    if uint(s, get(w, row + 80), 8) != {int.from_bytes(b'HIALVW01', 'little')} or uint(s, get(w, row + 80) + 8, 8) != 1:\n        return 5",
        '    profile = metadata_profile(s, get(w, row + 80))\n'
        '    if profile == 0 or uint(s, get(w, row + 80) + 8, 8) != 1:\n'
        '        return 5\n    put(w, row + 104, profile)\n'
        '    put(w, row + 112, metadata_names_size(profile))')
    start = text.index('def object_sections(')
    end = text.index('\ndef scalar(', start)
    sections = text[start:end]
    sections = once(sections, '    base = get(w, row)',
                    '    base = get(w, row)\n    names_size = get(w, row + 112)')
    sections = sections.replace('69', 'names_size')
    sections = once(sections, 'section_names(s, names)',
                    'section_names(s, names, get(w, row + 104))')
    text = text[:start] + sections + text[end:]
    text = once(text, '18446744073709551601', '18446744073709551553')
    text = once(text, 'uint(s, r + 312, 8) != 1',
                'uint(s, r + 312, 8) != get(w, row + 104)')
    text = once(text, '    if loader_hook(s, r) != 0:\n        return 5',
                '    if loader_hook(s, r) != 0 or record_policy(s, r, get(w, row + 104)) == 0:\n        return 5')
    text = once(text, 'if same_signature(s, first, second) == 0:',
                'if same_signature(s, first, second) == 0 or edge_policy(s, first, second) == 0:')
    text = once(text,
        '        if uint(s, sym + 16, 8) == 0 or within(get(w, row + 24), uint(s, sym + 8, 8), uint(s, sym + 16, 8)) == 0:\n            return 6',
        '''        if uint(s, sym + 16, 8) == 0 or within(get(w, row + 24), uint(s, sym + 8, 8), uint(s, sym + 16, 8)) == 0:
            return 6
        prior = 0
        other = 0
        while prior < local:
            other = get(w, row + 32) + (prior + 2) * 24
            if uint(s, other + 6, 2) == 1:
                if uint(s, sym + 8, 8) < uint(s, other + 8, 8) + uint(s, other + 16, 8):
                    if uint(s, other + 8, 8) < uint(s, sym + 8, 8) + uint(s, sym + 16, 8):
                        return 6
            prior = prior + 1''')
    start = text.index('def section_names(')
    end = text.index('\ndef loader_hook(', start)
    return text[:start] + text[end:] + policies()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    text = source()
    document, names = previous.original.scalar.build_document(text, gen)
    wire = render_assembly(document).encode()
    shape = dict(functions=len(document['functions']),
        blocks=sum(len(f['blocks']) for f in document['functions']),
        instructions=sum(len(b['ops']) for f in document['functions'] for b in f['blocks']),
        maximum_block_parameters=max(len(b['params']) for f in document['functions'] for b in f['blocks']),
        source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
        function_names=names, object_capacity=24, abi_record_capacity=1024,
        output_bytes=256, workspace_bytes=65536, layout=previous.validate_layout(),
        contracts=list(PROFILES), machine_code_authored_by_python=False)
    assert shape['functions'] <= 128 and shape['blocks'] <= 1536
    assert shape['instructions'] <= 8192 and shape['maximum_block_parameters'] <= 16, shape
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'prelink.hepta').write_bytes(wire)
    (args.output / 'authoring-source.txt').write_text(text)
    (args.output / 'authoring-report.json').write_text(json.dumps(shape, indent=2, sort_keys=True) + '\n')
    print(json.dumps(shape, sort_keys=True))


if __name__ == '__main__':
    main()
