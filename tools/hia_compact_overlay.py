#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an isolated four-value, scalar-result compact borrowed-view profile.

Only the new payload header selects its smaller frame layout. The compiler's
own source and every predecessor header retain the original frame templates,
capacities, operation set and emitted object bytes.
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
import hia_link_disjoint_overlay as parent

PROFILE = 'hepta.hia.program.compact.v1'
COMPILER_PROFILE = 'hepta.hia.compact-compiler.v1'
COMPILER_INSTRUCTIONS = 10000
FLAG = 744
MAX_VALUES = 4
SCRATCH_BYTES = 80
RESULT_OFFSET = 64
EXPORT_RESULT_BYTES = 16
CONTROLS = ('wide-values', 'tuple-results', 'old-private-frame', 'old-export-frame',
            'wrong-private-result-offset', 'wrong-export-result-offset', 'skip-mode-reset')
once = parent.once


def segment(text, name, transform):
    begin = text.index('def ' + name + '(')
    end = text.find('\ndef ', begin + 1)
    if end < 0:
        end = len(text)
    return text[:begin] + transform(text[begin:end]) + text[end:]


def source(gen, byte_author, control=None):
    assert control is None or control in CONTROLS
    text, words, mapping, rows = parent.source(gen, byte_author)
    assert not any(token in text for token in ('get(w, 744)', 'put(w, 744,', 'store(w, 744,'))
    begin = text.index('        put(w, 736, 0)\n')
    end = text.index('        if get(w, 32) != 0:\n', begin)
    previous = text[begin:end]
    # Share only header dispatch bodies, keeping their exact old capacities.
    # Every pass resets the new mode; only the exact payload token selects it.
    # Both compiler headers therefore retain the predecessor frame layout.
    header = once(previous, '        put(w, 736, 0)\n',
        f'        put(w, {FLAG}, 0)\n'
        '        put(w, 736, 0)\n'
        f'        if get(w, 8) == @{PROFILE}@:\n'
        f'            put(w, {FLAG}, 1)\n')
    header = once(header, f'if get(w, 8) == @{parent.PROFILE}@:\n',
        f'if get(w, 8) == @{parent.PROFILE}@ or get(w, {FLAG}) == 1:\n')
    header = once(header, f'expect(s, w, @{parent.PROFILE}@)\n',
        'expect(s, w, get(w, 8))\n')
    header = once(header, f'if get(w, 8) == @{parent.COMPILER_PROFILE}@:\n',
        f'if get(w, 8) == @{parent.COMPILER_PROFILE}@ or get(w, 8) == @{COMPILER_PROFILE}@:\n')
    header = once(header, f'expect(s, w, @{parent.COMPILER_PROFILE}@)\n',
        'expect(s, w, get(w, 8))\n')
    text = text[:begin] + header + text[end:]
    # Both function signatures and every block signature stage at most four
    # values. A view occupies its complete two-word, sixteen-byte slot.
    text = segment(text, 'parse_params', lambda body: once(body,
        '        if count >= 16:\n',
        '        if count >= 16 or (get(w, 744) == 1 and count >= 4):\n'))
    # The same scratch is used by private calls, block edges and instructions.
    text = segment(text, 'args', lambda body: once(body,
        '        if n >= 16:\n',
        '        if n >= 16 or (get(w, 744) == 1 and n >= 4):\n'))
    text = segment(text, 'view_signature', lambda body: once(body,
        '    if count > 6:\n',
        '    if count > 6 or (get(w, 744) == 1 and count > 4):\n'))
    # No tuple or resource result may reach the compact result area. These
    # checks cover private functions as well as publicly exported functions.
    text = segment(text, 'read_result_types', lambda body: once(once(body,
        '        if count >= 3:\n',
        '        if count >= 3 or (get(w, 744) == 1 and count >= 1):\n'),
        '        if scalar_type(t) != 1 and resource_type(t) != 1:\n',
        '        if get(w, 744) == 1 and scalar_type(t) != 1:\n'
        '            return fail(w, 3)\n'
        '        if scalar_type(t) != 1 and resource_type(t) != 1:\n'))
    text = segment(text, 'owned_read_outputs', lambda body: once(body,
        '        if count >= 3:\n',
        '        if count >= 3 or (get(w, 744) == 1 and count >= 1):\n'))
    original_frame = '    return (get(w, FBASE + get(w, 72) * FSTRIDE + 40) + 2) * 16 + 576\n'
    compact_frame = '    scratch = 576\n' \
        '    if get(w, 744) == 1:\n' \
        '        scratch = 80\n' \
        '    return (get(w, FBASE + get(w, 72) * FSTRIDE + 40) + 2) * 16 + scratch\n'
    text = segment(text, 'frame', lambda body: once(body, original_frame, compact_frame))
    assert text.count('0 - frame(w) + 512') == 3
    text = text.replace('0 - frame(w) + 512', '0 - frame(w) + compact_result_offset(w)')
    text += '''
def compact_result_offset(w:mutbuf) -> u64:
    if get(w, 744) == 1:
        return 64
    return 512
'''
    def wrapper(body):
        body = once(body, '    frame_size = (count + 4) * 16\n',
            '    frame_size = (count + 4) * 16\n'
            '    result_slot = 18446744073709551552\n'
            '    if get(w, 744) == 1:\n'
            '        frame_size = (count + 1) * 16\n'
            '        result_slot = 18446744073709551600\n')
        body = once(body, '    mem(o, w, 141, 6, 5, 18446744073709551552)\n',
            '    mem(o, w, 141, 6, 5, result_slot)\n')
        return once(body, '        mem(o, w, 139, 0, 5, 18446744073709551552)\n',
            '        mem(o, w, 139, 0, 5, result_slot)\n')
    text = segment(text, 'view_export_wrapper', wrapper)
    if control == 'wide-values':
        for old, new in (
                ('get(w, 744) == 1 and count >= 4', 'get(w, 744) == 1 and count >= 5'),
                ('get(w, 744) == 1 and n >= 4', 'get(w, 744) == 1 and n >= 5'),
                ('get(w, 744) == 1 and count > 4', 'get(w, 744) == 1 and count > 5')):
            text = once(text, old, new)
    if control == 'tuple-results':
        assert text.count('get(w, 744) == 1 and count >= 1') == 2
        text = text.replace('get(w, 744) == 1 and count >= 1', 'get(w, 744) == 1 and count >= 2')
    if control == 'old-private-frame':
        text = once(text, compact_frame, compact_frame.replace('scratch = 80', 'scratch = 576'))
    if control == 'old-export-frame':
        text = once(text, '        frame_size = (count + 1) * 16\n',
                    '        frame_size = (count + 4) * 16\n')
    if control == 'wrong-private-result-offset':
        text = segment(text, 'compact_result_offset', lambda body:
                       once(body, '        return 64\n', '        return 48\n'))
    if control == 'wrong-export-result-offset':
        text = once(text, '        result_slot = 18446744073709551600\n',
                    '        result_slot = 18446744073709551584\n')
    if control == 'skip-mode-reset':
        text = once(text, f'        put(w, {FLAG}, 0)\n', '')
    for word in (PROFILE, COMPILER_PROFILE):
        assert word not in words and len(word) <= 32
        words[word] = max(words.values()) + 1
    return text, words, mapping, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--control', choices=CONTROLS)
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
    assert wire.startswith(b'hia-asm.v1 hepta.hia.program.v8 selfhost\n')
    seed = wire.replace(b'hepta.hia.program.v8 selfhost\n',
        (parent.COMPILER_PROFILE + ' selfhost_exec\n').encode(), 1)
    successor = wire.replace(b'hepta.hia.program.v8 selfhost\n',
        (COMPILER_PROFILE + ' selfhost_exec\n').encode(), 1)
    for name, raw in (('authoring-source.txt', text.encode()), ('candidate-core.hepta', wire),
                      ('candidate-seed.hepta', seed), ('candidate-self.hepta', successor)):
        (args.output / name).write_bytes(raw)
    shape = dict(functions=len(doc['functions']), blocks=sum(len(f['blocks']) for f in doc['functions']),
        instructions=sum(len(b['ops']) for f in doc['functions'] for b in f['blocks']),
        source_bytes=len(successor), source_sha256=hashlib.sha256(successor).hexdigest(),
        seed_sha256=hashlib.sha256(seed).hexdigest(), private_layout=rows,
        function_names=names, compiled_control=args.control, compact_flag_offset=FLAG,
        old_modes_and_self_compiler_use_compact_layout=False,
        compact_parameters_and_edge_values=MAX_VALUES, compact_scratch_bytes=SCRATCH_BYTES,
        compact_private_result_offset=RESULT_OFFSET, compact_export_result_bytes=EXPORT_RESULT_BYTES,
        ordinary_metadata_contract=1, old_capacities_unchanged=True, machine_code_authored_by_python=False)
    (args.output / 'authoring-report.json').write_text(json.dumps(shape, indent=2, sort_keys=True) + '\n')
    print(json.dumps(shape, sort_keys=True), flush=True)
    assert shape['functions'] <= 192 and shape['blocks'] <= 2048
    assert shape['instructions'] <= COMPILER_INSTRUCTIONS, (shape['instructions'], COMPILER_INSTRUCTIONS)
    assert len(successor) <= 1048576, (len(successor), 1048576)


if __name__ == '__main__':
    main()
