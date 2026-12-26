#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an isolated exact-terminal boot coordinator profile in native HIA.

Only the five released activation terminal names and their complete scalar
signatures may carry privilege. Payloads retain ordinary disjoint byte
operations; no hardware opcode or address extraction is added.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_vm_views_overlay as base

PROFILE = 'hepta.hia.program.bootcall.v1'
COMPILER_PROFILE = 'hepta.hia.bootcall-compiler.v1'
COMPILER_INSTRUCTIONS = 11264
MAGIC, SECTION, CONTRACT = b'HIABCW01', '.hia.babi', 6
PRIVILEGED_IMPORTS = {
    'native_disk_init_idt_activate': (1,),
    'native_disk_init_tss_activate': (10,),
    'native_disk_init_cr3_reload': (1, 1, 1),
    'native_disk_init_pic_mask_all': (),
    'native_disk_init_stop_report': (1, 1),
}
PRIVILEGED_RESULTS = {name: 1 for name in PRIVILEGED_IMPORTS}
PRIVILEGED_EFFECTS = dict(zip(PRIVILEGED_IMPORTS, (26, 24, 24, 16, 24), strict=True))
_source = base.source


@contextmanager
def configuration():
    # Use the existing source authoring machinery without its fixed three-view
    # signature template. The five checks below are local to this new profile.
    with patch.multiple(base, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        COMPILER_INSTRUCTIONS=COMPILER_INSTRUCTIONS,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS={}):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = _source(gen, byte_author, bridge=bridge)
    if not bridge:
        empty = ('        if get(w, 200) == 9:\n'
                 '            known_terminal = 0\n'
                 '            if known_terminal == 0 and (effect & 16) != 0:\n'
                 '                return fail(w, 85)\n')
        checks = ['        if get(w, 200) == 9:', '            known_terminal = 0']
        for name, params in PRIVILEGED_IMPORTS.items():
            raw = name.encode()
            assert 0 < len(raw) <= 32
            packed = ', '.join(str(int.from_bytes(raw[i:i + 8], 'little'))
                               for i in range(0, 32, 8))
            checks += [
                f'            if match(s, get(w, record), get(w, record + 8), {len(raw)}, {packed}) == 1:',
                '                known_terminal = 1',
                f'                if arity != {len(params)} or results != 1 or typ != {PRIVILEGED_RESULTS[name]} or effect != {PRIVILEGED_EFFECTS[name]}:',
                '                    return fail(w, 85)']
            if params:
                checks += ['                if ' + ' or '.join(
                    f'get(w, record + {64 + i * 8}) != {typ}' for i, typ in enumerate(params)) + ':',
                    '                    return fail(w, 85)']
        checks += ['            if known_terminal == 0 and (effect & 16) != 0:',
                   '                return fail(w, 85)']
        text = base.once(text, empty, '\n'.join(checks) + '\n')
        text = base.once(text, '    if get(w, 200) == 9:\n        emit8(o, w, 3)\n',
                        '    if get(w, 200) == 9:\n        emit8(o, w, 6)\n')
    return text, words, mapping, rows


def main():
    with configuration(), patch.object(base, 'source', source):
        base.main()


if __name__ == '__main__':
    main()
