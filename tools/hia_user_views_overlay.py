#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate exact-import user-buffer caller profile in native HIA.

The released VM-view overlay is reused as source authoring code, unchanged.
This profile permits precisely one user-copy terminal and the existing VM-frame
router. It does not add hardware operations or alter the ordinary linker gates.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_vm_views_overlay as base

PROFILE = 'hepta.hia.program.userviews.v1'
COMPILER_PROFILE = 'hepta.hia.userview-compiler.v1'
COMPILER_INSTRUCTIONS = 10240
MAGIC, SECTION, CONTRACT = b'HIAUVW01', '.hia.uabi', 4
PRIVILEGED_IMPORTS = {
    'native_disk_init_usercopy': (6, 6, 7),
    'native_disk_init_vm_frame': (7, 7, 7),
}
PRIVILEGED_RESULTS = {
    'native_disk_init_usercopy': 1,
    'native_disk_init_vm_frame': 3,
}
_source = base.source


@contextmanager
def configuration():
    with patch.multiple(base, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        COMPILER_INSTRUCTIONS=COMPILER_INSTRUCTIONS,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS=PRIVILEGED_IMPORTS):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = _source(gen, byte_author, bridge=bridge)
    if not bridge:
        # The old overlay's terminal templates return u64. Only the existing
        # frame router has a u32 result; match its complete name before editing
        # that one signature check. All other admission logic is retained.
        name = 'native_disk_init_vm_frame'.encode()
        assert len(name) <= 32
        packed = ', '.join(str(int.from_bytes(name[i:i + 8], 'little'))
                           for i in range(0, 32, 8))
        anchor = (f'            if match(s, get(w, record), get(w, record + 8), '
                  f'{len(name)}, {packed}) == 1:\n'
                  '                known_terminal = 1\n'
                  '                if arity != 3 or results != 1 or typ != 1 or effect != 30:\n')
        text = base.once(text, anchor, anchor.replace('typ != 1', 'typ != 3'))
        text = base.once(text, '    if get(w, 200) == 9:\n        emit8(o, w, 3)\n',
                        '    if get(w, 200) == 9:\n        emit8(o, w, 4)\n')
    return text, words, mapping, rows


def main():
    with configuration(), patch.object(base, 'source', source):
        base.main()


if __name__ == '__main__':
    main()
