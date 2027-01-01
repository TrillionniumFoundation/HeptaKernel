#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an isolated prepared-anonymous-init caller with exact long names."""
from __future__ import annotations
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared-anon-call authoring requires assertions')
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_vm_views_overlay as base

PROFILE = 'hepta.hia.program.panoncall.v1'
COMPILER_PROFILE = 'hepta.hia.panoncall-compiler.v1'
COMPILER_INSTRUCTIONS = 10240
MAGIC, SECTION, CONTRACT = b'HIAPAW01', '.hia.pabi', 11
INIT = 'native_disk_init_prepared_shared_anon_init_v1'
PRIVILEGED_IMPORTS = {INIT: (6, 6, 7)}
PRIVILEGED_RESULTS = {INIT: 1}
_source = base.source


@contextmanager
def configuration():
    with patch.multiple(base, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        COMPILER_INSTRUCTIONS=COMPILER_INSTRUCTIONS,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS={}):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = _source(gen, byte_author, bridge=bridge)
    if not bridge:
        raw = INIT.encode('ascii')
        assert len(raw) == 45
        packed = lambda part: ', '.join(str(int.from_bytes(part[i:i + 8], 'little'))
                                       for i in range(0, 32, 8))
        # Token bounds are already established. Total length admission precedes
        # both reads; each match spans at most 32 bytes (maximum shift 56).
        empty = ('        if get(w, 200) == 9:\n'
                 '            known_terminal = 0\n'
                 '            if known_terminal == 0 and (effect & 16) != 0:\n'
                 '                return fail(w, 85)\n')
        checks = ('        if get(w, 200) == 9:\n'
                  '            known_terminal = 0\n'
                  '            if get(w, record + 8) == 45:\n'
                  f'                if match(s, get(w, record), 32, 32, {packed(raw[:32])}) == 1:\n'
                  f'                    if match(s, get(w, record) + 32, 13, 13, {packed(raw[32:])}) == 1:\n'
                  '                        known_terminal = 1\n'
                  '                        if arity != 3 or results != 1 or typ != 1 or effect != 30:\n'
                  '                            return fail(w, 85)\n'
                  '                        if get(w, record + 64) != 6 or get(w, record + 72) != 6 or get(w, record + 80) != 7:\n'
                  '                            return fail(w, 85)\n'
                  '            if known_terminal == 0 and (effect & 16) != 0:\n'
                  '                return fail(w, 85)\n')
        text = base.once(text, empty, checks)
        text = base.once(text, '    if get(w, 200) == 9:\n        emit8(o, w, 3)\n',
                        '    if get(w, 200) == 9:\n        emit8(o, w, 11)\n')
    return text, words, mapping, rows


def main():
    with configuration(), patch.object(base, 'source', source):
        base.main()


if __name__ == '__main__':
    main()
