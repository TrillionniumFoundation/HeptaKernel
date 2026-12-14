#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate borrowed-view caller for three exact TLS/copy terminals.

The payload has the existing ordinary disjoint byte operations. Privilege and
atomic are effect declarations for exact external calls, never new payload
opcodes. The kernel-TLS producer, its capacities and all released locks are
untouched by this independent ordinary compiler.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS-call source authoring requires Python assertions')

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_vm_views_overlay as base

PROFILE = 'hepta.hia.program.tlscall.v1'
COMPILER_PROFILE = 'hepta.hia.tlscall-compiler.v1'
COMPILER_INSTRUCTIONS = 11000
MAGIC, SECTION, CONTRACT = b'HIATLC01', '.hia.tcabi', 9
PRIVILEGED_IMPORTS = {
    'native_x86_tls_snapshot': (7,),
    'native_x86_tls_set_commit': (6, 7, 3, 1),
    'native_disk_init_usercopy': (6, 6, 7),
}
PRIVILEGED_RESULTS = {name: 1 for name in PRIVILEGED_IMPORTS}
PRIVILEGED_EFFECTS = dict(zip(PRIVILEGED_IMPORTS, (28, 62, 30), strict=True))
_source = base.source


@contextmanager
def configuration():
    # Reuse ordinary borrowed-view emission with this isolated profile's
    # metadata and exact import checks. No existing profile is broadened.
    with patch.multiple(base, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        COMPILER_INSTRUCTIONS=COMPILER_INSTRUCTIONS,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS={}):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = _source(gen, byte_author, bridge=bridge)
    if not bridge:
        privilege = '''        flag = 1
        if token == @privilege@:
            if get(w, 200) != 9:
                return fail(w, 65)
            flag = 16
        else:
            if token != @alloc@:
                if token < @read@ or token > @trap@:
                    return fail(w, 65)
                flag = 2 << (token - @read@)
'''
        atomic = '''        flag = 1
        if token == @atomic@:
            if get(w, 200) != 9:
                return fail(w, 65)
            flag = 32
        else:
            if token == @privilege@:
                if get(w, 200) != 9:
                    return fail(w, 65)
                flag = 16
            else:
                if token != @alloc@:
                    if token < @read@ or token > @trap@:
                        return fail(w, 65)
                    flag = 2 << (token - @read@)
'''
        text = base.once(text, privilege, atomic)
        assert 'atomic' not in words
        words['atomic'] = max(words.values()) + 1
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
                '                    return fail(w, 85)',
                '                if ' + ' or '.join(
                    f'get(w, record + {64 + i * 8}) != {typ}'
                    for i, typ in enumerate(params)) + ':',
                '                    return fail(w, 85)']
        checks += ['            if known_terminal == 0 and (effect & 48) != 0:',
                   '                return fail(w, 85)']
        text = base.once(text, empty, '\n'.join(checks) + '\n')
        text = base.once(text, '    if get(w, 200) == 9:\n        emit8(o, w, 3)\n',
                        '    if get(w, 200) == 9:\n        emit8(o, w, 9)\n')
    return text, words, mapping, rows


def main():
    with configuration(), patch.object(base, 'source', source):
        base.main()


if __name__ == '__main__':
    main()
