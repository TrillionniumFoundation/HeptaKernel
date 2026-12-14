#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an isolated anonymous-init borrowed-view caller profile in native HIA.

The unchanged VM-view authoring logic admits precisely the existing privileged
anonymous initializer with its complete original signature. Payloads cannot
encode hardware operations. Existing profiles and ordinary gates are unchanged.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_vm_views_overlay as base

PROFILE = 'hepta.hia.program.anoncall.v1'
COMPILER_PROFILE = 'hepta.hia.anoncall-compiler.v1'
COMPILER_INSTRUCTIONS = 10240
MAGIC, SECTION, CONTRACT = b'HIAACW01', '.hia.aabi', 5
PRIVILEGED_IMPORTS = {'native_disk_init_anon_init': (6, 6, 7)}
PRIVILEGED_RESULTS = {'native_disk_init_anon_init': 1}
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
        # The underlying emitter spells contract three literally. Bind the new
        # section to contract five without changing any old-profile output.
        text = base.once(text, '    if get(w, 200) == 9:\n        emit8(o, w, 3)\n',
                        '    if get(w, 200) == 9:\n        emit8(o, w, 5)\n')
    return text, words, mapping, rows


def main():
    with configuration(), patch.object(base, 'source', source):
        base.main()


if __name__ == '__main__':
    main()
