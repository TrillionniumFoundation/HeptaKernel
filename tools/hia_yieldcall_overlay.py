#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile a three-view HIA caller with two exact frame and scheduler imports."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

PROFILE = 'hepta.hia.program.yieldcall.v1'
COMPILER_PROFILE = 'hepta.hia.yieldcall-compiler.v1'
FRAME = 'native_disk_init_usercopy_frame'
DISPATCH = 'native_disk_init_yield'
CONTRACT = 41


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--tools', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    sys.path[:0] = [str(args.hepta.resolve()), str(args.tools.resolve())]
    import hia_snapcall_overlay as snap
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    from tools.hia_selfhost_cli import _bytes
    boot = snap.boot

    @contextmanager
    def configuration():
        with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                            MAGIC=b'HIAYLW01', SECTION='.hia.yld1', CONTRACT=CONTRACT,
                            PRIVILEGED_IMPORTS={FRAME: (7, 7, 7), DISPATCH: (7, 1, 1)},
                            PRIVILEGED_RESULTS={FRAME: 3, DISPATCH: 1},
                            PRIVILEGED_EFFECTS={FRAME: 30, DISPATCH: 62}):
            yield

    # Keep the existing exact checks and effect grammar, including atomic.
    with patch.object(snap, 'configuration', configuration):
        text, words, mapping, _ = snap.source(gen, _bytes)
    text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 12)\n",
                          f"    if get(w, 200) == 9:\n        emit8(o, w, {CONTRACT})\n")
    with patch.multiple(gen, SOURCE=text, W=words, **mapping):
        doc, _ = gen.document()
    wire = render_assembly(doc).encode()
    header, body = wire.split(b'\n', 1)
    assert header == b'hia-asm.v1 hepta.hia.program.v8 selfhost'
    assert len(doc['functions']) <= 192
    assert sum(len(f['blocks']) for f in doc['functions']) <= 2048
    assert sum(len(b['ops']) for f in doc['functions'] for b in f['blocks']) <= boot.COMPILER_INSTRUCTIONS
    args.output.mkdir(exist_ok=True, parents=True)
    for name, token in [('seed', boot.COMPILER_PROFILE), ('self', COMPILER_PROFILE)]:
        program = f'hia-asm.v1 {token} selfhost_exec\n'.encode()+body
        assert len(program) <= 1048576
        (args.output/f'candidate-{name}.hepta').write_bytes(program)


if __name__ == '__main__':
    main()
