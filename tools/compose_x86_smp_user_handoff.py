#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check all four released kernel slots before the second AP rendezvous."""
import argparse
from pathlib import Path
import sys

SOURCE = Path(__file__).resolve().parents[1]/'src/x86_smp_user_handoff_v1.inc.hepta'
JOIN = SOURCE.parent.parent/'tests/fixtures/x86_smp_cooperative/rendezvous.inc.hepta'


def compose(handoff, rendezvous, ready):
    header = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1)\n'
    join = rendezvous[:rendezvous.index(b'fn f1(')]
    if join.count(b'4194304') != 1 or handoff.count(b'fn ') != 3:
        raise ValueError('unexpected handoff inputs')
    join = join.replace(b'4194304', b'5570560')
    wait = ready[ready.index(b'fn f8('):ready.index(b'fn f9(')].replace(b'fn f8(', b'fn f2(')
    begin = handoff.index(b'fn f3(')
    return header+join+handoff[:begin]+wait+handoff[begin:]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    sys.stdout.buffer.write(compose(SOURCE.read_bytes(), JOIN.read_bytes(),
                                    (args.source_dir/'x86_smp_ready_v1.inc.hepta').read_bytes()))
