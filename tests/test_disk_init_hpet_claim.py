#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate ownership and retry of the disk-init HPET mapping."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'tools'))
from compose_disk_init_hpet_claim import compose, once

COMPILER = 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
PARENT = 'aff04ebf5d6726c6b5a1d3b349c0cc4df1f9f65d9b2c1803bcb1d3efb17b524d'
SOURCE = '6c64ba2ad229c233b6a081b404d20eefc9edd506b1ad04376093c18ef8a02abc'
OBJECT = 'b6b2c4b046a2adfaa07e50dc725786dce64ed8773b6a7cec9314ba88832d6573'


def bound(data, expected):
    if sha256(data).hexdigest() != expected:
        raise ValueError('HPET claim input or build drift')
    return data


def check(work, compiler, source):
    def run(*cmd, **kw):
        return subprocess.run(cmd, cwd=work, stdout=subprocess.PIPE, check=True, **kw).stdout

    bound(compiler.read_bytes(), COMPILER)
    data = bound(compose(bound(source, PARENT)), SOURCE)
    (work/'claim.hepta').write_bytes(data)
    for _ in range(2):
        obj = bound(run(compiler, input=data, env={'PATH': ''}), OBJECT)
    (work/'claim.raw.o').write_bytes(obj)
    disasm = run('objdump', '-d', 'claim.raw.o')
    if len(re.findall(rb'\binvlpg\b', disasm)) != 1:
        raise ValueError('missing page invalidation')
    # Only the host trial substitutes a recording store for privileged
    # invalidation. Device, table and scheduler accesses use private RAM.
    trial = once(data, b'exports(f0,f44)\n', b'exports(f0,f44,f31,f32)\n')
    trial = once(trial, b'  _ = x86.tlb.invlpg(page)',
                 b'''  watch:u64 = const() {"value":5066752}
  _ = call(watch,zero,page) {"function":"store64"}''')
    (work/'trial.o').write_bytes(run(compiler, input=trial, env={'PATH': ''}))
    sections = dict(packet=0x480f60, interrupt=0x4c0f60, clock_state=0x4c1500,
                    tasks=0x4d1700, wait_clock=0x4d2000, test_pdpt=0x420000,
                    test_pd=0x4d3000, test_pt=0x4d4000, test_flush=0x4d5000)
    opts = [f'-Wl,--section-start=.{name}={address:#x}' for name, address in sections.items()]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *opts,
        HERE/'fixtures/disk_init_hpet_claim.c', 'trial.o', '-o', 'claim-model')
    result = run(work/'claim-model')
    if result != b'9 clean retries\n560 waits, 2808 receipts, 33033 refusals\n':
        raise ValueError('failed HPET probe and retry')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--program', type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix='hp-claim-') as tmp:
        print(check(Path(tmp), args.compiler.resolve(), args.program.read_bytes()).decode(), end='')
