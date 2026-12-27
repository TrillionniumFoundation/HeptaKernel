#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check HIA FUTEX_WAKE_OP arithmetic against a signed integer model."""
import argparse
import ctypes
import hashlib
from itertools import product
import json
import operator
from pathlib import Path
from random import Random
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
COMPILER = 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
PROGRAM = '69b29ec4b88003066f41a70974ef4c013c53a5f3b355df54919e312eed99207d'
OBJECT = 'd784569a0ee4e3e673c2392c05db69c1cdf1eab614d473db7b88ab95ad54d8f1'
PREFIX = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f137)\n'
WORD = 1 << 32
RELATIONS = (operator.eq, operator.ne, operator.lt, operator.le, operator.gt, operator.ge)


def signed(value, width):
    field = value % (1 << width)
    return field if field < 1 << (width-1) else field - (1 << width)


def model(old, packed):
    if not 0 <= old < WORD or not 0 <= packed < WORD:
        return 0
    op_tag, rest = divmod(packed, 1 << 28)
    relation, pair = divmod(rest, 1 << 24)
    raw_arg, raw_limit = divmod(pair, 4096)
    shifted, opcode = divmod(op_tag, 8)
    value = signed(old, 32)
    arg = signed(raw_arg, 12)
    if shifted:
        arg = 2 ** (arg % 32)
    if opcode > 4:
        return 0
    changed = (arg, value+arg, value | arg, value & ~arg, value ^ arg)[opcode] % WORD
    # The x86 operation precedes comparison selection in futex_atomic_op_inuser.
    if relation >= len(RELATIONS):
        status = 3
    else:
        status = 1 + int(RELATIONS[relation](value, signed(raw_limit, 12)))
    return status * WORD + changed


def vectors():
    previous = (-2**31, -2049, -2048, -33, -1, 0, 1, 31, 32, 2047, 2048, 2**31-1)
    limits = (-2048, -32, -1, 0, 1, 31, 32, 2047)
    for tag, old, arg, cmpval in product(range(256), previous, limits, limits):
        yield old % WORD, tag << 24 | (arg % 4096) << 12 | (cmpval % 4096)
    for i in range(4096):
        for opcode in range(5):
            for shift in (0, 1):
                tag = shift << 31 | opcode << 28 | (i % 6) << 24
                yield signed(i, 12) % WORD, tag | i << 12 | ((i+1) % 4096)
    generator = Random(0x57414b45)
    for _ in range(65536):
        yield generator.getrandbits(32), generator.getrandbits(32)
    for high, low in product((WORD, WORD+1, 1 << 63, 2**64-1), (0, WORD-1)):
        yield high, low
        yield low, high


def check(compiler):
    digest = lambda data: hashlib.sha256(data).hexdigest()
    if digest(compiler.read_bytes()) != COMPILER:
        raise ValueError('kernel-tlb compiler')
    source = PREFIX + (ROOT/'src/disk_init_futex_wake_op_v1.inc.hepta').read_bytes()
    if digest(source) != PROGRAM:
        raise ValueError('WAKE_OP program')
    with TemporaryDirectory(prefix='wake-op-') as tmp:
        work = Path(tmp)
        objects = [subprocess.check_output([compiler], cwd=work, input=source, env={'PATH': ''})
                   for _ in range(2)]
        if objects[0] != objects[1] or digest(objects[0]) != OBJECT:
            raise ValueError('WAKE_OP compilation')
        (work/'wake.o').write_bytes(objects[0])
        subprocess.run(['cc', '-shared', '-Wl,-z,noexecstack', 'wake.o', '-o', 'wake.so'],
                       cwd=work, check=True)
        evaluate = ctypes.CDLL(str(work/'wake.so')).f137
        evaluate.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        evaluate.restype = ctypes.c_uint64
        counts = [0]*4
        for old, packed in vectors():
            expected = model(old, packed)
            actual = evaluate(old, packed)
            if expected != actual:
                raise ValueError(f'old={old:#x} op={packed:#x} expected={expected:#x} actual={actual:#x}')
            counts[actual >> 32] += 1
        return dict(compiler_sha256=COMPILER, object_sha256=OBJECT, program_sha256=PROGRAM,
                    trials=sum(counts), unsupported=counts[0], comparison_false=counts[1],
                    comparison_true=counts[2], bad_comparison=counts[3], guest_test=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.compiler.resolve()), sort_keys=True))
