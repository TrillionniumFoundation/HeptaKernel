#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the native HIA fair-accounting functions against exact mathematical oracles."""
import argparse
from collections import Counter
import ctypes as C
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import struct
import subprocess
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().parents[1]/'src/task_fair_vruntime_v1.hepta'
COMPILER = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
PROGRAM = '360477c12ad07aab7148d84c081fe7e04559cbb935b28a86ec4a467c000a327d'
OBJECT = 'c194fc5c6dc4238b2a4ebfb29efa40bb04695143e719d6ba40c815fc4448472f'
ROW = struct.Struct('<5Q')
LIMIT = (1 << 64)-1
SEED = 17292026
# Linux sched_prio_to_weight in increasing signed nice order.
WEIGHTS = (
    88761, 71755, 56483, 46273, 36291,
    29154, 23254, 18705, 14949, 11916,
    9548, 7620, 6100, 4904, 3906,
    3121, 2501, 1991, 1586, 1277,
    1024, 820, 655, 526, 423,
    335, 272, 215, 172, 137,
    110, 87, 70, 56, 45,
    36, 29, 23, 18, 15,
)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(data):
    return sha256(data).hexdigest()


def weight(bits):
    nice = bits if bits < 1 << 63 else bits-(1 << 64)
    return WEIGHTS[nice+20] if -20 <= nice <= 19 else 0


def row(nice, cpu=0, vruntime=0, carry=0, runnable=1):
    return ROW.pack(runnable, nice & LIMIT, cpu, vruntime, carry)


def unpack(data):
    if len(data) != ROW.size:
        return None
    active, nice, used, value, carry = ROW.unpack(data)
    w = weight(nice)
    if active > 1 or carry >= w:
        return None
    return active, nice, used, value, carry, w


def charged(data, elapsed):
    state = unpack(data)
    if state is None or state[0] != 1:
        return None
    _, nice, cpu, v, remainder, w = state
    amount, fraction = divmod(elapsed*1024+remainder, w)
    if cpu+elapsed > LIMIT or v+amount > LIMIT:
        return None
    return row(nice, cpu+elapsed, v+amount, fraction)


def rounded(data, mode):
    state = unpack(data)
    if state is None or mode not in (0, 1, 2):
        return None
    _, _, _, v, remainder, w = state
    exact = v+Fraction(remainder, w)
    result = (int(exact), -(-exact.numerator//exact.denominator), round(exact))[mode]
    return struct.pack('<Q', result) if result <= LIMIT else None


def pick(table, cursor):
    n, rest = divmod(len(table), ROW.size)
    if rest or n > 64 or cursor >= n:
        return LIMIT
    candidates = []
    for slot in range(n):
        state = unpack(table[slot*ROW.size:(slot+1)*ROW.size])
        if state is None:
            return LIMIT
        active, _, _, v, tail, w = state
        if active:
            candidates.append((v+Fraction(tail, w), (slot-cursor) % n, slot+1))
    return min(candidates)[2] if candidates else 0


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, check=True, timeout=120, **kwargs).stdout


def compile_unit(compiler, work):
    source = SOURCE.read_bytes()
    require(digest(compiler.read_bytes()) == COMPILER and digest(source) == PROGRAM, 'input digest')
    raw = run(compiler, input=source, env={'PATH': ''})
    require(raw == run(compiler, input=source, env={'PATH': ''}) and digest(raw) == OBJECT,
            'native object reproducibility')
    obj, library = work/'fair.o', work/'fair.so'
    obj.write_bytes(raw)
    names = {line.split()[-1] for line in run('nm', '-g', '--defined-only', obj).decode().splitlines()}
    operations = ('weight', 'charge', 'round', 'pick')
    require(names == {'native_fair_'+op+'_v1' for op in operations}, 'native exports')
    require(not run('nm', '-u', obj), 'external dependency')
    run('ld', '-shared', '-z', 'noexecstack', obj, '-o', library)
    module = C.CDLL(str(library))
    for op in operations:
        fn = getattr(module, 'native_fair_'+op+'_v1')
        u, p = C.c_uint64, C.c_void_p
        fn.argtypes = [u] if op == 'weight' else [p, u, u]+([] if op == 'pick' else [p, u])
        fn.restype = u
        setattr(module, op, fn)
    return module


def buffer(payload):
    # Deliberately unaligned contents with independently checked surrounding bytes.
    return bytearray(b'\x6a'*17+payload+b'\x39'*19)


def address(data):
    return C.addressof(C.c_char.from_buffer(data))+17


class Checker:
    def __init__(self, native):
        self.native = native
        self.counts = Counter()
        self.trace = sha256()

    def update(self, op, data, parameter, capacity=None):
        size = 40 if op == 'charge' else 8
        supplied = size if capacity is None else capacity
        oracle = charged if op == 'charge' else rounded
        expected = oracle(data, parameter) if supplied == size else None
        source, dest = buffer(data), buffer(b'\xa5'*supplied)
        original = bytes(dest)
        status = getattr(self.native, op)(address(source), len(data), parameter, address(dest), supplied)
        message = (op, data.hex(), parameter, supplied)
        require(status == int(expected is not None), message)
        require(source == buffer(data), message)
        require(dest == (original if expected is None else buffer(expected)), message)
        self.counts[op+('_ok' if status else '_refused')] += 1
        self.trace.update(struct.pack('<Q', status)+dest)
        return bytes(dest[17:-19]) if status else None

    def choice(self, data, cursor):
        source = buffer(data)
        actual = self.native.pick(address(source), len(data), cursor)
        require(source == buffer(data) and actual == pick(data, cursor), ('pick', cursor, data.hex()))
        self.counts['pick_'+{0: 'idle', LIMIT: 'refused'}.get(actual, 'selected')] += 1
        self.trace.update(struct.pack('<Q', actual))
        return actual


def boundaries(c):
    for value in [*range(-24, 24), -(1 << 63), (1 << 63)-1, 1 << 32, 0xffffffff]:
        bits = value & LIMIT
        observed = c.native.weight(bits)
        require(observed == weight(bits), ('weight', value))
        c.counts['weight_valid' if observed else 'weight_invalid'] += 1
        c.trace.update(struct.pack('<Q', observed))
    for nice, w in enumerate(WEIGHTS, -20):
        fractions = sorted({0, 1, w//2-1, w//2, w//2+1, w-1})
        for rem in fractions:
            # Last representable amount for this denominator and residue.
            threshold = min(LIMIT, (((LIMIT+1)*w)-1-rem)//1024)
            for elapsed in sorted({0, 1, w-1, w, w+1, LIMIT, threshold-1, threshold,
                                   min(threshold+1, LIMIT)}):
                c.update('charge', row(nice, carry=rem), elapsed)
                c.update('charge', row(nice, 0, LIMIT, rem), elapsed)
            for value in (0, 1, 2, 3, LIMIT-1, LIMIT):
                for mode in (0, 1, 2):
                    c.update('round', row(nice, 0, value, rem), mode)
        c.update('charge', row(nice, cpu=LIMIT), 0)
        c.update('charge', row(nice, cpu=LIMIT), 1)
        c.update('charge', row(nice, cpu=LIMIT-7), 7)
        c.update('charge', row(nice, cpu=LIMIT-7), 8)
        for rem in (w, w+1, LIMIT):
            bad = row(nice, carry=rem)
            c.update('charge', bad, 1)
            c.update('round', bad, 0)
            c.choice(row(0)+bad, 0)
    for bad in (row(20), row(-21), row(1 << 63), row(0, runnable=2), row(0, runnable=LIMIT)):
        c.update('charge', bad, 7)
        c.update('round', bad, 0)
        c.choice(row(0)+bad, 0)
    for data in (b'', b'x', row(0)[:-1], row(0)+b'x', row(0)*2):
        c.update('charge', data, 1)
        c.update('round', data, 0)
    for operation, width in (('round', 8), ('charge', 40)):
        for size in (0, 1, width-1, width+1):
            c.update(operation, row(0), 1, size)
    for mode in (3, 4, LIMIT):
        c.update('round', row(0), mode)
    c.update('charge', row(0, runnable=0), 1)
    c.update('round', row(0, runnable=0), 2)
    for data in (b'', b'x', row(0)[:-1], row(0)+b'x', row(0)*65):
        c.choice(data, 0)
    for cursor in (2, 3, LIMIT):
        c.choice(row(0)*2, cursor)
    for n in range(1, 65):
        c.choice(row(0, runnable=0)*n, n-1)
        c.choice(row(0)*(n-1)+row(20, runnable=0), n-1)
    for cursor in range(64):
        require(c.choice(row(0)*64, cursor) == cursor+1, 'rotating ties')
        tasks = [row(0, vruntime=LIMIT)]*64
        tasks[cursor] = row(-20, vruntime=LIMIT-1, carry=88760)
        require(c.choice(b''.join(tasks), (cursor+1) % 64) == cursor+1, 'last eligible row')
    half = row(0, carry=512)+row(1, carry=410)
    require((c.choice(half, 0), c.choice(half, 1)) == (1, 2), 'equal fractions')
    close = row(0, carry=512)+row(1, carry=409)
    require(c.choice(close, 0) == 2, 'fraction ordering')
    require(c.choice(row(-20, carry=88760)+row(-19, carry=71754), 0) == 2, 'wide products')


def differential(c, rng):
    for nice, w in enumerate(WEIGHTS, -20):
        for _ in range(96):
            data = row(nice, rng.randrange(1 << 63), rng.getrandbits(64), rng.randrange(w))
            c.update('charge', data, rng.getrandbits(64))
            c.update('round', data, rng.randrange(3))
            initial = row(nice, rng.getrandbits(32), rng.getrandbits(40), rng.randrange(w))
            parts = [rng.randrange(1 << 30) for _ in range(rng.randrange(1, 8))]
            total = c.update('charge', initial, sum(parts))
            incremental = initial
            for amount in parts:
                incremental = c.update('charge', incremental, amount)
            require(total is not None and total == incremental, 'split charge drift')
            c.counts['split_equivalence'] += 1
    for _ in range(2048):
        count = rng.randrange(1, 65)
        items = []
        for _ in range(count):
            nice = rng.randrange(-20, 20)
            w = WEIGHTS[nice+20]
            whole = rng.choice([0, 1, LIMIT, rng.getrandbits(64)])
            items.append(row(nice, rng.getrandbits(64), whole, rng.randrange(w), rng.randrange(2)))
        c.choice(b''.join(items), rng.randrange(count))


def service(c, levels, cycles):
    table = [row(nice) for nice in levels]
    expected = [cycles*WEIGHTS[nice+20] for nice in levels]
    consumed = [0]*len(levels)
    cursor = 0
    for _ in range(sum(expected)):
        index = c.choice(b''.join(table), cursor)-1
        require(0 <= index < len(levels), 'lost runnable task')
        consumed[index] += 1
        table[index] = c.update('charge', table[index], 1)
        cursor = (index+1) % len(levels)
    require(consumed == expected, 'proportional share')
    for data, nice, used in zip(table, levels, expected, strict=True):
        require(data == row(nice, used, 1024*cycles), 'final virtual time')
    return dict(nice=levels, cpu_ns=consumed, vruntime_ns=1024*cycles)


def check(compiler):
    with TemporaryDirectory() as directory:
        c = Checker(compile_unit(compiler, Path(directory)))
        boundaries(c)
        differential(c, Random(SEED))
        shares = [service(c, levels, cycles) for levels, cycles in (
            ([-5, 0, 5], 2), ([17, 18, 19], 3), ([10, 10, 10, 10], 2))]
    require(digest(compiler.read_bytes()) == COMPILER and digest(SOURCE.read_bytes()) == PROGRAM,
            'inputs changed')
    return dict(schema='heptakernel.task-fair-vruntime.v1',
                scope='Host numeric model, exact rational CPU sharing, up to 64 rows',
                full_linux_acceptance='HOLD', linux_runtime_comparison=False,
                compiler_sha256=COMPILER, source_sha256=PROGRAM, object_sha256=OBJECT,
                oracle_digest=c.trace.hexdigest(), seed=SEED, cases=dict(c.counts), service=shares)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--write-report', type=Path)
    group.add_argument('--check-report', type=Path)
    args = parser.parse_args()
    summary = check(args.compiler.resolve(strict=True))
    encoded = (json.dumps(summary, sort_keys=True, indent=2)+'\n').encode()
    if args.write_report:
        with args.write_report.open('xb') as output:
            output.write(encoded)
    if args.check_report:
        require(args.check_report.read_bytes() == encoded, 'report mismatch')
    print(json.dumps(summary, sort_keys=True))
