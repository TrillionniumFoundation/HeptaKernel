#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native counted completions with generation-bound one-waiter delivery."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Barrier

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_task_handoff import MAX, api, compile_unit, require, selector, token

SOURCE = selector.ROOT/'src/x86_counted_completion_v1.hepta'
OBJECT = 'b55f6e2ff4aa21e62b468d79c44e5871476d9ed9c1ac9db5f2b89fbf42a0fa94'
ALL = (1 << 32)-1
LIMIT = (1 << 39)-1


def exercise(module):
    initialize, post, take, register, finish, count = api(module, (4, 5, 4, 5, 6, 4))
    stats = Counter()
    words = (C.c_uint64*260)()
    words[:2] = [0x9911, 0xb01d]
    words[-2:] = [0x1177, 0x8855]
    base = C.addressof(words)+16
    expected = list(words)

    def reject(function, *args):
        before = bytes(words)
        require(function(*args) == 0 and bytes(words) == before, 'refusal changed state')
        stats['unchanged_refusals'] += 1

    def check(function, args, result, done, waiting=0, last=0):
        ptr, length, slot, epoch = args[:4]
        if function == initialize:
            epoch += 1
        offset = 2+4*(slot-1)
        expected[offset:offset+4] = [epoch, done, waiting, last]
        require(function(*args) == result and list(words) == expected, 'completion differential')
        stats['full_state_checks'] += 1

    for addr, size, slot in ((0, 2048, 1), (base+1, 2048, 1), (base, 2040, 1),
                             (base, 2056, 1), (base, 2048, 0), (base, 2048, 65),
                             ((1 << 47)-1024, 2048, 1), (MAX-7, 2048, 1)):
        reject(initialize, addr, size, slot, 0)
    for slot in range(1, 65):
        common = base, 2048, slot
        args = *common, 1
        first = token(slot, slot-1, 2)
        second = token(slot, 64-slot, 3)
        third = token(slot, slot-1, 4)
        reject(post, *args, 1)
        check(initialize, (*common, 0), 1, 0)
        reject(initialize, *common, 0)
        for bad in (0, 2, ALL+1, MAX):
            reject(post, *args, bad)
        for bad in (0, first | 1, first ^ 256, first | (1 << 63),
                    token(slot, 64, 2), token(slot, 0, 1)):
            reject(register, *args, bad)
        check(post, (*args, 1), 1, 1)
        check(post, (*args, 1), 1, 2)
        check(register, (*args, first), 1, 1, 0, first)
        check(take, args, 1, 0, 0, first)
        reject(take, *args)
        reject(register, *args, first)
        check(register, (*args, second), 2, 0, second, first)
        reject(initialize, *args)
        reject(register, *args, third)
        reject(finish, *args, second, 1)
        reject(finish, *args, first, 2)
        check(post, (*args, 1), second, 1, second, first)
        check(post, (*args, 1), 1, 2, second, first)
        reject(take, *args)
        reject(finish, *args, second, 2)
        reject(finish, *args, third, 1)
        check(finish, (*args, second, 1), 1, 1, 0, second)
        check(take, args, 1, 0, 0, second)
        check(register, (*args, third), 2, 0, third, second)
        check(finish, (*args, third, 2), 2, 0, 0, third)
        reject(register, *args, third)
        check(post, (*args, ALL), 1, ALL, 0, third)
        check(take, args, 1, ALL, 0, third)
        check(post, (*args, 1), 1, ALL, 0, third)
        check(count, args, ALL, ALL, 0, third)
        check(initialize, args, 2, 0)
        reject(post, *args, 1)
        reject(finish, *args, third, 1)

    args = base, 2048, 1, 2
    # A contended nonblocking call can refuse with no effect. Retry
    # only operations that the current history guarantees are valid.
    def retry(fn, *params):
        for _ in range(4096):
            result = fn(*params)
            if result:
                return result
        raise ValueError('completion contention bound')

    def post_many(index):
        gate.wait()
        for _ in range(64):
            require(retry(post, *args, 1) == 1, 'ordinary signal')
        return index

    with ThreadPoolExecutor(max_workers=8) as workers:
        gate = Barrier(8, timeout=30)
        require(list(workers.map(post_many, range(8))) == list(range(8)), 'posting threads')
        require(count(*args) == 512, 'lost concurrent counts')
        for _ in range(512):
            require(take(*args) == 1, 'consumption')
        stats['concurrent_posts'] = 512
        for turn in range(128):
            gate = Barrier(2, timeout=30)
            ticket = token(1, turn % 64, turn+2)

            def run(fn, arg):
                gate.wait()
                return retry(fn, *args, arg)

            consumer = workers.submit(run, register, ticket)
            producer = workers.submit(run, post, 1)
            pair = consumer.result(), producer.result()
            if pair == (2, ticket):
                require(finish(*args, ticket, 1) == 1, 'finish notified waiter')
            else:
                require(pair == (1, 1), 'nonlinearizable completion result')
            require(list(words)[2:6] == [2, 0, 0, ticket], 'lost or duplicate transition')
            stats['registration_races'] += 1

    words[2:6] = [LIMIT-1, ALL-1, 0, 0]
    high = base, 2048, 1, LIMIT-1
    require(post(*high, 1) == 1 and count(*high) == ALL, 'saturating count')
    require(initialize(*high) == LIMIT and words[3] == 0, 'last generation')
    reject(initialize, base, 2048, 1, LIMIT)
    reject(post, *high, 1)
    words[2] = LIMIT | (1 << 63)
    reject(post, base, 2048, 1, LIMIT, 1)
    require(list(words)[:2] == expected[:2] and list(words)[6:] == expected[6:], 'sibling or guard')
    return dict(stats)


def suite(compiler):
    source = SOURCE.read_bytes()
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'compiler')
    with TemporaryDirectory() as tmp:
        snapshot = Path(tmp)/'completion.hepta'
        snapshot.write_bytes(source)
        module, _ = compile_unit(compiler, snapshot, OBJECT, Path(tmp)/'completion')
        result = exercise(module)
    require(source == SOURCE.read_bytes() and sha256(compiler.read_bytes()).hexdigest()
            == selector.COMPILER, 'input changed')
    return dict(result, source_sha256=sha256(source).hexdigest(), object_sha256=OBJECT,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    print(json.dumps(suite(parser.parse_args().compiler.resolve()), sort_keys=True))
