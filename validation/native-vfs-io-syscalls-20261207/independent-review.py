#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent native IO review with manually constructed bytes and no oracle imports."""
import argparse
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import struct

U64 = (1 << 64) - 1
BASE = 0x600000
OFD = 384 + 2 * 48
INODE = 4880


def sha(data):
    return hashlib.sha256(data).hexdigest()


def put(data, at, *values):
    struct.pack_into('<' + 'Q' * len(values), data, at, *(v & U64 for v in values))


def get(data, at):
    return struct.unpack_from('<Q', data, at)[0]


def graph(cursor=1, append=0, mode=3):
    state = bytearray(8992)
    for i in range(8):
        put(state, i * 32, 13 + i * 11, 0, 0, 0)
        put(state, 256 + i * 16, 13 + i * 11, 0)
        put(state, 384 + i * 48, 101 + i * 17, 0, 0, 0, 0, 0)
    for i, text in enumerate((b'abcdef', b'UVWXYZ')):
        put(state, 768 + i * 4112, 1001 + i * 1000, 6)
        state[784 + i * 4112:790 + i * 4112] = text
    for fd in (0, 5):
        put(state, fd * 32 + 8, 3, mode)
    put(state, 264, 1)
    put(state, OFD, 135, 2, cursor, mode, append, 2)
    return state


def request(number=0, fd=0, address=BASE, count=1):
    data = bytearray((i * 37 + 17) & 255 for i in range(128))
    put(data, 0, number)
    put(data, 24, fd, address, count)
    return bytes(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--shared', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    native, source = args.shared.read_bytes(), args.source.read_bytes()
    assert sha(native) == 'edc758cb05db3cc56b05dce359a4a2966f61dcde7757d437ae49d639ff8b1674'
    assert sha(source) == 'c101100a72daa4ac443206ae33aa50f0a377383ff8bfc30b72eb9d76f720cbf1'
    library = C.CDLL(str(args.shared.resolve()))
    fn = library.f0
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    rows = []
    user = bytes((i * 13 + 5) & 255 for i in range(4096))

    def check(label, q, state, answer, after=None, before_user=user, after_user=None):
        state = bytes(state)
        after = state if after is None else bytes(after)
        after_user = before_user if after_user is None else bytes(after_user)
        qb, ub, sb = (C.create_string_buffer(data, len(data)) for data in (q, before_user, state))
        actual = C.c_int32(fn(qb, 128, ub, 4096, sb, 8992)).value
        assert actual == answer and qb.raw == q and ub.raw == after_user and sb.raw == after, (label, actual, answer)
        rows.append({'case': label, 'answer': answer, 'before_state_sha256': sha(state),
                     'after_state_sha256': sha(after), 'before_user_sha256': sha(before_user),
                     'after_user_sha256': sha(after_user)})
        return bytearray(after), after_user

    # Two real calls through different FDs advance one shared cursor.
    before = graph()
    after = bytearray(before)
    put(after, OFD, 136)
    put(after, OFD + 16, 4)
    changed = bytearray(user)
    changed[4090:4093] = b'VWX'
    state, current_user = check('read-end-of-user-window', request(fd=0x123400000000, address=BASE + 4090, count=3), before, 3, after, after_user=changed)
    after = bytearray(state)
    put(after, OFD, 137)
    put(after, OFD + 16, 6)
    changed = bytearray(current_user)
    changed[12:14] = b'YZ'
    check('alias-read-observes-advanced-cursor-and-short-eof', request(fd=5, address=BASE + 12, count=20), state, 2, after, current_user, changed)

    for label, cursor, append, count, offset, position, amount, size in (
        ('overwrite', 2, 0, 3, 13, 2, 3, 6),
        ('zero-gap-before-write', 10, 0, 2, 3, 10, 2, 12),
        ('append-ignores-prior-cursor', 317, 1024, 2, 4094, 6, 2, 8),
        ('partial-write-at-capacity', 4094, 0, 10, 100, 4094, 2, 4096),
    ):
        before = graph(cursor, append)
        # Unused file tail is intentionally nonzero: a gap must be cleared.
        before[INODE + 22:INODE + 26] = b'JUNK'
        after = bytearray(before)
        if position > 6:
            after[INODE + 22:INODE + 16 + position] = bytes(position - 6)
        after[INODE + 16 + position:INODE + 16 + position + amount] = user[offset:offset + amount]
        put(after, INODE, 2002, size)
        put(after, OFD, 136)
        put(after, OFD + 16, position + amount)
        check(label, request(1, 5, BASE + offset, count), before, amount, after)

    for label, q, before, answer in (
        ('invalid-fd-precedes-count-and-address', request(1, 8, U64, 4097), graph(), -9),
        ('readonly-write-precedes-user-address', request(1, 0, U64, 1), graph(mode=1), -9),
        ('writeonly-read-precedes-user-address', request(0, 0, U64, 1), graph(mode=2), -9),
        ('count-over-limit', request(count=4097), graph(), -22),
        ('request-crosses-user-window', request(address=BASE + 4095, count=2), graph(), -14),
        ('zero-count-null-address', request(address=0, count=0), graph(), 0),
        ('zero-count-noncanonical-address', request(address=1 << 47, count=0), graph(), -14),
        ('eof-does-not-mutate', request(count=12), graph(cursor=6), 0),
        ('positive-write-at-capacity', request(1, count=1), graph(cursor=4096), -28),
        ('append-preserves-original-count-overflow-order', request(1, count=1), graph(cursor=(1 << 63) - 1, append=1024), -22),
        ('full-width-number-refused', request(1 << 32), graph(), -38),
        ('negative-number-refused', request(U64), graph(), -38),
    ):
        check(label, q, before, answer)
    for label, at in (('ofd-epoch-exhausted', OFD), ('inode-epoch-exhausted', INODE)):
        before = graph()
        put(before, at, U64)
        check(label, request(1), before, -5)
    before = graph()
    put(before, INODE, U64)
    after = bytearray(before)
    put(after, OFD, 136)
    put(after, OFD + 16, 2)
    changed = bytearray(user)
    changed[0] = ord('V')
    check('read-does-not-require-inode-epoch-headroom', request(), before, 1, after, after_user=changed)
    before = graph()
    put(before, 7 * 32 + 24, 1)
    check('whole-graph-validation-before-mutation', request(), before, -5)
    check('bad-user-address-precedes-unrelated-graph-error', request(address=0), before, -14)

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    child = os.fork()
    if child == 0:
        try:
            libc = C.CDLL(None)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            dead = mmap.mmap(-1, mmap.PAGESIZE)
            address = C.addressof(C.c_char.from_buffer(dead))
            assert libc.mprotect(address, mmap.PAGESIZE, 0) == 0
            for qlen, ulen, slen in ((127, 4096, 8992), (128, 4095, 8992), (128, 4096, 8991), (128, 4096, 9024)):
                assert C.c_int32(fn(address, qlen, address, ulen, address, slen)).value == -5
            for q, state in ((request(count=0, address=0), graph()), (request(count=1), graph(cursor=6))):
                qb, sb = C.create_string_buffer(q, 128), C.create_string_buffer(bytes(state), 8992)
                assert fn(qb, 128, address, 4096, sb, 8992) == 0
                assert qb.raw == q and sb.raw == bytes(state)
            q = C.create_string_buffer(struct.pack('<Q', 2), 8)
            assert C.c_int32(fn(q, 128, address, 4096, address, 8992)).value == -38
            os._exit(0)
        except BaseException:
            os._exit(2)
    _, status = os.waitpid(child, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
    assert args.shared.read_bytes() == native and args.source.read_bytes() == source
    result = {'status': 'PASS', 'calls': len(rows) + 7, 'ordinary_calls': len(rows), 'protected_calls': 7,
              'source_sha256': sha(source), 'shared_sha256': sha(native), 'script_sha256': sha(Path(__file__).read_bytes()),
              'oracle_imports': [], 'source_and_shared_reread': True, 'rows': rows,
              'new_vm_executions': 0, 'scope': 'Fixed mapped user window and 8992-byte canonical graph only; no executable-pin, arbitrary user-fault, or general ssize_t claim.'}
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: result[k] for k in ('status', 'calls', 'ordinary_calls', 'protected_calls', 'source_sha256', 'shared_sha256')}))


if __name__ == '__main__':
    main()
