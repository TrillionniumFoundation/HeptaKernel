#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Manual native openat review; no campaign models, helper imports or compilation."""
import argparse
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import struct

MAX = (1 << 64) - 1
BASE = 0x600000
MAGIC = 3544385981132393288


def sha(data):
    return hashlib.sha256(data).hexdigest()


def put(data, at, *values):
    struct.pack_into('<' + 'Q' * len(values), data, at, *(v & MAX for v in values))


def get(data, at):
    return struct.unpack_from('<Q', data, at)[0]


def graph(pin=None, full=False):
    data = bytearray(8992 if pin is None else 9024)
    for fd in range(8):
        put(data, fd * 32, 13 + fd * 11, 0, 0, 0)
        put(data, 256 + fd * 16, 13 + fd * 11, 0)
        put(data, 384 + fd * 48, 101 + fd * 17, 0, 0, 0, 0, 0)
    for inode, payload in enumerate((b'abcdef', b'UVWXYZ')):
        at = 768 + inode * 4112
        put(data, at, 1001 + inode * 1000, 6)
        data[at + 16:at + 22] = payload
        data[at + 22:at + 26] = b'JUNK'
    for fd in (range(8) if full else (0, 5)):
        put(data, fd * 32 + 8, 3, 1)
    put(data, 480, 135, 2, 1, 1, 0, 8 if full else 2)
    if pin is not None:
        put(data, 8992, MAGIC, 17, pin, 0 if pin == 0 else (1001 if pin == 1 else 2001))
    return data


def request(name=b'cedar\0', flags=0, directory=-100, address=None, number=257):
    q = bytearray((i * 37 + 9) & 255 for i in range(128)) + bytearray(96)
    put(q, 0, number)
    put(q, 24, directory, BASE + 33 if address is None else address, flags)
    for i, (inode, text) in enumerate(((2, b'cedar'), (1, b'fir'))):
        put(q, 128 + i * 48, inode, len(text))
        q[144 + i * 48:144 + i * 48 + len(text)] = text
    user = bytearray((i * 19 + 7) & 255 for i in range(4096))
    user[33:33 + len(name)] = name
    return bytes(q), bytes(user)


def published(before, flags=0, inode=2):
    # This manual graph always has FD1 and OFD0 as its lowest available slots.
    after = bytearray(before)
    generation = get(before, 32) + 1
    put(after, 32, generation, 1, (flags & 3) + 1, 0)
    put(after, 272, generation, int(bool(flags & 524288)))
    put(after, 384, get(before, 384) + 1, inode, 0, (flags & 3) + 1, flags & 1024, 1)
    at = 768 + (inode - 1) * 4112
    if flags & 512 and get(before, at + 8):
        after[at + 16:at + 16 + get(before, at + 8)] = bytes(get(before, at + 8))
        put(after, at, get(before, at) + 1, 0)
    return after


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', required=True, type=Path)
    ap.add_argument('--shared', required=True, type=Path)
    ap.add_argument('--output', required=True, type=Path)
    args = ap.parse_args()
    source, shared = args.source.read_bytes(), args.shared.read_bytes()
    assert sha(source) == 'fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635'
    assert sha(shared) == '8e9476d00773d63cd7817c65b438dbb4af7d5c88274a145d0c35273624ffc029'
    fn = C.CDLL(str(args.shared.resolve())).f0
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_int32
    rows = []

    def check(label, state, pair, result, after=None):
        q, user = pair
        state = bytes(state)
        after = state if after is None else bytes(after)
        qb, ub, sb = (C.create_string_buffer(value, len(value)) for value in (q, user, state))
        actual = fn(qb, len(q), ub, len(user), sb, len(state))
        assert (actual, qb.raw, ub.raw, sb.raw) == (result, q, user, after), (label, actual, result)
        rows.append({'case': label, 'result': result, 'state_bytes': len(state), 'input_sha256': sha(q),
                     'user_sha256': sha(user), 'state_before_sha256': sha(state), 'state_after_sha256': sha(after)})

    flags = 2 | 1024 | 524288
    s = graph()
    check('lowest-independent-FD-OFD-high-flags-truncated', s, request(flags=(0x1234 << 32) | flags), 1, published(s, flags))
    s = graph(0)
    check('truncate-exact-old-bytes-preserve-alias-cursor-and-tail', s, request(flags=512 | 2), 1, published(s, 514))
    s = graph()
    put(s, 4880, MAX, 0)
    check('empty-inode-max-generation-truncate-unchanged', s, request(flags=512), 1, published(s, 512))
    s = graph()
    put(s, 4880, MAX)
    check('nonempty-inode-max-generation-refused', s, request(flags=512), -75)
    for flags in (0, 1024):
        s = graph(2)
        check('active-inode-readonly-flags-' + str(flags), s, request(flags=flags), 1, published(s, flags))
    for flags in (1, 2, 512):
        check('active-inode-busy-flags-' + str(flags), graph(2), request(flags=flags), -26)
    s = graph(2)
    check('other-inode-truncate-preserves-active-pin', s, request(name=b'fir\0', flags=514), 1, published(s, 514, 1))
    check('relative-component-requires-cwd', graph(), request(directory=7), -95)
    s = graph()
    check('absolute-component-ignores-dirfd', s, request(name=b'/cedar\0', directory=7), 1, published(s))
    check('dirfd-low32-narrowing', s, request(directory=(0x9876 << 32) | 0xffffff9c), 1, published(s))
    q, u = request(name=b'fir\0')
    q = bytearray(q)
    put(q, 176, 2)
    check('two-distinct-namespace-names-alias-one-inode', s, (bytes(q), u), 1, published(s))
    q, u = request(flags=3)
    q = bytearray(q)
    q[175] = 1
    check('complete-namespace-padding-before-flags', graph(), (bytes(q), u), -5)
    check('invalid-access-before-unknown-path', graph(), request(name=b'unknown\0', flags=3), -22)
    check('unsupported-flags-before-unknown-path', graph(), request(name=b'unknown\0', flags=64), -95)
    check('capture-sixty-four-bytes-without-terminator', graph(), request(name=b'x' * 64), -36)
    check('bad-pointer', graph(), request(address=0), -14)
    check('empty-name', graph(), request(name=b'\0'), -2)
    check('slash-only-component', graph(), request(name=b'/\0'), -95)
    check('full-capacity-before-retained-bad-pointer', graph(full=True), request(address=0), -24)
    s = graph()
    put(s, 32, MAX)
    put(s, 272, MAX)
    check('first-free-fd-exhausted-before-name-no-skip', s, request(address=0), -75)
    s = graph()
    put(s, 384, MAX)
    check('first-free-ofd-exhausted-before-name-no-skip', s, request(address=0), -75)
    s = graph()
    put(s, 32, MAX - 1)
    put(s, 272, MAX - 1)
    check('fd-generation-last-admitted-open', s, request(), 1, published(s))
    for label, offset, value in (('magic', 8992, 1), ('epoch', 9000, 0), ('identity', 9008, 3), ('version', 9016, 2000)):
        s = graph(2)
        put(s, offset, value)
        check('malformed-pin-' + label, s, request(), -5)
    s = graph(0)
    put(s, 9016, 1)
    check('inactive-pin-nonzero-version', s, request(), -5)
    check('unknown-name-before-malformed-pin', s, request(name=b'not-in-catalog\0'), -2)
    s = graph()
    put(s, 7 * 32 + 24, 1)
    check('whole-graph-before-retained-name-error', s, request(address=0), -5)
    check('full-width-syscall-number', graph(), request(number=(1 << 32) | 257), -38)

    # The child proves early paths do not dereference inaccessible later views.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    child = os.fork()
    if child == 0:
        try:
            libc = C.CDLL(None)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            pages = mmap.mmap(-1, 5 * mmap.PAGESIZE)
            base = C.addressof(C.c_char.from_buffer(pages))
            boundary = base + 3 * mmap.PAGESIZE
            state_pointer = boundary - 8992
            assert libc.mprotect(boundary, mmap.PAGESIZE, 0) == 0
            for qlen, ulen, slen in ((223, 4096, 8992), (224, 4095, 9024), (224, 4096, 8993)):
                assert fn(boundary, qlen, boundary, ulen, boundary, slen) == -5
            qpage = mmap.mmap(-1, 2 * mmap.PAGESIZE)
            qbase = C.addressof(C.c_char.from_buffer(qpage))
            assert libc.mprotect(qbase + mmap.PAGESIZE, mmap.PAGESIZE, 0) == 0
            word = qbase + mmap.PAGESIZE - 8
            C.memmove(word, struct.pack('<Q', 17), 8)
            for size in (8992, 9024):
                assert fn(word, 224, boundary, 4096, boundary, size) == -38
            for pair, state, answer in ((request(address=0), graph(), -14),
                                         (request(address=0), graph(full=True), -24),
                                         (request(name=b'missing\0'), graph(), -2),
                                         (request(flags=3), graph(), -22)):
                q, user = pair
                qb, ub = C.create_string_buffer(q, 224), C.create_string_buffer(user, 4096)
                C.memmove(state_pointer, bytes(state), 8992)
                assert fn(qb, 224, ub, 4096, state_pointer, 9024) == answer
                assert C.string_at(state_pointer, 8992) == bytes(state)
                assert qb.raw == q and ub.raw == user
            q, user = request()
            qb, ub = C.create_string_buffer(q, 224), C.create_string_buffer(user, 4096)
            s = graph()
            C.memmove(state_pointer, bytes(s), 8992)
            assert fn(qb, 224, ub, 4096, state_pointer, 8992) == 1
            assert C.string_at(state_pointer, 8992) == bytes(published(s))
            assert libc.mprotect(boundary, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            s = graph(2)
            C.memmove(state_pointer, bytes(s), 9024)
            assert libc.mprotect(boundary, mmap.PAGESIZE, mmap.PROT_READ) == 0
            q, user = request(name=b'fir\0', flags=514)
            qb, ub = C.create_string_buffer(q, 224), C.create_string_buffer(user, 4096)
            assert fn(qb, 224, ub, 4096, state_pointer, 9024) == 1
            assert C.string_at(state_pointer, 9024) == bytes(published(s, 514, 1))
            os._exit(0)
        except BaseException:
            os._exit(2)
    _, status = os.waitpid(child, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
    assert args.source.read_bytes() == source and args.shared.read_bytes() == shared
    result = {'status': 'PASS', 'calls': len(rows) + 11, 'ordinary_calls': len(rows), 'protected_calls': 11,
              'source_sha256': sha(source), 'shared_sha256': sha(shared), 'source_and_shared_reread': True,
              'script_sha256': sha(Path(__file__).read_bytes()), 'oracle_imports': [], 'rows': rows,
              'new_vm_executions': 0, 'scope': 'Bounded resident views, dynamic two-name namespace and 8992/9024 exclusive canonical state.'}
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'calls', 'ordinary_calls', 'protected_calls', 'source_sha256', 'shared_sha256')}))


if __name__ == '__main__':
    main()
