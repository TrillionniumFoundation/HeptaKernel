#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent directed native review; no campaign model or oracle imports."""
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
HIGH = 0xBADA550000000000


def digest(data):
    return hashlib.sha256(data).hexdigest()


def put(data, at, *values):
    struct.pack_into('<' + 'Q' * len(values), data, at, *(v & U64 for v in values))


def word(data, at):
    return struct.unpack_from('<Q', data, at)[0]


def state(full=False):
    data = bytearray(8992)
    for fd in range(8):
        put(data, fd * 32, 13 + fd * 11, 0, 0, 0)
        put(data, 256 + fd * 16, 13 + fd * 11, 0)
        put(data, 384 + fd * 48, 101 + fd * 17, 0, 0, 0, 0, 0)
    for inode, payload in enumerate((b'abcdef', b'UVWXYZ')):
        at = 768 + inode * 4112
        put(data, at, 1001 + inode * 1000, len(payload))
        data[at + 16:at + 22] = payload
    # Two different OFDs, one shared by descriptors 0 and 5. Neither is OFD 0.
    live = {0: 3, 2: 7, 5: 3}
    if full:
        live.update({fd: 3 for fd in (1, 3, 4, 6, 7)})
    for fd, obj in live.items():
        put(data, fd * 32 + 8, obj, 3 if obj == 3 else 1)
        put(data, 256 + fd * 16 + 8, int(fd in (0, 2)))
    put(data, 384 + 2 * 48, 135, 2, 317, 3, 1024, sum(o == 3 for o in live.values()))
    put(data, 384 + 6 * 48, 203, 1, 2, 1, 0, 1)
    return data


def request(fd=0, minimum=0, command=0, number=72):
    data = bytearray((i * 71 + 9) & 255 for i in range(128))
    put(data, 0, number)
    put(data, 24, fd, command, minimum)
    return bytes(data)


def published(before, source, destination, cloexec):
    # Explicit seven-word publication footprint, independent of native planner.
    result = bytearray(before)
    obj = word(before, source * 32 + 8)
    ob = 384 + (obj - 1) * 48
    generation = word(before, destination * 32) + 1
    put(result, destination * 32, generation, obj, word(before, ob + 24))
    put(result, 256 + destination * 16, generation, cloexec)
    put(result, ob, word(before, ob) + 1)
    put(result, ob + 40, word(before, ob + 40) + 1)
    return bytes(result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--shared', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    shared_bytes, source_bytes = args.shared.read_bytes(), args.source.read_bytes()
    assert digest(shared_bytes) == 'd5ed9d294ed96945fffe5347fa76248d1640108e1fa54f381f9e20fd9c0046fb'
    assert digest(source_bytes) == '9e6e5956d768eb88c8a621f4a4f724bcef1be2a217bbe2c93480cea11078410e'
    library = C.CDLL(str(args.shared.resolve()))
    fn = library.f0
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    rows = []

    def check(label, q, before, answer, after=None, core=0):
        before = bytes(before)
        after = before if after is None else bytes(after)
        reply = b'\xa7' * 96
        qb, rb, sb = (C.create_string_buffer(data, len(data)) for data in (q, reply, before))
        actual = fn(qb, len(q), rb, 96, sb, 8992)
        expected_reply = reply if core else struct.pack('<Q', answer & U64) + bytes(88)
        assert actual == core, (label, 'core', actual, core)
        assert qb.raw == q, (label, 'request modified')
        assert rb.raw == expected_reply, (label, 'reply', rb.raw.hex())
        assert sb.raw == after, (label, 'state differs', next((i for i, (a, b) in enumerate(zip(sb.raw, after)) if a != b), None))
        rows.append({'case': label, 'core': core, 'answer': answer,
                     'before_sha256': digest(before), 'after_sha256': digest(after),
                     'request_sha256': digest(q)})
        return after

    initial = state()
    for source in (0, 5):
        for command, clo in ((0, 0), (1030, 1)):
            for minimum, destination in ((1, 1), (2, 3), (4, 4), (7, 7)):
                check(f'mixed-graph-source-{source}-cmd-{command}-minimum-{minimum}',
                      request(HIGH | source, HIGH | minimum, HIGH | command), initial,
                      destination, published(initial, source, destination, clo))

    # Successive real calls share one state, including independent descriptor flags.
    current = check('chain-plain-duplicate', request(0, 3), initial, 3, published(initial, 0, 3, 0))
    check('chain-source-cloexec-retained', request(0, 0, 1), current, 1)
    check('chain-plain-duplicate-clears-cloexec', request(3, 0, 1), current, 0)
    after_set = bytearray(current)
    put(after_set, 256 + 3 * 16 + 8, 1)
    current = check('chain-set-destination-only', request(3, HIGH | 3, HIGH | 2), current, 0, after_set)
    current = check('chain-duplicate-alias-with-cloexec', request(3, 6, 1030), current, 6, published(current, 3, 6, 1))
    check('chain-original-other-alias-flags-retained', request(5, 0, 1), current, 0)
    check('chain-new-alias-cloexec', request(6, 0, 1), current, 1)

    for label, fd, minimum, answer in (
        ('bad-source-before-bad-minimum', 8, 8, -9),
        ('closed-source-before-bad-minimum', 1, 8, -9),
        ('negative-source-before-bad-minimum', U64, 8, -9),
        ('minimum-at-limit', 0, 8, -22),
        ('negative-minimum', 0, U64, -22),
        ('minimum-high-bit-is-invalid', 0, 0x80000000, -22),
    ):
        check(label, request(fd, minimum, 1030), initial, answer)
    check('no-free-descriptor', request(0, 1), state(True), -24)
    changed = state(True)
    put(changed, 384 + 2 * 48, U64)
    check('ofd-exhaustion-before-full-table', request(0, 1), changed, -75)
    changed = state()
    put(changed, 32, U64 - 1)
    put(changed, 272, U64 - 1)
    check('first-free-exhausted-does-not-skip-to-later-free', request(0, 1), changed, -75)
    changed = state()
    put(changed, 32, U64 - 2)
    put(changed, 272, U64 - 2)
    check('last-admitted-destination-generation', request(5, 1, 1030), changed, 1, published(changed, 5, 1, 1))
    changed = state()
    put(changed, 0, U64)
    put(changed, 256, U64)
    check('source-generation-does-not-advance', request(0, 1), changed, 1, published(changed, 0, 1, 0))

    # Unrelated invalid records must reject before FD/minimum decisions and mutation.
    for label, at, value in (
        ('unrelated-fd-reserved', 7 * 32 + 24, 1),
        ('unrelated-free-fd-cloexec', 256 + 7 * 16 + 8, 1),
        ('unrelated-sidecar-generation', 256 + 7 * 16, 91),
        ('unrelated-ofd-reference-count', 384 + 6 * 48 + 40, 2),
        ('source-ofd-zero-generation', 384 + 2 * 48, 0),
        ('unrelated-inode-capacity', 776, 4097),
    ):
        changed = state()
        put(changed, at, value)
        check(label, request(8, 8), changed, -5)
    check('full-width-syscall-number-refused', request(number=HIGH | 72), initial, None, core=1)
    check('unsupported-command', request(command=3), initial, -95)

    # Independent protected-memory checks run in a child; a bad native access fails this review.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    child = os.fork()
    if child == 0:
        try:
            libc = C.CDLL(None)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            page = mmap.PAGESIZE
            dead = mmap.mmap(-1, page)
            dead_at = C.addressof(C.c_char.from_buffer(dead))
            assert libc.mprotect(dead_at, page, 0) == 0
            for lengths in ((127, 96, 8992), (128, 95, 8992), (128, 96, 8991), (128, 96, 9024)):
                assert fn(dead_at, lengths[0], dead_at, lengths[1], dead_at, lengths[2]) == 1
            # Unknown command may normalize reply without reading inaccessible canonical state.
            q = request(command=3)
            qb, rb = C.create_string_buffer(q, 128), C.create_string_buffer(b'\xa7' * 96, 96)
            assert fn(qb, 128, rb, 96, dead_at, 8992) == 0
            assert qb.raw == q and rb.raw == struct.pack('<Q', (-95) & U64) + bytes(88)
            # Whole canonical state is read-only on an ordinary error; saved registers are read-only too.
            qs = mmap.mmap(-1, page)
            ss = mmap.mmap(-1, 3 * page)
            qa, sa = C.addressof(C.c_char.from_buffer(qs)), C.addressof(C.c_char.from_buffer(ss))
            q = request(0, 8)
            C.memmove(qa, q, 128)
            C.memmove(sa, bytes(initial), 8992)
            assert libc.mprotect(qa, page, mmap.PROT_READ) == 0
            assert libc.mprotect(sa, 3 * page, mmap.PROT_READ) == 0
            assert fn(qa, 128, rb, 96, sa, 8992) == 0
            assert C.string_at(qa, 128) == q and C.string_at(sa, 8992) == bytes(initial)
            assert rb.raw == struct.pack('<Q', (-22) & U64) + bytes(88)
            os._exit(0)
        except BaseException:
            os._exit(2)
    _, wait_status = os.waitpid(child, 0)
    assert os.WIFEXITED(wait_status) and os.WEXITSTATUS(wait_status) == 0, ('protected-child', wait_status)
    protected_calls = 6
    assert args.shared.read_bytes() == shared_bytes and args.source.read_bytes() == source_bytes
    report = {
        'status': 'PASS', 'calls': len(rows) + protected_calls,
        'ordinary_calls': len(rows), 'protected_calls': protected_calls,
        'oracle_imports': [], 'script_sha256': digest(Path(__file__).read_bytes()),
        'source_sha256': digest(source_bytes), 'shared_sha256': digest(shared_bytes),
        'source_and_shared_reread': True, 'rows': rows,
        'scope': 'Independent manually constructed canonical graph, exact seven-word publication, errno precedence, delegated flags, full request/reply/state and protected-memory review; no additional VM credit.',
    }
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in ('status', 'calls', 'ordinary_calls', 'protected_calls', 'source_sha256', 'shared_sha256')}))


if __name__ == '__main__':
    main()
