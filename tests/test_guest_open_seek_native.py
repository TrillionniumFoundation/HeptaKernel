#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Linux lseek comparison and native shared-OFD cursor ownership experiments."""
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import get, invoke, put, signed, words
from test_guest_open_pio_native import Model as PioModel, compose as pio_compose
from test_guest_pio_native import compile_subject
from test_guest_io_native import LOCK, U64

MAX_OFFSET = (1 << 63) - 1


class Model(PioModel):
    def operate(self, op, arg, extra=0, append=0, clo=0, user=b''):
        if op != 7:
            return super().operate(op, arg, extra, append, clo, user)
        fd, origin = arg & 0xffffffff, append & 0xffffffff
        if fd >= 8 or self.fds[fd][1] is None: return -9, user
        desc = self.ofds[self.fds[fd][1]]
        if origin not in (0, 1, 2): return -22, user
        base = (0, desc[2], self.inodes[desc[1]][1])[origin]
        position = base + signed(extra)
        if not 0 <= position <= MAX_OFFSET: return -22, user
        if position != desc[2]:
            if desc[0] == U64: return -75, user
            desc[0] += 1
            desc[2] = position
        return position, user


def compose(funcs, before, op, arg, extra=0, append=0, clo=0, user=b''):
    if op != 7:
        return pio_compose(funcs, before, op, arg, extra, append, clo, user)
    q = words(3, 7, arg, extra, append, clo)
    rc, reply, after = invoke(funcs['owner'], q, b'?' * 96, before)
    result = signed(get(reply, 8)) if get(reply, 8) else get(reply, 16)
    assert rc == (2 if result == -5 else 0), (rc, result)
    assert reply[24:] == bytes(72)
    return result, after, user, q


def check(funcs, model, *args, **kwargs):
    before = model.encode()
    actual, after, user, _ = compose(funcs, before, *args, **kwargs)
    expected, wanted_user = model.operate(*args, **kwargs)
    assert (actual, after, user) == (expected, model.encode(), wanted_user), (
        args, kwargs, actual, expected,
        next((i for i, (a, b) in enumerate(zip(after, model.encode())) if a != b), None))
    if args[0] == 7:
        assert after[:384] == before[:384] and after[768:] == before[768:]
        if actual < 0: assert after == before
    return actual


def mixed_campaign(funcs):
    model = Model(); calls = 0
    operations = [
        (0, 1, 3, 0, 1, b''), (0, 1, 3, 0, 0, b''), (1, 0, 0, 0, 0, b''),
        (7, 0, 2, 0, 0, b''), (3, 2, 2, 0, 0, b'??'), (3, 1, 1, 0, 0, b'?'),
        (7, 2, -2, 2, 0, b''), (4, 0, 2, 0, 0, b'XY'),
        (7, 0, 12, 0, 0, b''), (4, 2, 2, 0, 0, b'Z!'),
        (7, 1, 0, 0, 0, b''), (3, 1, 14, 0, 0, b'?' * 14),
        (7, 0, MAX_OFFSET, 0, 0, b''), (3, 2, 3, 0, 0, b'???'),
        (5, 2, 3, 0, 0, b'???'), (6, 2, 1, 0, 0, b'Q'),
        (4, 2, 1, 0, 0, b'!'), (7, 0, -MAX_OFFSET, 1, 0, b''),
        (7, 2, 1 << 32, 0, 0, b''), (3, 0, 0, 0, 0, b''),
        (0, 1, 3, 1024, 0, b''), (7, 3, MAX_OFFSET, 0, 0, b''),
        (6, 3, 1, 0, 0, b'+'), (4, 3, 1, 0, 0, b'!'),
        (2, 0, 0, 0, 0, b''), (0, 2, 3, 0, 0, b''),
        (7, 0, 0, 2, 0, b''), (7, 2, 0, 1, 0, b''),
    ]
    for args in operations: check(funcs, model, *args); calls += 1
    randomizer = random.Random(202612051)
    for _ in range(500):
        op = randomizer.randrange(8); fd = randomizer.randrange(10)
        if op == 0:
            args = (op, randomizer.choice((1, 2)), randomizer.choice((1, 2, 3)),
                    randomizer.choice((0, 1024)), randomizer.randrange(2), b'')
        elif op < 3: args = (op, fd, 0, 0, 0, b'')
        elif op == 7:
            args = (7, fd, randomizer.choice((-MAX_OFFSET, -7, -1, 0, 1, 7, 4096, 8192, MAX_OFFSET)),
                    randomizer.randrange(4), 0, b'')
        else:
            n = randomizer.choice((0, 1, 3, 7, 64))
            off = randomizer.choice((0, 3, 4094, 8192)) if op >= 5 else 0
            args = (op, fd, n, off, 0, bytes([randomizer.randrange(256)]) * n)
        check(funcs, model, *args); calls += 1
    return calls


def bounds_campaign(funcs):
    calls = 0
    for access in (1, 2, 3):
        for cursor in (0, 1, 4095, 4096, 4097, 1 << 32, MAX_OFFSET):
            for offset in (-(1 << 63), -MAX_OFFSET, -7, -1, 0, 1, 7, 1 << 32, MAX_OFFSET):
                for origin in (0, 1, 2, 5, U64, 0xaabbccdd00000001):
                    model = Model(); model.operate(0, 1, access); model.operate(1, 0)
                    model.ofds[0][2] = cursor
                    check(funcs, model, 7, 0xaabbccdd00000001, offset, origin); calls += 1
    for gen in (U64 - 1, U64):
        for offset in (0, 1, 2, MAX_OFFSET):
            for origin in (0, 1, 2):
                model = Model(); model.operate(0, 1, 3); model.ofds[0][0] = gen
                model.ofds[0][2] = 1
                check(funcs, model, 7, 0, offset, origin); calls += 1
    for fd in (0, 8, U64, 1 << 32):
        for origin in (0, 1, 5, U64):
            model = Model()
            check(funcs, model, 7, fd, U64, origin); calls += 1
    return calls


def stale_campaign(funcs):
    calls = 0
    for op in (3, 4, 5, 6):
        for actor in ('same', 'alias', 'independent', 'noop', 'away-and-back'):
            model = Model(); model.operate(0, 1, 3); model.operate(1, 0); model.operate(0, 1, 3)
            original = model.encode(); user = b'XYZ'
            _, expected_after, expected_user, tx = compose(funcs, original, op, 0, 3, 0, user=user)
            seekfd = 1 if actor == 'alias' else 2 if actor == 'independent' else 0
            check(funcs, model, 7, seekfd, 0 if actor == 'noop' else 2, 0)
            if actor == 'away-and-back': check(funcs, model, 7, 0, 0, 0)
            before = model.encode()
            actual = invoke(funcs['owner'], tx, user, before)
            if actor in ('same', 'alias', 'away-and-back'):
                assert actual == (-5, user, before), (op, actor, actual[0])
            else:
                result, wanted = model.operate(op, 0, 3, 0, user=user)
                assert actual == (result, wanted, model.encode()), (op, actor)
            calls += 1
    return calls


def malformed_campaign(funcs):
    calls = 0; model = Model(); model.operate(0, 1, 3); before = model.encode()
    request = words(3, 7, 0, 2, 0, 0)
    for size in (8, 47, 49, 344, 8392):
        bad = request[:size].ljust(size, b'?')
        rc, reply, after = invoke(funcs['owner'], bad, b'?' * 96, before)
        assert rc == 2 and signed(get(reply, 8)) == -5 and after == before; calls += 1
    for size in (0, 95):
        rc, reply, after = invoke(funcs['owner'], request, b'?' * size, before)
        assert (rc, reply, after) == (1, b'?' * size, before); calls += 1
    for off in (8, 40):
        bad = bytearray(request); bad[off] ^= 1
        rc, reply, after = invoke(funcs['owner'], bad, b'?' * 96, before)
        assert rc == 2 and signed(get(reply, 8)) == -5 and after == before; calls += 1
    for off, value in ((400, 1 << 63), (424, 0), (256, 0), (776, 4097)):
        bad = bytearray(before); put(bad, off, value)
        rc, reply, after = invoke(funcs['owner'], request, b'?' * 96, bad)
        assert rc == 2 and signed(get(reply, 8)) == -5 and after == bad; calls += 1
    return calls


def protected_campaign(funcs):
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; protect.restype = C.c_int
    page = mmap.PAGESIZE; calls = 0
    for offset, origin, expected in ((2, 0, 2), (0, 1, 2), (-3, 1, -22), (0, 5, -22)):
        model = Model(); model.operate(0, 1, 3); model.ofds[0][2] = 2
        before = model.encode(); q = words(3, 7, 0, offset, origin, 0)
        with mmap.mmap(-1, 8 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as memory:
            base = C.addressof(C.c_char.from_buffer(memory))
            qp, rp, sp = base + page - len(q), base + 3 * page - 96, base + 7 * page - len(before)
            C.memmove(qp, q, len(q)); C.memmove(sp, before, len(before))
            assert protect(base, 2 * page, mmap.PROT_READ) == 0
            assert protect(base + 4 * page, 3 * page, mmap.PROT_READ) == 0
            for index in (1, 3, 7): assert protect(base + index * page, page, 0) == 0
            assert funcs['owner'](qp, len(q), rp, 96, sp, len(before)) == 0
            reply = C.string_at(rp, 96)
            assert (signed(get(reply, 8)) if get(reply, 8) else get(reply, 16)) == expected
            assert C.string_at(sp, len(before)) == before; calls += 1
    return calls


def linux_campaign(funcs):
    """Real Linux syscalls are a second oracle independent of the object model."""
    rawsys = C.CDLL(None, use_errno=True).syscall; rawsys.restype = C.c_long
    def raw(nr, *args):
        C.set_errno(0)
        result = rawsys(C.c_long(nr), *(C.c_ulonglong(x & U64) for x in args))
        return -C.get_errno() if result == -1 else result
    first = os.memfd_create('heptakernel-lseek-linux-oracle', os.MFD_CLOEXEC)
    os.write(first, b'abcdef')
    second = os.open(f'/proc/self/fd/{first}', os.O_RDWR)
    alias = os.dup(first)
    descriptors = (first, second, alias)
    history = []; model = Model()
    model.operate(0, 1, 3); model.operate(0, 1, 3); model.operate(1, 0)
    assert raw(8, first, 0, 0) == 0
    rnd = random.Random(0x51ee)
    operations = [(0, 2, 0), (2, -1, 1), (1, -2, 2), (0, MAX_OFFSET, 0),
                  (2, 1, 1), (2, -(1 << 63), 1), (0, -MAX_OFFSET, 1),
                  (1, 1 << 32, 0), (1, 0, 0xaabbccdd00000001),
                  (0, -1, 0), (0, 0, 5), (0, 0, U64)]
    operations += [(rnd.randrange(3), rnd.choice((-MAX_OFFSET, -7, -1, 0, 1, 7, 8192, MAX_OFFSET)),
                    rnd.choice((0, 1, 2, 5))) for _ in range(180)]
    try:
        for fd, offset, origin in operations:
            real = raw(8, descriptors[fd], offset, origin)
            actual = check(funcs, model, 7, fd, offset, origin)
            assert actual == real, (fd, offset, origin, actual, real)
            positions = [raw(8, handle, 0, 1) for handle in descriptors]
            assert positions == [model.ofds[model.fds[i][1]][2] for i in range(3)]
            assert os.pread(first, 16, 0) == b'abcdef'
            history.append({'fd': fd, 'offset': offset, 'whence': origin, 'result': real,
                            'all_live_offsets': positions})
        for origin in (0, 1, 5, U64):
            assert raw(8, -1, -1, origin) == -9
    finally:
        for fd in descriptors: os.close(fd)
    return {'status': 'PASS', 'matching_lseek_calls': len(history), 'history': history,
            'invalid_fd_precedes_bad_whence_and_offset': True,
            'linux_release': os.uname().release}


def main(compiler, output):
    compiler = str(Path(compiler).resolve()); out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert hashlib.sha256(Path(compiler).read_bytes()).hexdigest() == LOCK
    names = {'owner': 'vfs_open_owner', 'install': 'vfs_fd_lifecycle', 'dup': 'vfs_fd_duplicate_lowest',
             'close': 'vfs_fd_final_close', 'ram': 'vfs_ram_file', 'pram': 'vfs_ram_file_pwrite'}
    funcs, records = {}, {}
    for key, name in names.items():
        funcs[key], records[key] = compile_subject(compiler, ROOT / f'src/{name}.hepta', out / key)
    counts = {'mixed_ownership': mixed_campaign(funcs), 'signed_bounds': bounds_campaign(funcs),
              'stale_io_after_seek': stale_campaign(funcs), 'malformed': malformed_campaign(funcs),
              'protected_read_only_state': protected_campaign(funcs)}
    linux = linux_campaign(funcs)
    mutations = {
        'omit-cursor-store': (b'  publish_b:u32 = call(publish_s,publish_at,publish_position) {"function":"put"}\n', b''),
        'omit-seek-version': (b'int.add.wrap(publish_gen,publish_one)', b'int.add.wrap(publish_gen,publish_gen)'),
        'ignore-seek-end': (b'select(position_current,position_cursor,position_size)', b'select(position_current,position_cursor,position_cursor)'),
        'ignore-signed-overflow': (b'compare.le(positive_offset,positive_room)', b'compare.eq(positive_offset,positive_offset)'),
        'ignore-negative-underflow': (b'compare.le(negative_magnitude,negative_anchor)', b'compare.eq(negative_anchor,negative_anchor)'),
    }
    rejected = []
    source = (ROOT / 'src/vfs_open_owner.hepta').read_bytes()
    for label, (old, new) in mutations.items():
        assert source.count(old) == 1, (label, source.count(old))
        path = out / f'{label}.hepta'; path.write_bytes(source.replace(old, new))
        fn, record = compile_subject(compiler, path, out / label)
        assert record['native_text_sha256'] != records['owner']['native_text_sha256']
        changed = dict(funcs, owner=fn)
        try: mixed_campaign(changed); bounds_campaign(changed); stale_campaign(changed)
        except AssertionError: rejected.append(label)
        else: raise AssertionError(f'independent lseek model accepted {label}')
    report = {'status': 'PASS', 'compiler_sha256': LOCK, 'calls': counts, 'subjects': records,
              'mutation_controls_rejected': rejected, 'raw_linux': linux,
              'scope': 'native dynamic-owner lseek SEEK_SET/CUR/END with full signed 64-bit cursor',
              'full_linux_acceptance': 'HOLD', 'observer_inputs': {str(p.relative_to(ROOT)):
                  hashlib.sha256(p.read_bytes()).hexdigest() for p in (Path(__file__),
                  ROOT / 'tests/test_guest_open_native.py', ROOT / 'tests/test_guest_open_pio_native.py',
                  ROOT / 'tests/test_guest_pio_native.py', ROOT / 'tests/test_guest_io_native.py')}}
    (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'calls': counts, 'mutations': len(rejected),
                      'matching_raw_linux_calls': linux['matching_lseek_calls']}, sort_keys=True))


if __name__ == '__main__': main(*sys.argv[1:])
