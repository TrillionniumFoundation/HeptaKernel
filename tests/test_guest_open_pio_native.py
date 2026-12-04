#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent shared-inode positional I/O model and native publication gates."""
import ctypes as C
import hashlib
import json
import mmap
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import (Model as SequentialModel, compose as sequential_compose,
    get, invoke, prepare, put, signed, words)
from test_guest_pio_native import compile_subject
from test_guest_io_native import LOCK, U64

MAX_OFFSET = (1 << 63) - 1


class Model(SequentialModel):
    """The positional operations never assign an OFD cursor or OFD epoch."""
    def operate(self, op, arg, extra=0, append=0, clo=0, user=b''):
        if op < 5:
            return super().operate(op, arg, extra, append, clo, user)
        if op not in (5, 6): return -38, user
        offset = append & U64
        if clo or offset > MAX_OFFSET or extra > MAX_OFFSET - offset: return -22, user
        fd = arg & 0xffffffff
        if fd >= 8 or self.fds[fd][1] is None: return -9, user
        desc = self.ofds[self.fds[fd][1]]
        if not desc[3] & (1 if op == 5 else 2): return -9, user
        if extra > 4096: return -22, user
        inode = self.inodes[desc[1]]
        effective = inode[1] if op == 6 and desc[4] else offset
        amount = min(extra, max(0, (inode[1] if op == 5 else 4096) - effective))
        if op == 6 and extra and not amount: return -28, user
        if op == 6 and amount and inode[0] == U64: return -5, user
        if amount:
            if op == 5:
                user = bytes(inode[2][effective:effective + amount]) + user[amount:]
            else:
                if effective > inode[1]: inode[2][inode[1]:effective] = bytes(effective - inode[1])
                inode[2][effective:effective + amount] = user[:amount]
                inode[0] += 1; inode[1] = max(inode[1], effective + amount)
        return amount, user


def compose(funcs, before, op, arg, extra=0, append=0, clo=0, user=b''):
    if op < 5:
        return sequential_compose(funcs, before, op, arg, extra, append, clo, user)
    q, rc, plan = prepare(funcs['owner'], before, op, arg, extra, append, clo)
    if rc or signed(get(plan, 8)): return signed(get(plan, 8)), before, user, None
    request = words(op + 2, get(plan, 88), extra, get(plan, 16)) + (user if op == 6 else b'')
    _, reply, stage = invoke(funcs['pram'], request, b'?' * 4128, plan[96:])
    transaction = words(2) + q[8:] + plan[:96] + stage + reply
    assert len(transaction) == 8392
    rc, after_user, after = invoke(funcs['owner'], transaction, user, before)
    return rc, after, after_user, transaction


def check(funcs, model, op, fd, count=0, offset=0, clo=0, user=b''):
    before = model.encode()
    actual, after, output, q = compose(funcs, before, op, fd, count, offset, clo, user)
    expected, wanted_user = model.operate(op, fd, count, offset, clo, user)
    assert (actual, after, output) == (expected, model.encode(), wanted_user), (
        op, fd, count, offset, clo, actual, expected,
        next((i for i, (a, b) in enumerate(zip(after, model.encode())) if a != b), None))
    if op in (5, 6): assert after[:768] == before[:768], 'positional I/O changed FD/OFD metadata'
    if op == 5: assert after == before, 'pread changed canonical state'
    if actual < 0 or op >= 3 and actual == 0: assert after == before and output == user
    return q


def mixed_campaign(funcs):
    calls = 0; m = Model()
    operations = [
        (0, 1, 3, 0, 1, b''), (0, 1, 3, 0, 0, b''), (1, 0, 0, 0, 0, b''),
        (3, 0, 2, 0, 0, b'??'), (5, 2, 3, 1, 0, b'???'),
        (6, 1, 2, 3, 0, b'XY'), (3, 2, 4, 0, 0, b'????'),
        (3, 1, 2, 0, 0, b'??'), (6, 0, 2, 10, 0, b'Z!'),
        (5, 1, 12, 0, 0, b'?' * 12), (3, 0, 8, 0, 0, b'?' * 8),
        (0, 1, 3, 1024, 1, b''), (3, 3, 1, 0, 0, b'?'),
        (6, 3, 1, 0, 0, b'+'), (5, 3, 13, 0, 0, b'?' * 13),
        (1, 3, 0, 0, 0, b''), (3, 4, 1, 0, 0, b'?'),
        (6, 4, 1, 4096, 0, b'!'), (4, 3, 1, 0, 0, b'?'),
        (2, 0, 0, 0, 0, b''), (0, 2, 3, 0, 0, b''),
        (6, 0, 2, 1, 0, b'uv'), (5, 2, 15, 0, 0, b'?' * 15),
        (2, 2, 0, 0, 0, b''), (0, 1, 3, 0, 0, b''),
        (5, 2, 15, 0, 0, b'?' * 15), (3, 2, 1, 0, 0, b'?'),
    ]
    for args in operations: check(funcs, m, *args); calls += 1
    rng = random.Random(202612041918)
    for _ in range(320):
        op = rng.randrange(7)
        if op == 0:
            args = (op, rng.choice((1, 2)), rng.choice((1, 2, 3)), rng.choice((0, 1024)), rng.randrange(2), b'')
        elif op < 3:
            args = (op, rng.randrange(10), 0, 0, 0, b'')
        else:
            count = rng.choice((0, 1, 2, 7, 64, 4096))
            offset = rng.choice((0, 1, 4, 17, 4094, 4096, 8192, MAX_OFFSET - count)) if op >= 5 else 0
            args = (op, rng.randrange(10), count, offset, 0, bytes([rng.randrange(256)]) * count)
        check(funcs, m, *args); calls += 1
    return calls


def bounds_campaign(funcs):
    calls = 0
    for op in (5, 6):
        for app in (0, 1024):
            for mode in (1, 2, 3):
                for count, off in ((0, 0), (0, MAX_OFFSET), (0, U64), (1, U64),
                        (1, MAX_OFFSET), (2, MAX_OFFSET - 1), (2, MAX_OFFSET - 2),
                        (3, 1), (12, 3), (7, 4093), (1, 4096), (1, 8192),
                        (4096, 0), (4096, 1), (4097, 0)):
                    m = Model(); m.operate(0, 1, mode, app); m.ofds[0][2] = 3
                    # Bytes outside logical EOF may be nonzero. A sparse write
                    # must clear its gap while preserving the untouched tail.
                    m.inodes[0][2][6:] = b'\xa5' * 4090
                    check(funcs, m, op, 0, count, off, user=b'z' * count); calls += 1
    for op in (5, 6):
        for og in (U64 - 1, U64):
            for ig in (U64 - 1, U64):
                for count, off in ((0, 0), (2, 0), (2, 6), (1, 4096)):
                    m = Model(); m.operate(0, 1, 3)
                    m.ofds[0][0] = og; m.inodes[0][0] = ig
                    check(funcs, m, op, 0, count, off, user=b'!' * count); calls += 1
    return calls


def refusal_campaign(funcs):
    calls = 0
    for op in (5, 6):
        m = Model(); m.operate(0, 1, 3); m.operate(0, 1, 3); m.operate(1, 0)
        before = m.encode(); user = b'XYZ'
        result, _, _, tx = compose(funcs, before, op, 0, 3, 1, user=user)
        assert result == 3
        offsets = (8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128,
                   136, 144, 152, 160, 168, 172, 4263, 4264, 4272, 4280, 4288)
        if op == 5: offsets += (4296, 4298)
        for off in offsets:
            damaged = bytearray(tx); damaged[off] ^= 1
            actual = invoke(funcs['owner'], damaged, user, before)
            assert actual == (-5, user, before), (op, off, actual[0]); calls += 1
        for user_length in (0, 2, 4):
            buf = b'Z' * user_length
            assert invoke(funcs['owner'], tx, buf, before) == (-5, buf, before); calls += 1
        for change in ('inode-epoch', 'ofd-epoch', 'fd-epoch', 'inode-size', 'ofd-cursor',
                       'other-inode-oversize', 'fd-sidecar', 'refcount'):
            damaged = bytearray(before)
            off = {'inode-epoch': 768, 'ofd-epoch': 384, 'fd-epoch': 0, 'inode-size': 776,
                   'ofd-cursor': 400, 'other-inode-oversize': 4888, 'fd-sidecar': 256, 'refcount': 424}[change]
            put(damaged, off, 4097 if change == 'other-inode-oversize' else get(damaged, off) + 1)
            actual = invoke(funcs['owner'], tx, user, damaged)
            assert actual == (-5, user, bytes(damaged)), (op, change, actual[0]); calls += 1
        for length in (0, 8391, 8393):
            malformed = tx[:length].ljust(length, b'?')
            assert invoke(funcs['owner'], malformed, user, before) == (-5, user, before); calls += 1
        for actor in ('same-inode-write', 'dup-cursor-read', 'close-reuse', 'unrelated-inode-write'):
            trial = Model(); trial.operate(0, 1, 3); trial.operate(0, 1, 3); trial.operate(1, 0)
            original = trial.encode()
            _, _, _, stale = compose(funcs, original, op, 0, 3, 1, user=user)
            if actor == 'same-inode-write':
                check(funcs, trial, 6, 1, 1, 0, user=b'a')
                assert get(trial.encode(), 384) == get(original, 384)
            elif actor == 'dup-cursor-read': check(funcs, trial, 3, 2, 1, user=b'?')
            elif actor == 'close-reuse':
                check(funcs, trial, 2, 2); check(funcs, trial, 2, 0); check(funcs, trial, 0, 1, 3)
            else:
                check(funcs, trial, 0, 2, 3); check(funcs, trial, 6, 3, 1, 0, user=b'U')
            changed = trial.encode()
            rc, out, after = invoke(funcs['owner'], stale, user, changed)
            if actor != 'unrelated-inode-write': assert (rc, out, after) == (-5, user, changed)
            else:
                expected, wanted_user = trial.operate(op, 0, 3, 1, user=user)
                assert (rc, out, after) == (expected, wanted_user, trial.encode())
            calls += 1
    return calls


def protected_campaign(funcs):
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; protect.restype = C.c_int
    page = mmap.PAGESIZE; calls = 0
    for op in (5, 6):
        for case in ('positive', 'zero', 'beyond', 'bad-tail', 'bad-inode-version'):
            m = Model(); m.operate(0, 1, 3); m.operate(1, 0); m.ofds[0][2] = 2
            before = m.encode(); user = b'' if case == 'zero' else b'XYZ'
            off = 8192 if case == 'beyond' else 1
            result, after, out, tx = compose(funcs, before, op, 1, len(user), off, user=user)
            if case.startswith('bad'):
                tx = bytearray(tx); tx[4263 if case == 'bad-tail' else 136] ^= 1
                result, after, out = -5, before, user
            with mmap.mmap(-1, 10 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as memory:
                base = C.addressof(C.c_char.from_buffer(memory))
                qp, sp, up = base + 3 * page - len(tx), base + 4 * page + 3328, base + 9 * page
                C.memmove(qp, bytes(tx), len(tx)); C.memmove(sp, before, len(before)); C.memmove(up, user, len(user))
                assert protect(base, 3 * page, mmap.PROT_READ) == 0
                assert protect(base + 3 * page, page, 0) == 0
                # The first 768 canonical bytes contain every FD and OFD. Even
                # successful positional writes must never issue a store here.
                assert protect(base + 4 * page, page, mmap.PROT_READ) == 0
                if op == 5 or case != 'positive': assert protect(base + 5 * page, 3 * page, mmap.PROT_READ) == 0
                else: assert protect(base + 7 * page, page, mmap.PROT_READ) == 0
                assert protect(base + 8 * page, page, 0) == 0
                if case in ('zero', 'beyond'): assert protect(up, page, 0) == 0
                elif op == 6 or case.startswith('bad'): assert protect(up, page, mmap.PROT_READ) == 0
                rc = C.c_int32(funcs['owner'](qp, len(tx), up, len(user), sp, len(before))).value
                assert rc == result and C.string_at(sp, len(before)) == after
                if case not in ('zero', 'beyond'): assert C.string_at(up, len(user)) == out
                calls += 1
    return calls


def main(compiler, output):
    compiler = str(Path(compiler).resolve()); out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert hashlib.sha256(Path(compiler).read_bytes()).hexdigest() == LOCK
    names = {'owner': 'vfs_open_owner', 'install': 'vfs_fd_lifecycle', 'dup': 'vfs_fd_duplicate_lowest',
             'close': 'vfs_fd_final_close', 'ram': 'vfs_ram_file', 'pram': 'vfs_ram_file_pwrite'}
    funcs, records = {}, {}
    for key, name in names.items():
        funcs[key], records[key] = compile_subject(compiler, ROOT / f'src/{name}.hepta', out / key)
    counts = {'mixed_ownership': mixed_campaign(funcs), 'bounds_and_exhaustion': bounds_campaign(funcs),
              'refusal_and_stale_plan': refusal_campaign(funcs), 'protected_memory': protected_campaign(funcs)}
    mutations = {
        'omit-read-copy': ('owner', b'  _ = buffer.store(user_byte_u,user_byte_index,user_byte_value)\n', b''),
        'omit-inode-copy': ('owner', b'  _ = buffer.store(inode_byte_s,inode_byte_index,inode_byte_value)\n', b''),
        'ignore-inode-epoch': ('owner', b'compare.eq(compare_version,compare_igen)', b'compare.eq(compare_version,compare_version)'),
        'ignore-ofd-epoch': ('owner', b'compare.eq(compare_ogen,compare_og)', b'compare.eq(compare_ogen,compare_ogen)'),
        'ignore-pwrite-append': ('owner', b'select(start_appending,start_size,start_offset)', b'select(start_appending,start_offset,start_offset)'),
        'publish-positional-ofd': ('owner', b'compare.gt(ofd_operation,ofd_four)', b'compare.lt(ofd_operation,ofd_four)'),
        'skip-pwrite-byte': ('pram', b'  _ = buffer.store(pk_s,pk_do,pk_b)\n', b''),
        'skip-pread-byte': ('pram', b'  _ = buffer.store(pb_r,pb_do,pb_b)\n', b''),
        'skip-sparse-gap-zero': ('pram', b'  _ = buffer.store(pf_s,pf_addr,pf_z)\n', b''),
    }
    rejected = []
    for label, (key, old, new) in mutations.items():
        source = (ROOT / f'src/{names[key]}.hepta').read_bytes()
        assert source.count(old) == 1, (label, source.count(old))
        path = out / f'{label}.hepta'; path.write_bytes(source.replace(old, new))
        fn, record = compile_subject(compiler, path, out / label)
        assert record['native_text_sha256'] != records[key]['native_text_sha256']
        changed = dict(funcs, **{key: fn})
        try: mixed_campaign(changed); bounds_campaign(changed); refusal_campaign(changed)
        except AssertionError: rejected.append(label)
        else: raise AssertionError(f'independent owner model accepted {label}')
    report = {'status': 'PASS', 'compiler_sha256': LOCK, 'calls': counts, 'subjects': records,
              'mutation_controls_rejected': rejected, 'positional_ofd_stores': False,
              'scope': 'native dynamic-owner pread64/pwrite64 composition, one canonical backing per inode',
              'full_linux_acceptance': 'HOLD', 'observer_inputs': {str(p.relative_to(ROOT)):
                  hashlib.sha256(p.read_bytes()).hexdigest() for p in (Path(__file__),
                  ROOT / 'tests/test_guest_open_native.py', ROOT / 'tests/test_guest_pio_native.py',
                  ROOT / 'tests/test_guest_io_native.py', ROOT / 'tests/build_guest_fcntl.py')}}
    (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'calls': counts, 'mutations': len(rejected)}, sort_keys=True))


if __name__ == '__main__': main(*sys.argv[1:])
