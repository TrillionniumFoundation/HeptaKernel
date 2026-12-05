#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent inode/OFD graph model, original native composition and refusal gates."""
import ctypes as C
import hashlib
import json
import mmap
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_pio_native import compile_subject
from test_guest_io_native import LOCK, U64


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(x & U64 for x in values))


def get(data, offset=0, count=1):
    values = struct.unpack_from('<' + 'Q' * count, data, offset)
    return values[0] if count == 1 else values


def put(data, offset, *values):
    data[offset:offset + 8 * len(values)] = words(*values)


def signed(x):
    return C.c_int64(x).value


def invoke(fn, q, r, s):
    arrays, args = [], []
    for value in (q, r, s):
        array = C.create_string_buffer(b'G' * 32 + bytes(value) + b'Z' * 32)
        arrays.append(array); args.extend((C.addressof(array) + 32, len(value)))
    result = fn(*args)
    outputs = []
    for array, value in zip(arrays, (q, r, s)):
        assert array.raw[:32] == b'G' * 32 and array.raw[32 + len(value):64 + len(value)] == b'Z' * 32
        outputs.append(array.raw[32:32 + len(value)])
    assert outputs[0] == bytes(q), 'request mutated'
    return C.c_int32(result).value, outputs[1], outputs[2]


class Model:
    """Object identity graph: bytes exist once per inode, cursor once per OFD."""
    def __init__(self):
        self.fds = [[10 * (i + 1), None, False] for i in range(8)]
        self.ofds = [[100 * (i + 1), None, 0, 0, 0, 0] for i in range(8)]
        self.inodes = [[1000, 6, bytearray(b'abcdef' + bytes(4090))],
                       [2000, 6, bytearray(b'UVWXYZ' + bytes(4090))]]

    def encode(self):
        rows = b''.join(words(g, 0 if o is None else o + 1,
                              0 if o is None else self.ofds[o][3], 0) for g, o, _ in self.fds)
        rows += b''.join(words(g, int(c)) for g, _, c in self.fds)
        rows += b''.join(words(g, 0 if i is None else i + 1, c, m, f, n) for g, i, c, m, f, n in self.ofds)
        rows += b''.join(words(g, size) + bytes(data) for g, size, data in self.inodes)
        assert len(rows) == 8992
        return rows

    def operate(self, op, arg, extra=0, append=0, clo=0, user=b''):
        if op == 0:
            if arg not in (1, 2) or extra not in (1, 2, 3) or append not in (0, 1024) or clo not in (0, 1):
                return -22, user
            fd = next((i for i, row in enumerate(self.fds) if row[1] is None), None)
            obj = next((i for i, row in enumerate(self.ofds) if row[1] is None), None)
            if fd is None or obj is None: return -24, user
            if self.fds[fd][0] == U64 or self.ofds[obj][0] == U64: return -75, user
            self.fds[fd] = [self.fds[fd][0] + 1, obj, bool(clo)]
            self.ofds[obj] = [self.ofds[obj][0] + 1, arg - 1, 0, extra, append, 1]
            return fd, user
        fd = arg & 0xffffffff
        if fd >= 8 or self.fds[fd][1] is None: return -9, user
        obj = self.fds[fd][1]; desc = self.ofds[obj]
        if op in (1, 2):
            if desc[0] == U64: return -75, user
            if op == 1:
                dest = next((i for i, row in enumerate(self.fds) if row[1] is None), None)
                if dest is None: return -24, user
                if self.fds[dest][0] >= U64 - 1: return -75, user
                self.fds[dest] = [self.fds[dest][0] + 1, obj, False]
                desc[0] += 1; desc[5] += 1
                return dest, user
            if self.fds[fd][0] == U64: return -75, user
            self.fds[fd] = [self.fds[fd][0] + 1, None, False]
            desc[0] += 1; desc[5] -= 1
            if not desc[5]: self.ofds[obj] = [desc[0], None, 0, 0, 0, 0]
            return 0, user
        if not desc[3] & (op - 2): return -9, user
        if extra > 4096 or extra > (1 << 63) - 1 - desc[2]: return -22, user
        inode = self.inodes[desc[1]]
        cursor = inode[1] if op == 4 and desc[4] else desc[2]
        amount = min(extra, max(0, (4096 if op == 4 else inode[1]) - cursor))
        if op == 4 and extra and not amount: return -28, user
        if amount and (desc[0] == U64 or op == 4 and inode[0] == U64): return -5, user
        if amount:
            if op == 3:
                user = bytes(inode[2][cursor:cursor + amount]) + user[amount:]
            else:
                if cursor > inode[1]: inode[2][inode[1]:cursor] = bytes(cursor - inode[1])
                inode[2][cursor:cursor + amount] = user[:amount]
                inode[0] += 1; inode[1] = max(inode[1], cursor + amount)
            desc[0] += 1; desc[2] = cursor + amount
        return amount, user


def prepare(fn, before, op, arg, extra=0, append=0, clo=0):
    q = words(0, op, arg, extra, append, clo)
    rc, reply, actual = invoke(fn, q, b'?' * 4216, before)
    assert actual == before
    return q, rc, reply


def compose(funcs, before, op, arg, extra=0, append=0, clo=0, user=b''):
    q, rc, plan = prepare(funcs['owner'], before, op, arg, extra, append, clo)
    if rc or signed(get(plan, 8)): return signed(get(plan, 8)), before, user, None
    if op < 3:
        _, _, result, fd, gen, obj, og, inode, mode, flags, side, refs = get(plan, 0, 12)
        if op == 0: request, name = words(fd, gen, 0, obj, mode), 'install'
        elif op == 1:
            source = arg & 0xffffffff
            request, name = words(source, get(before, source * 32), 0), 'dup'
        else: request, name = words(arg & 0xffffffff, gen), 'close'
        backend_rc, reply, stage = invoke(funcs[name], request, b'?' * 40, before[:256])
        assert backend_rc == 0 and get(reply) == 0, (name, backend_rc, reply.hex())
        transaction = words(1) + q[8:] + reply + stage
        assert len(transaction) == 344
        rc, response, after = invoke(funcs['owner'], transaction, b'?' * 4216, before)
        answer = signed(get(response, 8)) if rc or get(response, 8) else get(response, 16)
        return answer, after, user, transaction
    request = words(op - 3, get(plan, 48), extra) + (user if op == 4 else b'')
    _, reply, stage = invoke(funcs['ram'], request, b'?' * 4128, plan[96:])
    transaction = words(2) + q[8:] + plan[:96] + stage + reply
    assert len(transaction) == 8392
    rc, after_user, after = invoke(funcs['owner'], transaction, user, before)
    return rc, after, after_user, transaction


def namespace():
    return words(1, 5) + b'alpha' + bytes(27) + words(2, 4) + b'beta' + bytes(28)


def path_campaign(fn):
    calls = 0
    def check(name, flags=2, directory=-100, pointer=0x600020, offset=32, error=0, inode=1, data=None, catalog=None):
        nonlocal calls
        page = bytearray(4096) if data is None else bytearray(data)
        if name is not None: page[offset:offset + len(name)] = name
        q = words(directory, flags, pointer, 0x600000) + page
        cat = namespace() if catalog is None else catalog
        rc, reply, after = invoke(fn, q, b'?' * 48, cat)
        assert after == cat
        assert signed(get(reply, 8)) == error, (name, flags, pointer, reply.hex(), error)
        assert rc == (2 if error == -5 else 0)
        if not error:
            assert get(reply, 16, 4) == (inode, (flags & 3) + 1, flags & 1536, int(bool(flags & 524288)))
        else: assert reply[16:] == bytes(32)
        calls += 1
    for name, inode in ((b'alpha\0', 1), (b'beta\0', 2), (b'/alpha\0', 1), (b'/beta\0', 2)):
        for access in range(3):
            for flags in (access, access | 1024, access | 524288, access | 1024 | 524288, access | 0xaabbccdd00000000, access | 512, access | 1536, access | 512 | 524288, access | 1536 | 524288):
                check(name, flags=flags, inode=inode)
    for name in (b'nope\0', b'alphb\0', b'bet\0', b'\0'): check(name, error=-2)
    for name in (b'alpha/\0', b'//alpha\0', b'.\0', b'..\0', b'/./\0', b'alpha/beta\0'): check(name, error=-95)
    for flags in (3, 7, 3 | 1024, 3 | 524288): check(b'alpha\0', flags=flags, error=-22)
    for flags in (64, 128, 65536, 0xffffffff):
        check(b'alpha\0', flags=flags, error=-22 if flags & 3 == 3 else -95)
    for pointer in (0, 0x5fffff, 0x601000, U64, 1 << 63): check(b'alpha\0', pointer=pointer, error=-14)
    check(b'alpha\0', directory=7, error=-95); check(b'/alpha\0', directory=7)
    check(b'/\0', error=-95); check(b'x' * 64, error=-36)
    check(None, pointer=0x600fff, data=b'x' * 4096, error=-14)
    check(b'beta\0', pointer=0x600ffb, offset=4091, inode=2)
    for offset in (0, 8, 16, 47, 48, 56, 64, 95):
        cat = bytearray(namespace()); cat[offset] ^= 128
        if offset in (16, 64): check(b'alpha\0' if offset == 16 else b'beta\0', catalog=bytes(cat), error=-2)
        else: check(b'alpha\0', catalog=bytes(cat), error=-5)
    alias = bytearray(namespace()); put(alias, 48, 1)
    check(b'beta\0', catalog=bytes(alias), inode=1)
    swapped = bytearray(namespace()); put(swapped, 0, 2); put(swapped, 48, 1)
    check(b'alpha\0', catalog=bytes(swapped), inode=2); check(b'beta\0', catalog=bytes(swapped), inode=1)
    catalog = words(1, 31) + b'x' * 31 + b'\0' + words(2, 1) + b'y' + bytes(31)
    check(b'x' * 31 + b'\0', catalog=catalog); check(b'y\0', catalog=catalog, inode=2)
    check(b'alpha\0', catalog=namespace()[:48] * 2, error=-5)
    return calls


def ownership_campaign(funcs):
    calls = 0; model = Model()
    def run(op, arg, extra=0, append=0, clo=0, user=b''):
        nonlocal calls
        before = model.encode()
        actual, after, out, _ = compose(funcs, before, op, arg, extra, append, clo, user)
        expected, expected_user = model.operate(op, arg, extra, append, clo, user)
        assert (actual, after, out) == (expected, model.encode(), expected_user), (calls, op, arg, extra, actual, expected)
        calls += 1
        return actual
    assert run(0, 1, 3, clo=1) == 0; assert run(0, 1, 3) == 1; assert run(1, 0) == 2
    run(3, 0, 2, user=b'??'); run(3, 1, 1, user=b'?')
    run(4, 1, 3, user=b'XYZ'); run(3, 2, 4, user=b'????')
    run(2, 0); assert run(0, 2, 3) == 0; assert model.fds[0][1] == 2
    run(2, 2); assert run(0, 1, 3, append=1024, clo=1) == 2
    run(3, 2, 1, user=b'?'); run(4, 2, 2, user=b'++')
    run(1, 2); run(4, 3, 1, user=b'!'); run(3, 1, 10, user=b'?' * 10)
    for fd in range(8): run(2, fd)
    assert all(row[1] is None for row in model.ofds)
    for i in range(8): assert run(0, 1 + i % 2, 1 + i % 3, append=1024 if i % 2 else 0) == i
    run(0, 1, 3); run(1, 0)
    for fd in range(8): run(2, fd)
    rnd = random.Random(20261204257)
    for _ in range(250):
        op = rnd.randrange(5)
        if op == 0: run(op, rnd.randrange(1, 3), rnd.randrange(1, 4), rnd.choice((0, 1024)), rnd.randrange(2))
        else:
            fd = rnd.randrange(10)
            if rnd.randrange(3) == 0: fd |= 0xaabbccdd00000000
            count = rnd.choice((0, 1, 2, 5, 17, 4096)) if op >= 3 else 0
            run(op, fd, count, user=bytes(rnd.randrange(256) for _ in range(count)))
    return calls


def refusal_campaign(funcs):
    calls = 0; model = Model()
    model.operate(0, 1, 3); model.operate(0, 1, 3); model.operate(1, 0)
    before = model.encode()
    for op, arg, count, user in ((0, 2, 3, b''), (1, 0, 0, b''), (2, 2, 0, b''),
                                (3, 0, 5, b'?' * 5), (4, 1, 3, b'XYZ')):
        result, after, out, q = compose(funcs, before, op, arg, count, user=user)
        assert result >= 0
        offsets = (48, 56, 64, 72, 80, 88, 88 + 7 * 32 + 24, 343) if op < 3 else (
            0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136,
            144, 152, 160, 168, 4263, 4264, 4272, 4280, 4288)
        if op == 3: offsets += (4296, 4300)
        for offset in offsets:
            damaged = bytearray(q); damaged[offset] ^= 1
            rc, response, actual = invoke(funcs['owner'], damaged, user if op >= 3 else b'?' * 4216, before)
            assert actual == before, (op, offset, 'partial publication')
            if op >= 3: assert (rc != 0 if offset == 0 else rc == -5) and response == user, (op, offset, rc)
            else: assert rc != 0 and signed(get(response, 8)) == -5, (op, offset, rc)
            calls += 1
        for offset in (0, 24, 256, 376, 384 + 40, 432 + 24, 720 + 40, 776, 4888):
            damaged = bytearray(before); damaged[offset] ^= 128
            if offset in (776, 4888): put(damaged, offset, 4097)
            rc, response, actual = invoke(funcs['owner'], q, user if op >= 3 else b'?' * 4216, damaged)
            assert actual == damaged and (rc == -5 if op >= 3 else rc == 2), (op, offset, rc)
            assert response == user if op >= 3 else signed(get(response, 8)) == -5
            calls += 1
        for n in (0, len(q) - 1, len(q) + 1):
            rc, response, actual = invoke(funcs['owner'], q[:n].ljust(n, b'?'), user if op >= 3 else b'?' * 4216, before)
            assert rc != 0 and actual == before
            calls += 1
    malformed_requests = (
        (0, 0, 3, 0, 0, -22), (0, 3, 3, 0, 0, -22), (0, 1, 0, 0, 0, -22), (0, 1, 4, 0, 0, -22),
        (0, 1, 3, 1, 0, -22), (0, 1, 3, 0, 2, -22), (1, 0, 1, 0, 0, -22), (2, 0, 1, 0, 0, -22),
        (1, 0, 0, 1, 0, -22), (2, 0, 0, 0, 1, -22), (3, 0, 4097, 0, 0, -22), (4, 0, U64, 0, 0, -22),
        (3, 0, 1, 1, 0, -22), (4, 0, 1, 0, 1, -22), (1, U64, 0, 0, 0, -9), (2, 8, 0, 0, 0, -9),
        (7, 0, 0, 0, 0, -38), (U64, 0, 0, 0, 0, -38))
    for op, arg, extra, append, clo, expected in malformed_requests:
        _, rc, reply = prepare(funcs['owner'], before, op, arg, extra, append, clo)
        assert rc == 0 and signed(get(reply, 8)) == expected
        assert reply[:8] == bytes(8) and reply[16:96] == bytes(80)
        calls += 1
    for op in (0, 1, 2):
        for kind in ('fd', 'ofd'):
            trial = Model()
            if op: trial.operate(0, 1, 3)
            if kind == 'ofd': trial.ofds[0][0] = U64
            elif op == 1: trial.fds[1][0] = U64 - 1
            else: trial.fds[0][0] = U64
            _, rc, reply = prepare(funcs['owner'], trial.encode(), op, 1 if op == 0 else 0, 3 if op == 0 else 0)
            assert rc == 0 and signed(get(reply, 8)) == -75
            calls += 1
    old = model.encode(); _, _, _, stale = compose(funcs, old, 3, 0, 3, user=b'???')
    model.operate(4, 1, 1, user=b'a')  # Identical bytes still change the inode epoch.
    changed = model.encode()
    assert get(old, 384) == get(changed, 384) and get(old, 768) != get(changed, 768)
    rc, response, actual = invoke(funcs['owner'], stale, b'???', changed)
    assert (rc, response, actual) == (-5, b'???', changed); calls += 1
    model = Model(); model.operate(0, 1, 3)
    old = model.encode(); _, _, _, stale = compose(funcs, old, 4, 0, 1, user=b'Z')
    model.operate(2, 0); model.operate(0, 1, 3); changed = model.encode()
    rc, response, actual = invoke(funcs['owner'], stale, b'Z', changed)
    assert (rc, response, actual) == (-5, b'Z', changed); calls += 1
    for op in (3, 4):
        for cursor, size, count, og, ig, app in ((4096, 4096, 1, 13, 19, 0), (4094, 2, 8, 13, 19, 0),
                (0, 6, 0, U64, U64, 1024), (6, 6, 3, U64, U64, 0),
                (0, 6, 1, U64, 19, 0), (0, 6, 1, 13, U64, 0)):
            model = Model(); model.operate(0, 1, 3, app)
            model.ofds[0][0] = og; model.ofds[0][2] = cursor
            model.inodes[0][0] = ig; model.inodes[0][1] = size
            before = model.encode(); user = b'!' * count
            actual, after, out, _ = compose(funcs, before, op, 0, count, user=user)
            expected, eu = model.operate(op, 0, count, user=user)
            assert (actual, after, out) == (expected, model.encode(), eu), (op, cursor, size, count, og, ig, actual, expected)
            calls += 1
    return calls


def protected_campaign(funcs):
    prot = C.CDLL(None, use_errno=True).mprotect
    prot.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; prot.restype = C.c_int
    calls = 0; page = mmap.PAGESIZE
    for op, damaged, zero, eof in ((3, False, False, False), (4, False, False, False),
            (3, True, False, False), (4, True, False, False), (3, False, True, False),
            (4, False, True, False), (3, False, False, True)):
        model = Model(); model.operate(0, 1, 3)
        if eof: model.ofds[0][2] = 6
        before = model.encode(); user = b'XYZ' if not zero else b''
        result, after, out, q = compose(funcs, before, op, 0, len(user), user=user)
        if damaged:
            q = q[:4263] + bytes([q[4263] ^ 1]) + q[4264:]; result, after, out = -5, before, user
        with mmap.mmap(-1, 10 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
            base = C.addressof(C.c_char.from_buffer(mapping)); qp = base + 3 * page - len(q)
            sp, up = base + 4 * page + 3328, base + 9 * page
            C.memmove(qp, q, len(q)); C.memmove(sp, before, len(before)); C.memmove(up, user, len(user))
            assert prot(base, 3 * page, mmap.PROT_READ) == 0
            assert prot(base + 3 * page, page, 0) == 0
            if op == 3 or damaged or zero or eof: assert prot(base + 5 * page, 3 * page, mmap.PROT_READ) == 0
            if damaged or zero or eof: assert prot(base + 4 * page, page, mmap.PROT_READ) == 0
            assert prot(base + 8 * page, page, 0) == 0
            if zero or eof: assert prot(up, page, 0) == 0
            elif op == 4 or damaged: assert prot(up, page, mmap.PROT_READ) == 0
            actual = C.c_int32(funcs['owner'](qp, len(q), up, len(user), sp, len(before))).value
            assert actual == result and C.string_at(sp, len(before)) == after
            if not zero and not eof: assert C.string_at(up, len(user)) == out
            calls += 1
    for op, arg, count in ((0, 2, 3), (1, 0, 0), (2, 0, 0)):
        model = Model(); model.operate(0, 1, 3); before = model.encode()
        _, _, _, q = compose(funcs, before, op, arg, count)
        q = q[:-1] + bytes([q[-1] ^ 1])
        with mmap.mmap(-1, 8 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
            base = C.addressof(C.c_char.from_buffer(mapping))
            qp, rp, sp = base + page - len(q), base + 2 * page, base + 4 * page
            C.memmove(qp, q, len(q)); C.memmove(sp, before, len(before))
            assert prot(base, page, mmap.PROT_READ) == 0
            assert prot(base + page, page, 0) == 0
            assert prot(sp, 3 * page, mmap.PROT_READ) == 0
            assert prot(base + 7 * page, page, 0) == 0
            rc = funcs['owner'](qp, len(q), rp, 4216, sp, len(before))
            assert rc == 2 and signed(get(C.string_at(rp, 96), 8)) == -5
            assert C.string_at(sp, len(before)) == before; calls += 1
    for damaged in (False, True):
        q = words(-100, 2, 0x600000, 0x600000) + b'alpha\0' + bytes(4090)
        catalog = namespace()
        if damaged: catalog = catalog[:-1] + b'x'
        with mmap.mmap(-1, 7 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
            base = C.addressof(C.c_char.from_buffer(mapping))
            qp, dp, rp = base + 2 * page - len(q), base + 4 * page - len(catalog), base + 5 * page
            C.memmove(qp, q, len(q)); C.memmove(dp, catalog, len(catalog))
            assert prot(base, 2 * page, mmap.PROT_READ) == 0
            assert prot(base + 2 * page, page, 0) == 0
            assert prot(base + 3 * page, page, mmap.PROT_READ) == 0
            assert prot(base + 4 * page, page, 0) == 0
            assert prot(base + 6 * page, page, 0) == 0
            rc = funcs['path'](qp, len(q), rp, 48, dp, len(catalog))
            assert rc == (2 if damaged else 0) and C.string_at(dp, len(catalog)) == catalog
            calls += 1
    return calls


def main(compiler, output):
    compiler = str(Path(compiler).resolve()); out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert hashlib.sha256(Path(compiler).read_bytes()).hexdigest() == LOCK
    names = {'path': 'vfs_open_existing_path', 'owner': 'vfs_open_owner', 'install': 'vfs_fd_lifecycle',
             'dup': 'vfs_fd_duplicate_lowest', 'close': 'vfs_fd_final_close', 'ram': 'vfs_ram_file'}
    funcs, records = {}, {}
    for key, name in names.items():
        funcs[key], records[key] = compile_subject(compiler, ROOT / f'src/{name}.hepta', out / key)
    counts = {'path': path_campaign(funcs['path']), 'ownership': ownership_campaign(funcs),
              'refusal': refusal_campaign(funcs), 'protected': protected_campaign(funcs)}
    mutations = {
        'omit-read-copy': ('owner', b'  _ = buffer.store(user_byte_u,user_byte_index,user_byte_value)\n', b''),
        'omit-inode-copy': ('owner', b'  _ = buffer.store(inode_byte_s,inode_byte_index,inode_byte_value)\n', b''),
        'omit-inode-epoch': ('owner', b'compare.eq(compare_version,compare_igen)', b'compare.eq(compare_version,compare_version)'),
        'ignore-refcounts': ('owner', b'compare.eq(start_refs,start_actual)', b'compare.eq(start_refs,start_refs)'),
        'ignore-append': ('owner', b'start_unbounded_position:u64 = select(start_appending,start_size,start_cursor)', b'start_unbounded_position:u64 = select(start_appending,start_cursor,start_cursor)'),
        'reset-dup-cursor': ('owner', b'select(fields_zero_cursor,fields_zero,fields_cursor)', b'select(fields_zero_cursor,fields_zero,fields_zero)'),
        'ignore-name-byte': ('path', b'compare.eq(compare_byte_qb,compare_byte_db)', b'compare.eq(compare_byte_qb,compare_byte_qb)'),
        'ignore-cloexec': ('path', b'select(known_flags_isclo,known_flags_one,known_flags_zero)', b'select(known_flags_isclo,known_flags_zero,known_flags_zero)'),
    }
    rejected = []
    for label, (key, old, new) in mutations.items():
        source = (ROOT / f'src/{names[key]}.hepta').read_bytes(); assert source.count(old) == 1, (label, source.count(old))
        path = out / f'{label}.hepta'; path.write_bytes(source.replace(old, new))
        fn, rec = compile_subject(compiler, path, out / label)
        assert rec['native_text_sha256'] != records[key]['native_text_sha256']
        changed = dict(funcs, **{key: fn})
        try:
            if key == 'path': path_campaign(fn)
            else: ownership_campaign(changed); refusal_campaign(changed)
        except AssertionError: rejected.append(label)
        else: raise AssertionError(f'independent model accepted {label}')
    report = {'status': 'PASS', 'compiler_sha256': LOCK, 'calls': counts, 'subjects': records,
              'full_linux_acceptance': 'HOLD', 'mutation_controls_rejected': rejected,
              'observer_inputs': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in (
                  Path(__file__), ROOT / 'tests/test_guest_pio_native.py', ROOT / 'tests/test_guest_io_native.py',
                  ROOT / 'tests/build_guest_fcntl.py')}}
    (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'calls': counts}, sort_keys=True))


if __name__ == '__main__':
    main(*sys.argv[1:])
