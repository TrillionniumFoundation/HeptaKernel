#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent old-provider composition and complete native positional iovec observations."""
from __future__ import annotations

import ctypes as C
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_vfs_preadv as build
from test_guest_open_native import get, put, words, invoke as old_invoke, namespace
from test_vfs_iovec_native import random_cases as vector_random_cases
from vfs_iovec_model import (cases as vector_cases, materialize, rel, PLAN, PAGE,
                             prepare_plan, import_vectors, scatter, SIGNED_MAX)
from test_guest_open_pio_native import Model
from test_x86_vfs_exec_io_syscalls import state_of, with_word, PIN_MAGIC, model_pin_bits
from vfs_linked_io_support import core_provider, load_checked
from hia_link_scalar_support import sha

BASE = 0x600000
U64 = (1 << 64) - 1
LAYOUT = build.LAYOUT
ARENA_SIZE = build.ARENA_SIZE


def signed(value):
    return C.c_int32(value).value


def request(nr, fd=0, pointer=BASE, count=0, offset=0, pos_h=0, *, seed=0):
    rng = random.Random(seed)
    registers = [rng.getrandbits(64) for _ in range(16)]
    registers[0], registers[3], registers[4], registers[5] = nr, fd, pointer, count
    registers[8], registers[6] = offset & U64, pos_h & U64
    return words(*registers) + namespace()


def arena(page, seed=0):
    assert len(page) == PAGE
    return bytes(page) + bytes((i * 17 + seed * 29 + 43) & 255
                              for i in range(ARENA_SIZE - PAGE))


class Root:
    def __init__(self, raw, tag):
        self.length = len(raw)
        self.prefix = bytes((tag + 19 * i) & 255 for i in range(64))
        self.suffix = bytes((tag + 127 + 23 * i) & 255 for i in range(64))
        complete = self.prefix + bytes(raw) + self.suffix
        self.memory = C.create_string_buffer(complete, len(complete))
        self.pointer = C.addressof(self.memory) + 64

    def read(self):
        raw = self.memory.raw
        assert raw[:64] == self.prefix and raw[-64:] == self.suffix, "external canary changed"
        return raw[64:64 + self.length]


def invoke(function, q, a, s):
    roots = [Root(raw, 31 + 59 * index) for index, raw in enumerate((q, a, s))]
    spans = [(row.pointer - 64, row.pointer + row.length + 64) for row in roots]
    assert all(left[1] <= right[0] or right[1] <= left[0]
               for index, left in enumerate(spans) for right in spans[index + 1:])
    args = [word for row in roots for word in (row.pointer, row.length)]
    result = signed(function(*args))
    return result, *(row.read() for row in roots)


def core_oracles(compiler, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    functions, libraries, receipts, counters = {}, [], {}, {}
    paths = {name: row[0] for name, row in build.PROVIDERS.items()}
    paths["guard"] = build.sequential.SOURCE
    for name, path in paths.items():
        lib, fn, receipt = core_provider(Path(compiler), output / name, name, path.read_bytes())
        libraries.append(lib)
        counters[name] = 0
        def counted(*arguments, _name=name, _function=fn):
            counters[_name] += 1
            return _function(*arguments)
        functions[name], receipts[name] = counted, receipt
    return functions, libraries, receipts, counters


def reference(functions, q, a, s):
    """Host orchestration of independently Core-compiled unchanged providers.

    This produces every scratch byte as well as the semantic output. A separate
    object-graph/iovec model and actual Linux calls check user-visible behavior.
    """
    q, a, s = bytes(q), bytes(a), bytes(s)
    if (len(q), len(a), len(s)) != build.ROOT_SIZES:
        return -5, q, a, s
    nr = get(q)
    if nr not in (295, 296):
        return -38, q, a, s
    op, fd, pointer, count = nr - 295, get(q, 24), get(q, 32), get(q, 40)
    offset = get(q, 64)
    if offset > SIGNED_MAX:
        return -22, q, a, s
    after = bytearray(a)
    def span(name):
        at, size = LAYOUT[name]
        return bytes(after[at:at + size])
    def store_span(name, data):
        at, size = LAYOUT[name]
        assert len(data) == size
        after[at:at + size] = data
    def done(result, state=s):
        return result, q, bytes(after), state

    synthetic = bytearray(128)
    put(synthetic, 0, op)
    put(synthetic, 24, fd, BASE, 0)
    tx = LAYOUT["transaction"][0]
    after[tx:tx + 128] = synthetic
    rc, same_user, same_state = old_invoke(functions["guard"], synthetic, a[:PAGE], s)
    assert (same_user, same_state) == (a[:PAGE], s), "zero-count guard published"
    if rc:
        return done(rc)

    def prepare(amount):
        owner_request = words(0, op + 5, fd, amount, offset, 0)
        store_span("owner_request", owner_request)
        result, plan, state = old_invoke(functions["owner"], owner_request,
                                       span("owner_plan"), s[:8992])
        assert state == s[:8992], "owner prepare published"
        store_span("owner_plan", plan)
        return -5 if result else signed(get(plan, 8))

    rc = prepare(0)
    if rc:
        return done(rc)
    owner = span("owner_plan")
    header = words(0, op, pointer, count, BASE, offset, min(get(owner, 16), PAGE),
                   get(owner, 104), get(owner, 72), 0)
    phase_at = LAYOUT["phase_request"][0]
    after[phase_at:phase_at + 80] = header
    rc, plan, user = old_invoke(functions["iovec"], header, span("iovec_plan"), span("user"))
    store_span("iovec_plan", plan)
    assert user == a[:PAGE], "phase-zero iovec changed user page"
    if rc:
        return done(rc)
    amount = get(plan, 8)
    if not amount:
        return done(0)
    if amount > PAGE:
        return done(-5)
    rc = prepare(amount)
    if rc:
        return done(rc)

    owner = span("owner_plan")
    ram_at = LAYOUT["ram_request"][0]
    after[ram_at:ram_at + 32] = words(op + 7, get(owner, 88), amount, get(owner, 16))
    after[ram_at + 32:ram_at + 32 + amount] = plan[4160:4160 + amount]
    ram_request = bytes(after[ram_at:ram_at + 32 + (amount if op else 0)])
    rc, reply, work = old_invoke(functions["ram"], ram_request,
                                span("ram_reply"), span("ram_work"))
    store_span("ram_reply", reply)
    store_span("ram_work", work)
    if rc:
        return done(-5)
    store_span("preview", span("user"))
    after[phase_at + 80:phase_at + 4208] = reply
    put(after, phase_at, 1)
    # Only the private iovec ABI copy changes. The actual positional reply
    # remains intact in the owner transaction and is independently validated.
    put(after, phase_at + 96, get(header, 48) + amount, 1)
    rc, same_plan, preview = old_invoke(functions["iovec"], span("phase_request"),
                                      span("iovec_plan"), span("preview"))
    store_span("iovec_plan", same_plan)
    store_span("preview", preview)
    assert same_plan == plan, "phase-one iovec rewrote the plan"
    if rc:
        return done(rc)
    put(after, tx, 2)
    flat_at = LAYOUT["flat_payload"][0]
    flat = bytes(after[flat_at:flat_at + amount])
    rc, flat_after, canonical = old_invoke(functions["owner"], span("transaction"), flat, s[:8992])
    after[flat_at:flat_at + amount] = flat_after
    final_state = canonical + s[8992:]
    if rc == amount and op == 0:
        store_span("user", span("preview"))
    return done(rc, final_state)


def digest_result(result):
    rc, q, a, s = result
    return dict(result=rc, request_sha256=sha(q), arena_sha256=sha(a),
                user_sha256=sha(a[:PAGE]), state_sha256=sha(s),
                scratch_sha256=sha(a[4192:]))


def check_case(function, functions, q, a, s, name, records=None):
    wanted = reference(functions, q, a, s)
    actual = invoke(function, q, a, s)
    assert actual == wanted, (name, digest_result(actual), digest_result(wanted))
    rc, after_q, after_a, after_s = actual
    assert after_q == q, (name, "request modified")
    if len(a) == ARENA_SIZE:
        assert after_a[4096:4192] == a[4096:4192], (name, "existing reply modified")
    if len(s) == 9024:
        assert after_s[8992:] == s[8992:], (name, "execution pin modified")
    if len(s) == 9024:
        assert after_s[:768] == s[:768], (name, "positional FD/OFD metadata changed")
        if len(q) >= 8 and get(q) == 295:
            assert after_s == s, (name, "preadv changed canonical state")
    if rc <= 0:
        assert after_a[:PAGE] == a[:PAGE] and after_s == s, (name, "failed/empty call published")
    if records is not None:
        records.append(dict(name=name, **digest_result(actual)))
    return actual


def initial(spec):
    model = Model()
    inode = spec.get("inode", 1)
    assert inode in (1, 2)
    model.operate(0, inode, spec.get("mode", 3), spec.get("flags", 0))
    model.ofds[0][2] = spec.get("cursor", 3)
    size = spec.get("size", 6)
    data = bytes((i * 13 + 97) & 255 for i in range(size))
    tail = bytes([spec.get("tail_byte", 0)]) * (PAGE - size)
    model.inodes[inode - 1][1:] = [size, bytearray(data + tail)]
    if spec.get("shared_graph"):
        assert model.operate(1, 0)[0] == 1
        assert model.operate(0, inode, spec.get("mode", 3), spec.get("flags", 0))[0] == 2
        model.ofds[1][2] = spec.get("other_cursor", 11)
        assert model.operate(0, 3 - inode, 3, 0)[0] == 3
        model.ofds[2][2] = 4
    if "ofd_generation" in spec:
        model.ofds[0][0] = spec["ofd_generation"]
    if "inode_generation" in spec:
        model.inodes[inode - 1][0] = spec["inode_generation"]
    return model


def operate(model, op, fd, page, pointer, count, base, offset):
    """Pure Python positional object and vector semantics, with no HIA output."""
    before = bytes(page)
    offset &= U64
    if offset > SIGNED_MAX:
        return -22, before
    fd &= 0xffffffff
    if fd >= 8 or model.fds[fd][1] is None:
        return -9, before
    desc = model.ofds[model.fds[fd][1]]
    if not desc[3] & (op + 1):
        return -9, before
    inode = model.inodes[desc[1]]
    rc, plan = prepare_plan(op, page, pointer, count, base, offset, inode[1], desc[4])
    if rc:
        return rc, before
    amount = get(plan, 8)
    if not amount:
        return 0, before
    payload = plan[4160:4160 + amount] if op else b"?" * amount
    result, flat = model.operate(op + 5, fd, amount, offset, user=payload)
    if result < 0:
        return result, before
    assert result == amount
    if op:
        return result, before
    _, vectors = import_vectors(before, pointer, count, base)
    return result, scatter(before, vectors, flat, base)


def spec_case(spec, seed=0):
    page, pointer, count = materialize(spec)
    model = initial(spec)
    state = state_of(model, spec.get("active", 0), spec.get("pin_epoch", 1),
                     spec.get("pin_version"))
    q = request(295 + spec["op"], spec.get("fd", 0), pointer, count,
                spec.get("offset", 0), spec.get("pos_h", 0), seed=seed)
    return model, q, arena(page, seed), state


def expected(model, q, a, s):
    op, fd, offset = get(q) - 295, get(q, 24) & 0xffffffff, get(q, 64)
    mode_ok = fd < 8 and model.fds[fd][1] is not None and (
        model.ofds[model.fds[fd][1]][3] & (op + 1))
    if offset <= SIGNED_MAX and mode_ok and model_pin_bits(s) != 1:
        return -5, a[:PAGE]
    return operate(model, op, get(q, 24), a[:PAGE], get(q, 32), get(q, 40), BASE, offset)


def campaign(function, functions, specifications, records=None):
    count = 0
    for index, spec in enumerate(specifications):
        model, q, a, s = spec_case(spec, index)
        wanted, page = expected(model, q, a, s)
        actual = check_case(function, functions, q, a, s, spec["name"], records)
        assert (actual[0], actual[2][:PAGE], actual[3]) == (
            wanted, page, model.encode() + s[8992:]), (spec["name"], "independent positional object model")
        count += 1
    return count


def cases():
    rows = []
    for old in vector_cases():
        spec = dict(old)
        spec["name"] = "positional-" + spec["name"]
        spec["offset"] = spec.get("cursor", 0)
        spec["cursor"] = 3
        rows.append(spec)
    vectors = [(rel(768), 2), (rel(1024), 3)]
    for op in (0, 1):
        for high in (0, 1, 0x12345678, 1 << 32, U64):
            rows.append(dict(name=f"r8-ignored-{op}-{high}", op=op, offset=1,
                             pos_h=high, cursor=5, size=32, vectors=vectors))
        for position in (1 << 32, (1 << 32) + 1, SIGNED_MAX - 5):
            rows.append(dict(name=f"r10-full-width-{op}-{position}", op=op,
                offset=position, pos_h=1, cursor=1, vectors=vectors, oracle=not op))
        for position in (U64, 1 << 63, (1 << 63) + 7):
            for fd, mode, count in ((-1, 3, 1025), (0, 1 if op else 2, 1), (0, 3, 0)):
                rows.append(dict(name=f"negative-before-fd-mode-vector-{op}-{position}-{fd}-{mode}-{count}",
                    op=op, offset=position, fd=fd, mode=mode, pointer=U64, count=count))
        rows.extend([
            dict(name=f"empty-at-signed-max-{op}", op=op, offset=SIGNED_MAX, pointer=U64, count=0),
            dict(name=f"zero-length-at-signed-max-{op}", op=op, offset=SIGNED_MAX, vectors=[(0, 0)]),
            dict(name=f"logical-total-before-prefix-{op}", op=op, offset=SIGNED_MAX - 1,
                 vectors=[(rel(768), 1), (rel(4096), 2)]),
            dict(name=f"import-fault-before-overflow-{op}", op=op, offset=SIGNED_MAX,
                 vectors=[(1 << 63, 1)]),
            dict(name=f"count-before-overflow-{op}", op=op, offset=SIGNED_MAX,
                 pointer=U64, count=1025),
            dict(name=f"position-independent-of-ofd-{op}", op=op, offset=1,
                 cursor=SIGNED_MAX, size=32, vectors=vectors),
            dict(name=f"gap-zeroing-{op}", op=op, offset=15, cursor=2,
                 tail_byte=165, vectors=vectors),
        ])
        for inode in (1, 2):
            for fd in (0, 1, 2, 3):
                rows.append(dict(name=f"shared-graph-{op}-{inode}-{fd}", op=op, offset=1,
                    inode=inode, fd=fd, shared_graph=True, size=32, cursor=7,
                    vectors=vectors, oracle=False))
        for ofd_generation in (U64 - 1, U64):
            for inode_generation in (U64 - 1, U64):
                rows.append(dict(name=f"independent-generations-{op}-{ofd_generation}-{inode_generation}",
                    op=op, offset=1, cursor=5, vectors=vectors,
                    ofd_generation=ofd_generation, inode_generation=inode_generation,
                    oracle=False))
    for position in (0, 4, 8192, SIGNED_MAX - 5):
        rows.append(dict(name=f"append-ignores-positive-offset-{position}", op=1,
                         flags=1024, offset=position, cursor=2, vectors=vectors))
    rows.extend([
        dict(name="append-overflow-before-eof", op=1, flags=1024,
             offset=SIGNED_MAX - 4, cursor=2, vectors=vectors),
        dict(name="append-read-uses-explicit-offset", op=0, flags=1024,
             offset=1, cursor=5, size=32, vectors=vectors),
        dict(name="append-empty-never-seeks", op=1, flags=1024,
             offset=SIGNED_MAX, cursor=SIGNED_MAX, vectors=[(0, 0)]),
    ])
    return rows


def random_cases():
    rng = random.Random(20261209295296)
    rows = []
    for old in vector_random_cases():
        spec = dict(old)
        spec["name"] = "positional-" + spec["name"]
        spec["offset"] = rng.choice((0, 1, 5, 4094, 4096, 8192, 1 << 32,
                                      SIGNED_MAX - 3, SIGNED_MAX, 1 << 63, U64))
        spec["pos_h"] = rng.getrandbits(64)
        spec["inode"] = rng.choice((1, 2))
        spec["tail_byte"] = rng.randrange(256)
        rows.append(spec)
    return rows


def pin_cases():
    return [dict(name=f"pin-op{op}-mode{mode}-inode{active}-empty{empty}-negative{negative}",
                 op=op, mode=mode, active=active, offset=U64 if negative else 1,
                 vectors=[] if empty else [(rel(768), 2), (rel(1024), 1)],
                 pointer=U64 if empty else rel(0))
            for op in (0, 1) for mode in (1, 2, 3) for active in (0, 1, 2)
            for empty in (False, True) for negative in (False, True)]


def malformed_cases():
    _, q, a, s = spec_case(dict(op=0, mode=1, vectors=[(rel(768), 2)], active=1))
    rows = []
    for nr in (0, 19, 20, 294, 297, 327, 328, 0x40000127, (1 << 32) | 295, U64):
        rows.append((f"unknown-number-{nr}", request(nr), a, s))
    for qn in (0, 127, 128, 223, 225):
        rows.append((f"request-shape-{qn}", q[:qn].ljust(qn, b"\x93"), a, s))
    for an in (0, 4096, 4192, 33264, ARENA_SIZE - 1, ARENA_SIZE + 1):
        rows.append((f"arena-shape-{an}", q, a[:an].ljust(an, b"\x94"), s))
    for sn in (0, 8992, 9023, 9025):
        rows.append((f"state-shape-{sn}", q, a, s[:sn].ljust(sn, b"\x95")))
    for at in (8992, 9000, 9008, 9016):
        for value in (0, 1, 3, U64):
            bad = with_word(s, at, value)
            for fd in (0, U64):
                for offset in (0, U64):
                    rows.append((f"pin-corrupt-{at}-{value}-fd{fd}-offset{offset}",
                                 request(295, fd, U64, 1025, offset), a, bad))
    for at in (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424, 776, 4888):
        bad = with_word(s, at, U64)
        rows.append((f"graph-corrupt-{at}", q, a, bad))
    return rows


def reused_campaign(function, functions, records=None):
    """Repeated positional calls keep a real alias graph and dirty scratch."""
    spec = dict(op=0, shared_graph=True, vectors=[], size=32, cursor=9)
    model, _, a, s = spec_case(spec)
    count = 0
    for op, fd, offset, flags in ((0, 1, 1, 0), (1, 2, 10, 0), (0, 0, 7, 0),
            (1, 1, 40, 0), (0, 2, 32, 0), (1, 3, 1, 0), (0, 3, 0, 0),
            (1, 1, 0, 1024), (0, 0, 40, 0), (1, 2, SIGNED_MAX, 0),
            (0, 1, U64, 0), (0, 2, 1, 0)):
        obj = model.fds[fd][1]
        model.ofds[obj][4] = flags
        s = model.encode() + s[8992:]
        page, pointer, vectors = materialize(dict(vectors=[(rel(768), 2), (rel(1024), 3)]))
        a = page + a[PAGE:]
        q = request(295 + op, fd, pointer, vectors, offset, U64 - count, seed=count)
        wanted, user = expected(model, q, a, s)
        result = check_case(function, functions, q, a, s, f"reused-{count}", records)
        assert (result[0], result[2][:PAGE], result[3]) == (wanted, user, model.encode() + s[8992:])
        _, _, a, s = result
        count += 1
    return count


def adapter_controls():
    source = build.SOURCE.read_bytes()
    def change(old, new):
        old, new = old.encode(), new.encode()
        assert source.count(old) == 1, old
        return source.replace(old, new)
    offset_read = '  offset:u64 = call(pxq,offset_at) {"function":"pvec_request_word"}'
    return {
        "negative-offset-after-fd": change('nonnegative:bool = compare.le(offset,signed_max)',
                                            'nonnegative:bool = const() {"value":true}'),
        "rcx-as-offset": change('  offset_at:usize = const() {"value":64}',
                                  '  offset_at:usize = const() {"value":16}'),
        "truncate-r10": change(offset_read,
            '  raw_offset:u64 = call(pxq,offset_at) {"function":"pvec_request_word"}\n'
            '  low_offset:u32 = int.cast(raw_offset) {"mode":"wrap"}\n'
            '  offset:u64 = int.cast(low_offset) {"mode":"wrap"}'),
        "fold-r8-into-offset": change(offset_read,
            '  low_offset:u64 = call(pxq,offset_at) {"function":"pvec_request_word"}\n'
            '  high_at:usize = const() {"value":48}\n'
            '  high_offset:u64 = call(pxq,high_at) {"function":"pvec_request_word"}\n'
            '  high_shift:u64 = const() {"value":32}\n'
            '  high_bits:u64 = int.shl.checked(high_offset,high_shift)\n'
            '  offset:u64 = bit.or(low_offset,high_bits)'),
        "skip-failed-guard": change('guard_ok:bool = compare.eq(guard_rc,guard_zero)',
                                     'guard_ok:bool = const() {"value":true}'),
        "omit-gather-transfer": change('  _ = buffer.move_within(arena,payload_at,gathered_at,amount_size)\n', ''),
        "omit-private-verification": change('verify_rc:u32 = call(va) {"function":"pvec_verify"}',
                                              'verify_rc:u32 = const() {"value":0}'),
        "omit-final-owner-validation": change('  result:u32 = call(transaction,exact,state) {"function":"open_owner"}',
                                                '  result:u32 = int.cast(amount) {"mode":"wrap"}'),
        "omit-user-publication": change('  _ = buffer.move_within(sa,user_at,preview_at,page_size)\n', ''),
    }


def poisoned_sources():
    """Compile actual receipt damage and independently damaged verifier copies."""
    source = build.SOURCE.read_bytes()
    before_verify = b'  verify_rc:u32 = call(va) {"function":"pvec_verify"}'
    private_copy = b'  phase_size:usize = const() {"value":4208}'
    rows = {}
    def inject(anchor, variable, at):
        assert source.count(anchor) == 1
        fragment = (f'  damage_at:usize = const() {{"value":{at}}}\n'
                    f'  damage_old:u8 = buffer.load({variable},damage_at)\n'
                    '  damage_one:u8 = const() {"value":1}\n'
                    '  damage_byte:u8 = bit.xor(damage_old,damage_one)\n'
                    f'  _ = buffer.store({variable},damage_at,damage_byte)\n').encode()
        return source.replace(anchor, fragment + anchor)
    for name, at in (("actual-status", 8456), ("actual-position", 8472), ("actual-epoch", 8480),
                     ("actual-amount", 8464), ("actual-payload", 8488),
                     ("actual-work", 4360), ("plan-padding", 12680)):
        rows[name] = inject(before_verify, "va", at)
    for name, at in (("private-position", 20936), ("private-epoch", 20944)):
        rows[name] = inject(private_copy, "arena", at)
    return rows


