#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent old-provider composition and complete native iovec observations."""
from __future__ import annotations

import ctypes as C
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_vfs_iovec as build
from test_guest_open_native import get, put, words, invoke as old_invoke, namespace
from test_vfs_iovec_native import random_cases
from vfs_iovec_model import cases, initial, materialize, operate, rel, PLAN, PAGE
from test_x86_vfs_exec_io_syscalls import state_of, with_word, PIN_MAGIC, model_pin_bits
from vfs_linked_io_support import core_provider, load_checked
from hia_link_scalar_support import sha

BASE = 0x600000
U64 = (1 << 64) - 1
LAYOUT = build.LAYOUT
ARENA_SIZE = build.ARENA_SIZE


def signed(value):
    return C.c_int32(value).value


def request(nr, fd=0, pointer=BASE, count=0, *, seed=0):
    rng = random.Random(seed)
    registers = [rng.getrandbits(64) for _ in range(16)]
    registers[0], registers[3], registers[4], registers[5] = nr, fd, pointer, count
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
    if nr not in (19, 20):
        return -38, q, a, s
    op, fd, pointer, count = nr - 19, get(q, 24), get(q, 32), get(q, 40)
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
        owner_request = words(0, op + 3, fd, amount, 0, 0)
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
    header = words(0, op, pointer, count, BASE, get(owner, 80), get(owner, 112),
                   get(owner, 104), get(owner, 72), get(owner, 48))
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
    after[ram_at:ram_at + 24] = words(op, get(owner, 48), amount)
    after[ram_at + 24:ram_at + 24 + amount] = plan[4160:4160 + amount]
    ram_request = bytes(after[ram_at:ram_at + 24 + (amount if op else 0)])
    rc, reply, work = old_invoke(functions["ram"], ram_request,
                                span("ram_reply"), span("ram_work"))
    store_span("ram_reply", reply)
    store_span("ram_work", work)
    if rc:
        return done(-5)
    store_span("preview", span("user"))
    after[phase_at + 80:phase_at + 4208] = reply
    put(after, phase_at, 1)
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
    if rc <= 0:
        assert after_a[:PAGE] == a[:PAGE] and after_s == s, (name, "failed/empty call published")
    if records is not None:
        records.append(dict(name=name, **digest_result(actual)))
    return actual


def spec_case(spec, seed=0):
    page, pointer, count = materialize(spec)
    model = initial(spec)
    state = state_of(model, spec.get("active", 0), spec.get("pin_epoch", 1),
                     spec.get("pin_version"))
    q = request(19 + spec["op"], spec.get("fd", 0), pointer, count, seed=seed)
    return model, q, arena(page, seed), state


def campaign(function, functions, specifications, records=None):
    count = 0
    for index, spec in enumerate(specifications):
        model, q, a, s = spec_case(spec, index)
        fd = spec.get("fd", 0) & 0xffffffff
        mode_ok = fd < 8 and model.fds[fd][1] is not None and (
            model.ofds[model.fds[fd][1]][3] & (spec["op"] + 1))
        pin_ok = model_pin_bits(s) == 1
        if mode_ok and not pin_ok:
            expected, page = -5, a[:PAGE]
        else:
            expected, page = operate(model, spec["op"], spec.get("fd", 0), a[:PAGE],
                                     get(q, 32), get(q, 40), BASE)
        actual = check_case(function, functions, q, a, s, spec["name"], records)
        assert (actual[0], actual[2][:PAGE], actual[3]) == (
            expected, page, model.encode() + s[8992:]), (spec["name"], "independent object model")
        count += 1
    return count


def pin_cases():
    result = []
    for op in (0, 1):
        for mode in (1, 2, 3):
            for active in (0, 1, 2):
                for empty in (False, True):
                    result.append(dict(name=f"pin-op{op}-mode{mode}-inode{active}-empty{empty}",
                        op=op, mode=mode, active=active,
                        vectors=[] if empty else [(rel(768), 2), (rel(1024), 1)],
                        pointer=U64 if empty else rel(0)))
    return result


def malformed_cases():
    """Input errors are observed independently from valid Linux file behavior."""
    spec = dict(op=0, mode=1, vectors=[(rel(768), 2)], active=1)
    _, q, a, s = spec_case(spec)
    rows = []
    for nr in (0, 1, 18, 21, 0x40000013, (1 << 32) | 19, U64):
        rows.append((f"unknown-number-{nr}", request(nr), a, s))
    for qn in (0, 127, 128, 223, 225):
        rows.append((f"request-shape-{qn}", q[:qn].ljust(qn, b"\x93"), a, s))
    for an in (0, 4096, 4192, ARENA_SIZE - 1, ARENA_SIZE + 1):
        rows.append((f"arena-shape-{an}", q, a[:an].ljust(an, b"\x94"), s))
    for sn in (0, 8992, 9023, 9025):
        rows.append((f"state-shape-{sn}", q, a, s[:sn].ljust(sn, b"\x95")))
    for at in (8992, 9000, 9008, 9016):
        for value in (0, 1, 3, U64):
            bad = with_word(s, at, value)
            for fd in (0, U64):
                rows.append((f"pin-corrupt-{at}-{value}-fd{fd}", request(19, fd, U64, 1025), a, bad))
    for at in (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424, 776, 4888):
        bad = with_word(s, at, U64)
        rows.append((f"graph-corrupt-{at}", q, a, bad))
    return rows


def adapter_controls():
    source = build.SOURCE.read_bytes()
    def change(old, new):
        old, new = old.encode(), new.encode()
        assert source.count(old) == 1, old
        return source.replace(old, new)
    return {
        "skip-failed-guard": change('guard_ok:bool = compare.eq(guard_rc,guard_zero)',
                                  'guard_ok:bool = const() {"value":true}'),
        "readv-routed-as-write": change('op:u64 = int.sub.wrap(nr,readv)',
                                       'op:u64 = const() {"value":1}'),
        "wrong-count-register": change('  count_at:usize = const() {"value":40}\n',
                                       '  count_at:usize = const() {"value":64}\n'),
        "zero-positive-prefix": change('amount_value:u64 = call(ma,amount_at) {"function":"iov_arena_word"}',
                                       'amount_value:u64 = const() {"value":0}'),
        "omit-gather-transfer": change('  _ = buffer.move_within(arena,payload_at,gathered_at,amount_size)\n', ''),
        "omit-private-verification": change('verify_rc:u32 = call(va) {"function":"iov_verify"}',
                                            'verify_rc:u32 = const() {"value":0}'),
        "omit-owner-publication": change('  result:u32 = call(transaction,exact,state) {"function":"open_owner"}',
                                         '  result:u32 = int.cast(amount) {"mode":"wrap"}'),
        "omit-user-publication": change('  _ = buffer.move_within(sa,user_at,preview_at,page_size)\n', ''),
    }


def poisoned_sources():
    """Private byte damage is explicit source control, never production input."""
    source = build.SOURCE.read_bytes()
    anchor = b'  verify_rc:u32 = call(va) {"function":"iov_verify"}'
    assert source.count(anchor) == 1
    rows = {}
    for name, offset in (("plan-padding", 12680), ("ram-payload", 8488), ("ram-work", 4360)):
        injection = (f'  damage_at:usize = const() {{"value":{offset}}}\n'
                     '  damage_old:u8 = buffer.load(va,damage_at)\n'
                     '  damage_one:u8 = const() {"value":1}\n'
                     '  damage_byte:u8 = bit.xor(damage_old,damage_one)\n'
                     '  _ = buffer.store(va,damage_at,damage_byte)\n').encode()
        rows[name] = source.replace(anchor, injection + anchor)
    return rows

