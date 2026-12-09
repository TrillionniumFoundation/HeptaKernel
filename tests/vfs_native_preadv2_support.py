#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent full-buffer orchestration and visible RWF object/vector model."""
from __future__ import annotations

import ctypes as C
from pathlib import Path
import random
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_vfs_preadv2 as build
import vfs_native_preadv_support as previous
from vfs_native_preadv_support import (get, put, words, namespace, state_of, with_word,
    PIN_MAGIC, model_pin_bits, core_provider, load_checked, sha, Root, invoke, signed,
    old_invoke, Model, rel, materialize, PAGE, PLAN, SIGNED_MAX, U64, BASE,
    prepare_plan, import_vectors, scatter, initial, digest_result)
from vfs_iovec_model import address_ok, RW_MAX

LAYOUT = build.LAYOUT
ARENA_SIZE = build.ARENA_SIZE


def request(nr, fd=0, pointer=BASE, count=0, offset=0, pos_h=0, rw_flags=0, *, seed=0):
    rng = random.Random(seed)
    registers = [rng.getrandbits(64) for _ in range(16)]
    registers[0], registers[3], registers[4], registers[5] = nr, fd, pointer, count
    registers[8], registers[6], registers[7] = offset & U64, pos_h & U64, rw_flags & U64
    return words(*registers) + namespace()


def arena(page, seed=0):
    assert len(page) == PAGE
    return bytes(page) + bytes((i * 17 + seed * 29 + 43) & 255
                              for i in range(ARENA_SIZE - PAGE))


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


def import_admission(page, pointer, count, position, old_plan):
    """Python import-only oracle, including partial scratch stores on refusal.

    This never reads an iovec payload. A descriptor import pass precedes the
    logical address/range pass; only a successful import stores logical total.
    """
    plan = bytearray(old_plan)
    count &= 0xffffffff
    if count > 1024:
        return -22, bytes(plan)
    if count:
        if not address_ok(pointer, count * 16):
            return -14, bytes(plan)
        for index in range(count):
            offset = pointer + 16 * index - BASE
            if not 0 <= offset + 8 <= PAGE - 8:
                return -14, bytes(plan)
            length = get(page, offset + 8)
            if not 0 <= offset <= PAGE - 8:
                return -14, bytes(plan)
            address = get(page, offset)
            if length > SIGNED_MAX:
                return -22, bytes(plan)
            put(plan, 64 + 16 * index, address, length)
    total = 0
    for index in range(count):
        address, length = get(plan, 64 + 16 * index), get(plan, 72 + 16 * index)
        checked = min(length, RW_MAX) if count == 1 else length
        if not address_ok(address, checked):
            return -14, bytes(plan)
        total += min(length, RW_MAX - total)
    if total > SIGNED_MAX - position:
        return -22, bytes(plan)
    put(plan, 0, total)
    return 0, bytes(plan)


def flag_error(flags):
    flags &= 0xffffffff
    if flags & ~0x1ff:
        return -95
    if flags & 0x30 == 0x30:
        return -22
    if flags & (0x8 | 0x40 | 0x80):
        return -95
    return 0


def effective_flags(original, rwf):
    return 1024 if (rwf & 0x10) or (original and not rwf & 0x20) else 0


def reference(functions, q, a, s):
    """Independent Python orchestration of separately Core-compiled providers.

    The owner is explicitly the new RWF version; iovec/RAM/guard remain old
    algorithms. Import-only scratch behavior is modeled directly in Python.
    """
    q, a, s = bytes(q), bytes(a), bytes(s)
    if (len(q), len(a), len(s)) != build.ROOT_SIZES:
        return -5, q, a, s
    nr = get(q)
    if nr not in (327, 328):
        return -38, q, a, s
    op, fd, pointer, count = nr - 327, get(q, 24), get(q, 32), get(q, 40)
    offset, rwf = get(q, 64), get(q, 56) & 0xffffffff
    if offset > SIGNED_MAX and offset != U64:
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

    def prepare(amount, flags):
        owner_request = words(0, op + 5, fd, amount, offset, flags)
        store_span("owner_request", owner_request)
        result, plan, state = old_invoke(functions["owner"], owner_request,
                                       span("owner_plan"), s[:8992])
        assert state == s[:8992], "owner prepare published"
        store_span("owner_plan", plan)
        return -5 if result else signed(get(plan, 8))

    phase_at = LAYOUT["phase_request"][0]
    def header(flags):
        owner = span("owner_plan")
        position = get(owner, 80) if offset == U64 else offset
        out = words(0, op, pointer, count, BASE, position, min(get(owner, 16), PAGE),
                    get(owner, 104), effective_flags(get(owner, 72), flags), 0)
        after[phase_at:phase_at + 80] = out
        return out

    rc = prepare(0, 0)
    if rc:
        return done(rc)
    initial_header = header(0)
    rc, plan = import_admission(span("user"), pointer, count, get(initial_header, 40), span("iovec_plan"))
    store_span("iovec_plan", plan)
    if rc:
        return done(rc)
    if not get(plan):
        return done(0)
    rc = flag_error(rwf)
    if rc:
        return done(rc)
    rc = prepare(0, rwf)
    if rc:
        return done(rc)
    prepared_header = header(rwf)
    rc, plan, user = old_invoke(functions["iovec"], prepared_header, span("iovec_plan"), span("user"))
    store_span("iovec_plan", plan)
    assert user == a[:PAGE], "phase-zero iovec changed user page"
    if rc:
        return done(rc)
    amount = get(plan, 8)
    if not amount:
        return done(0)
    if amount > PAGE:
        return done(-5)
    rc = prepare(amount, rwf)
    if rc:
        return done(rc)
    owner = span("owner_plan")
    ram_at = LAYOUT["ram_request"][0]
    after[ram_at:ram_at + 32] = words(op + 7, get(owner, 88), amount, get(owner, 16))
    after[ram_at + 32:ram_at + 32 + amount] = plan[4160:4160 + amount]
    ram_request = bytes(after[ram_at:ram_at + 32 + (amount if op else 0)])
    rc, reply, work = old_invoke(functions["ram"], ram_request, span("ram_reply"), span("ram_work"))
    store_span("ram_reply", reply)
    store_span("ram_work", work)
    if rc:
        return done(-5)
    store_span("preview", span("user"))
    after[phase_at + 80:phase_at + 4208] = reply
    put(after, phase_at, 1)
    put(after, phase_at + 96, get(prepared_header, 48) + amount, 1)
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
    if rc == amount and op == 0:
        store_span("user", span("preview"))
    return done(rc, canonical + s[8992:])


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
        assert after_s[:384] == s[:384], (name, "FD metadata changed")
        for index in range(8):
            at = 384 + index * 48
            assert after_s[at + 8:at + 16] == s[at + 8:at + 16]
            assert after_s[at + 24:at + 48] == s[at + 24:at + 48], (name, "OFD mode/flags/refcount changed")
        if len(q) >= 72 and get(q, 64) != U64:
            assert after_s[:768] == s[:768], (name, "explicit-offset FD/OFD metadata changed")
            if get(q) == 327:
                assert after_s == s, (name, "explicit preadv2 changed canonical state")
        elif len(q) >= 8 and get(q) == 327:
            assert after_s[768:] == s[768:], (name, "current-position preadv2 changed inode")
    if rc <= 0:
        assert after_a[:PAGE] == a[:PAGE] and after_s == s, (name, "failed/empty call published")
    if records is not None:
        records.append(dict(name=name, **digest_result(actual)))
    return actual


def operate(model, op, fd, page, pointer, count, base, offset, rwf):
    """Pure Python object/vector semantics; no owner/adapter output is trusted."""
    before = bytes(page)
    offset &= U64
    rwf &= 0xffffffff
    if offset > SIGNED_MAX and offset != U64:
        return -22, before
    fd &= 0xffffffff
    if fd >= 8 or model.fds[fd][1] is None:
        return -9, before
    desc = model.ofds[model.fds[fd][1]]
    if not desc[3] & (op + 1):
        return -9, before
    inode = model.inodes[desc[1]]
    current = offset == U64
    position = desc[2] if current else offset
    total, vectors = import_vectors(before, pointer, count, base)
    if total < 0:
        return total, before
    if not total:
        return 0, before
    if total > SIGNED_MAX - position:
        return -22, before
    error = flag_error(rwf)
    if error:
        return error, before
    flags = effective_flags(desc[4], rwf)
    error, plan = prepare_plan(op, before, pointer, count, base, position, inode[1], flags)
    if error:
        return error, before
    amount = get(plan, 8)
    if not amount:
        return 0, before
    if current and desc[0] == U64:
        return -75, before
    if op and inode[0] == U64:
        return -5, before
    effective = inode[1] if op and flags else position
    if op:
        data = plan[4160:4160 + amount]
        if effective > inode[1]:
            inode[2][inode[1]:effective] = bytes(effective - inode[1])
        inode[2][effective:effective + amount] = data
        inode[1] = max(inode[1], effective + amount)
        inode[0] += 1
        after = before
    else:
        data = bytes(inode[2][effective:effective + amount])
        after = scatter(before, vectors, data, base)
    if current:
        desc[0] += 1
        desc[2] = effective + amount
    return amount, after


def spec_case(spec, seed=0):
    page, pointer, count = materialize(spec)
    model = initial(spec)
    state = state_of(model, spec.get("active", 0), spec.get("pin_epoch", 1), spec.get("pin_version"))
    q = request(327 + spec["op"], spec.get("fd", 0), pointer, count,
                spec.get("offset", 0), spec.get("pos_h", 0), spec.get("rw_flags", 0), seed=seed)
    return model, q, arena(page, seed), state


def expected(model, q, a, s):
    op, fd, offset = get(q) - 327, get(q, 24) & 0xffffffff, get(q, 64)
    mode_ok = fd < 8 and model.fds[fd][1] is not None and (model.ofds[model.fds[fd][1]][3] & (op + 1))
    if (offset <= SIGNED_MAX or offset == U64) and mode_ok and model_pin_bits(s) != 1:
        return -5, a[:PAGE]
    return operate(model, op, get(q, 24), a[:PAGE], get(q, 32), get(q, 40), BASE, offset, get(q, 56))


def campaign(function, functions, specifications, records=None):
    for index, spec in enumerate(specifications):
        model, q, a, s = spec_case(spec, index)
        wanted, page = expected(model, q, a, s)
        actual = check_case(function, functions, q, a, s, spec["name"], records)
        assert (actual[0], actual[2][:PAGE], actual[3]) == (
            wanted, page, model.encode() + s[8992:]), (spec["name"], "independent RWF object/vector model",actual[0],wanted)
    return len(specifications)


def cases():
    rows = [dict(spec, name="rwf-zero-" + spec["name"]) for spec in previous.cases()]
    vectors = [(rel(768), 2), (rel(1024), 3)]
    for op in (0, 1):
        for offset in (1, U64):
            for flags in range(512):
                rows.append(dict(name=f"all-low-flags-{op}-{offset}-{flags}", op=op,
                    offset=offset, rw_flags=flags, flags=1024 if flags & 1 else 0,
                    size=32, cursor=7, vectors=vectors, pos_h=0x3031323334353637))
            for flags in (0,1,2,4,16,32,256,48,512,0xffffffff):
                rows.append(dict(name=f"r9-high-ignored-{op}-{offset}-{flags}",op=op,
                    offset=offset,rw_flags=0x9341F20100000000|flags,flags=1024,
                    size=32,cursor=7,vectors=vectors,pos_h=U64))
            for flags in (8,48,64,128,256,512,560,56):
                subjects=[
                    ("bad-fd",dict(fd=9,pointer=U64,count=1025)),
                    ("mode",dict(mode=1 if op else 2,pointer=U64,count=1025)),
                    ("bad-count",dict(pointer=U64,count=1025)),
                    ("bad-table",dict(pointer=rel(4096),count=1)),
                    ("negative-length",dict(vectors=[(rel(768),1<<63)])),
                    ("bad-logical-range",dict(vectors=[(1<<63,1)])),
                    ("bad-data",dict(vectors=[(rel(4096),3)])),
                    ("zero-count",dict(pointer=U64,count=0)),
                    ("zero-valid",dict(vectors=[(rel(4096),0)])),
                    ("zero-bad-address",dict(vectors=[(1<<63,0)])),
                    ("negative-offset",dict(offset=U64-1,fd=9,pointer=U64,count=1025)),
                    ("overflow",dict(offset=SIGNED_MAX-1)),
                ]
                if not op:subjects.append(("eof",dict(offset=99)))
                for label, extra in subjects:
                    row=dict(name=f"flags-order-{op}-{offset}-{flags}-{label}",op=op,
                             offset=offset,rw_flags=flags,vectors=vectors,size=32,cursor=7)
                    row.update(extra);rows.append(row)
        for original in (0,1024):
            for rwf in (0,16,32,1|2|4|16|256,1|2|4|32|256):
                for offset in (1,U64):
                    for fd in (0,1,2,3):
                        rows.append(dict(name=f"shared-rwf-{op}-{original}-{rwf}-{offset}-{fd}",
                            op=op,offset=offset,flags=original,rw_flags=rwf,fd=fd,
                            shared_graph=True,size=32,cursor=9,vectors=vectors,oracle=False))
        for offset in (1,U64):
            for og in (U64-1,U64):
                for ig in (U64-1,U64):
                    rows.append(dict(name=f"rwf-generations-{op}-{offset}-{og}-{ig}",op=op,
                        offset=offset,rw_flags=32,flags=1024,vectors=vectors,size=32,
                        ofd_generation=og,inode_generation=ig,oracle=False))
    return rows


def random_cases():
    rng = random.Random(20261209327328)
    rows = []
    for spec in previous.random_cases():
        row = dict(spec,name="rwf-"+spec["name"],rw_flags=rng.choice((0,1,2,4,8,16,32,48,64,128,256,512,560,311,0xffffffff,1<<32)))
        if rng.randrange(2):row["offset"]=U64
        rows.append(row)
    return rows


def pin_cases():
    return [dict(name=f"rwf-pin-op{op}-mode{mode}-active{active}-empty{empty}-offset{offset}-flags{flags}",
                 op=op,mode=mode,active=active,offset=offset,rw_flags=flags,
                 vectors=[] if empty else [(rel(768),2),(rel(1024),1)],pointer=U64 if empty else rel(0))
            for op in (0,1) for mode in (1,2,3) for active in (0,1,2)
            for empty in (False,True) for offset in (1,U64,U64-1) for flags in (0,512)]


def malformed_cases():
    _,q,a,s=spec_case(dict(op=0,mode=1,vectors=[(rel(768),2)],active=1))
    rows=[]
    for nr in (0,19,20,295,296,326,329,0x40000147,(1<<32)|327,U64):
        rows.append((f"unknown-number-{nr}",request(nr),a,s))
    for qn in (0,127,128,223,225):rows.append((f"request-shape-{qn}",q[:qn].ljust(qn,b'\x93'),a,s))
    for an in (0,4096,4192,33264,33272,ARENA_SIZE-1,ARENA_SIZE+1):
        rows.append((f"arena-shape-{an}",q,a[:an].ljust(an,b'\x94'),s))
    for sn in (0,8992,9023,9025):rows.append((f"state-shape-{sn}",q,a,s[:sn].ljust(sn,b'\x95')))
    for at in (8992,9000,9008,9016):
        for value in (0,1,3,U64):
            for fd in (0,U64):
                for offset in (1,U64,U64-1):
                    rows.append((f"pin-corrupt-{at}-{value}-fd{fd}-offset{offset}",request(327,fd,U64,1025,offset,rw_flags=512),a,with_word(s,at,value)))
    for at in (0,8,16,24,256,264,384,392,400,408,416,424,776,4888):
        rows.append((f"graph-corrupt-{at}",q,a,with_word(s,at,U64)))
    return rows


def reused_campaign(function, functions, records=None):
    model,_,a,s=spec_case(dict(op=0,shared_graph=True,vectors=[],size=32,cursor=9))
    model.ofds[1][4]=1024
    s=model.encode()+s[8992:]
    operations=((0,1,U64,0),(1,2,10,32),(0,0,7,0),(1,1,U64,16),
        (0,2,U64,0),(1,3,U64,0),(0,3,0,0),(1,1,0,16),(0,0,U64,256),
        (1,2,U64,32),(0,1,U64,512),(1,2,SIGNED_MAX,48),(0,3,U64-1,0),
        (1,0,U64,0),(0,1,0,0),(1,2,1,0),(0,2,1,32),(0,0,U64,0))
    for index,(op,fd,offset,rwf) in enumerate(operations):
        page,pointer,count=materialize(dict(vectors=[(rel(768),2),(rel(1024),3)]))
        a=page+a[PAGE:]
        q=request(327+op,fd,pointer,count,offset,U64-index,rwf,seed=index)
        wanted,user=expected(model,q,a,s)
        result=check_case(function,functions,q,a,s,f"rwf-reused-{index}",records)
        assert (result[0],result[2][:PAGE],result[3])==(wanted,user,model.encode()+s[8992:])
        _,_,a,s=result
    return len(operations)


def adapter_controls():
    source=build.SOURCE.read_bytes()
    def change(old,new):
        old,new=old.encode(),new.encode();assert source.count(old)==1,old
        return source.replace(old,new)
    read='  offset:u64 = call(pxq,offset_at) {"function":"pvec2_request_word"}'
    return {
        "negative-after-fd":change('nonnegative:bool = compare.le(offset,signed_max)','nonnegative:bool = const() {"value":true}'),
        "reject-current-offset":change('current:bool = compare.eq(offset,minus_one)','current:bool = const() {"value":false}'),
        "rcx-as-offset":change('offset_at:usize = const() {"value":64}','offset_at:usize = const() {"value":16}'),
        "truncate-r10":change(read,'  raw_offset:u64 = call(pxq,offset_at) {"function":"pvec2_request_word"}\n  low_offset:u32 = int.cast(raw_offset) {"mode":"wrap"}\n  offset:u64 = int.cast(low_offset) {"mode":"wrap"}'),
        "r8-as-flags":change('flags_at:usize = const() {"value":56}','flags_at:usize = const() {"value":48}'),
        "r9-high-bits-used":change('rwf:u64 = bit.and(raw_flags,flags_mask)','  flags_zero_wide:u64 = const() {"value":0}\n  rwf:u64 = int.add.wrap(raw_flags,flags_zero_wide)'),
        "skip-failed-guard":change('guard_ok:bool = compare.eq(guard_rc,guard_zero)','guard_ok:bool = const() {"value":true}'),
        "data-prefix-before-flags":change('import_rc:u32 = call(ia) {"function":"pvec2_admit"}','import_rc:u32 = call(ia) {"function":"pvec2_plan"}'),
        "skip-flags":change('flags_rc:u32 = call(rwf) {"function":"pvec2_flags"}','flags_rc:u32 = const() {"value":0}'),
        "omit-gather":change('  _ = buffer.move_within(arena,payload_at,gathered_at,amount_size)\n',''),
        "omit-private-verification":change('verify_rc:u32 = call(va) {"function":"pvec2_verify"}','verify_rc:u32 = const() {"value":0}'),
        "omit-final-owner-validation":change('  result:u32 = call(transaction,exact,state) {"function":"open_owner_rwf"}','  result:u32 = int.cast(amount) {"mode":"wrap"}'),
        "omit-user-publication":change('  _ = buffer.move_within(sa,user_at,preview_at,page_size)\n',''),
    }


def poisoned_sources():
    source=build.SOURCE.read_bytes()
    before_verify=b'  verify_rc:u32 = call(va) {"function":"pvec2_verify"}'
    private_copy=b'  phase_size:usize = const() {"value":4208}'
    rows={}
    def inject(anchor,variable,at,xor=1):
        assert source.count(anchor)==1
        fragment=(f'  damage_at:usize = const() {{"value":{at}}}\n'
            f'  damage_old:u8 = buffer.load({variable},damage_at)\n'
            f'  damage_one:u8 = const() {{"value":{xor}}}\n'
            '  damage_byte:u8 = bit.xor(damage_old,damage_one)\n'
            f'  _ = buffer.store({variable},damage_at,damage_byte)\n').encode()
        return source.replace(anchor,fragment+anchor)
    for name,at,bit in (("actual-status",8472,1),("actual-position",8488,1),("actual-epoch",8496,1),
            ("actual-amount",8480,1),("actual-payload",8504,1),("actual-work",4360,1),
            ("plan-padding",12696,1),("request-flags",4232,2),("bound-flags",8456,2),
            ("bound-offset",8464,1),("original-plan-flags",4312,1)):
        rows[name]=inject(before_verify,'va',at,bit)
    for name,at in (("private-position",20952),("private-epoch",20960)):
        rows[name]=inject(private_copy,'arena',at)
    fragment=(b'  damage_at:usize = const() {"value":4224}\n'
              b'  damage_offset:u64 = const() {"value":3}\n'
              b'  damage_put:u32 = call(va,damage_at,damage_offset) {"function":"pvec2_put_word"}\n')
    rows["request-mode-explicit"]=source.replace(before_verify,fragment+before_verify)
    return rows
