#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-byte model of the owned-input exec native composition.

No HIA interpreter or native subject is called here. Existing independent packet
models provide the input/packet oracle; occupancy sets and documented layouts
provide every lease, binder, pending, table, observation and rollback byte.
"""
from __future__ import annotations
import ast
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_exec_joint_frames_native_reference_v1 as ownership
import test_disk_init_exec_commit_prepare_v1 as packet_model

U64 = (1 << 64) - 1
NX = 1 << 63
ROOT_BYTES = (160, 122880, 522800)
PACKET, PACKET_BYTES = 132096, 390704
REPORT, CANDIDATE, STAGING, TABLE = 65536, 65600, 73792, 81984
TABLE_END = 98368
PAGE_SOURCES = (74784, 49536, 53632, 57728, 61824, 65920)
OWNED = "native_disk_init_exec_owned_prepare_v1"
ABORT = "native_disk_init_exec_owned_abort_v1"
TABLES = "native_disk_init_exec_terminal_tables_v1"
HANDOFF = "native_disk_init_exec_joint_handoff_v1"
SOURCE_FIXTURE_SHA = "2a0ae0dcd8413dbb24a85497ba7618326a45350f70648ecdcf0a4afbd41050bf"
SEED = bytes.fromhex("3fa1e841ef0a8bc486b15e2f3c87bc0193684fdb173385b7400014991c910328")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def word(raw, at=0):
    return struct.unpack_from("<Q", raw, at)[0]


def put(raw, at, value):
    struct.pack_into("<Q", raw, at, value)


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def neg(value):
    return (-value) & U64


def initial_geometry():
    """Only the five independent byte-fixture functions, no HIA VM import."""
    path = ROOT / "tests/test_disk_init_current_mm_source_v1.py"
    raw = path.read_bytes()
    require(sha(raw) == SOURCE_FIXTURE_SHA, "frozen independent initial-VM fixture")
    tree = ast.parse(raw)
    names = {"metadata", "geometry", "location", "allocated", "synthetic"}
    body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    require({node.name for node in body} == names, "complete initial-format helper closure")
    for node in body:
        require(not any(isinstance(item, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal))
                        for item in ast.walk(node)), "pure initial-format functions")
    namespace = dict(struct=struct, MASK=U64, word=word, words=words, put=put)
    exec(compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])),
                 str(path) + "#independent-initial-bytes", "exec"), namespace)
    return namespace["synthetic"]


@dataclass(frozen=True)
class Case:
    name: str
    geometry: str = "one"
    mutation: str = ""
    cleanup: str = "handoff"
    fault: str | None = None
    lengths: tuple = ROOT_BYTES
    post: str = ""


def cases():
    out = [
        Case("one-arena-complete"),
        Case("two-arenas-complete", geometry="two"),
        Case("anonymous-old-image-complete", geometry="anonymous"),
        Case("high-syscall-number-full-frame", mutation="high-syscall-number"),
        Case("explicit-private-abort", cleanup="abort"),
        Case("post-handoff-abort-refused", post="abort"),
        Case("post-handoff-tables-refused", post="tables"),
        Case("prepare-other-syscall", mutation="other-syscall"),
        Case("prepare-invalid-owned-vectors", mutation="bad-vector"),
        Case("reserve-insufficient-free-pages", geometry="tight"),
        Case("reserve-invalid-pool", mutation="bad-pool"),
        Case("pending-rejects-old-config", mutation="bad-config"),
        Case("pending-rejects-existing-record", mutation="occupied-old-record"),
        Case("pending-rejects-generation-limit", mutation="generation-limit"),
        Case("terminal-rejects-active-table-tail", mutation="active-table-tail"),
        Case("initial-authoritative-receipt-busy", mutation="busy-receipt"),
    ]
    for i, label in enumerate(("raw", "context", "workspace")):
        lengths = list(ROOT_BYTES)
        lengths[i] -= 1
        out.append(Case("shape-" + label, lengths=tuple(lengths)))
    out += [
        Case("control-binder-refusal-real-rollback", fault="binder-packet-version"),
        Case("control-binder-refusal-stale-pmm-retains-lease",
             fault="binder-packet-version-and-stale-pmm"),
    ]
    require(len(out) == 21 and len({row.name for row in out}) == 21, "fixed composition matrix")
    return tuple(out)


def fixture(case):
    rows = ((ownership.LOW, 8), (0x1000000, 16)) if case.geometry == "two" else (
        (ownership.LOW, 10 if case.geometry == "tight" else 24),)
    occupied = [set(range(6))] + [set() for _ in rows[1:]]
    if case.geometry == "anonymous":
        occupied[0].add(6)
    arena = ownership.fixture(case.name, rows, tuple(map(frozenset, occupied)), tail=0)
    c = bytearray(initial_geometry()(rows) + bytes(ROOT_BYTES[1] - 65600))
    c[4096:8192], c[40960:53248] = arena.before, arena.pool
    # Fixed physical geometry is comparison data until a separately run CPL0
    # consumer establishes these actual addresses and hardware preconditions.
    config = {
        16:0x100000, 24:0x5DF000, 32:0x410000, 40:0x411000, 48:0x412000,
        56:0x414000, 64:0x430000, 72:40960, 80:0x438000, 88:0x439000,
        128:0x43A000, 144:0x43D040,
    }
    for at, value in config.items():
        put(c, at, value)
    if case.geometry == "anonymous":
        pa = ownership.LOW + 6 * 4096
        for at, value in ((8208,2), (8224,pa), (272,2), (280,1),
                          (304,1), (312,17), (320,0x40200000),
                          (328,9), (336,0), (344,1), (352,1),
                          (36864,pa | NX | 7)):
            put(c, at, value)
    r, packet_context, packet = packet_model.fixture(SEED, case.name)
    c[70112:79136] = packet_context[70112:79136]
    c[119040:119200] = packet_context[119040:119200]
    w = bytearray(packet_model.noise(SEED, case.name + "-whole-work", ROOT_BYTES[2]))
    w[:256] = bytes(256)
    w[PACKET:] = packet
    r = bytearray(r)
    if case.mutation == "high-syscall-number":
        put(r,112,(1 << 63) | 59)
    elif case.mutation == "other-syscall":
        put(r,112,60)
    elif case.mutation == "bad-vector":
        put(w, PACKET + 256 + 9072, U64)
    elif case.mutation == "bad-pool":
        put(c,40960+8,2)
    elif case.mutation == "bad-config":
        put(c,8,2)
    elif case.mutation == "occupied-old-record":
        c[10240] = 88
    elif case.mutation == "generation-limit":
        put(c,8208,U64-1)
    elif case.mutation == "active-table-tail":
        put(c,32768+4088,7)
    elif case.mutation == "busy-receipt":
        w[255] = 1
    else:
        require(case.mutation == "", ("unknown fixture mutation", case.mutation))
    return (bytes(r), bytes(c), bytes(w)), arena


def report(work, called, prepare=U64, reserve=U64, bind=U64, abort=U64, result=0):
    """Independent expected data only; never supplied as native callee input."""
    result = result if result == 0 or result >= (1 << 63) else neg(5)
    work[REPORT:REPORT+64] = words(int.from_bytes(b"HKXTC001","little"),1,called,
                                  prepare,reserve,bind,abort,result)
    return result


def refuse_ready(work):
    for at in (123040,131912,20480,PACKET):
        put(work,at,0)


def reserve(work, arena, invalid_pool=False):
    if invalid_pool:
        return neg(22), arena.before
    work[12288:16384] = arena.before
    work[320:4416] = arena.before
    work[8512:8768] = bytes(256)
    work[256:288] = words(2,0,0,0)
    work[288:312] = words(0,arena.free,U64)
    if arena.free < 8:
        return neg(12), arena.before
    receipt = arena.receipt()
    work[:256] = receipt
    work[320:4416] = arena.after
    work[4416:8512] = arena.after
    work[8512:8768] = receipt
    work[16384:20480] = arena.after
    work[288:312] = words(0,arena.free-8,U64)
    return 0, arena.after


def shadow(arena):
    pages = [physical for _, _, physical in arena.choices]
    require(len(pages) == 8, "one complete eight-frame lease")
    result = bytearray(8192)
    put(result,0,pages[7] | 7)
    put(result,4096,pages[1] | 5)
    put(result,4096+16,pages[0] | NX | 7)
    for i in range(4):
        put(result,4096+32+8*i,pages[2+i] | NX | 7)
    return bytes(result)


def bind(work, packet, arena):
    work[20480:65536] = bytes(65536-20480)
    require(word(packet,0) == packet_model.MAGIC and word(packet,8) == 1,
            "valid expected packet reaches binder")
    work[49152:57344] = shadow(arena)
    for i, source in enumerate(PAGE_SOURCES):
        work[24576+4096*i:28672+4096*i] = packet[source:source+4096]
    for i, source in enumerate(PAGE_SOURCES + (U64,U64-1)):
        work[20736+32*i:20768+32*i] = words(i,arena.choices[i][2],source,24576+4096*i)
    work[57344:61440], work[61440:65536] = arena.before, arena.after
    fixed = {
        0:int.from_bytes(b"HKXJB001","little"),8:1,16:65536,24:390704,32:20480,
        40:45056,48:8,56:4096,64:1,72:0,80:0,
        88:arena.used,96:len(arena.rows),104:arena.free,112:arena.free-8,
        168:20736,176:24576,184:57344,192:61440,200:12288,208:16384,
        216:0,224:1,232:6,240:2,248:0,
    }
    fixed.update({at:word(packet,src) for at,src in
                  ((120,48),(128,56),(136,64),(144,72),(152,80),(160,88))})
    for at, value in fixed.items():
        put(work,20480+at,value)


def owned_step(case, roots, arena):
    r,c0,w0 = roots
    if case.lengths != ROOT_BYTES:
        return neg(22), roots
    if w0[:256] != bytes(256):
        return neg(16), roots
    c,w = bytearray(c0),bytearray(w0)
    prepare, (_, unchanged, packet) = packet_model.prediction(
        (r,c0,w0[PACKET:]),(160,122880,390704))
    require(unchanged == c0, "independent packet does not mutate current context")
    w[PACKET:] = packet
    put(w,123040,0);put(w,131912,0)
    w[:65536] = bytes(65536)
    if prepare:
        refuse_ready(w)
        result = report(w,1,prepare=prepare,result=prepare)
        return result,(r,bytes(c),bytes(w))
    status, metadata = reserve(w,arena,case.mutation == "bad-pool")
    c[4096:8192] = metadata
    if status:
        refuse_ready(w)
        result = report(w,3,prepare=prepare,reserve=status,result=status)
        return result,(r,bytes(c),bytes(w))
    if case.fault:
        put(w,PACKET+8,2)
        if case.fault == "binder-packet-version-and-stale-pmm":
            put(c,8184,1)
        w[20480:65536] = bytes(45056)
        binder_status = neg(5)
        abort_status = neg(16) if case.fault.endswith("stale-pmm") else 0
        if abort_status == 0:
            w[:256] = bytes(256)
            c[4096:8192] = arena.before
        refuse_ready(w)
        result = report(w,15,prepare=prepare,reserve=status,bind=binder_status,
                        abort=abort_status,result=abort_status or binder_status)
        return result,(r,bytes(c),bytes(w))
    bind(w,packet,arena)
    result = report(w,7,prepare=prepare,reserve=status,bind=0)
    return result,(r,bytes(c),bytes(w))


def pending(context, work):
    state = bytearray(context[4096:12288])
    record = bytearray(512)
    record[:128] = words(int.from_bytes(b"HKXMM001","little"),1,1,4096,8,6,2,4,
                         word(context,8208)+1,word(context,32),word(context,40),
                         word(context,48),word(work,176),word(work,184),0,0)
    record[128:256] = work[128:256]
    state[6144:6656] = record
    return bytes(state)


def table_bytes(context, work):
    result = bytearray(16384)
    generation = word(context,8208)+1
    active = (generation-1)&1
    target = word(context,80+active*8)
    fields = (
        int.from_bytes(b"HKXTT001","little"),1,16384,4096,
        word(context,32),word(context,40),word(context,56),
        word(work,176),word(work,184),word(context,64),
        word(context,80),word(context,88),word(context,8208),generation,
        word(context,280),active,target,word(work,176)|7,target|7,
        65600,71744,49152,4096,8192,12288,8,1,
    )
    result[:len(fields)*8] = words(*fields)
    result[4096:12288] = work[49152:57344]
    put(result,4104,target|7)
    return bytes(result)


def tables_step(case, roots, current, *, handed=False):
    r,c,w0 = roots
    w = bytearray(w0)
    w[CANDIDATE:TABLE_END] = bytes(TABLE_END-CANDIDATE)
    if current:
        return current,(r,c,bytes(w))
    if handed:
        return neg(16),(r,c,bytes(w))
    if case.mutation in ("bad-config","generation-limit"):
        return neg(22),(r,c,bytes(w))
    if case.mutation == "occupied-old-record":
        return neg(16),(r,c,bytes(w))
    w[CANDIDATE:STAGING] = pending(c,w)
    if case.mutation == "active-table-tail":
        return neg(22),(r,c,bytes(w))
    w[TABLE:TABLE_END] = table_bytes(c,w)
    return 0,(r,c,bytes(w))


def abort_step(roots, arena, *, handed=False):
    if handed:
        return neg(16),roots
    r,c0,w0 = roots
    require(word(w0,96) == 1 and c0[4096:8192] == arena.after, "live abort preconditions")
    c,w = bytearray(c0),bytearray(w0)
    c[4096:8192] = arena.before
    w[:256] = bytes(256)
    refuse_ready(w)
    w[CANDIDATE:TABLE_END] = bytes(TABLE_END-CANDIDATE)
    report(w,8,abort=0)
    return 0,(r,bytes(c),bytes(w))


def handoff_step(roots, arena):
    r,c,w0 = roots
    require(c[4096:8192] == arena.after and word(w0,96) == 1,
            "actual table result and authoritative lease precede handoff")
    w = bytearray(w0)
    put(w,96,2)
    return 0,(r,c,bytes(w))


def sequence(case):
    roots,arena = fixture(case)
    steps = []
    def add(action, exported, result, after, current=None, lengths=None):
        nonlocal roots
        steps.append(dict(action=action,export=exported,current=current,
                          lengths=list(lengths or ROOT_BYTES),before=roots,
                          result=result,after=after))
        roots = after
    result,after = owned_step(case,roots,arena)
    caller_status = result
    add("owned",OWNED,result,after,lengths=case.lengths)
    result,after = tables_step(case,roots,caller_status)
    table_status = result
    add("tables",TABLES,result,after,current=caller_status)
    if caller_status == 0:
        if table_status != 0 or case.cleanup == "abort":
            result,after = abort_step(roots,arena)
            add("abort",ABORT,result,after)
        else:
            result,after = handoff_step(roots,arena)
            add("handoff",HANDOFF,result,after)
            if case.post == "abort":
                result,after = abort_step(roots,arena,handed=True)
                add("abort-after-handoff",ABORT,result,after)
            elif case.post == "tables":
                result,after = tables_step(case,roots,caller_status,handed=True)
                add("tables-after-handoff",TABLES,result,after,current=caller_status)
    return steps


def describe(case):
    stages = sequence(case)
    return dict(name=case.name,geometry=case.geometry,mutation=case.mutation,
                cleanup=case.cleanup,fault=case.fault,lengths=list(case.lengths),post=case.post,
                original_subject=case.fault is None,
                steps=[dict(action=s["action"],export=s["export"],current=s["current"],
                            lengths=s["lengths"],expected_status=s["result"],
                            before_sha256=[sha(b) for b in s["before"]],
                            after_sha256=[sha(b) for b in s["after"]]) for s in stages])


def summary():
    descriptions = [describe(case) for case in cases()]
    all_steps = [s for case in descriptions for s in case["steps"]]
    return dict(cases=len(descriptions),original_cases=sum(c["original_subject"] for c in descriptions),
                source_fault_cases=sum(not c["original_subject"] for c in descriptions),
                top_level_native_calls=len(all_steps),
                returned_zero=sum(s["expected_status"] == 0 for s in all_steps),
                returned_refusal=sum(s["expected_status"] != 0 for s in all_steps),
                complete_root_bytes=sum(ROOT_BYTES),
                source_interpreter_used=False,expected_bytes_learned_from_native=False)
