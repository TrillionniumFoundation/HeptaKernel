#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent atomic contracts, native transport and process observers."""
from __future__ import annotations
import ctypes as C
import mmap
import os
from pathlib import Path
import select
import signal
import struct

from hia_link_scalar_support import elf, sha
from hia_link_views_support import module as previous_module, bundle as previous_bundle
from hia_link_subviews_support import ExactGuardedView, constant
from test_hia_link_scalar import observe_generic
from hia_object_snapshot import sealed_objects, verify_originals

PROFILE = b"hepta.hia.program.atomics.v1"
EFFECTS = "read,write,trap,atomic"
MAX = (1 << 64) - 1
SEED = 0xD8123456ABCDEF01
DESIRED = 0x92345678FEDCBA02
WEIGHTS = (1, 3, 5, 7, 11, 13)


def module(name, parameters, result, body, *, imports="", effects=EFFECTS):
    return previous_module(name, parameters, result, body, imports=imports, effects=effects).replace(
        b"hepta.hia.program.link-views.v1", PROFILE)


def compare_source(name="atomic_compare"):
    return module(name, ["atomicbuf", "usize", "u64", "u64"], "u64",
                  "  old:u64 = atomic.cmpxchg64(a0,a1,a2,a3)\n  ret(old)\n")


def transport(kind):
    name = "atomic_" + kind
    parameters = ["atomicbuf", "usize", "u64", "u64"]
    operation = "  old:u64 = atomic.cmpxchg64(a0,a1,a2,a3)\n  ret(old)\n"
    imports = ""
    extra = b""
    if kind == "edge":
        operation = ("  jump next(a0,a1,a2,a3)\n"
                     "block next(v:atomicbuf,at:usize,expected:u64,desired:u64)\n"
                     "  old:u64 = atomic.cmpxchg64(v,at,expected,desired)\n  ret(old)\n")
    elif kind in ("internal", "import"):
        operation = '  old:u64 = call(a0,a1,a2,a3) {"function":"atomic_helper"}\n  ret(old)\n'
        if kind == "import":
            imports = "import atomic_helper(atomicbuf,usize,u64,u64) -> (u64) effects(" + EFFECTS + ")\n"
        else:
            extra = compare_source("atomic_helper").split(b"\n", 2)[2]
    elif kind == "tail":
        parameters.append("u64")
        operation = '''  zero:u64 = const() {"value":0}
  done_now:bool = compare.eq(a4,zero)
  branch done_now apply(a0,a1,a2,a3) again(a0,a1,a2,a3,a4)
block apply(v:atomicbuf,at:usize,expected:u64,desired:u64)
  old:u64 = atomic.cmpxchg64(v,at,expected,desired)
  ret(old)
block again(vagain:atomicbuf,atag:usize,exagain:u64,desagain:u64,left:u64)
  one:u64 = const() {"value":1}
  remaining:u64 = int.sub.wrap(left,one)
  answer:u64 = call(vagain,atag,exagain,desagain,remaining) {"function":"atomic_tail"}
  ret(answer)
'''
    elif kind == "alias":
        operation = '''  jump aliased(a0,a0,a1,a2,a3)
block aliased(first:atomicbuf,second:atomicbuf,at:usize,expected:u64,desired:u64)
  left:u64 = call(first,second,at,expected,desired) {"function":"alias_helper"}
  ret(left)
'''
        extra = b'''fn alias_helper(first:atomicbuf,second:atomicbuf,at:usize,expected:u64,desired:u64) -> (u64) effects(read,write,trap,atomic) entry(start)
block start(first:atomicbuf,second:atomicbuf,at:usize,expected:u64,desired:u64)
  before:u64 = atomic.cmpxchg64(first,at,expected,desired)
  after:u64 = atomic.cmpxchg64(second,at,expected,expected)
  answer:u64 = bit.xor(before,after)
  ret(answer)
end
'''
    return name, parameters, module(name, parameters, "u64", operation, imports=imports) + extra


def register_shapes(words=6):
    if words == 0:
        yield ()
    if words >= 1:
        for rest in register_shapes(words - 1):
            yield ("u64", *rest)
    if words >= 2:
        for rest in register_shapes(words - 2):
            yield ("atomicbuf", *rest)


def lane_source(parameters):
    body = constant("at", 8) + constant("expected", SEED, "u64") + constant("desired", DESIRED, "u64")
    body += constant("sum0", 0, "u64")
    for i, typ in enumerate(parameters):
        operand = f"a{i}"
        if typ == "atomicbuf":
            body += f"  old{i}:u64 = atomic.cmpxchg64(a{i},at,expected,desired)\n"
            operand = f"old{i}"
        body += constant(f"weight{i}", WEIGHTS[i], "u64")
        body += f"  term{i}:u64 = int.mul.wrap({operand},weight{i})\n"
        body += f"  sum{i+1}:u64 = int.add.wrap(sum{i},term{i})\n"
    body += f"  ret(sum{len(parameters)})\n"
    return module("atomic_lane", parameters, "u64", body)


def lane_caller(parameters):
    arguments = ",".join(f"a{i}" for i in range(len(parameters)))
    return module("atomic_lane_caller", parameters, "u64",
                  f'  result:u64 = call({arguments}) {{"function":"atomic_lane"}}\n  ret(result)\n',
                  imports=f"import atomic_lane({','.join(parameters)}) -> (u64) effects({EFFECTS})\n")


def refusals():
    base = compare_source()
    rows = {}
    for n, args in enumerate(("", "a0", "a0,a1", "a0,a1,a2", "a0,a1,a2,a3,a3")):
        rows[f"arity-{n}"] = base.replace(b"atomic.cmpxchg64(a0,a1,a2,a3)", f"atomic.cmpxchg64({args})".encode())
    for old, new in (("a0:atomicbuf", "a0:u64"), ("a1:usize", "a1:u64"),
                     ("a2:u64", "a2:usize"), ("a3:u64", "a3:u32"), ("old:u64", "old:u32")):
        rows["wrong-type-" + old.split(":")[0]] = base.replace(old.encode(), new.encode())
    for effect in EFFECTS.split(","):
        effects = ",".join(x for x in EFFECTS.split(",") if x != effect)
        rows["missing-" + effect] = base.replace(EFFECTS.encode(), effects.encode())
    for effect in ("atomic,atomic", "privilege", "relaxed", "acquire", "release", "seq_cst", "alloc"):
        rows["bad-effect-" + effect.replace(",", "-")] = base.replace(EFFECTS.encode(), (EFFECTS + "," + effect).encode())
    for profile in (b"hepta.hia.program.v8", b"hepta.hia.program.link-scalar.v1", b"hepta.hia.program.link-views.v1"):
        rows["old-header-" + profile.decode().split(".")[-2]] = base.replace(PROFILE, profile)
        rows["old-header-type-only-" + profile.decode().split(".")[-2]] = module(
            "atomic_unused", ["atomicbuf"], "u64", constant("value", 0, "u64") + "  ret(value)\n", effects="").replace(PROFILE, profile)
    for typ in ("readbuf", "mutbuf", "buffer", "chain"):
        rows["ordinary-" + typ] = module("mixed", ["atomicbuf", typ], "u64", constant("value", 0, "u64") + "  ret(value)\n", effects="")
        rows["hidden-ordinary-" + typ] = base + (f"fn hidden(a:{typ}) -> (u64) effects() entry(start)\nblock start(a:{typ})\n" + constant("value", 0, "u64") + "  ret(value)\nend\n").encode()
    bodies = {
        "load": '  at:usize = const() {"value":0}\n  byte:u8 = buffer.load(a0,at)\n',
        "store": '  at:usize = const() {"value":0}\n  byte:u8 = const() {"value":99}\n  _ = buffer.store(a0,at,byte)\n',
        "length": "  size:usize = buffer.len(a0)\n",
        "borrow-read": "  child:readbuf = borrow.read(a0)\n",
        "borrow-mut": "  child:mutbuf = borrow.mut(a0)\n",
        "loan-end": "  _ = loan.end(a0)\n",
        "cast-out": '  forged:u64 = int.cast(a0) {"mode":"wrap"}\n',
        "cast-in": '  zero:u64 = const() {"value":0}\n  forged:atomicbuf = int.cast(zero) {"mode":"wrap"}\n',
        "const-descriptor": '  forged:atomicbuf = const() {"value":0}\n',
        "select-descriptor": '  condition:bool = const() {"value":true}\n  forged:atomicbuf = select(condition,a0,a0)\n',
        "compare-descriptor": "  same:bool = compare.eq(a0,a0)\n",
        "raw-cas": '  zero:u64 = const() {"value":0}\n  value:u64 = x86.atomic.cmpxchg64(zero,zero,zero)\n',
    }
    for name, body in bodies.items():
        rows[name] = module("bad_atomic", ["atomicbuf"], "u64", body + constant("result", 0, "u64") + "  ret(result)\n")
    rows["return-view"] = module("escaped", ["atomicbuf"], "atomicbuf", "  ret(a0)\n")
    rows["hidden-return-view"] = base + b"fn hidden(a:atomicbuf) -> (atomicbuf) effects() entry(start)\nblock start(a:atomicbuf)\n  ret(a)\nend\n"
    rows["returned-import"] = module("escaped", ["atomicbuf"], "u64", '  child:atomicbuf = call(a0) {"function":"escape"}\n' + constant("value", 0, "u64") + "  ret(value)\n", imports="import escape(atomicbuf) -> (atomicbuf) effects()\n")
    rows["seven-register-words"] = module("too_wide", ["atomicbuf", "atomicbuf", "atomicbuf", "u64"], "u64", constant("value", 0, "u64") + "  ret(value)\n")
    rows["cas-extra-attribute"] = base.replace(b"atomic.cmpxchg64(a0,a1,a2,a3)\n", b'atomic.cmpxchg64(a0,a1,a2,a3) {"order":"relaxed"}\n')
    rows["cas-unit-result"] = base.replace(b"old:u64 =", b"_ =").replace(b"ret(old)", b"ret(a2)")
    return rows


def bundle(raws):
    old = previous_bundle(raws)
    assert old[:8] == b"HIALVS01"
    return b"HIALAS01" + old[8:]


def abi_records(raw):
    data = elf(raw)["sections"][".hia.abi"]["data"]
    assert data[:8] == b"HIALAV01"
    version, count, stride = struct.unpack_from("<3Q", data, 8)
    assert version == 1 and stride == 320 and len(data) == 32 + count * stride
    rows = []
    for i in range(count):
        at = 32 + i * stride
        kind, size, arity, result, effects = struct.unpack_from("<5Q", data, at)
        params = struct.unpack_from("<" + "Q" * arity, data, at + 40)
        rows.append(dict(kind=kind, name=data[at+168:at+168+size].decode(), parameters=list(params), result=result,
                         effects=effects, contract=struct.unpack_from("<Q", data, at+312)[0],
                         register_words=sum(2 if typ == 17 else 1 for typ in params)))
    return rows


def ffi(parameters):
    return [C.c_uint64 for typ in parameters for _ in range(2 if typ == "atomicbuf" else 1)]


def bind(path, name, parameters):
    library = C.CDLL(str(path.resolve()))
    function = getattr(library, name)
    function.argtypes = ffi(parameters)
    function.restype = C.c_uint64
    function._keep = library
    return function


def admitted_link(directory, gate, objects, hashes, exported, parameters):
    from hia_link_views_support import gate_call_guarded
    directory.mkdir(parents=True, exist_ok=False)
    with sealed_objects(objects, [hashes[path.resolve()] for path in objects]) as snapshot:
        raw = bundle(snapshot["payloads"])
        (directory / "bundle.bin").write_bytes(raw)
        code, answer, workspace, memory = gate_call_guarded(gate, raw)
        (directory / "gate-output.bin").write_bytes(answer)
        (directory / "gate-workspace.bin").write_bytes(workspace)
        records = [r for data in snapshot["payloads"] for r in abi_records(data)]
        relocs = sum(elf(data)["sections"][".rela.text"]["size"] // 24 for data in snapshot["payloads"])
        assert code == 0 and answer[:8] == b"HIALAO01", code
        assert struct.unpack_from("<3Q", answer, 8) == (len(objects), len(records), relocs)
        order = list(struct.unpack_from("<" + "Q" * len(objects), answer, 32))
        assert sorted(order) == list(range(len(objects))) and answer[32+8*len(objects):] == bytes(224-8*len(objects))
        assert all(r["contract"] == 2 and r["register_words"] <= 6 for r in records)
        verify_originals(objects, snapshot["payloads"])
        linked = observe_generic(directory, snapshot["paths"], exported, ffi(parameters), C.c_uint64, [], pass_fds=snapshot["descriptors"])
        assert [r["object_sha256"] for r in linked["bindings"]] == snapshot["sha256"]
        verify_originals(objects, snapshot["payloads"])
        receipt = dict(code=code, objects=len(objects), records=records, relocations=relocs, order=order,
                       bundle_sha256=sha(raw), reply_sha256=sha(answer), memory=memory, linked=linked,
                       immutable_link_inputs=True, seals=snapshot["seals"], admitted_sha256=snapshot["sha256"])
    return bind(directory / (exported + ".so"), exported, parameters), receipt


def reap_owned(children):
    for pid in tuple(children):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
        children.discard(pid)


def read_exact(fd, count, timeout=30):
    data = bytearray()
    while len(data) < count:
        assert select.select([fd], [], [], timeout)[0], "native child timed out"
        part = os.read(fd, count - len(data))
        assert part, "native child closed its report"
        data.extend(part)
    return bytes(data)


def isolated_call(function, arguments):
    read_fd, write_fd = os.pipe()
    children = set()
    try:
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            signal.alarm(10)
            try:
                value = function(*arguments)
                os.write(write_fd, struct.pack("<Q", value))
                os._exit(0)
            except BaseException:
                os._exit(120)
        children.add(pid)
        os.close(write_fd)
        write_fd = None
        _, status = os.waitpid(pid, 0)
        children.remove(pid)
        raw = os.read(read_fd, 64)
        if os.WIFSIGNALED(status):
            assert not raw
            return dict(signal=os.WTERMSIG(status), exit=None, value=None)
        code = os.WEXITSTATUS(status)
        assert code == 0 and len(raw) == 8, (status, raw)
        return dict(signal=None, exit=code, value=struct.unpack("<Q", raw)[0])
    finally:
        reap_owned(children)
        os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)


def compete(function, directory, *, count=20000, initial=0, expect_correct=True):
    """Each target increment and retry is native HIA; Python only logs tickets."""
    directory.mkdir(parents=True, exist_ok=False)
    cpus = sorted(os.sched_getaffinity(0))
    assert len(cpus) >= 2, "qualification requires two schedulable host CPUs"
    shared = ExactGuardedView(struct.pack("<4Q", 0xBADDCAFE, initial, 0x12345678, 0x87654321), side="end")
    logs = [mmap.mmap(-1, count * 8) for _ in range(2)]
    ready_r, ready_w = os.pipe()
    start_r, start_w = os.pipe()
    children = set()
    try:
        for index in range(2):
            pid = os.fork()
            if pid == 0:
                os.close(ready_r); os.close(start_w)
                signal.alarm(30)
                try:
                    os.sched_setaffinity(0, {cpus[index]})
                    os.write(ready_w, b"R")
                    assert os.read(start_r, 1) == b"G"
                    # Differently based descriptors name the same shared cell.
                    pointer, length, offset = ((shared.address, 16, 8) if index == 0 else (shared.address + 8, 8, 0))
                    for i in range(count):
                        ticket = function(pointer, length, offset)
                        struct.pack_into("<Q", logs[index], i * 8, ticket)
                    os._exit(0)
                except BaseException:
                    os._exit(120)
            children.add(pid)
        os.close(ready_w); ready_w = None
        os.close(start_r); start_r = None
        assert read_exact(ready_r, 2) == b"RR"
        os.write(start_w, b"GG")
        for pid in tuple(children):
            _, status = os.waitpid(pid, 0)
            children.remove(pid)
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
        tickets = [value for log in logs for (value,) in struct.iter_unpack("<Q", log)]
        expected = {(initial + i) & MAX for i in range(count * 2)}
        actual = struct.unpack_from("<Q", shared.observed(), shared.offset + 8)[0]
        okay = len(set(tickets)) == count * 2 and set(tickets) == expected and actual == ((initial + count * 2) & MAX)
        assert okay == expect_correct, (len(set(tickets)), count * 2, actual, initial)
        expected_payload = struct.pack("<4Q", 0xBADDCAFE, actual, 0x12345678, 0x87654321)
        memory = shared.check(expected_payload)
        for i, log in enumerate(logs):
            (directory / f"tickets-{i}.bin").write_bytes(log[:])
        return dict(processes=2, cpus=cpus[:2], calls_per_process=count, initial=initial, final=actual,
                    unique_tickets=len(set(tickets)), expected_tickets=count*2, correct=okay,
                    overlapping_descriptors=[[0,16,8],[8,8,0]], native_retry_loop=True,
                    ticket_sha256=[sha(log[:]) for log in logs], complete_memory=memory)
    finally:
        reap_owned(children)
        for fd in (ready_r, ready_w, start_r, start_w):
            if fd is not None: os.close(fd)
        for log in logs: log.close()
        shared.close()


def ordering(function, directory, iterations=1000):
    """Persistent processes run the SC store-buffering pattern using only CAS."""
    directory.mkdir(parents=True, exist_ok=False)
    cpus = sorted(os.sched_getaffinity(0))
    assert len(cpus) >= 2
    shared = ExactGuardedView(bytes(16), side="end")
    commands = [os.pipe() for _ in range(2)]
    answers = [os.pipe() for _ in range(2)]
    children, history = set(), []
    open_fds = {fd for pair in commands + answers for fd in pair}
    try:
        for index in range(2):
            pid = os.fork()
            if pid == 0:
                try:
                    os.sched_setaffinity(0, {cpus[index]})
                    keep = {commands[index][0], answers[index][1]}
                    for fd in open_fds - keep: os.close(fd)
                    signal.alarm(30)
                    for _ in range(iterations):
                        assert os.read(commands[index][0], 1) == b"G"
                        writer = shared.address + index * 8
                        reader = shared.address + (1 - index) * 8
                        result = function(writer, 8, reader, 8)
                        os.write(answers[index][1], struct.pack("<Q", result))
                    os._exit(0)
                except BaseException:
                    os._exit(120)
            children.add(pid)
        for index in range(2):
            for fd in (commands[index][0], answers[index][1]):
                os.close(fd); open_fds.remove(fd)
        for _ in range(iterations):
            # Children completed the prior iteration and block on the next
            # command before this quiescent initialization.
            C.memset(shared.address, 0, 16)
            for index in range(2): os.write(commands[index][1], b"G")
            pair = tuple(struct.unpack("<Q", read_exact(answers[i][0], 8))[0] for i in range(2))
            assert pair in ((0,1),(1,0),(1,1)), pair
            assert C.string_at(shared.address, 16) == struct.pack("<2Q", 1, 1)
            history.append(pair)
        for pid in tuple(children):
            _, status = os.waitpid(pid, 0); children.remove(pid)
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
        memory = shared.check(struct.pack("<2Q", 1, 1))
        raw = b"".join(struct.pack("<2Q", *pair) for pair in history)
        (directory / "observations.bin").write_bytes(raw)
        return dict(processes=2, cpus=cpus[:2], iterations=iterations,
                    histogram={str(pair):history.count(pair) for pair in ((0,0),(0,1),(1,0),(1,1))},
                    observations_sha256=sha(raw), forbidden_zero_zero=0, all_shared_accesses_native_CAS=True,
                    quiescent_initialization=True, complete_memory=memory, formal_proof=False)
    finally:
        reap_owned(children)
        for fd in open_fds: os.close(fd)
        shared.close()
