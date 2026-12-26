#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the fourth provider, its linked ABI and Linux family controls."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_file_ops_split as split
import test_disk_init_metadata_ops as metadata
import test_disk_init_process_vm as vectors
import build_disk_init_process_ops as builder
import userviews_contract as contract
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_process_ops import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
PRCTL, SET_SIGNAL, GET_SIGNAL, SET_REAPER, GET_REAPER = 157, 1, 2, 36, 37
SIGNAL, REAPER = 122408, 122416
DIRECT = vectors.DIRECT
OPTIONS = {*vectors.OPTIONS, SET_SIGNAL, GET_SIGNAL, SET_REAPER, GET_REAPER}
TASKS = {"process_route": ([1, 1], 5, 0, 2), "process_dispatch": ([7, 7, 1], 1, 14, 1)}
LOOKUP = {name: metadata.INNER[name] for name in ("file_fd", "hardlink_lookup")}


def source_checks():
    frame, files, original = builder.parent.compose()
    usercopy, base, left, right = builder.compose()
    require(frame == usercopy and files == base, "changed frame or file provider")
    before = split.definitions(original)
    attrs, tasks = split.definitions(left), split.definitions(right)
    keep = before.keys() - {b"memfd_dispatch", b"metadata_route"}
    require(all((attrs | tasks)[name] == before[name] for name in keep),
            "changed existing process or metadata helper")
    shared = attrs.keys() & tasks.keys()
    require(all(attrs[name] == tasks[name] for name in shared) and len(shared) == 3,
            "changed shared helpers")
    require(len(attrs) == 63 and len(tasks) == 64 and len(before) == 120, "provider counts")
    for bad in (original.replace(b"fn sched_call(", b"fn lost("),
                original.replace(b"fn chown_apply(", b"fn altered("),
                original.replace(b"import file_fd(", b"import miss("),
                original + b"\n"):
        require(bad != original, "missing source mutation")
        try:
            builder.partition(bad)
        except ValueError:
            continue
        raise ValueError("accepted changed metadata input")
    return dict(preserved=len(keep), metadata=len(attrs), process=len(tasks),
                shared=len(shared), rejected=4)


def abi_checks(output, directory=None, metadata_object=None, process_object=None):
    directory = directory or output / "native-objects"
    core = directory / "102-file-ops.o"
    extra = metadata_object or directory / "103-metadata-ops.o"
    processes = process_object or directory / "104-process-ops.o"
    front = (directory / "075-usercopy-frame.o").read_bytes()
    executable = output / "guest.elf"
    linked = elf(executable.read_bytes())
    dispatch = metadata.DISPATCH | {"metadata_route": ([1, 1], 5, 0, 1),
                                    "seal_guard": ([7, 7, 7], 1, 10, 1)}
    specs = dict(imports=split.IMPORTS | dispatch, exports=split.EXPORTS)
    frame = contract.inspect_object(front, **specs)
    binding = contract.linked_binding(front, executable, **specs)
    inner = dict(metadata.INNER, file_fd=([7, 1], 1, 10, 3)) | TASKS
    reports = {}
    for key, path, exports, imports in (
            ("files", core, split.BOUNDARY | metadata.INNER, split.OPEN),
            ("metadata", extra, dispatch, inner), ("process", processes, TASKS, LOOKUP)):
        raw = path.read_bytes()
        reports[key] = metadata.ordinary(raw, linked, exports, imports)
        reports[key]["rejected"] = metadata.negative_checks(raw, linked, exports, imports)
    files = abi_records(core)
    attrs = abi_records(extra)
    tasks = abi_records(processes)
    direct = split.BOUNDARY.keys() | dispatch.keys()
    caller = {"records": [r for r in frame["records"] if r["name"] in direct]}
    users = contract.bind_ordinary_providers(caller, files + attrs)
    outer = contract.bind_ordinary_providers({"records": attrs}, files + tasks)
    process = contract.bind_ordinary_providers({"records": tasks}, files)
    for calls, names in ((users, direct), (outer, inner.keys()), (process, LOOKUP.keys())):
        require(len(calls) == len(names) and {x["name"] for x in calls} == names,
                "incomplete process provider binding")
    return dict(linked=binding, bindings=len(users), metadata_bindings=len(outer),
                process_bindings=len(process), relocations=len(frame["relocations"]), **reports)


def selector_checks(library, *, direct=DIRECT, options=OPTIONS):
    report = route.selector_checks(library, extra=direct, prctl=options)
    selector = C.CDLL(str(library)).process_route
    selector.argtypes = [C.c_uint64, C.c_uint64]
    selector.restype = C.c_uint8
    for nr, command in itertools.product((*range(512), 0xffffffff), (*range(128), 0xffffffff)):
        expected = nr in direct or (nr == PRCTL and command in options)
        require(selector(nr, command) == int(expected), f"process route {nr} {command}")
    report["process_cases"] = 513 * 129
    return report


def verify(ns, option, arg, rc, *, observed=None):
    frame = frames.registers(TAG | PRCTL, (TAG | option, arg, MASK))
    frame[5] = frame[7] = frame[6] = MASK
    ctx = bytearray(ns.ctx)
    status, raw, user, actual = frames.invoke(ns.fn, frame, bytes(ctx))
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    page = bytearray(frames.PAGE)
    at = SIGNAL if option in (SET_SIGNAL, GET_SIGNAL) else REAPER
    if rc == 0 and option in (SET_SIGNAL, SET_REAPER):
        struct.pack_into("<Q", ctx, at, arg if option == SET_SIGNAL else int(bool(arg)))
    elif rc == 0:
        value, = struct.unpack_from("<Q", ctx, at)
        require(observed is None or value == observed, "Linux family state")
        struct.pack_into("<I", page, arg - BASE, value)
    require(status == 0 and raw == struct.pack("<20Q", *frame) and user == page and actual == ctx,
            f"family option {option} argument {arg} expected {rc} got {struct.unpack_from('<q', raw, 112)[0]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    ns.ctx[SIGNAL - 8:SIGNAL] = b"previous"
    ns.ctx[REAPER + 8:REAPER + 16] = b"adjacent"
    for value in (*range(129), 1 << 32, (1 << 32) | 1, MASK):
        verify(ns, SET_SIGNAL, value, 0 if value <= 64 else -22)
        verify(ns, SET_REAPER, value, 0)
        verify(ns, GET_SIGNAL, BASE + 19, 0)
        verify(ns, GET_REAPER, BASE + 4092, 0)
    for ptr in (0, MASK, BASE - 1, BASE + (1 << 32), *range(BASE, BASE + 4097, 2)):
        for getter in (GET_SIGNAL, GET_REAPER):
            verify(ns, getter, ptr, 0 if BASE <= ptr <= BASE + 4092 else -14)
    for at, bad, setter, getter in ((REAPER, 2, SET_REAPER, GET_REAPER),
                                    (SIGNAL, 65, SET_SIGNAL, GET_SIGNAL)):
        struct.pack_into("<Q", ns.ctx, at, bad)
        verify(ns, setter, 0, -5)
        verify(ns, getter, BASE, -5)
        struct.pack_into("<Q", ns.ctx, at, 0)
    return dict(frames=ns.calls)


def linux_child(path):
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux family child")
        return
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(option, arg):
        args = TAG | option, arg, MASK, MASK, MASK, MASK
        value = linux.syscall(PRCTL, *map(C.c_ulong, args))
        return -C.get_errno() if value == -1 else value

    def query(option):
        data = C.create_string_buffer(b"pre" + b"\xa5" * 4 + b"post", 11)
        result = raw(option, C.addressof(data) + 3)
        require(result == 0 and data.raw[:3] == b"pre" and data.raw[-4:] == b"post",
                "Linux family output")
        verify(ns, option, BASE + 11, result, observed=struct.unpack_from("<I", data.raw, 3)[0])

    query(GET_SIGNAL)
    query(GET_REAPER)
    for value in (*range(65), 65, 66, 127, 1 << 32, (1 << 32) | 1, MASK, 0):
        verify(ns, SET_SIGNAL, value, raw(SET_SIGNAL, value))
        verify(ns, SET_REAPER, value, raw(SET_REAPER, value))
        query(GET_SIGNAL)
        query(GET_REAPER)
    for op, ptr in itertools.product((GET_SIGNAL, GET_REAPER), (0, MASK)):
        verify(ns, op, ptr, raw(op, ptr))
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [
        (PRCTL, (GET_SIGNAL, BASE + 3), 0), (PRCTL, (GET_REAPER, BASE + 7), 0),
        (PRCTL, (SET_SIGNAL | TAG, 64), 0), (PRCTL, (SET_REAPER, 1 << 32), 0),
        (PRCTL, (GET_SIGNAL, BASE + 11), 0), (PRCTL, (GET_REAPER, BASE + 15), 0),
        (PRCTL, (SET_SIGNAL, 65), -22), (PRCTL, (SET_SIGNAL, (1 << 32) | 1), -22),
        (PRCTL, (GET_SIGNAL, BASE + 4092), 0), (PRCTL, (GET_REAPER, BASE + 4093), -14),
        (PRCTL, (GET_SIGNAL, 0), -14), (PRCTL, (SET_REAPER, 0), 0),
        (PRCTL, (GET_REAPER, BASE + 19), 0), (PRCTL, (SET_SIGNAL, 17), 0),
        (PRCTL, (GET_SIGNAL, BASE + 23), 0), (PRCTL, (SET_SIGNAL, 0), 0),
        (PRCTL, (GET_SIGNAL, BASE + 27), 0),
        (247, (0, 0, 0, 4, 0), -10), (92, (0, 0, 0), -14),
        (311, (1, 0, 0, 0, 0, 0), 0), (PRCTL, (39, 0, 0, 0, 0), 0),
    ]
    struct.pack_into("<7I", page, 3, 0, 0, 64, 1, 0, 17, 0)
    struct.pack_into("<I", page, 4092, 64)
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["source"] = source_checks()
    result["abi"] = abi_checks(output)
    result["host"] = host_checks(library)
    result["selector"] = selector_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=150)
    result["linux"] = json.loads(matches)
    if qemu:
        wrapper = qemu.resolve(strict=True)
        code, expected, count = workload()

        def execute(board):
            observed = guest.boot(output, board, wrapper, code)
            item = check(observed, expected, count)
            require(guest.observe(output, board, wrapper) == observed, "saved replay differs")
            return board, item

        with ThreadPoolExecutor(max_workers=2) as pool:
            result["boards"] = dict(pool.map(execute, ("pc", "q35")))
    (output / "process-ops-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))
