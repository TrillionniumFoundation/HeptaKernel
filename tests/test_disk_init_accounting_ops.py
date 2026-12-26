#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the fifth provider, linked calls, wait4 and child usage."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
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
import test_disk_init_itimer as timers
import test_disk_init_process_ops as process
import build_disk_init_accounting_ops as builder
import userviews_contract as contract
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
from test_disk_init_credential_guest import check
from build_disk_init_accounting_ops import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
WAIT4, USAGE, KCMP = 61, 98, 312
CHILDREN = 0xffffffff
DIRECT = {*timers.DIRECT, WAIT4, USAGE}
OPTIONS = timers.OPTIONS
LOCAL = {WAIT4, USAGE, KCMP}
TASKS = process.TASKS
ACCOUNTING = {"accounting_route": ([1, 1], 5, 0, 2),
              "accounting_dispatch": ([7, 7, 1], 1, 14, 1)}
LOOKUP = {"file_fd": metadata.INNER["file_fd"]}


def source_checks():
    *prior, original = builder.parent.compose()
    *current, left, right = builder.compose()
    require(prior == current, "changed usercopy, file or metadata provider")
    before = split.definitions(original)
    tasks, accounting = split.definitions(left), split.definitions(right)
    keep = before.keys() - {b"process_dispatch", b"process_route"}
    require(all((tasks | accounting)[name] == before[name] for name in keep),
            "changed retained definitions")
    shared = tasks.keys() & accounting.keys()
    require(all(tasks[name] == accounting[name] for name in shared) and
            shared == {b"uc_frame_read_frame", b"sched_read32", b"dir_clear", b"process_file_inode"},
            "changed shared helpers")
    require(len(tasks) == 120 and len(accounting) == 11 and len(before) == 123, "provider counts")
    for bad in (original.replace(b"fn kcmp_apply(", b"fn lost("),
                original.replace(b"fn itimer_apply(", b"fn altered("),
                original.replace(b"import file_fd(", b"import miss("), original + b"\n"):
        require(bad != original, "missing source mutation")
        try:
            builder.partition(bad)
        except ValueError:
            continue
        raise ValueError("accepted changed process input")
    return dict(preserved=len(keep), process=len(tasks), accounting=len(accounting),
                shared=len(shared), rejected=4)


def abi_checks(output, directory=None, metadata_object=None, process_object=None,
               accounting_object=None, *, path_lookup=False):
    directory = directory or output / "native-objects"
    core = directory / "102-file-ops.o"
    extra = metadata_object or directory / "103-metadata-ops.o"
    processes = process_object or directory / "104-process-ops.o"
    accounting = accounting_object or directory / "105-accounting-ops.o"
    front = (directory / "075-usercopy-frame.o").read_bytes()
    executable = output / "guest.elf"
    linked = elf(executable.read_bytes())
    dispatch = metadata.DISPATCH | {"metadata_route": ([1, 1], 5, 0, 1),
                                    "seal_guard": ([7, 7, 7], 1, 10, 1)}
    specs = dict(imports=split.IMPORTS | dispatch, exports=split.EXPORTS)
    frame = contract.inspect_object(front, **specs)
    binding = contract.linked_binding(front, executable, **specs)
    inner = dict(metadata.INNER, file_fd=([7, 1], 1, 10, 3)) | TASKS
    process_imports = process.LOOKUP | ACCOUNTING
    lookups = process.LOOKUP if path_lookup else LOOKUP
    reports = {}
    for key, path, exports, imports in (
            ("files", core, split.BOUNDARY | metadata.INNER, split.OPEN),
            ("metadata", extra, dispatch, inner), ("process", processes, TASKS, process_imports),
            ("accounting", accounting, ACCOUNTING, lookups)):
        raw = path.read_bytes()
        reports[key] = metadata.ordinary(raw, linked, exports, imports)
        reports[key]["rejected"] = metadata.negative_checks(raw, linked, exports, imports)
    files = abi_records(core)
    attrs = abi_records(extra)
    tasks = abi_records(processes)
    usage = abi_records(accounting)
    direct = split.BOUNDARY.keys() | dispatch.keys()
    caller = {"records": [r for r in frame["records"] if r["name"] in direct]}
    users = contract.bind_ordinary_providers(caller, files + attrs)
    outer = contract.bind_ordinary_providers({"records": attrs}, files + tasks)
    task_calls = contract.bind_ordinary_providers({"records": tasks}, files + usage)
    usage_calls = contract.bind_ordinary_providers({"records": usage}, files)
    for calls, names in ((users, direct), (outer, inner.keys()), (task_calls, process_imports.keys()),
                         (usage_calls, lookups.keys())):
        require(len(calls) == len(names) and {x["name"] for x in calls} == names,
                "incomplete process provider binding")
    return dict(linked=binding, bindings=len(users), metadata_bindings=len(outer),
                process_bindings=len(task_calls), accounting_bindings=len(usage_calls),
                 relocations=len(frame["relocations"]), **reports)


def selector_checks(library, *, direct=DIRECT, options=OPTIONS, local=LOCAL, commands=()):
    report = process.selector_checks(library, direct=direct, options=options)
    selector = C.CDLL(str(library)).accounting_route
    selector.argtypes = [C.c_uint64, C.c_uint64]
    selector.restype = C.c_uint8
    for nr, command in itertools.product((*range(512), 0xffffffff), (*range(128), 0xffffffff)):
        expected = nr in local or (nr == 157 and command in commands)
        require(selector(nr, command) == int(expected), f"accounting route {nr} {command}")
    report["accounting_cases"] = 513 * 129
    return report


def verify(ns, nr, first, ptr, options=0, fourth=MASK, linux=None):
    args = (first, ptr, options, fourth)
    page = frames.PAGE
    expected = bytearray(page)
    low = first & CHILDREN
    if nr == WAIT4:
        permitted = 1 | 2 | 8 | 0xe0000000
        if options & CHILDREN & ~permitted:
            rc = -22
        else:
            rc = -3 if low == 0x80000000 else -10
    elif low in (0, 1):
        rc = -95
    elif low != CHILDREN:
        rc = -22
    elif BASE <= ptr < BASE + 4096:
        at = ptr - BASE
        count = min(144, 4096 - at)
        expected[at:at + count] = bytes(count)
        rc = 0 if count == 144 else -14
    else:
        rc = -14
    if linux:
        require(rc != -95 and fourth in (0, MASK), "unsupported Linux comparison")
        data = C.create_string_buffer(bytes(page), len(page))
        if BASE <= ptr <= BASE + 3952:
            address = C.addressof(data) + ptr - BASE
        else:
            require(ptr in (0, MASK), "invalid differential pointer")
            address = ptr
        result = linux.syscall(nr, *(C.c_ulong(n) for n in (first, address, options, fourth)))
        got = -C.get_errno() if result == -1 else result
        require(got == rc and data.raw == expected, f"Linux {nr} {args} rc {got} expected {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    frame[5] = fourth
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "accounting frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"accounting {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def wait_cases():
    for pid in (0, 1, 2, 0x7fffffff, 0x80000000, 0xfffffffe, CHILDREN):
        for flags in (*range(16), 0x1000000, 0x20000000, 0x40000000, 0x80000000, 0xe000000b):
            for ptr, fourth in ((0, 0), (BASE + 63, MASK), (MASK, MASK)):
                yield TAG | pid, ptr, TAG | flags, fourth


def host_checks(library):
    ns = create.sx.namespace(library)
    for args in wait_cases():
        verify(ns, WAIT4, *args)
    for offset in range(4097):
        verify(ns, USAGE, MASK, BASE + offset)
    for who, ptr in itertools.product((*range(32), 0x80000000, CHILDREN), (0, BASE, MASK)):
        verify(ns, USAGE, TAG | who, ptr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    for args in wait_cases():
        verify(ns, WAIT4, *args, linux=linux)
    for who, ptr in itertools.product((2, 3, 0x80000000, CHILDREN),
                                      (0, BASE, BASE + 3, BASE + 3952, MASK)):
        verify(ns, USAGE, TAG | who, ptr, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [(WAIT4 | TAG, (MASK, BASE, 0, MASK), -10),
             (WAIT4, (1, MASK, TAG | 8, MASK), -10),
             (WAIT4, (TAG | 0x80000000, MASK, 0, 0), -3),
             (WAIT4, (0x80000000, MASK, 4, MASK), -22),
             (WAIT4, (0, BASE, 0xe000000b, BASE + 80), -10),
             (WAIT4, (0xfffffffe, MASK, 1, MASK), -10),
             (WAIT4, (2, 0, MASK, 0), -22),
             (USAGE, (0, BASE), -95), (USAGE, (1, BASE), -95),
             (USAGE, (2, MASK), -22), (USAGE, (MASK, MASK), -14),
             (USAGE | TAG, (MASK, BASE + 359), 0),
             (USAGE, (CHILDREN, BASE + 3952), 0),
             (USAGE, (MASK, BASE + 4073), -14),
             (KCMP, (1, 1, 1, 0, 0), 0), (KCMP, (1, 2, 1, 0, 0), -3)]
    page[359:503] = page[3952:] = bytes(144)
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
    result["sources"] = source_checks()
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
    (output / "accounting_ops-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
