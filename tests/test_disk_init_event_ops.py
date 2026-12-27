#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify event provider reachability, native bindings and readiness across calls."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
from pathlib import Path
import struct
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_file_ops_split as split
import test_disk_init_metadata_ops as metadata
import test_disk_init_accounting_ops as accounting_checks
import test_disk_init_event_select as parent
import test_disk_init_event_counter as event
import test_disk_init_event_poll as ep
import test_disk_init_event_pollfd as pfd
import test_disk_init_event_pwait as epwait
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_process_ops as process
import build_disk_init_event_ops as builder
import userviews_contract as contract
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
from test_disk_init_credential_guest import check
from build_disk_init_event_ops import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
selector_checks = parent.selector_checks
TASKS, ACCOUNTING = process.TASKS, accounting_checks.ACCOUNTING
EVENTS = {"event_route": ([1, 1], 5, 0, 2),
          "event_dispatch": ([7, 7, 1], 1, 14, 1),
          "event_guard": ([7, 7, 1], 1, 10, 1),
          "event_special": ([1], 5, 0, 1)}
EVENT_IMPORTS = {"before_xattr": ([7, 7, 1], 1, 14, 1), "file_fd": ([7, 1], 1, 10, 1)}


def source_checks():
    old = builder.parent.compose()
    units = builder.compose()
    require(old[:2] + old[3:] == units[:2] + units[3:5], "changed unrelated provider")
    before = split.definitions(old[2])
    left, right = split.definitions(units[2]), split.definitions(units[5])
    keep = before.keys() - {b"memfd_dispatch", b"metadata_route", b"signalfd_apply"}
    require(all((left | right)[name] == before[name] for name in keep), "modified event helper")
    shared = left.keys() & right.keys()
    require(shared == {name.encode() for name in builder.SHARED}
            and all(left[name] == right[name] for name in shared), "shared event helpers")
    require(right[b"signalfd_apply"] == before[b"signalfd_apply"].replace(
        b'"before_xattrat"', b'"before_xattr"'), "unexpected allocator change")
    require(left.keys() | right.keys() == before.keys() | {b"event_route", b"event_dispatch"},
            "event graph coverage")
    for bad in (old[2] + b"\n", old[2].replace(b"fn epoll_wait(", b"fn missing("),
                old[2].replace(b"import file_fd(", b"import absent(")):
        require(bad != old[2], "missing source mutation")
        try:
            builder.partition(bad)
        except ValueError:
            continue
        raise ValueError("accepted modified event parent")
    return dict(preserved=len(keep), metadata=len(left), events=len(right), shared=len(shared),
                rejected=3)


def abi_checks(output, directory=None, metadata_object=None, process_object=None,
               accounting_object=None, event_object=None):
    directory = directory or output / "native-objects"
    core = directory / "102-file-ops.o"
    extra = metadata_object or directory / "103-metadata-ops.o"
    processes = process_object or directory / "104-process-ops.o"
    accounting = accounting_object or directory / "105-accounting-ops.o"
    event_obj = event_object or directory / "106-event-ops.o"
    front = (directory / "075-usercopy-frame.o").read_bytes()
    executable = output / "guest.elf"
    linked = elf(executable.read_bytes())
    dispatch = metadata.DISPATCH | {"metadata_route": ([1, 1], 5, 0, 1),
                                    "seal_guard": ([7, 7, 7], 1, 10, 1)}
    specs = dict(imports=split.IMPORTS | dispatch, exports=split.EXPORTS)
    frame = contract.inspect_object(front, **specs)
    binding = contract.linked_binding(front, executable, **specs)
    inner = dict(metadata.INNER, file_fd=([7, 1], 1, 10, 3)) | TASKS | EVENTS
    process_imports = process.LOOKUP | ACCOUNTING
    lookups = process.LOOKUP
    reports = {}
    for key, path, exports, imports in (
            ("files", core, split.BOUNDARY | metadata.INNER, split.OPEN),
            ("metadata", extra, dispatch, inner), ("process", processes, TASKS, process_imports),
            ("accounting", accounting, ACCOUNTING, lookups),
            ("events", event_obj, EVENTS, EVENT_IMPORTS)):
        raw = path.read_bytes()
        reports[key] = metadata.ordinary(raw, linked, exports, imports)
        reports[key]["rejected"] = metadata.negative_checks(raw, linked, exports, imports)
    files = abi_records(core)
    attrs = abi_records(extra)
    tasks = abi_records(processes)
    usage = abi_records(accounting)
    events = abi_records(event_obj)
    direct = split.BOUNDARY.keys() | dispatch.keys()
    caller = {"records": [r for r in frame["records"] if r["name"] in direct]}
    users = contract.bind_ordinary_providers(caller, files + attrs)
    outer = contract.bind_ordinary_providers({"records": attrs}, files + tasks + events)
    task_calls = contract.bind_ordinary_providers({"records": tasks}, files + usage)
    usage_calls = contract.bind_ordinary_providers({"records": usage}, files)
    event_calls = contract.bind_ordinary_providers({"records": events}, files)
    for calls, names in ((users, direct), (outer, inner.keys()), (task_calls, process_imports.keys()),
                         (usage_calls, lookups.keys()), (event_calls, EVENT_IMPORTS.keys())):
        require(len(calls) == len(names) and {x["name"] for x in calls} == names,
                "incomplete event provider binding")
    return dict(linked=binding, bindings=len(users), metadata_bindings=len(outer),
                process_bindings=len(task_calls), accounting_bindings=len(usage_calls),
                event_bindings=len(event_calls), relocations=len(frame["relocations"]), **reports)


def exercise(ns, value, mask, *, libc=None):
    active = epwait.install(ns, int(value == 1), linux=libc)
    io = (libc, active[2]) if active else None
    try:
        if value > 1:
            event.io(ns, event.WRITE, value=value, linux=io)
        ep.ctl(ns, ep.MODIFY, mask, data=ep.COOKIE + mask, linux=active)
        pfd.poll(ns, pfd.POLL, pfd.entries(325), linux=active)
        parent.select(ns, parent.PSELECT, packed=BASE + 201, linux=active)
        epwait.wait(ns, epwait.PWAIT2, linux=active)
        ep.wait(ns, linux=active)
        if value:
            event.io(ns, event.READ, linux=io)
        ep.ctl(ns, ep.DELETE, linux=active)
        ep.wait(ns, linux=active)
        pfd.poll(ns, pfd.PPOLL, pfd.entries(325), linux=active)
    finally:
        if active:
            os.close(active[1])
            os.close(active[2])


def host_checks(path):
    ns = create.sx.namespace(path)
    for value, mask in itertools.product((0, 1, 7, 1 << 40, MASK - 1), range(32)):
        exercise(ns, value, mask)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for value, mask in itertools.product((0, 1, 7, MASK - 1), (0, ep.IN, ep.OUT, 5, 31)):
        exercise(ns, value, mask, libc=libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for at, value in ((101, 0), (109, 0), (131, 3), (141, 3), (151, 3), (191, 325 << 32),
                      (199, (325 << 32) | 1)):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)
    struct.pack_into("<Q", page, 141, 1)
    struct.pack_into("<Q", page, 151, 0)
    struct.pack_into("<H", page, 197, 5)
    struct.pack_into("<H", page, 205, 65)
    struct.pack_into("<IQ", page, 241, ep.IN, ep.COOKIE)
    struct.pack_into("<Q", page, 281, 7)
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (event.EVENT2, (0, event.NONBLOCK), 0), (ep.CREATE1, (0,), 1),
        (ep.CTL, (1, ep.ADD, 0, BASE + 53), 0), (ep.WAIT, (1, BASE + 241, 1, 0), 0),
        (1, (0, BASE + 27, 8), 8), (pfd.POLL, (BASE + 191, 2, 0), 2),
        (parent.PSELECT, (2, BASE + 131, BASE + 141, BASE + 151, BASE + 101, 0), 3),
        (epwait.PWAIT2, (1, BASE + 241, 1, BASE + 101, 0, 8), 1),
        (0, (0, BASE + 281, 8), 8), (ep.WAIT, (1, BASE + 301, 1, 0), 0),
        (ep.CTL, (1, ep.DELETE, 0, 0), 0), (436, (0, 1, 0), 0),
    ]
    return queue.program(code, page, calls)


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
    (output / "event_ops-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

