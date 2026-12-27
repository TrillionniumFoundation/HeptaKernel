#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify directory provider ABI, graph preservation and namespace changes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_file_create as create
import test_disk_init_file_ops_split as split
import test_disk_init_metadata_ops as metadata
import test_disk_init_accounting_ops as accounting_checks
import test_disk_init_getdents as parent
import test_disk_init_event_ops as event_checks
import test_disk_init_event_poll as ep
import test_disk_init_msg_queue as queue
import test_disk_init_process_ops as process
import build_disk_init_directory_ops as builder
import userviews_contract as contract
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
from test_disk_init_credential_guest import check
from build_disk_init_directory_ops import build, require

BASE, MASK = create.BASE, create.MASK
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
TASKS, ACCOUNTING = process.TASKS, accounting_checks.ACCOUNTING
EVENTS, EVENT_IMPORTS = event_checks.EVENTS, event_checks.EVENT_IMPORTS
DIRECTORY = {"directory_route": ([1], 5, 0, 2),
             "directory_dispatch": ([7, 7, 1, 1], 1, 14, 1)}
DIRECTORY_IMPORTS = {"file_fd": ([7, 1], 1, 10, 1)}


def source_checks():
    old = builder.parent.compose()
    units = builder.compose()
    require(old[:3] + old[4:] == units[:3] + units[4:6], "changed unrelated provider")
    before = split.definitions(old[3])
    left, right = split.definitions(units[3]), split.definitions(units[6])
    shared = left.keys() & right.keys()
    require(shared == {name.encode() for name in builder.SHARED}
            and all(left[name] == right[name] for name in shared), "shared directory helpers")
    rename = {a.encode(): b.encode() for a, b in builder.RENAME.items()}
    actual = left | right
    require(len(actual) == len(before), "directory graph coverage")
    for name, body in before.items():
        for original, current in rename.items():
            body = body.replace(original, current)
        require(actual[rename.get(name, name)] == body, "changed process or directory helper")
    for bad in (old[3] + b"\n", old[3].replace(b"fn getdents_entry(", b"fn missing("),
                old[3].replace(b"import file_fd(", b"import absent(")):
        require(bad != old[3], "missing source mutation")
        try:
            builder.partition(bad)
        except ValueError:
            continue
        raise ValueError("accepted modified directory parent")
    return dict(preserved=len(before), process=len(left), directories=len(right),
                shared=len(shared), rejected=3)


def selector_checks(library):
    report = parent.selector_checks(library)
    route = C.CDLL(str(library)).directory_route
    route.argtypes = [C.c_uint64]
    route.restype = C.c_uint8
    for nr in (*range(512), MASK):
        require(route(nr) == int(nr in (parent.OLD, parent.MODERN)), f"directory route {nr}")
    report["directory_cases"] = 513
    return report


def abi_checks(output, directory=None, metadata_object=None, process_object=None,
               accounting_object=None, event_object=None, directory_object=None, *,
               shared_validation=False):
    directory = directory or output / "native-objects"
    core = directory / "102-file-ops.o"
    extra = metadata_object or directory / "103-metadata-ops.o"
    processes = process_object or directory / "104-process-ops.o"
    accounting = accounting_object or directory / "105-accounting-ops.o"
    event_obj = event_object or directory / "106-event-ops.o"
    dir_obj = directory_object or directory / "107-directory-ops.o"
    front = (directory / "075-usercopy-frame.o").read_bytes()
    executable = output / "guest.elf"
    linked = elf(executable.read_bytes())
    dispatch = metadata.DISPATCH | {"metadata_route": ([1, 1], 5, 0, 1),
                                    "seal_guard": ([7, 7, 7], 1, 10, 1)}
    specs = dict(imports=split.IMPORTS | dispatch, exports=split.EXPORTS)
    frame = contract.inspect_object(front, **specs)
    binding = contract.linked_binding(front, executable, **specs)
    inner = dict(metadata.INNER, file_fd=([7, 1], 1, 10, 3)) | TASKS | EVENTS
    process_imports = process.LOOKUP | ACCOUNTING | DIRECTORY
    lookups = process.LOOKUP
    directory_imports = DIRECTORY_IMPORTS
    if shared_validation:
        lookups = lookups | {"file_rename_ready": ([7], 5, 10, 2)}
        directory_imports = directory_imports | {"file_rename_ready": ([7], 5, 10, 1)}
    reports = {}
    for key, path, exports, imports in (
            ("files", core, split.BOUNDARY | metadata.INNER, split.OPEN),
            ("metadata", extra, dispatch, inner), ("process", processes, TASKS, process_imports),
            ("accounting", accounting, ACCOUNTING, lookups),
            ("events", event_obj, EVENTS, EVENT_IMPORTS),
            ("directories", dir_obj, DIRECTORY, directory_imports)):
        raw = path.read_bytes()
        reports[key] = metadata.ordinary(raw, linked, exports, imports)
        reports[key]["rejected"] = metadata.negative_checks(raw, linked, exports, imports)
    files = abi_records(core)
    attrs = abi_records(extra)
    tasks = abi_records(processes)
    usage = abi_records(accounting)
    events = abi_records(event_obj)
    directories = abi_records(dir_obj)
    direct = split.BOUNDARY.keys() | dispatch.keys()
    caller = {"records": [r for r in frame["records"] if r["name"] in direct]}
    users = contract.bind_ordinary_providers(caller, files + attrs)
    outer = contract.bind_ordinary_providers({"records": attrs}, files + tasks + events)
    task_calls = contract.bind_ordinary_providers({"records": tasks}, files + usage + directories)
    usage_calls = contract.bind_ordinary_providers({"records": usage}, files)
    event_calls = contract.bind_ordinary_providers({"records": events}, files)
    directory_calls = contract.bind_ordinary_providers({"records": directories}, files)
    for calls, names in ((users, direct), (outer, inner.keys()), (task_calls, process_imports.keys()),
                         (usage_calls, lookups.keys()), (event_calls, EVENT_IMPORTS.keys()),
                         (directory_calls, directory_imports.keys())):
        require(len(calls) == len(names) and {x["name"] for x in calls} == names,
                "incomplete directory provider binding")
    return dict(linked=binding, bindings=len(users), metadata_bindings=len(outer),
                process_bindings=len(task_calls), accounting_bindings=len(usage_calls),
                event_bindings=len(event_calls), directory_bindings=len(directory_calls),
                relocations=len(frame["relocations"]), **reports)


def exercise(ns, libc=None):
    for slot, nr, next_nr in itertools.product((0, 1), (78, 217), (78, 217)):
        first = parent.listing(slot, {})
        regular = first[2][3]
        if libc:
            Path(os.fsdecode(regular)).touch()
        target = parent.setup(ns, slot, {}, libc)
        try:
            parent.verify(ns, nr, 48, first, target=target)
            parent.verify(ns, next_nr, 128, first, target=target)
            for name in (b"first", b"new-name-with-a-longer-record"):
                rows = {name: (2, 0o755)}
                if libc:
                    os.mkdir(name)
                try:
                    parent.rename.put_rows(ns.ctx, rows)
                    parent.parent.seek(ns, 0, 0, 0, 0, target)
                    parent.verify(ns, next_nr, 256, parent.listing(slot, rows), target=target)
                finally:
                    if libc:
                        os.rmdir(name)
            parent.rename.put_rows(ns.ctx, {})
            parent.parent.seek(ns, 0, 0, 0, 0, target)
            parent.verify(ns, nr, 256, first, target=target)
        finally:
            if target:
                os.close(target[1])
                os.unlink(regular)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    previous = os.getcwd()
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        os.chdir(tmp)
        try:
            exercise(ns, libc)
        finally:
            os.chdir(previous)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    code.extend(["movw $46, 0x600039", "movw $120, 0x60003b", "movw $121, 0x60003d"])
    page[57:63] = b".\0x\0y\0"
    plain = parent.listing(0, {})
    changed = parent.listing(0, {b"y": (0, 0o755)})
    page[257:329] = b"".join(parent.encode(78, *item) for item in plain)
    page[337:433] = b"".join(parent.encode(217, *item) for item in changed)
    page[450:522] = b"".join(parent.encode(217, *item) for item in plain)
    calls = [
        (87, (BASE,), 0), (2, (BASE + 57, parent.DIRECTORY, 0), 0),
        (78, (0, BASE + 257, 72), 72), (83, (BASE + 59, 0o755), 0),
        (82, (BASE + 59, BASE + 61), 0), (8, (0, 0, 0), 0),
        (217, (0, BASE + 337, 256), 96), (84, (BASE + 61,), 0),
        (8, (0, 0, 0), 0), (217, (0, BASE + 450, 128), 72),
        (78, (0, BASE + 522, 48), 0), (3, (0,), 0),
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
    (output / "directory_ops-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

