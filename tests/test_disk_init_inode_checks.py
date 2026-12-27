#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify one shared validator across three syscall paths."""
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
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_msg_queue as queue
import test_disk_init_event_poll as ep
import test_disk_init_symlink as parent
import test_disk_init_directory_ops as providers
import test_disk_init_ustat as capacity
import test_disk_init_private_resources as private
import test_disk_init_proc_links as links
from test_disk_init_credential_guest import check
import build_disk_init_inode_checks as builder
from build_disk_init_inode_checks import build, require

BASE, TAG = create.BASE, create.TAG
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
selector_checks = parent.selector_checks


def abi_checks(output, *args, **kwargs):
    return providers.abi_checks(output, *args, shared_validation=True, **kwargs)


def source_checks():
    original = builder.parent.compose()
    current = builder.compose()
    require(all(original[i] == current[i] for i in (0, 1, 2, 3, 5)), "unrelated change")
    rejected = 0
    for index in (4, 6):
        before, after = original[index], current[index]
        header, definitions = builder.definitions(after)
        require(builder.ENTRY not in definitions and builder.SOURCE.read_bytes() in header,
                "missing validation import")
        for old, new in ((b"fn lc_state_valid(", b"fn missing("),
                         (b"bool.and(stable,modes)", b"bool.or(stable,modes)"),
                         (b'{"function":"lc_count_refs"}', b'{"function":"absent"}'),
                         (b'compare.eq(actual,link_mode)', b'compare.ne(actual,link_mode)')):
            changed = before.replace(old, new)
            require(changed != before, "validation mutation missing")
            try:
                builder.share(changed, original[1], accounting=index == 4)
            except ValueError:
                rejected += 1
                continue
            raise ValueError("accepted a different validator")
    return dict(rejected=rejected, consumers=2, shared_calls=3)


def exercise(ns, libc=None):
    for nr, mask in itertools.product((parent.SYMLINK, parent.SYMLINKAT), private.masks()):
        parent.setup(ns, (0, 1))
        linux = (libc, 0) if libc else None
        try:
            parent.verify(ns, nr, b"unresolved", b"first", libc=libc)
            private.verify(ns, private.UNSHARE, mask, linux=linux)
            links.verify(ns, links.READLINK, b"first", b"unresolved", libc=libc)
            parent.verify(ns, nr, b"first", b"second", slot=1, libc=libc)
            private.verify(ns, private.UNSHARE, mask | private.FILES, linux=linux)
            links.verify(ns, links.READLINKAT, b"second", b"first", libc=libc)
        finally:
            if libc:
                Path("second").unlink(missing_ok=True)
                Path("first").unlink(missing_ok=True)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for free in ((0,), (1,), (0, 1)):
        parent.setup(ns, free)
        capacity.verify(ns, blocks=len(free), dirs_free=8)
        parent.verify(ns, parent.SYMLINK, b"x", b"first", slot=free[0])
        capacity.verify(ns, blocks=len(free) - 1, dirs_free=8)
        for where in (create.GRAPH + 40, create.GRAPH + 8992, create.GRAPH + 9008,
                      create.modes.MODES, create.modes.MODES + 8):
            saved = ns.ctx[where:where + 8]
            struct.pack_into("<Q", ns.ctx, where, create.MASK)
            private.verify(ns, private.UNSHARE, private.FILES, corrupt=True)
            capacity.verify(ns, corrupt=True)
            parent.verify(ns, parent.SYMLINKAT, b"first", b"next", rc=-5)
            ns.ctx[where:where + 8] = saved
        capacity.verify(ns, blocks=len(free) - 1, dirs_free=8)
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
    page[411:443] = capacity.record(1, 9)
    page[501:533] = capacity.record(0, 8)
    page[551:555] = b"beta"
    page[601:633] = capacity.record(1, 9)
    calls = [
        (87, (BASE,), 0), (capacity.NUMBER, (1, BASE + 411), 0),
        (parent.SYMLINK, (BASE + 8, BASE), 0),
        (private.UNSHARE, (private.FILES,), 0),
        (capacity.NUMBER, (1, BASE + 501), 0),
        (links.READLINKAT, (parent.CWD, BASE, BASE + 551, 64), 4),
        (private.UNSHARE | TAG, (private.PRIVATE,), 0),
        (87, (BASE + 8,), 0), (capacity.NUMBER, (1, BASE + 601), 0),
        (parent.SYMLINKAT, (BASE, parent.CWD, BASE + 8), 0),
        (private.UNSHARE, (private.FILES,), 0),
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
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
    (output / "inode-checks-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

