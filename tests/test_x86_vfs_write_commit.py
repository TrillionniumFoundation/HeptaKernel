#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native trusted-prefix commit versus an independent graph and Linux faults."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import itertools
import json
import mmap
import os
from pathlib import Path
import resource
import signal
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import vfs_write_commit_support as build
import test_x86_vfs_write_preflight as admission
from test_x86_vfs_write_user import Guarded, protect, observations, verify_loaded
from test_x86_vfs_io_syscalls import BASE, HIGH, PAGE, layout, saved, invoke as old_invoke
from test_x86_vfs_exec_io_syscalls import POSITION_MAX, USER_MAX, state_of, with_word
from test_guest_open_native import get, words
from vfs_linked_io_support import core_provider
from vfs_unified_dispatch_support import invoke, load_checked, signed

U64 = (1 << 64) - 1
SIZES = (136, 4096, 9024)
sha = build.sha


def request(fd=0, address=0x600ff8, count=16, copied=8, nr=HIGH | 1):
    return saved(nr, fd, address, count) + words(copied)


def expected(q, staged, state):
    """Independent byte-graph admission and prefix-only publication model."""
    def answer(value, after=state):
        return value & U64, q, staged, after
    if tuple(map(len, (q, staged, state))) != SIZES:
        return answer(-5)
    admitted = admission.expected(q, state)
    if admitted < 0:
        return answer(admitted)
    copied = get(q, 128)
    if copied > admitted:
        return answer(-5)
    if not admitted:
        return answer(0)
    fd = get(q, 24) & 0xffffffff
    ofd = get(state, 32 * fd + 8)
    ob = 384 + 48 * (ofd - 1)
    generation, inode, cursor, _, append, _ = get(state, ob, 6)
    ib = 768 + 4112 * (inode - 1)
    inode_generation, size = get(state, ib, 2)
    position = size if append else cursor
    after = bytearray(state)
    if position > size:
        after[ib + 16 + size:ib + 16 + position] = bytes(position - size)
    if not copied:
        if position > size:
            struct.pack_into("<2Q", after, ib, inode_generation + 1, position)
        return answer(-14, bytes(after))
    after[ib + 16 + position:ib + 16 + position + copied] = staged[:copied]
    struct.pack_into("<2Q", after, ib, inode_generation + 1, max(size, position + copied))
    struct.pack_into("<Q", after, ob, generation + 1)
    struct.pack_into("<Q", after, ob + 16, position + copied)
    return answer(copied, bytes(after))


def normalized(q):
    result = bytearray(q[:128])
    for at, value in ((0, 1), (32, BASE), (40, get(q, 128))):
        struct.pack_into("<Q", result, at, value)
    return bytes(result)


def cases():
    for group, old_q, state in admission.cases():
        result = admission.expected(old_q, state)
        q = with_word(old_q, 128, max(result, 0)) if len(old_q) == 136 else old_q
        yield "retained-admission-" + group, q, PAGE, state
    for address, count, copied, cursor, append in itertools.product(
            (0, BASE - 1, BASE + 17, 0x600ff8, 0x700ff8, USER_MAX - 16),
            (0, 1, 16, 4096), (0, 1, 7, 8, 16, 4096, U64), (0, 17, 4095, 4096), (0, 1024)):
        yield "numeric-source-and-trusted-prefix", request(address=address, count=count, copied=copied), PAGE, state_of(layout(cursor=cursor, append=append))
    good = state_of(layout(cursor=17))
    for copied, generation, at in itertools.product((0, 1, 8, 16, 17, U64 - 13), (0, U64 - 1, U64), (384, 768)):
        yield "prefix-generation-and-encoded-errno", request(copied=copied), PAGE, with_word(good, at, generation)
    for count, copied, address in itertools.product((0, 1, 16, 4096, 4097), (0, 1, 8, U64), (0x600ff8, U64)):
        yield "original-cursor-admission-before-prefix", request(count=count, copied=copied, address=address), PAGE, state_of(layout(cursor=POSITION_MAX - 4, append=1024))
    for size in (0, 1, 4095, 4097):
        yield "staged-shapes", request(), PAGE[:size].ljust(size, b"S"), good


def campaign(fn, prior, output):
    calls, owner_calls, groups = 0, 0, {}
    with gzip.open(output / "complete-directed.jsonl.gz", "wt", encoding="utf-8") as stream:
        for group, q, staged, state in cases():
            wanted = expected(q, staged, state)
            actual = invoke(fn, q, staged, state)
            assert actual == wanted, (group, q.hex(), observations(actual), observations(wanted))
            compared = False
            if tuple(map(len, (q, staged, state))) == SIZES:
                admitted = admission.expected(q, state); copied = get(q, 128)
                if admitted >= 0 and copied <= admitted and (copied or not admitted):
                    value, after_staged, after_state = old_invoke(prior, normalized(q), staged, state)
                    assert actual == (value & U64, q, after_staged, after_state)
                    owner_calls += 1; compared = True
            stream.write(json.dumps(dict(group=group, request=q.hex(), staged=staged.hex(), state=state.hex(),
                actual=observations(actual), expected=observations(wanted), original_owner_compared=compared), sort_keys=True) + "\n")
            calls += 1; groups[group] = groups.get(group, 0) + 1
    return dict(calls=calls, groups=groups, original_owner_comparisons=owner_calls,
                all_three_roots_and_six_canaries_checked=True, request_fully_restored=True,
                staged_bytes_and_pin_unchanged=True)


def guard_call(fn, q, pointer, state, *, start=False, readonly=False, state_readonly=None):
    state_readonly = readonly if state_readonly is None else state_readonly
    qb = Guarded(q, start=start, readonly=readonly)
    sb = Guarded(state, start=start, readonly=state_readonly)
    try:
        actual = int(fn(qb.pointer, 136, pointer, 4096, sb.pointer, 9024)), qb.read(), PAGE, sb.read()
        wanted = expected(q, PAGE, state)
        assert actual == wanted, (observations(actual), observations(wanted))
        return observations(actual)
    finally:
        qb.close(); sb.close()


def guards(library, eager_only=False):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    _, fn, _ = load_checked(library, build.EXPORT)
    page = mmap.PAGESIZE; assert page == 4096
    dead = mmap.mmap(-1, page); bad = C.addressof(C.c_char.from_buffer(dead))
    protect(bad, page, 0)
    if eager_only:
        print("ENTER-EAGER-STAGED-READ", flush=True)
        guard_call(fn, request(copied=0), bad, state_of(layout(cursor=0)), readonly=True)
        raise AssertionError("eager staging control unexpectedly returned")
    rows = []
    try:
        for lengths in ((0, 4096, 9024), (135, 4096, 9024), (137, 4096, 9024),
                        (136, 0, 9024), (136, 4095, 9024), (136, 4097, 9024),
                        (136, 4096, 8992), (136, 4096, 9023), (136, 4096, 9025)):
            assert int(fn(*(part for length in lengths for part in (bad, length)))) == (-5) & U64
            rows.append(dict(kind="inaccessible-shape", lengths=lengths, result=-5))
        good = state_of(layout(cursor=17))
        choices = [
            ("first-byte-fault-publishes-sparse-hole", request(copied=0), good),
            ("first-byte-fault-without-hole", request(copied=0), state_of(layout(cursor=0))),
            ("first-byte-fault-append-at-EOF", request(copied=0), state_of(layout(cursor=17, append=1024))),
            ("zero-original-request", request(count=0, copied=0), good),
            ("overstated-prefix", request(copied=17), good),
            ("encoded-errno-prefix", request(copied=U64 - 13), good),
            ("nonzero-prefix-for-zero-request", request(count=0, copied=1), good),
            ("bad-fd-before-copy-result", request(fd=8, copied=U64), good),
            ("read-only-fd", request(), state_of(layout(mode=1))),
            ("bad-numeric-address", request(address=U64, copied=0), good),
            ("count-bound", request(count=4097, copied=0), good),
            ("malformed-pin", request(copied=0), with_word(good, 8992, 0)),
            ("active-writer", request(copied=0), state_of(layout(), 1)),
            ("exhausted-generation", request(copied=0), with_word(good, 384, U64)),
            ("no-capacity", request(copied=0), state_of(layout(cursor=4096))),
            ("original-cursor-overflow", request(copied=1), state_of(layout(cursor=POSITION_MAX - 4, append=1024))),
        ]
        for start, (name, q, state) in itertools.product((False, True), choices):
            rows.append(dict(kind="inaccessible-staged", case=name, start=start,
                             observation=guard_call(fn, q, bad, state, start=start, readonly=True,
                                 state_readonly=expected(q, PAGE, state)[3] == state)))
        # An early original admission error must not read the copied-count suffix.
        for q, wanted in ((request(fd=8), -9), (request(nr=2), -38)):
            storage = mmap.mmap(-1, 2 * page); address = C.addressof(C.c_char.from_buffer(storage))
            pointer = address + page - 128
            C.memmove(pointer, q[:128], 128)
            protect(address, page, mmap.PROT_READ); protect(address + page, page, 0)
            try:
                assert int(fn(pointer, 136, bad, 4096, bad, 9024)) == wanted & U64
                assert C.string_at(pointer, 128) == q[:128]
                rows.append(dict(kind="inaccessible-prefix-count-and-state", result=wanted))
            finally:
                protect(address, 2 * page, mmap.PROT_READ | mmap.PROT_WRITE); storage.close()
    finally:
        protect(bad, page, mmap.PROT_READ | mmap.PROT_WRITE); dead.close()
    for copied, append, cursor in itertools.product((1, 8, 16), (0, 1024), (0, 17)):
        source = mmap.mmap(-1, 2 * page); address = C.addressof(C.c_char.from_buffer(source))
        pointer = address + page - copied
        C.memmove(pointer, PAGE, 4096); before = source[:]
        protect(address, page, mmap.PROT_READ); protect(address + page, page, 0)
        try:
            row = guard_call(fn, request(count=32, copied=copied), pointer,
                             state_of(layout(cursor=cursor, append=append)))
        finally:
            protect(address, 2 * page, mmap.PROT_READ | mmap.PROT_WRITE)
        assert source[:] == before; source.close()
        rows.append(dict(kind="only-copied-prefix-readable", copied=copied, original_count=32,
                         original_address=0x600ff8, append=append, cursor=cursor, observation=row))
    return dict(status="PASS", calls=len(rows), rows=rows,
                entire_request_preserved=True, no_staged_access_on_refusal_or_zero_prefix=True,
                only_claimed_prefix_read=True, native_fault_recovery=False)


def linux_faults(fn, output):
    """Real Linux shmem copy faults versus commit of an independently chosen prefix.

    Prefix counts follow the explicit page protections, not the Linux result.
    This qualifies publication after a trusted prefix; it is not a native copier.
    """
    libc = C.CDLL(None, use_errno=True); libc.syscall.restype = C.c_long
    libc.fstatfs.argtypes = [C.c_int, C.c_void_p]; libc.fstatfs.restype = C.c_int
    page = mmap.PAGESIZE
    memory = mmap.mmap(-1, 2 * page)
    address = C.addressof(C.c_char.from_buffer(memory))
    payload = bytes((41 * i + 29) & 255 for i in range(2 * page))
    memory[:] = payload
    protect(address, page, mmap.PROT_READ); protect(address + page, page, 0)
    rows = []
    def save_rows():
        (output / "linux-page-fault-observations.json").write_text(json.dumps(rows, sort_keys=True, indent=2) + "\n")
    try:
        for available, count, cursor, append, mode in itertools.product(
                (0, 1, 8, 32), (0, 1, 16, 32), (0, 17), (0, 1024), (1, 3)):
            pointer = address + page - available
            assert pointer + count <= USER_MAX
            copied = min(available, count)
            staged = bytearray(b"Z" * 4096)
            staged[:copied] = payload[page - available:page - available + copied]
            state = state_of(layout(cursor=cursor, append=append, mode=mode))
            q = request(address=pointer, count=count, copied=copied)
            native = invoke(fn, q, bytes(staged), state)
            assert native == expected(q, bytes(staged), state)
            memfd = os.memfd_create("heptakernel-shmem-prefix-commit", os.MFD_CLOEXEC)
            try:
                initial_file = state[784:790]
                assert os.write(memfd, initial_file) == len(initial_file)
                fd = os.open("/proc/self/fd/" + str(memfd),
                    (os.O_RDONLY if mode == 1 else os.O_RDWR) | (os.O_APPEND if append else 0))
                try:
                    fs = C.create_string_buffer(256)
                    assert libc.fstatfs(fd, fs) == 0
                    fs_magic = int(C.cast(fs, C.POINTER(C.c_long))[0])
                    assert fs_magic == 0x01021994, hex(fs_magic)
                    os.lseek(fd, cursor, os.SEEK_SET); C.set_errno(0)
                    value = libc.syscall(C.c_ulonglong(HIGH | 1), C.c_ulonglong(HIGH | fd),
                                         C.c_void_p(pointer), C.c_ulonglong(count))
                    actual = -C.get_errno() if value == -1 else value
                    after = native[3]; final_size = get(after, 776)
                    stat = os.fstat(fd)
                    actual_file = os.pread(fd, stat.st_size, 0)
                    actual_cursor = os.lseek(fd, 0, os.SEEK_CUR)
                    row = dict(status="FAIL", available_prefix=available, requested=count, copied_assertion=copied,
                        cursor=cursor, append=append, mode=mode, request=q.hex(), native=observations(native),
                        linux_result=actual, linux_file=actual_file.hex(), linux_cursor=actual_cursor,
                        linux_size=stat.st_size, linux_inode=stat.st_ino, linux_device=stat.st_dev,
                        filesystem="memfd-shmem", filesystem_magic=hex(fs_magic), initial_file=initial_file.hex(),
                        staged_prefix=bytes(staged[:copied]).hex(), source_pointer=pointer,
                        source_payload_sha256=sha(payload), source_pages=["read-only", "PROT_NONE"],
                        native_file=after[784:784 + final_size].hex(), native_size=final_size,
                        native_cursor=get(after, 400), copy_assertion_derived_from_page_layout=True)
                    rows.append(row)
                    try:
                        assert signed(native[0]) == actual, row
                        assert actual_file == after[784:784 + final_size], row
                        assert actual_cursor == get(after, 400) and stat.st_size == final_size, row
                        if available == 0 and count and mode == 3 and not append and cursor > len(initial_file):
                            assert actual == -14 and actual_cursor == cursor and final_size == cursor
                            assert actual_file == initial_file + bytes(cursor - len(initial_file))
                            assert after[384:432] == state[384:432]
                            assert get(after, 768) == get(state, 768) + 1
                            row["sparse_zero_fault_size_publication"] = True
                        row["status"] = "PASS"
                    except BaseException:
                        save_rows(); raise
                finally:
                    os.close(fd)
            finally:
                os.close(memfd)
    finally:
        protect(address, 2 * page, mmap.PROT_READ | mmap.PROT_WRITE)
        assert memory[:] == payload; memory.close()
    save_rows()
    partial = sum(0 < row["linux_result"] < row["requested"] for row in rows)
    first_fault = sum(row["linux_result"] == -14 for row in rows)
    sparse_fault = sum(row.get("sparse_zero_fault_size_publication", False) for row in rows)
    assert partial and first_fault and sparse_fault
    return dict(calls=len(rows), partial_writes=partial, first_byte_EFAULT=first_fault,
                sparse_zero_fault_size_publications=sparse_fault, filesystem="memfd-shmem",
                host_kernel=os.uname().release, host_uname=dict(zip(
                    ("sysname", "nodename", "release", "version", "machine"), os.uname())),
                complete_file_cursor_size_and_source_checked=True,
                native_copy_provenance_or_fault_recovery=False)


def control_specs():
    good = state_of(layout(cursor=17)); q = request()
    return [
        ("ignore-original-admission", b'admitted:u64 = call(admit_view,admit_s) {"function":"vfs_write_preflight"}',
         b'ignored_admission:u64 = call(admit_view,admit_s) {"function":"vfs_write_preflight"}\n  admitted:u64 = const() {"value":16}',
         request(copied=1), state_of(layout(cursor=POSITION_MAX - 4, append=1024))),
        ("ignore-original-numeric-address", b'admitted:u64 = call(admit_view,admit_s) {"function":"vfs_write_preflight"}',
         b'ignored_admission:u64 = call(admit_view,admit_s) {"function":"vfs_write_preflight"}\n  admitted:u64 = const() {"value":16}',
         request(address=U64, copied=1), good),
        ("skip-copied-bound", b"prefix_bounded:bool = compare.le(copied,prefix_admitted)",
         b'prefix_bounded:bool = const() {"value":true}', request(copied=17), good),
        ("zero-prefix-success", b'fault_result:u64 = const() {"value":18446744073709551602}',
         b'fault_result:u64 = const() {"value":0}', request(copied=0), good),
        ("narrow-EFAULT", b'fault_result:u64 = const() {"value":18446744073709551602}',
         b'fault_result:u64 = const() {"value":4294967282}', request(copied=0), good),
        ("omit-first-fault-sparse-hole", b'no_prefix_hole:u32 = call(no_prefix_view,no_prefix_s) {"function":"wc_fault_hole"}',
         b'no_prefix_hole:u32 = const() {"value":0}', request(copied=0), good),
        ("original-count-publication", b'normal_count_done:u32 = call(normal_q,normal_count_at,normal_copied) {"function":"lc_put"}',
         b'normal_count_done:u32 = call(normal_q,normal_count_at,normal_count) {"function":"lc_put"}', q, good),
        ("retain-original-address-for-staging", b'normal_address_done:u32 = call(normal_q,normal_address_at,normal_base) {"function":"lc_put"}',
         b'normal_address_done:u32 = call(normal_q,normal_address_at,normal_address) {"function":"lc_put"}', q, good),
        ("omit-number-restore", b'restore_nr_done:u32 = call(normal_q,normal_zero,normal_number) {"function":"lc_put"}',
         b'restore_nr_done:u32 = const() {"value":0}', q, good),
        ("omit-address-restore", b'restore_address_done:u32 = call(normal_q,normal_address_at,normal_address) {"function":"lc_put"}',
         b'restore_address_done:u32 = const() {"value":0}', q, good),
        ("omit-count-restore", b'restore_count_done:u32 = call(normal_q,normal_count_at,normal_count) {"function":"lc_put"}',
         b'restore_count_done:u32 = const() {"value":0}', q, good),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "views-compiler-dir", "core-compiler", "output", "guard-worker"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--eager-only", action="store_true")
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(args.guard_worker, args.eager_only), sort_keys=True)); return
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-vfs-write-commit-host.v1", status="FAIL",
        full_linux_acceptance="HOLD", native_guest_executions=0, fault_recovery=False,
        staged_prefix_provenance_is_trusted=True, command=sys.argv)
    loaded = []
    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    def candidate(name, source=None):
        receipt = build.build_bundle(args.compiler_dir / "compiler-rebuilt-2",
            args.views_compiler_dir / "compiler-rebuilt-2", args.core_compiler, output / name,
            commit_source=source)
        library, function, observation = load_checked(receipt["linked"]["path"], build.EXPORT)
        loaded.append((library, function, observation["path"], build.EXPORT))
        return function, receipt, observation
    try:
        save()
        fn, report["build"], report["loaded"] = candidate("production")
        paths = {ROOT / name for name in report["build"]["inputs"]}
        paths.add(ROOT / "tools/vfs_write_commit.mk")
        report["inputs"] = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        original_lib, original, report["original_owner"] = core_provider(args.core_compiler.resolve(),
            output / "original-core-owner", "original-owner", build.owner.SOURCE.read_bytes())
        loaded.append((original_lib, original, report["original_owner"]["path"], "f0"))
        report["directed"] = campaign(fn, original, output); save()
        worker = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                                 "--guard-worker", report["loaded"]["path"]],
                                capture_output=True, text=True, timeout=45)
        (output / "guards.stdout").write_text(worker.stdout); (output / "guards.stderr").write_text(worker.stderr)
        assert worker.returncode == 0, (worker.returncode, worker.stderr)
        report["guards"] = json.loads(worker.stdout)
        source = build.SOURCE.read_bytes(); controls = []
        for name, before, after, q, state in control_specs():
            assert source.count(before) == 1, name
            control, receipt, _ = candidate("control-" + name, source.replace(before, after))
            actual, wanted = invoke(control, q, PAGE, state), expected(q, PAGE, state)
            assert actual != wanted, (name, observations(actual))
            controls.append(dict(name=name, status="DETECTED", normally_returned=True,
                                 actual=observations(actual), expected=observations(wanted),
                                 request=q.hex(), state=state.hex(), build_directory=str(output / ("control-" + name))))
            report["controls"] = controls; save()
        before = b"block prefix(prefix_q:mutbuf,prefix_u:mutbuf,prefix_s:mutbuf,prefix_admitted:u64)\n"
        after = before + b'  eager_at:usize = const() {"value":0}\n  eager_byte:u8 = buffer.load(prefix_u,eager_at)\n'
        assert source.count(before) == 1
        _, eager, observation = candidate("control-eager-staged-read", source.replace(before, after))
        worker = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                                 "--guard-worker", observation["path"], "--eager-only"],
                                capture_output=True, text=True, timeout=30)
        (output / "eager-control.stdout").write_text(worker.stdout); (output / "eager-control.stderr").write_text(worker.stderr)
        assert worker.stdout == "ENTER-EAGER-STAGED-READ\n" and worker.returncode == -signal.SIGSEGV
        report["eager_control"] = dict(status="DETECTED", returncode=worker.returncode,
            production_result=-14, native_fault_recovery=False, normally_returned=False)
        report["linux"] = linux_faults(fn, output); save()
        for _, function, path, exported in loaded:
            verify_loaded(function, path, exported)
        assert report["inputs"] == {name: sha((ROOT / name).read_bytes()) for name in report["inputs"]}
        report.update(status="PASS", normally_returning_controls=len(controls),
                      entire_loaded_text_unchanged=True, all_source_and_tool_inputs_bound=True)
        print(json.dumps({name: report[name] for name in ("status", "directed", "linux", "normally_returning_controls", "eager_control")}, sort_keys=True))
        print(json.dumps(dict(protected_memory_calls=report["guards"]["calls"])))
    except BaseException as error:
        report["error"] = repr(error); raise
    finally:
        save()


if __name__ == "__main__":
    main()
