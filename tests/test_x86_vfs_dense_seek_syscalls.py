#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native dense DATA/HOLE seeking against full state and real Linux."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
import mmap
import os
from pathlib import Path
import random
import resource
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import Model, get, invoke, put, signed, words
from test_pmm_multi_arena import compile_hia, text_bytes
from test_x86_vfs_truncate_syscalls import graph_valid
import test_x86_vfs_scalar_syscalls as legacy
from vfs_dense_seek_syscall_support import SOURCE, ORIGINAL, binding, linux_basis, sha

U64, MAX, HIGH = (1 << 64) - 1, (1 << 63) - 1, 0xaabbccdd00000000
FILL = bytes([0xa5]) * 96
saved, normalized, load = legacy.saved, legacy.normalized, legacy.load


def layout(*, size=6, cursor=0, generation=101, fd=0, ofd=0, inode=0, mode=3, append=0):
    model = Model()
    alias, independent = (fd + 1) % 8, (fd + 2) % 8
    other = (ofd + 1) % 8
    model.fds[fd][1:] = [ofd, True]
    model.fds[alias][1:] = [ofd, False]
    model.fds[independent][1:] = [other, False]
    model.ofds[ofd] = [generation, inode, cursor, mode, append, 2]
    model.ofds[other] = [711, inode, 0, mode, append, 1]
    for index in range(2):
        model.inodes[index][2][:] = bytes((i * 43 + index + 7) % 256 for i in range(4096))
    model.inodes[inode][1] = size
    result = model.encode()
    assert graph_valid(result)
    return result


def oracle(q, r, before):
    """Integer/file-position specification independent of HIA branch structure."""
    if (len(q), len(r), len(before)) != (128, 96, 8992):
        return 1, r, before
    nr, fd, offset, origin = (get(q, at) for at in (0, 24, 32, 40))
    if nr != 8:
        return 1, r, before
    if not graph_valid(before):
        return 0, normalized(-5), before
    fd &= 0xffffffff
    origin &= 0xffffffff
    if fd >= 8 or get(before, 32 * fd + 8) == 0:
        return 0, normalized(-9), before
    if origin not in range(5):
        return 0, normalized(-22), before
    obj = get(before, 32 * fd + 8) - 1
    at = 384 + obj * 48
    epoch, inode, cursor = get(before, at, 3)
    size = get(before, 768 + (inode - 1) * 4112 + 8)
    if origin in (3, 4):
        if offset >= size:
            return 0, normalized(-6), before
        result = offset if origin == 3 else size
    else:
        result = (0, cursor, size)[origin] + signed(offset)
        if not 0 <= result <= MAX:
            return 0, normalized(-22), before
    after = bytearray(before)
    if result != cursor:
        if epoch == U64:
            return 0, normalized(-75), before
        put(after, at, epoch + 1)
        put(after, at + 16, result)
    return 0, normalized(result), bytes(after)


class Trace:
    def __init__(self, output):
        self.output = output
        self.file = gzip.open(output / 'complete-call-observations.jsonl.gz', 'wt', compresslevel=6)
        self.count = 0
        self.groups = {}

    def observe(self, label, q, r, before, actual, expected):
        self.count += 1
        self.groups[label] = self.groups.get(label, 0) + 1
        row = dict(index=self.count, group=label, request=q.hex(), reply_before=r.hex(),
                   state_before=before.hex(), status=actual[0], reply_after=actual[1].hex(),
                   state_after=actual[2].hex(), expected_status=expected[0],
                   expected_reply=expected[1].hex(), expected_state=expected[2].hex())
        self.file.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')
        if actual != expected:
            self.file.flush()
            (self.output / 'first-mismatch.json').write_text(json.dumps(row, sort_keys=True, indent=2) + '\n')
            raise AssertionError((label, actual[0], expected[0],
                                  signed(get(actual[1])) if len(actual[1]) >= 8 else None,
                                  signed(get(expected[1])) if len(expected[1]) >= 8 else None))

    def close(self):
        self.file.close()


def check(fn, trace, q, before, label, reply=FILL, expected=None):
    wanted = oracle(q, reply, before) if expected is None else expected
    actual = invoke(fn, q, reply, before)
    trace.observe(label, q, reply, before, actual, wanted)
    return actual


def dense_campaign(fn, trace):
    for size in (0, 1, 6, 4096):
        for cursor in sorted({0, size, 1 << 32}):
            for generation in (101, U64 - 1, U64):
                before = layout(size=size, cursor=cursor, generation=generation)
                for offset in sorted({-(1 << 63), -1, 0, 1, size - 1, size, size + 1, MAX}):
                    for origin in (3, 4):
                        for fd in (0, HIGH | 1, 2, 7, 8, U64):
                            check(fn, trace, saved(8, fd, offset, origin), before, 'dense-boundary')
    for fd in range(8):
        for inode in range(2):
            for mode in (1, 2, 3):
                for append in (0, 1024):
                    before = layout(fd=fd, ofd=(fd + 3) % 8, inode=inode, mode=mode, append=append)
                    for offset in (-1, 0, 2, 6):
                        for origin in (HIGH | 3, HIGH | 4):
                            check(fn, trace, saved(8, HIGH | fd, offset, origin), before, 'identity-and-access')
    before = layout()
    for fd in (0, 7, 8, U64, HIGH, HIGH | 8):
        for origin in (5, U64, HIGH | 5, HIGH | 0xffffffff):
            for offset in (-(1 << 63), -1, 0, MAX):
                check(fn, trace, saved(8, fd, offset, origin), before, 'error-precedence')
    # Wrong graph identity is an internal-owner refusal, not a Linux errno oracle.
    for at, value in ((0, U64), (8, 9), (16, 4), (24, 1), (256, 0), (264, 2),
                      (392, 3), (400, 1 << 63), (408, 0), (416, 1), (424, 0),
                      (440, 3), (776, 4097), (4888, 4097)):
        corrupt = bytearray(before)
        put(corrupt, at, value)
        assert not graph_valid(corrupt)
        for fd in (0, 8):
            for origin in (3, 4, 5):
                check(fn, trace, saved(8, fd, -1, origin), bytes(corrupt), 'graph-refusal')
    for which, sizes in ((0, (0, 1, 127, 129, 160)), (1, (0, 1, 95, 97, 128)),
                         (2, (0, 1, 384, 8991, 8993))):
        for size in sizes:
            values = [saved(8, 0, 1, 3), FILL, before]
            values[which] = (values[which] + bytes(size))[:size]
            check(fn, trace, values[0], values[2], 'view-shape', values[1])
    for nr in (0, 3, 17, 257, U64, HIGH | 8):
        check(fn, trace, saved(nr, 0, 1, 3), before, 'unsupported-number')


def legacy_campaign(fn, prior, trace):
    count = 0
    for q, r, s, expected, kind in legacy.directed():
        if len(q) >= 48 and get(q) == 8 and get(q, 40) & 0xffffffff in (3, 4):
            continue
        actual_prior = invoke(prior, q, r, s)
        assert actual_prior == expected, ('original scalar/model mismatch', kind)
        check(fn, trace, q, s, 'legacy-' + kind, r, actual_prior)
        count += 1
    for q, r, s, kind in legacy.malformed():
        expected = invoke(prior, q, r, s)
        check(fn, trace, q, s, 'legacy-' + kind, r, expected)
        count += 1
    return count


def persistent_campaign(fn, trace):
    state = layout(size=4096)
    rng = random.Random(0x5345454b44415441)
    sequence = [(0, 17, 3), (1, 0, 1), (2, 0, 1), (1, 1, 4),
                (0, 0, 1), (2, 0, 1), (1, 4096, 3), (0, 0, 1)]
    sequence += [(rng.choice((0, 1, 2, 7, 8)), rng.choice((-1, 0, 1, 17, 4095, 4096, 1 << 32)),
                  rng.choice((0, 1, 2, 3, 4, 5, HIGH | 3, HIGH | 4))) for _ in range(256)]
    for fd, offset, origin in sequence:
        _, _, state = check(fn, trace, saved(8, fd, offset, origin), state, 'persistent-shared-cursor')
    return len(sequence)


def raw_lseek(fd, offset, whence):
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    C.set_errno(0)
    answer = libc.syscall(C.c_long(8), C.c_ulonglong(fd & U64),
                          C.c_ulonglong(offset & U64), C.c_ulonglong(whence & U64))
    return -C.get_errno() if answer == -1 else answer


def linux_campaign(fn, trace, output, regular_root=None):
    history = []
    for backend in ('memfd', 'regular-file'):
        for size in (0, 1, 6, 4096):
            with tempfile.TemporaryDirectory(prefix='dense-seek-linux-', dir=regular_root or output) as directory:
                path = Path(directory) / 'dense'
                primary = (os.memfd_create('heptakernel-dense-seek', os.MFD_CLOEXEC) if backend == 'memfd'
                           else os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
                descriptors = []
                try:
                    state = layout(size=size)
                    data = state[784:784 + size]
                    assert os.write(primary, data) == size
                    os.fsync(primary)
                    assert raw_lseek(primary, 0, 0) == 0
                    descriptors = [primary]
                    descriptors.append(os.dup(primary))
                    descriptors.append(os.open(f'/proc/self/fd/{primary}', os.O_RDWR))
                    operations = [(0, 1 << 32, 0), (1, 0, 1), (2, 0, 1), (0, 0, 0)]
                    operations += [(fd, offset, origin)
                                   for fd in (0, 1, 2, 7)
                                   for offset in sorted({-1, 0, size - 1, size, size + 1})
                                   for origin in (3, 4, HIGH | 3, HIGH | 4, 5, HIGH | 5)]
                    for index, offset, origin in operations:
                        fd = (HIGH if len(history) % 2 else 0) | index
                        actual_fd = (fd & ~0xffffffff) | (descriptors[index] if index < 3 else 0xffffffff)
                        linux_result = raw_lseek(actual_fd, offset, origin)
                        q = saved(8, fd, offset, origin)
                        wanted = oracle(q, FILL, state)
                        assert signed(get(wanted[1])) == linux_result, (backend, size, index, offset, origin, linux_result)
                        _, reply, state = check(fn, trace, q, state, 'actual-linux-' + backend, expected=wanted)
                        cursors = []
                        for native_fd, real_fd in enumerate(descriptors):
                            obj = get(state, 32 * native_fd + 8) - 1
                            expected_cursor = get(state, 384 + 48 * obj + 16)
                            cursor = raw_lseek(real_fd, 0, 1)
                            assert cursor == expected_cursor
                            cursors.append(cursor)
                        history.append(dict(backend=backend, size=size, fd=fd, offset=offset,
                                            whence=origin, result=linux_result, native_result=signed(get(reply)),
                                            all_live_cursors=cursors))
                    assert os.pread(primary, size + 1, 0) == data
                finally:
                    for fd in descriptors or [primary]:
                        os.close(fd)
    (output / 'linux-history.json').write_text(json.dumps(history, sort_keys=True, indent=2) + '\n')
    return dict(calls=len(history), live_cursor_probes=len(history) * 3,
                kernel=os.uname().release, pinned_linux_kernel_executed=False,
                backends=['memfd', 'regular-file'], files_fully_written_and_fsynced=True,
                payloads_preserved=True, sparse_files_claimed=False)


def mutation_specs():
    regular, maxgen = layout(), layout(generation=U64)
    corrupt = bytearray(regular)
    put(corrupt, 256, 0)
    return {
        'reject-data-hole': (b'origin_four:u64 = const() {"value":4}', b'origin_four:u64 = const() {"value":2}', saved(8, 0, 2, 3), regular),
        'accept-eof': (b'dense_inside:bool = compare.lt(dense_offset,dense_size)', b'dense_inside:bool = compare.le(dense_offset,dense_size)', saved(8, 0, 6, 4), regular),
        'wrong-negative-errno': (b'no_region_error:u64 = const() {"value":18446744073709551610}', b'no_region_error:u64 = const() {"value":18446744073709551594}', saved(8, 0, -1, 3), regular),
        'hole-returns-offset': (b'select(dense_position_is_data,dense_position_offset,dense_position_size)', b'select(dense_position_is_data,dense_position_offset,dense_position_offset)', saved(8, 0, 2, 4), regular),
        'data-returns-eof': (b'select(dense_position_is_data,dense_position_offset,dense_position_size)', b'select(dense_position_is_data,dense_position_size,dense_position_size)', saved(8, 0, 2, 3), regular),
        'full-width-fd': (b'decode_fd:u64 = bit.and(decode_rawfd,decode_mask)', b'decode_fd:u64 = bit.or(decode_rawfd,decode_rawfd)', saved(8, HIGH | 1, 2, 3), regular),
        'full-width-origin': (b'decode_origin:u64 = bit.and(decode_raworigin,decode_mask)', b'decode_origin:u64 = bit.or(decode_raworigin,decode_raworigin)', saved(8, 0, 2, HIGH | 4), regular),
        'omit-cursor-publication': (b'publish_b:u32 = call(publish_s,publish_at,publish_position) {"function":"vo_put"}', b'publish_b:u32 = const() {"value":0}', saved(8, 1, 2, 3), regular),
        'omit-generation-publication': (b'publish_next:u64 = int.add.wrap(publish_gen,publish_one)', b'publish_next:u64 = bit.or(publish_gen,publish_gen)', saved(8, 1, 2, 3), regular),
        'wrap-generation': (b'generation_room:bool = compare.lt(generation_gen,generation_max)', b'generation_room:bool = const() {"value":true}', saved(8, 0, 2, 3), maxgen),
        'consume-generation-on-noop': (b'branch changed_same reply(changed_r,changed_position) generation(changed_r,changed_s,changed_base,changed_gen,changed_position)', b'jump generation(changed_r,changed_s,changed_base,changed_gen,changed_position)', saved(8, 0, 0, 3), maxgen),
        'skip-graph-validation': (b'branch validate_good decode(validate_q,validate_r,validate_s) malformed(validate_r)', b'jump decode(validate_q,validate_r,validate_s)', saved(8, 0, 2, 3), bytes(corrupt)),
        'truncate-full-result': (b'start__answer:u64 = select(start__admitted,start__selected,start__internal)', b'start__chosen:u64 = select(start__admitted,start__selected,start__internal)\n  start__mask:u64 = const() {"value":4294967295}\n  start__answer:u64 = bit.and(start__chosen,start__mask)', saved(8, 0, 1 << 32, 0), regular),
        'write-inode-tail': (b'block publish(publish_r:mutbuf,publish_s:mutbuf,publish_base:u64,publish_gen:u64,publish_position:u64)\n', b'block publish(publish_r:mutbuf,publish_s:mutbuf,publish_base:u64,publish_gen:u64,publish_position:u64)\n  tail_at:usize = const() {"value":8991}\n  tail_value:u8 = const() {"value":0}\n  _ = buffer.store(publish_s,tail_at,tail_value)\n', saved(8, 0, 2, 3), regular),
    }


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    page = mmap.PAGESIZE

    class Buffer:
        def __init__(self, data, readonly, first):
            self.size = len(data)
            pages = max(1, (self.size + page - 1) // page)
            self.extent = (pages + 2) * page
            self.memory = mmap.mmap(-1, self.extent)
            self.base = C.addressof(C.c_char.from_buffer(self.memory))
            self.pointer = self.base + page if first else self.base + (pages + 1) * page - self.size
            assert libc.mprotect(self.base, page, 0) == 0
            assert libc.mprotect(self.base + (pages + 1) * page, page, 0) == 0
            C.memmove(self.pointer, data, self.size)
            if readonly:
                assert libc.mprotect(self.base + page, pages * page, mmap.PROT_READ) == 0

        def read(self):
            return C.string_at(self.pointer, self.size)

        def close(self):
            assert libc.mprotect(self.base, self.extent, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.memory.close()

    cases = [(saved(8, fd, offset, origin), layout(cursor=cursor, generation=gen))
             for fd, offset, origin, cursor, gen in
             ((0, 2, 3, 0, 101), (1, 2, 4, 0, 101), (0, 0, 3, 0, U64),
              (0, 1, 4, 6, U64), (0, 6, 3, 0, U64), (0, -1, 4, 0, 101),
              (8, -1, 5, 0, 101), (0, -1, 5, 0, 101), (0, 1, 3, 0, U64),
              (HIGH | 1, 2, HIGH | 4, 0, 101))]
    calls = readonly = 0
    for first in (False, True):
        for q, before in cases:
            wanted = oracle(q, FILL, before)
            unchanged = wanted[2] == before
            buffers = [Buffer(q, True, first), Buffer(FILL, False, first), Buffer(before, unchanged, first)]
            try:
                status = fn(*(part for buffer in buffers for part in (buffer.pointer, buffer.size)))
                assert buffers[0].read() == q
                assert (status, buffers[1].read(), buffers[2].read()) == wanted
                calls += 1
                readonly += unchanged
            finally:
                for buffer in buffers:
                    buffer.close()
    inaccessible = mmap.mmap(-1, page)
    address = C.addressof(C.c_char.from_buffer(inaccessible))
    assert libc.mprotect(address, page, 0) == 0
    try:
        for qn, rn, sn in ((127, 96, 8992), (128, 95, 8992), (128, 96, 8991)):
            assert fn(address, qn, address, rn, address, sn) == 1
    finally:
        assert libc.mprotect(address, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        inaccessible.close()
    return dict(dense_start_end_calls=calls, dense_readonly_state_calls=readonly,
                inaccessible_shape_preflights=3, unchanged_legacy_guards=legacy.guards(fn))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--linux-source', type=Path,
                        default=ROOT / 'validation/native-vfs-dense-seek-20261208/pinned-linux-read_write.c')
    parser.add_argument('--linux-regular-root', type=Path)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker)), sort_keys=True))
        return
    if not args.compiler or not args.output:
        parser.error('--compiler and --output are required')
    output, compiler = args.output.resolve(), args.compiler.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-dense-seek-syscalls.v1', status='FAIL',
                  full_linux_acceptance='HOLD', native_guest_executions=0, controls={})
    trace = Trace(output)

    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

    try:
        report.update(source_binding=binding(), linux_basis=linux_basis(args.linux_source))
        core_lock = ROOT / 'compatibility/hia-toolchain-lock.json'
        assert sha(compiler.read_bytes()) == json.loads(core_lock.read_text())['compiler_sha256']
        paths = {SOURCE, ORIGINAL, core_lock, args.linux_source.resolve(), compiler,
                 ROOT / 'src/vfs_open_owner.hepta', ROOT / 'src/vfs_fd_flags_sidecar.hepta',
                 ROOT / 'compatibility/linux-source-lock.json'}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, '__file__', None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
        tools = {name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm', 'objcopy')}
        tools['python'] = Path(sys.executable).resolve()
        paths |= set(tools.values())
        frozen = {str(path): sha(path.read_bytes()) for path in sorted(paths)}
        report['inputs'] = frozen
        report['tools'] = {key: dict(path=str(path), sha256=sha(path.read_bytes())) for key, path in tools.items()}
        for path in paths:
            if path.is_relative_to(ROOT):
                target = output / 'inputs' / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())
        (output / 'pinned-linux-read_write.c').write_bytes(args.linux_source.read_bytes())
        save()

        def build(source, label):
            obj, library = output / (label + '.o'), output / (label + '.so')
            data = compile_hia(compiler, source)
            assert data == compile_hia(compiler, source)
            obj.write_bytes(data)
            subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(library), str(obj)], check=True)
            assert not subprocess.check_output(['nm', '-u', obj]).strip()
            text = text_bytes(obj)
            assert text == text_bytes(library)
            return load(library), dict(object_sha256=sha(data), object_bytes=len(data),
                                       text_sha256=sha(text), text_bytes=len(text),
                                       shared_sha256=sha(library.read_bytes()),
                                       empty_PATH_identical_compiles=2, shared_text_identical=True)

        source = SOURCE.read_bytes()
        native, report['native'] = build(source, 'dense-seek')
        original, report['original_native'] = build(ORIGINAL.read_bytes(), 'original-scalar')
        dense_campaign(native, trace)
        report['legacy_comparisons'] = legacy_campaign(native, original, trace)
        report['persistent_calls'] = persistent_campaign(native, trace)
        report['linux'] = linux_campaign(native, trace, output, args.linux_regular_root)
        report['campaign'] = dict(calls=trace.count, groups=trace.groups)
        save()
        worker = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                                 '--guard-worker', str(output / 'dense-seek.so')],
                                capture_output=True, text=True, timeout=90)
        (output / 'guard-worker.stdout').write_text(worker.stdout)
        (output / 'guard-worker.stderr').write_text(worker.stderr)
        report['guard_worker_exit'] = worker.returncode
        assert worker.returncode == 0, (worker.returncode, worker.stderr)
        report['guards'] = json.loads(worker.stdout)
        save()
        for label, (old, new, q, state) in mutation_specs().items():
            assert source.count(old) == 1, label
            changed = source.replace(old, new)
            (output / (label + '.hepta')).write_bytes(changed)
            mutant, record = build(changed, label)
            expected, actual = oracle(q, FILL, state), invoke(mutant, q, FILL, state)
            assert actual[0] == 0 and actual != expected, label
            assert record['text_sha256'] != report['native']['text_sha256'], label
            report['controls'][label] = dict(status='DETECTED', normally_returned=True,
                source_sha256=sha(changed), native=record, request=q.hex(), state_before=state.hex(),
                expected_reply=expected[1].hex(), actual_reply=actual[1].hex(),
                expected_state=expected[2].hex(), actual_state=actual[2].hex())
            save()
        assert frozen == {str(path): sha(path.read_bytes()) for path in sorted(paths)}
        assert binding() == report['source_binding']
        report.update(status='PASS', complete_inputs_reread=True, complete_state_and_reply_comparisons=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        trace.close()
        report['campaign'] = dict(calls=trace.count, groups=trace.groups)
        evidence = output / 'complete-call-observations.jsonl.gz'
        report['complete_call_observations'] = dict(path=evidence.name, sha256=sha(evidence.read_bytes()), bytes=evidence.stat().st_size)
        save()
    print(json.dumps(dict(status=report['status'], calls=trace.count,
                         legacy=report['legacy_comparisons'], linux=report['linux']['calls'],
                         controls=len(report['controls']), guards=report['guards'], report=str(output / 'report.json')), sort_keys=True))


if __name__ == '__main__':
    main()
