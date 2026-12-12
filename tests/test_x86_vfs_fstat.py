#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native fstat against independent object graphs and Linux ABI bytes."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import itertools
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

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native fstat verification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import bootstrap_hia_link_views as compiler_profile
from build_hia_vfs_linked_io import compile_twice
from hia_link_scalar_support import elf
from test_x86_vfs_scalar_syscalls import saved
from test_x86_vfs_truncate_syscalls import (
    fd_valid, graph_valid, pin_valid, active_writer, layout, state_of, with_word)
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_fstat_support import SOURCE, OWNER, EXEC, binding, sha

BASE, BYTES, MAX = 0x600000, 144, (1 << 63) - 1
MASK, HIGH = (1 << 64) - 1, 0xaabbccdd00000000
PAGE = bytes((37 * index + 9) % 256 for index in range(4096))


def word(data, at):
    return struct.unpack_from('<Q', data, at)[0]


def request(fd=0, address=BASE + 17, nr=5):
    return saved(nr, fd, address, 0)


def stat_bytes(inode, size):
    """Encode the x86-64 UAPI structure with explicit field widths."""
    result = bytearray(BYTES)
    struct.pack_into('<QQQIIIIQqqq', result, 0,
                     1, inode, 1, 0o100600, 0, 0, 0, 0, size, 4096, 8)
    return bytes(result)


def expected(saved_bytes, user, state):
    def refuse(code):
        return code, bytes(user), bytes(state)
    if (len(saved_bytes), len(user), len(state)) != (128, 4096, 9024):
        return refuse(-22)
    if word(saved_bytes, 0) & 0xffffffff != 5:
        return refuse(-38)
    descriptor = word(saved_bytes, 24) & 0xffffffff
    if descriptor >= 8:
        return refuse(-9)
    if not fd_valid(state, descriptor):
        return refuse(-5)
    obj = word(state, 32 * descriptor + 8)
    if not obj:
        return refuse(-9)
    if not graph_valid(state) or not pin_valid(state) or active_writer(state):
        return refuse(-5)
    address = word(saved_bytes, 32)
    if not BASE <= address <= BASE + len(user) - BYTES:
        return refuse(-14)
    inode = word(state, 384 + 48 * (obj - 1) + 8)
    size = word(state, 768 + 4112 * (inode - 1) + 8)
    offset = address - BASE
    return (0, bytes(user[:offset]) + stat_bytes(inode, size) + bytes(user[offset + BYTES:]),
            bytes(state))


def load(path, export='native_vfs_fstat'):
    path = Path(path).resolve()
    library = C.CDLL(str(path))
    function = getattr(library, export)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint64
    function.library = library
    parsed = elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][export]['value']
    assert C.string_at(base + section['address'], section['size']) == section['data']
    function.loaded_text = (base + section['address'], section['data'])
    return function


def invoke(function, saved_bytes, user, state):
    values = [bytes(value) for value in (saved_bytes, user, state)]
    memories = [C.create_string_buffer(bytes([0x91 + i]) * 32 + value +
                bytes([0xa1 + i]) * 32, len(value) + 64) for i, value in enumerate(values)]
    originals = [memory.raw for memory in memories]
    value = C.c_int64(function(*(item for memory, data in zip(memories, values)
                               for item in (C.addressof(memory) + 32, len(data))))).value
    for index, memory in enumerate(memories):
        assert memory.raw[:32] == originals[index][:32]
        assert memory.raw[-32:] == originals[index][-32:]
    assert memories[0].raw == originals[0], 'saved registers changed'
    assert memories[2].raw == originals[2], 'canonical graph or pin changed'
    return value, memories[1].raw[32:-32], memories[2].raw[32:-32]


def campaign(function, trace=None):
    groups, results = {}, {}
    def check(q, state, group, user=PAGE):
        wanted = expected(q, user, state)
        actual = invoke(function, q, user, state)
        assert actual == wanted, (group, len(q), len(state), actual[0], wanted[0])
        if actual[0]:
            assert actual[1] == user
        groups[group] = groups.get(group, 0) + 1
        results[str(actual[0])] = results.get(str(actual[0]), 0) + 1
        if trace:
            trace.write(json.dumps(dict(group=group, result=actual[0],
                before=[bytes(value).hex() for value in (q, user, state)],
                after=[actual[1].hex(), actual[2].hex()]), sort_keys=True) + '\n')
    for fd, ofd, inode, mode, append in itertools.product(
            range(8), (0, 3, 7), (0, 1), (1, 2, 3), (0, 1024)):
        alias = (fd + 3) % 8
        model = layout(fd=fd, ofd=ofd, inode=inode, mode=mode, alias=alias,
                       append=append, size=31 + inode, cursor=MAX)
        state = state_of(model)
        for target in (fd, alias):
            check(request(HIGH | target, BASE + 3952, HIGH | 5), state,
                  'descriptor-ofd-inode-alias-placement')
    # All resident sizes; the output span is independent of the file length.
    for size in range(4097):
        check(request(address=BASE + (size % 3953)), state_of(layout(size=size)),
              'every-resident-size')
    normal = state_of(layout())
    for fd, address, nr in itertools.product(
            (0, 7, 1, 8, MASK, HIGH, HIGH | 7, HIGH | 8),
            (0, BASE - 1, BASE, BASE + 1, BASE + 3952, BASE + 3953,
             BASE + 4095, BASE + 4096, 1 << 47, 1 << 63, MASK),
            (5, HIGH | 5, 0, 4, 6, (1 << 30) | 5, MASK)):
        check(request(fd, address, nr), normal, 'number-fd-address-precedence')
    for at, value, fd, address in itertools.product(
            (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424,
             432, 440, 448, 456, 464, 472, 776, 4888, 8992, 9000, 9008, 9016),
            (0, 9, MASK), (0, 8), (0, BASE + 17)):
        check(request(fd, address), with_word(normal, at, value),
              'malformed-state-refuses-before-publication')
    for active, mode, cursor in itertools.product((0, 1, 2), (1, 2, 3), (0, 3, MAX)):
        check(request(), state_of(layout(mode=mode, cursor=cursor), active),
              'complete-execution-pin-and-writer-invariant')
    for at, value in itertools.product((0, 384, 768, 4880, 9000), (0, 1, MASK)):
        state = with_word(normal, at, value)
        if at == 0:
            state = with_word(state, 256, value)
        check(request(), state, 'observation-does-not-consume-generations')
    rng = random.Random(0x4653544154)
    for _ in range(32):
        model = layout(alias=None)
        for _ in range(24):
            op = rng.choice((0, 0, 1, 2))
            if op == 0:
                model.operate(0, rng.choice((1, 2)), rng.choice((1, 2, 3)),
                              rng.choice((0, 1024)), rng.randrange(2))
            else:
                model.operate(op, rng.randrange(8))
        for inode in model.inodes:
            inode[1] = rng.randrange(4097)
        for desc in model.ofds:
            if desc[1] is not None:
                desc[2] = rng.getrandbits(63)
        for fd in range(9):
            check(request(HIGH | fd), state_of(model), 'independent-random-history')
    for root, lengths in ((0, (0, 1, 127, 129)), (1, (0, 1, 4095, 4097)),
                           (2, (0, 1, 8992, 9023, 9025))):
        for length in lengths:
            values = [request(), PAGE, normal]
            values[root] = values[root][:length].ljust(length, b'Q')
            check(values[0], values[2], 'exact-root-shapes', values[1])
    return dict(status='PASS', calls=sum(groups.values()), groups=groups, results=results,
                complete_request_user_and_state_compared=True,
                all_sizes_zero_through_4096_checked=True)


class LinuxStat(C.Structure):
    _fields_ = [('dev', C.c_uint64), ('ino', C.c_uint64), ('nlink', C.c_uint64),
                ('mode', C.c_uint32), ('uid', C.c_uint32), ('gid', C.c_uint32),
                ('pad', C.c_uint32), ('rdev', C.c_uint64), ('size', C.c_int64),
                ('blksize', C.c_int64), ('blocks', C.c_int64),
                ('atime', C.c_uint64), ('atime_nsec', C.c_uint64),
                ('mtime', C.c_uint64), ('mtime_nsec', C.c_uint64),
                ('ctime', C.c_uint64), ('ctime_nsec', C.c_uint64),
                ('unused', C.c_int64 * 3)]


def linux_campaign(function):
    """Observe actual raw fstat ABI and errno order, not invented Linux results."""
    assert C.sizeof(LinuxStat) == BYTES
    assert (LinuxStat.mode.offset, LinuxStat.size.offset, LinuxStat.atime.offset) == (24, 48, 72)
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    raw = raw_syscall()
    backing = os.memfd_create('heptakernel-fstat', os.MFD_CLOEXEC)
    alias = os.dup(backing)
    rows = []
    try:
        os.fchmod(backing, 0o600)
        for size, cursor, offset, high in itertools.product(
                (0, 1, 511, 512, 513, 4095, 4096), (0, 19, MAX),
                (0, 17, 3952), (0, HIGH)):
            os.pwrite(backing, PAGE, 0)
            os.ftruncate(backing, size)
            os.lseek(backing, cursor, os.SEEK_SET)
            buffer = C.create_string_buffer(PAGE, len(PAGE))
            result = raw(5 | high, alias | high, C.addressof(buffer) + offset)
            assert result == 0
            actual = LinuxStat.from_buffer_copy(buffer.raw[offset:offset + BYTES])
            reference = os.fstat(backing)
            assert (actual.dev, actual.ino, actual.mode, actual.nlink,
                    actual.uid, actual.gid, actual.rdev, actual.size,
                    actual.blksize, actual.blocks) == (
                    reference.st_dev, reference.st_ino, reference.st_mode, reference.st_nlink,
                    reference.st_uid, reference.st_gid, reference.st_rdev, reference.st_size,
                    reference.st_blksize, reference.st_blocks)
            for name in ('atime', 'mtime', 'ctime'):
                assert (getattr(actual, name) * 1000000000 + getattr(actual, name + '_nsec')
                        == getattr(reference, 'st_' + name + '_ns'))
            assert actual.pad == 0 and list(actual.unused) == [0, 0, 0]
            assert buffer.raw[:offset] == PAGE[:offset] and buffer.raw[offset + BYTES:] == PAGE[offset + BYTES:]
            native = invoke(function, request(7 | high, BASE + offset, 5 | high),
                            PAGE, state_of(layout(size=size, cursor=cursor)))
            assert native[0] == result
            returned = LinuxStat.from_buffer_copy(native[1][offset:offset + BYTES])
            assert (returned.size, returned.mode, returned.rdev, returned.blksize) == (
                    actual.size, actual.mode, actual.rdev, actual.blksize)
            # Anonymous memfd has no directory entry; the resident named files
            # have one. These are distinct filesystem policies, not equal data.
            assert actual.nlink == 0 and returned.nlink == 1
            assert os.lseek(backing, 0, os.SEEK_CUR) == os.lseek(alias, 0, os.SEEK_CUR) == cursor
            assert os.pread(backing, size, 0) == PAGE[:size]
            rows.append(dict(size=size, cursor=cursor, user_offset=offset, high32=high,
                             result=result, linux_stat_hex=buffer.raw[offset:offset + BYTES].hex(),
                             native_stat_hex=native[1][offset:offset + BYTES].hex()))
        for fd, address, result in ((MASK, 0, -9), (HIGH | 0xffffffff, 1 << 63, -9),
                                    (backing, 0, -14), (alias | HIGH, MASK, -14)):
            assert raw(5, fd, address) == result
            native_fd = fd if result == -9 else 0
            assert invoke(function, request(native_fd, address), PAGE, state_of(layout()))[0] == result
            rows.append(dict(fd=fd, invalid_address=address, result=result))
    finally:
        os.close(alias)
        os.close(backing)
    return dict(status='PASS', calls=len(rows), observations=rows,
                host_release=os.uname().release, actual_raw_syscall=5,
                complete_abi_checked_against_os_fstat=True,
                matching_fields=['size', 'mode', 'rdev', 'blksize'],
                resident_policy_fields=['dev', 'ino', 'nlink', 'uid', 'gid', 'blocks', 'timestamps'],
                fd_precedes_invalid_output_pointer=True,
                pinned_linux_booted=False, full_linux_fstat_qualified=False)


def guards(function):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    page = mmap.PAGESIZE
    class Buffer:
        def __init__(self, data, readonly=False, start=False):
            self.length = len(data)
            self.pages = max(1, (self.length + page - 1) // page)
            self.total = (self.pages + 2) * page
            self.mapping = mmap.mmap(-1, self.total)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            self.ptr = self.base + page if start else self.base + (self.pages + 1) * page - self.length
            assert libc.mprotect(self.base, page, 0) == 0
            assert libc.mprotect(self.base + (self.pages + 1) * page, page, 0) == 0
            C.memmove(self.ptr, data, self.length)
            if readonly:
                assert libc.mprotect(self.base + page, self.pages * page, mmap.PROT_READ) == 0
        def close(self):
            assert libc.mprotect(self.base, self.total, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()
    calls = 0
    for start, fd, offset in itertools.product((False, True), (0, 7, 1, 8), (0, 17, 3952, 3953)):
        q, state = request(HIGH | fd, BASE + offset, HIGH | 5), state_of(layout(cursor=MAX))
        buffers = [Buffer(q, True, start), Buffer(PAGE, False, start), Buffer(state, True, start)]
        try:
            value = C.c_int64(function(*(item for buffer in buffers
                                       for item in (buffer.ptr, buffer.length)))).value
            assert (value, C.string_at(buffers[1].ptr, 4096),
                    C.string_at(buffers[2].ptr, 9024)) == expected(q, PAGE, state)
            assert C.string_at(buffers[0].ptr, 128) == q
            calls += 1
        finally:
            for buffer in buffers:
                buffer.close()
    inaccessible = mmap.mmap(-1, page)
    address = C.addressof(C.c_char.from_buffer(inaccessible))
    assert libc.mprotect(address, page, 0) == 0
    try:
        for q, wanted in ((request(8), -9), (request(MASK), -9), (request(nr=4), -38)):
            saved_memory = Buffer(q, True)
            try:
                assert C.c_int64(function(saved_memory.ptr, 128, address, 4096, address, 9024)).value == wanted
                calls += 1
            finally:
                saved_memory.close()
        for sizes in ((127, 4096, 9024), (128, 4095, 9024), (128, 4096, 9023)):
            assert C.c_int64(function(address, sizes[0], address, sizes[1], address, sizes[2])).value == -22
            calls += 1
        q, state = Buffer(request(address=0), True), Buffer(state_of(layout()), True)
        try:
            assert C.c_int64(function(q.ptr, 128, address, 4096, state.ptr, 9024)).value == -14
            calls += 1
        finally:
            q.close()
            state.close()
    finally:
        assert libc.mprotect(address, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        inaccessible.close()
    return dict(status='PASS', calls=calls, readonly_saved_and_complete_state=True,
                exact_start_and_end_guards=True, inaccessible_early_refusals=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker)), sort_keys=True))
        return
    if not args.compiler_dir or not args.output:
        parser.error('--compiler-dir and --output are required')
    compiler_dir, output = args.compiler_dir.resolve(), args.output.resolve()
    receipt = compiler_profile.validate_compiler(compiler_dir)
    compiler = compiler_dir / 'compiler-rebuilt-2'
    output.mkdir(parents=True, exist_ok=False)
    paths = {SOURCE, OWNER, EXEC, Path(__file__).resolve(),
             ROOT / 'compatibility/hia-link-views-toolchain-lock.json'}
    paths.update(Path(module.__file__).resolve() for module in tuple(sys.modules.values())
                 if getattr(module, '__file__', None)
                 and Path(module.__file__).resolve().is_relative_to(ROOT))
    inputs = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
    for name, digest in inputs.items():
        target = output / 'inputs' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / name).read_bytes()
        assert sha(data) == digest
        target.write_bytes(data)
    programs = {'python': Path(sys.executable).resolve(), 'compiler': compiler,
                **{name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm')}}
    tools = {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in programs.items()}
    report = dict(schema='heptakernel.native-vfs-fstat.v1', status='FAIL',
                  full_linux_acceptance='HOLD', full_fstat_qualification=False,
                  guest_executions=0, compiler_qualification=receipt,
                  source_binding=binding(), source_inputs=inputs, execution_tools=tools,
                  linux_reference=dict(repository='gregkh/linux',
                      commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
                      paths=['fs/stat.c', 'arch/x86/include/uapi/asm/stat.h']))
    save = lambda: (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        save()
        native = compile_twice(compiler, output, 'fstat', SOURCE.read_bytes())
        object_path = Path(native['path'])
        assert not subprocess.check_output(['nm', '-u', str(object_path)]).strip()
        library = output / 'fstat.so'
        subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack',
                        '-o', str(library), str(object_path)], check=True)
        assert elf(object_path.read_bytes())['sections']['.text']['data'] == elf(library.read_bytes())['sections']['.text']['data']
        function = load(library)
        report['native'] = dict(native, shared_sha256=sha(library.read_bytes()),
                               linked_and_loaded_text_identical=True, no_undefined_symbols=True)
        with gzip.open(output / 'calls.jsonl.gz', 'wt', encoding='utf-8') as trace:
            report['campaign'] = campaign(function, trace)
        save()
        report['linux'] = linux_campaign(function)
        save()
        child = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                                '--guard-worker', str(library)], capture_output=True, text=True, timeout=30)
        (output / 'guard.stdout').write_text(child.stdout)
        (output / 'guard.stderr').write_text(child.stderr)
        assert child.returncode == 0, (child.returncode, child.stderr)
        report['guards'] = json.loads(child.stdout)
        address, text = function.loaded_text
        assert C.string_at(address, len(text)) == text
        assert inputs == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        assert tools == {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in programs.items()}
        report.update(status='PASS', all_sources_and_tools_reread=True)
    except BaseException as exc:
        report['error'] = repr(exc)
        raise
    finally:
        save()
    print(json.dumps(dict(status='PASS', native_calls=report['campaign']['calls'],
                          linux_calls=report['linux']['calls'], guard_calls=report['guards']['calls'],
                          output=str(output))))


if __name__ == '__main__':
    main()
