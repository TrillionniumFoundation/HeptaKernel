#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native regular-file FIONREAD versus an independent graph model and Linux."""
from __future__ import annotations
import argparse
import ctypes as C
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_pmm_multi_arena import compile_hia, text_bytes, COMPILER_SHA, sha
from test_guest_open_native import get, invoke, Model
from test_x86_vfs_scalar_syscalls import saved, HIGH, U64
from test_x86_vfs_truncate_syscalls import fd_valid, graph_valid, layout, with_word
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_fionread_support import SOURCE, ORIGINAL, binding

BASE, COMMAND, MAX = 0x600000, 0x541b, (1 << 63) - 1
PAGE = bytes((37 * i + 9) % 256 for i in range(4096))


def request(fd=0, address=BASE + 17, command=COMMAND, nr=16):
    return saved(nr, fd, command, address)


def expected(q, user, state):
    """Decode only bytes; no HIA function participates in the oracle."""
    def refuse(code):
        return code, bytes(user), bytes(state)
    if (len(q), len(user), len(state)) != (128, 4096, 8992):
        return refuse(-5)
    nr, fd, command, address = (get(q, at) for at in (0, 24, 32, 40))
    if nr != 16:
        return refuse(-38)
    fd &= 0xffffffff
    if fd >= 8:
        return refuse(-9)
    if not fd_valid(state, fd):
        return refuse(-5)
    obj = get(state, 32 * fd + 8)
    if not obj:
        return refuse(-9)
    if not graph_valid(state):
        return refuse(-5)
    if command & 0xffffffff != COMMAND:
        return refuse(-95)
    if not BASE <= address <= BASE + 4092:
        return refuse(-14)
    ofd = 384 + 48 * (obj - 1)
    inode, cursor = get(state, ofd + 8, 2)
    size = get(state, 776 + 4112 * (inode - 1))
    after = bytearray(user)
    struct.pack_into('<I', after, address - BASE, (size - cursor) & 0xffffffff)
    return 0, bytes(after), bytes(state)


def check(function, q, user, state):
    actual, wanted = invoke(function, q, user, state), expected(q, user, state)
    assert actual == wanted, (tuple(get(q, at) for at in (0, 24, 32, 40))
                              if len(q) >= 48 else len(q), actual[0], wanted[0])
    assert actual[2] == bytes(state), 'metadata observation changed canonical state'
    if actual[0]:
        assert actual[1] == bytes(user), 'refusal changed the user page'
    else:
        offset = get(q, 40) - BASE
        assert actual[1][:offset] == user[:offset]
        assert actual[1][offset + 4:] == user[offset + 4:]
    return actual


def campaign(function):
    groups = {}
    def case(q, state, kind, user=PAGE):
        check(function, q, user, state)
        groups[kind] = groups.get(kind, 0) + 1
    for fd, ofd, inode, mode, append in itertools.product(
            range(8), (0, 3, 7), (0, 1), (1, 2, 3), (0, 1024)):
        m = layout(fd=fd, ofd=ofd, inode=inode, mode=mode,
                   alias=(fd + 3) % 8, append=append, size=31, cursor=7)
        for target in (fd, (fd + 3) % 8):
            case(request(HIGH | target, BASE + 4092, HIGH | COMMAND),
                 m.encode(), 'all-descriptor-ofd-inode-and-access-placements')
    for size, cursor, offset in itertools.product(
            (0, 1, 6, 4095, 4096),
            (0, 1, 5, 6, 7, 4095, 4096, 4097, (1 << 31) - 1,
             1 << 31, (1 << 32) - 1, 1 << 32, (1 << 32) + 7, MAX),
            (0, 1, 17, 4091, 4092)):
        case(request(address=BASE + offset), layout(size=size, cursor=cursor).encode(),
             'exact-int32-subtraction-and-four-byte-publish')
    normal = layout().encode()
    for fd, command, address in itertools.product(
            (0, 7, 1, 8, U64, HIGH, HIGH | 7, HIGH | 8),
            (COMMAND, HIGH | COMMAND, 0, 0x5421, U64),
            (0, BASE - 1, BASE, BASE + 1, BASE + 4092, BASE + 4093,
             BASE + 4095, BASE + 4096, 1 << 47, 1 << 63, U64)):
        case(request(fd, address, command), normal, 'register-error-precedence')
    for at, value, fd, address in itertools.product(
            (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424,
             432, 440, 448, 456, 464, 472, 776, 4888),
            (0, 9, U64), (0, 8), (0, BASE + 17)):
        case(request(fd, address), with_word(normal, at, value), 'malformed-graph-no-publication')
    for at, value in itertools.product((0, 256, 384, 768, 4880), (0, 1, U64 - 1, U64)):
        changed = with_word(normal, at, value)
        if at in (0, 256):
            changed = with_word(with_word(normal, 0, value), 256, value)
        case(request(), changed, 'read-only-generation-boundaries')
    rng = random.Random(2026121016)
    for _ in range(128):
        model = Model()
        for _ in range(24):
            op = rng.choice((0, 0, 1, 2))
            if op == 0:
                model.operate(0, rng.choice((1, 2)), rng.choice((1, 2, 3)),
                              rng.choice((0, 1024)), rng.randrange(2))
            else:
                model.operate(op, rng.randrange(8))
        for desc in model.ofds:
            if desc[1] is not None:
                desc[2] = rng.choice((0, 9, 4096, MAX, rng.getrandbits(63)))
        for fd in range(9):
            case(request(HIGH | fd), model.encode(), 'independent-random-history-graphs')
    for nr in (0, 1, 15, 17, 72, HIGH | 16, U64):
        case(request(8, 0, nr=nr), normal, 'strict-full-width-syscall-number')
    for index, lengths in ((0, (0, 1, 127, 129)), (1, (0, 1, 4095, 4097)),
                           (2, (0, 1, 384, 8991, 8993, 9024))):
        for length in lengths:
            values = [request(), PAGE, normal]
            values[index] = values[index][:length].ljust(length, b'Q')
            case(values[0], values[2], 'exact-view-shapes', values[1])
    return {'status': 'PASS', 'calls': sum(groups.values()), 'groups': groups,
            'complete_request_and_state_unchanged': True}


def linux_campaign(function):
    """Compare raw Linux syscall 16 on real memfd regular files, no libc ioctl."""
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    raw = raw_syscall()
    backing = os.memfd_create('heptakernel-fionread', os.MFD_CLOEXEC)
    handles, rows = [], []
    try:
        for mode, append in itertools.product((1, 2, 3), (0, 1024)):
            handle = os.open(f'/proc/self/fd/{backing}', mode - 1 | append)
            alias = os.dup(handle)
            handles += [handle, alias]
            independent = os.open(f'/proc/self/fd/{backing}', os.O_RDWR)
            handles.append(independent)
            for size, cursor, offset, high in itertools.product(
                    (0, 6, 4096),
                    (0, 5, 6, 7, 4096, 4097, (1 << 31) - 1, 1 << 31,
                     (1 << 32) - 1, 1 << 32, (1 << 32) + 7, MAX),
                    (0, 17, 4092), (0, HIGH)):
                os.ftruncate(backing, size)
                assert raw(8, handle, cursor, 0) == cursor, ('memfd lseek setup', cursor)
                before_stat = os.fstat(backing)
                before = os.pread(backing, size, 0)
                buffer = C.create_string_buffer(PAGE)
                result = raw(16, alias | high, COMMAND | high, C.addressof(buffer) + offset)
                model = layout(mode=mode, append=append, size=size, cursor=cursor,
                               fd=0, alias=7)
                native = check(function, request(7 | high, BASE + offset, COMMAND | high),
                               PAGE, model.encode())
                assert result == native[0] == 0
                assert buffer.raw[:4096] == native[1]
                value = struct.unpack_from('<i', buffer.raw, offset)[0]
                assert value == C.c_int32(size - cursor).value
                assert raw(8, handle, 0, 1) == raw(8, alias, 0, 1) == cursor
                assert raw(8, independent, 0, 1) == 0
                assert os.fstat(backing).st_size == before_stat.st_size
                assert os.pread(backing, size, 0) == before
                rows.append({'mode': mode, 'append': append, 'size': size,
                             'cursor': cursor, 'user_offset': offset, 'high32': high,
                             'result': result, 'int32_value': value,
                             'user_sha256': sha(native[1]), 'state_sha256': sha(native[2])})
            for invalid in (0, 1 << 63, U64):
                model = layout(mode=mode, append=append)
                value = raw(16, handle, COMMAND, invalid)
                assert value == -14
                assert check(function, request(address=invalid), PAGE, model.encode())[0] == value
                rows.append({'mode': mode, 'append': append, 'bad_address': invalid, 'result': value})
            for command in (COMMAND, 0, U64):
                value = raw(16, HIGH | 0xffffffff, command, 0)
                assert value == -9
                assert check(function, request(U64, 0, command), PAGE, model.encode())[0] == value
                rows.append({'mode': mode, 'bad_fd': U64, 'command': command, 'result': value})
            for fd in (handle, alias, independent):
                os.close(fd)
                handles.remove(fd)
        return {'status': 'PASS', 'matching_calls': len(rows), 'history': rows,
                'backing': 'memfd reopened through /proc/self/fd',
                'actual_raw_syscall': 16, 'host_kernel_release': os.uname().release,
                'alias_offsets_and_independent_offset_unchanged': True,
                'pinned_linux_not_booted': True}
    finally:
        for handle in handles + [backing]:
            os.close(handle)


def load(path):
    library = C.CDLL(str(path.resolve()))
    function = library.f0
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    function.library = library
    code = text_bytes(path)
    assert C.string_at(C.cast(function, C.c_void_p).value, len(code)) == code
    return function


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
    for start, fd, offset, cursor in itertools.product(
            (False, True), (0, 7, 1, 8), (0, 1, 4092, 4093), (0, MAX)):
        q, state = request(HIGH | fd, BASE + offset, HIGH | COMMAND), layout(cursor=cursor).encode()
        buffers = [Buffer(q, True, start), Buffer(PAGE, False, start), Buffer(state, True, start)]
        try:
            result = C.c_int32(function(*(x for b in buffers for x in (b.ptr, b.length)))).value
            assert (result, C.string_at(buffers[1].ptr, 4096),
                    C.string_at(buffers[2].ptr, 8992)) == expected(q, PAGE, state)
            assert C.string_at(buffers[0].ptr, 128) == q
            calls += 1
        finally:
            for buffer in buffers:
                buffer.close()
    unused = mmap.mmap(-1, page)
    invalid = C.addressof(C.c_char.from_buffer(unused))
    assert libc.mprotect(invalid, page, 0) == 0
    try:
        for q, value in ((request(8, 0), -9), (request(U64, 0), -9),
                         (request(0, 0, nr=HIGH | 16), -38)):
            qb = Buffer(q, True)
            try:
                assert C.c_int32(function(qb.ptr, 128, invalid, 4096, invalid, 8992)).value == value
                calls += 1
            finally:
                qb.close()
        for sizes in ((127, 4096, 8992), (128, 4095, 8992), (128, 4096, 8991),
                      (128, 4096, 9024)):
            assert C.c_int32(function(invalid, sizes[0], invalid, sizes[1], invalid, sizes[2])).value == -5
            calls += 1
        qb, sb = Buffer(request(address=0), True), Buffer(layout().encode(), True)
        try:
            assert C.c_int32(function(qb.ptr, 128, invalid, 4096, sb.ptr, 8992)).value == -14
            calls += 1
        finally:
            qb.close()
            sb.close()
    finally:
        assert libc.mprotect(invalid, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        unused.close()
    return {'status': 'PASS', 'calls': calls, 'exact_start_end_guards': True,
            'readonly_request_and_complete_state': True, 'inaccessible_early_refusals': True}


def mutations(source):
    state = layout(cursor=7, size=6).encode()
    wrong_inode = layout(inode=1, size=31, cursor=3).encode()
    specifications = {
        'full-width-fd': ('descriptor_fd:u64 = bit.and(descriptor_raw,descriptor_mask)',
                          'descriptor_fd:u64 = bit.or(descriptor_raw,descriptor_raw)', request(HIGH), state),
        'full-width-command': ('command_mask:u64 = const() {"value":4294967295}',
                               'command_mask:u64 = const() {"value":18446744073709551615}',
                               request(command=HIGH | COMMAND), state),
        'wrong-address-register': ('address_at:u64 = const() {"value":40}',
                                   'address_at:u64 = const() {"value":32}', request(), state),
        'reversed-subtraction': ('selected_remaining:u64 = int.sub.wrap(selected_size,selected_cursor)',
                                 'selected_remaining:u64 = int.sub.wrap(selected_cursor,selected_size)', request(), state),
        'clamp-negative-to-zero': ('selected_remaining:u64 = int.sub.wrap(selected_size,selected_cursor)',
                                   'selected_remaining:u64 = const() {"value":0}', request(), state),
        'wrong-inode': ('selected_index:u64 = int.sub.wrap(selected_inode,selected_one)',
                        'selected_index:u64 = const() {"value":0}', request(), wrong_inode),
        'write-eight-bytes': ('write_width:u64 = const() {"value":4}',
                              'write_width:u64 = const() {"value":8}', request(), state),
        'wrong-user-offset': ('selected_user_offset:u64 = int.sub.wrap(saddress,sbase)',
                               'selected_user_offset:u64 = const() {"value":0}', request(), state),
        'skip-graph': ('branch graph_valid command(gq,gu,gs,gobj) internal()',
                        'jump command(gq,gu,gs,gobj)', request(), with_word(state, 4888, 4097)),
        'reject-final-valid-byte': ('address_last:u64 = const() {"value":6295548}',
                                    'address_last:u64 = const() {"value":6295547}',
                                    request(address=BASE + 4092), state),
    }
    text = source.decode()
    result = {}
    for name, (old, new, q, state) in specifications.items():
        assert text.count(old) == 1, name
        result[name] = (text.replace(old, new).encode(), q, state)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker)), sort_keys=True))
        return
    if not args.compiler or not args.output:
        parser.error('--compiler and --output are required')
    compiler, output = args.compiler.resolve(), args.output.resolve()
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    output.mkdir(parents=True, exist_ok=False)
    paths = {SOURCE, ORIGINAL, compiler, ROOT / 'compatibility/hia-toolchain-lock.json',
             ROOT / 'tools/vfs_native_fionread_syscalls.mk'}
    paths.update(Path(module.__file__).resolve() for module in tuple(sys.modules.values())
                 if getattr(module, '__file__', None)
                 and Path(module.__file__).resolve().is_relative_to(ROOT))
    inputs = {str(path): sha(path.read_bytes()) for path in sorted(paths)}
    for path in sorted(paths):
        if path.is_relative_to(ROOT):
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
    programs = {'python': Path(sys.executable).resolve(),
                **{name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm', 'objcopy')}}
    execution = {name: {'path': str(path), 'sha256': sha(path.read_bytes())}
                 for name, path in programs.items()}
    report = {'schema': 'heptakernel.native-vfs-fionread.v1', 'status': 'FAIL',
              'full_linux_acceptance': 'HOLD', 'guest_executions': 0,
              'source_binding': binding(), 'inputs': inputs, 'execution_tools': execution,
              'contract': {'syscall': 16, 'command': COMMAND, 'regular_files_only': True,
                           'root_sizes': [128, 4096, 8992], 'user_virtual_base': BASE,
                           'result_bytes': 4, 'complete_state_readonly': True,
                           'unsupported_commands_errno': -95, 'single_quiescent_owner': True,
                           'general_ioctl_implementation': False},
              'linux_reference_source': {
                  'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
                  'path': 'fs/ioctl.c', 'git_blob': '1c152c2b1b67deb7c156ce513dea072aaa0ebdea'},
              'controls': {}}
    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    def build(source, name):
        (output / (name + '.hepta')).write_bytes(source)
        data = compile_hia(compiler, source)
        assert data == compile_hia(compiler, source)
        obj, library = output / (name + '.o'), output / (name + '.so')
        obj.write_bytes(data)
        subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack',
                        '-o', str(library), str(obj)], check=True)
        assert not subprocess.check_output(['nm', '-u', str(obj)]).strip()
        assert text_bytes(obj) == text_bytes(library)
        function = load(library)
        return function, {'source_sha256': sha(source), 'object_sha256': sha(data),
                          'text_sha256': sha(text_bytes(obj)), 'text_bytes': len(text_bytes(obj)),
                          'shared_sha256': sha(library.read_bytes()),
                          'empty_PATH_identical_compiles': 2, 'linked_and_loaded_text_identical': True}
    try:
        save()
        source = SOURCE.read_bytes()
        function, report['native'] = build(source, 'fionread')
        report['campaign'] = campaign(function)
        save()
        report['linux'] = linux_campaign(function)
        save()
        worker = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                                 '--guard-worker', str(output / 'fionread.so')],
                                capture_output=True, text=True, timeout=30)
        (output / 'guard.stdout').write_text(worker.stdout)
        (output / 'guard.stderr').write_text(worker.stderr)
        report['guard_worker_exit'] = worker.returncode
        assert worker.returncode == 0, (worker.returncode, worker.stderr)
        report['guards'] = json.loads(worker.stdout)
        save()
        for name, (changed, q, state) in mutations(source).items():
            report['active_control'] = name
            save()
            mutant, metadata = build(changed, 'control-' + name)
            assert metadata['text_sha256'] != report['native']['text_sha256']
            actual, wanted = invoke(mutant, q, PAGE, state), expected(q, PAGE, state)
            assert actual != wanted, name
            report['controls'][name] = {'status': 'DETECTED', 'normally_returned': True,
                                       'native': metadata, 'actual_result': actual[0],
                                       'expected_result': wanted[0],
                                       'actual_user_sha256': sha(actual[1]),
                                       'expected_user_sha256': sha(wanted[1]),
                                       'actual_state_sha256': sha(actual[2]),
                                       'expected_state_sha256': sha(wanted[2])}
            save()
        del report['active_control']
        assert inputs == {str(path): sha(path.read_bytes()) for path in sorted(paths)}
        assert execution == {name: {'path': str(path), 'sha256': sha(path.read_bytes())}
                             for name, path in programs.items()}
        report.update(status='PASS', all_inputs_reread=True)
    except BaseException as exc:
        report['error'] = repr(exc)
        raise
    finally:
        save()
    print(json.dumps({'status': report['status'], 'campaign_calls': report['campaign']['calls'],
                      'linux_calls': report['linux']['matching_calls'],
                      'guard_calls': report['guards']['calls'], 'controls': len(report['controls'])},
                     sort_keys=True))


if __name__ == '__main__':
    main()
