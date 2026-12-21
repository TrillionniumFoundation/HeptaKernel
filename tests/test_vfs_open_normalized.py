#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute normalized open through its Core owner and complete linked VFS graph."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
import gzip
import itertools
import json
import mmap
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_x86_vfs_open_normalized as author
from ext2_vfs_host_support import load_checked
from test_guest_open_otrunc_native import Model
from test_x86_vfs_open_syscalls import request, occupied, state, get, put, U64, HIGH
from vfs_open_normalized_build_support import identity

BASE, DIRECTORY, CREATE, TRUNC, APPEND, CLO = 0x600000, 65536, 64, 512, 1024, 524288


def invoke(function, roots, bits=32):
    """Retain and compare each complete root, including its two exterior canaries."""
    before = [bytes(raw) for raw in roots]
    buffers = [C.create_string_buffer(b'G' * 32 + raw + b'Z' * 32, len(raw) + 64)
               for raw in before]
    arguments = []
    for raw, buffer in zip(before, buffers):
        arguments.extend((C.addressof(buffer) + 32, len(raw)))
    result = function(*arguments)
    result = C.c_int32(result).value if bits == 32 else C.c_int64(result).value
    after = []
    for raw, buffer in zip(before, buffers):
        observed = buffer.raw
        assert observed[:32] == b'G' * 32 and observed[-32:] == b'Z' * 32
        after.append(observed[32:32 + len(raw)])
    return result, after


def expected(model, q, user, active=0):
    """Independent pathname decisions followed by the existing object graph model."""
    original = state(model, active)
    def refused(code):
        return code, [q, user, original]
    if get(q) != 257:
        return refused(-38)
    flags = get(q, 40) & 0xffffffff
    if flags & (DIRECTORY | CREATE) == DIRECTORY | CREATE:
        return refused(-22)
    free_fds = [i for i, row in enumerate(model.fds) if row[1] is None]
    free_ofds = [i for i, row in enumerate(model.ofds) if row[1] is None]
    if not free_fds or not free_ofds:
        return refused(-24)
    if model.fds[free_fds[0]][0] == U64 or model.ofds[free_ofds[0]][0] == U64:
        return refused(-75)
    pointer = get(q, 32)
    if not BASE <= pointer < BASE + 4096:
        return refused(-14)
    start = pointer - BASE
    terminator = user.find(b'\0', start, min(start + 64, 4096))
    if terminator < 0:
        return refused(-36 if start + 64 <= 4096 else -14)
    name = user[start:terminator]
    if not name:
        return refused(-2)
    if flags & 3 == 3:
        return refused(-22)
    if flags & ~591363:
        return refused(-95)
    if not name.startswith(b'/') and get(q, 24) & 0xffffffff != 0xffffff9c:
        return refused(-95)
    component, separator, _ = name.lstrip(b'/').partition(b'/')
    if component in (b'', b'.', b'..'):
        return refused(-95)
    namespace = {q[base + 16:base + 16 + get(q, base + 8)]: get(q, base)
                 for base in (128, 176)}
    inode = namespace.get(component)
    if inode is None:
        return refused(-2)
    if separator or flags & DIRECTORY:
        return refused(-20)
    if active == inode and flags & 515:
        return refused(-26)
    candidate = copy.deepcopy(model)
    result, _ = candidate.operate(0, inode, (flags & 3) + 1,
                                  flags & (TRUNC | APPEND), bool(flags & CLO))
    return result, [q, user, state(candidate, active)]


def fixtures():
    flags = (0, 2, TRUNC, 2 | APPEND, 2 | CLO, DIRECTORY,
             DIRECTORY | TRUNC, CREATE, DIRECTORY | CREATE)
    for leading, stem, suffix, flag in itertools.product(
            (b'', b'/', b'//', b'////'), (b'alpha', b'beta', b'missing'),
            (b'', b'/', b'//', b'/child', b'/../child'), flags):
        q, user = request(leading + stem + suffix + b'\0', flag | HIGH,
                          7 if leading else HIGH | 0xffffff9c)
        yield 'path-matrix', occupied(5, True), q, user, 0
    for full, active, flags, pointer in itertools.product(
            (False, True), (0, 1), (0, DIRECTORY, CREATE, DIRECTORY | CREATE),
            (0, BASE - 1, BASE + 32, U64)):
        q, user = request(b'//alpha/\0', flags, pointer=pointer)
        yield 'precedence', occupied(255 if full else 0, False), q, user, active
    for name in (b'\0', b'/\0', b'////\0', b'.\0', b'..\0', b'//.\0',
                 b'x' * 63 + b'\0', b'x' * 64):
        q, user = request(name)
        yield 'bounded-path', Model(), q, user, 0
    for offset, name in ((4091, b'beta\0'), (4090, b'alpha\0'),
                         (4095, b'\0'), (4095, b'x'), (4033, b'x' * 63)):
        q, user = request(name, offset=offset)
        yield 'page-boundary', Model(), q, user, 0
    for number in (0, 2, (1 << 32) | 257, U64):
        q, user = request(nr=number, flags=DIRECTORY | CREATE)
        yield 'full-number', Model(), q, user, 0
    for inode_epoch, truncate, mode in itertools.product((U64 - 1, U64), (0, TRUNC), (0, 1, 2)):
        model = Model(); model.inodes[0][0] = inode_epoch
        q, user = request(b'////alpha\0', mode | truncate)
        yield 'inode-generation', model, q, user, 0
    # Dynamic names and inode mapping remain data, not source literals.
    catalog = ((2).to_bytes(8, 'little') + (3).to_bytes(8, 'little') + b'new' + bytes(29) +
               (1).to_bytes(8, 'little') + (4).to_bytes(8, 'little') + b'name' + bytes(28))
    for name, flags in itertools.product((b'//new', b'////name', b'new/', b'name//'), (0, TRUNC, DIRECTORY)):
        q, user = request(name + b'\0', flags=flags, catalog=catalog)
        yield 'dynamic-namespace', Model(), q, user, 0


def compile_core(compiler, source, output):
    output.mkdir(parents=True, exist_ok=False)
    (output / 'input.hepta').write_bytes(source)
    observations = []
    for index in range(2):
        process = subprocess.run([str(compiler)], input=source, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env={'PATH': '', 'LC_ALL': 'C'}, timeout=120)
        (output / ('compile-%d.stdout' % index)).write_bytes(process.stdout)
        (output / ('compile-%d.stderr' % index)).write_bytes(process.stderr)
        assert process.returncode == 0 and not process.stderr
        observations.append(process.stdout)
    assert observations[0] == observations[1]
    obj, shared = output / 'native.o', output / 'native.so'
    obj.write_bytes(observations[0])
    process = subprocess.run(['ld', '-shared', '-z', 'noexecstack', '-o', str(shared), str(obj)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    assert process.returncode == 0 and not process.stdout and not process.stderr
    function, loaded = load_checked(shared, 'f0')
    return function, dict(object=identity(obj), library=identity(shared), loaded=loaded,
                         repeat_compile_identical=True, empty_path=True)


def linux_reference():
    """Use real raw openat; a private worker owns cwd, files and fd-table limits."""
    libc = C.CDLL(None, use_errno=True); libc.syscall.restype = C.c_long
    def raw(path, flags):
        C.set_errno(0)
        buffer = None if isinstance(path, int) else C.create_string_buffer(path + b'\0')
        pointer = path if buffer is None else C.addressof(buffer)
        result = libc.syscall(C.c_long(257), C.c_ulonglong(HIGH | 0xffffff9c),
            C.c_void_p(pointer), C.c_ulonglong(HIGH | flags), C.c_ulonglong(0o600))
        return -C.get_errno() if result < 0 else result
    cases, rows = 0, []
    old_cwd = Path.cwd()
    with tempfile.TemporaryDirectory(prefix='hia-normalized-open-') as directory:
        os.chdir(directory)
        try:
            for leading, stem, suffix, flags in itertools.product(
                    (b'', b'/', b'//', b'////'), (b'alpha', b'beta', b'missing'),
                    (b'', b'/', b'//', b'/child'),
                    (0, 2, TRUNC, DIRECTORY, DIRECTORY | TRUNC, DIRECTORY | CREATE)):
                for path, data in (('alpha', b'abcdef'), ('beta', b'UVWXYZ')):
                    Path(path).write_bytes(data)
                virtual = leading + stem + suffix
                host = virtual if not leading else leading + os.fsencode(directory).lstrip(b'/') + b'/' + stem + suffix
                q, user = request(virtual + b'\0', flags)
                result, roots = expected(Model(), q, user)
                actual = raw(host, flags)
                if actual >= 0:
                    os.close(actual); actual = 0
                assert actual == (0 if result >= 0 else result), (virtual, flags, actual, result)
                for name, base in (('alpha', 768), ('beta', 4880)):
                    size = get(roots[2], base + 8)
                    assert Path(name).read_bytes() == roots[2][base + 16:base + 16 + size]
                rows.append(dict(path=virtual.decode(), flags=flags, result=actual)); cases += 1
            for pointer in (0, U64):
                assert raw(pointer, DIRECTORY | CREATE) == -22; cases += 1
            old_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
            held = []
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (min(old_limit[0], 64), old_limit[1]))
                while True:
                    try: held.append(os.open('/dev/null', os.O_RDONLY))
                    except OSError as error:
                        assert error.errno == 24; break
                for name in (b'alpha', b'alpha/', b'missing/'):
                    assert raw(name, DIRECTORY | CREATE) == -22; cases += 1
            finally:
                for descriptor in held: os.close(descriptor)
                resource.setrlimit(resource.RLIMIT_NOFILE, old_limit)
            descriptor = raw(b'alpha', CREATE)
            assert descriptor >= 0; os.close(descriptor)
            difference = dict(path='alpha', flags=CREATE, linux=0, bounded_profile=-95,
                              reason='file creation remains outside the selected profile')
        finally:
            os.chdir(old_cwd)
    return dict(status='PASS', cases=cases, matrix=rows, platform=os.uname().release,
                raw_syscall=257, pinned_linux_executed=False, explicit_profile_difference=difference)


def guard_worker(library):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    function, loaded = load_checked(library, 'vfs_open_syscalls')
    libc = C.CDLL(None); page = mmap.PAGESIZE
    libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
    libc.mmap.restype = C.c_void_p
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.munmap.argtypes = [C.c_void_p, C.c_size_t]
    base = libc.mmap(None, page * 3, 3, 0x22, -1, 0)
    assert base not in (None, C.c_void_p(-1).value)
    try:
        q, _ = request(flags=DIRECTORY | CREATE, pointer=U64)
        C.memmove(base + page - 48, q[:48], 48)
        assert libc.mprotect(base + page, page * 2, 0) == 0
        result = C.c_int32(function(base + page - 48, 224, base + page, 4096,
                                   base + page * 2, 9024)).value
        assert result == -22
    finally:
        assert libc.munmap(base, page * 3) == 0
    return dict(status='PASS', calls=1, unreadable=['namespace', 'user', 'canonical'],
                result=-22, loaded=loaded)


def integration(router):
    """The selected open owner publishes descriptors consumed by unchanged I/O."""
    model = Model(); q, user = request(b'////alpha\0', flags=0)
    wanted = expected(model, q, user)
    code, roots = invoke(router, [q, user + b'R' * 96, state(model, 0)], 64)
    assert (code, roots) == (wanted[0], [q, user + b'R' * 96, wanted[1][2]])
    model.operate(0, 1, 1)
    read_q = bytearray(q)
    for offset, value in ((0, 0), (24, code), (32, BASE + 7), (40, 6)):
        put(read_q, offset, value)
    answer, data = model.operate(3, code, 6, user=b'?' * 6)
    expected_user = bytearray(user); expected_user[7:13] = data
    actual = invoke(router, [read_q, roots[1], roots[2]], 64)
    assert actual == (answer, [bytes(read_q), bytes(expected_user) + b'R' * 96, state(model, 0)])
    calls = 2
    for name, flags in ((b'//alpha\0', 0), (b'////beta\0', CLO | TRUNC),
                        (b'alpha/\0', 0), (b'missing/\0', DIRECTORY),
                        (b'alpha\0', DIRECTORY | CREATE)):
        normal_q, user = request(name, flags)
        expected_result, expected_roots = expected(Model(), normal_q, user)
        legacy_q = bytearray(normal_q)
        for offset, value in ((0, 2), (24, get(normal_q, 32)),
                              (32, flags), (40, 0o600)):
            put(legacy_q, offset, value)
        actual = invoke(router, [legacy_q, user + b'R' * 96, state(Model(), 0)], 64)
        assert actual == (expected_result, [bytes(legacy_q), user + b'R' * 96, expected_roots[2]])
        calls += 1
    return dict(status='PASS', native_calls=calls, read_bytes=data.hex(),
                existing_io_consumed_new_descriptor=True, legacy_open_cases=5)


def run(build_report, compiler, output):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    result = dict(schema='heptakernel.native-vfs-open-normalized-test.v1', status='FAIL',
                  guest_executions=0, default_runtime_selected=False, full_linux_acceptance='HOLD')
    try:
        contract = author.check()
        bound_paths = (author.PREDECESSOR, author.SOURCE, author.ABI,
                       Path(author.__file__), Path(__file__), Path(build_report), Path(compiler))
        bound = [identity(path) for path in bound_paths]
        build = json.loads(Path(build_report).read_bytes())
        assert build['status'] == 'COMPILED' and build['source_binding'] == contract
        for row in build['source_inputs'].values():
            assert identity(row['path']) == row
        assert identity(compiler) == build['core_compiler']
        assert identity(build['linked_library']['path']) == build['linked_library']
        graph = build['graph']
        assert [identity(path)['sha256'] for path in graph['object_paths']] == graph['object_sha256']
        library = build['linked_library']['path']
        owner, owner_loaded = load_checked(library, 'vfs_open_syscalls')
        router, router_loaded = load_checked(library, 'native_linux_vfs_dispatch', 64)
        core, compiled = compile_core(compiler, author.SOURCE.read_bytes(), output / 'core')
        predecessor, predecessor_compiled = compile_core(compiler, author.PREDECESSOR.read_bytes(), output / 'predecessor')
        prepared = [(group, [q, user, state(model, active)], expected(model, q, user, active))
                    for group, model, q, user, active in fixtures()]
        calls, groups = 0, {}
        with gzip.open(output / 'complete-roots.jsonl.gz', 'wt', encoding='utf-8') as journal:
            def check(label, function, roots, wanted, bits=32):
                nonlocal calls
                actual = invoke(function, roots, bits)
                assert actual == wanted, (label, actual[0], wanted[0],
                    [next((i for i, (a, b) in enumerate(zip(observed, desired)) if a != b), None)
                     for observed, desired in zip(actual[1], wanted[1])])
                journal.write(json.dumps(dict(kind=label, result=actual[0],
                    before=[bytes(raw).hex() for raw in roots],
                    after=[raw.hex() for raw in actual[1]])) + '\n')
                calls += 1; groups[label] = groups.get(label, 0) + 1
            for group, roots, wanted in prepared:
                check('core/' + group, core, roots, wanted)
                check('linked-owner/' + group, owner, roots, wanted)
                if get(roots[0]) == 257:
                    routed = [roots[0], roots[1] + b'R' * 96, roots[2]]
                    routed_wanted = (wanted[0], [wanted[1][0], wanted[1][1] + b'R' * 96, wanted[1][2]])
                    check('linked-router/' + group, router, routed, routed_wanted, 64)
            # Original native validation remains observable in the new owner.
            q, user = request(flags=0)
            base = state(occupied(37, True), 1)
            for offset in (0, 8, 16, 24, 256, 384, 416, 768, 776, 4880, 4888,
                           8992, 9000, 9008, 9016):
                for bit in (1, 128):
                    malformed = bytearray(base); malformed[offset] ^= bit
                    roots = [q, user, bytes(malformed)]
                    wanted = invoke(predecessor, roots)
                    check('retained-state-validation', owner, roots, wanted)
            for offset in range(96):
                malformed = bytearray(q); malformed[128 + offset] ^= 128
                roots = [bytes(malformed), user, base]
                wanted = invoke(predecessor, roots)
                check('retained-namespace-validation', owner, roots, wanted)
            for root, length in ((0, 223), (0, 225), (1, 4095), (1, 4097), (2, 9023), (2, 9025)):
                roots = [q, user, base]
                roots[root] = (roots[root] + b'?' * length)[:length]
                check('root-shape', owner, roots, (-5, roots))
        result['integration'] = integration(router)
        source = author.SOURCE.read_bytes()
        mutations = [
            ('reject-directory', b'supported_mask:u64 = const() {"value":591363}',
             b'supported_mask:u64 = const() {"value":525827}', b'alpha\0', DIRECTORY),
            ('wrong-directory-errno', b'not_directory_value:u64 = const() {"value":18446744073709551596}',
             b'not_directory_value:u64 = const() {"value":18446744073709551614}', b'alpha/\0', 0),
            ('ignore-directory-flag', b'directory_flag_needed:bool = bool.or(directory_flag_separator,directory_flag_requested)',
             b'directory_flag_needed:bool = bool.or(directory_flag_separator,directory_flag_separator)', b'alpha\0', DIRECTORY),
            ('skip-invalid-combination',
             b'branch path_flags_invalid invalid() capture(path_flags_q,path_flags_u,path_flags_s,path_flags_exec)',
             b'branch path_flags_invalid capture(path_flags_q,path_flags_u,path_flags_s,path_flags_exec) capture(path_flags_q,path_flags_u,path_flags_s,path_flags_exec)',
             b'alpha\0', DIRECTORY | CREATE),
        ]
        controls = []
        for name, old, new, path, flags in mutations:
            assert source.count(old) == 1
            fn, evidence = compile_core(compiler, source.replace(old, new, 1), output / ('control-' + name))
            q, user = request(path, flags)
            wanted = expected(Model(), q, user)
            actual = invoke(fn, [q, user, state(Model(), 0)])
            assert actual != wanted, name
            controls.append(dict(name=name, desired=wanted[0], observed=actual[0],
                                 normally_returned=True, detected=True, compiled=evidence))
        workers = {}
        for worker in ('linux', 'guard'):
            command = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--worker', worker]
            if worker == 'guard': command.extend(('--library', library))
            process = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
            (output / (worker + '.stdout')).write_bytes(process.stdout)
            (output / (worker + '.stderr')).write_bytes(process.stderr)
            assert process.returncode == 0 and not process.stderr, (worker, process.returncode, process.stderr.decode())
            workers[worker] = json.loads(process.stdout)
        assert [identity(path) for path in bound_paths] == bound
        for row in build['source_inputs'].values():
            assert identity(row['path']) == row
        assert identity(library) == build['linked_library']
        assert [identity(path)['sha256'] for path in graph['object_paths']] == graph['object_sha256']
        assert author.check() == contract
        result.update(status='PASS', source_binding=contract, bound_inputs=bound,
            source_cases=len(prepared), native_campaign_calls=calls, groups=groups,
            core=compiled, predecessor=predecessor_compiled,
            loaded_owner=owner_loaded, loaded_router=router_loaded,
            graph_objects=graph['prelink']['objects'], unchanged_graph_dependencies=build['unchanged_dependency_objects'],
            linked_graph_library=build['linked_library'], full_graph_runtime_executed=True,
            controls=controls, workers=workers, full_root_trace=identity(output / 'complete-roots.jsonl.gz'),
            retained_predecessor_reference_calls=126,
            assertions=['complete root equality', 'all exterior root canaries',
                        'fresh source bindings before and after execution', 'loaded native text equality'])
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_bytes(author.encoded(result))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report', type=Path)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--worker', choices=('linux', 'guard'))
    parser.add_argument('--library', type=Path)
    args = parser.parse_args()
    if args.worker:
        result = linux_reference() if args.worker == 'linux' else guard_worker(args.library)
        print(json.dumps(result)); return
    if any(value is None for value in (args.build_report, args.core_compiler, args.output)):
        parser.error('normal mode requires --build-report, --core-compiler and --output')
    result = run(args.build_report, args.core_compiler, args.output)
    print(json.dumps(dict(status=result['status'], source_cases=result['source_cases'],
        native_campaign_calls=result['native_campaign_calls'],
        integration_calls=result['integration']['native_calls'],
        native_controls=len(result['controls']), linux_cases=result['workers']['linux']['cases'],
        protected_memory_calls=result['workers']['guard']['calls'], guest_executions=0)))


if __name__ == '__main__':
    main()
