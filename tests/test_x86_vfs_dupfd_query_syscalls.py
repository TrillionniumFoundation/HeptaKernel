#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native OFD identity queries with immutable graph and actual Linux oracles."""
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
from test_guest_open_native import get, put, invoke, signed
from test_guest_open_seek_native import Model, compose
from test_x86_vfs_scalar_syscalls import saved, normalized, FILL, HIGH, U64
from test_x86_vfs_truncate_syscalls import fd_valid, graph_valid, layout, with_word
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_dupfd_query_support import SOURCE, ORIGINAL, binding

COMMAND = 1027


def request(fd=0, target=7, command=COMMAND, nr=72):
    return saved(nr, fd, command, target)


def expected(q, reply, state):
    """Decode the byte graph independently; queries never publish any state."""
    if (len(q), len(reply), len(state)) != (128, 96, 8992):
        return 1, reply, state
    def answer(value):
        return 0, normalized(value), state
    nr, fd, command, target = (get(q, at) for at in (0, 24, 32, 40))
    if nr != 72:
        return answer(-38)
    if command & 0xffffffff != COMMAND:
        return answer(-95)
    fd &= 0xffffffff
    if fd >= 8:
        return answer(-9)
    if not fd_valid(state, fd):
        return answer(-5)
    first = get(state, fd * 32 + 8)
    if first == 0:
        return answer(-9)
    if not graph_valid(state):
        return answer(-5)
    target &= 0xffffffff
    if target >= 8 or get(state, target * 32 + 8) == 0:
        return answer(-9)
    return answer(int(first == get(state, target * 32 + 8)))


def model_query(model, fd, target):
    fd, target = fd & 0xffffffff, target & 0xffffffff
    if fd >= 8 or model.fds[fd][1] is None:
        return -9
    if target >= 8 or model.fds[target][1] is None:
        return -9
    return int(model.fds[fd][1] == model.fds[target][1])


def check(function, q, state, reply=FILL, wanted=None):
    want = expected(q, reply, state)
    if wanted is not None:
        assert want == (0, normalized(wanted), state)
    actual = invoke(function, q, reply, state)
    assert actual == want, (q.hex(), actual[0], want[0],
                           actual[1].hex(), want[1].hex(),
                           next((i for i, (a, b) in enumerate(zip(actual[2], state)) if a != b), None))
    assert actual[2] == state, 'query changed canonical state'
    return actual


def campaign(function):
    groups = {}
    def case(q, state, group, reply=FILL, wanted=None):
        check(function, q, state, reply, wanted)
        groups[group] = groups.get(group, 0) + 1
    for fd, ofd, inode, mode, append in itertools.product(
            range(8), (0, 3, 7), (0, 1), (1, 2, 3), (0, 1024)):
        alias = (fd + 3) % 8
        independent = (fd + 5) % 8
        m = layout(mode=mode, fd=fd, ofd=ofd, inode=inode, alias=alias, append=append)
        other = (ofd + 1) % 8
        m.fds[independent] = [m.fds[independent][0], other, True]
        # Deliberately equal inode, cursor, mode and flags; only OFD identity differs.
        m.ofds[other] = [m.ofds[other][0], inode, m.ofds[ofd][2], mode, append, 1]
        for target in (fd, alias, independent, (fd + 1) % 8, 8):
            case(request(HIGH | fd, HIGH | target, HIGH | COMMAND), m.encode(),
                 'ofd-placement-aliases-and-independent-same-inode',
                 wanted=model_query(m, fd, target))
    normal = layout().encode()
    for fd, target, command in itertools.product(
            (0, 7, 1, 8, U64, HIGH, HIGH | 7, HIGH | 8),
            (0, 7, 1, 8, U64, HIGH, HIGH | 7, HIGH | 8),
            (COMMAND, HIGH | COMMAND)):
        case(request(fd, target, command), normal, 'low32-register-boundaries')
    for generation, fd, target in itertools.product((0, 1, U64 - 1, U64), (0, 7, 8), (0, 7, 8)):
        case(request(fd, target), with_word(normal, 384, generation), 'read-only-epoch-boundaries')
    for at, value, fd, target in itertools.product(
            (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424,
             432, 440, 448, 456, 464, 472, 776, 4888),
            (0, 9, U64), (0, 8), (0, 1, 8)):
        case(request(fd, target), with_word(normal, at, value), 'corrupt-graph-and-error-order')
    rng = random.Random(202612081027)
    for sample in range(72):
        m = Model()
        for _ in range(24):
            op = rng.choice((0, 0, 1, 2))
            if op == 0:
                m.operate(0, rng.choice((1, 2)), rng.choice((1, 2, 3)),
                          rng.choice((0, 1024)), rng.randrange(2))
            else:
                m.operate(op, rng.randrange(8))
        for _ in range(12):
            fd, target = rng.randrange(10), rng.randrange(10)
            case(request(HIGH | fd, HIGH | target), m.encode(), 'valid-random-history-graphs',
                 wanted=model_query(m, fd, target))
    for nr in (0, 3, 8, 71, 73, HIGH | 72, U64):
        case(request(8, 8, nr=nr), normal, 'strict-full-provider-number')
    for command in (0, 1, 2, 3, 4, 1026, 1028, 1030, U64):
        case(request(8, 8, command), normal, 'provider-command-scope')
    for index, lengths in ((0, (0, 1, 127, 129, 224)),
                           (1, (0, 1, 95, 97)),
                           (2, (0, 1, 768, 8991, 8993, 9024))):
        for length in lengths:
            values = [request(), FILL, normal]
            values[index] = values[index][:length].ljust(length, b'Q')
            case(values[0], values[2], 'exact-view-shapes', values[1])
    return {'calls': sum(groups.values()), 'groups': groups,
            'complete_request_and_state_unchanged': True}


def persistent(function, functions):
    model = Model()
    state = model.encode()
    history = []
    def original(*args):
        nonlocal state
        actual, after, output, _ = compose(functions, state, *args)
        wanted, user = model.operate(*args)
        assert (actual, after, output) == (wanted, model.encode(), user)
        state = after
        history.append({'kind': 'retained-owner', 'operation': list(args),
                        'result': actual, 'state_sha256': sha(state)})
        return actual
    def query(fd, target):
        value = model_query(model, fd, target)
        check(function, request(fd, target), state, wanted=value)
        history.append({'kind': 'query', 'fd': fd, 'target': target,
                        'result': value, 'state_sha256': sha(state)})
        return value
    for args in ((0, 1, 3), (1, 0), (0, 1, 3), (0, 2, 1), (1, 3)):
        original(*args)
    for fd, target in itertools.product(range(9), repeat=2):
        query(HIGH | fd, HIGH | target)
    assert query(0, 1) == 1 and query(0, 2) == 0
    assert original(2, 0) == 0
    assert original(0, 2, 3) == 0
    assert query(0, 1) == 0 and query(0, 3) == 0
    assert original(2, 1) == 0
    # The old OFD slot can now be reused without creating stale alias identity.
    assert original(0, 1, 3) == 1
    assert query(1, 2) == 0
    rng = random.Random(2026120810271)
    for index in range(120):
        if index % 4:
            query(HIGH | rng.randrange(10), HIGH | rng.randrange(10))
        else:
            op = rng.choice((0, 1, 2))
            if op == 0:
                original(0, rng.choice((1, 2)), rng.choice((1, 2, 3)))
            else:
                original(op, rng.randrange(8))
    return {'status': 'PASS', 'calls': len(history), 'history': history,
            'retained_native_lifecycle': True, 'final_state_sha256': sha(state)}


def stale_io(function, functions):
    rows = []
    for op, target in itertools.product((3, 4, 5, 6), (0, 1, 2, 7)):
        m = Model()
        for args in ((0, 1, 3), (1, 0), (0, 1, 3)):
            m.operate(*args)
        before, user = m.encode(), b'XYZ'
        result, after, output, transaction = compose(
            functions, before, op, 0, 3, 1 if op >= 5 else 0, user=user)
        assert result == 3 and transaction is not None
        queried = check(function, request(0, target), before, wanted=model_query(m, 0, target))
        actual = invoke(functions['owner'], transaction, user, queried[2])
        assert actual == (result, output, after), (op, target)
        rows.append({'operation': op, 'target': target, 'query_result': signed(get(queried[1])),
                     'transaction_sha256': sha(transaction), 'before_sha256': sha(before),
                     'after_sha256': sha(after)})
    return {'status': 'PASS', 'calls': len(rows), 'history': rows,
            'queries_do_not_invalidate_prepared_io': True}


def linux_campaign(function):
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    raw = raw_syscall()
    backing = [os.memfd_create('heptakernel-query-alpha', os.MFD_CLOEXEC),
               os.memfd_create('heptakernel-query-beta', os.MFD_CLOEXEC)]
    handles = {}
    model = Model()
    rows = []
    probes = 0
    try:
        os.write(backing[0], b'abcdef')
        os.write(backing[1], b'UVWXYZ')
        def opening(inode, mode, append=0):
            fd, _ = model.operate(0, inode, mode, append)
            assert 0 <= fd < 8
            handles[fd] = os.open('/proc/self/fd/' + str(backing[inode - 1]), (mode - 1) | append)
            assert raw(72, handles[fd], 2, int(model.fds[fd][2])) == 0
            return fd
        def duplicate(fd):
            target, _ = model.operate(1, fd)
            handles[target] = os.dup(handles[fd])
            assert raw(72, handles[target], 2, int(model.fds[target][2])) == 0
            return target
        def closing(fd):
            os.close(handles.pop(fd))
            assert model.operate(2, fd)[0] == 0
        def inspect():
            nonlocal probes
            values = []
            for fd, handle in sorted(handles.items()):
                cursor, flags, clo = raw(8, handle, 0, 1), raw(72, handle, 3, 0), raw(72, handle, 1, 0)
                desc = model.ofds[model.fds[fd][1]]
                assert cursor == desc[2]
                assert flags == 32768 | (desc[3] - 1) | desc[4]
                assert clo == int(model.fds[fd][2])
                values.append([fd, cursor, flags, clo])
                probes += 3
            assert [os.pread(handle, 4097, 0) for handle in backing] == [b'abcdef', b'UVWXYZ']
            return values
        def matrix(phase):
            state = model.encode()
            for fd, target, high_fd, high_target, high_cmd in itertools.product(
                    range(9), range(9), (0, HIGH), (0, HIGH), (0, HIGH)):
                # Unrepresented/closed abstract descriptors use a deliberately invalid
                # real int; ambient executor file descriptors are never queried.
                real_fd = handles.get(fd, 0x7fffffff)
                real_target = handles.get(target, 0x7fffffff)
                before = inspect()
                observed = raw(72, real_fd | high_fd, COMMAND | high_cmd, real_target | high_target)
                wanted = model_query(model, fd, target)
                assert observed == wanted, (phase, fd, target, observed, wanted)
                result = check(function, request(fd | high_fd, target | high_target,
                                                 COMMAND | high_cmd), state, wanted=observed)
                assert inspect() == before
                rows.append({'phase': phase, 'fd': fd, 'target': target, 'high_fd': high_fd,
                             'high_target': high_target, 'high_command': high_cmd,
                             'result': observed, 'state_sha256': sha(result[2])})
        assert opening(1, 3) == 0 and duplicate(0) == 1
        assert opening(1, 3) == 2 and opening(2, 1) == 3
        assert duplicate(3) == 4 and opening(2, 2, 1024) == 5
        matrix('original-aliases')
        closing(0); assert opening(2, 3) == 0
        closing(1); assert opening(1, 3) == 1
        matrix('closed-and-reused')
        return {'status': 'PASS', 'matching_calls': len(rows), 'history': rows,
                'descriptor_probe_calls': probes, 'host_kernel_release': os.uname().release,
                'unchanged_contents_offsets_and_flags': True,
                'pinned_linux_not_booted': True}
    finally:
        for handle in list(handles.values()) + backing:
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
    for start, fd, target in itertools.product((False, True), (0, 7, 1, 8), (0, 7, 1, 8)):
        q, state = request(HIGH | fd, HIGH | target, HIGH | COMMAND), layout().encode()
        buffers = [Buffer(q, True, start), Buffer(FILL, False, start), Buffer(state, True, start)]
        try:
            result = function(*(x for b in buffers for x in (b.ptr, b.length)))
            assert (result, C.string_at(buffers[1].ptr, 96), C.string_at(buffers[2].ptr, 8992)) == expected(q, FILL, state)
            assert C.string_at(buffers[0].ptr, 128) == q
            calls += 1
        finally:
            for b in buffers:
                b.close()
    unused = mmap.mmap(-1, page)
    invalid = C.addressof(C.c_char.from_buffer(unused))
    assert libc.mprotect(invalid, page, 0) == 0
    try:
        for q, value in ((request(8, 0), -9), (request(U64, 0), -9),
                         (request(0, 0, command=3), -95), (request(0, 0, nr=HIGH | 72), -38)):
            qb, rb = Buffer(q, True), Buffer(FILL)
            try:
                assert function(qb.ptr, 128, rb.ptr, 96, invalid, 8992) == 0
                assert C.string_at(rb.ptr, 96) == normalized(value)
                calls += 1
            finally:
                qb.close(); rb.close()
        for sizes in ((127, 96, 8992), (128, 95, 8992), (128, 96, 8991), (128, 96, 9024)):
            assert function(invalid, sizes[0], invalid, sizes[1], invalid, sizes[2]) == 1
            calls += 1
    finally:
        assert libc.mprotect(invalid, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        unused.close()
    return {'status': 'PASS', 'calls': calls, 'exact_start_end_guards': True,
            'readonly_request_and_complete_state': True, 'inaccessible_early_refusals': True}


def mutations(source):
    normal = layout().encode()
    independent = Model()
    independent.operate(0, 1, 3); independent.operate(0, 1, 3)
    same_inode = independent.encode()
    corrupt = with_word(normal, 4888, 4097)
    cases = {
        'full-width-command': ('command_mask:u64 = const() {"value":4294967295}', 'command_mask:u64 = const() {"value":18446744073709551615}', request(command=HIGH | COMMAND), normal),
        'full-width-primary-fd': ('descriptor_fd:u64 = bit.and(descriptor_raw,descriptor_mask)', 'descriptor_fd:u64 = bit.or(descriptor_raw,descriptor_raw)', request(HIGH, 7), normal),
        'full-width-secondary-fd': ('second_fd:u64 = bit.and(second_raw,second_mask)', 'second_fd:u64 = bit.or(second_raw,second_raw)', request(0, HIGH | 7), normal),
        'wrong-secondary-register': ('second_at:u64 = const() {"value":40}', 'second_at:u64 = const() {"value":24}', request(0, 1), same_inode),
        'all-live-fds-alias': ('identity_same:bool = compare.eq(iobj,iother)', 'identity_same:bool = const() {"value":true}', request(0, 1), same_inode),
        'distinct-aliases-false': ('identity_same:bool = compare.eq(iobj,iother)', 'identity_same:bool = const() {"value":false}', request(0, 7), normal),
        'closed-target-false': ('branch target_present identity(tr,tobj,target_object) badfd(tr)', 'jump identity(tr,tobj,target_object)', request(0, 1), normal),
        'skip-graph': ('branch graph_valid second(gq,gr,gs,gobj) internal(gr)', 'jump second(gq,gr,gs,gobj)', request(0, 7), corrupt),
        'wrong-badfd-errno': ('badfd_value:u64 = const() {"value":18446744073709551607}', 'badfd_value:u64 = const() {"value":18446744073709551594}', request(8, 0), normal),
        'write-state-tail': ('block second(sq:readbuf,sr:mutbuf,ss:mutbuf,sobj:u64)\n', 'block second(sq:readbuf,sr:mutbuf,ss:mutbuf,sobj:u64)\n  dirty_at:usize = const() {"value":8991}\n  dirty_byte:u8 = const() {"value":0}\n  _ = buffer.store(ss,dirty_at,dirty_byte)\n', request(0, 7), with_word(normal, 8984, U64)),
        'inode-identity-instead-of-ofd': (
            'branch target_present identity(tr,tobj,target_object) badfd(tr)',
            'branch target_present compare_inodes(tr,ts,tobj,target_object) badfd(tr)\n'
            'block compare_inodes(ci_reply:mutbuf,ci_state:mutbuf,ci_obj:u64,ci_other:u64)\n'
            '  inode_left_base:u64 = call(ci_obj) {"function":"dq_ofd_base"}\n'
            '  inode_right_base:u64 = call(ci_other) {"function":"dq_ofd_base"}\n'
            '  inode_field_at:u64 = const() {"value":8}\n'
            '  inode_left:u64 = call(ci_state,inode_left_base,inode_field_at) {"function":"dq_field"}\n'
            '  inode_right:u64 = call(ci_state,inode_right_base,inode_field_at) {"function":"dq_field"}\n'
            '  jump identity(ci_reply,inode_left,inode_right)',
            request(0, 1), same_inode),
        'leave-reply-tail': ('start__clear:u32 = call(start__r) {"function":"dq_clear_reply"}',
                             'start__clear:u32 = const() {"value":0}', request(0, 7), normal),
    }
    result = {}
    text = source.decode()
    for name, (old, new, q, state) in cases.items():
        assert text.count(old) == 1, (name, old)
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
    retained = {'owner': 'vfs_open_owner', 'install': 'vfs_fd_lifecycle',
                'dup': 'vfs_fd_duplicate_lowest', 'close': 'vfs_fd_final_close',
                'ram': 'vfs_ram_file', 'pram': 'vfs_ram_file_pwrite'}
    paths = {SOURCE, ORIGINAL, compiler, ROOT / 'compatibility/hia-toolchain-lock.json',
             ROOT / 'tools/vfs_native_dupfd_query_syscalls.mk'}
    paths.update(ROOT / 'src' / (name + '.hepta') for name in retained.values())
    paths.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values())
                 if getattr(m, '__file__', None) and Path(m.__file__).resolve().is_relative_to(ROOT))
    inputs = {str(p): sha(p.read_bytes()) for p in sorted(paths)}
    for path in sorted(paths):
        if path.is_relative_to(ROOT):
            dest = output / 'inputs' / path.relative_to(ROOT)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(path.read_bytes())
    programs = {'python': Path(sys.executable).resolve(),
                **{n: Path(shutil.which(n)).resolve() for n in ('ld', 'nm', 'objdump')}}
    execution = {n: {'path': str(p), 'sha256': sha(p.read_bytes())} for n, p in programs.items()}
    report = {'schema': 'heptakernel.native-vfs-dupfd-query.v1', 'status': 'FAIL',
              'full_linux_acceptance': 'HOLD', 'guest_executions': 0,
              'source_binding': binding(), 'inputs': inputs, 'execution_tools': execution,
              'linux_reference_source': {
                  'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
                  'path': 'fs/fcntl.c', 'git_blob': '9b71bc9d71d1591c16ed106384d6f07a18883d05'},
              'controls': {}}
    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    def build(source, name):
        (output / (name + '.hepta')).write_bytes(source)
        data = compile_hia(compiler, source)
        assert data == compile_hia(compiler, source)
        obj, library = output / (name + '.o'), output / (name + '.so')
        obj.write_bytes(data)
        subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(library), str(obj)], check=True)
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
        function, report['native'] = build(source, 'dupfd-query')
        report['campaign'] = campaign(function)
        save()
        functions = {}
        report['retained_native_objects'] = {}
        for name, filename in retained.items():
            functions[name], report['retained_native_objects'][name] = build(
                (ROOT / 'src' / (filename + '.hepta')).read_bytes(), 'retained-' + name)
        report['persistent'] = persistent(function, functions)
        report['stale_io'] = stale_io(function, functions)
        report['linux'] = linux_campaign(function)
        save()
        worker = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                                 '--guard-worker', str(output / 'dupfd-query.so')],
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
            actual, wanted = invoke(mutant, q, FILL, state), expected(q, FILL, state)
            assert actual != wanted, name
            report['controls'][name] = {'status': 'DETECTED', 'normally_returned': True,
                                       'native': metadata, 'actual_result': signed(get(actual[1])),
                                       'expected_result': signed(get(wanted[1])),
                                       'actual_reply_hex': actual[1].hex(),
                                       'expected_reply_hex': wanted[1].hex(),
                                       'actual_state_sha256': sha(actual[2]),
                                       'expected_state_sha256': sha(wanted[2])}
            save()
        del report['active_control']
        assert inputs == {str(p): sha(p.read_bytes()) for p in sorted(paths)}
        assert execution == {n: {'path': str(p), 'sha256': sha(p.read_bytes())} for n, p in programs.items()}
        report.update(status='PASS', all_inputs_reread=True)
    except BaseException as exc:
        report['error'] = repr(exc)
        raise
    finally:
        save()
    print(json.dumps({'status': report['status'], 'directed': report['campaign']['calls'],
                      'persistent': report['persistent']['calls'], 'stale_io': report['stale_io']['calls'],
                      'linux_calls': report['linux']['matching_calls'],
                      'linux_probes': report['linux']['descriptor_probe_calls'],
                      'guards': report['guards']['calls'], 'controls': len(report['controls'])}))


if __name__ == '__main__':
    main()
