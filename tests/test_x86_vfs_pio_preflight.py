#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Readonly native positional admission, independent state oracle and Linux."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import itertools
import json
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from test_pmm_multi_arena import COMPILER_SHA, text_bytes
from test_guest_open_native import get, signed, words
from test_x86_vfs_io_syscalls import BASE, HIGH, PAGE, layout, invoke as old_invoke
from test_x86_vfs_exec_io_syscalls import state_of, with_word, USER_MAX, POSITION_MAX
from test_x86_vfs_exec_pio_syscalls import saved
from test_x86_vfs_truncate_syscalls import graph_valid, pin_valid, active_writer
from vfs_pio_preflight_support import SOURCE, ENTRY, binding, retained, sha
import bootstrap_hia_link_views as bootstrap
import build_hia_vfs_linked_io as strict

U64 = (1 << 64) - 1


def request(fd=0, address=BASE, count=3, nr=17, offset=1, context=0):
    return saved(nr, fd, address, count, offset) + words(context)


def expected(q, state):
    """Decode the complete canonical graph; do not call native helpers."""
    if len(q) != 136 or len(state) != 9024:
        return -5
    nr, fd, address, count, offset = (get(q, at) for at in (0, 24, 32, 40, 64))
    nr &= 0xffffffff
    if nr not in (17, 18):
        return -38
    if offset > POSITION_MAX:
        return -22
    fd &= 0xffffffff
    if fd >= 8:
        return -9
    _, obj, mode, reserved = get(state, 32 * fd, 4)
    if reserved or mode > 3 or (mode == 0) != (obj == 0):
        return -5
    if not mode & (1 if nr == 17 else 2):
        return -9
    if address + count > USER_MAX:
        return -14
    if count > 4096 or offset + count > POSITION_MAX:
        return -22
    if not graph_valid(state) or not pin_valid(state) or active_writer(state):
        return -5
    _, inode, _, _, append, _ = get(state, 384 + 48 * (obj - 1), 6)
    generation, size = get(state, 768 + 4112 * (inode - 1), 2)
    if nr == 17:
        return min(count, max(size - offset, 0))
    position = size if append else offset
    amount = min(count, max(4096 - position, 0))
    if count and not amount:
        return -28
    if amount and generation == U64:
        return -5
    return amount


def load(library, views=2, bits=64):
    lib = C.CDLL(str(library))
    fn = getattr(lib, ENTRY if views == 2 else 'f0')
    fn.argtypes = [C.c_void_p, C.c_size_t] * views
    fn.restype = C.c_uint64 if bits == 64 else C.c_uint32
    fn.library = lib
    return fn


def call(fn, q, state):
    args, buffers = [], []
    for value in (q, state):
        before = b'G' * 32 + bytes(value) + b'Z' * 32
        memory = C.create_string_buffer(before, len(before))
        buffers.append((memory, before))
        args.extend((C.addressof(memory) + 32, len(value)))
    result = signed(fn(*args))
    assert all(memory.raw == before for memory, before in buffers), 'admission wrote storage'
    return result


def cases():
    for nr, mode, append, offset, count, address in itertools.product(
            (17, 18), (1, 2, 3), (0, 1024),
            (0, 5, 4095, 4096, POSITION_MAX, POSITION_MAX + 1, U64),
            (0, 1, 7, 4096, 4097, U64), (0, BASE, BASE + 4095, USER_MAX, USER_MAX + 1)):
        yield 'bounds-permission-append', request(HIGH, address, count, HIGH | nr, offset, U64), state_of(layout(mode, append, 5))
    for fd, ofd, inode, nr, active in itertools.product(range(8), (0, 3, 7), (0, 1), (17, 18), (0, 1, 2)):
        model = layout(3, 1024 if ofd == 3 else 0, POSITION_MAX, 6, ofd, inode, fd, (fd + 3) % 8)
        yield 'all-owner-identities-and-pin', request(HIGH | fd, count=5, nr=nr, offset=2), state_of(model, active)
    good = state_of(layout())
    for at, value, nr, address, fd in itertools.product(
            (0, 8, 16, 24, 56, 256, 264, 384, 392, 400, 408, 416, 424, 440,
             776, 4888, 8992, 9000, 9008, 9016), (0, 9, U64), (17, 18),
            (BASE, USER_MAX + 1), (0, 8)):
        yield 'corrupt-state-and-error-order', request(fd, address, nr=nr), with_word(good, at, value)
    for og, ig, nr, count, offset in itertools.product(
            (0, U64 - 1, U64), (0, U64 - 1, U64), (17, 18), (0, 1), (0, 6, 4096)):
        state = with_word(with_word(good, 384, og), 768, ig)
        yield 'independent-generation-headroom', request(count=count, nr=nr, offset=offset), state
    for size, cursor, nr, offset, count in itertools.product(
            (0, 1, 6, 4096), (0, POSITION_MAX), (17, 18), (0, 6, 4095), (0, 1, 7)):
        yield 'eof-and-shared-cursor-independence', request(count=count, nr=nr, offset=offset), state_of(layout(cursor=cursor, size=size))
    for nr, fd, offset in itertools.product(
            (0, 1, 17, 18, 19, 0x40000011, HIGH | 17, HIGH | 18, U64),
            (0, 8, U64), (0, POSITION_MAX + 1)):
        yield 'low32-and-negative-offset-order', request(fd, nr=nr, offset=offset), good
    for nr, fd, offset, address in itertools.product((17, 18), (0, 8), (POSITION_MAX, U64), (BASE, USER_MAX + 1)):
        yield 'crossed-offset-fd-address-and-graph', request(fd, address, 1, nr, offset), with_word(good, 56, 1)
    for qlen in (0, 1, 48, 128, 135, 137, 224):
        yield 'exact-request-shape', request()[:qlen].ljust(qlen, b'Q'), good
    for slen in (0, 1, 256, 8992, 9023, 9025):
        yield 'exact-state-shape', request(), good[:slen].ljust(slen, b'S')


def campaign(fn, prior, output):
    groups, results, total, prior_calls = {}, {}, 0, 0
    with gzip.open(output / 'complete-call-observations.jsonl.gz', 'wt', encoding='utf-8') as trace:
        for group, q, state in cases():
            wanted = expected(q, state); actual = call(fn, q, state)
            assert actual == wanted, (group, actual, wanted, q.hex())
            compared = False
            if len(q) == 136 and len(state) == 9024 and get(q) & 0xffffffff in (17, 18):
                address, count = get(q, 32), get(q, 40)
                if count == 0 or BASE <= address and address + count <= BASE + 4096:
                    original = bytearray(q[:128]); struct.pack_into('<Q', original, 0, get(q) & 0xffffffff)
                    value, _, after = old_invoke(prior, bytes(original), PAGE, state)
                    assert actual == value, ('retained positional owner', group, actual, value)
                    assert after[:768] == state[:768] and after[8992:] == state[8992:]
                    prior_calls += 1; compared = True
            trace.write(json.dumps(dict(group=group, request=q.hex(), state=state.hex(),
                                       expected=wanted, actual=actual, entire_storage_unchanged=True,
                                       retained_owner_compared=compared), sort_keys=True) + '\n')
            total += 1; groups[group] = groups.get(group, 0) + 1
            results[str(actual)] = results.get(str(actual), 0) + 1
    return dict(calls=total, groups=groups, results=results, retained_owner_comparisons=prior_calls,
                complete_request_state_and_four_canaries_unchanged=True,
                context_suffix_never_used_for_admission=True)


def guards(library):
    fn = load(library); libc = C.CDLL(None)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    page = mmap.PAGESIZE
    class Buffer:
        def __init__(self, data, start):
            self.length = len(data); pages = (len(data) + page - 1) // page
            self.mapping = mmap.mmap(-1, (pages + 2) * page)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            self.pointer = self.base + page if start else self.base + (pages + 1) * page - len(data)
            self.total = (pages + 2) * page
            C.memmove(self.pointer, data, len(data))
            assert libc.mprotect(self.base, self.total, 0) == 0
            assert libc.mprotect(self.base + page, pages * page, mmap.PROT_READ) == 0
        def close(self):
            assert libc.mprotect(self.base, self.total, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()
    calls = 0
    for start, nr, offset, fd in itertools.product((False, True), (17, 18), (0, POSITION_MAX, U64), (0, 8)):
        q, state = request(fd, nr=nr, offset=offset, context=U64), state_of(layout())
        qb, sb = Buffer(q, start), Buffer(state, start)
        try:
            assert signed(fn(qb.pointer, 136, sb.pointer, 9024)) == expected(q, state)
            assert C.string_at(qb.pointer, 136) == q and C.string_at(sb.pointer, 9024) == state
            calls += 1
        finally:
            qb.close(); sb.close()
    inaccessible = mmap.mmap(-1, page); bad = C.addressof(C.c_char.from_buffer(inaccessible))
    assert libc.mprotect(bad, page, 0) == 0
    try:
        for qlen, slen in ((0, 9024), (135, 9024), (137, 9024), (136, 0), (136, 9023), (136, 9025)):
            assert signed(fn(bad, qlen, bad, slen)) == -5; calls += 1
        for nr, fd, offset, wanted in ((0, 0, 0, -38), (17, 8, 0, -9), (18, 0, U64, -22), (18, U64, U64, -22)):
            qb = Buffer(request(fd, nr=nr, offset=offset), False)
            try:
                assert signed(fn(qb.pointer, 136, bad, 9024)) == wanted; calls += 1
            finally:
                qb.close()
        for nr in (17, 18):
            q, state = request(address=bad, nr=nr, context=bad), state_of(layout())
            assert bad + 3 <= USER_MAX and call(fn, q, state) == 3; calls += 1
    finally:
        assert libc.mprotect(bad, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        inaccessible.close()
    for nr in (17, 18):
        memory = mmap.mmap(-1, 2 * page); address = C.addressof(C.c_char.from_buffer(memory))
        q, state = request(nr=nr), state_of(layout()); sb = Buffer(state, False)
        C.memmove(address + page - 128, q[:128], 128)
        assert libc.mprotect(address, page, mmap.PROT_READ) == 0
        assert libc.mprotect(address + page, page, 0) == 0
        try:
            assert signed(fn(address + page - 128, 136, sb.pointer, 9024)) == 3
            assert C.string_at(sb.pointer, 9024) == state; calls += 1
        finally:
            sb.close(); assert libc.mprotect(address, 2 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            memory.close()
    return dict(calls=calls, readonly_exact_boundaries=24, inaccessible_shapes=6,
                inaccessible_state_early_refusals=4, inaccessible_user_and_context=2,
                inaccessible_actual_context_suffix=2, readonly_state_and_request=True)


def linux_comparisons(fn, output):
    libc = C.CDLL(None, use_errno=True); syscall = libc.syscall; syscall.restype = C.c_long
    memory = C.create_string_buffer(4096); pointer = C.addressof(memory)
    assert pointer + 4096 <= USER_MAX
    payload = bytes((17 * i + 3) & 255 for i in range(4096))
    user = bytes((23 * i + 71) & 255 for i in range(4096)); rows = []
    with tempfile.TemporaryDirectory(prefix='heptakernel-pio-admission-') as directory:
        path = Path(directory) / 'payload'
        for nr, mode, append, size, offset, count, high in itertools.product(
                (17, 18), (1, 2, 3), (0, 1024), (0, 6, 64), (0, 5, 31), (0, 1, 7), (0, HIGH)):
            path.write_bytes(payload[:size])
            flags = {1: os.O_RDONLY, 2: os.O_WRONLY, 3: os.O_RDWR}[mode] | (os.O_APPEND if append else 0)
            fd = os.open(path, flags)
            try:
                cursor = 123; os.lseek(fd, cursor, os.SEEK_SET)
                C.memmove(pointer, user, len(user))
                q = request(high, pointer, count, high | nr, offset)
                state = state_of(layout(mode, append, cursor, size))
                admission = call(fn, q, state)
                C.set_errno(0)
                value = syscall(C.c_ulonglong(high | nr), C.c_ulonglong(high | fd),
                                C.c_void_p(pointer), C.c_ulonglong(count), C.c_ulonglong(offset))
                actual = -C.get_errno() if value == -1 else value
                assert admission == actual, (nr, mode, append, size, offset, count, high, admission, actual)
                assert os.lseek(fd, 0, os.SEEK_CUR) == cursor
                copied = max(actual, 0)
                expected_user = bytearray(user); expected_file = bytearray(payload[:size])
                if nr == 17:
                    expected_user[:copied] = payload[offset:offset + copied]
                elif copied:
                    position = size if append else offset
                    expected_file.extend(bytes(max(0, position + copied - len(expected_file))))
                    expected_file[position:position + copied] = user[:copied]
                assert memory.raw == bytes(expected_user) and path.read_bytes() == bytes(expected_file)
                rows.append(dict(nr=nr, mode=mode, append=append, size=size, offset=offset,
                                 count=count, high_register_bits=high, native_request=q.hex(),
                                 state_sha256=sha(state), linux_descriptor=fd,
                                 native_result=admission, linux_result=actual, linux_cursor=cursor,
                                 linux_complete_file=bytes(expected_file).hex(),
                                 linux_user_sha256=sha(memory.raw), native_storage_unchanged=True))
            finally:
                os.close(fd)
    (output / 'linux-observations.json').write_text(json.dumps(rows, sort_keys=True, indent=2) + '\n')
    return dict(calls=len(rows), all_results_equal=True, host_kernel=os.uname().release,
                all_linux_user_bytes_file_bytes_and_cursors_checked=True,
                full_linux_acceptance='HOLD', native_fault_recovery_tested=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(args.guard_worker))); return
    compiler = args.compiler.resolve(); output = args.output.resolve()
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    views_dir = args.views_compiler_dir.resolve()
    views_qualification = bootstrap.validate_compiler(views_dir)
    views_compiler = views_dir / 'compiler-rebuilt-2'
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-pio-preflight.v1', status='FAIL',
                  full_linux_acceptance='HOLD', guest_executions=0, linux_syscalls=0,
                  source_binding=binding(), compiler_sha256=COMPILER_SHA,
                  views_qualification=views_qualification)
    paths = {SOURCE, retained.SOURCE, ROOT / 'compatibility/hia-toolchain-lock.json',
             ROOT / 'src/hia_view_prelink.hepta', ROOT / 'tools/vfs_pio_preflight.mk'}
    for module in tuple(sys.modules.values()):
        path = getattr(module, '__file__', None)
        if not path or not Path(path).resolve().is_relative_to(ROOT):
            continue
        paths.add(Path(path).resolve())
        paths.update(v.resolve() for v in vars(module).values()
                     if isinstance(v, Path) and v.is_file() and v.resolve().is_relative_to(ROOT))
    report['inputs'] = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
    for p in paths:
        target = output / 'inputs' / p.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(p.read_bytes())
    report['execution_tools'] = {
        n: dict(path=str(p), sha256=sha(p.read_bytes()))
        for n, p in {'python': Path(sys.executable).resolve(), **{
            n: Path(shutil.which(n)).resolve() for n in ('ld', 'nm', 'objcopy')}}.items()}
    loaded = []
    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    def build(source, name, views=2, bits=64):
        (output / (name + '.hepta')).write_bytes(source)
        outputs = []
        producer = views_compiler if views == 2 else compiler
        for index in (1, 2):
            process = subprocess.run([str(producer)], input=source, env={'PATH': ''}, capture_output=True, timeout=30)
            (output / f'{name}.compile-{index}.stdout').write_bytes(process.stdout)
            (output / f'{name}.compile-{index}.stderr').write_bytes(process.stderr)
            assert process.returncode == 0 and process.stdout[:4] == b'\x7fELF', (name, process.returncode, process.stderr)
            outputs.append(process.stdout)
        assert outputs[0] == outputs[1]
        obj, lib = output / (name + '.o'), output / (name + '.so')
        obj.write_bytes(outputs[0])
        native_link = None
        if views == 2:
            link_output = output / (name + '-link'); link_output.mkdir()
            native_link = strict.admit_and_link(compiler, link_output, [obj], ENTRY,
                                               expected_object_sha256=[sha(outputs[0])])
            lib = Path(native_link['linked']['path'])
        else:
            subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(lib), str(obj)], check=True)
        assert not subprocess.check_output(['nm', '-u', str(obj)]).strip()
        text = text_bytes(obj); assert text_bytes(lib) == text
        function = load(lib, views, bits)
        linked_elf = strict.elf(lib.read_bytes())
        symbol = ENTRY if views == 2 else 'f0'
        symbol_offset = linked_elf['symbols'][symbol]['value'] - linked_elf['sections']['.text']['address']
        address = C.cast(function, C.c_void_p).value - symbol_offset
        assert C.string_at(address, len(text)) == text
        loaded.append((function, address, text))
        return function, dict(source_sha256=sha(source), object_sha256=sha(outputs[0]),
                             shared_sha256=sha(lib.read_bytes()), text_sha256=sha(text), text_bytes=len(text),
                             empty_PATH_identical_compiles=2, entire_loaded_text_compared=True,
                             compiler_sha256=sha(producer.read_bytes()), sealed_native_link=native_link,
                             library=str(lib))
    try:
        save()
        fn, report['native'] = build(SOURCE.read_bytes(), 'pio-preflight')
        prior, report['original_owner'] = build(retained.SOURCE.read_bytes(), 'retained-positional', 3, 32)
        report['campaign'] = campaign(fn, prior, output)
        worker = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                                 '--guard-worker', report['native']['library']],
                                capture_output=True, text=True, timeout=30)
        (output / 'guards.stdout').write_text(worker.stdout)
        (output / 'guards.stderr').write_text(worker.stderr)
        assert worker.returncode == 0, (worker.returncode, worker.stderr)
        report['guards'] = json.loads(worker.stdout)
        report['linux'] = linux_comparisons(fn, output)
        report['linux_syscalls'] = report['linux']['calls']
        report['controls'] = controls(build, output)
        assert all(C.string_at(address, len(text)) == text for _, address, text in loaded)
        assert all(sha((ROOT / p).read_bytes()) == wanted for p, wanted in report['inputs'].items())
        report['status'] = 'PASS'; report['full_loaded_text_unchanged'] = True
        print(json.dumps({k: report[k] for k in ('status', 'campaign', 'guards', 'linux', 'controls')}))
    except BaseException as exc:
        report['exception'] = repr(exc); raise
    finally:
        save()


def controls(build, output):
    source = SOURCE.read_bytes(); good = state_of(layout())
    specs = [
        ('ignore-low32-number', b'number_mask:u64 = const() {"value":4294967295}',
         b'number_mask:u64 = const() {"value":18446744073709551615}', request(nr=HIGH | 17), good),
        ('skip-negative-offset', b'positive:bool = compare.le(so,signedmax)',
         b'positive:bool = const() {"value":true}', request(offset=U64, count=0), good),
        ('skip-permission', b'route_good:bool = compare.eq(route_error,route_zero)',
         b'route_good:bool = const() {"value":true}', request(), state_of(layout(mode=2))),
        ('skip-numeric', b'range_numeric:bool = call(range_address,range_count) {"function":"pio_user_range"}',
         b'range_numeric:bool = const() {"value":true}', request(address=USER_MAX + 1, count=0), good),
        ('skip-count-limit', b'bounded:bool = compare.le(rc,limit)',
         b'bounded:bool = const() {"value":true}', request(count=4097, offset=0), good),
        ('skip-offset-overflow', b'nowrap:bool = compare.le(rc,remaining)',
         b'nowrap:bool = const() {"value":true}', request(count=1, offset=POSITION_MAX), good),
        ('skip-graph', b'state_valid:bool = call(state_s) {"function":"lc_state_valid"}',
         b'state_valid:bool = const() {"value":true}', request(), with_word(good, 56, 1)),
        ('skip-pin', b'pin_good:bool = call(pin_s) {"function":"eio_pin_valid"}',
         b'pin_good:bool = const() {"value":true}', request(), with_word(good, 8992, 0)),
        ('skip-active-writer', b'writers_busy:bool = call(writers_s,writers_inode) {"function":"eio_writable"}',
         b'writers_busy:bool = const() {"value":false}', request(), state_of(layout(), 1)),
        ('wrong-offset-register', b'number_offset_at:usize = const() {"value":64}',
         b'number_offset_at:usize = const() {"value":40}', request(offset=5), good),
        ('require-ofd-headroom', b'decide_zero:u64 = const() {"value":0}',
         b'decide_zero:u64 = const() {"value":18446744073709551615}', request(), good),
        ('apply-append-to-pread', b'result_appending:bool = bool.and(result_writing,result_append)',
         b'result_appending:bool = bool.or(result_writing,result_append)', request(offset=0), state_of(layout(append=1024))),
        ('ignore-pwrite-append', b'result_appending:bool = bool.and(result_writing,result_append)',
         b'result_appending:bool = const() {"value":false}', request(nr=18, offset=4095), state_of(layout(append=1024))),
        ('require-inode-headroom-for-pread', b'generation_inodeok:bool = bool.or(generation_read,generation_igok)',
         b'generation_inodeok:bool = bool.and(generation_read,generation_igok)', request(), with_word(good, 768, U64)),
        ('skip-inode-generation', b'generation_okay:bool = bool.or(generation_empty,generation_both)',
         b'generation_okay:bool = const() {"value":true}', request(nr=18), with_word(good, 768, U64)),
        ('narrow-error', b'fault_result:u64 = const() {"value":18446744073709551602}',
         b'fault_result:u64 = const() {"value":4294967282}', request(address=USER_MAX + 1), good),
    ]
    rows = []
    for name, before, after, q, state in specs:
        assert source.count(before) == 1, name
        function, identity = build(source.replace(before, after), 'control-' + name)
        wanted = expected(q, state); actual = call(function, q, state)
        assert actual != wanted, (name, actual, wanted)
        rows.append(dict(name=name, result='DETECTED', normally_returned=True,
                         actual=actual, expected=wanted, native=identity, request=q.hex(), state=state.hex()))
    (output / 'controls.json').write_text(json.dumps(rows, sort_keys=True, indent=2) + '\n')
    return dict(normally_returning_compiled_controls=len(rows), all_detected=True)


if __name__ == '__main__':
    main()
