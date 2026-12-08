#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only native admission before any faultable user read or publication."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from test_pmm_multi_arena import COMPILER_SHA, compile_hia, text_bytes
from test_guest_open_native import get, signed, words
from test_x86_vfs_io_syscalls import BASE, HIGH, PAGE, saved, layout, invoke as old_invoke
from test_x86_vfs_exec_io_syscalls import state_of, with_word, USER_MAX, POSITION_MAX
from test_x86_vfs_truncate_syscalls import graph_valid, pin_valid, active_writer
from vfs_write_preflight_support import SOURCE, ENTRY, binding, retained, sha
import bootstrap_hia_link_views as bootstrap
import build_hia_vfs_linked_io as strict

U64 = (1 << 64) - 1


def request(fd=0, address=BASE, count=3, nr=1, context=0):
    return saved(nr, fd, address, count) + words(context)


def expected(q, state):
    """Byte-graph and integer oracle; it does not call native helpers."""
    if len(q) != 136 or len(state) != 9024:
        return -5
    nr, fd, address, count = (get(q, at) for at in (0, 24, 32, 40))
    if nr & 0xffffffff != 1:
        return -38
    fd &= 0xffffffff
    if fd >= 8:
        return -9
    _, obj, mode, reserved = get(state, 32 * fd, 4)
    if reserved or mode > 3 or (mode == 0) != (obj == 0):
        return -5
    if not mode & 2:
        return -9
    if address + count > USER_MAX:
        return -14
    if count > 4096:
        return -22
    if not graph_valid(state) or not pin_valid(state) or active_writer(state):
        return -5
    generation, inode, cursor, _, append, _ = get(state, 384 + 48 * (obj - 1), 6)
    if cursor + count > POSITION_MAX:
        return -22
    inode_generation, size = get(state, 768 + 4112 * (inode - 1), 2)
    position = size if append else cursor
    amount = min(count, max(4096 - position, 0))
    if count and not amount:
        return -28
    if amount and U64 in (generation, inode_generation):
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
    assert all(memory.raw == before for memory, before in buffers), 'preflight wrote storage'
    return result


def cases():
    for mode, append, cursor, count, address in itertools.product(
            (1, 2, 3), (0, 1024), (0, 5, 4095, 4096, POSITION_MAX),
            (0, 1, 7, 4096, 4097, U64), (0, BASE, BASE + 4095, USER_MAX, USER_MAX + 1)):
        yield 'bounds-permission-and-append', request(HIGH, address, count, HIGH | 1, U64), state_of(layout(mode, append, cursor))
    for fd, ofd, inode, active, count in itertools.product(range(8), (0, 3, 7), (0, 1), (0, 1, 2), (0, 5)):
        model = layout(3, 1024 if ofd == 3 else 0, 2, 6, ofd, inode, fd, (fd + 3) % 8)
        yield 'identity-and-exec-pin', request(HIGH | fd, count=count), state_of(model, active)
    good = state_of(layout())
    for at, value, address, fd in itertools.product(
            (0, 8, 16, 24, 256, 264, 384, 392, 400, 408, 416, 424,
             440, 776, 4888, 8992, 9000, 9008, 9016),
            (0, 9, U64), (BASE, USER_MAX + 1), (0, 8)):
        yield 'corrupt-state-and-precedence', request(fd, address), with_word(good, at, value)
    for at, generation, cursor, count in itertools.product((384, 768), (0, U64 - 1, U64), (0, 4096), (0, 1)):
        state = with_word(state_of(layout(cursor=cursor)), at, generation)
        yield 'generation-and-noop', request(count=count), state
    for nr, fd in itertools.product((0, 2, 8, 0x40000001, U64, HIGH | 1, HIGH | 0xffffffff), (0, 8, U64)):
        yield 'low32-number-and-fd', request(fd, nr=nr), good
    for qlen in (0, 1, 48, 128, 135, 137, 224):
        yield 'exact-request-shape', request()[:qlen].ljust(qlen, b'Q'), good
    for slen in (0, 1, 256, 8992, 9023, 9025):
        yield 'exact-state-shape', request(), good[:slen].ljust(slen, b'S')


def campaign(fn, prior, output):
    groups, result_counts, total, retained_calls = {}, {}, 0, 0
    with gzip.open(output / 'complete-call-observations.jsonl.gz', 'wt', encoding='utf-8') as trace:
        for group, q, state in cases():
            wanted = expected(q, state)
            actual = call(fn, q, state)
            assert actual == wanted, (group, actual, wanted, q.hex())
            compared = False
            if len(q) == 136 and len(state) == 9024 and get(q) & 0xffffffff == 1:
                address, count = get(q, 32), get(q, 40)
                if count == 0 or BASE <= address and address + count <= BASE + 4096:
                    original = bytearray(q[:128]); struct.pack_into('<Q', original, 0, 1)
                    value, _, after = old_invoke(prior, bytes(original), PAGE, state)
                    assert actual == value, ('retained owner comparison', group, actual, value)
                    assert after[8992:] == state[8992:]
                    retained_calls += 1; compared = True
            trace.write(json.dumps(dict(group=group, request=q.hex(), state=state.hex(),
                                       expected=wanted, actual=actual, entire_storage_unchanged=True,
                                       retained_owner_compared=compared), sort_keys=True) + '\n')
            total += 1; groups[group] = groups.get(group, 0) + 1
            result_counts[str(actual)] = result_counts.get(str(actual), 0) + 1
    return dict(calls=total, groups=groups, results=result_counts,
                retained_owner_comparisons=retained_calls,
                complete_request_state_and_four_canaries_unchanged=True,
                context_suffix_never_used_for_admission=True)


def guards(library):
    fn = load(library)
    libc = C.CDLL(None); libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    page = mmap.PAGESIZE
    class Buffer:
        def __init__(self, data, at_start):
            self.length = len(data); pages = (self.length + page - 1) // page
            self.mapping = mmap.mmap(-1, (pages + 2) * page)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            self.pointer = self.base + page if at_start else self.base + (pages + 1) * page - self.length
            self.total = (pages + 2) * page
            C.memmove(self.pointer, data, self.length)
            assert libc.mprotect(self.base, self.total, 0) == 0
            assert libc.mprotect(self.base + page, pages * page, mmap.PROT_READ) == 0
        def close(self):
            assert libc.mprotect(self.base, self.total, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()
    count = 0
    for at_start, fd, address, n in itertools.product((False, True), (0, 8), (BASE, USER_MAX + 1), (0, 3)):
        q, state = request(fd, address, n, HIGH | 1, U64), state_of(layout())
        qb, sb = Buffer(q, at_start), Buffer(state, at_start)
        try:
            assert signed(fn(qb.pointer, len(q), sb.pointer, len(state))) == expected(q, state)
            assert C.string_at(qb.pointer, len(q)) == q and C.string_at(sb.pointer, len(state)) == state
            count += 1
        finally:
            qb.close(); sb.close()
    inaccessible = mmap.mmap(-1, page)
    bad = C.addressof(C.c_char.from_buffer(inaccessible))
    assert libc.mprotect(bad, page, 0) == 0
    try:
        for qlen, slen in ((0, 9024), (135, 9024), (137, 9024), (136, 0), (136, 9023), (136, 9025)):
            assert signed(fn(bad, qlen, bad, slen)) == -5
            count += 1
        for nr, fd, result in ((0, 0, -38), (1, 8, -9), (HIGH | 1, U64, -9)):
            qb = Buffer(request(fd, nr=nr), False)
            try:
                assert signed(fn(qb.pointer, 136, bad, 9024)) == result
                count += 1
            finally:
                qb.close()
        # Neither the source address nor the internal context suffix is read.
        assert bad + 3 <= USER_MAX
        q, state = request(address=bad, context=bad), state_of(layout())
        assert call(fn, q, state) == 3
        count += 1
    finally:
        assert libc.mprotect(bad, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        inaccessible.close()
    return dict(calls=count, readonly_exact_boundaries=16, inaccessible_shape_calls=6,
                inaccessible_state_early_refusals=3, inaccessible_user_and_context_probe=1,
                readonly_state_and_request=True)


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
    report = dict(schema='heptakernel.native-vfs-write-preflight.v1', status='FAIL',
                  full_linux_acceptance='HOLD', guest_executions=0, linux_syscalls=0,
                  source_binding=binding(), compiler_sha256=COMPILER_SHA,
                  views_qualification=views_qualification)
    paths = {SOURCE, retained.SOURCE, ROOT / 'compatibility/hia-toolchain-lock.json',
             ROOT / 'src/hia_view_prelink.hepta', ROOT / 'tools/vfs_write_preflight.mk'}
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
        fn, report['native'] = build(SOURCE.read_bytes(), 'write-preflight')
        prior, report['original_owner'] = build(retained.SOURCE.read_bytes(), 'retained-sequential', 3, 32)
        report['campaign'] = campaign(fn, prior, output)
        worker = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                                 '--guard-worker', report['native']['library']],
                                capture_output=True, text=True, timeout=30)
        (output / 'guards.stdout').write_text(worker.stdout)
        (output / 'guards.stderr').write_text(worker.stderr)
        assert worker.returncode == 0, (worker.returncode, worker.stderr)
        report['guards'] = json.loads(worker.stdout)
        report['controls'] = controls(build, output)
        assert all(C.string_at(address, len(text)) == text for _, address, text in loaded)
        assert all(sha((ROOT / p).read_bytes()) == wanted for p, wanted in report['inputs'].items())
        report['status'] = 'PASS'; report['full_loaded_text_unchanged'] = True
        print(json.dumps({k: report[k] for k in ('status', 'campaign', 'guards', 'controls')}))
    except BaseException as exc:
        report['exception'] = repr(exc); raise
    finally:
        save()


def controls(build, output):
    source = SOURCE.read_bytes(); good = state_of(layout())
    specs = [
        ('skip-permission', b'route_good:bool = compare.eq(route_error,route_zero)',
         b'route_good:bool = const() {"value":true}', request(), state_of(layout(mode=1))),
        ('skip-numeric', b'numeric_good:bool = call(numeric_address,numeric_count) {"function":"eio_user_range"}',
         b'numeric_good:bool = const() {"value":true}', request(address=USER_MAX + 1, count=0), good),
        ('skip-count', b'bounded_good:bool = compare.le(bounded_count,bounded_limit)',
         b'bounded_good:bool = const() {"value":true}', request(count=4097), good),
        ('skip-graph', b'state_valid:bool = call(state_s) {"function":"lc_state_valid"}',
         b'state_valid:bool = const() {"value":true}', request(), with_word(good, 56, 1)),
        ('skip-pin', b'pin_good:bool = call(pin_s) {"function":"eio_pin_valid"}',
         b'pin_good:bool = const() {"value":true}', request(), with_word(good, 8992, 0)),
        ('skip-writer', b'writers_busy:bool = call(writers_s,writers_inode) {"function":"eio_writable"}',
         b'writers_busy:bool = const() {"value":false}', request(), state_of(layout(), 1)),
        ('skip-cursor', b'position_good:bool = call(position_s,position_fd,position_count) {"function":"eio_cursor_headroom"}',
         b'position_good:bool = const() {"value":true}', request(count=1), state_of(layout(cursor=POSITION_MAX))),
        ('skip-append', b'result_appending:bool = bool.and(result_writing,result_append)',
         b'result_appending:bool = const() {"value":false}', request(count=7), state_of(layout(append=1024, cursor=4095))),
        ('skip-generation', b'generation_okay:bool = bool.or(generation_empty,generation_both)',
         b'generation_okay:bool = const() {"value":true}', request(), with_word(good, 384, U64)),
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
