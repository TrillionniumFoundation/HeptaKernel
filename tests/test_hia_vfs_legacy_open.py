#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Legacy open: complete native storage, independent graph model and Linux ABI."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import build_hia_vfs_legacy_open as build
import test_x86_vfs_open_syscalls as old
from vfs_linked_io_support import core_provider, load_checked
from vfs_unified_dispatch_support import Root

U64 = (1 << 64) - 1
HIGH = 0x13579bdf00000000


def request(name=b'alpha\0', flags=2, *, mode=0, nr=2, seed=0, pointer=None, offset=32, catalog=None):
    q, user = old.request(name, flags, -100, pointer=pointer, offset=offset, catalog=catalog, seed=seed, mode=mode)
    raw = bytearray(q)
    for at, value in ((0, nr), (24, old.get(q, 32)), (32, flags), (40, mode), (64, 0x7a93b6d248e105cf ^ seed)):
        old.put(raw, at, value & U64)
    return bytes(raw), user


def translated(q):
    raw = bytearray(q)
    for at, value in ((0, 257), (24, U64 - 99), (32, old.get(q, 24)), (40, old.get(q, 32)), (64, old.get(q, 40))):
        old.put(raw, at, value)
    return bytes(raw)


def invoke(fn, q, user, state):
    roots = [Root(raw, 31 + 59 * i) for i, raw in enumerate((q, user, state))]
    result = C.c_int32(fn(*(x for b in roots for x in (b.pointer, b.length)))).value
    return result, *(b.read() for b in roots)


def compare(fn, original, q, user, before, expected=None):
    actual = invoke(fn, q, user, before)
    result, _, prior_user, prior_state = invoke(original, translated(q), user, before)
    want = result, q, prior_user, prior_state
    if expected is not None: assert want == expected, ('model', result, expected[0])
    assert actual == want, ('legacy/openat', actual[0], result)
    return actual


def campaign(fn, original):
    calls = 0
    for shared in (False, True):
        for mask in range(256):
            for inode in (1, 2):
                for active in (None, 0, 1, 2):
                    model = old.occupied(mask, shared)
                    flags = (mask % 3) | (old.TRUNC if mask & 1 else 0) | (old.APPEND if mask & 2 else 0) | (old.CLO if mask & 4 else 0) | HIGH
                    q, user = request((b'alpha' if inode == 1 else b'beta') + b'\0', flags,
                                      nr=2 | (HIGH if mask & 1 else 0), mode=U64 ^ mask, seed=mask)
                    before = old.state(model, active)
                    code = old.expected_open(model, inode, flags, active)
                    compare(fn, original, q, user, before, (code, q, user, old.state(model, active)))
                    calls += 1
    boundaries = 0
    names = (b'alpha\0', b'/alpha\0', b'beta\0', b'\0', b'missing\0', b'alpha/\0', b'//alpha\0', b'x' * 64)
    for name in names:
        for flags in (0, 2, 3, 64, old.CLO | old.TRUNC, HIGH | old.APPEND | 2):
            for occupied in (0, 3, 255):
                for active in (None, 0, 1):
                    q, user = request(name, flags, nr=HIGH | 2, mode=U64, seed=occupied)
                    compare(fn, original, q, user, old.state(old.occupied(occupied, True), active)); boundaries += 1
    for pointer in (0, 1, old.BASE - 1, old.BASE + 4096, 1 << 47, U64):
        for occupied in (0, 255):
            q, user = request(pointer=pointer)
            compare(fn, original, q, user, old.state(old.occupied(occupied, False), 0)); boundaries += 1
    for size in (0, 1, 4096):
        for epoch in (0, U64 - 1, U64):
            for flags in (0, 2 | old.TRUNC, old.CLO | old.TRUNC):
                model = old.Model(); model.inodes[0] = [epoch, size, bytearray(b'\xa7' * 4096)]
                q, user = request(flags=flags, seed=size)
                before = old.state(model, 0); code = old.expected_open(model, 1, flags, 0)
                compare(fn, original, q, user, before, (code, q, user, old.state(model, 0))); boundaries += 1
    rng = random.Random(0x0a0b0c02)
    for i in range(512):
        q, user = request(flags=rng.getrandbits(64), mode=rng.getrandbits(64), nr=HIGH | 2, seed=i)
        before = bytearray(old.state(old.occupied(rng.randrange(256), True), 0))
        before[rng.randrange(len(before))] ^= 1
        compare(fn, original, q, user, bytes(before)); boundaries += 1
    untouched = 0
    q, user = request(); before = old.state(old.Model(), 0)
    for nr in (0, 1, 3, 257, 0x80000002, 0x40000002, U64):
        changed = bytearray(q); old.put(changed, 0, nr)
        assert invoke(fn, bytes(changed), user, before) == (-38, bytes(changed), user, before); untouched += 1
    for lengths in ((0, 4096, 9024), (223, 4096, 9024), (225, 4096, 9024), (224, 4095, 9024), (224, 4097, 9024), (224, 4096, 8991), (224, 4096, 9023), (224, 4096, 9025)):
        qs, us, ss = (raw[:n] + bytes(max(0, n - len(raw))) for raw, n in zip((q, user, before), lengths))
        assert invoke(fn, qs, us, ss) == (-5, qs, us, ss); untouched += 1
    return dict(complete_graph_cases=calls, boundary_and_corrupt_state_cases=boundaries,
                unchanged_unsupported_and_shape_cases=untouched, full_request_restored=True,
                unchanged_user_page=True, full_state_compared=True)


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = C.CDLL(None); libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    page = mmap.PAGESIZE
    class Protected:
        def __init__(self, raw, readonly, leading):
            self.size = len(raw); pages = max(1, (len(raw) + page - 1) // page)
            self.extent = (pages + 2) * page; self.mapping = mmap.mmap(-1, self.extent)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            self.pointer = self.base + page if leading else self.base + (pages + 1) * page - len(raw)
            if raw: C.memmove(self.pointer, raw, len(raw))
            assert libc.mprotect(self.base, page, 0) == libc.mprotect(self.base + (pages + 1) * page, page, 0) == 0
            if readonly: assert libc.mprotect(self.base + page, pages * page, mmap.PROT_READ) == 0
        def read(self): return C.string_at(self.pointer, self.size)
        def close(self):
            assert libc.mprotect(self.base, self.extent, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()
    count = 0
    for leading in (False, True):
        for flags in (0, 2, old.CLO | old.APPEND, 2 | old.TRUNC, 3, 64):
            for active in (None, 0, 1, 2):
                model = old.Model(); before = old.state(model, active)
                q, user = request(flags=flags, nr=HIGH | 2, mode=U64)
                code = old.expected_open(model, 1, flags, active); after = old.state(model, active)
                blocks = [Protected(q, False, leading), Protected(user, True, leading), Protected(before, before == after, leading)]
                try:
                    got = C.c_int32(fn(*(x for b in blocks for x in (b.pointer, b.size)))).value
                    assert (got, *(b.read() for b in blocks)) == (code, q, user, after)
                    count += 1
                finally:
                    for b in blocks: b.close()
    dead = Protected(b'', True, False)
    try:
        for lengths in ((0, 4096, 9024), (223, 4096, 9024), (224, 0, 9024), (224, 4096, 0)):
            assert C.c_int32(fn(*(x for n in lengths for x in (dead.pointer, n)))).value == -5
        word = Protected(old.words(257), True, False)
        try: assert C.c_int32(fn(word.pointer, 224, dead.pointer, 4096, dead.pointer, 9024)).value == -38
        finally: word.close()
    finally: dead.close()
    return dict(actual_guarded_calls=count, inaccessible_shape_preflights=4, unknown_number_reads_only_word_zero=True)


def linux_campaign(fn):
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    raw = old.raw_syscall(); rows = []
    with tempfile.TemporaryDirectory(prefix='hia-legacy-open-') as directory:
        oldcwd = Path.cwd(); os.chdir(directory)
        try:
            for access in (0, 1, 2):
                for extras in (0, old.CLO, old.APPEND, old.TRUNC, old.CLO | old.APPEND, old.CLO | old.TRUNC, old.APPEND | old.TRUNC, old.CLO | old.APPEND | old.TRUNC):
                    for inode, name in ((1, b'alpha'), (2, b'beta')):
                        for high in (0, HIGH):
                            for mode in (0, 0o777, U64):
                                Path('alpha').write_bytes(b'abcdef'); Path('beta').write_bytes(b'UVWXYZ')
                                flags = access | extras | high
                                q, user = request(name + b'\0', flags, mode=mode, nr=2 | high, seed=len(rows))
                                model = old.Model(); before = old.state(model, 0)
                                code = old.expected_open(model, inode, flags, 0)
                                assert invoke(fn, q, user, before) == (code, q, user, old.state(model, 0))
                                path = C.create_string_buffer(name)
                                fd = raw(2 | high, C.addressof(path), flags, mode)
                                assert code == 0 and fd >= 0, (flags, code, fd)
                                try:
                                    clo = raw(72, fd, 1, 0); status = raw(72, fd, 3, 0); cursor = raw(8, fd, 0, 1)
                                    assert (clo, status & 1539, cursor) == (int(bool(extras & old.CLO)), access | (extras & old.APPEND), 0)
                                    assert Path('alpha').read_bytes() == bytes(model.inodes[0][2][:model.inodes[0][1]])
                                    assert Path('beta').read_bytes() == bytes(model.inodes[1][2][:model.inodes[1][1]])
                                finally: os.close(fd)
                                rows.append(dict(flags=flags, mode=mode, syscall=2 | high, inode=inode, result=0, cloexec=clo, status_flags=status, cursor=cursor))
            for name in (b'', b'missing'):
                q, user = request(name + b'\0', 0, nr=HIGH | 2)
                before = old.state(old.Model(), 0); actual = invoke(fn, q, user, before)
                path = C.create_string_buffer(name); result = raw(HIGH | 2, C.addressof(path), 0, U64)
                assert actual == (result, q, user, before) and result == -2
                rows.append(dict(name=name.decode(), result=result))
        finally: os.chdir(oldcwd)
    return dict(uname=list(os.uname()), calls=len(rows), observations=rows,
                actual_raw_open_syscall=True, whole_file_and_descriptor_flags_checked=True,
                creation_and_capacity_exhaustion_not_claimed=True)


def controls(source):
    changes = {
        'wrong-path-register': (b'capture_a1:usize = const() {"value":24}', b'capture_a1:usize = const() {"value":32}'),
        'wrong-flags-register': (b'capture_a2:usize = const() {"value":32}', b'capture_a2:usize = const() {"value":40}'),
        'wrong-working-directory': (b'translate_cwd:u64 = const() {"value":18446744073709551516}', b'translate_cwd:u64 = const() {"value":0}'),
        'full-width-syscall': (b'compare.eq(number_low,number_open)', b'compare.eq(number_nr,number_open)'),
        'lost-original-number': (b'call(translate_q,translate_zero,translate_nr)', b'call(translate_q,translate_zero,translate_openat)'),
        'lost-original-r10': (b'call(translate_q,translate_a4,translate_r10)', b'call(translate_q,translate_a4,translate_mode)'),
    }
    for name, (old_text, new_text) in changes.items():
        assert source.count(old_text) == 1, name
        yield name, source.replace(old_text, new_text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'views-compiler-dir', 'core-compiler', 'output'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        library, function, _ = load_checked(args.guard_worker, build.EXPORT)
        print(json.dumps(guards(function))); return
    if any(getattr(args, name) is None for name in ('compiler_dir', 'views_compiler_dir', 'core_compiler', 'output')):
        parser.error('compiler, views, core and output arguments required')
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-legacy-open-host.v1', status='FAIL',
                  full_linux_acceptance='HOLD', native_guest_executions=0, hardware_fault_recovery=False)
    try:
        built = build.build_bundle(args.compiler_dir / 'compiler-rebuilt-2', args.views_compiler_dir / 'compiler-rebuilt-2', args.core_compiler, out / 'production')
        report['build'] = built
        library, fn, report['loaded'] = load_checked(built['linked']['path'], build.EXPORT)
        oldlib, original, report['original'] = core_provider(args.core_compiler, out / 'original', 'opening', build.opening.SOURCE.read_bytes())
        report['native'] = campaign(fn, original)
        result = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--guard-worker', built['linked']['path']], capture_output=True, text=True, timeout=60)
        (out / 'guards.stdout').write_text(result.stdout); (out / 'guards.stderr').write_text(result.stderr)
        assert result.returncode == 0, (result.returncode, result.stderr)
        report['guarded'] = json.loads(result.stdout)
        report['linux'] = linux_campaign(fn)
        report['controls'] = []
        q, user = request(flags=old.CLO | 2, mode=0, nr=HIGH | 2)
        before = old.state(old.Model(), 0); expected = invoke(fn, q, user, before)
        for name, source in controls(build.SOURCE.read_bytes()):
            built_control = build.build_bundle(args.compiler_dir / 'compiler-rebuilt-2', args.views_compiler_dir / 'compiler-rebuilt-2', args.core_compiler, out / name, adapter_source=source)
            control_lib, control, _ = load_checked(built_control['linked']['path'], build.EXPORT)
            actual = invoke(control, q, user, before)
            assert actual != expected, name
            assert built_control['objects']['legacy-open']['text_sha256'] != built['objects']['legacy-open']['text_sha256']
            report['controls'].append(dict(name=name, result=actual[0], expected_result=expected[0], request_changed=actual[1] != q,
                state_changed_from_expected=actual[3] != expected[3], status='DETECTED', compile_report=str(out / name / 'report.json')))
        report.update(status='PASS', native_controls_detected=len(report['controls']))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('status', 'native', 'guarded', 'native_controls_detected')}))


if __name__ == '__main__': main()
