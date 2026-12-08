#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native Linux-number raw160 -> saved128 admission and return composition."""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import itertools
import json
import mmap
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from test_pmm_multi_arena import compile_hia, text_bytes
from test_x86_vfs_syscall_frame import RAW, SAVED, U64, changed, frame

SOURCE = ROOT / 'src/x86_linux_vfs_entry_snapshot.hepta'
RETURN_SOURCE = ROOT / 'src/x86_vfs_exec_return_frame.hepta'
HIGH = (0, 1, 0x13579bdf, 0x7fffffff, 0x80000000, 0xffffffff)
LOW = (0, 1, 3, 8, 17, 18, 32, 33, 59, 60, 72, 76, 77, 257,
       0x40000000, 0x40000011, 0x7fffffff, 0x80000000, 0x80000011, 0xffffffff)
SENTINEL = bytes((i * 97 + 19) & 255 for i in range(128))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def model(raw, saved, unused=b''):
    """Independent named-register mapping and signed Python int conversion."""
    if (len(raw), len(saved), len(unused)) != (160, 128, 0):
        return 1, raw, saved, unused
    regs = dict(zip(RAW, struct.unpack('<20Q', raw)))
    if (regs['cs'], regs['ss']) != (0x43, 0x3b):
        return 3, raw, saved, unused
    if not all(4096 <= regs[name] < 1 << 47 for name in ('rip', 'rsp')):
        return 4, raw, saved, unused
    if regs['flags'] & ~0x250fd7 or regs['flags'] & 0x202 != 0x202:
        return 5, raw, saved, unused
    if (regs['rcx'], regs['r11']) != (regs['rip'], regs['flags']):
        return 6, raw, saved, unused
    number = int.from_bytes(raw[112:116], 'little', signed=True)
    regs['rax'] = number & U64
    output = struct.pack('<16Q', *(regs[name] for name in SAVED))
    return 0, raw, output, unused


def cases():
    for seed in range(256):
        yield 'random-registers', frame(seed), SENTINEL, b''
    for low, high in itertools.product(LOW, HIGH):
        yield 'number-boundaries', changed(frame(low), 'rax', high << 32 | low), SENTINEL, b''
    for name, values in (('cs', (0, 8, 16, 0x3b, 0x43, 0x1043, 1 << 63)),
                         ('ss', (0, 8, 16, 0x3b, 0x43, 0x103b, U64))):
        for value in values:
            yield 'selectors', changed(frame(), name, value), SENTINEL, b''
    for name in ('rip', 'rsp'):
        for value in (0, 1, 4095, 4096, (1 << 47) - 1, 1 << 47, 1 << 63, U64):
            raw = changed(frame(), name, value)
            if name == 'rip':
                raw = changed(raw, 'rcx', value)
            yield 'geometry', raw, SENTINEL, b''
    for bit in range(64):
        flags = 0x202 ^ (1 << bit)
        yield 'flags', changed(changed(frame(), 'flags', flags), 'r11', flags), SENTINEL, b''
    for name in ('rcx', 'r11'):
        for value in (0, 1, 0x246, 0x400235, U64):
            yield 'entry-bindings', changed(frame(), name, value), SENTINEL, b''
    for field, sizes in enumerate(((0, 1, 159, 161, 176), (0, 1, 127, 129, 160), (1, 8, 128))):
        for size in sizes:
            buffers = [frame(), SENTINEL, b'']
            buffers[field] = (buffers[field] + b'\xab' * size)[:size]
            yield 'exact-shape', *buffers


def load(path):
    lib = C.CDLL(str(path))
    function = lib.f0
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    function._keep = lib
    return function


def invoke(function, *parts):
    canary = b'\xdb' * 32
    buffers = [C.create_string_buffer(canary + part + canary, len(part) + 64) for part in parts]
    status = function(*(word for buffer, part in zip(buffers, parts)
                        for word in (C.addressof(buffer) + 32, len(part))))
    after = []
    for buffer, part in zip(buffers, parts):
        assert buffer.raw[:32] == buffer.raw[-32:] == canary
        after.append(buffer.raw[32:32 + len(part)])
    return status, *after


class ExactGuardedView:
    """Place a complete logical view flush against either PROT_NONE page."""
    def __init__(self, payload, *, readonly=False, guard_end=False):
        page = mmap.PAGESIZE
        self.length = len(payload)
        assert self.length <= page
        self.mapping = mmap.mmap(-1, page * 3)
        self.base = C.addressof(C.c_ubyte.from_buffer(self.mapping))
        self.offset = page - self.length if guard_end else 0
        self.address = self.base + page + self.offset
        self.initial = bytearray(b'\xa5' * page)
        self.initial[self.offset:self.offset + self.length] = payload
        self.mapping[page:page * 2] = self.initial
        self.system = C.CDLL(None, use_errno=True)
        self.system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.system.mprotect.restype = C.c_int
        assert self.system.mprotect(self.base, page, 0) == 0
        assert self.system.mprotect(self.base + page * 2, page, 0) == 0
        if readonly:
            assert self.system.mprotect(self.base + page, page, mmap.PROT_READ) == 0

    def check(self, expected):
        assert len(expected) == self.length
        whole = bytearray(self.initial)
        whole[self.offset:self.offset + self.length] = expected
        assert self.mapping[mmap.PAGESIZE:mmap.PAGESIZE * 2] == bytes(whole)

    def close(self):
        assert self.system.mprotect(self.base, mmap.PAGESIZE * 3, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        self.mapping.close()


def guards(function):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    calls = 0
    digest = hashlib.sha256()
    for at_end in (False, True):
        for group, raw, saved, unused in cases():
            expected = model(raw, saved, unused)
            buffers = [ExactGuardedView(raw, readonly=True, guard_end=at_end),
                       ExactGuardedView(saved, readonly=expected[0] != 0, guard_end=at_end),
                       ExactGuardedView(unused, readonly=True, guard_end=at_end)]
            try:
                actual = function(*(word for buffer in buffers for word in (buffer.address, buffer.length)))
                observed = tuple(C.string_at(buffer.address, buffer.length) for buffer in buffers)
                assert (actual, *observed) == expected, (group, at_end)
                for buffer, data in zip(buffers, observed):
                    buffer.check(data)
                digest.update(struct.pack('<I', actual) + b''.join(observed))
                calls += 1
            finally:
                for buffer in buffers:
                    buffer.close()
    memory = mmap.mmap(-1, mmap.PAGESIZE * 3)
    base = C.addressof(C.c_char.from_buffer(memory))
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    protect.restype = C.c_int
    assert protect(base, mmap.PAGESIZE * 3, 0) == 0
    dead_calls = 0
    try:
        for field, sizes in enumerate(((0, 159, 161, U64), (0, 127, 129, U64), (1, 8, U64))):
            for size in sizes:
                lengths = [160, 128, 0]
                lengths[field] = size
                assert function(*(word for i, length in enumerate(lengths)
                                  for word in (base + i * mmap.PAGESIZE, length))) == 1
                dead_calls += 1
        # The valid zero-length third view is also inaccessible, with actual input/output live.
        raw = ExactGuardedView(frame(), readonly=True, guard_end=True)
        saved = ExactGuardedView(SENTINEL, guard_end=True)
        try:
            status = function(raw.address, 160, saved.address, 128, base, 0)
            assert (status, C.string_at(raw.address, 160), C.string_at(saved.address, 128), b'') == model(frame(), SENTINEL)
            raw.check(frame())
            saved.check(model(frame(), SENTINEL)[2])
            dead_calls += 1
        finally:
            raw.close()
            saved.close()
    finally:
        assert protect(base, mmap.PAGESIZE * 3, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        memory.close()
    return dict(calls=calls, inaccessible_preflight_and_unused_calls=dead_calls,
                exact_start_and_end_guards=True, raw_always_readonly=True,
                rejected_output_readonly=True, complete_mapping_canaries=True,
                observation_sha256=digest.hexdigest())


def compose(snapshot, constructor):
    digest = hashlib.sha256()
    count = 0
    results = (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 32,
               0x123456789abcdef, 1 << 63, U64 - 37, U64)
    for seed, result, replacement in itertools.product(range(32), results, (False, True)):
        raw = frame(seed)
        code, same_raw, saved, unused = invoke(snapshot, raw, SENTINEL, b'')
        assert (code, same_raw, saved, unused) == model(raw, SENTINEL)
        regs = dict(zip(RAW, struct.unpack('<20Q', raw)))
        rip, flags, rsp = (0x405000, 0x246, 0x603ff0) if replacement else (regs['rip'], regs['flags'], regs['rsp'])
        work = bytearray(saved)
        struct.pack_into('<2Q', work, 104, rip, flags)
        query = struct.pack('<2Q', result, rsp)
        before = bytes((i * 83) & 255 for i in range(160))
        returned = invoke(constructor, query, bytes(work), before)
        regs.update(rax=result, rip=rip, rcx=rip, flags=flags, r11=flags, rsp=rsp, cs=0x43, ss=0x3b)
        wanted = struct.pack('<20Q', *(regs[name] for name in RAW))
        assert returned == (0, query, bytes(work), wanted)
        assert raw == same_raw
        digest.update(raw + saved + query + bytes(work) + wanted)
        count += 1
    return dict(calls=count, full_u64_results=list(results), independent_named_register_oracle=True,
                original_raw_unchanged=True, rcx_r11_bound_to_selected_rip_flags=True,
                changed_exec_rip_flags_rsp=True, observation_sha256=digest.hexdigest())


def control_specs():
    positive = changed(frame(), 'rax', 0x13579bdf00000048)
    negative = changed(frame(), 'rax', 0x8000000080000011)
    return {
        'preserve-high32': (b'result:u64 = bit.or(low,high)', b'result:u64 = bit.or(raw_value,zero)', positive),
        'zero-extend-negative': (b'high:u64 = select(negative,high_mask,zero)', b'high:u64 = select(negative,zero,zero)', negative),
        'ones-extend-positive': (b'high:u64 = select(negative,high_mask,zero)', b'high:u64 = select(negative,high_mask,high_mask)', positive),
        'wrong-r10-source': (b'at_r10:usize = const() {"value":40}', b'at_r10:usize = const() {"value":48}', positive),
        'wrong-rsp-source': (b'at_rsp:usize = const() {"value":144}', b'at_rsp:usize = const() {"value":120}', positive),
        'skip-selectors': (b'compare.eq(cs,want_cs)', b'compare.eq(want_cs,want_cs)', changed(positive, 'cs', 8)),
        'skip-geometry': (b'compare.ge(rip,lower)', b'compare.ge(lower,lower)', changed(changed(positive, 'rip', 4095), 'rcx', 4095)),
        'skip-flags': (b'compare.eq(permitted,observed_flags)', b'compare.eq(observed_flags,observed_flags)', changed(changed(positive, 'flags', 0x1202), 'r11', 0x1202)),
        'skip-rcx-binding': (b'compare.eq(rcx,binding_rip)', b'compare.eq(binding_rip,binding_rip)', changed(positive, 'rcx', 0x400235)),
        'skip-r11-binding': (b'compare.eq(r11,binding_flags)', b'compare.eq(binding_flags,binding_flags)', changed(positive, 'r11', 0x246)),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--guard-worker', type=Path)
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker))))
        return
    if not args.compiler or not args.output:
        parser.error('--compiler and --output required')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler.resolve()
    paths = {SOURCE, RETURN_SOURCE, Path(__file__).resolve(), ROOT / 'compatibility/hia-toolchain-lock.json'}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_file() and path.is_relative_to(ROOT):
                paths.add(path)
    paths = sorted(paths)
    inputs = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = dict(schema='heptakernel.native-linux-vfs-entry-snapshot.v1', status='FAIL',
                  inputs=inputs, compiler_sha256=sha(compiler.read_bytes()),
                  full_linux_acceptance='HOLD', native_guest_executions=0,
                  raw_readonly_contract=True, external_buffers_must_be_disjoint=True)
    try:
        lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_text())
        assert sha(compiler.read_bytes()) == lock['compiler_sha256']
        for path in paths:
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())

        def build(source, label):
            obj, library = output / (label + '.o'), output / (label + '.so')
            (output / (label + '.hepta')).write_bytes(source)
            first = compile_hia(compiler, source)
            assert first == compile_hia(compiler, source)
            obj.write_bytes(first)
            subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(library), str(obj)], check=True)
            assert not subprocess.check_output(['nm', '-u', str(obj)]).strip()
            assert text_bytes(obj) == text_bytes(library)
            return load(library), dict(source_sha256=sha(source), object_sha256=sha(first),
                                      shared_sha256=sha(library.read_bytes()), text_sha256=sha(text_bytes(obj)),
                                      path=str(library), identical_empty_PATH_compiles=2)

        source = SOURCE.read_bytes()
        function, identity = build(source, 'snapshot')
        constructor, return_identity = build(RETURN_SOURCE.read_bytes(), 'return-frame')
        groups, statuses, count = {}, set(), 0
        digest = hashlib.sha256()
        for group, raw, saved, unused in cases():
            expected = model(raw, saved, unused)
            actual = invoke(function, raw, saved, unused)
            assert actual == expected, group
            statuses.add(actual[0])
            groups[group] = groups.get(group, 0) + 1
            digest.update(struct.pack('<I', actual[0]) + b''.join(actual[1:]))
            count += 1
        assert statuses == {0, 1, 3, 4, 5, 6}
        guard = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--guard-worker', identity['path']],
                               capture_output=True, text=True, timeout=60)
        (output / 'guards.stdout').write_text(guard.stdout)
        (output / 'guards.stderr').write_text(guard.stderr)
        assert guard.returncode == 0, (guard.returncode, guard.stderr)
        report.update(identity=identity, return_identity=return_identity,
                      campaign=dict(calls=count, groups=groups, statuses=sorted(statuses),
                                    full_raw_and_saved_checked=True, observation_sha256=digest.hexdigest()),
                      guards=json.loads(guard.stdout), return_composition=compose(function, constructor), controls={})
        for name, (old, new, raw) in control_specs().items():
            assert source.count(old) == 1, name
            mutant, mutated_identity = build(source.replace(old, new), name)
            expected = model(raw, SENTINEL)
            actual = invoke(mutant, raw, SENTINEL, b'')
            assert actual[0] == 0 and actual != expected and actual[1] == raw and actual[3] == b'', name
            assert mutated_identity['text_sha256'] != identity['text_sha256']
            differing = [i for i, (a, b) in enumerate(zip(actual[2], expected[2])) if a != b]
            report['controls'][name] = dict(status='DETECTED', native_identity=mutated_identity,
                                            normal_native_return=True, expected_status=expected[0], actual_status=actual[0],
                                            raw_hex=raw.hex(), expected_saved_hex=expected[2].hex(),
                                            actual_saved_hex=actual[2].hex(), differing_saved_offsets=differing)
        assert inputs == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
        assert report['compiler_sha256'] == sha(compiler.read_bytes())
        report.update(status='PASS', all_source_and_compiler_inputs_reread=True)
    except Exception as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], native_calls=report['campaign']['calls'],
                          guarded_calls=report['guards']['calls'],
                          return_composition_calls=report['return_composition']['calls'],
                          compiled_controls=len(report['controls'])), sort_keys=True))


if __name__ == '__main__':
    main()
