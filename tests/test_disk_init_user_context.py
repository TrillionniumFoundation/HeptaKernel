#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently verify native fixed init GS descriptor and full user frame.

Native bytes are executed through ctypes. The host cases check ordinary byte
publication, while separate guest campaigns establish actual CPU entry.
"""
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
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native context qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_user_context_support as support
from hia_link_scalar_support import elf

MASK = (1 << 64) - 1
sha, identity = support.sha, support.identity


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def request(*, callback=0x101234, base=0x240000, top=0x280000,
            context=0x2f0000, end=0x300000, irq_callback=0x101300, irq_state=0x2e0000):
    return words(2, 0x100000, end, callback, base, top, context, 0,
                 irq_callback, irq_state)


def startup(entry=0x40000100):
    return words(entry, 64, 56, 2, 0x40002000, entry, 0x40000040,
                 56, 2, 0x40002f40, 192)


def altered_word(data, index, value):
    result = bytearray(data); struct.pack_into('<Q', result, index * 8, value)
    return bytes(result)


def expected(policy, records, context):
    """Specify integer interval relations and architectural frame bytes."""
    if tuple(map(len, (policy, records, context))) != (80, 88, 192):
        return 1, policy, records, context
    version, start, end, callback, base, top, allocation, reserved, irq_callback, irq_state = struct.unpack('<10Q', policy)
    if (version != 2 or reserved != 0 or start != 0x100000
        or not start < end <= 0x5df000 or end % 4096
        or not start <= callback < end
        or not start <= base < top <= end or top - base != 262144
        or base % 16 or top % 16
        or not start <= allocation <= end - 192 or allocation % 16
        or not (allocation + 192 <= base or top <= allocation)
        or not start <= irq_callback < end
        or not start <= irq_state <= end - 256 or irq_state % 16
        or not (irq_state + 256 <= base or top <= irq_state)
        or not (irq_state + 256 <= allocation or allocation + 192 <= irq_state)
        or any(base <= address < top or allocation <= address < allocation + 192
               or irq_state <= address < irq_state + 256 for address in (callback, irq_callback))):
        return 2, policy, records, context
    values = struct.unpack('<11Q', records)
    entry = values[0]
    if not 0x40000000 <= entry < 0x40001000 or records != startup(entry):
        return 3, policy, records, context
    if any(context):
        return 4, policy, records, context
    result = words(callback, top, irq_callback, irq_state) + bytes(120) + words(entry, 0x43, 0x202, 0x40002f40, 0x3b)
    assert len(result) == 192
    return 0, policy, records, result


class Buffer:
    def __init__(self, data, index):
        self.before = bytes([0x71 + index]) * 32 + data + bytes([0x91 + index]) * 32
        self.owner = C.create_string_buffer(self.before, len(self.before))
        self.pointer = C.addressof(self.owner) + 32
        self.length = len(data)

    def observed(self):
        result = self.owner.raw
        assert result[:32] == self.before[:32] and result[-32:] == self.before[-32:]
        return result[32:-32]


def load(path):
    path = Path(path).resolve()
    library = C.CDLL(str(path))
    function = getattr(library, support.EXPORT)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    function.library = library
    parsed = elf(path.read_bytes()); text = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][support.EXPORT]['value']
    assert C.string_at(base + text['address'], text['size']) == text['data']
    function.loaded_text = base + text['address'], text['data']
    return function


def execute(function, policy, records, context):
    roots = [Buffer(data, index) for index, data in enumerate((policy, records, context))]
    ranges = sorted((C.addressof(r.owner), C.addressof(r.owner) + len(r.before)) for r in roots)
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    status = int(function(*(item for r in roots for item in (r.pointer, r.length))))
    observed = tuple(r.observed() for r in roots)
    assert observed[:2] == (policy, records), 'read-only request or startup metadata changed'
    return (status, *observed), ranges


def protected_cases(function):
    """Exact root ends meet PROT_NONE; inputs and refusal outputs are read-only."""
    if sys.platform != 'linux':
        raise RuntimeError('Protected context checks require Linux mmap/mprotect/fork')
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    dirty = bytearray(192); dirty[-1] = 1
    cases = (
        ('readonly-inputs-success', request(), startup(), bytes(192)),
        ('readonly-shape-refusal', request()[:-1], startup(), bytes(192)),
        ('readonly-request-refusal', altered_word(request(), 0, 1), startup(), bytes(192)),
        ('readonly-irq-state-refusal', request(irq_state=0), startup(), bytes(192)),
        ('readonly-irq-overlap-refusal', request(irq_state=0x2f0000), startup(), bytes(192)),
        ('readonly-startup-refusal', request(), altered_word(startup(), 5, 0x40000101), bytes(192)),
        ('readonly-output-refusal', request(), startup(), bytes(dirty)),
    )
    results = []
    for label, policy, records, context in cases:
        desired = expected(policy, records, context)
        pid = os.fork()
        if pid == 0:
            try:
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                maps, pointers = [], []
                for index, value in enumerate((policy, records, context)):
                    mapping = mmap.mmap(-1, 12288, prot=mmap.PROT_READ | mmap.PROT_WRITE)
                    address = C.addressof(C.c_char.from_buffer(mapping))
                    pointer = address + 8192 - len(value)
                    C.memset(address + 4096, 0xd3 + index, 4096)
                    C.memmove(pointer, value, len(value))
                    assert libc.mprotect(address, 4096, 0) == 0
                    assert libc.mprotect(address + 8192, 4096, 0) == 0
                    if index < 2 or desired[0]:
                        assert libc.mprotect(address + 4096, 4096, mmap.PROT_READ) == 0
                    maps.append(mapping); pointers.append(pointer)
                status = int(function(*(item for pointer, value in zip(pointers, (policy, records, context))
                                        for item in (pointer, len(value)))))
                observed = tuple(C.string_at(pointer, len(value)) for pointer, value in
                                 zip(pointers, (policy, records, context)))
                assert (status, *observed) == desired
                for index, pointer in enumerate(pointers):
                    assert C.string_at(pointer - 32, 32) == bytes([0xd3 + index]) * 32
                os._exit(0)
            except BaseException:
                os._exit(9)
        _, status = os.waitpid(pid, 0)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (label, status)
        results.append(dict(label=label, status=desired[0], exit_status=0,
            before_hex=[v.hex() for v in (policy, records, context)],
            after_hex=[v.hex() for v in desired[1:]], exact_root_end_guard_pages=True))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--runtime-report', type=Path)
    mode.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-user-context-host.v2', status='FAIL',
        full_linux_acceptance='HOLD', actual_guest_executions=0, native_calls=0,
        accepted_calls=0, refusal_calls=0, complete_root_bytes_compared=0,
        numeric_physical_provenance_claimed=False, privileged_cpu_entry_qualified=False, cases=[])
    save = lambda: (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        sources = support.source_paths() | {Path(__file__).resolve()}
        frozen = {str(path.relative_to(ROOT)): identity(path) for path in sorted(sources)}
        for name, row in frozen.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == row['sha256']
        report.update(source_inputs=frozen, abi=support.binding())
        if args.runtime_report:
            import build_disk_init_runtime as runtime
            built = runtime.verify_runtime(args.runtime_report.resolve())
            graph = built['native']['boot_graph']
            library_path = Path(graph['linked']['path'])
            compiler_dir = Path(built['native']['compiler_identities']['views']['path']).parent
            report.update(actual_runtime_graph=True, native_graph=graph,
                runtime_report=identity(args.runtime_report.resolve()),
                runtime_image=identity(built['executable']['image']['path']))
        else:
            compiler_dir = args.compiler_dir.resolve()
            native = support.build_development(output / 'native', compiler_dir)
            library_path = Path(native['linked']['path'])
            report.update(actual_runtime_graph=False, native_build=native)
        function = load(library_path)
        rng = random.Random(0x484941434f4e5445)
        with gzip.open(output / 'calls.jsonl.gz', 'wt', encoding='utf-8') as trace:
            def check(label, policy=None, records=None, context=None):
                policy = request() if policy is None else policy
                records = startup() if records is None else records
                context = bytes(192) if context is None else context
                desired = expected(policy, records, context)
                actual, ranges = execute(function, policy, records, context)
                assert actual == desired, (label, actual[0], desired[0], actual[3].hex(), desired[3].hex())
                if desired[0]:
                    assert actual[1:] == (policy, records, context)
                row = dict(label=label, status=actual[0], lengths=list(map(len, (policy, records, context))),
                    input_sha256=[sha(v) for v in (policy, records, context)],
                    output_sha256=[sha(v) for v in actual[1:]])
                trace.write(json.dumps(dict(row, before_hex=[v.hex() for v in (policy, records, context)],
                    after_hex=[v.hex() for v in actual[1:]], allocation_ranges=ranges), sort_keys=True) + '\n')
                report['cases'].append(row); report['native_calls'] += 1
                report['accepted_calls' if actual[0] == 0 else 'refusal_calls'] += 1
                report['complete_root_bytes_compared'] += sum(map(len, actual[1:]))
                return actual

            layouts = (
                request(), request(context=0x110000),
                request(base=0x100000, top=0x140000, callback=0x1fffff, context=0x290000, irq_callback=0x1fff00),
                request(base=0x2c0000, top=0x300000, context=0x180000, irq_state=0x170000),
                request(context=0x2fff40), request(callback=0x100000),
                request(callback=0x2fffff, context=0x110000),
                request(end=0x5df000, base=0x59f000, top=0x5df000, context=0x110000),
                request(end=0x5df000,callback=0x400100,base=0x480000,top=0x4c0000,
                        context=0x4f0000,irq_callback=0x400200,irq_state=0x4e0000),
                request(end=0x5df000,base=0x440000,top=0x480000,context=0x5def40,
                        irq_callback=0x400200,irq_state=0x4e0000),
            )
            for index, policy in enumerate(layouts):
                for offset in (0, 1, 15, 176, 255, 512, 2048, 4095):
                    result = check(f'physical-layout-{index}-entry-{offset}', policy, startup(0x40000000 + offset))
                    assert result[0] == 0
            for index in range(160):
                base = rng.randrange(0x18000, 0x38000) * 16
                top = base + 262144
                allocation = rng.randrange(0x11000, 0x16000) * 16
                end = (top + 4095) & ~4095
                policy = request(end=end, base=base, top=top, context=allocation,
                                 callback=rng.randrange(0x100000, 0x110000), irq_state=0x170000)
                result = check(f'random-valid-{index}', policy, startup(0x40000000 + rng.randrange(4096)))
                assert result[0] == 0
            for index in range(80):
                for bit in (1, 128):
                    policy = bytearray(request()); policy[index] ^= bit
                    check(f'policy-byte-{index}-{bit}', bytes(policy))
            for index in range(88):
                records = bytearray(startup()); records[index] ^= 128
                result = check(f'startup-byte-{index}', records=bytes(records))
                assert result[0] == 3
            for index in range(192):
                context = bytearray(192); context[index] = 1 << (index % 8)
                result = check(f'nonempty-context-byte-{index}', context=bytes(context))
                assert result[0] == 4
            for root, correct in enumerate((80, 88, 192)):
                for size in (0, 1, correct - 1, correct + 1, correct * 2):
                    roots = [request(), startup(), bytes(192)]
                    roots[root] = (roots[root] + bytes(size))[:size]
                    result = check(f'root-shape-{root}-{size}', *roots)
                    assert result[0] == 1
            boundary = (0, 1, 15, 16, 63, 64, 79, 80, 191, 192, 255, 256, 4095, 4096,
                0x100000, 0x300000, 0x5df000, 0x400000, 0x40000000,
                0x40002f40, 1 << 47, 1 << 63, MASK)
            for field in range(10):
                for value in boundary:
                    check(f'policy-word-{field}-{value}', altered_word(request(), field, value))
            for field in range(11):
                for value in boundary:
                    check(f'startup-word-{field}-{value}', records=altered_word(startup(), field, value))
            for address in (0xffff0, 0x100000, 0x23ff50, 0x23fff0, 0x240000,
                            0x27fff0, 0x280000, 0x280010, 0x2fff50, 0x2fff60, MASK - 15):
                check(f'context-stack-intersection-{address}', request(context=address))
            for address in (0xfffff, 0x100000, 0x23ffff, 0x240000, 0x27ffff,
                            0x280000, 0x2effff, 0x2f0000, 0x2f00af, 0x2f00b0, 0x2fffff, 0x300000):
                check(f'callback-boundary-{address}', request(callback=address))
                check(f'irq-callback-boundary-{address}', request(irq_callback=address))
            for address in (0, 0xffff0, 0x100000, 0x101200, 0x23fef0, 0x23ff00,
                            0x23ff10, 0x240000, 0x27fff0, 0x280000, 0x2eff00,
                            0x2eff10, 0x2effff, 0x2f0000, 0x2f00b0, 0x2f00c0,
                            0x2fff00, 0x2fff10, 0x2ffff0, 0x300000, MASK - 15):
                check(f'irq-state-boundary-{address}', request(irq_state=address))
            for policy in (request(irq_state=0x2eff00), request(irq_state=0x2f00c0),
                           request(irq_state=0x2fff00),
                           request(context=0x2e0040, irq_state=0x2dff40)):
                result = check('irq-state-exact-adjacency', policy)
                assert result[0] == 0
            check('old-request-shape-refused', policy=request()[:64])
            check('old-context-shape-refused', context=bytes(176))
            check('old-request-version-refused', policy=altered_word(request(), 0, 1))
            for entry in (0, 0x3fffffff, 0x40000000, 0x40000fff, 0x40001000, MASK):
                check(f'consistent-entry-boundary-{entry}', records=startup(entry))
            for bad_request in (False, True):
                for bad_metadata in (False, True):
                    for dirty_output in (False, True):
                        policy = altered_word(request(), 0, 1) if bad_request else request()
                        records = altered_word(startup(), 9, 0) if bad_metadata else startup()
                        context = bytes([int(dirty_output)]) + bytes(191)
                        check(f'error-precedence-{bad_request}-{bad_metadata}-{dirty_output}', policy, records, context)
            first = check('initial-publication')
            replay = check('replay-refused', first[1], first[2], first[3])
            assert replay[0] == 4
        report['protected_cases'] = protected_cases(function)
        report['protected_native_calls'] = len(report['protected_cases'])
        controls = []
        source = support.SOURCE.read_bytes()
        for name, old, new, policy, records in (
            ('wrong-user-cs', b'  cs:u64 = const() {"value":67}',
             b'  cs:u64 = const() {"value":35}', request(), startup()),
            ('skip-startup-binding', b'  bound:bool = call(s1) {"function":"context_startup_valid"}',
             b'  bound:bool = const() {"value":true}', request(), altered_word(startup(), 5, 0x40000101)),
            ('wrong-irq-callback', b'  irq_callback_stored:u32 = call(c3,irq_callback_out,irq_callback)',
             b'  irq_callback_stored:u32 = call(c3,irq_callback_out,irq_state)', request(), startup()),
            ('old-frame-offset', b'  entry_out:usize = const() {"value":152}',
             b'  entry_out:usize = const() {"value":136}', request(), startup()),
            ('skip-irq-context-disjointness',
             b'  irq_context_disjoint:bool = bool.or(irq_state_before_context,context_before_irq_state)',
             b'  irq_context_disjoint:bool = const() {"value":true}',
             request(irq_state=0x2f0000), startup()),
            ('skip-irq-state-extent', b'  irq_state_fits:bool = compare.ge(irq_state_available,irq_state_size)',
             b'  irq_state_fits:bool = const() {"value":true}',
             request(context=0x110000, irq_state=0x2fff80), startup()),
        ):
            assert source.count(old) == 1
            native = support.build_development(output / ('control-' + name), compiler_dir,
                                               source_override=source.replace(old, new, 1))
            subject = load(native['linked']['path'])
            wanted = expected(policy, records, bytes(192))
            actual, _ = execute(subject, policy, records, bytes(192))
            assert actual != wanted
            controls.append(dict(name=name, status='REJECTED', expected_status=wanted[0],
                observed_status=actual[0], expected_context_sha256=sha(wanted[3]),
                observed_context_sha256=sha(actual[3]), native_build=identity(output / ('control-' + name) / 'report.json')))
        report['compiled_controls'] = controls
        report['compiled_control_calls'] = len(controls)
        assert C.string_at(function.loaded_text[0], len(function.loaded_text[1])) == function.loaded_text[1]
        for name, row in frozen.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        if args.runtime_report:
            runtime.verify_runtime(args.runtime_report.resolve())
        trace_count = 0
        with gzip.open(output / 'calls.jsonl.gz', 'rt', encoding='utf-8') as trace:
            for line in trace:
                row = json.loads(line)
                before = [bytes.fromhex(v) for v in row['before_hex']]
                after = [bytes.fromhex(v) for v in row['after_hex']]
                assert [sha(v) for v in before] == row['input_sha256']
                assert [sha(v) for v in after] == row['output_sha256']
                assert (row['status'], *after) == expected(*before)
                trace_count += 1
        assert trace_count == report['native_calls']
        report.update(status='PASS', all_context_bytes_compared=True,
            all_readonly_input_bytes_compared=True, all_general_register_bytes_zero=True,
            descriptor_bytes=32,initial_frame_bytes=160,initial_frame_offset=32,
            syscall_descriptor_prefix_unchanged=True,irq_state_extent_bytes=256,
            irq_state_dereferenced=False,irq_hardware_execution_qualified=False,
            all_refusals_preserve_every_root=True, guarded_allocation_bounds_preserved=True,
            compiled_controls_rejected=True, complete_trace_reread=True,
            source_and_loaded_text_reread=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({key:report[key] for key in ('status', 'native_calls', 'accepted_calls',
        'refusal_calls', 'protected_native_calls', 'compiled_control_calls', 'complete_root_bytes_compared')}, sort_keys=True))


if __name__ == '__main__':
    main()
