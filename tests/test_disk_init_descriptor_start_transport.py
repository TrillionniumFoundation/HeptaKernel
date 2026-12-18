#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the production descriptor argument transport before activation.

The unchanged HIA coordinator calls a bounded host table-constructor observer.
The copied assembly fragment returns before any privileged activation.
"""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor-start transport qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_descriptor_start_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
STATUSES = (0, 1, 22, 255, 65535, 0x7fffffff, 0x80000000, 0xffffffff)
COUNTS = (0, 1, 0xffffffff, 1 << 32, 1 << 63, MASK)
PRIORS = (0, 0xffffffff, 1 << 63, MASK)
GUARD = b'\x79' * 32
DOUBLE_C = ROOT / 'tests/fixtures/disk_init_descriptor_start_double.c'
DOUBLE_S = ROOT / 'tests/fixtures/disk_init_descriptor_start_double.S'


def fixture_source():
    source = runtime.BOOT.read_text()
    first = source.index('descriptor_arguments_site:')
    fragment = source[first:source.index('descriptor_activate_site:', first)]
    assert fragment.count('call native_disk_init_descriptor_start') == 1
    assert 'call native_disk_init_descriptor_tables' not in fragment
    assert all(token not in fragment for token in ('incq ', 'movq %rax,descriptor_state', 'lidt', 'ltr'))
    return ('''.text
.global descriptor_start_transport_invoke
.type descriptor_start_transport_invoke,@function
descriptor_start_transport_invoke:
    subq $8,%rsp
    movq %rsp,transport_entry_rsp(%rip)
''' + fragment + '''descriptor_activate_site:
    movq $1,transport_admitted(%rip)
    movq %rsp,transport_exit_rsp(%rip)
    addq $8,%rsp
    ret
.size descriptor_start_transport_invoke,.-descriptor_start_transport_invoke
    .fill 256,1,0x90
fatal_status:
    movq $1,transport_fatal(%rip)
    movq %rax,transport_fatal_status(%rip)
    movq %rsp,transport_exit_rsp(%rip)
    addq $8,%rsp
    ret
.data
.balign 16
.global transport_request_backing,transport_aggregate_backing,transport_gdt_backing
.global transport_entry_rsp,transport_exit_rsp,transport_admitted,transport_fatal,transport_fatal_status
transport_request_backing:
    .fill 32,1,0x79
descriptor_request:
    .fill 2128,1,0
    .fill 32,1,0x79
.balign 16
transport_aggregate_backing:
    .fill 32,1,0x79
idt:
    .fill 4096,1,0
tss:
    .fill 104,1,0
descriptor_state:
    .fill 16,1,0
    .fill 32,1,0x79
.balign 16
transport_gdt_backing:
    .fill 32,1,0x79
gdt:
    .fill 72,1,0
    .fill 32,1,0x79
transport_entry_rsp: .quad 0
transport_exit_rsp: .quad 0
transport_admitted: .quad 0
transport_fatal: .quad 0
transport_fatal_status: .quad 0
.section .note.GNU-stack,"",@progbits
''').encode()


def transport_binding(library):
    parsed = runtime.elf(Path(library).read_bytes())
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    text = parsed['sections']['.text']
    start = symbols['descriptor_arguments_site']
    wanted = bytearray()
    for prefix, target, immediate in (
            (b'\x48\x8d\x3d', 'descriptor_request', b'\xbe' + struct.pack('<I', 2128)),
            (b'\x48\x8d\x15', 'idt', b'\xb9' + struct.pack('<I', 4216)),
            (b'\x4c\x8d\x05', 'gdt', b'\x41\xb9' + struct.pack('<I', 72))):
        wanted.extend(prefix + struct.pack('<i', symbols[target] - (start + len(wanted) + 7)))
        wanted.extend(immediate)
    call, returned = symbols['descriptors_call_site'], symbols['descriptors_call_return']
    assert call == start + len(wanted) and returned == call + 5
    wanted.extend(b'\xe8' + struct.pack('<i', symbols[native.EXPORT] - returned))
    wanted.extend(b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', symbols['fatal_status'] - (returned + 9)))
    assert symbols['descriptor_activate_site'] == returned + 9
    offset = start - text['address']
    assert 0 <= offset and offset + len(wanted) <= text['size']
    assert text['data'][offset:offset + len(wanted)] == wanted
    assert symbols['descriptor_state'] == symbols['idt'] + 4200
    assert symbols['tss'] == symbols['idt'] + 4096
    return dict(argument_bytes=37, call_bytes=5, status_guard_bytes=9,
        root_bytes=[2128, 4216, 72], provider_root_bytes=[2128, 4200, 72],
        coordinator_status_bits=64, provider_status_bits=32, counter_offset=4200,
        status_offset=4208, assembly_count_or_status_publications=False,
        text_sha256=native.sha(bytes(wanted)), symbols=symbols)


def run(native_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-descriptor-start-transport.v1', status='FAIL',
        native_entries=0, controlled_provider_calls=0, activation_admission_entries=0,
        refusal_entries=0, privileged_calls=0, guest_executions=0,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        native_report = Path(native_report).resolve()
        report_bytes = native_report.read_bytes()
        receipt = dict(path=str(native_report), bytes=len(report_bytes), sha256=native.sha(report_bytes))
        part = json.loads(report_bytes)
        native.verify(part)
        sources = (Path(__file__).resolve(), runtime.BOOT, DOUBLE_C, DOUBLE_S,
                   ROOT / 'tools/build_disk_init_runtime.py')
        source_inputs = {str(path.relative_to(ROOT)): native.identity(path) for path in sources}
        tools = {name: native.identity(Path(shutil.which(name)).resolve()) for name in ('cc', 'ld', 'nm')}
        commands = []
        def command(argv, *, pass_fds=()):
            process = subprocess.run(list(map(str, argv)), capture_output=True, timeout=60, pass_fds=pass_fds)
            index = len(commands)
            stdout, stderr = output / f'command-{index}.stdout', output / f'command-{index}.stderr'
            stdout.write_bytes(process.stdout)
            stderr.write_bytes(process.stderr)
            commands.append(dict(argv=list(map(str, argv)), returncode=process.returncode,
                stdout=native.identity(stdout), stderr=native.identity(stderr)))
            assert process.returncode == 0 and not process.stderr, commands[-1]
            return process.stdout
        raw = fixture_source()
        source = output / 'transport.S'
        source.write_bytes(raw)
        observer, double_c, double_s, library = [output / name for name in (
            'transport.o', 'provider-observer.o', 'provider-return.o', 'transport.so')]
        command([tools['cc']['path'], '-m64', '-c', '-fPIC', '-nostdlib', source, '-o', observer])
        command([tools['cc']['path'], '-O2', '-fPIC', '-ffreestanding', '-fno-builtin',
            '-fno-stack-protector', '-fno-ident', '-fno-asynchronous-unwind-tables',
            '-fno-unwind-tables', '-Wall', '-Wextra', '-Werror', '-c', DOUBLE_C, '-o', double_c])
        command([tools['cc']['path'], '-m64', '-c', '-fPIC', '-nostdlib', DOUBLE_S, '-o', double_s])
        paths = [observer, Path(part['caller']['path']), double_c, double_s]
        hashes = [native.sha(path.read_bytes()) for path in paths]
        assert hashes[1] == part['caller']['object_sha256']
        assert not set(map(str, paths)) & {row['path'] for row in part['providers'].values()}
        with sealed_objects(paths, hashes) as sealed:
            command([tools['ld']['path'], '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                '-o', library, *sealed['paths']], pass_fds=sealed['descriptors'])
            verify_originals(paths, sealed['payloads'])
        assert not command([tools['nm']['path'], '-u', library])
        parsed = runtime.elf(library.read_bytes())
        binding = transport_binding(library)
        symbols = binding['symbols']
        native_binding = native.text_bindings({native.EXPORT: part['caller']}, library)
        subject = C.CDLL(str(library))
        entry = subject.descriptor_start_transport_invoke
        entry.argtypes, entry.restype = [], C.c_uint64
        subject.configure.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_uint32, C.c_uint64]
        subject.configure.restype = None
        subject.observations.argtypes, subject.observations.restype = [], C.c_void_p
        roots = {name: (C.c_ubyte * (size + 64)).in_dll(subject, 'transport_' + name + '_backing')
                 for name, size in zip(('request', 'aggregate', 'gdt'), native.ROOT_BYTES, strict=True)}
        addresses = {name: C.addressof(root) + 32 for name, root in roots.items()}
        intervals = sorted((addresses[name], addresses[name] + size)
                           for name, size in zip(roots, native.ROOT_BYTES, strict=True))
        assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
        values = {name: C.c_uint64.in_dll(subject, 'transport_' + name)
                  for name in ('entry_rsp', 'exit_rsp', 'admitted', 'fatal', 'fatal_status')}
        loaded_base = C.cast(getattr(subject, native.EXPORT), C.c_void_p).value - symbols[native.EXPORT]
        for name, symbol in (('request', 'descriptor_request'), ('aggregate', 'idt'), ('gdt', 'gdt')):
            assert addresses[name] == loaded_base + symbols[symbol]
            assert addresses[name] > 0xffffffff
        assert addresses['aggregate'] % 8 == 0
        text = parsed['sections']['.text']
        assert C.string_at(loaded_base + text['address'], text['size']) == text['data']
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        traces = []
        for status in STATUSES:
            for count in COUNTS:
                for prior in PRIORS:
                    dirty = hashlib.shake_256(seed + struct.pack('<3Q', status, count, prior)).digest(sum(native.ROOT_BYTES))
                    before_request = dirty[:2128]
                    before_aggregate, before_gdt = bytearray(dirty[2128:6344]), bytearray(dirty[6344:])
                    assert (len(before_request), len(before_aggregate), len(before_gdt)) == native.ROOT_BYTES
                    struct.pack_into('<2Q', before_aggregate, 4200, count, prior)
                    for repeat in range(2):
                        payload = int.from_bytes(hashlib.sha256(seed + struct.pack('<4Q', status, count, prior, repeat)).digest()[:8], 'little')
                        for name, value in (('request', before_request), ('aggregate', before_aggregate), ('gdt', before_gdt)):
                            C.memmove(C.addressof(roots[name]), GUARD + bytes(value) + GUARD, len(value) + 64)
                        for value in values.values():
                            value.value = 0
                        subject.configure(addresses['request'], addresses['aggregate'], addresses['gdt'], status, payload)
                        result = entry()
                        report['native_entries'] += 1
                        expected_count = (struct.unpack_from('<Q', before_aggregate, 4200)[0] + 1) & MASK
                        old_status = struct.unpack_from('<Q', before_aggregate, 4208)[0]
                        observed = list(struct.unpack('<18Q', C.string_at(subject.observations(), 144)))
                        expected_observed = [1, 0, expected_count, old_status, 2128, 4200, 72,
                            struct.unpack_from('<Q', before_request)[0], struct.unpack_from('<Q', before_request, 2120)[0],
                            struct.unpack_from('<Q', before_aggregate)[0], struct.unpack_from('<Q', before_aggregate, 4192)[0],
                            struct.unpack_from('<Q', before_gdt)[0], struct.unpack_from('<Q', before_gdt, 64)[0],
                            addresses['request'], addresses['aggregate'], addresses['gdt'], status, payload]
                        assert observed == expected_observed and result == status
                        expected_aggregate, expected_gdt = bytearray(before_aggregate), bytearray(before_gdt)
                        struct.pack_into('<Q', expected_aggregate, 0, payload)
                        struct.pack_into('<Q', expected_aggregate, 4192, MASK ^ status)
                        struct.pack_into('<2Q', expected_aggregate, 4200, expected_count, status)
                        struct.pack_into('<Q', expected_gdt, 64, payload ^ 0xa5a55a5af00f0ff0)
                        for name, value in (('request', before_request), ('aggregate', expected_aggregate), ('gdt', expected_gdt)):
                            assert bytes(roots[name]) == GUARD + bytes(value) + GUARD
                        assert values['entry_rsp'].value != 0 and values['entry_rsp'].value % 16 == 0
                        assert values['entry_rsp'].value == values['exit_rsp'].value
                        if status == 0:
                            assert values['admitted'].value == 1 and values['fatal'].value == values['fatal_status'].value == 0
                            report['activation_admission_entries'] += 1
                        else:
                            assert values['admitted'].value == 0 and values['fatal'].value == 1 and values['fatal_status'].value == status
                            report['refusal_entries'] += 1
                        report['controlled_provider_calls'] += observed[0]
                        traces.append(dict(status=status, count=count, prior=prior, repeat=repeat, payload=payload,
                            result=result, provider_observations=observed, request_sha256=native.sha(before_request),
                            before_aggregate_sha256=native.sha(before_aggregate), after_aggregate_sha256=native.sha(expected_aggregate),
                            before_gdt_sha256=native.sha(before_gdt), after_gdt_sha256=native.sha(expected_gdt),
                            telemetry={name: value.value for name, value in values.items()}))
                        before_aggregate, before_gdt = expected_aggregate, expected_gdt
        assert (report['native_entries'], report['controlled_provider_calls'],
                report['activation_admission_entries'], report['refusal_entries']) == (384, 384, 48, 336)
        assert C.string_at(loaded_base + text['address'], text['size']) == text['data']
        native.verify(part)
        assert native_report.read_bytes() == report_bytes and native.identity(native_report) == receipt
        assert fixture_source() == raw
        for relative, identity in source_inputs.items():
            assert native.identity(ROOT / relative) == identity
        for identity in tools.values():
            assert native.identity(identity['path']) == identity
        for path, digest in zip(paths, hashes, strict=True):
            assert native.sha(path.read_bytes()) == digest
        trace_path = output / 'traces.json'
        trace_path.write_text(json.dumps(traces, indent=2, sort_keys=True) + '\n')
        report.update(status='PASS', native_report=receipt, commands=commands, tools=tools, source_inputs=source_inputs,
            fixture_source=native.identity(source), fixture_observer=native.identity(observer),
            controlled_provider_c=native.identity(double_c), controlled_provider_return=native.identity(double_s),
            library=native.identity(library), traces=native.identity(trace_path), seed=native.identity(output / 'seed.bin'),
            native_object=part['caller'], native_binding=native_binding, production_transport_binding=binding,
            production_transport_copied_verbatim=True, payload_bytes_compared=384 * sum(native.ROOT_BYTES),
            guard_bytes_compared=384 * 192, repeated_root_calls=192,
            provider_status_bits=32, coordinator_status_bits=64, provider_upper_32_bits_deliberately_nonzero=True,
            provider_effects_preserved_on_refusal=True, previous_status_visible_until_provider_return=True,
            activation_admission_only_after_zero=True, all_root_guards_preserved=True,
            original_loaded_native_text_unchanged=True, original_provider_object_linked=False,
            descriptor_activation_executed=False,
            controlled_import_kind='host-only bounded descriptor provider observer with valid u32 return ABI')
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.native_report, args.output)
    print(json.dumps({name: report[name] for name in ('status', 'native_entries',
        'controlled_provider_calls', 'activation_admission_entries', 'refusal_entries')}))


if __name__ == '__main__':
    main()
