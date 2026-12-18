#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the production stop-call transport with a full-root controlled reporter.

Host execution omits CLI/HLT and substitutes a C reporter. The unchanged HIA
owner receives the exact production arguments, alignment and restore sequence.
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
    raise SystemExit('Stop-start transport qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_stop_start_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
VALUES = (0, 1, 255, 65535, 0xffffffff, 1 << 32, (1 << 32) + 1,
          (1 << 47) - 1, 1 << 47, (1 << 63) - 1, 1 << 63, MASK)
PHASES = (0, 1, (1 << 32) + 1, MASK)
COUNTS = (0, 1, MASK - 1, MASK)
GUARD = b'\x69' * 32
SENTINEL = 0xfedcba9876543210
DOUBLE = ROOT / 'tests/fixtures/disk_init_stop_start_double.c'


def fixture_source():
    source = runtime.BOOT.read_text()
    first = source.index('stop_report_arguments_site:')
    fragment = source[first:source.index('halt_forever:', first)]
    assert fragment.count('call native_disk_init_stop_start') == 1
    assert 'stop_report_restore_return:' in fragment
    assert all(token not in fragment for token in ('cli', 'hlt', 'PHASE', 'stop_report_count_site'))
    return ('''/* Live-memory host entry; production transport copied verbatim. */
.text
.global stop_start_transport_invoke
.type stop_start_transport_invoke,@function
stop_start_transport_invoke:
    pushq %rbx
    pushq %r12
    movq %rsp,%rbx
    subq %rsi,%rsp
    movq %rsp,transport_entry_rsp(%rip)
    movabsq $0xfedcba9876543210,%r12
    movq %rdi,%rax
''' + fragment + '''    movq %rsp,transport_exit_rsp(%rip)
    movq %r12,transport_exit_r12(%rip)
    movq %rbx,%rsp
    popq %r12
    popq %rbx
    ret
.size stop_start_transport_invoke,.-stop_start_transport_invoke
.global native_disk_init_stop_report
.type native_disk_init_stop_report,@function
native_disk_init_stop_report:
    movq %rsp,transport_report_rsp(%rip)
    jmp controlled_stop_report
.size native_disk_init_stop_report,.-native_disk_init_stop_report
.data
.balign 16
.global transport_runtime_backing,transport_observation_backing
.global transport_entry_rsp,transport_exit_rsp,transport_exit_r12,transport_report_rsp
transport_runtime_backing:
    .fill 32,1,0x69
exec_fetch_context:
runtime_state:
    .fill 512,1,0
exec_fetch_context_end:
    .fill 32,1,0x69
transport_observation_backing:
    .fill 32,1,0x69
stop_report_state:
    .fill 16,1,0
    .fill 32,1,0x69
transport_entry_rsp: .quad 0
transport_exit_rsp: .quad 0
transport_exit_r12: .quad 0
transport_report_rsp: .quad 0
.section .note.GNU-stack,"",@progbits
''').encode()


def run(native_report, output):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-stop-start-transport.v1', status='FAIL',
        native_entries=0, controlled_terminal_calls=0, privileged_calls=0,
        guest_executions=0, runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        native_report = Path(native_report).resolve(); report_bytes = native_report.read_bytes()
        receipt = dict(path=str(native_report), bytes=len(report_bytes), sha256=native.sha(report_bytes))
        part = json.loads(report_bytes); native.verify(part)
        sources = (Path(__file__).resolve(), runtime.BOOT, DOUBLE, ROOT / 'tools/build_disk_init_runtime.py')
        source_inputs = {str(path.relative_to(ROOT)): native.identity(path) for path in sources}
        tools = {name: native.identity(Path(shutil.which(name)).resolve()) for name in ('cc', 'ld', 'nm')}
        commands = []
        def command(argv, *, pass_fds=()):
            process = subprocess.run(list(map(str, argv)), capture_output=True, timeout=60, pass_fds=pass_fds)
            index = len(commands)
            stdout, stderr = output / f'command-{index}.stdout', output / f'command-{index}.stderr'
            stdout.write_bytes(process.stdout); stderr.write_bytes(process.stderr)
            commands.append(dict(argv=list(map(str, argv)), returncode=process.returncode,
                stdout=native.identity(stdout), stderr=native.identity(stderr)))
            assert process.returncode == 0 and not process.stderr, commands[-1]
            return process.stdout
        raw = fixture_source(); source = output / 'transport.S'; source.write_bytes(raw)
        observer, double, library = output / 'transport.o', output / 'reporter.o', output / 'transport.so'
        command([tools['cc']['path'], '-m64', '-c', '-fPIC', '-nostdlib', source, '-o', observer])
        command([tools['cc']['path'], '-O2', '-fPIC', '-ffreestanding', '-fno-builtin',
            '-fno-stack-protector', '-fno-ident', '-fno-asynchronous-unwind-tables',
            '-fno-unwind-tables', '-Wall', '-Wextra', '-Werror',
            '-Dnative_disk_init_stop_report=controlled_stop_report', '-c', DOUBLE, '-o', double])
        assert not command([tools['nm']['path'], '-u', double])
        paths = [observer, double, Path(part['caller']['path'])]
        hashes = [native.sha(path.read_bytes()) for path in paths]
        assert hashes[-1] == part['caller']['object_sha256']
        assert not set(map(str, paths)) & {row['path'] for row in part['terminals'].values()}
        with sealed_objects(paths, hashes) as sealed:
            command([tools['ld']['path'], '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                '-o', library, *sealed['paths']], pass_fds=sealed['descriptors'])
            verify_originals(paths, sealed['payloads'])
        assert not command([tools['nm']['path'], '-u', library])
        parsed = runtime.elf(library.read_bytes())
        symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
        binding = runtime.stop_start_transport_binding(library, library, symbols)
        caller_raw = Path(part['caller']['path']).read_bytes()
        native_binding = native.contract.linked_binding(caller_raw, library,
            imports=native.IMPORTS, exports=native.EXPORTS)
        subject = C.CDLL(str(library))
        entry = subject.stop_start_transport_invoke
        entry.argtypes, entry.restype = [C.c_uint64, C.c_uint64], C.c_uint64
        subject.configure.argtypes = [C.c_void_p, C.c_void_p, C.c_uint64]
        subject.configure.restype = None
        for name in ('observations', 'snapshots'):
            getattr(subject, name).argtypes = []; getattr(subject, name).restype = C.c_void_p
        runtime_root = (C.c_ubyte * 576).in_dll(subject, 'transport_runtime_backing')
        observation_root = (C.c_ubyte * 80).in_dll(subject, 'transport_observation_backing')
        stack = {name: C.c_uint64.in_dll(subject, 'transport_' + name)
                 for name in ('entry_rsp', 'exit_rsp', 'exit_r12', 'report_rsp')}
        runtime_address, observation_address = C.addressof(runtime_root) + 32, C.addressof(observation_root) + 32
        assert runtime_address + 512 <= observation_address or observation_address + 16 <= runtime_address
        loaded_base = C.cast(getattr(subject, native.EXPORT), C.c_void_p).value - symbols[native.EXPORT]
        text = parsed['sections']['.text']
        assert C.string_at(loaded_base + text['address'], text['size']) == text['data']
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        traces = []
        for status_index, status in enumerate(VALUES):
            for phase_index, phase in enumerate(PHASES):
                for count_index, count in enumerate(COUNTS):
                    dirty = hashlib.shake_256(seed + struct.pack('<3Q', status, phase, count)).digest(528)
                    initial_runtime, initial_observation = bytearray(dirty[:512]), bytearray(dirty[512:])
                    struct.pack_into('<Q', initial_runtime, 16, phase)
                    struct.pack_into('<Q', initial_observation, 0, count)
                    for skew in (0, 8):
                        before_runtime, before_observation = initial_runtime, initial_observation
                        for repeat in range(2):
                            terminal_result = VALUES[(status_index + phase_index + count_index + repeat) % len(VALUES)]
                            C.memmove(C.addressof(runtime_root), GUARD + before_runtime + GUARD, 576)
                            C.memmove(C.addressof(observation_root), GUARD + before_observation + GUARD, 80)
                            subject.configure(runtime_address, observation_address, terminal_result)
                            returned = entry(status, skew); report['native_entries'] += 1
                            metadata = list(struct.unpack('<4Q', C.string_at(subject.observations(), 32)))
                            captured = C.string_at(subject.snapshots(), 528)
                            wanted_runtime, wanted_observation = bytearray(before_runtime), bytearray(before_observation)
                            struct.pack_into('<Q', wanted_runtime, 24, status)
                            struct.pack_into('<Q', wanted_runtime, 120, 1)
                            struct.pack_into('<Q', wanted_observation, 0,
                                (struct.unpack_from('<Q', before_observation)[0] + 1) & MASK)
                            assert captured == wanted_runtime + wanted_observation
                            struct.pack_into('<Q', wanted_observation, 8, terminal_result)
                            assert returned == terminal_result and metadata == [1, 0, phase, status]
                            assert bytes(runtime_root) == GUARD + wanted_runtime + GUARD
                            assert bytes(observation_root) == GUARD + wanted_observation + GUARD
                            assert stack['entry_rsp'].value == stack['exit_rsp'].value
                            assert stack['entry_rsp'].value % 16 == (8 - skew) % 16
                            assert stack['exit_r12'].value == SENTINEL and stack['report_rsp'].value % 16 == 8
                            report['controlled_terminal_calls'] += metadata[0]
                            traces.append(dict(status=status, phase=phase, initial_count=count, stack_skew=skew,
                                repeat=repeat, terminal_result=terminal_result, returned=returned,
                                before_runtime=bytes(before_runtime).hex(), before_observation=bytes(before_observation).hex(),
                                after_runtime=bytes(wanted_runtime).hex(), after_observation=bytes(wanted_observation).hex(),
                                import_snapshot=captured.hex(), import_arguments=metadata[2:],
                                stack={name: value.value for name, value in stack.items()}))
                            before_runtime, before_observation = wanted_runtime, wanted_observation
        assert report['native_entries'] == report['controlled_terminal_calls'] == 768
        assert C.string_at(loaded_base + text['address'], text['size']) == text['data']
        native.verify(part)
        assert native_report.read_bytes() == report_bytes and native.identity(native_report) == receipt
        assert fixture_source() == raw
        for relative, identity in source_inputs.items(): assert native.identity(ROOT / relative) == identity
        for identity in tools.values(): assert native.identity(identity['path']) == identity
        for path, digest in zip(paths, hashes, strict=True): assert native.sha(path.read_bytes()) == digest
        traces_path = output / 'traces.json'; traces_path.write_text(json.dumps(traces, indent=2, sort_keys=True) + '\n')
        report.update(status='PASS', native_report=receipt, commands=commands, tools=tools,
            source_inputs=source_inputs, fixture_source=native.identity(source),
            fixture_observer=native.identity(observer), controlled_terminal=native.identity(double),
            library=native.identity(library), traces=native.identity(traces_path), seed=native.identity(output / 'seed.bin'),
            native_object=part['caller'], native_binding=native_binding, production_transport_binding=binding,
            payload_bytes_compared=768 * 528, import_snapshot_bytes_compared=768 * 528, guard_bytes_compared=768 * 128,
            incoming_stack_alignments=[0,8], repeated_root_calls=384, full_status_and_phase_bits=64,
            original_rsp_and_r12_restored=True, production_transport_copied_verbatim=True,
            original_status_and_phase_preserved_at_import=True, report_status_published_after_import=True,
            runtime_and_observation_guards_preserved=True, original_loaded_native_text_unchanged=True,
            original_privileged_terminal_objects_linked=False, cli_and_hlt_executed=False,
            controlled_import_kind='host-only full-root C observer with stack-alignment observation')
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); report = run(args.native_report, args.output)
    print(json.dumps({name: report[name] for name in ('status','native_entries','controlled_terminal_calls','privileged_calls')}))


if __name__ == '__main__':
    main()
