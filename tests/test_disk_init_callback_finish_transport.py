#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the production normal-return suffix with its unchanged HIA owner.

Every frame and runtime root is a live, guarded host allocation. The fixture
supplies the bridge result and returns through the exact production epilogue;
no privileged frame bridge or architectural user return runs here.
"""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import secrets
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-completion transport qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
RESULTS = (0, 1, 255, 65535, 0xffffffff, 1 << 32, (1 << 32) + 1,
           (1 << 47) - 1, 1 << 47, (1 << 63) - 1, 1 << 63, MASK)
COUNTS = (0, 1, MASK - 1, MASK)
GUARD = b'\xa7' * 32


def fixture_source():
    runtime.boot_author.check(runtime.BOOT)
    source = runtime.BOOT.read_text()
    prefix = source[source.index('syscall_callback:'):source.index('callback_observe_arguments_site:')]
    suffix = source[source.index('bridge_call_return:'):source.index('/* The sole process has terminated.')]
    assert suffix.count('call native_disk_init_callback_dispatch') == 1 and 'PHASE' not in suffix
    assert 'call native_disk_init_callback_finish' not in suffix
    assert 'callback_finish_return_end:' in suffix
    return ('''/* Live-memory host entry; saved prefix and normal suffix are copied verbatim. */
.text
.global callback_finish_transport_invoke
.type callback_finish_transport_invoke,@function
callback_finish_transport_invoke:
''' + prefix + '''    movq %rdi,captured_frame(%rip)
    movq %rsi,%rax
''' + suffix + '''process_exit:
    movq $1,transport_exit(%rip)
    jmp callback_finish_restore_return
.size callback_finish_transport_invoke,.-callback_finish_transport_invoke
/* Preserve the production full-width near guard instruction. */
    .fill 256,1,0x90
fatal_status:
    movq $1,transport_fatal(%rip)
    movq %rax,transport_fatal_status(%rip)
    jmp callback_finish_restore_return
.data
.balign 16
.global transport_runtime_backing,transport_frame_backing
.global transport_fatal,transport_fatal_status,transport_exit
transport_runtime_backing:
    .fill 32,1,0xa7
exec_fetch_context:
runtime_state:
    .fill 512,1,0
exec_fetch_context_end:
    .fill 32,1,0xa7
transport_frame_backing:
    .fill 32,1,0xa7
    .fill 160,1,0
    .fill 32,1,0xa7
captured_frame: .quad 0
transport_fatal: .quad 0
transport_fatal_status: .quad 0
transport_exit: .quad 0
.section .note.GNU-stack,"",@progbits
''').encode()


def run(native_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema='heptakernel.disk-init-callback-finish-transport.v2',
                  status='FAIL', native_entries=0, dispatcher_entries=0, finish_entries=0, privileged_calls=0,
                  frame_bridge_calls=0, guest_executions=0,
                  runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        native_report = Path(native_report).resolve()
        report_bytes = native_report.read_bytes()
        report_identity = dict(path=str(native_report), bytes=len(report_bytes), sha256=native.sha(report_bytes))
        part = json.loads(report_bytes)
        native.verify(part)
        graph_rows = {native.EXPORT: part['caller'], **part['providers']}
        assert set(graph_rows) == {native.EXPORT, native.PROVIDER}
        assert part['native_object_count'] == 2
        source_inputs = {str(p.relative_to(ROOT)): native.identity(p) for p in
                         sorted(set(native.source_paths()) | {Path(__file__).resolve(), runtime.BOOT,
                          Path(runtime.__file__).resolve(), Path(runtime.boot_author.__file__).resolve(),
                          runtime.boot_author.ORIGINAL})}
        raw = fixture_source()
        source, observer, library = (output / 'transport.S', output / 'transport.o', output / 'transport.so')
        source.write_bytes(raw)
        commands = [['cc', '-m64', '-c', '-fPIC', '-nostdlib', str(source), '-o', str(observer)]]
        for index, command in enumerate(commands):
            process = subprocess.run(command, capture_output=True, timeout=60)
            (output / f'command-{index}.stdout').write_bytes(process.stdout)
            (output / f'command-{index}.stderr').write_bytes(process.stderr)
            assert process.returncode == 0, process.stderr.decode(errors='replace')
        paths = [observer, *map(Path, part['graph']['object_paths'])]
        hashes = [native.sha(observer.read_bytes()), *part['graph']['object_sha256']]
        with sealed_objects(paths, hashes) as sealed:
            command = ['ld', '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                       '-o', str(library), *sealed['paths']]
            process = subprocess.run(command, capture_output=True, timeout=60,
                                     pass_fds=sealed['descriptors'])
            (output / 'link.stdout').write_bytes(process.stdout)
            (output / 'link.stderr').write_bytes(process.stderr)
            assert process.returncode == 0, process.stderr.decode(errors='replace')
            verify_originals(paths, sealed['payloads'])
            commands.append([str(item) for item in command])
        parsed = runtime.elf(library.read_bytes())
        symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
        binding = runtime.callback_dispatch_binding(library, library, symbols)
        native_binding = native.text_bindings(graph_rows, library)
        subject = C.CDLL(str(library))
        entry = subject.callback_finish_transport_invoke
        entry.argtypes, entry.restype = [C.c_void_p, C.c_uint64], C.c_uint64
        runtime_root = (C.c_ubyte * 576).in_dll(subject, 'transport_runtime_backing')
        frame_root = (C.c_ubyte * 224).in_dll(subject, 'transport_frame_backing')
        fatal = C.c_uint64.in_dll(subject, 'transport_fatal')
        fatal_status = C.c_uint64.in_dll(subject, 'transport_fatal_status')
        exited = C.c_uint64.in_dll(subject, 'transport_exit')
        loaded_graph = {}
        for name, row in graph_rows.items():
            original = native.elf(Path(row['path']).read_bytes())
            export_offset = original['symbols'][name]['value']
            loaded_base = C.cast(getattr(subject, name), C.c_void_p).value - export_offset
            bound = native_binding[name]
            expected = runtime.native.disk.block.section_bytes_at(parsed, bound['text_base'], bound['text_bytes'])
            assert native.sha(expected) == bound['loaded_text_sha256']
            loaded_graph[name] = (loaded_base, expected)
        def check_loaded_graph():
            for address, expected in loaded_graph.values():
                assert C.string_at(address, len(expected)) == expected
        check_loaded_graph()
        frame_address = C.addressof(frame_root) + len(GUARD)
        assert frame_address != 0
        seed = secrets.token_bytes(32)
        traces = []
        for syscall_result in RESULTS:
            for count in COUNTS:
                dirty = hashlib.shake_256(seed + struct.pack('<QQ', syscall_result, count)).digest(672)
                before_runtime, before_frame = bytearray(dirty[:512]), bytearray(dirty[512:])
                struct.pack_into('<Q', before_runtime, 40, count)
                struct.pack_into('<Q', before_frame, 112, syscall_result)
                for repeat in range(2):
                    C.memmove(C.addressof(runtime_root), GUARD + before_runtime + GUARD, 576)
                    C.memmove(C.addressof(frame_root), GUARD + before_frame + GUARD, 224)
                    fatal.value = fatal_status.value = exited.value = 0
                    returned = entry(frame_address, 0)
                    result['native_entries'] += 1
                    result['dispatcher_entries'] += 1
                    result['finish_entries'] += 1
                    assert returned == frame_address and fatal.value == exited.value == 0
                    wanted_runtime = bytearray(before_runtime)
                    struct.pack_into('<Q', wanted_runtime, 16, 11)
                    struct.pack_into('<Q', wanted_runtime, 112, syscall_result)
                    struct.pack_into('<Q', wanted_runtime, 40,
                                     (struct.unpack_from('<Q', before_runtime, 40)[0] + 1) & MASK)
                    struct.pack_into('<Q', wanted_runtime, 200, frame_address)
                    assert bytes(runtime_root) == GUARD + wanted_runtime + GUARD
                    assert bytes(frame_root) == GUARD + before_frame + GUARD
                    traces.append(dict(syscall_result=syscall_result, initial_count=count, repeat=repeat,
                        frame_address=frame_address, returned=returned,
                        before_runtime=before_runtime.hex(), before_frame=before_frame.hex(),
                        after_runtime=bytes(runtime_root)[32:-32].hex()))
                    before_runtime = wanted_runtime
        assert result['native_entries'] == result['dispatcher_entries'] == result['finish_entries'] == 96
        excluded = []
        for status in (16, 1, 17, MASK, (1 << 32) + 1, (1 << 32) + 16, (1 << 63) + 16):
            old_runtime, old_frame = bytes(runtime_root), bytes(frame_root)
            fatal.value = fatal_status.value = exited.value = 0
            returned = entry(frame_address, status)
            result['native_entries'] += 1
            result['dispatcher_entries'] += 1
            terminal = (status & 0xffffffff) == 16
            assert returned == (16 if terminal else status)
            assert exited.value == int(terminal)
            assert fatal.value == int(not terminal)
            if not terminal:
                assert fatal_status.value == status
            assert bytes(runtime_root) == old_runtime and bytes(frame_root) == old_frame
            excluded.append(dict(bridge_status=status, returned_status=returned,
                canonical_terminal_action=terminal, exit_path=bool(exited.value), fatal_path=bool(fatal.value)))
        assert result['native_entries'] == result['dispatcher_entries'] == 103
        assert result['finish_entries'] == 96 and len(excluded) == 7
        check_loaded_graph()
        native.verify(part)
        for relative, receipt in source_inputs.items():
            assert native.identity(ROOT / relative) == receipt
        assert fixture_source() == raw
        assert native_report.read_bytes() == report_bytes
        assert native.identity(native_report) == report_identity
        (output / 'traces.json').write_text(json.dumps(traces, indent=2, sort_keys=True) + '\n')
        result.update(status='PASS', reused_allocations=48, normal_host_returns=96,
            excluded_branch_entries=len(excluded), excluded_branches=excluded,
            payload_bytes_compared=96 * 672, guard_bytes_compared=96 * 128,
            excluded_payload_bytes_compared=7 * 672, excluded_guard_bytes_compared=7 * 128,
            finish_entries_follow_bound_dispatch_control_flow=True,
            dispatcher_entry_count_includes_excluded_branches=True,
            source_inputs=source_inputs, fixture_source=native.identity(source),
            fixture_observer=native.identity(observer), library=native.identity(library),
            native_report=report_identity,
            traces=native.identity(output / 'traces.json'), commands=commands,
            native_objects=graph_rows, shared_finish_provider=part['providers'][native.PROVIDER],
            native_binding=native_binding,
            production_transport_binding=binding,
            production_callback_suffix_copied_verbatim=True,
            captured_frame_return_restored=True, frame_and_runtime_guards_preserved=True,
            original_loaded_native_text_unchanged=True, only_normal_allocated_memory_used=True)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.native_report, args.output)
    print(json.dumps({name: report[name] for name in
        ('status', 'native_entries', 'normal_host_returns', 'excluded_branch_entries',
         'payload_bytes_compared', 'guard_bytes_compared', 'privileged_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
