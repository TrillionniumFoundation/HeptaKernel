#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the production callback prefix with its original ordinary HIA owner.

The fixture stops before the privileged TLS entry. Every allocation is live
and writable; this campaign makes normal host calls only.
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
    raise SystemExit('Callback transport qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_observe_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
FRAMES = (0, 1, 255, 65535, 0xffffffff, 1 << 32, (1 << 32) + 1,
          (1 << 47) - 1, 1 << 47, (1 << 63) - 1, 1 << 63, MASK)
COUNTS = (0, 1, MASK - 1, MASK)
GUARD = b'\xa7' * 32


def fixture_source():
    source = runtime.BOOT.read_text()
    # The callback observation guard now falls through to active-GS sampling.
    # Copy only the ordinary observation prefix; the original machine binding
    # below still proves its complete prologue, arguments, call and guard.
    prefix = source[source.index('syscall_callback:'):source.index('tls_active_gs_call_site:')]
    assert prefix.count('call native_disk_init_callback_observe') == 1
    assert prefix.count('    call ') == 1
    assert 'call native_disk_init_tls_' not in prefix
    assert 'PHASE' not in prefix
    return ('''/* Ordinary test entry; the production prefix is copied verbatim below. */
.text
.global callback_transport_invoke,syscall_callback
.type callback_transport_invoke,@function
callback_transport_invoke:
    subq $8,%rsp
    leaq -64(%rsp),%rax
    movq %rax,transport_expected_rsp(%rip)
    call syscall_callback
    addq $8,%rsp
    ret
.size callback_transport_invoke,.-callback_transport_invoke
.set boot_flow_end,syscall_callback
.type syscall_callback,@function
''' + prefix + '''tls_active_gs_call_site:
callback_transport_restore:
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size syscall_callback,.-syscall_callback
/* Keep the production guard's rel32 instruction form. */
    .fill 256,1,0x90
fatal_status:
    movq $1,transport_fatal(%rip)
    jmp callback_transport_restore
.data
.balign 16
.global transport_runtime_backing,transport_slot_backing
.global transport_expected_rsp,transport_fatal
transport_runtime_backing:
    .fill 32,1,0xa7
exec_fetch_context:
runtime_state:
    .fill 512,1,0
    .fill 32,1,0xa7
transport_slot_backing:
    .fill 32,1,0xa7
captured_frame:
    .fill 8,1,0
    .fill 32,1,0xa7
transport_expected_rsp: .quad 0
transport_fatal: .quad 0
.section .note.GNU-stack,"",@progbits
''').encode()


def run(native_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema='heptakernel.disk-init-callback-observe-transport.v1',
                  status='FAIL', native_entries=0, privileged_calls=0,
                  frame_bridge_calls=0, guest_executions=0,
                  runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        part = json.loads(Path(native_report).read_bytes())
        native.verify(part)
        source_inputs = {str(p.relative_to(ROOT)): native.identity(p) for p in
                         (Path(__file__).resolve(), runtime.BOOT,
                          ROOT / 'tools/build_disk_init_runtime.py')}
        raw = fixture_source()
        source, observer, library = (output / 'transport.S', output / 'transport.o', output / 'transport.so')
        source.write_bytes(raw)
        commands = [
            ['cc', '-m64', '-c', '-fPIC', '-nostdlib', str(source), '-o', str(observer)],
        ]
        for index, command in enumerate(commands):
            process = subprocess.run(command, capture_output=True, timeout=60)
            (output / f'command-{index}.stdout').write_bytes(process.stdout)
            (output / f'command-{index}.stderr').write_bytes(process.stderr)
            assert process.returncode == 0, process.stderr.decode(errors='replace')
        paths = [observer, Path(part['caller']['path'])]
        hashes = [native.sha(observer.read_bytes()), part['caller']['object_sha256']]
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
        binding = runtime.callback_observe_binding(library, library, symbols)
        native_binding = native.text_bindings({native.EXPORT: part['caller']}, library)
        subject = C.CDLL(str(library))
        entry = subject.callback_transport_invoke
        entry.argtypes, entry.restype = [C.c_uint64], C.c_uint64
        runtime_root = (C.c_ubyte * 576).in_dll(subject, 'transport_runtime_backing')
        slot_root = (C.c_ubyte * 72).in_dll(subject, 'transport_slot_backing')
        expected_rsp = C.c_uint64.in_dll(subject, 'transport_expected_rsp')
        fatal = C.c_uint64.in_dll(subject, 'transport_fatal')
        original = runtime.elf(Path(part['caller']['path']).read_bytes())['sections']['.text']['data']
        export_offset = native.elf(Path(part['caller']['path']).read_bytes())['symbols'][native.EXPORT]['value']
        loaded_base = C.cast(getattr(subject, native.EXPORT), C.c_void_p).value - export_offset
        assert C.string_at(loaded_base, len(original)) == original
        seed = secrets.token_bytes(32)
        traces = []
        for frame in FRAMES:
            for count in COUNTS:
                dirty = hashlib.shake_256(seed + struct.pack('<QQ', frame, count)).digest(520)
                before_runtime, before_slot = bytearray(dirty[:512]), bytearray(dirty[512:])
                struct.pack_into('<Q', before_runtime, 32, count)
                for repeat in range(2):
                    C.memmove(C.addressof(runtime_root), GUARD + before_runtime + GUARD, 576)
                    C.memmove(C.addressof(slot_root), GUARD + before_slot + GUARD, 72)
                    fatal.value = 0
                    returned = entry(frame)
                    result['native_entries'] += 1
                    assert returned == 0 and fatal.value == 0
                    rsp = expected_rsp.value
                    assert rsp != 0 and rsp % 16 == 0
                    wanted_runtime, wanted_slot = bytearray(before_runtime), bytearray(before_slot)
                    struct.pack_into('<Q', wanted_slot, 0, frame)
                    struct.pack_into('<Q', wanted_runtime, 192, frame)
                    struct.pack_into('<Q', wanted_runtime, 184, rsp)
                    struct.pack_into('<Q', wanted_runtime, 32,
                                     (struct.unpack_from('<Q', before_runtime, 32)[0] + 1) & MASK)
                    struct.pack_into('<Q', wanted_runtime, 16, 12)
                    assert bytes(runtime_root) == GUARD + wanted_runtime + GUARD
                    assert bytes(slot_root) == GUARD + wanted_slot + GUARD
                    traces.append(dict(frame=frame, initial_count=count, repeat=repeat,
                        expected_callback_rsp=rsp, returned=returned,
                        before_runtime=before_runtime.hex(), before_slot=before_slot.hex(),
                        after_runtime=bytes(runtime_root)[32:-32].hex(),
                        after_slot=bytes(slot_root)[32:-32].hex()))
                    before_runtime, before_slot = wanted_runtime, wanted_slot
        assert result['native_entries'] == 96
        assert C.string_at(loaded_base, len(original)) == original
        native.verify(part)
        for relative, receipt in source_inputs.items():
            assert native.identity(ROOT / relative) == receipt
        assert fixture_source() == raw
        (output / 'traces.json').write_text(json.dumps(traces, indent=2, sort_keys=True) + '\n')
        result.update(status='PASS', reused_allocations=48, normal_host_returns=96,
            payload_bytes_compared=96 * 520, guard_bytes_compared=96 * 128,
            source_inputs=source_inputs, fixture_source=native.identity(source),
            fixture_observer=native.identity(observer), library=native.identity(library),
            native_report=native.identity(Path(native_report).resolve()),
            traces=native.identity(output / 'traces.json'), commands=commands,
            native_object=part['caller'], native_binding=native_binding,
            production_transport_binding=binding,
            expected_rsp_derived_before_callback_call=True,
            production_callback_prefix_copied_verbatim=True,
            production_callback_prefix_end='tls_active_gs_call_site',
            fixture_stops_before_privileged_tls=True,
            original_loaded_native_text_unchanged=True,
            only_normal_allocated_memory_used=True)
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
        ('status', 'native_entries', 'normal_host_returns', 'payload_bytes_compared',
         'guard_bytes_compared', 'privileged_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
