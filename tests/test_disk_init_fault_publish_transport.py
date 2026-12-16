#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the production ordinary fault transport with supplied capture bytes.

All calls use allocated ordinary memory and return normally. The wrapper does
not execute privileged control-register reads or a hardware exception entry.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault transport qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_publish_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

BOOT = ROOT / 'arch/x86_64/disk_init_boot.S'
ABI = ROOT / 'compatibility/disk-init-fault-publish-runtime-abi.json'
MASK = (1 << 64) - 1
GUARD = b'\xa7' * 64
SIZES = (208, 256, 512)
BOUNDARIES = (0, 1, 0xffffffff, 1 << 32, (1 << 32) + 1,
              (1 << 63) - 1, 1 << 63, MASK, MASK - 21)
REGISTERS = ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')
SENTINELS = (0x0123456789abcdef, 0xfedcba9876543210,
             0x8877665544332211, 0x1122334455667788,
             0x8000000000000001, 0xffff00000000ffff)


def fixture_source():
    source = BOOT.read_text()
    begin, end = 'fault_publish_arguments_site:\n', 'fault_publish_restore_return:\n'
    assert source.count(begin) == source.count(end) == 1
    fragment = source[source.index(begin):source.index(end) + len(end)]
    assert fragment.count('call native_disk_init_fault_publish') == 1
    assert 'PHASE' not in fragment and '%cr' not in fragment
    sentinels = ''.join(f'    movabsq $0x{value:016x},%{name}\n'
                        for name, value in zip(REGISTERS, SENTINELS, strict=True))
    observations = ''.join(f'    movq %{name},transport_observed+{16 + 8 * index}(%rip)\n'
                           for index, name in enumerate(REGISTERS))
    return ('''/* Supplied bytes only: no hardware exception or CR read executes. */
.text
.global fault_transport_invoke
.type fault_transport_invoke,@function
fault_transport_invoke:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rsp,transport_top(%rip)
    movq %rdi,%rsi
    subq $208,%rsp
    movq %rsp,transport_capture_rsp(%rip)
    movq %rsp,%rdi
    movl $26,%ecx
    cld
    rep movsq
''' + sentinels + fragment + '''    movq %rax,transport_observed(%rip)
    movq %rsp,transport_observed+8(%rip)
''' + observations + '''    leaq -32(%rsp),%rsi
    leaq transport_capture_after(%rip),%rdi
    movl $26,%ecx
    cld
    rep movsq
    addq $176,%rsp
    movq %rsp,transport_observed+64(%rip)
    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size fault_transport_invoke,.-fault_transport_invoke
.data
.balign 16
.global transport_record_backing,transport_runtime_backing
.global transport_top,transport_capture_rsp,transport_observed,transport_capture_after
transport_record_backing:
    .fill 64,1,0xa7
fault_record:
    .fill 256,1,0
    .fill 64,1,0xa7
.balign 16
transport_runtime_backing:
    .fill 64,1,0xa7
exec_fetch_context:
runtime_state:
    .fill 512,1,0
    .fill 64,1,0xa7
transport_top: .quad 0
transport_capture_rsp: .quad 0
transport_observed: .fill 72,1,0
transport_capture_after: .fill 208,1,0
.section .note.GNU-stack,"",@progbits
''').encode()


def transport_binding(library):
    """Bind the complete copied production block in its real host ELF image."""
    parsed = native.elf(Path(library).read_bytes())
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    site = symbols['fault_publish_arguments_site']
    wanted = bytearray(bytes.fromhex('48 89 e7 be d0 00 00 00'))
    for opcode, target, suffix in (
            ('48 8d 15', 'fault_record', bytes.fromhex('b9 00 01 00 00')),
            ('4c 8d 05', 'exec_fetch_context', bytes.fromhex('41 b9 00 02 00 00'))):
        wanted.extend(bytes.fromhex(opcode) + struct.pack('<i', symbols[target] - (site + len(wanted) + 7)))
        wanted.extend(suffix)
    assert len(wanted) == 33 and symbols['fault_publish_call_site'] == site + 33
    returned = site + 38
    wanted.extend(b'\xe8' + struct.pack('<i', symbols[native.EXPORT] - returned))
    wanted.extend(bytes.fromhex('48 83 c4 20'))
    assert symbols['fault_publish_call_return'] == returned
    assert symbols['fault_publish_restore_return'] == site + len(wanted)
    section = parsed['sections']['.text']
    offset = site - section['address']
    assert 0 <= offset and section['data'][offset:offset + len(wanted)] == wanted
    return dict(argument_bytes=33, call_bytes=5, restore_bytes=4, complete_bytes=len(wanted),
                complete_sha256=native.sha(bytes(wanted)), complete_hex=wanted.hex(),
                original_production_fragment=True, privileged_entry_executed=False)


def expected(capture, record, runtime):
    """Independent byte-slice oracle; never consult native object instructions."""
    assert (len(capture), len(record), len(runtime)) == SIZES
    wanted_record, wanted_runtime = bytearray(record), bytearray(runtime)
    wanted_record[:176] = capture[32:208]
    wanted_record[176:208] = capture[:32]
    wanted_runtime[16:24] = (15).to_bytes(8, 'little')
    vector = int.from_bytes(capture[152:160], 'little')
    error = int.from_bytes(capture[160:168], 'little')
    return ((vector << 32) & MASK) | error, bytes(wanted_record), bytes(wanted_runtime)


def allocation(raw):
    backing = (C.c_ubyte * (len(raw) + 128)).from_buffer_copy(GUARD + raw + GUARD)
    return backing, C.addressof(backing) + 64


def check_disjoint(regions):
    ordered = sorted((address, address + size) for address, size in regions)
    assert all(first[1] <= second[0] for first, second in zip(ordered, ordered[1:]))


def cases(seed):
    inventory = []
    for vector in BOUNDARIES:
        for error in BOUNDARIES:
            inventory.append(dict(kind='boundary', vector=vector, error=error))
    for field in ('vector', 'error'):
        for bit in range(64):
            inventory.append(dict(kind='bit', field=field, bit=bit,
                                  vector=(1 << bit) if field == 'vector' else 0,
                                  error=(1 << bit) if field == 'error' else 0))
    inventory.extend(dict(kind='pattern', pattern=name) for name in ('zero', 'ones', 'walking'))
    for index, row in enumerate(inventory):
        dirty = hashlib.shake_256(seed + struct.pack('<Q', index)).digest(sum(SIZES))
        capture, record, runtime = bytearray(dirty[:208]), dirty[208:464], dirty[464:]
        if row['kind'] == 'pattern':
            capture[:] = (bytes(208) if row['pattern'] == 'zero' else b'\xff' * 208
                          if row['pattern'] == 'ones' else bytes(range(208)))
        else:
            struct.pack_into('<QQ', capture, 152, row['vector'], row['error'])
        yield dict(index=index, **row), bytes(capture), record, runtime


def verify_saved(path):
    saved = json.loads(gzip.decompress(Path(path).read_bytes()))
    rows = saved['calls']
    assert len(rows) == 231
    normal = [row for row in rows if row['kind'] == 'transport']
    refused = [row for row in rows if row['kind'] == 'shape-refusal']
    assert len(normal) == 216 and len(refused) == 15
    generated = list(cases(bytes.fromhex(saved['seed'])))
    for index, row in enumerate(normal):
        capture, record, runtime = (bytes.fromhex(row[name]) for name in ('capture', 'before_record', 'before_runtime'))
        diagnostic, wanted_record, wanted_runtime = expected(capture, record, runtime)
        assert row['returned'] == diagnostic
        assert bytes.fromhex(row['record_allocation_after']) == GUARD + wanted_record + GUARD
        assert bytes.fromhex(row['runtime_allocation_after']) == GUARD + wanted_runtime + GUARD
        assert bytes.fromhex(row['capture_allocation_after']) == GUARD + capture + GUARD
        assert bytes.fromhex(row['stack_capture_after']) == capture
        assert row['top'] % 16 == row['capture_rsp'] % 16 == 0
        assert row['capture_rsp'] == row['top'] - 208
        assert row['observed'] == [diagnostic, row['top'] - 176, *SENTINELS, row['top']]
        if 'replay_of' in row['case']:
            earlier = normal[row['case']['replay_of']]
            assert row['capture'] == earlier['capture']
            assert record == bytes.fromhex(earlier['record_allocation_after'])[64:-64]
            assert runtime == bytes.fromhex(earlier['runtime_allocation_after'])[64:-64]
        else:
            assert (row['case'], capture, record, runtime) == generated[index]
    for row in refused:
        assert tuple(row['declared']) != SIZES and row['returned'] == MASK - 21
        for size, declared, before, after in zip(SIZES, row['declared'], row['before'], row['after'], strict=True):
            assert bytes.fromhex(before) == bytes.fromhex(after)
            assert len(bytes.fromhex(after)) == max(size, declared) + 128
    return dict(calls_reread=len(rows), transport_calls_reread=len(normal),
                refusal_calls_reread=len(refused), extra_native_executions=0)


def run(native_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    native_report = Path(native_report).resolve()
    result = dict(schema='heptakernel.disk-init-fault-publish-transport.v1', status='FAIL',
                  ordinary_transport_calls=0, shape_refusal_calls=0, native_entries=0,
                  privileged_calls=0, control_register_reads=0, actual_faults=0,
                  guest_executions=0, runtime_qualified=False, full_linux_acceptance='HOLD')
    traces, commands = [], []
    try:
        report_identity = native.identity(native_report)
        part = json.loads(native_report.read_bytes())
        native.verify(part)
        inputs = {str(path.relative_to(ROOT)): native.identity(path)
                  for path in (Path(__file__).resolve(), BOOT, ABI)}
        contract = json.loads(ABI.read_bytes())
        assert contract['root_bytes'] == list(SIZES) and contract['restored_stack_bytes'] == 32
        assert contract['normal_return_is_diagnostic_not_success_status'] is True
        tools = {name: native.identity(Path(shutil.which(name) or '').resolve()) for name in ('cc', 'ld')}
        raw_fixture = fixture_source()
        source, observer, library = (output / 'transport.S', output / 'transport.o', output / 'transport.so')
        source.write_bytes(raw_fixture)

        def command(argv, **kwargs):
            index = len(commands)
            process = subprocess.run(argv, capture_output=True, timeout=60, **kwargs)
            (output / f'command-{index}.stdout').write_bytes(process.stdout)
            (output / f'command-{index}.stderr').write_bytes(process.stderr)
            commands.append([str(item) for item in argv])
            assert process.returncode == 0, process.stderr.decode(errors='replace')

        command([tools['cc']['path'], '-m64', '-c', '-fPIC', '-nostdlib', str(source), '-o', str(observer)])
        paths = [observer, Path(part['caller']['path'])]
        hashes = [native.sha(observer.read_bytes()), part['caller']['object_sha256']]
        with sealed_objects(paths, hashes) as sealed:
            command([tools['ld']['path'], '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                     '-o', str(library), *sealed['paths']], pass_fds=sealed['descriptors'])
            verify_originals(paths, sealed['payloads'])
        binding = transport_binding(library)
        original_binding = native.text_bindings({native.EXPORT: part['caller']}, library)
        subject = C.CDLL(str(library))
        entry = subject.fault_transport_invoke
        entry.argtypes, entry.restype = [C.c_void_p], C.c_uint64
        direct = getattr(subject, native.EXPORT)
        direct.argtypes, direct.restype = [C.c_void_p, C.c_uint64] * 3, C.c_uint64
        record_backing = (C.c_ubyte * 384).in_dll(subject, 'transport_record_backing')
        runtime_backing = (C.c_ubyte * 640).in_dll(subject, 'transport_runtime_backing')
        top = C.c_uint64.in_dll(subject, 'transport_top')
        capture_rsp = C.c_uint64.in_dll(subject, 'transport_capture_rsp')
        observed = (C.c_uint64 * 9).in_dll(subject, 'transport_observed')
        stack_capture = (C.c_ubyte * 208).in_dll(subject, 'transport_capture_after')
        original = native.elf(Path(part['caller']['path']).read_bytes())
        original_text = original['sections']['.text']['data']
        loaded_base = C.cast(direct, C.c_void_p).value - original['symbols'][native.EXPORT]['value']
        assert C.string_at(loaded_base, len(original_text)) == original_text
        seed = secrets.token_bytes(32)

        def invoke(case, capture, record, runtime):
            capture_backing, pointer = allocation(capture)
            before_capture = bytes(capture_backing)
            check_disjoint(((C.addressof(capture_backing), len(capture_backing)),
                            (C.addressof(record_backing), len(record_backing)),
                            (C.addressof(runtime_backing), len(runtime_backing))))
            C.memmove(C.addressof(record_backing), GUARD + record + GUARD, len(record_backing))
            C.memmove(C.addressof(runtime_backing), GUARD + runtime + GUARD, len(runtime_backing))
            C.memset(C.addressof(observed), 0x5a, C.sizeof(observed))
            C.memset(C.addressof(stack_capture), 0x5a, len(stack_capture))
            returned = entry(pointer)
            result['ordinary_transport_calls'] += 1
            result['native_entries'] += 1
            diagnostic, wanted_record, wanted_runtime = expected(capture, record, runtime)
            assert returned == diagnostic and list(observed) == [diagnostic, top.value - 176, *SENTINELS, top.value]
            assert top.value % 16 == 0 and capture_rsp.value == top.value - 208
            assert bytes(record_backing) == GUARD + wanted_record + GUARD
            assert bytes(runtime_backing) == GUARD + wanted_runtime + GUARD
            assert bytes(capture_backing) == before_capture
            assert bytes(stack_capture) == capture
            traces.append(dict(kind='transport', case=case, capture=capture.hex(), before_record=record.hex(),
                before_runtime=runtime.hex(), returned=returned, top=top.value, capture_rsp=capture_rsp.value,
                observed=list(observed), record_allocation_after=bytes(record_backing).hex(),
                runtime_allocation_after=bytes(runtime_backing).hex(), capture_allocation_after=bytes(capture_backing).hex(),
                stack_capture_after=bytes(stack_capture).hex()))

        for case, capture, record, runtime in cases(seed):
            invoke(case, capture, record, runtime)
        assert len(traces) == 212
        for index in (0, 8, 80, 211):
            earlier = traces[index]
            invoke(dict(replay_of=index), bytes.fromhex(earlier['capture']),
                   bytes.fromhex(earlier['record_allocation_after'])[64:-64],
                   bytes.fromhex(earlier['runtime_allocation_after'])[64:-64])
        refusals = []
        for index, size in enumerate(SIZES):
            for declared in (0, size - 1, size + 1, size + 8):
                lengths = list(SIZES)
                lengths[index] = declared
                refusals.append(tuple(lengths))
        refusals.extend(((207, 255, 511), (216, 264, 520), (0, 0, 0)))
        for index, lengths in enumerate(refusals):
            buffers = []
            for root, (required, declared) in enumerate(zip(SIZES, lengths, strict=True)):
                raw = hashlib.shake_256(seed + b'refusal' + struct.pack('<QQ', index, root)).digest(max(required, declared))
                buffers.append(allocation(raw))
            check_disjoint([(C.addressof(backing), len(backing)) for backing, _ in buffers])
            before = [bytes(backing) for backing, _ in buffers]
            arguments = [item for (_, pointer), size in zip(buffers, lengths, strict=True) for item in (pointer, size)]
            returned = direct(*arguments)
            result['shape_refusal_calls'] += 1
            result['native_entries'] += 1
            after = [bytes(backing) for backing, _ in buffers]
            assert returned == MASK - 21 and after == before
            traces.append(dict(kind='shape-refusal', declared=list(lengths), returned=returned,
                               before=[raw.hex() for raw in before], after=[raw.hex() for raw in after]))
        assert (result['ordinary_transport_calls'], result['shape_refusal_calls'], result['native_entries']) == (216, 15, 231)
        assert C.string_at(loaded_base, len(original_text)) == original_text
        native.verify(part)
        assert native.identity(native_report) == report_identity and fixture_source() == raw_fixture
        for relative, receipt in inputs.items():
            assert native.identity(ROOT / relative) == receipt
        for receipt in tools.values():
            assert native.identity(receipt['path']) == receipt
        trace_path = output / 'traces.json.gz'
        trace_path.write_bytes(gzip.compress(json.dumps(dict(seed=seed.hex(), calls=traces), sort_keys=True).encode(), mtime=0))
        replay = verify_saved(trace_path)
        result.update(status='PASS', normal_host_returns=231, reused_output_replays=4,
            legitimate_minus22_diagnostics=sum(row['returned'] == MASK - 21 for row in traces if row['kind'] == 'transport'),
            transport_payload_bytes_compared=216 * sum(SIZES), transport_guard_bytes_compared=216 * 384,
            refusal_allocation_bytes_compared=sum(len(bytes.fromhex(raw)) for row in traces
                if row['kind'] == 'shape-refusal' for raw in row['after']),
            source_inputs=inputs, tools=tools, native_report=report_identity,
            fixture_source=native.identity(source), fixture_observer=native.identity(observer),
            library=native.identity(library), traces=native.identity(trace_path), saved_replay=replay,
            commands=commands, native_object=part['caller'], original_native_text_binding=original_binding,
            production_transport_binding=binding, all_callee_saved_registers_preserved=True,
            supplied_stack_capture_unchanged=True, full_u64_diagnostic_retained=True,
            original_loaded_native_text_unchanged=True, only_normal_allocated_memory_used=True)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error), commands=commands)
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
        ('status', 'ordinary_transport_calls', 'shape_refusal_calls', 'native_entries',
         'normal_host_returns', 'privileged_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
