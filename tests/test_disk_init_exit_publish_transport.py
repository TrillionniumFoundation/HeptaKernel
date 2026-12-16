#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the original production exit transport with ordinary allocated roots.

Only the argument/CALL/full-u64 guard fragment is executed. CLI, HLT, process
cleanup, privileged entry and changed native images are never executed here.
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
    raise SystemExit('Exit transport qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_exit_publish_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

BOOT = ROOT / 'arch/x86_64/disk_init_boot.S'
ABI = ROOT / 'compatibility/disk-init-exit-publish-runtime-abi.json'
MASK = (1 << 64) - 1
GUARD = b'\xa7' * 64
SIZES = (32, 512)
BOUNDARIES = (0, 1, 0xffffffff, 1 << 32, (1 << 32) + 1,
              (1 << 63) - 1, 1 << 63, MASK, MASK - 21)
REGISTERS = ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')
SENTINELS = (0x0123456789abcdef, 0xfedcba9876543210,
             0x8877665544332211, 0x1122334455667788,
             0x8000000000000001, 0xffff00000000ffff)


def production_fragment():
    source = BOOT.read_text()
    begin, end = 'exit_publish_arguments_site:\n', 'exit_publish_guard_return:\n'
    assert source.count(begin) == source.count(end) == 1
    fragment = source[source.index(begin):source.index(end) + len(end)]
    assert fragment.count('call native_disk_init_exit_publish') == 1
    assert 'PHASE' not in fragment and '%cr' not in fragment
    return fragment


def fixture_source():
    sentinels = ''.join(f'    movabsq $0x{value:016x},%{name}\n'
                        for name, value in zip(REGISTERS, SENTINELS, strict=True))
    observations = ''.join(f'    movq %{name},transport_observed+{16 + 8 * index}(%rip)\n'
                           for index, name in enumerate(REGISTERS))
    return ('''/* Ordinary production transport only; no terminal CLI/HLT. */
.text
.global exit_transport_invoke
.type exit_transport_invoke,@function
exit_transport_invoke:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $8,%rsp
    movq %rsp,transport_top(%rip)
''' + sentinels + production_fragment() + '''transport_return:
    movq %rax,transport_observed(%rip)
    movq %rsp,transport_observed+8(%rip)
''' + observations + '''    addq $8,%rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
.size exit_transport_invoke,.-exit_transport_invoke
/* Keep the unchanged JNE in its production six-byte near form. */
.fill 256,1,0x90
fatal_status:
    movq $1,transport_observed+64(%rip)
    jmp transport_return
.data
.balign 16
.global transport_process_backing,transport_runtime_backing
.global transport_top,transport_observed
transport_process_backing:
    .fill 64,1,0xa7
process_state:
    .fill 32,1,0
    .fill 64,1,0xa7
.balign 16
transport_runtime_backing:
    .fill 64,1,0xa7
exec_fetch_context:
runtime_state:
    .fill 512,1,0
    .fill 64,1,0xa7
transport_top: .quad 0
transport_observed: .fill 72,1,0
.section .note.GNU-stack,"",@progbits
''').encode()


def transport_binding(library):
    """Bind every instruction in the copied production argument/CALL/guard."""
    parsed = native.elf(Path(library).read_bytes())
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    site = symbols['exit_publish_arguments_site']
    wanted = bytearray()
    for opcode, target, suffix in (
            ('48 8d 3d', 'process_state', b'\xbe' + struct.pack('<I', 32)),
            ('48 8d 15', 'exec_fetch_context', b'\xb9' + struct.pack('<I', 512))):
        wanted.extend(bytes.fromhex(opcode) + struct.pack('<i', symbols[target] - (site + len(wanted) + 7)))
        wanted.extend(suffix)
    assert len(wanted) == 24 and symbols['exit_publish_call_site'] == site + 24
    returned = site + 29
    wanted.extend(b'\xe8' + struct.pack('<i', symbols[native.EXPORT] - returned))
    wanted.extend(bytes.fromhex('48 85 c0 0f 85') + struct.pack('<i', symbols['fatal_status'] - (returned + 9)))
    assert symbols['exit_publish_call_return'] == returned
    assert symbols['exit_publish_guard_return'] == site + len(wanted) == site + 38
    section = parsed['sections']['.text']
    offset = site - section['address']
    assert 0 <= offset and section['data'][offset:offset + len(wanted)] == wanted
    return dict(argument_bytes=24, call_bytes=5, guard_bytes=9, complete_bytes=len(wanted),
                complete_sha256=native.sha(bytes(wanted)), complete_hex=wanted.hex(),
                root_bytes=list(SIZES), status_bits=64, success_status=0,
                original_production_fragment=True, cli_hlt_executed=False)


def expected(process, runtime):
    """Independent byte-slice oracle; no native instructions or result receipts."""
    assert (len(process), len(runtime)) == SIZES
    wanted = bytearray(runtime)
    wanted[216:224] = process[8:16]
    wanted[224:232] = process[16:24]
    wanted[16:24] = (16).to_bytes(8, 'little')
    return bytes(wanted)


def allocation(raw):
    backing = (C.c_ubyte * (len(raw) + 128)).from_buffer_copy(GUARD + raw + GUARD)
    return backing, C.addressof(backing) + 64


def check_disjoint(regions):
    ordered = sorted((address, address + size) for address, size in regions)
    assert all(first[1] <= second[0] for first, second in zip(ordered, ordered[1:]))


def cases(seed):
    inventory = []
    for status in BOUNDARIES:
        for number in BOUNDARIES:
            inventory.append(dict(kind='boundary', status=status, number=number))
    for field in ('status', 'number'):
        for bit in range(64):
            inventory.append(dict(kind='bit', field=field, bit=bit,
                                  status=(1 << bit) if field == 'status' else 0,
                                  number=(1 << bit) if field == 'number' else 0))
    inventory.extend(dict(kind='pattern', pattern=name) for name in ('zero', 'ones', 'walking'))
    for index, row in enumerate(inventory):
        dirty = hashlib.shake_256(seed + struct.pack('<Q', index)).digest(sum(SIZES))
        process, runtime = bytearray(dirty[:32]), dirty[32:]
        if row['kind'] == 'pattern':
            process[:] = (bytes(32) if row['pattern'] == 'zero' else b'\xff' * 32
                          if row['pattern'] == 'ones' else bytes(range(32)))
        else:
            struct.pack_into('<QQ', process, 8, row['status'], row['number'])
        yield dict(index=index, **row), bytes(process), runtime


def refusal_shapes():
    shapes = []
    for index, size in enumerate(SIZES):
        for declared in (0, size - 1, size + 1, size + 8):
            lengths = list(SIZES)
            lengths[index] = declared
            shapes.append(tuple(lengths))
    shapes.extend(((31, 511), (40, 520), (0, 0)))
    assert len(shapes) == len(set(shapes)) == 11
    return shapes


def verify_saved(path):
    saved = json.loads(gzip.decompress(Path(path).read_bytes()))
    rows = saved['calls']
    assert len(rows) == 227
    normal = [row for row in rows if row['kind'] == 'transport']
    refused = [row for row in rows if row['kind'] == 'shape-refusal']
    assert len(normal) == 216 and len(refused) == 11
    seed = bytes.fromhex(saved['seed'])
    generated = list(cases(seed))
    for index, row in enumerate(normal):
        process, runtime = bytes.fromhex(row['before_process']), bytes.fromhex(row['before_runtime'])
        assert row['returned'] == 0
        assert bytes.fromhex(row['process_allocation_after']) == GUARD + process + GUARD
        assert bytes.fromhex(row['runtime_allocation_after']) == GUARD + expected(process, runtime) + GUARD
        assert row['top'] % 16 == 0
        assert row['observed'] == [0, row['top'], *SENTINELS, 0]
        if 'replay_of' in row['case']:
            earlier = normal[row['case']['replay_of']]
            assert process == bytes.fromhex(earlier['process_allocation_after'])[64:-64]
            assert runtime == bytes.fromhex(earlier['runtime_allocation_after'])[64:-64]
        else:
            assert (row['case'], process, runtime) == generated[index]
    for index, (row, lengths) in enumerate(zip(refused, refusal_shapes(), strict=True)):
        assert tuple(row['declared']) == lengths and row['returned'] == MASK - 21
        for root, (required, declared, before, after) in enumerate(zip(SIZES, lengths, row['before'], row['after'], strict=True)):
            raw = hashlib.shake_256(seed + b'refusal' + struct.pack('<QQ', index, root)).digest(max(required, declared))
            assert bytes.fromhex(before) == bytes.fromhex(after) == GUARD + raw + GUARD
    return dict(calls_reread=len(rows), transport_calls_reread=len(normal),
                refusal_calls_reread=len(refused), extra_native_executions=0)


def run(native_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    native_report = Path(native_report).resolve()
    result = dict(schema='heptakernel.disk-init-exit-publish-transport.v1', status='FAIL',
                  ordinary_transport_calls=0, shape_refusal_calls=0, native_entries=0,
                  privileged_calls=0, actual_faults=0, changed_native_executions=0,
                  guest_executions=0, runtime_qualified=False, full_linux_acceptance='HOLD')
    traces, commands = [], []
    try:
        report_identity = native.identity(native_report)
        part = json.loads(native_report.read_bytes())
        native.verify(part)
        inputs = {str(path.relative_to(ROOT)): native.identity(path)
                  for path in (Path(__file__).resolve(), BOOT, ABI)}
        contract = json.loads(ABI.read_bytes())
        assert contract['schema'] == 'heptakernel.disk-init-exit-publish-runtime-abi.v1'
        assert contract['root_bytes'] == list(SIZES)
        assert (contract['argument_bytes'], contract['native_call_bytes'], contract['guard_bytes']) == (24, 5, 9)
        assert contract['coordinator_status_bits'] == 64 and contract['success_status'] == 0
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
        entry = subject.exit_transport_invoke
        entry.argtypes, entry.restype = [], C.c_uint64
        direct = getattr(subject, native.EXPORT)
        direct.argtypes, direct.restype = [C.c_void_p, C.c_uint64] * 2, C.c_uint64
        process_backing = (C.c_ubyte * 160).in_dll(subject, 'transport_process_backing')
        runtime_backing = (C.c_ubyte * 640).in_dll(subject, 'transport_runtime_backing')
        top = C.c_uint64.in_dll(subject, 'transport_top')
        observed = (C.c_uint64 * 9).in_dll(subject, 'transport_observed')
        check_disjoint(((C.addressof(process_backing), len(process_backing)),
                        (C.addressof(runtime_backing), len(runtime_backing))))
        original = native.elf(Path(part['caller']['path']).read_bytes())
        original_text = original['sections']['.text']['data']
        loaded_base = C.cast(direct, C.c_void_p).value - original['symbols'][native.EXPORT]['value']
        assert C.string_at(loaded_base, len(original_text)) == original_text
        seed = secrets.token_bytes(32)

        def invoke(case, process, runtime):
            C.memmove(C.addressof(process_backing), GUARD + process + GUARD, len(process_backing))
            C.memmove(C.addressof(runtime_backing), GUARD + runtime + GUARD, len(runtime_backing))
            C.memset(C.addressof(observed), 0, C.sizeof(observed))
            returned = entry()
            result['ordinary_transport_calls'] += 1
            result['native_entries'] += 1
            assert returned == 0 and list(observed) == [0, top.value, *SENTINELS, 0]
            assert top.value % 16 == 0
            assert bytes(process_backing) == GUARD + process + GUARD
            assert bytes(runtime_backing) == GUARD + expected(process, runtime) + GUARD
            traces.append(dict(kind='transport', case=case, before_process=process.hex(),
                before_runtime=runtime.hex(), returned=returned, top=top.value, observed=list(observed),
                process_allocation_after=bytes(process_backing).hex(),
                runtime_allocation_after=bytes(runtime_backing).hex()))

        for case, process, runtime in cases(seed):
            invoke(case, process, runtime)
        assert len(traces) == 212
        for index in (0, 8, 80, 211):
            earlier = traces[index]
            invoke(dict(replay_of=index), bytes.fromhex(earlier['process_allocation_after'])[64:-64],
                   bytes.fromhex(earlier['runtime_allocation_after'])[64:-64])
        for index, lengths in enumerate(refusal_shapes()):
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
        assert (result['ordinary_transport_calls'], result['shape_refusal_calls'], result['native_entries']) == (216, 11, 227)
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
        result.update(status='PASS', normal_host_returns=227, reused_output_replays=4,
            transport_payload_bytes_compared=216 * sum(SIZES), transport_guard_bytes_compared=216 * 256,
            refusal_allocation_bytes_compared=sum(len(bytes.fromhex(raw)) for row in traces
                if row['kind'] == 'shape-refusal' for raw in row['after']),
            source_inputs=inputs, tools=tools, native_report=report_identity,
            fixture_source=native.identity(source), fixture_observer=native.identity(observer),
            library=native.identity(library), traces=native.identity(trace_path), saved_replay=replay,
            commands=commands, native_object=part['caller'], original_native_text_binding=original_binding,
            production_transport_binding=binding, production_guard_refusal_observed=False,
            all_callee_saved_registers_preserved=True, call_stack_pointer_restored=True,
            complete_process_root_unchanged=True, unnamed_runtime_bytes_preserved=488,
            full_u64_fields_copied=True, original_loaded_native_text_unchanged=True,
            only_normal_allocated_memory_used=True, intermediate_publication_order_observed=False)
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
