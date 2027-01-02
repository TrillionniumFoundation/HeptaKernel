#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind prepared shared-VM boot arguments in the actual ELF64/ELF32 images.

This is a transport gate. Native object admission, full call-stack bounds and
guest execution remain mandatory, separate gates of the containing runtime.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared shared-VM boot binding requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_prepared_shared_vm_boot_v1 as author
import disk_init_anon_config_binding_v1 as original
import disk_init_paging_config_binding_v1 as paging
import disk_init_umask_runtime109_binding_v1 as memory

SCHEMA = 'heptakernel.prepared-shared-vm-boot-binding.v1'


def identity(path, raw=None):
    path = Path(path).resolve()
    raw = path.read_bytes() if raw is None else raw
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def source_binding():
    generated = author.generated()
    for name, raw in generated.items():
        assert (ROOT / name).read_bytes() == raw, name
    result = {str(name): identity(ROOT / name, raw) for name, raw in generated.items()}
    for module in (author, original, paging, memory, original.original):
        path = Path(module.__file__).resolve()
        result[str(path.relative_to(ROOT))] = identity(path)
    result[str(Path(__file__).resolve().relative_to(ROOT))] = identity(__file__)
    return result


def relative_instruction(prefix, address, target):
    return prefix + struct.pack('<i', target - (address + len(prefix) + 4))


def call_encoding(symbols):
    """Return exact instructions, including the 64-bit load of the ELF size."""
    records = []
    site = symbols['anon_config_arguments_site']
    assert site == symbols['loader_alias_retire_guard_return']
    data = bytearray()
    for opcode, target, immediate in (
        (b'\x48\x8d\x3d', symbols['system_context'], b'\xbe' + struct.pack('<I', 65600)),
        (b'\x48\x8d\x15', symbols['runtime_state'] + 16, b'\xb9' + struct.pack('<I', 8)),
        (b'\x4c\x8d\x05', symbols['anon_config_request'], b'\x41\xb9' + struct.pack('<I', 32)),
    ):
        data += relative_instruction(opcode, site + len(data), target) + immediate
    assert len(data) == 37
    records.append(('shared-config-arguments', site, bytes(data)))
    configurations = [('anon_config', author.CONFIG, site, bytes(data))]

    site = symbols['anon_init_arguments_site']
    data = bytearray(relative_instruction(b'\x48\x8d\x3d', site, symbols['elf_file']))
    data += relative_instruction(b'\x48\x8b\x35', site + len(data), symbols['runtime_state'] + 160)
    data += relative_instruction(b'\x48\x8d\x15', site + len(data), symbols['system_context'])
    data += b'\xb9' + struct.pack('<I', 65600)
    data += relative_instruction(b'\x4c\x8d\x05', site + len(data), symbols['anon_init_state'])
    data += b'\x41\xb9' + struct.pack('<I', 16)
    assert len(data) == 39
    records.append(('prepared-cold-arguments', site, bytes(data)))
    configurations.append(('anon_init', author.COLD, site, bytes(data)))

    for name, export, site, arguments in configurations:
        called, returned = symbols[name + '_call_site'], symbols[name + '_call_return']
        assert site + len(arguments) == called and returned == called + 5
        call = relative_instruction(b'\xe8', called, symbols[export])
        guard = b'\x48\x85\xc0' + relative_instruction(b'\x0f\x85', returned + 3, symbols['fatal_status'])
        assert len(guard) == 9 and returned + len(guard) == symbols[name + '_guard_return']
        records.extend(((name + '-call', called, call), (name + '-full64-status', returned, guard)))
    assert symbols['anon_config_guard_return'] == symbols['anon_init_arguments_site']
    assert symbols['anon_init_guard_return'] == symbols['stack_arguments_site']
    assert symbols[author.CONFIG] != symbols[author.COLD]
    return records


def cold_views(symbols, physical):
    """Bind the added ELF root to the original loader allocation and size slot."""
    views = [
        dict(name='elf', address=symbols['elf_file'], bytes=65536, readonly=True),
        dict(name='system', address=symbols['system_context'], bytes=65600, readonly=False),
        dict(name='counters', address=symbols['anon_init_state'], bytes=16, readonly=False),
    ]
    intervals = [(r['address'], r['address'] + r['bytes']) for r in views]
    for index, interval in enumerate(intervals):
        assert all(original._separate(interval, other) for other in intervals[index + 1:])
        owners = [r for r in physical['resident_roots']
                  if r['start'] <= interval[0] < interval[1] <= r['end']]
        assert len(owners) == 1, (views[index]['name'], 'missing exclusive parent')
        views[index]['parent'] = owners[0]
        loads = [r for r in physical['allocated_load_segments']
                 if r['physical'] <= interval[0] < interval[1] <= r['physical'] + r['memory_bytes']]
        assert len(loads) == 1 and loads[0]['flags'] == 6
        for name in ('boot', 'fault', 'syscall', 'irq'):
            assert original._separate(interval, (symbols[name + '_stack'], symbols[name + '_top']))
    assert symbols['elf_file'] == symbols['elf_envelope'] + 40
    assert views[1]['parent']['name'] == 'system_context'
    assert symbols['runtime_state'] == symbols['exec_fetch_context']
    assert symbols['runtime_state'] + 168 <= symbols['exec_fetch_context_end']
    return dict(views=views, extent_capacity=65536,
                actual_length_address=symbols['runtime_state'] + 160,
                actual_length_bits=64, caller_loads_admitted_length=True,
                runtime_length_admission_owned_by_hia=True,
                all_three_roots_disjoint=True, all_four_stacks_excluded=True)


def binding(linked, boot, symbols=None):
    sources = source_binding()
    paths = [Path(linked).resolve(), Path(boot).resolve()]
    inputs = [(path, path.read_bytes()) for path in paths]
    physical = original.original.physical_binding(paths[0])
    converted = original.original.physical_binding(paths[1])
    actual = physical['symbols']
    if symbols is not None:
        assert symbols == actual, 'caller must supply actual final ELF symbols'
    symbols = actual
    assert symbols['HIGH_ALIAS'] == 0xffff800000000000
    assert converted['symbols'] == dict(symbols, HIGH_ALIAS=0)
    keys = ('type', 'flags', 'address', 'physical', 'file_bytes', 'memory_bytes')
    assert [{k: row[k] for k in keys} for row in converted['allocated_load_segments']] == [
        {k: row[k] for k in keys} for row in physical['allocated_load_segments']]
    assert converted['resident_roots'] == physical['resident_roots']
    configuration = original.physical_views(symbols, physical['allocated_load_segments'], physical['resident_roots'])
    cold = cold_views(symbols, physical)
    encodings = call_encoding(symbols)
    loader = original.loader_alias_binding(*paths, symbols)
    request = struct.pack('<4Q', *configuration['request_words'])
    expected_context = paging.initial_context(symbols)
    observations = []
    for (path, raw), bits in zip(inputs, (64, 32), strict=True):
        parsed = original.original.elf(raw)
        assert parsed['bits'] == bits and parsed['kind'] == 2
        text = parsed['sections']['.text']
        assert original._loaded_bytes(parsed, raw, text['address'], text['size'], 5) == text['data']
        for name, address, wanted in encodings:
            assert original._loaded_bytes(parsed, raw, address, len(wanted), 5) == wanted, (path, name)
        for export in (author.CONFIG, author.COLD):
            assert text['address'] <= symbols[export] < text['address'] + text['size']
            original._loaded_bytes(parsed, raw, symbols[export], 1, 5)
        assert original._loaded_bytes(parsed, raw, symbols['anon_config_request'], 32, 5) == request
        context, _ = memory._initial_loaded_memory(parsed, raw, symbols['system_context'], 122880)
        assert context == expected_context, 'initial complete system context differs'
        for name, address, size in (
            ('phase', symbols['runtime_state'] + 16, 8),
            ('ELF length', symbols['runtime_state'] + 160, 8),
            ('cold counters', symbols['anon_init_state'], 16),
        ):
            loaded, _ = memory._initial_loaded_memory(parsed, raw, address, size)
            assert loaded == bytes(size), (name, 'unexpected image-time state')
        observations.append(dict(image=identity(path, raw), bits=bits,
                                 text_sha256=hashlib.sha256(text['data']).hexdigest()))
    assert observations[0]['text_sha256'] == observations[1]['text_sha256']
    assert all(path.read_bytes() == raw for path, raw in inputs), 'image changed during binding'
    assert source_binding() == sources, 'source changed during binding'
    return dict(schema=SCHEMA, status='TRANSPORT_BOUND', source_inputs=sources,
                images=observations, configuration=configuration, cold=cold,
                loader_retirement=loader,
                encoded_records=[dict(name=n, address=a, bytes_hex=b.hex()) for n, a, b in encodings],
                configuration_export=author.CONFIG, cold_export=author.COLD,
                complete_u64_guards=True, actual_pt_load_bytes_checked=True,
                full_initial_context_bytes_checked=122880,
                native_object_admission_required=True, complete_stack_proof_required=True,
                immutable_ELF_lifetime_required=True, guest_executions=0,
                native_subject_calls=0, default_runtime_adopted=False, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--linked', type=Path, required=True)
    parser.add_argument('--boot', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = binding(args.linked, args.boot)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(json.dumps({key: report[key] for key in
        ('status', 'schema', 'guest_executions', 'native_subject_calls')}))


if __name__ == '__main__':
    main()
