#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconstruct descriptor and ELF coordination bytes from original observations.

Imports no kernel or original test implementation. Performs no native execution
or emulator boot. Raw reports and observations remain read-only.
"""
import gzip
import hashlib
import json
from pathlib import Path
import struct
from verify_evidence import digest, require


def identity(path):
    size, sha = digest(Path(path))
    return {'bytes': size, 'sha256': sha}


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def descriptors(request, gdt):
    require(len(request) == 2112 and len(gdt) == 72, 'descriptor projection shape')
    fields = struct.unpack_from('<8Q', request)
    _, _, _, _, _, base, _, top = fields
    targets = struct.unpack_from('<256Q', request, 64)
    tables = bytearray(4200)
    for i, address in enumerate(targets):
        struct.pack_into('<HHBBHII', tables, i * 16,
                         address & 65535, 0x18, 1, 0x8e, address >> 16 & 65535, address >> 32, 0)
    struct.pack_into('<Q', tables, 4096 + 4, top)
    struct.pack_into('<Q', tables, 4096 + 36, top)
    struct.pack_into('<H', tables, 4096 + 102, 104)
    output = bytearray(gdt)
    struct.pack_into('<Q', output, 8, 0x00af9a000000ffff)
    struct.pack_into('<Q', output, 32, 103 | (base & 0xffffff) << 16 | 0x89 << 40 | (base >> 24 & 255) << 56)
    struct.pack_into('<Q', output, 40, base >> 32)
    return bytes(tables), bytes(output)


def descriptor_host(root, report):
    trace = Path(report['trace']['path'])
    require(trace == root / 'calls.jsonl.gz' and identity(trace) ==
            {k: report['trace'][k] for k in ('bytes', 'sha256')}, 'descriptor host trace binding')
    count = accepted = compared = 0
    with gzip.open(trace, 'rt') as stream:
        for line in stream:
            row = json.loads(line)
            require(count < len(report['cases']), 'unexpected descriptor record')
            for key in ('label', 'root_lengths', 'status', 'inputs_sha256', 'outputs_sha256'):
                require(row[key] == report['cases'][count][key], f'host trace/report {count}/{key}')
            before = [bytes.fromhex(x) for x in row['before_hex']]
            after = [bytes.fromhex(x) for x in row['after_hex']]
            require([hashlib.sha256(x).hexdigest() for x in before] == row['inputs_sha256'], f'host originals {count}')
            require([hashlib.sha256(x).hexdigest() for x in after] == row['outputs_sha256'], f'host results {count}')
            if row['status'] == 0:
                require(row['root_lengths'] == [2112, 4200, 72], f'host accepted shape {count}')
                expected_tables, expected_gdt = descriptors(before[0], before[2])
                require(after == [before[0], expected_tables, expected_gdt], f'host descriptor bytes {count}')
                accepted += 1
            else:
                require(after == before, f'host refusal modified roots {count}')
            compared += sum(map(len, after))
            count += 1
    require((count, accepted, compared) == (5409, 65, 34531056), 'descriptor host totals')
    return {'status': 'PASS', 'records': count, 'accepted': accepted,
            'refused': count - accepted, 'complete_root_bytes_recompared': compared,
            'all_success_outputs_reconstructed': True, 'all_refusals_preserve_roots': True,
            'native_calls_added_by_archival_readback': 0}


def elf_work(program):
    image = Path(program['path']).read_bytes()
    require(len(image) == program['bytes'] and hashlib.sha256(image).hexdigest() == program['sha256'], 'program identity')
    require(image[:7] == b'\x7fELF\x02\x01\x01', 'ELF header')
    phoff = struct.unpack_from('<Q', image, 32)[0]
    entsize, count = struct.unpack_from('<HH', image, 54)
    require(entsize == 56 and count == 2 and phoff + entsize * count <= len(image), 'ELF program table')
    plans = []
    for segment, page in ((0, 0), (1, 0), (1, 1), (1, 2), (1, 3)):
        typ, flags, offset, address, physical, file_bytes, memory_bytes, alignment = struct.unpack_from('<II6Q', image, phoff + segment * entsize)
        require(typ == 1 and offset + file_bytes <= len(image) and file_bytes <= memory_bytes, 'ELF load geometry')
        require((address, memory_bytes, flags) == ((0x40000000, 4096, 5) if segment == 0 else (0x40004000, 16384, 6)), 'fixed ELF segment')
        plans.append(words(offset, file_bytes, memory_bytes, address & 4095, page))
    return (words(0, 0, 1, 0, 1, 1, 1, 2, 1, 3) + b''.join(plans) + bytes(40)
            + (b'\xa5' + bytes(15)) * 5 + bytes(40) + words(1, 3, 5, 5, 5, 0))


def guest_roots(reports, runtime):
    symbols = runtime['physical_binding']['symbols']
    request = words(1, symbols['__kernel_start'], symbols['__kernel_end'], symbols['gdt'], symbols['idt'],
                    symbols['tss'], symbols['fault_stack'], symbols['fault_top'],
                    *(symbols['trap_' + str(i)] for i in range(256)))
    initial = words(0, 0x00cf9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff,
                    0, 0, 0, 0x00cff2000000ffff, 0x00affa000000ffff)
    expected_tables, available_gdt = descriptors(request, initial)
    busy_gdt = bytearray(available_gdt)
    busy_gdt[4 * 8 + 5] = 0x8b
    request_sha = hashlib.sha256(request).hexdigest()
    results = []
    for phase in ('runtime-guest', 'readonly-guest', 'process-guest'):
        for case in reports[phase]['results']:
            name = case['name'] if 'name' in case else case['case']['name']
            entered = phase == 'process-guest' or case['case']['kind'] == 'positive'
            obs = case['observations']; descriptor_report = obs['descriptor_tables']; elf_report = obs['native_elf_pages']
            dump = case['machine']['dumps']['kernel-memory']
            require(identity(dump['file']['path']) == {k: dump['file'][k] for k in ('bytes', 'sha256')}, f'guest dump identity {phase}/{name}')
            raw = Path(dump['file']['path']).read_bytes()
            def read(symbol, size):
                offset = symbols[symbol] - dump['address']
                require(0 <= offset <= len(raw) - size, f'guest read bounds {phase}/{name}/{symbol}')
                return raw[offset:offset + size]
            require(read('descriptor_request', 2112) == request, f'guest descriptor request {name}')
            require(read('descriptor_state', 16) == words(1, 0), f'guest descriptor call state {name}')
            require(read('idt', 4096) + read('tss', 104) == expected_tables, f'guest IDT/TSS {name}')
            observed = list(struct.unpack('<9Q', read('gdt', 72)))
            for i in ((1, 2, 3, 7, 8) if entered else (1, 2, 3)):
                observed[i] &= ~(1 << 40)
            require(words(*observed) == bytes(busy_gdt), f'guest GDT and busy TSS {name}')
            require(descriptor_report['request_sha256'] == request_sha and
                    descriptor_report['native_calls'] == 1 and descriptor_report['native_status'] == 0,
                    f'guest descriptor report {name}')
            work = elf_work(case['program']) if entered else bytes(488)
            require(len(work) == 488 and read('elf_page_work', 488) == work, f'guest ELF work {name}')
            require(read('elf_pages_state', 16) == words(int(entered), 0), f'guest ELF call state {name}')
            require(elf_report['work_sha256'] == hashlib.sha256(work).hexdigest() and
                    elf_report['native_calls'] == int(entered) and elf_report['native_status'] == 0,
                    f'guest ELF report {name}')
            require(elf_report['plans_reported'] == elf_report['fills_reported'] == (5 if entered else 0),
                    f'guest plan/fill summary counts {name}')
            require(read('fault_record', 256) == bytes(256), f'guest unexpected trap {name}')
            results.append({'phase': phase, 'name': name, 'descriptor_publications': 1,
                            'descriptor_request_bytes_recompared': 2112, 'descriptor_table_bytes_recompared': 4272,
                            'descriptor_call_state_bytes_recompared': 16, 'elf_page_coordination_called': entered,
                            'elf_work_bytes_recompared': 488, 'elf_call_state_bytes_recompared': 16,
                            'raw_kernel_memory_sha256': dump['file']['sha256']})
    require(len(results) == 30 and sum(r['elf_page_coordination_called'] for r in results) == 14, 'guest totals')
    return {'status': 'PASS', 'boots': 30, 'descriptor_publications': 30, 'elf_page_coordination_calls': 14,
            'elf_page_coordination_suppressed': 16, 'descriptor_request_table_and_state_bytes_recompared': 6400 * 30,
            'elf_work_and_call_state_bytes_recompared': 504 * 30,
            'all256_trap_targets_bound_to_actual_linked_labels': True,
            'busy_tss_type_exact_and_only_permitted_gdt_accessed_bits_masked': True,
            'elf_work_reconstructed_from_retained_program_headers': True,
            'original_test_code_imported': False, 'kernel_code_executed': False,
            'guest_boots_added_by_archival_readback': 0, 'results': results}
