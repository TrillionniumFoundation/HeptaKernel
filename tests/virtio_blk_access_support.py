#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent writable/read-only media, request and complete-memory observations."""
from __future__ import annotations

import json
from pathlib import Path
import struct

import virtio_blk_legacy_support as baseline

ROOT = baseline.ROOT
SOURCE = ROOT / 'src/x86_virtio_blk_legacy_access.hepta'
ABI = ROOT / 'compatibility/x86-virtio-blk-legacy-access-abi.json'
FIXTURE = ROOT / 'tests/fixtures/x86_virtio_blk_access.S'
LINKER = baseline.LINKER
CTX, CTX_BYTES, DMA, DMA_BYTES = baseline.CTX, baseline.CTX_BYTES, baseline.DMA, baseline.DMA_BYTES
SECTOR_BYTES, DISK_BYTES, QUEUE_SIZE = baseline.SECTOR_BYTES, baseline.DISK_BYTES, baseline.QUEUE_SIZE
AVAILABLE, USED, HEADER, PAYLOAD, STATUS = (baseline.AVAILABLE, baseline.USED, baseline.HEADER,
                                         baseline.PAYLOAD, baseline.STATUS)
RECORD_BYTES, CALL_BYTES, DMA_AT = baseline.RECORD_BYTES, baseline.CALL_BYTES, baseline.DMA_AT
INITIAL_PCI_AT, PCI_AT, DEVICE_AT = baseline.INITIAL_PCI_AT, baseline.PCI_AT, baseline.DEVICE_AT
CONTEXT_FIELDS, HEADER_FIELDS = baseline.CONTEXT_FIELDS, baseline.HEADER_FIELDS
DESTINATION_SECTORS = baseline.DESTINATION_SECTORS
sha, identity = baseline.sha, baseline.identity
elf, executable_binding, source_binding = baseline.elf, baseline.executable_binding, baseline.source_binding
equal_bytes, context, context_bytes = baseline.equal_bytes, baseline.context, baseline.context_bytes
call_record, failure_observation = baseline.call_record, baseline.failure_observation
public_requests = baseline.public_requests
EROFS = (1 << 64) - 30


def load_abi():
    abi, original = json.loads(ABI.read_bytes()), baseline.load_abi()
    assert abi['schema'] == 'heptakernel.x86-virtio-blk-legacy-access-abi.v1'
    assert abi['source'] == str(SOURCE.relative_to(ROOT))
    for key in ('profile', 'compiler_sha256', 'abi', 'dma', 'operations', 'pci', 'legacy_register_offsets'):
        assert abi[key] == original[key]
    assert abi['returns'] == dict(original['returns'], EROFS=-30)
    for key in ('address', 'bytes', 'slot_bytes', 'fields', 'phases'):
        assert abi['context'][key] == original['context'][key]
    assert abi['context']['magic_ascii'] == 'VBLK0003'
    assert abi['context']['magic_u64'] == int.from_bytes(b'VBLK0003', 'little')
    fixed = dict(original['context']['post_init_fixed_values'])
    fixed.update(magic=abi['context']['magic_u64'])
    del fixed['guest_features']
    assert abi['context']['post_init_fixed_values'] == fixed
    assert abi['legacy_initialization']['guest_features'] == 'host_features & 32'
    assert abi['legacy_initialization']['readonly_feature_negotiated'] is True
    for key, path in (('source', baseline.SOURCE), ('abi', baseline.ABI)):
        assert abi['baseline'][key] == str(path.relative_to(ROOT))
        assert abi['baseline'][key + '_sha256'] == sha(path.read_bytes())
    assert abi['baseline']['preserved'] is True
    return abi


def expected_requests(seed, readonly):
    assert len(seed) == DISK_BYTES and type(readonly) is bool
    disk, requests, completed = bytearray(seed), [], 0
    for group, (source, destination) in enumerate(zip(baseline.SOURCE_SECTORS, DESTINATION_SECTORS)):
        original = bytes(disk[source * 512:(source + 1) * 512])
        changed = bytes(value ^ (group + 1) for value in original)
        if not readonly:
            disk[destination * 512:(destination + 1) * 512] = changed
        readback = bytes(disk[destination * 512:(destination + 1) * 512])
        for phase, operation, sector, payload in ((0, 1, source, original),
                                                   (1, 2, destination, changed),
                                                   (2, 1, destination, readback)):
            refused = readonly and operation == 2
            if not refused:
                completed += 1
            requests.append(dict(ordinal=completed, event_sequence=len(requests) + 1,
                                 operation=operation, sector=sector, triplet=group,
                                 request_phase=phase, xor=group + 1, payload=payload,
                                 refused=refused, result=EROFS if refused else 0))
    assert len(requests) == 18 and completed == (12 if readonly else 18)
    return requests, bytes(disk)


def pci_fields(initial, current, registers, readonly):
    assert len(initial) == len(current) == 256 and len(registers) == 64
    u16 = lambda data, at: struct.unpack_from('<H', data, at)[0]
    u32 = lambda data, at: struct.unpack_from('<I', data, at)[0]
    identity_, class_, header, bar, subsystem = (u32(current, at) for at in (0, 8, 12, 16, 44))
    assert identity_ == 0x10011AF4 and class_ == 0x01000000
    assert (header >> 16) & 0x7F == 0 and subsystem >> 16 == 2
    assert bar & 3 == 1 and 0x100 <= (bar & ~3) <= 0xFFE4
    before, after = u16(initial, 4), u16(current, 4)
    assert after == before | 5
    expected_pci = bytearray(initial)
    struct.pack_into('<H', expected_pci, 4, after)
    expected_pci[6] = (expected_pci[6] & ~8) | (current[6] & 8)
    equal_bytes(current, bytes(expected_pci), 'PCI configuration except command and interrupt status')
    seen, pointer = [], current[52] & ~3 if u16(current, 6) & 16 else 0
    while pointer:
        assert pointer % 4 == 0 and 64 <= pointer <= 252 and pointer not in seen
        assert len(seen) < 48 and current[pointer] != 0x11
        seen.append(pointer)
        pointer = current[pointer + 1] & ~3
    host, guest, pfn, size, selected, status, low, high = struct.unpack('<8Q', registers)
    assert 0 <= host <= 0xFFFFFFFF and bool(host & 32) == readonly
    assert guest == (32 if readonly else 0) == host & 32
    assert pfn == DMA >> 12 and size == QUEUE_SIZE
    assert selected == 0 and status == 7 and low == DISK_BYTES // SECTOR_BYTES and high == 0
    return dict(pci_target=0x80002000, io_base=bar & ~3,
                command_before=before, command_after=after, host_features=host,
                guest_features=guest, queue_size=size, queue_pfn=pfn,
                capacity_sectors=low | high << 32, device_status=status,
                pci_identity=identity_, class_revision=class_, subsystem_word=subsystem,
                bar0_raw=bar, header_word=header, capability_count=len(seen))


def observe(trace, seed, binding, abi, readonly):
    requests, final_disk = expected_requests(seed, readonly)
    assert len(trace) == (len(requests) + 1) * RECORD_BYTES
    symbols, rows = binding['symbols'], []
    previous_context, previous_polls, previous_dma = None, 0, None
    lengths = [0] * QUEUE_SIZE
    first_pci, fixed_hardware, initial_cf8 = None, None, None
    for index in range(len(requests) + 1):
        record = trace[index * RECORD_BYTES:(index + 1) * RECORD_BYTES]
        assert record[:8] == b'HVACC001' and not any(record[224:256])
        header = dict(zip(HEADER_FIELDS, struct.unpack_from('<27Q', record, 8)))
        request = requests[index - 1] if index else None
        refused = bool(request and request['refused'])
        completed = request['ordinal'] if request else 0
        assert header['version'] == 1 and header['record_bytes'] == RECORD_BYTES
        assert header['record_sequence'] == index and header['ordinal'] == completed
        assert header['event'] == (2 if refused else 1 if index else 0)
        assert header['submitted_requests'] == header['completed_requests'] == completed
        assert header['attempted_calls'] == header['returned_calls'] == 1 + index + header['poll_calls']
        assert header['fault_count'] == 0 and header['rflags'] & 0x600 == 0
        assert header['cr0'] & 0x80010001 == 0x80010001
        assert header['cr4'] & 0x20 and not header['cr4'] & (1 << 12)
        assert header['cr3'] == symbols['pml4']
        assert (header['context_base'], header['dma_base'], header['pci_target']) == (CTX, DMA, 0x80002000)
        for field, symbol in (('stack_base', 'stack'), ('stack_top', 'stack_top'),
                              ('call_site', 'native_call_site'), ('return_site', 'native_return_site')):
            assert header[field] == symbols[symbol]
        last_raw, submit_raw = record[256:456], record[456:656]
        submitted_raw, completed_raw = record[656:912], record[912:1168]
        dma_raw = record[DMA_AT:INITIAL_PCI_AT]
        initial_pci, pci_raw, registers = (record[INITIAL_PCI_AT:PCI_AT],
                                           record[PCI_AT:DEVICE_AT], record[DEVICE_AT:RECORD_BYTES])
        hardware = pci_fields(initial_pci, pci_raw, registers, readonly)
        if first_pci is None:
            first_pci, fixed_hardware = initial_pci, hardware
        assert initial_pci == first_pci and hardware == fixed_hardware
        observed_context = context(completed_raw)
        if refused:
            expected_dma = bytearray(previous_dma)
            expected_dma[PAYLOAD:PAYLOAD + 512] = request['payload']
            equal_bytes(dma_raw, bytes(expected_dma), 'EROFS preserves complete DMA after caller payload preparation')
            used_flags = struct.unpack_from('<H', dma_raw, USED)[0]
        else:
            expected_dma, lengths, used_flags = baseline.dma_expected(dma_raw, request, lengths)
        if not index:
            assert header['operation'] == header['sector'] == header['triplet'] == header['request_phase'] == 0
            assert header['xor'] == 1 and header['poll_calls'] == 0
            assert not any(submit_raw + submitted_raw)
            last = call_record(last_raw, 0, 0, 0, symbols)
            assert last['stack_before'] == symbols['stack_top'] - 16
            initial_cf8 = last['cf8_before']
            expected_context = dict.fromkeys(CONTEXT_FIELDS, 0)
            expected_context.update(hardware)
            expected_context.update(magic=abi['context']['magic_u64'], phase=1,
                                    last_status_byte=255, saved_cf8=initial_cf8)
            equal_bytes(completed_raw, context_bytes(expected_context), 'complete initialized access context')
            submitted, payload_sha = None, None
        else:
            assert all(header[name] == request[name] for name in
                       ('ordinal', 'operation', 'sector', 'triplet', 'request_phase', 'xor'))
            submitted = call_record(submit_raw, request['operation'], request['sector'], request['result'], symbols)
            last = call_record(last_raw, 2, request['sector'], EROFS, symbols) if refused else call_record(last_raw, 3, 0, 1, symbols)
            assert submitted['stack_before'] == last['stack_before'] == symbols['stack_top'] - 32
            assert submitted['cf8_before'] == last['cf8_before'] == initial_cf8
            if refused:
                assert header['poll_calls'] == previous_polls
                expected_context = dict(previous_context, last_result=EROFS)
                equal_bytes(submitted_raw, context_bytes(expected_context), 'EROFS context changes only last_result')
                equal_bytes(completed_raw, submitted_raw, 'no completion path after EROFS')
            else:
                assert header['poll_calls'] >= previous_polls + 1
                expected_submission = dict(previous_context)
                expected_submission.update(phase=2, avail_idx=completed, request_sector=request['sector'],
                                           request_op=request['operation'], submissions=completed,
                                           last_status_byte=255, last_result=0)
                equal_bytes(submitted_raw, context_bytes(expected_submission), 'complete submitted access context')
                expected_context = dict(expected_submission)
                expected_context.update(phase=1, last_used_idx=completed, completions=completed,
                                        polls=header['poll_calls'], last_used_head=0,
                                        last_used_len=lengths[(completed - 1) % QUEUE_SIZE],
                                        last_status_byte=0, last_result=1)
                assert observed_context['last_isr'] in (0, 1)
                expected_context['last_isr'] = observed_context['last_isr']
                equal_bytes(completed_raw, context_bytes(expected_context), 'complete completed access context')
            equal_bytes(dma_raw[PAYLOAD:PAYLOAD + 512], request['payload'], 'entire sector payload')
            payload_sha = sha(request['payload'])
        previous_context, previous_polls, previous_dma = observed_context, header['poll_calls'], dma_raw
        rows.append(dict(header=header, last_call=last, submit_call=submitted,
                         submitted_context_sha256=sha(submitted_raw), completed_context=observed_context,
                         completed_context_sha256=sha(completed_raw), dma_sha256=sha(dma_raw),
                         expected_dma_sha256=sha(expected_dma), initial_pci_sha256=sha(initial_pci),
                         pci_sha256=sha(pci_raw), legacy_registers_sha256=sha(registers),
                         device_owned_used_flags=used_flags, legacy_used_lengths=list(lengths),
                         payload_sha256=payload_sha, refused_write=refused,
                         read_bytes_checked=512 if request and request['operation'] == 1 else 0,
                         trace_record_sha256=sha(record)))
    completed = 12 if readonly else 18
    return dict(records=rows, trace_sha256=sha(trace), trace_bytes=len(trace), readonly=readonly,
                initialized_calls=1, submitted_requests=completed, completed_requests=completed,
                read_requests=12, write_requests=0 if readonly else 6, refused_writes=6 if readonly else 0,
                read_payload_bytes_checked=12 * 512,
                native_call_attempts=rows[-1]['header']['attempted_calls'],
                native_call_returns=rows[-1]['header']['returned_calls'], native_poll_calls=previous_polls,
                final_available_index=completed, final_used_index=completed,
                ring_position_wrap_events=0, u16_index_rollover_exercised=False,
                fixed_head_chain_reuses_after_completion=completed - 1,
                device_advisory_fields=['used.flags', 'used[*].len'],
                driver_acknowledged_diagnostic=['last_isr'], used_length_is_success_condition=False,
                expected_final_disk_sha256=sha(final_disk))
