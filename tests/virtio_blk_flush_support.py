#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary FLUSH and clean-reopen observations.

Published baseline parsers are imported unchanged. New feature negotiation,
two-descriptor FLUSH and restart expectations are explicit in this module.
"""
from __future__ import annotations

import json
from pathlib import Path
import struct
import sys

ROOT = next(path for path in Path(__file__).resolve().parents
            if (path / 'compatibility/hia-kernel-toolchain-lock.json').is_file())
sys.path.insert(0, str(ROOT / 'tests'))
import virtio_blk_legacy_support as baseline

FIXTURE = Path(__file__).resolve().parent / 'fixtures/x86_virtio_blk_flush.S'
LINKER = baseline.LINKER
CANONICAL_SOURCE = ROOT / 'src/x86_virtio_blk_legacy_flush.hepta'
CANONICAL_ABI = ROOT / 'compatibility/x86-virtio-blk-legacy-flush-abi.json'
CTX, CTX_BYTES, DMA, DMA_BYTES = baseline.CTX, baseline.CTX_BYTES, baseline.DMA, baseline.DMA_BYTES
SECTOR_BYTES, DISK_BYTES, QUEUE_SIZE = baseline.SECTOR_BYTES, baseline.DISK_BYTES, baseline.QUEUE_SIZE
AVAILABLE, USED, HEADER, PAYLOAD, STATUS = (baseline.AVAILABLE, baseline.USED, baseline.HEADER,
                                         baseline.PAYLOAD, baseline.STATUS)
RECORD_BYTES, CALL_BYTES, DMA_AT = baseline.RECORD_BYTES, baseline.CALL_BYTES, baseline.DMA_AT
INITIAL_PCI_AT, PCI_AT, DEVICE_AT = baseline.INITIAL_PCI_AT, baseline.PCI_AT, baseline.DEVICE_AT
CONTEXT_FIELDS, HEADER_FIELDS = baseline.CONTEXT_FIELDS, baseline.HEADER_FIELDS
DESTINATION_SECTORS = (80, 81, 82)
sha, identity = baseline.sha, baseline.identity
elf, executable_binding = baseline.elf, baseline.executable_binding
source_binding, equal_bytes = baseline.source_binding, baseline.equal_bytes
context, context_bytes = baseline.context, baseline.context_bytes
call_record, failure_observation = baseline.call_record, baseline.failure_observation
public_requests = baseline.public_requests


def load_abi(path):
    abi = json.loads(Path(path).read_bytes())
    original = baseline.load_abi()
    assert abi['schema'] == 'heptakernel.x86-virtio-blk-legacy-flush-abi.v1'
    assert abi['source'] == str(CANONICAL_SOURCE.relative_to(ROOT))
    assert abi['profile'] == original['profile']
    assert abi['compiler_sha256'] == original['compiler_sha256']
    assert abi['abi'] == original['abi'] and abi['pci'] == original['pci']
    assert abi['operations'] == dict(init=0, read_submit=1, write_submit=2, poll=3, flush_submit=4)
    for key in ('address', 'bytes', 'slot_bytes', 'fields', 'phases'):
        assert abi['context'][key] == original['context'][key]
    assert abi['context']['magic_ascii'] == 'VBLK0002'
    assert abi['context']['magic_u64'] == int.from_bytes(b'VBLK0002', 'little')
    fixed = dict(original['context']['post_init_fixed_values'])
    fixed.update(magic=abi['context']['magic_u64'], guest_features=512)
    assert abi['context']['post_init_fixed_values'] == fixed
    assert abi['context']['post_init_observed_fields'] == original['context']['post_init_observed_fields']
    assert {key: abi['dma'][key] for key in original['dma']} == original['dma']
    assert abi['dma']['flush_descriptor_indices'] == [0, 2]
    assert abi['dma']['flush_descriptor_flags'] == [1, 2]
    assert abi['dma']['flush_descriptor_lengths'] == [16, 1]
    assert abi['dma']['flush_descriptor_next'] == [2, 0]
    assert abi['legacy_initialization']['guest_features'] == 512
    assert abi['legacy_initialization']['required_offered_feature_bits'] == [9]
    assert abi['legacy_initialization']['config_wce_negotiated'] is False
    for key, path in (('source', baseline.SOURCE), ('abi', baseline.ABI)):
        assert abi['baseline'][key] == str(path.relative_to(ROOT))
        assert abi['baseline'][key + '_sha256'] == sha(path.read_bytes())
    assert abi['baseline']['preserved'] is True
    return abi


def expected_requests(seed):
    """Produce both guest workloads and the complete final disk before launch."""
    ordinary, final_disk = baseline.expected_requests(seed)
    writer = []
    for group in range(6):
        read, write, readback = ordinary[group * 3:group * 3 + 3]
        flush = dict(write, operation=4, sector=0)
        for phase, row in enumerate((read, write, flush, readback)):
            writer.append(dict(row, ordinal=len(writer) + 1, request_phase=phase,
                               ring_slot=len(writer) % QUEUE_SIZE))
    reader = [dict(ordinal=index + 1, triplet=index, request_phase=4,
                   operation=1, sector=sector, xor=index + 1, ring_slot=index,
                   payload=final_disk[sector * SECTOR_BYTES:(sector + 1) * SECTOR_BYTES])
              for index, sector in enumerate(DESTINATION_SECTORS)]
    assert len(writer) == 24 and len(reader) == 3
    assert [row['operation'] for row in writer] == [1, 2, 4, 1] * 6
    return writer, reader, final_disk


def pci_fields(initial, current, registers):
    """Observe the exact new FLUSH feature profile without rewriting raw input."""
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
    assert 0 <= host <= 0xFFFFFFFF and not host & (1 << 5)
    assert host & (1 << 9) and guest == 512
    assert pfn == DMA >> 12 and size == QUEUE_SIZE
    assert selected == 0 and status == 7 and low == DISK_BYTES // SECTOR_BYTES and high == 0
    return dict(pci_target=0x80002000, io_base=bar & ~3,
                command_before=before, command_after=after, host_features=host,
                guest_features=guest, queue_size=size, queue_pfn=pfn,
                capacity_sectors=low | high << 32, device_status=status,
                pci_identity=identity_, class_revision=class_, subsystem_word=subsystem,
                bar0_raw=bar, header_word=header, capability_count=len(seen))


def dma_expected(raw, request, previous_lengths):
    if request is None or request['operation'] != 4:
        return baseline.dma_expected(raw, request, previous_lengths)
    assert len(raw) == DMA_BYTES and len(previous_lengths) == QUEUE_SIZE
    assert request['sector'] == 0
    ordinal = request['ordinal']
    expected, lengths = bytearray(DMA_BYTES), list(previous_lengths)
    used_flags, used_index = struct.unpack_from('<HH', raw, USED)
    assert used_flags in (0, 1) and used_index == ordinal
    struct.pack_into('<I', expected, AVAILABLE, 1 | ordinal << 16)
    struct.pack_into('<HH', expected, USED, used_flags, ordinal)
    struct.pack_into('<QIHH', expected, 0, DMA + HEADER, 16, 1, 2)
    struct.pack_into('<QIHH', expected, 32, DMA + STATUS, 1, 2, 0)
    struct.pack_into('<IIQ', expected, HEADER, 4, 0, 0)
    expected[PAYLOAD:PAYLOAD + SECTOR_BYTES] = request['payload']
    struct.pack_into('<I', expected, STATUS, 0xFFFFFF00)
    slot = (ordinal - 1) % QUEUE_SIZE
    head, length = struct.unpack_from('<II', raw, USED + 4 + slot * 8)
    assert head == 0
    lengths[slot] = length
    for slot, length in enumerate(lengths):
        struct.pack_into('<II', expected, USED + 4 + slot * 8, 0, length)
    equal_bytes(raw, bytes(expected), 'complete stable FLUSH DMA reservation')
    return bytes(expected), lengths, used_flags


def observe(trace, requests, expected_final, binding, abi, role):
    assert role in ('writer', 'reader')
    assert len(requests) == (24 if role == 'writer' else 3)
    assert len(trace) == (len(requests) + 1) * RECORD_BYTES
    symbols, rows = binding['symbols'], []
    previous_context, previous_polls, lengths = None, 0, [0] * QUEUE_SIZE
    first_pci, fixed_hardware, initial_cf8, previous_payload = None, None, None, None
    for index in range(len(requests) + 1):
        record = trace[index * RECORD_BYTES:(index + 1) * RECORD_BYTES]
        assert record[:8] == b'HVFLU001' and not any(record[232:256])
        assert struct.unpack_from('<Q', record, 224)[0] == (1 if role == 'reader' else 0)
        header = dict(zip(HEADER_FIELDS, struct.unpack_from('<27Q', record, 8)))
        assert header['version'] == 1 and header['record_bytes'] == RECORD_BYTES
        assert header['ordinal'] == header['record_sequence'] == index
        assert header['event'] == (1 if index else 0)
        assert header['submitted_requests'] == header['completed_requests'] == index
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
        hardware = pci_fields(initial_pci, pci_raw, registers)
        if first_pci is None:
            first_pci, fixed_hardware = initial_pci, hardware
        assert initial_pci == first_pci and hardware == fixed_hardware
        observed_context = context(completed_raw)
        request = None if not index else requests[index - 1]
        expected_dma, lengths, used_flags = dma_expected(dma_raw, request, lengths)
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
            equal_bytes(completed_raw, context_bytes(expected_context), 'complete initialized FLUSH context')
            submitted, payload_sha = None, None
        else:
            assert all(header[name] == request[name] for name in
                       ('ordinal', 'operation', 'sector', 'triplet', 'request_phase', 'xor'))
            assert header['poll_calls'] >= previous_polls + 1
            submitted = call_record(submit_raw, request['operation'], request['sector'], 0, symbols)
            last = call_record(last_raw, 3, 0, 1, symbols)
            assert submitted['stack_before'] == last['stack_before'] == symbols['stack_top'] - 32
            assert submitted['cf8_before'] == last['cf8_before'] == initial_cf8
            expected_submission = dict(previous_context)
            expected_submission.update(phase=2, avail_idx=index, request_sector=request['sector'],
                                       request_op=request['operation'], submissions=index,
                                       last_status_byte=255, last_result=0)
            equal_bytes(submitted_raw, context_bytes(expected_submission), 'complete submitted FLUSH-profile context')
            expected_context = dict(expected_submission)
            expected_context.update(phase=1, last_used_idx=index, completions=index,
                                    polls=header['poll_calls'], last_used_head=0,
                                    last_used_len=lengths[(index - 1) % QUEUE_SIZE],
                                    last_status_byte=0, last_result=1)
            assert observed_context['last_isr'] in (0, 1)
            expected_context['last_isr'] = observed_context['last_isr']
            equal_bytes(completed_raw, context_bytes(expected_context), 'complete completed FLUSH-profile context')
            equal_bytes(dma_raw[PAYLOAD:PAYLOAD + SECTOR_BYTES], request['payload'], 'entire expected sector payload')
            if request['operation'] == 4:
                equal_bytes(dma_raw[PAYLOAD:PAYLOAD + SECTOR_BYTES], previous_payload,
                            'FLUSH leaves complete payload unchanged')
            payload_sha = sha(request['payload'])
        previous_context, previous_polls = observed_context, header['poll_calls']
        previous_payload = dma_raw[PAYLOAD:PAYLOAD + SECTOR_BYTES]
        rows.append(dict(header=header, role=role, last_call=last, submit_call=submitted,
                         submitted_context_sha256=sha(submitted_raw),
                         completed_context=observed_context, completed_context_sha256=sha(completed_raw),
                         dma_sha256=sha(dma_raw), expected_dma_sha256=sha(expected_dma),
                         initial_pci_sha256=sha(initial_pci), pci_sha256=sha(pci_raw),
                         legacy_registers_sha256=sha(registers),
                         device_owned_used_flags=used_flags, legacy_used_lengths=list(lengths),
                         payload_sha256=payload_sha,
                         full_read_payload_checked=bool(request and request['operation'] == 1),
                         flush_two_descriptor_completion_checked=bool(request and request['operation'] == 4),
                         read_bytes_checked=512 if request and request['operation'] == 1 else 0,
                         trace_record_sha256=sha(record)))
    return dict(records=rows, trace_sha256=sha(trace), trace_bytes=len(trace), role=role,
                initialized_calls=1, submitted_requests=len(requests), completed_requests=len(requests),
                read_requests=sum(row['operation'] == 1 for row in requests),
                write_requests=sum(row['operation'] == 2 for row in requests),
                flush_requests=sum(row['operation'] == 4 for row in requests),
                read_payload_bytes_checked=sum(row['operation'] == 1 for row in requests) * SECTOR_BYTES,
                native_call_attempts=rows[-1]['header']['attempted_calls'],
                native_call_returns=rows[-1]['header']['returned_calls'],
                native_poll_calls=previous_polls, final_available_index=len(requests), final_used_index=len(requests),
                ring_position_wrap_events=0, u16_index_rollover_exercised=False,
                head_zero_reuses_after_completion=len(requests) - 1,
                device_advisory_fields=['used.flags', 'used[*].len'],
                driver_acknowledged_diagnostic=['last_isr'],
                used_length_is_success_condition=False, expected_final_disk_sha256=sha(expected_final))
