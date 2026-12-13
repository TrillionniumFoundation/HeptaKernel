#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ELF, protocol and complete-disk observers for ordinary block I/O."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_virtio_blk_legacy.hepta'
ABI = ROOT / 'compatibility/x86-virtio-blk-legacy-abi.json'
FIXTURE = ROOT / 'tests/fixtures/x86_virtio_blk_legacy.S'
LINKER = ROOT / 'tests/fixtures/x86_virtio_blk_legacy.ld'
CTX, CTX_BYTES, DMA, DMA_BYTES = 0x500000, 256, 0x400000, 0x9000
SECTOR_BYTES, DISK_BYTES, QUEUE_SIZE = 512, 65536, 1024
AVAILABLE, USED, HEADER, PAYLOAD, STATUS = 0x4000, 0x5000, 0x8000, 0x8200, 0x8400
SOURCE_SECTORS = (5, 9, 17, 31, 47, 63)
DESTINATION_SECTORS = (80, 81, 82, 80, 81, 82)
RECORD_BYTES, CALL_BYTES = 38608, 200
DMA_AT = 1168
INITIAL_PCI_AT = DMA_AT + DMA_BYTES
PCI_AT, DEVICE_AT = INITIAL_PCI_AT + 256, INITIAL_PCI_AT + 512
CONTEXT_FIELDS = (
    'magic', 'phase', 'pci_target', 'io_base', 'command_before', 'command_after',
    'host_features', 'guest_features', 'queue_size', 'queue_pfn', 'capacity_sectors',
    'avail_idx', 'last_used_idx', 'request_sector', 'request_op', 'submissions',
    'completions', 'polls', 'last_used_head', 'last_used_len', 'last_status_byte',
    'last_result', 'device_status', 'saved_cf8', 'last_isr', 'pci_identity',
    'class_revision', 'subsystem_word', 'bar0_raw', 'header_word', 'capability_count',
    'failure_code',
)
CANARIES = (0x1122334455667788, 0x2233445566778899, 0x33445566778899AA,
            0x445566778899AABB, 0x5566778899AABBCC, 0x66778899AABBCCDD)
HEADER_FIELDS = (
    'version', 'record_bytes', 'event', 'ordinal', 'operation', 'sector', 'triplet',
    'request_phase', 'xor', 'attempted_calls', 'returned_calls', 'submitted_requests',
    'completed_requests', 'poll_calls', 'cr0', 'cr3', 'cr4', 'rflags', 'record_sequence',
    'pci_target', 'stack_base', 'stack_top', 'call_site', 'return_site',
    'context_base', 'dma_base', 'fault_count',
)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    return dict(path=str(path), bytes=path.stat().st_size, sha256=sha(path.read_bytes()))


def load_abi():
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.x86-virtio-blk-legacy-abi.v1'
    assert abi['source'] == str(SOURCE.relative_to(ROOT))
    assert abi['profile'] == 'hepta.hia.program.kernel-tlb.v1'
    assert abi['abi']['export'] == 'f0'
    assert abi['abi']['arguments'] == ['op:u64', 'ctx:u64', 'ctx_bytes:u64',
                                     'dma:u64', 'dma_bytes:u64', 'sector:u64']
    assert abi['abi']['sysv_registers'] == ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9']
    assert abi['operations'] == dict(init=0, read_submit=1, write_submit=2, poll=3)
    ctx, dma = abi['context'], abi['dma']
    assert (ctx['address'], ctx['bytes'], ctx['slot_bytes']) == (CTX, CTX_BYTES, 8)
    assert ctx['magic_ascii'] == 'VBLK0001'
    assert ctx['magic_u64'] == int.from_bytes(b'VBLK0001', 'little')
    assert ctx['fields'] == {name: i * 8 for i, name in enumerate(CONTEXT_FIELDS)}
    assert ctx['phases'] == dict(uninitialized=0, idle=1, pending=2, failed=3)
    expected_dma = dict(address=DMA, bytes=DMA_BYTES, descriptor=0, available=AVAILABLE,
                        used=USED, header=HEADER, payload=PAYLOAD, status=STATUS,
                        payload_bytes=512, queue_size=QUEUE_SIZE, descriptor_bytes=16,
                        header_bytes=16, status_descriptor_bytes=1, status_owned_bytes=4)
    assert all(dma[key] == value for key, value in expected_dma.items())
    assert dma['init']['all_bytes'] == 0
    assert dma['init']['available_header_u32'] == 1
    assert dma['init']['status_padded_u32'] == 0xFFFFFFFF
    assert dma['descriptor_lengths'] == [16, 512, 1]
    assert dma['descriptor_next'] == [1, 2, 0]
    assert dma['read_descriptor_flags'] == [1, 3, 2]
    assert dma['write_descriptor_flags'] == [1, 1, 2]
    return abi


def source_binding(raw, abi):
    text = raw.decode()
    assert text.startswith('hia-asm.v1 ' + abi['profile'] + ' selfhost_elf\nexports(f0)\n')
    assert not re.search(r'^import ', text, re.M)
    declaration = re.findall(r'^fn f0\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(([^)]*)\)$',
                             text, re.M)
    assert len(declaration) == 1
    arguments, effects, entry = declaration[0]
    assert len(arguments.split(',')) == 6
    assert all(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*:u64', value)
               for value in arguments.split(','))
    assert effects.split(',') == abi['abi']['effects'] and entry
    return dict(source_sha256=sha(raw), source_bytes=len(raw),
                complete_checked_in_source_is_compile_stdin=True,
                export='f0', scalar_argument_bits=[64] * 6, result_bits=64,
                compiler_profile=abi['profile'], external_imports=0)


def elf(raw):
    """Read retained ELF32/64 artifacts without executing their contents."""
    assert raw[:4] == b'\x7fELF' and raw[5:7] == b'\x01\x01'
    bits = {1: 32, 2: 64}[raw[4]]
    kind, machine = struct.unpack_from('<HH', raw, 16)
    entry = struct.unpack_from('<Q' if bits == 64 else '<I', raw, 24)[0]
    if bits == 64:
        assert machine == 62
        phoff, shoff = struct.unpack_from('<QQ', raw, 32)
        phentsize, phnum, shentsize, shnum, shstr = struct.unpack_from('<5H', raw, 54)
        assert shentsize == 64
        format_sh, format_sym = '<IIQQQQIIQQ', '<IBBHQQ'
    else:
        assert machine == 3
        phoff, shoff = struct.unpack_from('<II', raw, 28)
        phentsize, phnum, shentsize, shnum, shstr = struct.unpack_from('<5H', raw, 42)
        assert shentsize == 40
        format_sh, format_sym = '<10I', '<IIIBBH'
    assert shnum and shstr < shnum and shoff + shentsize * shnum <= len(raw)
    rows = [struct.unpack_from(format_sh, raw, shoff + i * shentsize) for i in range(shnum)]
    string_row = rows[shstr]
    strings = raw[string_row[4]:string_row[4] + string_row[5]]
    sections, indexed = {}, []
    for index, row in enumerate(rows):
        name = strings[row[0]:].split(b'\0', 1)[0].decode()
        assert name not in sections
        if row[1] != 8:
            assert row[4] + row[5] <= len(raw)
        section = dict(name=name, index=index, type=row[1], flags=row[2], address=row[3],
                       offset=row[4], size=row[5], link=row[6], info=row[7],
                       alignment=row[8], stride=row[9],
                       data=b'' if row[1] == 8 else raw[row[4]:row[4] + row[5]])
        sections[name] = section
        indexed.append(section)
    symbols = {}
    for section in indexed:
        if section['type'] != 2:
            continue
        strings = indexed[section['link']]['data']
        assert section['stride'] == struct.calcsize(format_sym)
        for offset in range(0, section['size'], section['stride']):
            row = struct.unpack_from(format_sym, section['data'], offset)
            if bits == 64:
                name_at, info, other, shndx, value, size = row
            else:
                name_at, value, size, info, other, shndx = row
            name = strings[name_at:].split(b'\0', 1)[0].decode()
            if name:
                assert name not in symbols, name
                symbols[name] = dict(name=name, info=info, other=other, section=shndx,
                                     value=value, size=size)
    segments = []
    for index in range(phnum):
        assert phentsize == (56 if bits == 64 else 32)
        row = struct.unpack_from('<IIQQQQQQ' if bits == 64 else '<8I',
                                 raw, phoff + index * phentsize)
        if bits == 64:
            type_, flags, offset, virtual, physical, filesz, memsz, align = row
        else:
            type_, offset, virtual, physical, filesz, memsz, flags, align = row
        assert filesz <= memsz and offset + filesz <= len(raw)
        segments.append(dict(type=type_, flags=flags, offset=offset, address=virtual,
                             physical=physical, file_bytes=filesz, memory_bytes=memsz, alignment=align))
    return dict(bits=bits, kind=kind, machine=machine, entry=entry, sections=sections,
                symbols=symbols, segments=segments)


def section_bytes_at(parsed, address, count):
    matches = [section for section in parsed['sections'].values()
               if section['type'] != 8 and section['address'] <= address
               and address + count <= section['address'] + section['size']]
    assert len(matches) == 1
    section = matches[0]
    offset = address - section['address']
    return section['data'][offset:offset + count]


def executable_binding(original, renamed, linked, converted):
    before, after = elf(original), elf(renamed)
    assert before['bits'] == after['bits'] == 64 and before['kind'] == after['kind'] == 1
    assert {name for name, row in before['symbols'].items() if row['info'] >> 4 == 1} == {'f0'}
    assert {name for name, row in after['symbols'].items() if row['info'] >> 4 == 1} == {'native_virtio_blk'}
    assert all(row['section'] for row in before['symbols'].values() if row['info'] >> 4 == 1)
    native = before['sections']['.text']['data']
    assert native and native == after['sections']['.text']['data']
    assert all(not row['size'] for row in before['sections'].values() if row['type'] in (4, 9))
    assert not any(row['size'] and row['flags'] & 2 and name != '.text'
                   for name, row in before['sections'].items())
    parsed = [elf(linked), elf(converted)]
    assert [row['bits'] for row in parsed] == [64, 32]
    allocated, observations = None, []
    for image in parsed:
        assert image['kind'] == 2
        sections, symbols = image['sections'], image['symbols']
        assert image['entry'] == symbols['_start']['value']
        current = {name: (s['address'], s['size'], s['flags'], s['type'], s['data'])
                   for name, s in sections.items() if s['flags'] & 2}
        if allocated is not None:
            assert current == allocated
        allocated = current
        anchor = symbols['native_virtio_blk']['value']
        start = anchor - before['symbols']['f0']['value']
        assert section_bytes_at(image, start, len(native)) == native
        call, return_ = (symbols[name]['value'] for name in ('native_call_site', 'native_return_site'))
        instruction = section_bytes_at(image, call, 5)
        assert instruction[0] == 0xE8 and return_ == call + 5
        assert call + 5 + struct.unpack_from('<i', instruction, 1)[0] == anchor
        loads = [row for row in image['segments'] if row['type'] == 1]
        assert loads and all(row['address'] == row['physical'] for row in loads)
        assert all(0x100000 <= row['address'] < row['address'] + row['memory_bytes'] < 0x300000
                   for row in loads)
        assert all(row['flags'] in (5, 6) for row in loads)
        ordered = sorted(loads, key=lambda row: row['address'])
        assert all(left['address'] + left['memory_bytes'] <= right['address']
                   for left, right in zip(ordered, ordered[1:]))
        loaded_sections = []
        for name, section in sections.items():
            if not section['flags'] & 2 or not section['size']:
                continue
            address, size = section['address'], section['size']
            owners = [row for row in loads if row['address'] <= address
                      and address + size <= row['address'] + row['memory_bytes']]
            assert len(owners) == 1, name
            owner = owners[0]
            assert bool(section['flags'] & 1) == bool(owner['flags'] & 2), name
            assert not section['flags'] & 4 or owner['flags'] & 1, name
            assert section['type'] in (1, 8), name
            file_backed = section['type'] == 1
            if file_backed:
                assert address + size <= owner['address'] + owner['file_bytes'], name
                loaded_offset = owner['offset'] + address - owner['address']
                assert section['offset'] == loaded_offset, name
                image_raw = linked if image['bits'] == 64 else converted
                assert image_raw[loaded_offset:loaded_offset + size] == section['data'], name
            else:
                assert owner['flags'] == 6 and section['flags'] & 1, name
                assert address >= owner['address'] + owner['file_bytes'], name
            loaded_sections.append(dict(section=name, address=address, bytes=size,
                                        section_file_offset=section['offset'],
                                        segment_file_offset=owner['offset'],
                                        segment_address=owner['address'],
                                        segment_flags=owner['flags'], file_backed=file_backed))
        assert symbols['stack_top']['value'] - symbols['stack']['value'] == 262144
        for name, count in (('pml4', 4096), ('pdpt', 4096), ('pd_low', 4096),
                            ('stack', 262144), ('output_record', RECORD_BYTES)):
            address = symbols[name]['value']
            assert any(row['address'] <= address and address + count <= row['address'] + row['memory_bytes']
                       for row in loads)
        assert all(symbols[name]['value'] % 4096 == 0 for name in ('pml4', 'pdpt', 'pd_low'))
        mb = sections['.multiboot']
        assert mb['offset'] + mb['size'] <= 8192
        magic, flags, checksum = struct.unpack_from('<3I', mb['data'])
        assert magic == 0x1BADB002 and flags == 3 and (magic + flags + checksum) & 0xFFFFFFFF == 0
        observations.append(dict(bits=image['bits'], image_sha256=sha(linked if image['bits'] == 64 else converted),
                                 complete_native_text_sha256=sha(native), native_text_address=start,
                                 native_text_bytes=len(native), exported_entry=anchor,
                                 call_address=call, return_address=return_, call_instruction_hex=instruction.hex(),
                                 entry=image['entry'], load_segments=loads,
                                 loaded_section_bindings=loaded_sections))
    symbols = {name: parsed[0]['symbols'][name]['value'] for name in
               ('native_virtio_blk', 'native_call_site', 'native_return_site', 'stack', 'stack_top',
                'pml4', 'pdpt', 'pd_low', 'output_record', 'long_entry')}
    assert all(parsed[1]['symbols'][name]['value'] == value for name, value in symbols.items())
    return dict(original_object_sha256=sha(original), renamed_object_sha256=sha(renamed),
                native_text_sha256=sha(native), native_text_bytes=len(native),
                all_allocated_section_contents_identical=True, symbols=symbols, images=observations,
                section_bytes_equal_loaded_segment_bytes=True,
                reserved_context=dict(address=CTX, bytes=CTX_BYTES),
                reserved_dma=dict(address=DMA, bytes=DMA_BYTES), resident_identity_mapping_end=0x800000)


def expected_requests(seed):
    """Derive every expected payload and final disk before reading guest output."""
    assert len(seed) == DISK_BYTES
    disk, rows = bytearray(seed), []
    for triplet, (source, destination) in enumerate(zip(SOURCE_SECTORS, DESTINATION_SECTORS)):
        first = bytes(disk[source * SECTOR_BYTES:(source + 1) * SECTOR_BYTES])
        changed = bytes(value ^ (triplet + 1) for value in first)
        for phase, operation, sector, payload in ((0, 1, source, first),
                                                 (1, 2, destination, changed),
                                                 (2, 1, destination, changed)):
            if operation == 2:
                disk[sector * SECTOR_BYTES:(sector + 1) * SECTOR_BYTES] = payload
            else:
                assert payload == disk[sector * SECTOR_BYTES:(sector + 1) * SECTOR_BYTES]
            rows.append(dict(ordinal=len(rows) + 1, triplet=triplet, request_phase=phase,
                             operation=operation, sector=sector, xor=triplet + 1,
                             ring_slot=len(rows) % QUEUE_SIZE, payload=payload))
    assert len(rows) == 18
    return rows, bytes(disk)


def public_requests(rows):
    return [dict(**{key: value for key, value in row.items() if key != 'payload'},
                 payload_sha256=sha(row['payload']), payload_hex=row['payload'].hex()) for row in rows]


def equal_bytes(actual, expected, label):
    if actual != expected:
        first = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b), None)
        raise AssertionError(dict(label=label, actual_bytes=len(actual), expected_bytes=len(expected),
                                  first_difference=first, actual_sha256=sha(actual),
                                  expected_sha256=sha(expected)))


def context(raw):
    assert len(raw) == CTX_BYTES
    return dict(zip(CONTEXT_FIELDS, struct.unpack('<32Q', raw)))


def context_bytes(values):
    assert set(values) == set(CONTEXT_FIELDS)
    return struct.pack('<32Q', *(values[name] for name in CONTEXT_FIELDS))


def failure_observation(trace):
    """Describe retained mapped state after failure without qualifying that state."""
    result = dict(trace_bytes=len(trace), trace_sha256=sha(trace),
                  passive_failure_record_present=False)
    if len(trace) < 768 or trace[-768:-760] != b'HVBF0001':
        return result
    raw = trace[-768:]
    stage, attempted, returned, call, return_, count = struct.unpack_from('<6Q', raw, 8)
    if count != len(raw):
        return result
    words = struct.unpack_from('<25Q', raw, 56)
    result.update(passive_failure_record_present=True, stage=chr(stage) if stage < 128 else stage,
                  attempted_calls=attempted, returned_calls=returned,
                  call_address=call, return_address=return_,
                  call_words=list(words), native_result_u64=words[6],
                  native_result_signed=words[6] if words[6] < 1 << 63 else words[6] - (1 << 64),
                  context=context(raw[256:512]), initial_pci_hex=raw[512:768].hex(),
                  preceding_trace_bytes=len(trace) - len(raw), record_sha256=sha(raw),
                  qualifies_success=False)
    return result


def call_record(raw, operation, sector, result, symbols):
    assert len(raw) == CALL_BYTES
    words = struct.unpack('<25Q', raw)
    assert words[:6] == (operation, CTX, CTX_BYTES, DMA, DMA_BYTES, sector)
    assert words[6] == result
    before_rsp, after_rsp, before_flags, after_flags, before_cf8, after_cf8 = words[7:13]
    assert before_rsp == after_rsp and before_rsp % 16 == 0
    assert symbols['stack'] + 4096 <= before_rsp <= symbols['stack_top'] - 16
    assert before_flags & 0x600 == after_flags & 0x600 == 0
    assert before_flags & 2 and after_flags & 2
    assert before_cf8 == after_cf8 and before_cf8 <= 0xFFFFFFFF
    assert words[13:19] == words[19:25] == CANARIES
    return dict(arguments=list(words[:6]), result=words[6], stack_before=before_rsp,
                stack_after=after_rsp, rflags_before=before_flags, rflags_after=after_flags,
                cf8_before=before_cf8, cf8_after=after_cf8,
                callee_saved_before=list(words[13:19]), callee_saved_after=list(words[19:25]),
                raw_sha256=sha(raw))


def pci_fields(initial, current, registers):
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
    # PCI interrupt status is device-owned; no configuration-data write is allowed.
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
    assert guest == 0 and pfn == DMA >> 12 and size == QUEUE_SIZE
    assert selected == 0 and status == 7 and low == DISK_BYTES // SECTOR_BYTES and high == 0
    return dict(pci_target=0x80002000, io_base=bar & ~3,
                command_before=before, command_after=after, host_features=host,
                guest_features=guest, queue_size=size, queue_pfn=pfn,
                capacity_sectors=low | high << 32, device_status=status,
                pci_identity=identity_, class_revision=class_, subsystem_word=subsystem,
                bar0_raw=bar, header_word=header, capability_count=len(seen))


def dma_expected(raw, request, previous_lengths, *, dma_base=DMA):
    """Compare every byte; used flags/length remain bounded, recorded device advice."""
    assert dma_base in (0x400000, 0x5e0000)
    assert len(raw) == DMA_BYTES and len(previous_lengths) == QUEUE_SIZE
    expected, lengths = bytearray(DMA_BYTES), list(previous_lengths)
    ordinal = 0 if request is None else request['ordinal']
    used_flags, used_index = struct.unpack_from('<HH', raw, USED)
    assert used_flags in (0, 1) and used_index == ordinal
    struct.pack_into('<I', expected, AVAILABLE, 1 | ordinal << 16)
    struct.pack_into('<HH', expected, USED, used_flags, ordinal)
    if request is None:
        struct.pack_into('<I', expected, STATUS, 0xFFFFFFFF)
    else:
        operation, sector = request['operation'], request['sector']
        for slot, address, length, flags, next_ in (
            (0, dma_base + HEADER, 16, 1, 1),
            (1, dma_base + PAYLOAD, 512, 3 if operation == 1 else 1, 2),
            (2, dma_base + STATUS, 1, 2, 0),
        ):
            struct.pack_into('<QIHH', expected, slot * 16, address, length, flags, next_)
        struct.pack_into('<IIQ', expected, HEADER, operation - 1, 0, sector)
        expected[PAYLOAD:PAYLOAD + SECTOR_BYTES] = request['payload']
        struct.pack_into('<I', expected, STATUS, 0xFFFFFF00)
        slot = (ordinal - 1) % QUEUE_SIZE
        head, length = struct.unpack_from('<II', raw, USED + 4 + slot * 8)
        assert head == 0
        lengths[slot] = length
    for slot, length in enumerate(lengths):
        struct.pack_into('<II', expected, USED + 4 + slot * 8, 0, length)
    equal_bytes(raw, bytes(expected), 'complete stable DMA reservation')
    return bytes(expected), lengths, used_flags


def observe(trace, seed, binding, abi):
    requests, final_disk = expected_requests(seed)
    assert len(trace) == (len(requests) + 1) * RECORD_BYTES
    symbols, rows = binding['symbols'], []
    previous_context, previous_polls, lengths = None, 0, [0] * QUEUE_SIZE
    first_pci, fixed_hardware, initial_cf8 = None, None, None
    for index in range(len(requests) + 1):
        record = trace[index * RECORD_BYTES:(index + 1) * RECORD_BYTES]
        assert record[:8] == b'HVBLK001' and not any(record[224:256])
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
        initial_pci, pci_raw, registers = record[INITIAL_PCI_AT:PCI_AT], record[PCI_AT:DEVICE_AT], record[DEVICE_AT:RECORD_BYTES]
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
            equal_bytes(completed_raw, context_bytes(expected_context), 'complete initialized context')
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
            equal_bytes(submitted_raw, context_bytes(expected_submission), 'complete submitted context')
            expected_context = dict(expected_submission)
            expected_context.update(phase=1, last_used_idx=index, completions=index,
                                    polls=header['poll_calls'], last_used_head=0,
                                    last_used_len=lengths[(index - 1) % QUEUE_SIZE],
                                    last_status_byte=0, last_result=1)
            # The driver's ISR read acknowledges it; an observer cannot repeat that
            # measurement without changing the device. Keep it a bounded diagnostic.
            assert observed_context['last_isr'] in (0, 1)
            expected_context['last_isr'] = observed_context['last_isr']
            equal_bytes(completed_raw, context_bytes(expected_context), 'complete completed context')
            equal_bytes(dma_raw[PAYLOAD:PAYLOAD + SECTOR_BYTES], request['payload'], 'entire sector payload')
            payload_sha = sha(request['payload'])
        previous_context, previous_polls = observed_context, header['poll_calls']
        rows.append(dict(header=header, last_call=last, submit_call=submitted,
                         submitted_context_sha256=sha(submitted_raw),
                         completed_context=observed_context, completed_context_sha256=sha(completed_raw),
                         dma_sha256=sha(dma_raw), expected_dma_sha256=sha(expected_dma),
                         initial_pci_sha256=sha(initial_pci), pci_sha256=sha(pci_raw),
                         legacy_registers_sha256=sha(registers),
                         device_owned_used_flags=used_flags, legacy_used_lengths=list(lengths),
                         payload_sha256=payload_sha,
                         full_read_payload_checked=bool(request and request['operation'] == 1),
                         read_bytes_checked=512 if request and request['operation'] == 1 else 0,
                         trace_record_sha256=sha(record)))
    return dict(records=rows, trace_sha256=sha(trace), trace_bytes=len(trace),
                initialized_calls=1, submitted_requests=18, completed_requests=18,
                read_requests=12, write_requests=6, read_payload_bytes_checked=12 * SECTOR_BYTES,
                native_call_attempts=rows[-1]['header']['attempted_calls'],
                native_call_returns=rows[-1]['header']['returned_calls'],
                native_poll_calls=previous_polls, final_available_index=18, final_used_index=18,
                ring_position_wrap_events=0, u16_index_rollover_exercised=False,
                fixed_head_chain_reuses_after_completion=17,
                device_advisory_fields=['used.flags', 'used[*].len'],
                driver_acknowledged_diagnostic=['last_isr'],
                used_length_is_success_condition=False, expected_final_disk_sha256=sha(final_disk))
