#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent linked-code and byte-stream observers for native ext2 guests."""
from __future__ import annotations
import json
from pathlib import Path
import re
import struct
import virtio_blk_legacy_support as block
ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests/fixtures/x86_ext2_readonly.S'
LINKER = ROOT / 'tests/fixtures/x86_virtio_blk_legacy.ld'
PARSER_SOURCE = ROOT / 'src/ext2_readonly.hepta'
IMAGE_BASE, IMAGE_BYTES = 0x800000, 4 * 1024 * 1024
OUTPUT_BASE, OUTPUT_BYTES = 0x600000, 131072
SECTORS = IMAGE_BYTES // 512
sha, identity, elf = block.sha, block.identity, block.elf

def native_binding(original: bytes, renamed: bytes, export: str) -> dict:
    before, after = elf(original), elf(renamed)
    assert before['bits'] == after['bits'] == 64
    assert before['kind'] == after['kind'] == 1
    assert {n for n, s in before['symbols'].items() if s['info'] >> 4 == 1} == {'f0'}
    assert {n for n, s in after['symbols'].items() if s['info'] >> 4 == 1} == {export}
    assert all(s['section'] for s in before['symbols'].values() if s['info'] >> 4 == 1)
    code = before['sections']['.text']['data']
    assert code and code == after['sections']['.text']['data']
    assert all(not s['size'] for s in before['sections'].values() if s['type'] in (4, 9))
    assert not any(s['size'] and s['flags'] & 2 and n != '.text'
                   for n, s in before['sections'].items())
    return dict(export=export, object_sha256=sha(original), renamed_sha256=sha(renamed),
                text_sha256=sha(code), text_bytes=len(code),
                entry_offset=before['symbols']['f0']['value'], relocations=0)

def executable_binding(objects: dict, linked: bytes, converted: bytes) -> dict:
    parsed = [elf(linked), elf(converted)]
    assert [p['bits'] for p in parsed] == [64, 32]
    allocated, observations = None, []
    for p in parsed:
        assert p['kind'] == 2 and p['entry'] == p['symbols']['_start']['value']
        current = {n: (s['address'], s['size'], s['flags'], s['type'], s['data'])
                   for n, s in p['sections'].items() if s['flags'] & 2}
        if allocated is not None:
            assert allocated == current
        allocated = current
        loads = [s for s in p['segments'] if s['type'] == 1]
        assert loads and all(s['address'] == s['physical'] for s in loads)
        assert all(0x100000 <= s['address'] < s['address'] + s['memory_bytes'] < 0x300000
                   for s in loads)
        assert all(s['flags'] in (5, 6) for s in loads)
        ordered = sorted(loads, key=lambda s: s['address'])
        assert all(a['address'] + a['memory_bytes'] <= b['address']
                   for a, b in zip(ordered, ordered[1:]))
        for name, section in p['sections'].items():
            if not section['flags'] & 2 or not section['size']:
                continue
            address, size = section['address'], section['size']
            owners = [s for s in loads if s['address'] <= address
                      and address + size <= s['address'] + s['memory_bytes']]
            assert len(owners) == 1, name
            owner = owners[0]
            assert bool(section['flags'] & 1) == bool(owner['flags'] & 2), name
            assert not section['flags'] & 4 or owner['flags'] & 1, name
            if section['type'] != 8:
                start = owner['offset'] + address - owner['address']
                end = start + size
                assert end <= owner['offset'] + owner['file_bytes']
                raw = linked if p['bits'] == 64 else converted
                assert raw[start:end] == section['data']
        native = {}
        for name, row in objects.items():
            before = elf(Path(row['object']['path']).read_bytes())
            code = before['sections']['.text']['data']
            anchor = p['symbols'][row['export']]['value']
            start = anchor - before['symbols']['f0']['value']
            assert block.section_bytes_at(p, start, len(code)) == code
            call = p['symbols'][row['call_site']]['value']
            return_ = p['symbols'][row['return_site']]['value']
            instruction = block.section_bytes_at(p, call, 5)
            assert instruction[0] == 0xE8 and return_ == call + 5
            assert call + 5 + struct.unpack_from('<i', instruction, 1)[0] == anchor
            native[name] = dict(export=row['export'], entry=anchor, text_start=start,
                                text_bytes=len(code), text_sha256=sha(code),
                                call_site=call, return_site=return_)
        observations.append(dict(bits=p['bits'], entry=p['entry'], native=native,
                                 load_segments=loads))
    assert observations[0]['native'] == observations[1]['native']
    return dict(native=observations[0]['native'], images=observations,
                all_native_text_bytes_bound=True, allocated_sections_identical=True,
                loaded_bytes_checked=True, resident_buffers_disjoint=True)

def observer_io_binding(raw: bytes, disassembly: bytes) -> dict:
    p = elf(raw)
    section = p['sections']['.text.boot']
    start, stop = p['symbols']['long_entry']['value'], section['size']
    cursor, writes, reads = start, [], []
    for line in disassembly.decode().splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$', line)
        if not match:
            continue
        offset, octets, operation = int(match[1], 16), bytes.fromhex(match[2]), match[3].strip()
        if not start <= offset < stop:
            continue
        assert offset == cursor and section['data'][offset:offset + len(octets)] == octets
        cursor += len(octets)
        if re.match(r'^in[bwl]?\s', operation):
            reads.append(dict(offset=offset, operation=operation))
        if re.match(r'^out[bwl]?\s', operation):
            assert '%dx' not in operation
            assert len(octets) == 2 and octets[0] in (0xE6, 0xE7)
            assert octets[1] in (0x21, 0xA1, 0xE9, 0xEA, 0xF4)
            writes.append(dict(offset=offset, port=octets[1], instruction_hex=octets.hex()))
    assert cursor == stop and not reads
    return dict(decoded_64bit_bytes=stop - start, io_reads=reads, immediate_outputs=writes,
                observer_device_configuration_writes=0, observer_virtio_writes=0,
                assembly_sector_transport=False)

def request(op: int, offset: int, count: int, pathname: str) -> bytes:
    raw = pathname.encode()
    return struct.pack('<4Q', op, offset, count, len(raw)) + raw

def expected_requests(fixture: dict) -> list:
    path = '/nested/deeper/payload.bin'
    metadata = fixture['metadata'][path]
    data = Path(fixture['files'][path]['payload_path']).read_bytes()
    sparse = Path(fixture['files']['/sparse.bin']['payload_path']).read_bytes()
    size, block_size = metadata[2], metadata[3]
    assert size == len(data) and 12 * block_size + 8192 < size < OUTPUT_BYTES
    cross = 12 * block_size - 7
    rows = [
        (request(0, 0, 0, path), 48, struct.pack('<6Q', *metadata)),
        (request(1, 0, OUTPUT_BYTES, path), size, data),
        (request(1, cross, 8192, path), 8192, data[cross:cross + 8192]),
        (request(1, size - 31, 64, path), 31, data[-31:]),
        (request(1, size + 13, 128, path), 0, b''),
        (request(1, 0, OUTPUT_BYTES, '/sparse.bin'), len(sparse), sparse),
        (request(1, 0, 4096, '/nested/no-such-entry'), (1 << 64) - 2, b''),
        (request(0, 0, 0, '/'), 48, struct.pack('<6Q', *fixture['metadata']['/'])),
    ]
    return [dict(request=q, result=rc, payload=out,
                 output=out + b'\xa5' * (OUTPUT_BYTES - len(out))) for q, rc, out in rows]

def write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')

def observe(trace: bytes, disk: bytes, fixture: dict, binding: dict) -> dict:
    assert len(disk) == IMAGE_BYTES
    expected = expected_requests(fixture)
    cursor, compared, rows = 0, 0, []
    parser = binding['native']['parser']
    snapshot = binding['native']['snapshot']
    for ordinal, wanted in enumerate(expected):
        assert cursor + 128 <= len(trace)
        header = trace[cursor:cursor + 128]
        words = struct.unpack('<16Q', header)
        assert header[:8] == b'HEX2R001'
        assert words[1:6] == (1, 128 + len(wanted['request']) + OUTPUT_BYTES,
                              ordinal, len(wanted['request']), OUTPUT_BYTES)
        assert words[6:12] == (wanted['result'], ordinal + 1, ordinal + 1, 1, 1, SECTORS)
        assert words[12:] == (parser['call_site'], parser['return_site'], 0, 0)
        cursor += 128
        actual_request = trace[cursor:cursor + words[4]]
        assert actual_request == wanted['request'], ('request bytes', ordinal)
        cursor += words[4]
        actual_output = trace[cursor:cursor + OUTPUT_BYTES]
        assert actual_output == wanted['output'], ('complete output bytes', ordinal)
        cursor += OUTPUT_BYTES
        compared += len(wanted['payload'])
        rows.append(dict(ordinal=ordinal, result=words[6], request_sha256=sha(actual_request),
                         output_sha256=sha(actual_output), returned_bytes=len(wanted['payload']),
                         complete_output_bytes_compared=OUTPUT_BYTES,
                         untouched_suffix_bytes=OUTPUT_BYTES - len(wanted['payload'])))
    assert cursor + 128 + 256 + IMAGE_BYTES == len(trace)
    header = trace[cursor:cursor + 128]
    words = struct.unpack('<16Q', header)
    assert header[:8] == b'HEX2END1'
    assert words[1:9] == (1, 128 + 256 + IMAGE_BYTES, IMAGE_BYTES, SECTORS,
                         SECTORS, SECTORS, 1, 1)
    assert words[9] >= SECTORS
    assert words[10:] == (8, 8, 0, IMAGE_BASE, OUTPUT_BASE, snapshot['call_site'])
    cursor += 128
    context_bytes = trace[cursor:cursor + 256]
    context = dict(zip(block.CONTEXT_FIELDS, struct.unpack('<32Q', context_bytes)))
    controlled = dict(magic=int.from_bytes(b'VBLK0003', 'little'), phase=1,
                      pci_target=0x80002000, guest_features=0, queue_size=1024,
                      queue_pfn=0x400000 >> 12, capacity_sectors=SECTORS,
                      avail_idx=SECTORS, last_used_idx=SECTORS,
                      request_sector=SECTORS - 1, request_op=1,
                      submissions=SECTORS, completions=SECTORS, polls=words[9],
                      last_used_head=0, last_used_len=513, last_status_byte=0,
                      last_result=1, device_status=7, pci_identity=0x10011AF4,
                      failure_code=0)
    assert {k: context[k] for k in controlled} == controlled
    assert context['last_isr'] in (0, 1)
    cursor += 256
    assert trace[cursor:] == disk, 'all native disk snapshot bytes and input preservation'
    return dict(parser_calls=8, snapshot_calls=1, native_sector_reads=SECTORS,
                native_polls=words[9], queue_position_wraps=SECTORS // 1024,
                full_ram_snapshot_bytes_compared=IMAGE_BYTES,
                full_result_bytes_compared=8 * OUTPUT_BYTES,
                returned_file_and_stat_bytes_compared=compared,
                requests_unchanged=True, parser_refusal_output_unchanged=True,
                final_snapshot_unchanged=True, faults=0, context=context,
                controlled_context_fields=sorted(controlled), results=rows)
