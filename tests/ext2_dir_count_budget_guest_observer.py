#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete-root observer for fully mapped count-budget device guests."""
from __future__ import annotations
import struct
import sys
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Count-budget observations require assertions')
import ext2_dir_count_budget_guest_support as build
import ext2_dir_count_budget_guest_cases as case_model
MASK, sha = build.MASK, build.sha

def cases():
    return case_model.cases(build)

def preflight(case):
    return case_model.preflight(case)

def drive(case, visit):
    return case_model.drive(case, visit)

def observe(trace, case, binding, linked):
    roots = build.root_specs(case)
    root_bytes = sum(size for _, _, size in roots)
    record_bytes = 256+root_bytes
    at, ordinal, tables = 0, 0, case['tables']
    observations = []
    sectors = len(case['image'])//512
    def visit(entry, transaction, code, expected, events):
        nonlocal at, ordinal, tables
        start = at
        assert at+record_bytes <= len(trace), ('missing native return', ordinal)
        words = struct.unpack_from('<32Q', trace, at)
        assert trace[at:at+8] == b'DCOOUT01'
        ordinal += 1
        site = binding['call_sites'][build.ENTRY_LABELS[entry]]
        assert words[1:10] == (1, record_bytes, transaction, entry, code,
            ordinal, ordinal, 1, 1), ('native return header', ordinal, words)
        assert words[10:16] == (build.TABLES, build.TABLES, binding['stack_top']-16,
            binding['stack_top'], site['call_site'], site['return_site'])
        assert words[16]&0x600 == 0 and words[17] == 0
        assert words[18:24] == (build.IMAGE, len(case['image']), build.RAW, build.SYSTEM,
            build.OWNER, len(case['physical']))
        assert words[24:30] == build.SENTINELS and words[30:] == (sectors, 0)
        at += 256
        actual, pages, receipts = {}, {}, []
        for name, address, size in roots:
            seen = trace[at:at+size]
            assert len(seen) == size
            if name in ('raw', 'system', 'owner'):
                guard = {'raw':b'\x93', 'system':b'\xa1', 'owner':b'\x5a'}[name]*32
                wanted = guard+expected[name]+guard
                actual[name] = seen[32:-32]
            elif name == 'tables':
                build.physical.compare_tables(seen, tables)
                tables = seen
                wanted = seen
            elif name.startswith('physical-'):
                page = address+32
                wanted = build.physical_root(page, expected['physical'])
                pages[page] = seen[32:-32]
            else:
                assert name in ('stack-guard', 'declared-end-guard')
                wanted = b'\xc7'*64 if name == 'stack-guard' else b'\xac'*4096
            assert seen == wanted, ('complete root', ordinal, name,
                next((i for i, (a, b) in enumerate(zip(seen, wanted)) if a != b), None))
            receipts.append(dict(name=name, address=address, bytes=size,
                stream_offset=at, sha256=sha(seen)))
            at += size
        actual['physical'] = pages
        observations.append(dict(ordinal=ordinal, entry=build.ENTRY_LABELS[entry],
            transaction=transaction, return_code=code, stream_offset=start, roots=receipts))
        return actual
    result = drive(case, visit)
    span, stimulus = binding['complete_native_text'], binding['stimulus']
    assert at+256 <= len(trace)
    words = struct.unpack_from('<32Q', trace, at)
    assert trace[at:at+8] == b'DCOEND01'
    assert words[1:17] == (1, ordinal, len(case['frames']), len(case['frames']),
        len(case['setup']), len(case['image']), span['address'], span['bytes'],
        stimulus['address'], stimulus['bytes'], 1, 1, 0, binding['stack'],
        binding['stack_top'], 0), ('complete final header', words)
    assert words[17:] == (0,)*15
    at += 256
    device_raw = trace[at:at+256]
    assert len(device_raw) == 256
    device = dict(zip(build.block.CONTEXT_FIELDS, struct.unpack('<32Q', device_raw), strict=True))
    controlled = dict(magic=int.from_bytes(b'VBLK0003','little'), phase=1,
        pci_target=0x80002000, guest_features=32, queue_size=1024, queue_pfn=1024,
        capacity_sectors=sectors, avail_idx=sectors, last_used_idx=sectors,
        request_sector=sectors-1, request_op=1, submissions=sectors, completions=sectors,
        last_used_head=0, last_used_len=513, last_status_byte=0, last_result=1,
        device_status=7, pci_identity=0x10011af4, failure_code=0)
    assert {k:device[k] for k in controlled} == controlled
    assert device['polls'] >= sectors and device['last_isr'] in (0, 1)
    at += 256
    image = trace[at:at+len(case['image'])+64]
    assert image == b'\xc5'*32+case['image']+b'\xc5'*32
    at += len(image)
    parsed = build.elf(linked)
    for section in (span, stimulus):
        actual = trace[at:at+section['bytes']]
        assert len(actual) == section['bytes'] and sha(actual) == section['sha256']
        assert actual == build.block.section_bytes_at(parsed, section['address'], section['bytes'])
        at += len(actual)
    assert trace[at:] == b'\xc7'*64
    return dict(result, native_returns=ordinal, native_snapshot_calls=1,
        native_sector_reads=sectors, full_root_bytes_compared=ordinal*root_bytes,
        raw_frame_bytes_compared=ordinal*160, system_bytes_compared=ordinal*122880,
        owner_bytes_compared=ordinal*1336192,
        physical_page_bytes_compared=ordinal*len(case['physical'])*4096,
        page_table_bytes_checked=ordinal*24576, full_image_bytes_compared=len(case['image']),
        loaded_native_text_bytes_compared=span['bytes'], stimulus_bytes_compared=stimulus['bytes'],
        cpl3_entry_qualified=False, injected_provider_controls_executed=0,
        faults=0, stopped_action=0, retained_observations_consumed=True,
        observations=observations, device_context=device, controlled_device_fields=sorted(controlled))
