#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent canonical-state, trace and physical-layout checks for ext2 VFS."""
from __future__ import annotations
from pathlib import Path
import struct
import ext2_virtio_support as common
import ext2_vfs_host_support as host
import virtio_blk_legacy_support as block

ROOT = common.ROOT
FIXTURE = ROOT / 'tests/fixtures/x86_ext2_vfs.S'
LINKER = common.LINKER
IMAGE_BASE, IMAGE_BYTES = 0x800000, 4194304
USER_BASE, USER_BYTES = 0x600000, 4096
STATE_BASE, STATE_BYTES = 0x610000, 9024
REPLY_BASE, REPLY_BYTES = 0x620000, 96
REQUEST_BASE, REQUEST_BYTES = 0x630000, 224
CTX_BASE, CTX_BYTES = 0x500000, 256
DMA_BASE, DMA_BYTES = 0x400000, 0x9000
SECTORS = IMAGE_BYTES // 512
KINDS = {'import': 1, 'open': 2, 'read': 3, 'scalar': 4, 'lifecycle': 5}
RECORD_BYTES = 256 + 288 + 4160 + 160 + 9088
sha, identity, elf, write_json = common.sha, common.identity, common.elf, common.write_json
words = host.words


def stimulus(refusal=False):
    """Only operation requests: no disk bytes or expected file-derived results."""
    second = '/vfs/not-present.bin' if refusal else '/vfs/beta.bin'
    query = host.import_request('/vfs/alpha.bin', second)
    rows = [dict(kind='import', request=query, name=0)]
    if refusal:
        return rows
    operations = [
        ('open', 1, 0, 0), ('read', 0, 31, 0), ('dup', 0, 0, 0),
        ('read', 1, 37, 0), ('seek', 0, -17, 2), ('read', 1, 64, 0),
        ('read', 0, 1, 0), ('open', 2, 0, 0), ('read', 2, 4096, 0),
        ('seek', 2, 0, 0), ('read', 2, 0, 0), ('close', 1, 0, 0),
        ('close', 0, 0, 0), ('close', 2, 0, 0), ('read', 0, 1, 0),
        ('open', 1, 0, 0), ('read', 0, 16, 0), ('close', 0, 0, 0),
    ]
    for operation, fd, value, extra in operations:
        if operation == 'open':
            kind, name = 'open', fd
            request = host.saved_registers(257, host.MASK - 99, USER_BASE + 32, 0) + host.namespace()
        elif operation == 'read':
            kind, name = 'read', 0
            request = host.saved_registers(0, fd, USER_BASE, value)
        else:
            kind, name = ('scalar' if operation == 'seek' else 'lifecycle'), 0
            request = host.saved_registers({'dup': 32, 'close': 3, 'seek': 8}[operation], fd, value, extra)
        rows.append(dict(kind=kind, request=request, name=name,
                         operation=operation, fd=fd, value=value, extra=extra))
    rows.append(dict(kind='import', request=query, name=0))
    assert len(rows) == 20
    return rows


def assembly_requests(refusal=False):
    rows = stimulus(refusal)
    lines = ['.section .rodata,"a",@progbits', '.balign 8',
             'request_table:', '.global request_table,request_table_end']
    for i, row in enumerate(rows):
        lines.append('    .quad ' + ','.join(map(str, (KINDS[row['kind']], 'packet_' + str(i), len(row['request']), row['name']))))
    lines.append('request_table_end:')
    for i, row in enumerate(rows):
        lines.append('packet_' + str(i) + ':')
        raw = row['request']
        for at in range(0, len(raw), 16):
            lines.append('    .byte ' + ','.join(str(x) for x in raw[at:at + 16]))
    return ('\n'.join(lines) + '\n').encode()


def expected_calls(fixture, refusal=False):
    first = Path(fixture['files']['/vfs/alpha.bin']['payload_path']).read_bytes()
    second = Path(fixture['files']['/vfs/beta.bin']['payload_path']).read_bytes()
    assert (len(first), len(second)) == (4096, 3073)
    model = host.imported_model(first, second)
    state, results = bytes(STATE_BYTES), []
    for ordinal, row in enumerate(stimulus(refusal)):
        before = state
        user = bytearray(b'\xa5' * USER_BYTES)
        if row['name']:
            name = b'alpha\0' if row['name'] == 1 else b'beta\0'
            user[32:32 + len(name)] = name
        after_user, after_reply = bytes(user), b'\xc3' * REPLY_BYTES
        if row['kind'] == 'import':
            result = -2 if refusal else (0 if ordinal == 0 else -16)
            if result == 0:
                state = host.canonical(model)
            raw = result & host.MASK
        else:
            op, fd, value, extra = (row[k] for k in ('operation', 'fd', 'value', 'extra'))
            if op == 'open':
                result, _ = model.operate(0, fd, 1, 0, 0)
            elif op == 'read':
                result, after_user = model.operate(3, fd, value, user=bytes(user))
            elif op == 'seek':
                result, _ = model.operate(7, fd, value, extra)
            else:
                result, _ = model.operate(1 if op == 'dup' else 2, fd)
            state = host.canonical(model)
            if row['kind'] in ('scalar', 'lifecycle'):
                raw, after_reply = 0, words(result) + bytes(88)
            else:
                raw = result & 0xffffffff
        if result < 0:
            assert before == state
        results.append(dict(**row, ordinal=ordinal, before_state=before, after_state=state,
                            before_user=bytes(user), after_user=after_user,
                            before_reply=b'\xc3' * REPLY_BYTES, after_reply=after_reply,
                            result=result & host.MASK, raw_result=raw,
                            state_extent=STATE_BYTES if row['kind'] in ('import', 'open') else 8992))
    return results


def physical_binding(linked):
    p = elf(linked)
    regions = [(f'PT_LOAD-{i}', s['physical'], s['memory_bytes'])
               for i, s in enumerate(p['segments']) if s['type'] == 1]
    for name, base, size in (
            ('dma', DMA_BASE, DMA_BYTES), ('context', CTX_BASE, CTX_BYTES),
            ('user', USER_BASE, USER_BYTES), ('state', STATE_BASE, STATE_BYTES),
            ('reply', REPLY_BASE, REPLY_BYTES), ('request', REQUEST_BASE, REQUEST_BYTES),
            ('snapshot', IMAGE_BASE, IMAGE_BYTES)):
        regions.append((name + '-with-canaries', base - 32, size + 64))
    ordered = sorted(regions, key=lambda x: x[1])
    assert all(0x100000 <= start < start + size <= 32 * 1024 * 1024 for _, start, size in ordered)
    assert all(a[1] + a[2] <= b[1] for a, b in zip(ordered, ordered[1:])), ordered
    roots = {name: p['symbols'][name]['value'] for name in ('stack', 'stack_top', 'stack_guard_low', 'stack_guard_high', 'pml4', 'pdpt', 'pd_low', 'idt')}
    assert roots['stack_top'] - roots['stack'] == 262144
    assert roots['stack_guard_low'] + 32 == roots['stack']
    assert roots['stack_guard_high'] == roots['stack_top']
    bss = p['sections']['.bss']
    internal = [('stack-with-canaries', roots['stack_guard_low'], 262208)]
    internal += [(name, roots[name], 4096) for name in ('pml4', 'pdpt', 'pd_low', 'idt')]
    internal.sort(key=lambda x: x[1])
    assert all(bss['address'] <= at and at + size <= bss['address'] + bss['size'] for _, at, size in internal)
    assert all(a[1] + a[2] <= b[1] for a, b in zip(internal, internal[1:]))
    return dict(physical_regions=[dict(name=n, start=a, bytes=s, end=a+s) for n,a,s in ordered],
                boot_internal_regions=[dict(name=n, start=a, bytes=s) for n,a,s in internal],
                all_physical_intervals_disjoint=True, identity_mapping_bytes=32*1024*1024, symbols=roots)


def observe(trace, disk, fixture, built, refusal=False):
    """Each call emits two header256+guarded-root records, then one final record.

    Roots are request224, user4096, reply96, state9024, each between32-byte
    guards. Footer: header256, guarded context256, two DMA guards, guarded
    snapshot4MiB, two stack guards, and the actual three4KiB paging pages.
    """
    calls = expected_calls(fixture, refusal)
    counters, cursor, rows = [0] * 5, 0, []
    symbols = built['physical_binding']['symbols']
    for ordinal, wanted in enumerate(calls):
        bound = built['executable_binding']['native'][wanted['kind']]
        for phase in (0, 1):
            start = cursor
            header = trace[cursor:cursor + 256]
            values = struct.unpack('<32Q', header)
            assert header[:8] == b'HXVFR001'
            assert values[1:8] == (1, RECORD_BYTES, ordinal, KINDS[wanted['kind']], len(wanted['request']), wanted['state_extent'], 0x18)
            expected_result = (wanted['raw_result'], wanted['result']) if phase else (0, 0)
            assert values[8:10] == expected_result, ('result', ordinal, phase, values[8:10], expected_result)
            assert values[10:14] == (1, 1, ordinal + phase, ordinal + phase)
            assert values[14:17] == ((bound['call_site'], bound['return_site'], 0) if phase else (0, 0, 0))
            if phase:
                assert values[17] == values[18] and values[17] % 16 == 0
                assert symbols['stack'] + 128 <= values[17] < symbols['stack_top']
                assert values[19] & 0x600 == 0 and values[19] & 2
                counters[KINDS[wanted['kind']] - 1] += 1
            else:
                assert values[17:20] == (0, 0, 0)
            assert list(values[20:25]) == counters and list(values[25:30]) == counters
            assert values[30:] == (phase, 256)
            cursor += 256
            roots = (
                ('request', wanted['request'].ljust(REQUEST_BYTES, b'\xcc'), 0xe1, 0xe2),
                ('user', wanted['after_user'] if phase else wanted['before_user'], 0xb1, 0xb2),
                ('reply', wanted['after_reply'] if phase else wanted['before_reply'], 0xc1, 0xc2),
                ('state', wanted['after_state'] if phase else wanted['before_state'], 0xd1, 0xd2))
            for name, expected, pre, post in roots:
                guarded = bytes([pre]) * 32 + expected + bytes([post]) * 32
                actual = trace[cursor:cursor + len(guarded)]
                assert actual == guarded, (name, ordinal, phase,
                    next((i for i, (a,b) in enumerate(zip(actual, guarded)) if a != b), None))
                cursor += len(guarded)
            assert cursor - start == RECORD_BYTES
        rows.append(dict(ordinal=ordinal, kind=wanted['kind'], result=host.signed(wanted['result']),
                         request_sha256=sha(wanted['request']),
                         state_before_sha256=sha(wanted['before_state']), state_after_sha256=sha(wanted['after_state']),
                         user_after_sha256=sha(wanted['after_user']), reply_after_sha256=sha(wanted['after_reply']),
                         complete_roots_and_guards_compared=True))
    footer_start = cursor
    footer = trace[cursor:cursor + 256]
    values = struct.unpack('<32Q', footer)
    assert footer[:8] == b'HXVFEND1'
    assert values[1:10] == (1, 4207360, IMAGE_BYTES, SECTORS, 1, 1, len(calls), len(calls), 0)
    assert values[10] >= SECTORS and values[11] == len(calls)
    assert values[12:17] == tuple(symbols[n] for n in ('pml4', 'pdpt', 'pd_low', 'stack', 'stack_top'))
    snapshot = built['executable_binding']['native']['snapshot']
    assert values[17:20] == (snapshot['call_site'], snapshot['return_site'], symbols['pml4'])
    assert list(values[20:25]) == counters and list(values[25:30]) == counters
    assert values[30:] == (int(refusal), 256)
    cursor += 256
    assert trace[cursor:cursor+32] == b'\xa1' * 32
    context_raw = trace[cursor+32:cursor+288]
    context = dict(zip(block.CONTEXT_FIELDS, struct.unpack('<32Q', context_raw)))
    assert trace[cursor+288:cursor+320] == b'\xa2' * 32
    cursor += 320
    assert trace[cursor:cursor+64] == b'\xf1'*32 + b'\xf2'*32
    cursor += 64
    assert trace[cursor:cursor+32] == b'\x91'*32
    cursor += 32
    assert trace[cursor:cursor+IMAGE_BYTES] == disk, 'complete immutable native snapshot'
    cursor += IMAGE_BYTES
    assert trace[cursor:cursor+32] == b'\x92'*32
    cursor += 32
    assert trace[cursor:cursor+64] == b'\x71'*32 + b'\x72'*32
    cursor += 64
    paging = struct.unpack('<1536Q', trace[cursor:cursor+12288])
    assert paging[0] & ~0x20 == symbols['pdpt'] | 3
    assert paging[512] & ~0x20 == symbols['pd_low'] | 3
    assert all(v == 0 for v in paging[1:512] + paging[513:1024] + paging[1040:])
    for i, entry in enumerate(paging[1024:1040]):
        assert entry & ~0x60 == (i << 21) | 0x83
    cursor += 12288
    assert cursor - footer_start == 4207360 and cursor == len(trace)
    controlled = dict(magic=int.from_bytes(b'VBLK0001', 'little'), phase=1, pci_target=0x80002000,
                      guest_features=0, queue_size=1024, queue_pfn=DMA_BASE >> 12, capacity_sectors=SECTORS,
                      avail_idx=SECTORS, last_used_idx=SECTORS, request_sector=SECTORS-1, request_op=1,
                      submissions=SECTORS, completions=SECTORS, polls=values[10], last_used_head=0,
                      last_used_len=513, last_status_byte=0, last_result=1, device_status=7,
                      pci_identity=0x10011AF4, failure_code=0)
    assert {name: context[name] for name in controlled} == controlled
    assert context['last_isr'] in (0, 1)
    return dict(native_calls=len(calls), calls_by_kind=dict(zip(KINDS, counters)),
                native_snapshot_calls=1, native_sector_reads=SECTORS, native_polls=values[10],
                canonical_state_bytes_compared=2*len(calls)*STATE_BYTES,
                user_bytes_compared=2*len(calls)*USER_BYTES, reply_bytes_compared=2*len(calls)*REPLY_BYTES,
                request_storage_bytes_compared=2*len(calls)*REQUEST_BYTES,
                full_native_snapshot_bytes_compared=IMAGE_BYTES, snapshot_unchanged=True,
                full_canaries_unchanged=True, callee_saved_register_guards=True,
                stack_if_df_guards=True, actual_identity_page_tables_checked=True, cpl=0,
                shared_cursor_eof_and_reuse_qualified=not refusal,
                second_file_refusal_without_publication=refusal, context=context, results=rows)
