#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ELF, request and byte-stream binding for the bounded ext2 HIA guest."""
from __future__ import annotations
import json
from pathlib import Path
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('ext2 guest qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_linear_support as linear
import ext2_dir_linear_reference as linear_reference
import ext2_virtio_support as original_guest
import virtio_blk_legacy_support as block
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_disjoint as disjoint
import build_hia_virtio_snapshot as snapshot_builder
import ext2_dir_emit_batch_reference as reference

common = linear.common
sha, identity, write_json = common.sha, common.identity, common.write_json
elf = block.elf
IMAGE_BASE, CONTEXT_BASE, OUTPUT_BASE = 0x800000, 0x1100000, 0x1400000
CONTEXT_BYTES, OUTPUT_BYTES, GUARD_BYTES = 1312896, 32768, 64
MASK = (1 << 64) - 1
FIXTURE = ROOT / 'tests/fixtures/x86_ext2_dir_emit.S'
LINKER = ROOT / 'tests/fixtures/x86_ext2_dir_emit.ld'
EXPORTS = {'snapshot': 'native_ext2_snapshot', 'linear': 'native_ext2_dir_linear',
    'directory': 'native_ext2_dir_snapshot', 'dirent': 'native_linux_dirent64_batch',
    'coordinator': 'native_ext2_dir_emit_batch'}
PARAMETERS = {'linear': [6, 6, 7], 'directory': [6, 7, 7],
              'dirent': [6, 7, 7], 'coordinator': [6, 7, 7]}
SOURCES = {'linear': 'src/ext2_dir_linear.hepta', 'directory': 'src/ext2_dir_snapshot.hepta',
    'dirent': 'src/linux_dirent64_batch.hepta', 'coordinator': 'src/ext2_dir_emit_batch.hepta'}
ORDER, ORDINARY = tuple(EXPORTS), tuple(PARAMETERS)


def source_paths():
    paths = set(linear.source_paths()) | {Path(__file__).resolve(), FIXTURE, LINKER,
        ROOT / 'tests/test_x86_ext2_dir_emit.py', Path(reference.__file__).resolve(),
        ROOT / 'tools/author_ext2_dir_emit_batch.py',
        ROOT / 'compatibility/native-ext2-dir-emit-batch-abi.json',
        ROOT / SOURCES['coordinator'], Path(original_guest.__file__).resolve(),
        Path(block.__file__).resolve(), Path(kernel.__file__).resolve(), kernel.LOCK,
        Path(disjoint.__file__).resolve(), disjoint.LOCK_PATH,
        ROOT / 'compatibility/hia-link-subviews-toolchain-lock.json',
        ROOT / 'compatibility/x86-virtio-blk-legacy-access-abi.json',
        ROOT / 'tests/test_x86_virtio_blk_legacy.py',
        Path(snapshot_builder.__file__).resolve(), snapshot_builder.SOURCE, snapshot_builder.DRIVER}
    return sorted(paths)


def ordinary_object(raw, name):
    """Bind all public ABI records and relocation entries, without imported aliases."""
    assert name in ORDINARY
    parsed, strict = common.elf(raw), elf(raw)
    assert strict['bits'] == 64 and strict['kind'] == 1
    sections, symbols = parsed['sections'], parsed['symbols']
    code = sections['.text']['data']
    assert code and sections['.text']['flags'] == 6
    assert all(not s['size'] or not s['flags'] & 2 or n in ('.text', '.hia.abi')
               for n, s in sections.items())
    metadata = sections['.hia.abi']['data']
    assert metadata[:8] == b'HIALVW01'
    version, count, stride = struct.unpack_from('<3Q', metadata, 8)
    imports = {EXPORTS[k]: PARAMETERS[k] for k in ('linear', 'directory', 'dirent')} if name == 'coordinator' else {}
    assert (version, count, stride) == (1, 1 + len(imports), 320)
    assert len(metadata) == 32 + 320 * count
    records, seen = [], set()
    for index in range(count):
        at = 32 + 320 * index
        kind, length, arity, result, effects = struct.unpack_from('<5Q', metadata, at)
        assert 0 < length <= 128 and arity == 3
        parameters = list(struct.unpack_from('<3Q', metadata, at + 40))
        target = metadata[at + 168:at + 168 + length].decode('ascii')
        symbol, calls, contract = struct.unpack_from('<3Q', metadata, at + 296)
        assert target not in seen and result == 1 and effects == 14 and contract == 1
        seen.add(target)
        assert symbol < len(parsed['records'])
        sym = parsed['records'][symbol]
        assert sym['name'] == target and sym['info'] == 18 and sym['other'] == 0
        if kind == 2:
            assert target == EXPORTS[name] and parameters == PARAMETERS[name] and calls == 0
            assert sym['section'] == sections['.text']['index'] and 0 <= sym['value'] < len(code)
        else:
            assert kind == 1 and target in imports and parameters == imports[target] and calls == 1
            assert sym['section'] == 0 and sym['value'] == 0
        records.append(dict(kind=kind, name=target, parameters=parameters, result=result,
            effects=effects, symbol=symbol, calls=calls, contract=contract))
    assert seen == {EXPORTS[name], *imports}
    assert {n for n, s in symbols.items() if s['info'] >> 4 == 1} == seen
    relocs = []
    for section in sections.values():
        if section['type'] not in (4, 9) or not section['size']:
            continue
        assert section['name'] == '.rela.text' and section['type'] == 4 and section['stride'] == 24
        assert section['info'] == sections['.text']['index'] and section['link'] == sections['.symtab']['index']
        assert section['size'] % 24 == 0
        for offset in range(0, section['size'], 24):
            site, info, addend = struct.unpack_from('<QQq', section['data'], offset)
            symbol = info >> 32
            assert info & 0xffffffff == 4 and addend == -4 and 0 < site <= len(code) - 4
            assert symbol < len(parsed['records'])
            target = parsed['records'][symbol]['name']
            assert target in imports and code[site - 1:site + 4] == b'\xe8\0\0\0\0'
            assert any(r['kind'] == 1 and r['symbol'] == symbol and r['name'] == target for r in records)
            relocs.append(dict(offset=site, symbol=target, symbol_index=symbol, type=4, addend=-4))
    assert len(relocs) == len(imports) and {r['symbol'] for r in relocs} == set(imports)
    assert len({r['offset'] for r in relocs}) == len(relocs)
    return dict(export=EXPORTS[name], abi=records, relocations=relocs,
        original_text_bytes=len(code), original_text_sha256=sha(code),
        export_offset=symbols[EXPORTS[name]]['value'], object_sha256=sha(raw))


def executable_binding(objects, linked, converted, plan):
    parsed = [elf(linked), elf(converted)]
    assert [p['bits'] for p in parsed] == [64, 32]
    observations, allocated = [], None
    for p, raw in zip(parsed, (linked, converted)):
        assert p['kind'] == 2 and p['entry'] == p['symbols']['_start']['value']
        current = {n: (s['address'], s['size'], s['flags'], s['type'], s['data'])
                   for n, s in p['sections'].items() if s['flags'] & 2}
        if allocated is not None:
            assert current == allocated
        allocated = current
        assert not any(s['size'] for s in p['sections'].values() if s['type'] in (4, 9))
        loads = [s for s in p['segments'] if s['type'] == 1]
        assert loads and all(s['address'] == s['physical'] for s in loads)
        assert all(0x100000 <= s['address'] < s['address'] + s['memory_bytes'] < 0x300000 for s in loads)
        assert all(s['flags'] in (5, 6) for s in loads)
        ordered = sorted(loads, key=lambda s: s['address'])
        assert all(a['address'] + a['memory_bytes'] <= b['address'] for a, b in zip(ordered, ordered[1:]))
        for section in p['sections'].values():
            if not section['flags'] & 2 or not section['size']:
                continue
            owners = [s for s in loads if s['address'] <= section['address'] and
                      section['address'] + section['size'] <= s['address'] + s['memory_bytes']]
            assert len(owners) == 1
            owner = owners[0]
            assert bool(section['flags'] & 1) == bool(owner['flags'] & 2)
            assert not section['flags'] & 4 or owner['flags'] & 1
            if section['type'] != 8:
                offset = owner['offset'] + section['address'] - owner['address']
                assert offset + section['size'] <= owner['offset'] + owner['file_bytes']
                assert raw[offset:offset + section['size']] == section['data']
        native, intervals = {}, []
        for name in ORDER:
            row = objects[name]
            original = Path(row['object']['path']).read_bytes()
            source = common.elf(original)
            code = bytearray(source['sections']['.text']['data'])
            original_export = 'f0' if name == 'snapshot' else EXPORTS[name]
            entry = p['symbols'][EXPORTS[name]]['value']
            start = entry - source['symbols'][original_export]['value']
            relocs = []
            if name != 'snapshot':
                contract = ordinary_object(original, name)
                assert contract == row['binding']
                for relocation in contract['relocations']:
                    site = relocation['offset']
                    target = p['symbols'][relocation['symbol']]['value']
                    displacement = target - 4 - (start + site)
                    assert -(1 << 31) <= displacement < (1 << 31)
                    struct.pack_into('<i', code, site, displacement)
                    relocs.append(dict(**relocation, target=target, displacement=displacement))
            else:
                assert original_guest.native_binding(original, Path(row['linked_object']['path']).read_bytes(), EXPORTS[name]) == row['binding']
            assert block.section_bytes_at(p, start, len(code)) == bytes(code)
            intervals.append((start, start + len(code)))
            native[name] = dict(export=EXPORTS[name], entry=entry, text_start=start,
                text_bytes=len(code), text_sha256=sha(bytes(code)), relocations=relocs)
        intervals.sort()
        assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
        begin, end = (p['symbols'][n]['value'] for n in ('__native_text_start', '__native_text_end'))
        assert intervals[0][0] == begin and intervals[-1][1] == end
        text = block.section_bytes_at(p, begin, end - begin)
        for name in ('snapshot', 'coordinator'):
            site, return_ = (p['symbols'][name + suffix]['value'] for suffix in ('_call_site', '_return_site'))
            call = block.section_bytes_at(p, site, 5)
            assert call[0] == 0xe8 and return_ == site + 5
            assert site + 5 + struct.unpack_from('<i', call, 1)[0] == native[name]['entry']
            native[name].update(call_site=site, return_site=return_)
        request = plan_bytes(plan)
        plan_address = p['symbols']['request_plan']['value']
        assert block.section_bytes_at(p, plan_address, len(request)) == request
        stack, stack_top = (p['symbols'][n]['value'] for n in ('stack', 'stack_top'))
        assert stack_top - stack == 262144
        observations.append(dict(bits=p['bits'], entry=p['entry'], native=native, load_segments=loads,
            complete_native_text=dict(address=begin, bytes=len(text), sha256=sha(text)),
            request_plan=dict(address=plan_address, bytes=len(request), sha256=sha(request)),
            stack=stack, stack_top=stack_top))
    for key in ('native', 'complete_native_text', 'request_plan', 'stack', 'stack_top'):
        assert observations[0][key] == observations[1][key]
    return dict(images=observations, **{k: observations[0][k] for k in
        ('native', 'complete_native_text', 'request_plan', 'stack', 'stack_top')},
        all_native_text_bytes_bound=True, loaded_segments_checked=True,
        allocated_sections_identical=True, ordinary_import_edges=3)


def plan_bytes(plan):
    return b''.join(struct.pack('<5Q', r['walk'], r['inode'], r['cursor'], r['capacity'], r['context_bytes']) for r in plan)


def case_include(case):
    image_bytes = len(case['image'])
    assert 0 < image_bytes <= 8388608 and image_bytes % 512 == 0
    assert 1 <= len(case['plan']) <= 32
    rows = [f'.set IMAGE_BYTES, {image_bytes}', f'.set GROUP_COUNT, {len(case["plan"])}',
            '.section .rodata,"a",@progbits', '.balign 8', '.global request_plan', 'request_plan:']
    for row in case['plan']:
        values = [row[k] for k in ('walk', 'inode', 'cursor', 'capacity', 'context_bytes')]
        assert all(type(v) is int and 0 <= v <= MASK for v in values) and row['walk'] in (0, 1)
        rows.append('    .quad ' + ','.join(map(str, values)))
    return ('\n'.join(rows) + '\n').encode()


def cases():
    fixtures, receipt = linear.image_reference()
    result = []
    def row(inode, cursor=0, capacity=OUTPUT_BYTES, walk=0, context_bytes=CONTEXT_BYTES):
        return dict(inode=inode, cursor=cursor, capacity=capacity, walk=walk, context_bytes=context_bytes)
    for size in (1024, 2048, 4096):
        by_inode = {f['inode']: f for f in fixtures if f['metadata']['block_bytes'] == size}
        assert set(by_inode) == {2, 11}
        image = by_inode[2]['image']
        assert image == by_inode[11]['image']
        plan = [row(2, walk=1), row(11, walk=1), row(2, capacity=1), row(2, capacity=24),
                row(2, cursor=1), row(0), row(2, context_bytes=CONTEXT_BYTES - 1),
                row(2, capacity=OUTPUT_BYTES + 1)]
        result.append(dict(name='real-' + str(size), kind='locked-unmounted-e2fsprogs-image',
            image=image, fixtures=by_inode, plan=plan, block_bytes=size, fixture_receipt=receipt))
    image, payload, sites = linear_reference.maximum_image()
    assert len(image) == 2098176
    plan = [row(2), row(2, cursor=12*1024), row(2, cursor=268*1024),
            row(2, cursor=1048576-1024, walk=1), row(2, capacity=1), row(11),
            row(2, context_bytes=CONTEXT_BYTES - 1), row(2, capacity=OUTPUT_BYTES + 1)]
    result.append(dict(name='maximum', kind='independent-raw-format-selected-structure',
        image=image, linear_payload=payload, plan=plan, block_bytes=1024,
        fixture_receipt=linear_reference.source_check()))
    return result


def initial_context(row, cursor):
    raw = bytearray(b'\x5a' * CONTEXT_BYTES)
    struct.pack_into('<3Q', raw, 0, row['inode'], cursor, row['capacity'])
    return bytes(raw)


def expected_call(case, row, cursor):
    context = initial_context(row, cursor)
    source, before = context[:row['context_bytes']], b'\xa5' * OUTPUT_BYTES
    if case['name'] == 'maximum':
        linear_return = len(case['linear_payload']) if row['inode'] == 2 else (-20) & MASK if row['inode'] == 11 else (-5) & MASK
        payload = case['linear_payload'] if row['inode'] == 2 else b''
    else:
        fixture = case['fixtures'].get(row['inode'])
        linear_return = len(fixture['directory']) if fixture is not None else (-5) & MASK
        payload = fixture['directory'] if fixture is not None else b''
    code, after, output = reference.oracle(case['image'], source, before,
        linear_return=linear_return, linear_payload=payload)
    assert len(after) == len(source) and len(output) == OUTPUT_BYTES
    return code, after + context[len(source):], output


def observe(trace, case, binding, linked):
    cursor_at, calls, results = 0, 0, []
    sectors = len(case['image']) // 512
    native = binding['native']['coordinator']
    for group, row in enumerate(case['plan']):
        cursor = row['cursor']
        for iteration in range(128):
            wanted_code, wanted_context, wanted_output = expected_call(case, row, cursor)
            assert cursor_at + 192 <= len(trace)
            header = trace[cursor_at:cursor_at+192]
            words = struct.unpack('<24Q', header)
            calls += 1
            assert header[:8] == b'HEX2EMR1'
            assert words[1:12] == (1, 192+40+CONTEXT_BYTES+OUTPUT_BYTES+4*GUARD_BYTES,
                group, iteration, cursor, wanted_code, calls, calls, 1, 1, sectors)
            assert words[12:21] == (native['call_site'], native['return_site'], 0,
                CONTEXT_BASE, OUTPUT_BASE, IMAGE_BASE, CONTEXT_BYTES, OUTPUT_BYTES, len(case['image']))
            assert words[21:] == (binding['stack_top']-16, binding['stack'], binding['stack_top'])
            cursor_at += 192
            assert trace[cursor_at:cursor_at+40] == plan_bytes([row]); cursor_at += 40
            context = trace[cursor_at:cursor_at+CONTEXT_BYTES+2*GUARD_BYTES]
            assert context == b'\x5a'*GUARD_BYTES + wanted_context + b'\x5a'*GUARD_BYTES, ('context', group, iteration)
            cursor_at += len(context)
            output = trace[cursor_at:cursor_at+OUTPUT_BYTES+2*GUARD_BYTES]
            assert output == b'\xa5'*GUARD_BYTES + wanted_output + b'\xa5'*GUARD_BYTES, ('output', group, iteration)
            cursor_at += len(output)
            following = struct.unpack_from('<Q', wanted_context, 8)[0]
            results.append(dict(group=group, iteration=iteration, inode=row['inode'],
                cursor_before=cursor, cursor_after=following, return_code=wanted_code,
                full_context_sha256=sha(context), full_output_sha256=sha(output)))
            if not row['walk'] or wanted_code == 0:
                break
            assert 0 < wanted_code <= OUTPUT_BYTES and following > cursor
            cursor = following
        else:
            raise AssertionError('Independent request walk exceeded 128 calls')
    assert cursor_at+192 <= len(trace)
    header = trace[cursor_at:cursor_at+192]
    words = struct.unpack('<24Q', header)
    span, plan = binding['complete_native_text'], binding['request_plan']
    device = binding['native']['snapshot']
    assert header[:8] == b'HEX2EMF1'
    assert words[1:16] == (1, len(case['image']), sectors, calls, calls, 1, 1, 0,
        len(case['plan']), span['address'], span['bytes'], plan['address'], plan['bytes'],
        device['call_site'], device['return_site'])
    assert words[16:] == (0,)*8
    cursor_at += 192
    context_raw = trace[cursor_at:cursor_at+256]; cursor_at += 256
    context = dict(zip(block.CONTEXT_FIELDS, struct.unpack('<32Q', context_raw)))
    controlled = dict(magic=int.from_bytes(b'VBLK0003','little'), phase=1,
        pci_target=0x80002000, guest_features=32, queue_size=1024, queue_pfn=1024,
        capacity_sectors=sectors, avail_idx=sectors, last_used_idx=sectors,
        request_sector=sectors-1, request_op=1, submissions=sectors, completions=sectors,
        last_used_head=0, last_used_len=513, last_status_byte=0, last_result=1,
        device_status=7, pci_identity=0x10011af4, failure_code=0)
    assert {k:context[k] for k in controlled} == controlled
    assert context['polls'] >= sectors and context['last_isr'] in (0,1)
    disk = trace[cursor_at:cursor_at+len(case['image'])+2*GUARD_BYTES]
    assert disk == b'\xc5'*GUARD_BYTES + case['image'] + b'\xc5'*GUARD_BYTES
    cursor_at += len(disk)
    text = trace[cursor_at:cursor_at+span['bytes']]
    assert len(text) == span['bytes'] and sha(text) == span['sha256']
    assert text == block.section_bytes_at(elf(linked), span['address'], span['bytes'])
    cursor_at += len(text)
    request = plan_bytes(case['plan'])
    assert trace[cursor_at:cursor_at+len(request)] == request; cursor_at += len(request)
    assert trace[cursor_at:] == b'\xc7'*GUARD_BYTES
    return dict(coordinator_calls=calls, native_snapshot_calls=1, native_sector_reads=sectors,
        native_polls=context['polls'], all_context_bytes_compared=calls*CONTEXT_BYTES,
        all_output_bytes_compared=calls*OUTPUT_BYTES, full_image_bytes_compared=len(case['image']),
        actual_loaded_native_text_bytes_compared=len(text), complete_native_text_sha256=sha(text),
        guard_bytes_compared=calls*4*GUARD_BYTES+3*GUARD_BYTES,
        saved_rsp_checks=calls+1, callee_saved_checks=calls+1, faults=0,
        context=context, controlled_device_fields=sorted(controlled), results=results,
        static_ordinary_import_edges=3, dynamic_provider_calls_not_individually_instrumented=True)
