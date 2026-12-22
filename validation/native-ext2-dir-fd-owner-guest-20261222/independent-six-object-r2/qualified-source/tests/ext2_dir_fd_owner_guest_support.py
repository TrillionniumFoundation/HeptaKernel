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
import ext2_dir_fd_owner_reference as reference
import ext2_dir_fd_owner_support as owner
import ext2_dir_fd_owner_guest_stack as stack

common = linear.common
sha, identity, write_json = common.sha, common.identity, common.write_json
elf = block.elf
IMAGE_BASE, CONTEXT_BASE, OUTPUT_BASE = 0x800000, 0x1100000, 0x1400000
CONTEXT_BYTES, OUTPUT_BYTES, GUARD_BYTES = 1336192, 4096, 64
MASK = (1 << 64) - 1
FIXTURE = ROOT / 'tests/fixtures/x86_ext2_dir_fd_owner.S'
LINKER = ROOT / 'tests/fixtures/x86_ext2_dir_fd_owner.ld'
EXPORTS = {'snapshot': 'native_ext2_snapshot', 'owner': reference.INIT,
    'coordinator': 'native_ext2_dir_emit_batch', 'linear': 'native_ext2_dir_linear',
    'directory': 'native_ext2_dir_snapshot', 'dirent': 'native_linux_dirent64_batch'}
PARAMETERS = {'owner': [6, 7, 7], 'coordinator': [6, 7, 7], 'linear': [6, 6, 7],
              'directory': [6, 7, 7], 'dirent': [6, 7, 7]}
SOURCES = {'owner': 'src/ext2_dir_fd_owner.hepta', 'coordinator': 'src/ext2_dir_emit_batch.hepta',
    'linear': 'src/ext2_dir_linear.hepta', 'directory': 'src/ext2_dir_snapshot.hepta',
    'dirent': 'src/linux_dirent64_batch.hepta'}
ORDER, ORDINARY = tuple(EXPORTS), tuple(PARAMETERS)
PLAN_FIELDS = ('entry', 'nr', 'fd', 'argument', 'count', 'walk')


def source_paths():
    paths = set(owner.source_paths()) | {Path(stack.__file__).resolve(), Path(__file__).resolve(), FIXTURE, LINKER,
        ROOT / 'tests/test_x86_ext2_dir_fd_owner.py', Path(reference.__file__).resolve(),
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
    """Bind every original public ABI record and every direct import relocation."""
    assert name in ORDINARY
    parsed, strict = common.elf(raw), elf(raw)
    assert strict['bits'] == 64 and strict['kind'] == 1
    sections, symbols = parsed['sections'], parsed['symbols']
    code = sections['.text']['data']; assert code and sections['.text']['flags'] == 6
    assert all(not s['size'] or not s['flags'] & 2 or n in ('.text', '.hia.abi') for n, s in sections.items())
    wanted_exports = list(reference.EXPORTS) if name == 'owner' else [EXPORTS[name]]
    if name == 'owner':
        imports = {EXPORTS[k]: PARAMETERS[k] for k in ('linear', 'coordinator')}
    elif name == 'coordinator':
        imports = {EXPORTS[k]: PARAMETERS[k] for k in ('linear', 'directory', 'dirent')}
    else:
        imports = {}
    metadata = sections['.hia.abi']['data']; assert metadata[:8] == b'HIALVW01'
    version, count, stride = struct.unpack_from('<3Q', metadata, 8)
    assert (version, count, stride) == (1, len(wanted_exports) + len(imports), 320)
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
        seen.add(target); assert symbol < len(parsed['records'])
        sym = parsed['records'][symbol]
        assert sym['name'] == target and sym['info'] == 18 and sym['other'] == 0
        if kind == 2:
            assert target in wanted_exports and parameters == PARAMETERS[name] and calls == 0
            assert sym['section'] == sections['.text']['index'] and 0 <= sym['value'] < len(code)
        else:
            assert kind == 1 and target in imports and parameters == imports[target] and calls == 1
            assert sym['section'] == 0 and sym['value'] == 0
        records.append(dict(kind=kind, name=target, parameters=parameters, result=result,
            effects=effects, symbol=symbol, calls=calls, contract=contract))
    assert seen == {*wanted_exports, *imports}
    assert {n for n, s in symbols.items() if s['info'] >> 4 == 1} == seen
    relocs = []
    for section in sections.values():
        if section['type'] not in (4, 9) or not section['size']:
            continue
        assert section['name'] == '.rela.text' and section['type'] == 4 and section['stride'] == 24
        assert section['info'] == sections['.text']['index'] and section['link'] == sections['.symtab']['index']
        assert section['size'] % 24 == 0
        for offset in range(0, section['size'], 24):
            site, info, addend = struct.unpack_from('<QQq', section['data'], offset); symbol = info >> 32
            assert info & 0xffffffff == 4 and addend == -4 and 0 < site <= len(code) - 4
            assert symbol < len(parsed['records'])
            target = parsed['records'][symbol]['name']
            assert target in imports and code[site - 1:site + 4] == b'\xe8\0\0\0\0'
            assert any(r['kind'] == 1 and r['symbol'] == symbol and r['name'] == target for r in records)
            relocs.append(dict(offset=site, symbol=target, symbol_index=symbol, type=4, addend=-4))
    assert len(relocs) == len(imports) and {r['symbol'] for r in relocs} == set(imports)
    assert len({r['offset'] for r in relocs}) == len(relocs)
    return dict(export=EXPORTS[name], exports=wanted_exports, abi=records, relocations=relocs,
        original_text_bytes=len(code), original_text_sha256=sha(code),
        export_offset=symbols[EXPORTS[name]]['value'],
        export_offsets={n:symbols[n]['value'] for n in wanted_exports}, object_sha256=sha(raw))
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
            if name != 'snapshot':
                entries = {export: start + offset for export, offset in contract['export_offsets'].items()}
                assert entries == {export: p['symbols'][export]['value'] for export in entries}
                native[name]['entries'] = entries
        intervals.sort()
        assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
        begin, end = (p['symbols'][n]['value'] for n in ('__native_text_start', '__native_text_end'))
        assert intervals[0][0] == begin and intervals[-1][1] == end
        text = block.section_bytes_at(p, begin, end - begin)
        call_sites = {}
        targets = {'snapshot': EXPORTS['snapshot'],
            'owner_init': reference.INIT, 'owner_open': reference.OPEN,
            'owner_dispatch': reference.DISPATCH}
        for name, target in targets.items():
            site, return_ = (p['symbols'][name + suffix]['value'] for suffix in ('_call_site', '_return_site'))
            call = block.section_bytes_at(p, site, 5)
            entry = p['symbols'][target]['value']
            assert call[0] == 0xe8 and return_ == site + 5
            assert site + 5 + struct.unpack_from('<i', call, 1)[0] == entry
            call_sites[name] = dict(export=target, entry=entry, call_site=site, return_site=return_)
        native['snapshot'].update(call_site=call_sites['snapshot']['call_site'],
            return_site=call_sites['snapshot']['return_site'])
        seed = reference.canonical()
        seed_address = p['symbols']['initial_canonical']['value']
        assert block.section_bytes_at(p, seed_address, len(seed)) == seed
        request = plan_bytes(plan)
        plan_address = p['symbols']['request_plan']['value']
        assert block.section_bytes_at(p, plan_address, len(request)) == request
        stack, stack_top = (p['symbols'][n]['value'] for n in ('stack', 'stack_top'))
        assert stack_top - stack == 262144
        observations.append(dict(bits=p['bits'], entry=p['entry'], native=native, load_segments=loads,
            complete_native_text=dict(address=begin, bytes=len(text), sha256=sha(text)),
            request_plan=dict(address=plan_address, bytes=len(request), sha256=sha(request)),
            initial_canonical=dict(address=seed_address, bytes=len(seed), sha256=sha(seed)),
            call_sites=call_sites, stack=stack, stack_top=stack_top))
    for key in ('native', 'complete_native_text', 'request_plan', 'initial_canonical', 'call_sites', 'stack', 'stack_top'):
        assert observations[0][key] == observations[1][key]
    return dict(images=observations, **{k: observations[0][k] for k in
        ('native', 'complete_native_text', 'request_plan', 'initial_canonical', 'call_sites', 'stack', 'stack_top')},
        all_native_text_bytes_bound=True, loaded_segments_checked=True,
        allocated_sections_identical=True, ordinary_import_edges=5,
        ordinary_public_exports=7, owner_call_sites=3)


def plan_bytes(plan):
    return b''.join(struct.pack('<6Q', *(r[k] for k in PLAN_FIELDS)) for r in plan)


def case_include(case):
    image_bytes = len(case['image'])
    assert 0 < image_bytes <= 8388608 and image_bytes % 512 == 0
    assert 1 <= len(case['plan']) <= 32
    rows = [f'.set IMAGE_BYTES, {image_bytes}', f'.set GROUP_COUNT, {len(case["plan"])}',
            '.section .rodata,"a",@progbits', '.balign 8', '.global request_plan', 'request_plan:']
    for row in case['plan']:
        values = [row[k] for k in PLAN_FIELDS]
        assert all(type(v) is int and 0 <= v <= MASK for v in values)
        assert row['entry'] in (0, 1, 2) and row['walk'] in (0, 1)
        if row['walk']:
            assert row['entry'] == 2 and row['nr'] == 217 and row['count'] == OUTPUT_BYTES
        rows.append('    .quad ' + ','.join(map(str, values)))
    rows += ['.balign 8', '.global initial_canonical', 'initial_canonical:']
    seed = reference.canonical()
    assert len(seed) == 8992
    for offset in range(0, len(seed), 32):
        rows.append('    .byte ' + ','.join(map(str, seed[offset:offset+32])))
    return ('\n'.join(rows) + '\n').encode()


def cases():
    def row(entry, nr=0, fd=0, argument=0, count=0, walk=0):
        return dict(entry=entry, nr=nr, fd=fd, argument=argument, count=count, walk=walk)
    shared = [row(0), row(1, fd=2, argument=65536|524288),
        row(2, 217, count=1), row(2, 32), row(2, 217, fd=1, count=24),
        row(2, 8, count=1), row(2, 8), row(2, 8, fd=1, count=1),
        row(2, 217, fd=1, count=OUTPUT_BYTES, walk=1), row(2, 3), row(2, 3, fd=1)]
    fixtures, receipt = linear.image_reference()
    result = []
    for size in (1024, 2048, 4096):
        selected = {f['inode']: f for f in fixtures if f['metadata']['block_bytes'] == size}
        assert set(selected) == {2, 11}
        image = selected[2]['image']; assert image == selected[11]['image']
        result.append(dict(name='real-'+str(size), kind='locked-unmounted-e2fsprogs-image',
            image=image, payloads={i:f['directory'] for i,f in selected.items()},
            plan=shared+[row(1, fd=11), row(2, 217, count=OUTPUT_BYTES, walk=1), row(2, 3)],
            block_bytes=size, fixture_receipt=receipt))
    image, payload, sites = linear_reference.maximum_image()
    assert len(image) == 2098176 and len(payload) == 1048576
    result.append(dict(name='maximum', kind='independent-raw-format-complete-directory-walk',
        image=image, payloads={2:payload},
        plan=shared+[row(1, fd=11), row(1, fd=2), row(2, 217, count=24), row(2, 3)],
        block_bytes=1024, fixture_receipt=linear_reference.source_check()))
    return result


def initial_context():
    raw = bytearray(b'\x5a' * CONTEXT_BYTES)
    raw[reference.HEADER:reference.STATE] = bytes(reference.STATE-reference.HEADER)
    raw[reference.STATE:reference.STATE+reference.STATE_BYTES] = reference.canonical()
    raw[reference.MIRROR:reference.MIRROR+reference.STATE_BYTES] = bytes(reference.STATE_BYTES)
    return bytes(raw)


def fd_position(context, fd):
    fd &= 0xffffffff
    if fd >= 8:
        return None
    state = reference.decode(context[reference.STATE:reference.STATE+reference.STATE_BYTES])
    index = state['fd'][fd][1]-1
    if index < 0:
        return None
    return state['ofd'][index][2]


def directory_inode(context, fd):
    fd &= 0xffffffff
    state = reference.decode(context[reference.STATE:reference.STATE+reference.STATE_BYTES])
    assert fd < 8 and 1 <= state['fd'][fd][1] <= 8
    index = state['fd'][fd][1]-1
    assert reference.get(context, reference.ROWS+index*64) == 2
    return reference.get(context, reference.ROWS+index*64+24)


def expected_call(case, row, previous):
    before = reference.request(previous, row['nr'], row['fd'], row['argument'], row['count'])
    if row['entry'] == 1:
        inode = row['fd']
    elif row['entry'] == 2 and row['nr'] == 217:
        inode = directory_inode(before, row['fd'])
    else:
        inode = 2
    payload = case['payloads'].get(inode, b'')
    result = len(payload) if payload else (-20 if case['name']=='maximum' and inode==11 else -5) & MASK
    code, context, output = reference.oracle(reference.EXPORTS[row['entry']], case['image'], before,
        b'\xa5'*OUTPUT_BYTES, linear_return=result, linear_payload=payload)
    assert len(context) == CONTEXT_BYTES and len(output) == OUTPUT_BYTES
    return code, context, output


def model_plan(case):
    """Pure reference planning; this never calls HIA or boots an emulator."""
    context, calls, walks = initial_context(), [], []
    for group, row in enumerate(case['plan']):
        records = []
        inode = directory_inode(context, row['fd']) if row['walk'] else None
        for iteration in range(128):
            before = fd_position(context, row['fd'])
            code, context, output = expected_call(case, row, context)
            after = fd_position(context, row['fd'])
            calls.append(dict(group=group, iteration=iteration, entry=reference.EXPORTS[row['entry']],
                result=code, cursor_before=before, cursor_after=after,
                context_sha256=sha(context), output_sha256=sha(output)))
            if not row['walk']:
                break
            if code:
                assert 0 < code <= OUTPUT_BYTES
                records += reference.coordinator.model.parse_dirents(output, code)
                assert before is not None and after > before
            else:
                expected = reference.coordinator.live_records(case['image'], case['payloads'][inode])
                assert records == expected
                walks.append(dict(group=group, inode=inode, records=len(records), final_cursor=after,
                    complete_directory_bytes=len(case['payloads'][inode])))
                break
        else:
            raise AssertionError('Independent owner walk exceeded 128 calls')
    assert reference.bound(context) and not any(context[reference.ROWS:reference.STATE])
    return dict(planned_owner_calls=len(calls), full_walk_records=sum(w['records'] for w in walks),
        walks=walks, calls=calls, final_context_sha256=sha(context), all_directory_bindings_reclaimed=True,
        actual_native_owner_calls=0, actual_guest_executions=0)


def observe(trace, case, binding, linked):
    cursor_at, calls, results, walks = 0, 0, [], []
    previous = initial_context()
    sectors = len(case['image']) // 512
    entries = dict.fromkeys(reference.EXPORTS, 0)
    for group, row in enumerate(case['plan']):
        native = binding['call_sites'][('owner_init', 'owner_open', 'owner_dispatch')[row['entry']]]
        walked = []
        inode = directory_inode(previous, row['fd']) if row['walk'] else None
        for iteration in range(128):
            before = fd_position(previous, row['fd'])
            wanted_code, wanted_context, wanted_output = expected_call(case, row, previous)
            assert cursor_at + 192 <= len(trace)
            header = trace[cursor_at:cursor_at+192]
            words = struct.unpack('<24Q', header)
            calls += 1
            exported = reference.EXPORTS[row['entry']]
            entries[exported] += 1
            assert header[:8] == b'HEX2FDR1'
            assert words[1:12] == (1, 192+48+CONTEXT_BYTES+OUTPUT_BYTES+4*GUARD_BYTES,
                group, iteration, row['entry'], wanted_code, calls, calls, 1, 1, sectors)
            assert words[12:21] == (native['call_site'], native['return_site'], 0,
                CONTEXT_BASE, OUTPUT_BASE, IMAGE_BASE, CONTEXT_BYTES, OUTPUT_BYTES, len(case['image']))
            assert words[21:] == (binding['stack_top']-16, binding['stack'], binding['stack_top'])
            cursor_at += 192
            assert trace[cursor_at:cursor_at+48] == plan_bytes([row]); cursor_at += 48
            context = trace[cursor_at:cursor_at+CONTEXT_BYTES+2*GUARD_BYTES]
            assert context == b'\x5a'*GUARD_BYTES + wanted_context + b'\x5a'*GUARD_BYTES, ('context', group, iteration)
            cursor_at += len(context)
            output = trace[cursor_at:cursor_at+OUTPUT_BYTES+2*GUARD_BYTES]
            assert output == b'\xa5'*GUARD_BYTES + wanted_output + b'\xa5'*GUARD_BYTES, ('output', group, iteration)
            cursor_at += len(output)
            following = fd_position(wanted_context, row['fd'])
            results.append(dict(group=group, iteration=iteration, entry=exported, syscall=row['nr'], fd=row['fd'],
                cursor_before=before, cursor_after=following, return_code=wanted_code,
                full_context_sha256=sha(context), full_output_sha256=sha(output)))
            previous = wanted_context
            if not row['walk']:
                break
            if wanted_code == 0:
                expected = reference.coordinator.live_records(case['image'], case['payloads'][inode])
                assert walked == expected
                assert following == len(case['payloads'][inode])
                walks.append(dict(group=group, inode=inode, records=len(walked), final_cursor=following,
                    complete_directory_bytes=len(case['payloads'][inode]), complete_records=walked))
                break
            assert 0 < wanted_code <= OUTPUT_BYTES and following > before
            actual_output = output[GUARD_BYTES:GUARD_BYTES+OUTPUT_BYTES]
            walked += reference.coordinator.model.parse_dirents(actual_output, wanted_code)
        else:
            raise AssertionError('Independent owner walk exceeded 128 calls')
    assert reference.bound(previous) and not any(previous[reference.ROWS:reference.STATE])
    assert cursor_at+192 <= len(trace)
    header = trace[cursor_at:cursor_at+192]
    words = struct.unpack('<24Q', header)
    span, plan = binding['complete_native_text'], binding['request_plan']
    device = binding['native']['snapshot']
    assert header[:8] == b'HEX2FDF1'
    assert words[1:16] == (1, len(case['image']), sectors, calls, calls, 1, 1, 0,
        len(case['plan']), span['address'], span['bytes'], plan['address'], plan['bytes'],
        device['call_site'], device['return_site'])
    assert words[16:] == (binding['stack_top']-16,)+(0,)*7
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
    return dict(owner_calls=calls, owner_entries=entries, native_snapshot_calls=1, native_sector_reads=sectors,
        full_walk_records=sum(w['records'] for w in walks), complete_walks=walks,
        all_directory_bindings_reclaimed=True, final_context_sha256=sha(previous),
        native_polls=context['polls'], all_context_bytes_compared=calls*CONTEXT_BYTES,
        all_output_bytes_compared=calls*OUTPUT_BYTES, full_image_bytes_compared=len(case['image']),
        actual_loaded_native_text_bytes_compared=len(text), complete_native_text_sha256=sha(text),
        guard_bytes_compared=calls*4*GUARD_BYTES+3*GUARD_BYTES,
        saved_rsp_checks=calls+1, callee_saved_checks=calls+1, faults=0,
        context=context, controlled_device_fields=sorted(controlled), results=results,
        static_ordinary_import_edges=5, dynamic_provider_calls_not_individually_instrumented=True,
        default_runtime_integrated=False, continuously_retained_owner_state=True)

