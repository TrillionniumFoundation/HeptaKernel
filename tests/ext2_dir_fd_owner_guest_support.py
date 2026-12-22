#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Six-object device guest binding and retained directory-FD observations."""
from __future__ import annotations
import struct
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit('directory FD guest verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_emit_guest_support as original
import ext2_dir_fd_owner_support as owner
import ext2_dir_fd_owner_reference as reference
import ext2_dir_fd_owner_guest_stack as stack

common, block, elf = original.common, original.block, original.elf
identity, sha, write_json = common.identity, common.sha, common.write_json
IMAGE_BASE, CONTEXT_BASE, OUTPUT_BASE = original.IMAGE_BASE, original.CONTEXT_BASE, original.OUTPUT_BASE
CONTEXT_BYTES, OUTPUT_BYTES, GUARD_BYTES = reference.CONTEXT, reference.OUTPUT, 64
MASK = (1 << 64) - 1
FIXTURE = ROOT / 'tests/fixtures/x86_ext2_dir_fd_owner.S'
LINKER = original.LINKER
ORDER = ('snapshot', 'owner', 'coordinator', 'linear', 'directory', 'dirent')
ORDINARY = ORDER[1:]
ENTRIES = tuple(owner.EXPORTS)
CANONICAL_BYTES = reference.STATE_BYTES


def source_paths():
    return sorted(set(original.source_paths()) | set(owner.source_paths()) |
        {Path(__file__).resolve(), Path(stack.__file__).resolve(), FIXTURE, ROOT / 'tests/test_x86_ext2_dir_fd_owner.py',
         ROOT / 'tests/test_x86_ext2_dir_emit.py'})


def owner_object(path):
    parsed, records = owner.check_owner_object(path)
    strict = elf(Path(path).read_bytes())
    assert strict['bits'] == 64 and strict['kind'] == 1
    sections, symbols = parsed['sections'], parsed['symbols']
    text = sections['.text']['data']
    assert text and sections['.text']['flags'] == 6
    assert all(not row['size'] or not row['flags'] & 2 or name in ('.text', '.hia.abi')
               for name, row in sections.items())
    wanted = set(ENTRIES) | {name for name, _ in owner.IMPORTS}
    assert {name for name, row in symbols.items() if row['info'] >> 4 == 1} == wanted
    for row in records:
        symbol = parsed['records'][row['symbol']]
        assert symbol['info'] == 18 and symbol['other'] == 0
        if row['kind'] == 2:
            assert symbol['section'] == sections['.text']['index'] and 0 <= symbol['value'] < len(text)
        else:
            assert symbol['section'] == 0 and symbol['value'] == 0
    relocations = []
    for section in sections.values():
        if section['type'] not in (4, 9) or not section['size']:
            continue
        assert section['name'] == '.rela.text' and section['type'] == 4 and section['stride'] == 24
        assert section['info'] == sections['.text']['index'] and section['link'] == sections['.symtab']['index']
        for at in range(0, section['size'], 24):
            site, info, addend = struct.unpack_from('<QQq', section['data'], at)
            target = parsed['records'][info >> 32]['name']
            assert target in {name for name, _ in owner.IMPORTS}
            assert info & 0xffffffff == 4 and addend == -4 and 0 < site <= len(text) - 4
            relocations.append(dict(offset=site, symbol=target, symbol_index=info >> 32, type=4, addend=-4))
    assert len(relocations) == 2 and len({r['offset'] for r in relocations}) == 2
    return dict(exports=list(ENTRIES), abi=records, relocations=relocations,
        export_offsets={name: symbols[name]['value'] for name in ENTRIES},
        original_text_bytes=len(text), original_text_sha256=sha(text), object_sha256=sha(Path(path).read_bytes()))


def canonical():
    return reference.canonical([dict(fd=5, object=3, inode=2, mode=3, cloexec=1)])


def initial_context(case):
    raw = bytearray(b'\x5a' * CONTEXT_BYTES)
    raw[reference.HEADER:reference.STATE] = bytes(reference.STATE - reference.HEADER)
    raw[reference.STATE:reference.STATE + CANONICAL_BYTES] = canonical_for(case)
    raw[reference.MIRROR:reference.MIRROR + CANONICAL_BYTES] = bytes(CANONICAL_BYTES)
    return bytes(raw)


def plan():
    # Input requests only: no expected returns, cookies or post-call state.
    rows = [(0, 0, 0, 0, 0), (1, 0, 2, 524288, 0),
        (2, 217, 0, 0, 0), (2, 32, 0, 0, 0),
        (2, 72, 0, 1, 0), (2, 72, 1, 1, 0), (2, 217, 1, 0, 24),
        (2, 8, 0, 0, 1), (2, 8, 1, 0, 0), (2, 33, 0, 2, 0),
        (2, 292, 2, 5, 524288), (2, 72, 5, 1, 0), (2, 33, 0, 0, 0),
        (2, 292, 0, 0, 0), (1, 0, 2, 0, 0), (2, 217, 0, 0, 4096),
        (2, 8, 3, 0, 1), (2, 8, 2, 0, 0), (2, 217, 5, 0, 24),
        (2, 3, 0, 0, 0), (2, 3, 2, 0, 0), (2, 3, 5, 0, 0),
        (2, 8, 1, 0, 1), (2, 3, 1, 0, 0), (1, 0, 2, 0, 0),
        (2, 8, 0, 0, 1), (2, 0, 0, 0, 0), (2, 0, 5, 0, 0),
        *([(2, 217, 0, 0, 4096)] * 8), (2, 217, 0, 0, 0),
        (2, 3, 0, 0, 0), (2, 3, 3, 0, 0), (0, 0, 0, 0, 0)]
    return [dict(zip(('entry', 'nr', 'fd', 'argument', 'count'), row)) for row in rows]


def plan_bytes(rows):
    return b''.join(struct.pack('<5Q', *(row[k] for k in ('entry', 'nr', 'fd', 'argument', 'count'))) for row in rows)


def case_include(case):
    assert 0 < len(case['image']) <= 8388608 and len(case['image']) % 512 == 0
    assert 1 <= len(case['plan']) <= 256
    if case['profile'] == 'lifecycle40':
        assert case['plan'] == plan()
    rows = [f'.set IMAGE_BYTES, {len(case["image"])}', f'.set GROUP_COUNT, {len(case["plan"])}',
        '.section .rodata,"a",@progbits', '.balign 8', '.global request_plan', 'request_plan:']
    for row in case['plan']:
        values = [row[k] for k in ('entry', 'nr', 'fd', 'argument', 'count')]
        assert all(type(v) is int and 0 <= v <= MASK for v in values) and row['entry'] < 3
        rows.append('    .quad ' + ','.join(map(str, values)))
    rows += ['.balign 8', '.global initial_canonical', 'initial_canonical:', '.incbin "canonical.bin"']
    return ('\n'.join(rows) + '\n').encode()


def canonical_for(case):
    return case['canonical']


def expected_call(case, row, context, output):
    before = reference.request(context, row['nr'], row['fd'], row['argument'], row['count'])
    inode = 2
    if row['entry'] == 1:
        inode = row['fd']
    elif row['entry'] == 2 and row['nr'] == 217:
        state = reference.decode(before[reference.STATE:reference.STATE + CANONICAL_BYTES])
        fd = row['fd'] & 0xffffffff
        assert fd < 8 and state['fd'][fd][1]
        index = state['fd'][fd][1] - 1
        inode = reference.get(before, reference.ROWS + index * 64 + 24)
    payload = case['payloads'].get(inode, b'')
    linear_return = len(payload) if payload else ((-20 if inode == 11 else -5) & MASK)
    return reference.oracle(ENTRIES[row['entry']], case['image'], before, output,
        linear_return=linear_return, linear_payload=payload)


def expand_walk_requests(case, groups):
    """Create input-only bounded requests with an independent pure model.

    No expected return, cookie, bytes or post-state is stored in the guest plan.
    Every new guest still has to return every original byte and complete walk.
    """
    context, output = initial_context(case), b'\xa5' * OUTPUT_BYTES
    rows, walks = [], []
    fields = ('entry', 'nr', 'fd', 'argument', 'count')
    for group in groups:
        request = {k: group[k] for k in fields}
        start = len(rows)
        records = []
        if group['walk']:
            state = reference.decode(context[reference.STATE:reference.STATE + CANONICAL_BYTES])
            index = state['fd'][request['fd']][1] - 1
            assert 0 <= index < 8
            inode = reference.get(context, reference.ROWS + index * 64 + 24)
        for iteration in range(128):
            code, context, output = expected_call(case, request, context, output)
            rows.append(dict(request))
            if not group['walk']:
                break
            assert code <= OUTPUT_BYTES
            if code:
                records.extend(reference.coordinator.model.parse_dirents(output, code))
            else:
                assert records == reference.coordinator.live_records(case['image'], case['payloads'][inode])
                walks.append(dict(start=start, stop=len(rows), inode=inode))
                break
        else:
            raise AssertionError('Independent request expansion exceeded 128 calls')
    assert reference.bound(context) and not any(context[reference.ROWS:reference.STATE])
    return rows, walks


def cases():
    fixtures, receipt = original.linear.image_reference()
    root = next(row for row in fixtures if row['inode'] == 2 and row['metadata']['block_bytes'] == 1024)
    payload = reference.coordinator.tombstone_payload()
    result = [
        dict(name='real-1024', profile='lifecycle40', kind='locked-unmounted-e2fsprogs-image',
            block_bytes=1024, image=root['image'], payload=root['directory'],
            payloads={2: root['directory']}, plan=plan(), canonical=canonical(),
            walks=[dict(start=28, stop=36, inode=2)], fixture_receipt=receipt),
        dict(name='tombstones', profile='lifecycle40', kind='independent-raw-format-tombstone-image',
            block_bytes=1024, image=reference.coordinator.with_payload(payload), payload=payload,
            payloads={2: payload}, plan=plan(), canonical=canonical(),
            walks=[dict(start=28, stop=36, inode=2)],
            fixture_receipt=original.linear_reference.source_check())]
    def row(entry, nr=0, fd=0, argument=0, count=0, walk=0):
        return dict(entry=entry, nr=nr, fd=fd, argument=argument, count=count, walk=walk)
    shared = [row(0), row(1, fd=2, argument=65536 | 524288),
        row(2, 217, count=1), row(2, 32), row(2, 217, fd=1, count=24),
        row(2, 8, count=1), row(2, 8), row(2, 8, fd=1, count=1),
        row(2, 217, fd=1, count=OUTPUT_BYTES, walk=1), row(2, 3), row(2, 3, fd=1)]
    for size in (1024, 2048, 4096):
        selected = {f['inode']: f for f in fixtures if f['metadata']['block_bytes'] == size}
        assert set(selected) == {2, 11} and selected[2]['image'] == selected[11]['image']
        case = dict(name='walk-real-' + str(size), profile='complete-walk',
            kind='locked-unmounted-e2fsprogs-image', block_bytes=size,
            image=selected[2]['image'], payloads={i: f['directory'] for i, f in selected.items()},
            canonical=reference.canonical(), fixture_receipt=receipt)
        case['plan'], case['walks'] = expand_walk_requests(case, shared + [
            row(1, fd=11), row(2, 217, count=OUTPUT_BYTES, walk=1), row(2, 3)])
        result.append(case)
    image, payload, sites = original.linear_reference.maximum_image()
    assert len(image) == 2098176 and len(payload) == 1048576
    case = dict(name='walk-maximum', profile='complete-walk',
        kind='independent-raw-format-complete-directory-walk', block_bytes=1024,
        image=image, payloads={2: payload}, canonical=reference.canonical(),
        fixture_receipt=original.linear_reference.source_check())
    case['plan'], case['walks'] = expand_walk_requests(case, shared + [
        row(1, fd=11), row(1, fd=2), row(2, 217, count=24), row(2, 3)])
    result.append(case)
    return result

def executable_binding(objects, linked, converted, case):
    """Bind every loaded section, all six complete objects and five rel32 edges."""
    rows = case['plan']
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
            segment = owners[0]
            assert bool(section['flags'] & 1) == bool(segment['flags'] & 2)
            assert not section['flags'] & 4 or segment['flags'] & 1
            if section['type'] != 8:
                offset = segment['offset'] + section['address'] - segment['address']
                assert offset + section['size'] <= segment['offset'] + segment['file_bytes']
                assert raw[offset:offset + section['size']] == section['data']
        native, intervals = {}, []
        for name in ORDER:
            row = objects[name]
            source_bytes = Path(row['object']['path']).read_bytes()
            source = common.elf(source_bytes)
            code = bytearray(source['sections']['.text']['data'])
            exports = list(ENTRIES) if name == 'owner' else [original.EXPORTS[name]]
            original_export = 'f0' if name == 'snapshot' else exports[0]
            start = p['symbols'][exports[0]]['value'] - source['symbols'][original_export]['value']
            for exported in exports:
                original_name = 'f0' if name == 'snapshot' else exported
                assert p['symbols'][exported]['value'] - source['symbols'][original_name]['value'] == start
            relocs = []
            if name == 'snapshot':
                assert original.original_guest.native_binding(source_bytes,
                    Path(row['linked_object']['path']).read_bytes(), exports[0]) == row['binding']
            else:
                contract = owner_object(row['object']['path']) if name == 'owner' else original.ordinary_object(source_bytes, name)
                assert contract == row['binding']
                for relocation in contract['relocations']:
                    site = relocation['offset']; target = p['symbols'][relocation['symbol']]['value']
                    displacement = target - 4 - (start + site)
                    assert -(1 << 31) <= displacement < (1 << 31)
                    struct.pack_into('<i', code, site, displacement)
                    relocs.append(dict(**relocation, target=target, displacement=displacement))
            assert block.section_bytes_at(p, start, len(code)) == bytes(code)
            intervals.append((start, start + len(code)))
            native[name] = dict(exports={e:p['symbols'][e]['value'] for e in exports}, text_start=start,
                text_bytes=len(code), text_sha256=sha(bytes(code)), relocations=relocs)
        intervals.sort()
        assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
        begin, end = (p['symbols'][n]['value'] for n in ('__native_text_start', '__native_text_end'))
        assert intervals[0][0] == begin and intervals[-1][1] == end
        text = block.section_bytes_at(p, begin, end - begin)
        call_sites = {}
        for label, exported in [('snapshot', original.EXPORTS['snapshot'])] + list(zip(('fd_init','fd_open','fd_dispatch'), ENTRIES)):
            site, return_ = (p['symbols'][label + suffix]['value'] for suffix in ('_call_site', '_return_site'))
            call = block.section_bytes_at(p, site, 5)
            assert call[0] == 0xe8 and return_ == site + 5
            assert site + 5 + struct.unpack_from('<i', call, 1)[0] == p['symbols'][exported]['value']
            call_sites[label] = dict(call_site=site, return_site=return_, entry=p['symbols'][exported]['value'])
        request = plan_bytes(rows); plan_address = p['symbols']['request_plan']['value']
        assert block.section_bytes_at(p, plan_address, len(request)) == request
        canonical_address = p['symbols']['initial_canonical']['value']
        assert block.section_bytes_at(p, canonical_address, CANONICAL_BYTES) == canonical_for(case)
        stack, stack_top = (p['symbols'][n]['value'] for n in ('stack', 'stack_top'))
        assert stack_top - stack == 262144
        for label in ('invoke_snapshot', 'invoke_owner'):
            assert block.section_bytes_at(p, p['symbols'][label]['value'], 4) == bytes.fromhex('4883ec08')
        observations.append(dict(bits=p['bits'], entry=p['entry'], native=native, call_sites=call_sites,
            load_segments=loads, complete_native_text=dict(address=begin, bytes=len(text), sha256=sha(text)),
            request_plan=dict(address=plan_address, bytes=len(request), sha256=sha(request)),
            initial_canonical=dict(address=canonical_address, bytes=CANONICAL_BYTES, sha256=sha(canonical_for(case))),
            stack=stack, stack_top=stack_top))
    keys = ('native','call_sites','complete_native_text','request_plan','initial_canonical','stack','stack_top')
    assert all(observations[0][key] == observations[1][key] for key in keys)
    assert sum(len(row['relocations']) for row in observations[0]['native'].values()) == 5
    return dict(images=observations, **{key:observations[0][key] for key in keys},
        all_native_text_bytes_bound=True, loaded_segments_checked=True,
        allocated_sections_identical=True, ordinary_import_edges=5)


def state_summary(raw):
    state = reference.decode(raw[reference.STATE:reference.STATE + CANONICAL_BYTES])
    return dict(fds=state['fd'], flags=state['flags'], ofds=state['ofd'],
                typed=[list(struct.unpack_from('<8Q', raw, reference.ROWS + i * 64)) for i in range(8)])


def observe(trace, case, binding, linked):
    record_bytes = 192 + 40 + CONTEXT_BYTES + OUTPUT_BYTES + 4 * GUARD_BYTES
    expected_bytes = (len(case['plan']) * record_bytes + 192 + 256 + len(case['image'])
        + 2 * GUARD_BYTES + binding['complete_native_text']['bytes']
        + len(plan_bytes(case['plan'])) + CANONICAL_BYTES + GUARD_BYTES)
    assert len(trace) == expected_bytes, ('complete trace length',len(trace),expected_bytes)
    at, calls, results = 0, 0, []
    walked = [[] for _ in case['walks']]
    walk_eof = [False for _ in case['walks']]
    sectors = len(case['image']) // 512
    retained_context, retained_output = initial_context(case), b'\xa5' * OUTPUT_BYTES
    for ordinal, row in enumerate(case['plan']):
        before = reference.request(retained_context, row['nr'], row['fd'], row['argument'], row['count'])
        expected_code, expected_context, expected_output = expected_call(case, row, retained_context, retained_output)
        assert at + 192 <= len(trace), ('missing record', ordinal)
        header = trace[at:at+192]; words = struct.unpack('<24Q', header); calls += 1
        site = binding['call_sites'][('fd_init','fd_open','fd_dispatch')[row['entry']]]
        assert header[:8] == b'HEX2DFR2'
        assert words[1:12] == (2,192+40+CONTEXT_BYTES+OUTPUT_BYTES+4*GUARD_BYTES,
            ordinal,row['entry'],0,expected_code,calls,calls,1,1,sectors), ('header',ordinal,words)
        assert words[12:21] == (site['call_site'],site['return_site'],0,
            CONTEXT_BASE,OUTPUT_BASE,IMAGE_BASE,CONTEXT_BYTES,OUTPUT_BYTES,len(case['image']))
        assert words[21:] == (binding['stack_top']-16,binding['stack'],binding['stack_top'])
        at += 192
        assert trace[at:at+40] == plan_bytes([row]); at += 40
        context = trace[at:at+CONTEXT_BYTES+2*GUARD_BYTES]; at += len(context)
        wanted = b'\x5a'*GUARD_BYTES + expected_context + b'\x5a'*GUARD_BYTES
        assert context == wanted, ('whole context',ordinal,next((i for i,(a,b) in enumerate(zip(context,wanted)) if a != b),None))
        output = trace[at:at+OUTPUT_BYTES+2*GUARD_BYTES]; at += len(output)
        assert output == b'\xa5'*GUARD_BYTES + expected_output + b'\xa5'*GUARD_BYTES, ('whole output',ordinal)
        actual_context, actual_output = context[GUARD_BYTES:-GUARD_BYTES], output[GUARD_BYTES:-GUARD_BYTES]
        for index, walk in enumerate(case['walks']):
            if walk['start'] <= ordinal < walk['stop']:
                assert expected_code <= OUTPUT_BYTES
                if expected_code:
                    assert not walk_eof[index]
                    walked[index].extend(reference.coordinator.model.parse_dirents(actual_output, expected_code))
                else:
                    walk_eof[index] = True
        assert actual_context[:128] == before[:128]
        assert actual_context[reference.STATE+768:reference.STATE+CANONICAL_BYTES] == canonical_for(case)[768:]
        assert reference.bound(actual_context)
        results.append(dict(ordinal=ordinal,entry=ENTRIES[row['entry']],request=row,
            return_code=expected_code,full_context_sha256=sha(context),full_output_sha256=sha(output),
            state=state_summary(actual_context)))
        # The actual recorded output becomes the next input. No fixture state is reset.
        retained_context, retained_output = actual_context, actual_output
    if case['profile'] == 'lifecycle40':
        # Explicit semantic checks supplement the complete independently predicted bytes.
        states = [row['state'] for row in results]
        assert states[3]['fds'][0][1] == states[3]['fds'][1][1] == 1
        assert states[3]['ofds'][0][5] == 2
        shared_cookie = states[6]['ofds'][0][2]
        assert shared_cookie > 0 and results[7]['return_code'] == shared_cookie
        assert states[8]['ofds'][0][2] == 0
        assert states[10]['typed'][3] == [0]*8 and states[10]['fds'][5][1] == 1
        assert states[14]['fds'][3][1] == 2 and states[14]['ofds'][1][2] == 0
        assert states[15]['ofds'][0][2] > 0 and results[16]['return_code'] == 0
        assert states[22]['ofds'][0][5] == 1 and results[22]['return_code'] == states[18]['ofds'][0][2]
        assert states[23]['typed'][0] == [0]*8 and states[23]['ofds'][0][1:] == [0]*5
        assert states[24]['fds'][0][1] == 1 and states[24]['typed'][0][1] > states[18]['typed'][0][1]
        assert states[24]['ofds'][0][2] == results[25]['return_code'] == 0
        assert results[26]['return_code'] == (-21)&MASK and results[27]['return_code'] == (-9)&MASK
        assert results[36]['return_code'] == 0 and states[36]['ofds'][0][2] == len(case['payload'])
        assert walked[0] == reference.coordinator.live_records(case['image'], case['payload'])
        assert not any(retained_context[reference.ROWS:reference.STATE])
        assert results[39]['return_code'] == (-22)&MASK
    else:
        states = [row['state'] for row in results]
        shared_cookie = states[4]['ofds'][0][2]
        assert shared_cookie > 0 and results[5]['return_code'] == shared_cookie
        assert states[6]['ofds'][0][2] == results[7]['return_code'] == 0
        assert results[2]['return_code'] == (-22) & MASK
        assert not any(retained_context[reference.ROWS:reference.STATE])
    walks = []
    for index, walk in enumerate(case['walks']):
        wanted = reference.coordinator.live_records(case['image'], case['payloads'][walk['inode']])
        assert walked[index] == wanted and walk_eof[index]
        assert results[walk['stop']-1]['return_code'] == 0
        walks.append(dict(**walk, records=len(wanted), complete_payload_bytes=len(case['payloads'][walk['inode']]),
            complete_records=walked[index], observed_eof=True))
    assert at + 192 <= len(trace)
    header = trace[at:at+192]; words = struct.unpack('<24Q',header); at += 192
    span, request, canonical_bound = binding['complete_native_text'],binding['request_plan'],binding['initial_canonical']
    device = binding['call_sites']['snapshot']
    assert header[:8] == b'HEX2DFF2'
    assert words[1:18] == (2,len(case['image']),sectors,calls,calls,1,1,0,len(case['plan']),
        span['address'],span['bytes'],request['address'],request['bytes'],device['call_site'],device['return_site'],
        canonical_bound['address'],CANONICAL_BYTES)
    assert words[18:] == (binding['stack_top']-16,0,0,0,0,0)
    device_raw = trace[at:at+256]; at += 256
    context = dict(zip(block.CONTEXT_FIELDS,struct.unpack('<32Q',device_raw)))
    controlled = dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,
        guest_features=32,queue_size=1024,queue_pfn=1024,capacity_sectors=sectors,
        avail_idx=sectors,last_used_idx=sectors,request_sector=sectors-1,request_op=1,
        submissions=sectors,completions=sectors,last_used_head=0,last_used_len=513,last_status_byte=0,
        last_result=1,device_status=7,pci_identity=0x10011af4,failure_code=0)
    assert {k:context[k] for k in controlled} == controlled
    assert context['polls'] >= sectors and context['last_isr'] in (0,1)
    image = trace[at:at+len(case['image'])+2*GUARD_BYTES]; at += len(image)
    assert image == b'\xc5'*GUARD_BYTES+case['image']+b'\xc5'*GUARD_BYTES
    text = trace[at:at+span['bytes']]; at += len(text)
    assert len(text) == span['bytes'] and sha(text) == span['sha256']
    assert text == block.section_bytes_at(elf(linked),span['address'],span['bytes'])
    request_bytes = plan_bytes(case['plan'])
    assert trace[at:at+len(request_bytes)] == request_bytes; at += len(request_bytes)
    assert trace[at:at+CANONICAL_BYTES] == canonical_for(case); at += CANONICAL_BYTES
    assert trace[at:] == b'\xc7'*GUARD_BYTES
    return dict(owner_calls=calls,native_snapshot_calls=1,native_sector_reads=sectors,
        native_polls=context['polls'],all_context_bytes_compared=calls*CONTEXT_BYTES,
        all_output_bytes_compared=calls*OUTPUT_BYTES,full_image_bytes_compared=len(case['image']),
        actual_loaded_native_text_bytes_compared=len(text),complete_native_text_sha256=sha(text),
        guard_bytes_compared=calls*4*GUARD_BYTES+3*GUARD_BYTES,
        saved_rsp_checks=calls+1,callee_saved_checks=calls+1,faults=0,
        device_context=context,controlled_device_fields=sorted(controlled),results=results,
        shared_cursor_observed=shared_cookie,independent_open_cursor_observed=0 if case['profile']=='lifecycle40' else None,
        final_close_reclaims_typed_binding=True,reuse_advances_generation=True,
        final_all_bindings_reclaimed=True,retained_actual_state_consumed=True,
        complete_reopened_directory_records=walked[0] if case['profile']=='lifecycle40' else None,
        complete_reopened_directory_walk=case['profile']=='lifecycle40',
        full_walk_records=sum(w['records'] for w in walks),walks=walks,
        complete_directory_walks=True,preserved_lifecycle40=case['profile']=='lifecycle40',snapshot_saved_rsp=words[18],
        static_ordinary_import_edges=5,dynamic_provider_calls_not_individually_instrumented=True)
