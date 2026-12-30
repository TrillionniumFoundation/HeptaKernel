#!/usr/bin/env python3
"""Independent saved-evidence reader using a separate LE64 word-level oracle."""
import copy, gzip, hashlib, json, struct, sys, tarfile
from collections import Counter
from pathlib import Path

MASK = (1 << 64) - 1
MAX_EXTENT = (1 << 63) - 1
BAD = (-22) & MASK
READS = ('read', 'get8')
denied = []
def no_execution(event, arguments):
    if event == 'subprocess.Popen' or event.startswith('ctypes.') or event in {
        'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.fork', 'os.forkpty', 'mmap.__new__'}:
        denied.append(event)
        raise RuntimeError('Independent saved readback forbids execution: ' + event)
sys.addaudithook(no_execution)

def sha(raw): return hashlib.sha256(raw).hexdigest()
def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))
def document(path): return json.loads(Path(path).read_bytes())
def bound(row):
    assert identity(row['path']) == {key:row[key] for key in ('path', 'bytes', 'sha256')}
    return Path(row['path'])

def metadata(map_length, output_length, start, width, reading):
    assert all(type(word) is int and 0 <= word <= MASK for word in (map_length, output_length, start, width))
    if map_length > MAX_EXTENT: return False
    if reading and not 8 <= output_length <= MAX_EXTENT: return False
    if width == 0 or width > 64: return True
    offset = start & 63
    words = 1 if width <= 64 - offset else 2
    end = ((start >> 6) + words) * 8
    return end <= map_length

def expected(case):
    """Original final word values; independent of byte loops and whole-map bit vectors."""
    operation = case['operation']; assert operation in ('read', 'write', 'get8', 'set8')
    assert all(type(case[key]) is int and 0 <= case[key] <= MASK for key in ('start', 'nbits', 'value'))
    roots = [bytearray.fromhex(raw) for raw in case['roots_hex']]
    assert len(roots) == len(case['views']) == 2
    for index, view in enumerate(case['views']):
        assert view['root'] == index and 0 <= view['offset'] <= len(roots[index])
        assert 0 <= view['length'] <= len(roots[index]) - view['offset']
    width = 8 if operation in ('get8', 'set8') else case['nbits']
    reading = operation in READS
    admitted = metadata(case['views'][0]['length'], case['views'][1]['length'], case['start'], width, reading)
    value = None
    if not admitted:
        return dict(status=BAD, roots_after_hex=[bytes(raw).hex() for raw in roots], value=None, original_c_admitted=False)
    if width == 0 or width > 64:
        if reading: value = 0
    else:
        start = case['start']; offset = start & 63; space = 64 - offset
        index = case['views'][0]['offset'] + (start >> 6) * 8
        low = int.from_bytes(roots[0][index:index + 8], 'little')
        assert len(roots[0][index:index + 8]) == 8
        mask = MASK if width == 64 else (1 << width) - 1
        fits = width <= space
        if reading:
            if fits: value = (low >> offset) & mask
            else:
                high = int.from_bytes(roots[0][index + 8:index + 16], 'little')
                assert len(roots[0][index + 8:index + 16]) == 8
                end_low_bits = ((start + width) & MASK) & 63
                assert 1 <= end_low_bits <= 63
                high_mask = (1 << end_low_bits) - 1
                value = ((low & ((MASK << offset) & MASK)) >> offset) | ((high & high_mask) << space)
        else:
            stored = case['value'] & mask
            clear = (~((mask << offset) & MASK)) & MASK if fits else (~((MASK << offset) & MASK)) & MASK
            changed_low = (low & clear) | ((stored << offset) & MASK)
            roots[0][index:index + 8] = changed_low.to_bytes(8, 'little')
            if not fits:
                high = int.from_bytes(roots[0][index + 8:index + 16], 'little')
                assert len(roots[0][index + 8:index + 16]) == 8
                end_low_bits = ((start + width) & MASK) & 63
                assert 1 <= end_low_bits <= 63
                keep = (MASK << end_low_bits) & MASK
                changed_high = (high & keep) | (stored >> space)
                roots[0][index + 8:index + 16] = changed_high.to_bytes(8, 'little')
    if reading:
        assert type(value) is int and 0 <= value <= MASK
        at = case['views'][1]['offset']; roots[1][at:at + 8] = value.to_bytes(8, 'little')
    return dict(status=0, roots_after_hex=[bytes(raw).hex() for raw in roots], value=value, original_c_admitted=True)

def sections(path):
    raw = Path(path).read_bytes(); head = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    assert head[0][:7] == b'\x7fELF\x02\x01\x01' and head[1:4] == (3, 62, 1) and head[11] == 64
    assert 0 < head[13] < head[12] and head[6] + 64 * head[12] <= len(raw)
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, head[6] + 64 * index) for index in range(head[12])]
    names = rows[head[13]]; strings = raw[names[4]:names[4] + names[5]]
    result = {strings[row[0]:].split(b'\0', 1)[0].decode(): row for row in rows}
    assert len(result) == len(rows)
    return raw, result

def text_section(path):
    raw, rows = sections(path); row = rows['.text']
    return row[3], raw[row[4]:row[4] + row[5]]

def executable(path):
    raw = Path(path).read_bytes(); _, code = text_section(path)
    return dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(code), text_sha256=sha(code), seals=15)

def check_C_ELF(path):
    raw, rows = sections(path)
    def content(name):
        row = rows[name]; return raw[row[4]:row[4] + row[5]]
    names, symbols = content('.dynstr'), content('.dynsym'); exported = set()
    assert len(symbols) % 24 == 0 and rows['.dynsym'][9] == 24
    for offset in range(0, len(symbols), 24):
        at, info, other, section, value, length = struct.unpack_from('<IBBHQQ', symbols, offset)
        name = names[at:].split(b'\0', 1)[0].decode()
        if name:
            assert section != 0
            if info >> 4 in (1, 2) and info & 15 == 2 and other & 3 == 0: exported.add(name)
    assert exported == {'oracle_bitmap_read', 'oracle_bitmap_write', 'oracle_bitmap_get_value8', 'oracle_bitmap_set_value8'}
    dynamic = content('.dynamic'); assert len(dynamic) % 16 == 0
    assert all(struct.unpack_from('<qQ', dynamic, offset)[0] != 1 for offset in range(0, len(dynamic), 16))
    return sorted(exported)

def check_artifacts(report):
    output = Path(report['output'])
    actual = {str(path.relative_to(output)):path for path in output.rglob('*')
              if path.is_file() and path != output / 'report.json'}
    assert set(actual) == set(report['output_files'])
    for name,path in actual.items():
        row = report['output_files'][name]; expected_identity = identity(path)
        if 'mode' in row: expected_identity['mode'] = path.stat().st_mode & 0o777
        assert expected_identity == row

def check_sources(report, root, subdirectory='source-inputs'):
    for name, row in report['source_inputs'].items():
        assert bound(row) == root / name
        copied = Path(report['output']) / subdirectory / name
        assert copied.read_bytes() == (root / name).read_bytes()
        assert copied.stat().st_mode & 0o777 == (root / name).stat().st_mode & 0o777

def incorrect_expected(name, case):
    altered = copy.deepcopy(case)
    if name == 'read-drops-bit-offset':
        altered['start'] &= ~7
        return expected(altered)
    if name == 'get8-truncates-start':
        altered['start'] &= (1 << 32) - 1
        return expected(altered)
    if name == 'write-truncates-width':
        altered['nbits'] &= (1 << 32) - 1
        return expected(altered)
    if name == 'write-clears-neighbor-bits':
        assert case['start'] == case['nbits'] == 1 and case['value'] == 0
        result = expected(case); raw = bytearray.fromhex(result['roots_after_hex'][0])
        raw[case['views'][0]['offset']] = 0; result['roots_after_hex'][0] = raw.hex()
        return result
    assert name == 'read-admits-partial-word' and case['start'] == 0 and case['nbits'] == 1
    assert case['views'][0] == dict(root=0, offset=0, length=1)
    roots = [bytearray.fromhex(raw) for raw in case['roots_hex']]
    value = roots[0][0] & 1; at = case['views'][1]['offset']; roots[1][at:at+8] = value.to_bytes(8, 'little')
    return dict(status=0, roots_after_hex=[raw.hex() for raw in roots], value=value, original_c_admitted=True)

def check_memory(memory, case, logical_roots, generation, protected, c_side, raw=False):
    assert set(memory) == {'allocation_index', 'c_reference', 'raw_bitmap', 'roots'}
    assert type(memory['allocation_index']) is int and memory['allocation_index'] == generation
    assert memory['c_reference'] is c_side and memory['raw_bitmap'] is raw
    roles = (1,) if raw else (0, 1)
    assert len(memory['roots']) == len(logical_roots) == len(roles)
    addresses, spans = {}, []
    for role, saved, encoded in zip(roles, memory['roots'], logical_roots, strict=True):
        logical = bytes.fromhex(encoded); desc = saved['description']; physical = bytes.fromhex(saved['complete_hex'])
        assert set(saved) == {'role', 'description', 'logical_offset', 'logical_bytes', 'complete_hex'}
        assert logical.hex() == encoded and type(saved['role']) is int and saved['role'] == role
        assert type(saved['logical_bytes']) is int and saved['logical_bytes'] == len(logical)
        assert set(desc) == {'base', 'body_address', 'offset', 'length', 'bytes', 'protected', 'readonly_mapping', 'exact_root_end_prot_none'}
        assert all(type(desc[key]) is int for key in ('base', 'body_address', 'offset', 'length', 'bytes'))
        additional = 7 if c_side and role == 0 else 0
        length = len(logical) + additional
        size = ((length + 64 + 4095) // 4096) * 4096 if protected else 64 + (generation * 3 + role * 5) % 16 + length + 64
        offset = size - length if protected else 64 + (generation * 3 + role * 5) % 16
        base = desc['base']; assert 0 < base < base + size < 1 << 64
        body = base + offset
        assert desc['bytes'] == size and desc['offset'] == offset and desc['length'] == length and desc['body_address'] == body
        assert desc['protected'] is protected and desc['exact_root_end_prot_none'] is protected
        assert desc['readonly_mapping'] is (protected and role == 0 and case['operation'] in READS)
        if protected: assert base % 4096 == 0 and size % 4096 == 0
        pad = (-(body + case['views'][0]['offset'])) % 8 if additional else 0
        assert type(saved['logical_offset']) is int and saved['logical_offset'] == pad
        expected_bytes = bytes([0x91 + role])*offset + bytes([0xC7])*pad + logical + bytes([0xC7])*(additional-pad)
        if not protected: expected_bytes += bytes([0xB1 + role])*64
        assert physical == expected_bytes and saved['complete_hex'] == physical.hex() and len(physical) == size
        assert all(base + size <= other or end <= base for other, end in spans)
        spans.append((base, base+size)); addresses[role] = body + pad
    return addresses, spans

def arguments(case, addresses, c_side=False, raw=False):
    op = case['operation']; start = case['start']
    if raw:
        assert not c_side
        pointer, length, result, result_length = 0, case['map_length'], addresses[1], case['result_length']
    else:
        pointer = addresses[0] + case['views'][0]['offset']; length = case['views'][0]['length']
        result = addresses[1] + case['views'][1]['offset']; result_length = case['views'][1]['length']
    if c_side:
        assert pointer % 8 == 0
        if op == 'read': return [pointer, start, case['nbits']]
        if op == 'get8': return [pointer, start]
        if op == 'write': return [pointer, case['value'], start, case['nbits']]
        return [pointer, case['value'], start]
    if op == 'read': return [pointer, length, result, result_length, start, case['nbits']]
    if op == 'get8': return [pointer, length, result, result_length, start]
    if op == 'write': return [pointer, length, case['value'], start, case['nbits']]
    return [pointer, length, case['value'], start]

def update_roots(roots, updates):
    copied = [bytearray.fromhex(raw) for raw in roots]
    for update in updates:
        assert set(update) == {'root', 'offset', 'value'} and all(type(value) is int for value in update.values())
        assert 0 <= update['root'] < len(copied) and 0 <= update['offset'] < len(copied[update['root']]) and 0 <= update['value'] <= 255
        copied[update['root']][update['offset']] = update['value']
    return [raw.hex() for raw in copied]

def check_continuation(before, previous_after, updates):
    expected_memory = copy.deepcopy(previous_after)
    for update in updates:
        target = expected_memory['roots'][update['root']]
        assert target['role'] == update['root'] and 0 <= update['offset'] < target['logical_bytes']
        raw = bytearray.fromhex(target['complete_hex'])
        raw[target['description']['offset'] + target['logical_offset'] + update['offset']] = update['value']
        target['complete_hex'] = raw.hex()
    assert before == expected_memory

HIA_NAMES = dict(read='native_linux_bitmap_read64_v1', write='native_linux_bitmap_write64_v1',
                 get8='native_linux_bitmap_get_value8_64_v1', set8='native_linux_bitmap_set_value8_64_v1')
C_NAMES = dict(read='oracle_bitmap_read', write='oracle_bitmap_write',
               get8='oracle_bitmap_get_value8', set8='oracle_bitmap_set_value8')

def inspect_part(path, plans, bindings):
    part = document(path); assert part['status'] == 'PASS'
    protected = part['protected']; assert type(protected) is bool
    counts = Counter(); hia_ops = Counter({name:0 for name in HIA_NAMES}); c_ops = Counter(hia_ops)
    retained = None; generation = None; c_state = None; wrong = []; carriers = {}
    coverage = {name:set() for name in ('read_geometry', 'write_geometry', 'set8_domain', 'get8_domain')}
    root = Path(part['output'])
    with gzip.open(root / 'observations.jsonl.gz', 'rt') as journal, (root / 'events.jsonl').open() as events:
        for index, spec in enumerate(plans):
            row = json.loads(next(journal)); case = spec['case']; group = spec['group']; raw = group == 'raw-pointer'
            assert set(row) == {'index', 'spec', 'c_before_roots_hex', 'hia', 'original_c', 'c_projection'}
            assert type(row['index']) is int and row['index'] == index and row['spec'] == spec
            op = case['operation']; reading = op in READS
            if raw:
                admitted = metadata(case['map_length'], case['result_length'], case['start'], case['nbits'], reading)
                assert not admitted or case['nbits'] == 0 or case['nbits'] > 64
                correct = dict(status=0 if admitted else BAD, value=0 if admitted and reading else None,
                               roots_after_hex=[(bytes(8) if admitted and reading else bytes([0xD3])*8).hex()],
                               original_c_admitted=False)
                assert correct['status'] == case['expected_status'] and correct['roots_after_hex'][0] == case['expected_result_hex']
                assert row['original_c'] is row['c_before_roots_hex'] is row['c_projection'] is None
                h_before = [(bytes([0xD3])*8).hex()]; c_before = None
            else:
                correct = expected(case); h_before = case['roots_hex']
                if group == 'persistent':
                    if retained is None: generation = index; c_state = list(h_before)
                    else: c_state = update_roots(c_state, case['caller_updates'])
                    c_before = c_state
                else: c_before = list(h_before)
                assert row['c_before_roots_hex'] == c_before and c_before[0] == h_before[0]
            wanted = incorrect_expected(spec['variant'], case) if group == 'incorrect' else correct
            if group == 'incorrect':
                assert (wanted['status'], wanted['roots_after_hex']) != (correct['status'], correct['roots_after_hex'])
                wrong.append(dict(variant=spec['variant'], correct_status=correct['status'], actual_status=wanted['status'],
                                  correct_roots=correct['roots_after_hex'], actual_roots=wanted['roots_after_hex']))
            allocated_index = generation if group == 'persistent' else index
            c_after = None if raw else list(c_before)
            if not raw and correct['original_c_admitted'] and not reading: c_after[0] = correct['roots_after_hex'][0]
            spans = {}
            for side in ('hia', 'original_c'):
                c_side = side == 'original_c'; observed = row[side]
                if raw and c_side: assert observed is None; continue
                assert set(observed) == {'called', 'argv', 'before', 'after', 'value', 'library_before', 'library_after'}
                called = correct['original_c_admitted'] if c_side else True
                assert observed['called'] is called
                binding = bindings['original_c' if c_side else spec['variant']]
                assert observed['library_before'] == observed['library_after'] == binding
                before, after = (c_before, c_after) if c_side else (h_before, wanted['roots_after_hex'])
                addresses, spans[side] = check_memory(observed['before'], case, before, allocated_index, protected, c_side, raw)
                after_addresses, after_spans = check_memory(observed['after'], case, after, allocated_index, protected, c_side, raw)
                assert addresses == after_addresses and spans[side] == after_spans
                argv = arguments(case, addresses, c_side, raw)
                assert type(observed['argv']) is list and observed['argv'] == argv
                assert all(type(word) is int and 0 <= word <= MASK for word in observed['argv'])
                result = (correct['value'] if called and reading else None) if c_side else wanted['status']
                if result is None: assert observed['value'] is None
                else: assert type(observed['value']) is int and 0 <= observed['value'] <= MASK and observed['value'] == result
                if called:
                    entry = (C_NAMES if c_side else HIA_NAMES)[op]
                    assert json.loads(next(events)) == dict(index=index, side=side, event='attempt', entry=entry, argv=argv)
                    assert json.loads(next(events)) == dict(index=index, side=side, event='return', entry=entry, value=result)
                    counts[side+'_calls'] += 1; counts['ffi_events'] += 2
                    (c_ops if c_side else hia_ops)[op] += 1
                if group == 'persistent' and retained is not None:
                    check_continuation(observed['before'], retained[side]['after'], case['caller_updates'])
            called = not raw and row['original_c']['called']
            if not raw:
                assert all(end <= other or other_end <= start for start,end in spans['hia'] for other,other_end in spans['original_c'])
                projection = 'aligned-c-projection' if row['hia']['argv'][0] % 8 else 'equally-aligned-disjoint-copy'
                assert row['c_projection'] == projection and row['original_c']['argv'][0] % 8 == 0
                counts['unaligned_hia_map_calls'] += row['hia']['argv'][0] % 8 != 0
                counts['aligned_c_projection_calls'] += called and projection == 'aligned-c-projection'
                counts['allocated_C_refusals'] += not called
                if called and reading and group != 'incorrect':
                    output = row['hia']['after']['roots'][1]
                    at = output['description']['offset'] + output['logical_offset'] + case['views'][1]['offset']
                    actual = int.from_bytes(bytes.fromhex(output['complete_hex'])[at:at+8], 'little')
                    assert actual == row['original_c']['value'] == correct['value']
                    counts['actual_C_scalar_to_HIA_bytes_comparisons'] += 1
                if protected and called:
                    bitmap = row['original_c']['before']['roots'][0]
                    tail = bitmap['description']['length'] - bitmap['logical_offset'] - bitmap['logical_bytes']
                    assert 0 <= tail <= 7
                    counts['C_logical_map_end_at_guard_calls'] += tail == 0
                    counts['C_padding_following_logical_bitmap_calls'] += tail != 0
            counts['c_scalar_calls'] += called and reading; counts['c_void_calls'] += called and not reading
            counts['group/'+group] += 1
            counts['correct_model_refusals'] += correct['status'] == BAD
            counts['implementation_only_invalid_width_read_calls'] += called and op == 'read' and not 1 <= case['nbits'] <= 64
            if group == 'persistent':
                counts['persistent_transitions'] += retained is not None
                counts['persistent_caller_updates'] += len(case['caller_updates'])
                counts['retained_independent_C_result_inputs'] += c_before[1] != case['roots_hex'][1]
                retained = row; c_state = c_after
            if case['id'].startswith('full-u64-result/'):
                assert called and op == 'read' and row['hia']['value'] == 0
                carriers[int(case['id'].split('/')[-1])] = row['original_c']['value']
            if case['id'].startswith('read-geometry/'): coverage['read_geometry'].add((case['start'],case['nbits']))
            if case['id'].startswith('write-geometry/'): coverage['write_geometry'].add((case['start'],case['nbits'],case['value']))
            if case['id'].startswith('set8-domain/'): coverage['set8_domain'].add((case['start'],case['value']))
            if case['id'].startswith('get8-domain/'): coverage['get8_domain'].add(int(case['id'].split('/')[-1]))
        assert journal.read() == events.read() == ''
    for side in ('hia','original_c'):
        assert part[side+'_calls'] == part[side+'_attempts'] == part[side+'_returns'] == counts[side+'_calls']
    assert part['hia_by_operation'] == dict(hia_ops) and part['c_by_operation'] == dict(c_ops)
    for name in ('aligned_c_projection_calls','unaligned_hia_map_calls','c_scalar_calls','c_void_calls'): assert part[name] == counts[name]
    for key,group in (('raw_pointer_calls','raw-pointer'),('persistent_calls','persistent'),('incorrect_calls','incorrect')):
        assert part[key] == counts['group/'+group]
    if not protected:
        assert carriers == {value:value for value in (0,BAD,MASK,1<<63)}
        assert coverage['read_geometry'] == {(start,width) for start in range(64) for width in range(1,65)}
        assert coverage['write_geometry'] == {(start,width,value) for start in range(64) for width in range(1,65) for value in (0,MASK)}
        assert coverage['set8_domain'] == {(start,value) for start in (*range(8),*range(56,64)) for value in range(256)}
        assert coverage['get8_domain'] == set(range(256))
    return dict(part=identity(path),counts=dict(counts),hia_by_operation=dict(hia_ops),c_by_operation=dict(c_ops),
                actual_compiled_incorrect_variants=wrong,actual_full_u64_read_carriers=carriers,
                exact_domain_cardinalities={name:len(values) for name,values in coverage.items()})

def check_reference(reference, root):
    assert reference['status'] == 'BUILT' and reference['original_c_compilations'] == reference['original_c_compiler_attempts'] == 2
    assert reference['compiler_driver_processes_started'] == len(reference['commands']) == 7
    assert len(reference['source_inputs']) == 51 and reference['source_preflight']['file_count'] == 25
    check_sources(reference, root, 'inputs'); check_artifacts(reference)
    assert reference['configuration'] == dict(CONFIG_64BIT=1, CONFIG_PROFILE_ALL_BRANCHES='undefined',
        CONFIG_TRACE_BRANCH_PROFILING='undefined', byteorder='little', original_function_bytes=1294,
        original_public_macro_bytes=178, original_public_macros=2, original_selected_bytes=3781,
        pointer_bits=64, size_t_bits=64, static_original_definitions=2, unchanged_regions=12, unsigned_long_bits=64,
        bitmap_read_invalid_nbits='pinned implementation returns zero; API comment says undefined')
    preflight = reference['source_preflight']; assert preflight['commit'] == '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['bitmap_lock']) == root / 'compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json'
    assert preflight['bitmap_lock']['sha256'] == '8e9f4a795f82dec3bfdaef5f789522cebbd0426b915d2bb716823f8e3e30cc17'
    assert bound(preflight['dependency_lock']) == root / 'compatibility/native-linux-glob-v1-host-reference-lock.json'
    assert preflight['dependency_lock']['sha256'] == 'b0ab4b55c7e769bf45757547d427e677ad62fdfd98503c28bd5f01cadeee401c'
    for name,row in preflight['files'].items():
        raw = bound(row).read_bytes(); assert root / name == Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest() == row['git_blob']
        assert (root / name).stat().st_mode & 0o777 == row['mode']
    unit = bound(reference['source']).read_bytes(); assert len(reference['regions']) == 12
    for row in reference['regions']:
        original = (root / row['parent_path']).read_bytes()
        raw = original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']] == raw
        assert original[:row['original_offset']].count(b'\n')+1 == row['first_line']
    assert sum(row['bytes'] for row in reference['regions']) == 3781
    assert [row['count'] for row in reference['dependencies']] == [1,1]
    for row in reference['dependencies']:
        bound(row['file']); assert row['exact_set'] is True and row['inputs'] == {'bitmap-value-reference.c':reference['source']}
    for row in reference['commands']:
        assert row['exit'] == 0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes() == b''; bound(row['stdout'])
        assert row['environment'] == reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-DCONFIG_64BIT=1','-UCONFIG_TRACE_BRANCH_PROFILING',
                '-UCONFIG_PROFILE_ALL_BRANCHES','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert sum(row['compilation'] for row in reference['commands']) == 2
    assert reference['original_c_calls'] == reference['hia_calls'] == reference['library_loads'] == reference['guest_executions'] == 0
    first, second = (bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes() == second.read_bytes()
    check_C_ELF(first); check_C_ELF(second)
    return executable(bound(reference['library']))

def main():
    assert len(sys.argv) == 6, 'Expected ROOT BUILD_REPORT NATIVE_REPORT REPLAY_REPORT DESTINATION'
    root, build_path, native_path, replay_path, destination = [Path(value).resolve() for value in sys.argv[1:]]
    build, native, replay = map(document, (build_path, native_path, replay_path))
    assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
    assert native['build_report'] == identity(build_path) and replay['original_report'] == identity(native_path)
    assert build['hia_compiler_processes'] == 18 and build['native_prelink_calls'] == len(build['builds']) == 6
    assert len(build['source_inputs']) == 89
    check_sources(build,root); check_artifacts(build); check_artifacts(native)
    sys.path.insert(0,str(root/'tests'))
    import linux_bitmap_word_access_v1_cases as catalog
    def plans(protected):
        if protected:
            for case in catalog.protected_cases(): yield dict(group='protected',variant='correct',case=case)
            for case in catalog.raw_pointer_cases(): yield dict(group='raw-pointer',variant='correct',case=case)
        else:
            for case in catalog.cases(): yield dict(group='ordinary',variant='correct',case=case)
            for case in catalog.persistent_cases(): yield dict(group='persistent',variant='correct',case=case)
            for name,source,case in catalog.variants((root/'src/linux_bitmap_word_access_v1.hepta').read_text()):
                yield dict(group='incorrect',variant=name,case=case)
    details, bindings = {}, {}
    for name,row in build['builds'].items():
        item = document(bound(row)); details[name] = item
        assert item['status'] == 'COMPILED' and item['subject_compiler_invocations'] == 2 and item['gate_compiler_invocations'] == 1
        assert item['subject_calls'] == item['subject_library_loads'] == item['guest_executions'] == 0
        for key in ('source','object','library','core','compiler','helper','decoder'): bound(item[key])
        bindings[name] = executable(item['library']['path'])
        assert set(item['exports']) == set(HIA_NAMES.values()) and len(item['stack']) == 4
    assert len({row['file_sha256'] for row in bindings.values()}) == 6
    correct_source = (root/'src/linux_bitmap_word_access_v1.hepta').read_bytes()
    assert bound(details['correct']['source']).read_bytes() == correct_source
    for name,text,_ in catalog.variants(correct_source.decode()): assert bound(details[name]['source']).read_bytes() == text.encode()
    stacks = {name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert max(value for entries in stacks.values() for value in entries.values()) <= 65536
    reference = document(bound(native['reference_report'])); bindings['original_c'] = check_reference(reference,root)
    counts, parts, wrong = Counter(), [], []
    for index,kind in enumerate(('ordinary','protected')):
        path = bound(native[kind+'_report']); part = document(path)
        assert part['source_inputs'] == build['source_inputs'] and part['build_report'] == native['build_report']
        assert part['reference_report'] == native['reference_report'] and part['protected'] is (kind=='protected')
        expected_path = Path(native['output']) / ('ordinary/report.json' if kind=='ordinary' else 'protected/observed/report.json')
        assert path == expected_path
        check_sources(part,root); check_artifacts(part)
        names = set(details)|{'original_c'} if kind=='ordinary' else {'correct','original_c'}
        assert set(part['libraries']) == names
        for name,library in part['libraries'].items():
            assert library['binding'] == bindings[name]
            assert library['sealed_path'].startswith('/proc/self/fd/') and library['sealed_path'].rsplit('/',1)[1].isdigit()
            assert type(library['text_base']) is int and 0 < library['text_base'] < 1<<64
            assert library['file'] == (reference['library'] if name=='original_c' else details[name]['library'])
        result = inspect_part(path,plans(kind=='protected'),bindings); parts.append(result)
        counts.update(result['counts']); wrong.extend(result['actual_compiled_incorrect_variants'])
        saved = replay['parts'][index]; assert saved['status'] == 'PASS'
        assert all(saved['counts'][key] == result['counts'][key] for key in ('hia_calls','original_c_calls','c_scalar_calls','c_void_calls'))
        assert len(saved['saved_observation_controls']) == (19 if index==0 else 3)
        assert saved['persistent_sequences'] == (1 if index==0 else 0)
    assert counts['hia_calls'] == 19026 and counts['original_c_calls'] == 18301 and counts['ffi_events'] == 74654
    assert counts['group/ordinary'] == 18648 and counts['group/protected'] == 224 and counts['group/raw-pointer'] == 137
    assert counts['group/persistent'] == 12 and counts['persistent_transitions'] == 11 and counts['persistent_caller_updates'] == 3
    assert counts['allocated_C_refusals'] == 588 and len(wrong) == counts['group/incorrect'] == 5
    for side in ('hia','original_c'): assert native[side+'_calls'] == native[side+'_attempts'] == native[side+'_returns'] == counts[side+'_calls']
    assert native['protected_hia_calls'] == 361 and native['protected_original_c_calls'] == 106
    assert native['subject_library_loads'] == 7 and native['original_c_library_loads'] == 2 and native['original_c_compilations'] == 2
    for name in ('aligned_c_projection_calls','unaligned_hia_map_calls','c_scalar_calls','c_void_calls'):
        assert native[name] == counts[name]
    process = document(bound(native['protected_process']))
    assert Path(native['protected_process']['path']) == Path(native['output'])/'protected/process.json'
    assert process['exit'] == 0 and process['error'] is None and process['process_group_stopped'] is True
    assert process['timeout_seconds'] == 300 and process['report_path'] == native['protected_report']['path']
    assert bound(process['stderr']).read_bytes() == b'' and document(bound(process['stdout']))['status'] == 'PASS'
    assert process['argv'] == [str(Path(sys.executable).resolve()),'-I','-S','-B',
        str(root/'tests/test_linux_bitmap_word_access_v1_native.py'),'--protected',str(build_path),
        '--reference-report',native['reference_report']['path'],'--output',str(Path(native['output'])/'protected/observed')]
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'): assert replay[key] == 0
    assert replay['replayed_hia_calls'] == 19026 and replay['replayed_original_c_calls'] == 18301
    audit = replay['execution_audit']; assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts'] == 18 and audit['rejected_attempts'] == 0 and audit['rejected_events'] == []
    assert all(audit[key] == 0 for key in ('new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'))
    bound(audit['decoder']); bound(audit['decoder_source'])
    assert audit['event_log'] == replay['execution_audit_journal']
    assert [json.loads(line) for line in bound(audit['event_log']).read_text().splitlines()] == audit['static_decoder_events']
    decodes = Counter()
    for row in audit['static_decoder_events']:
        assert row['allowed'] is True and row['event'] == 'subprocess.Popen' and row['executable'] == audit['decoder']
        assert row['cwd'] is None and row['environment'] is None and len(row['matching_subjects']) == 1
        name = row['matching_subjects'][0]; base,code = text_section(details[name]['library']['path'])
        assert row['text_base'] == base and row['text_bytes'] == len(code) and row['text_sha256'] == sha(code)
        assert row['argv'][:-1] == [audit['decoder']['path'],'-D','-z','-w','-b','binary','-m','i386:x86-64','-M','intel',
                                 '--insn-width=16','--adjust-vma='+str(base)]
        assert Path(row['argv'][-1]).name == 'text.bin' and Path(row['argv'][-1]).parent.name.startswith('hepta-boot-stack-')
        decodes[name] += 1
    assert decodes == Counter({name:3 for name in details})
    manifest = document(destination/'manifest.json'); archive = destination/'raw-evidence.tar.xz'
    assert manifest['status'] == 'ARCHIVE_READBACK_PASS' and manifest['bound_source_inputs'] == len(build['source_inputs'])
    assert archive.stat().st_size == manifest['archive']['bytes'] and identity(archive)['sha256'] == manifest['archive']['sha256']
    names,logical_bytes,comparisons = set(),0,0
    roots = {key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root})
    with tarfile.open(archive,'r:xz') as retained:
        for member in retained:
            assert member.isfile() and member.name not in names and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
            names.add(member.name); raw = retained.extractfile(member).read()
            assert dict(bytes=len(raw),mode=member.mode,sha256=sha(raw)) == manifest['files'][member.name]
            logical_bytes += len(raw); prefix,relative = member.name.split('/',1)
            if prefix in roots:
                original = roots[prefix]/relative
                assert original.read_bytes() == raw and original.stat().st_mode & 0o777 == member.mode
                comparisons += 1
    assert names == set(manifest['files']) and len(names) == manifest['members'] and logical_bytes == manifest['logical_bytes']
    assert not denied
    receipt = dict(schema='heptakernel.bitmap-word-native-independent-readback.v1',status='PASS',reader=identity(__file__),
        command=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),*map(str,(root,build_path,native_path,replay_path,destination))],
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=89,reference_source_inputs=51,complete_original_C_files=25,unchanged_original_regions=12,
        original_C_selected_bytes=3781,original_C_function_bytes=1294,original_C_public_macro_bytes=178,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=dict(counts),parts=parts,
        actual_compiled_incorrect_variants=wrong,stack_required_bytes=stacks,
        replay_static_decoders=dict(decodes),replay_rejected_attempts=0,
        saved_observation_controls=[part['saved_observation_controls'] for part in replay['parts']],
        archive=dict(identity(archive),members=len(names),logical_bytes=logical_bytes,
                     exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons),
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        original_C_result_buffer_writes=False,raw_C_pointer_calls=0,native_access_order_equivalence_claimed=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)
    output = destination/'independent-readback.json'; output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',counts=dict(counts),archive_members=len(names),receipt=str(output)),sort_keys=True))

if __name__ == '__main__': main()
