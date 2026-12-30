#!/usr/bin/env python3
"""Independent file-only observation reader for a completed generic bcmp campaign."""
import gzip, hashlib, json, struct, sys, tarfile
from collections import Counter
from pathlib import Path

MASK = (1 << 64) - 1
MAX_EXTENT = (1 << 63) - 1
BAD = (-256) & MASK
denied = []
def no_execution(event, arguments):
    if event == 'subprocess.Popen' or event.startswith('ctypes.') or event in {
        'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.fork', 'os.forkpty', 'mmap.__new__'}:
        denied.append(event)
        raise RuntimeError('Independent saved inspection forbids execution: ' + event)
sys.addaudithook(no_execution)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))
def bound(row):
    assert identity(row['path']) == {key:row[key] for key in ('path', 'bytes', 'sha256')}
    return Path(row['path'])
def document(path): return json.loads(Path(path).read_bytes())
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
    assert exported == {'oracle_bcmp', 'oracle_memcmp'}
    dynamic = content('.dynamic'); assert len(dynamic) % 16 == 0
    assert all(struct.unpack_from('<qQ', dynamic, offset)[0] != 1 for offset in range(0, len(dynamic), 16))
    return sorted(exported)
def check_artifacts(report):
    for row in report.get('output_files', {}).values(): bound(row)
def check_sources(report, root, subdirectory='source-inputs'):
    for name, row in report['source_inputs'].items():
        assert bound(row) == root / name
        copied = Path(report['output']) / subdirectory / name
        assert copied.read_bytes() == (root / name).read_bytes()
        assert copied.stat().st_mode & 0o777 == (root / name).stat().st_mode & 0o777
def comparison(case):
    roots = [bytes.fromhex(raw) for raw in case['roots_hex']]
    assert 0 <= case['count'] <= MASK and len(case['views']) == 2
    selected = []
    for view in case['views']:
        assert 0 <= view['root'] < len(roots)
        raw = roots[view['root']]
        assert 0 <= view['offset'] <= len(raw) and 0 <= view['length'] <= len(raw) - view['offset']
        selected.append(raw[view['offset']:view['offset'] + view['length']])
    if any(view['length'] > MAX_EXTENT or case['count'] > view['length'] for view in case['views']):
        return BAD
    first, second = selected
    for at in range(case['count']):
        if first[at] != second[at]: return (first[at] - second[at]) & MASK
    return 0
def check_memory(memory, case, generation, protected):
    assert set(memory) == {'allocation_index', 'roots'} and memory['allocation_index'] == generation
    assert len(memory['roots']) == len(case['roots_hex'])
    spans, addresses = [], []
    for role, (saved, encoded) in enumerate(zip(memory['roots'], case['roots_hex'], strict=True)):
        raw = bytes.fromhex(encoded); desc = saved['description']; body = bytes.fromhex(saved['complete_hex'])
        size = ((len(raw) + 64 + 4095) // 4096) * 4096 if protected else 64 + (generation * 3 + role * 5) % 16 + len(raw) + 64
        offset = size - len(raw) if protected else 64 + (generation * 3 + role * 5) % 16
        expected = bytes([0x91 + role]) * offset + raw + (b'' if protected else bytes([0xB1 + role]) * 64)
        assert body == expected and saved['complete_hex'] == body.hex() and len(body) == desc['bytes'] == size
        assert desc['offset'] == offset and desc['length'] == len(raw)
        base = desc['base']; assert type(base) is int and 0 < base < base + size < 1 << 64
        assert desc['body_address'] == base + offset
        assert all(desc[key] is protected for key in ('protected', 'readonly_mapping', 'exact_root_end_prot_none'))
        if protected: assert base % 4096 == 0 and size % 4096 == 0 and offset + len(raw) == size
        assert all(base + size <= other or end <= base for other, end in spans)
        spans.append((base, base + size)); addresses.append(base + offset)
    return addresses, spans
def continue_memory(previous, current, update):
    assert previous['allocation_index'] == current['allocation_index']
    assert len(previous['roots']) == len(current['roots'])
    expected = []
    for role, (old, new) in enumerate(zip(previous['roots'], current['roots'], strict=True)):
        assert old['description'] == new['description']
        raw = bytearray.fromhex(old['complete_hex'])
        if role == update['root']:
            at = old['description']['offset'] + update['offset']
            assert old['description']['offset'] <= at < old['description']['offset'] + old['description']['length']
            raw[at] = update['value']
        expected.append(raw.hex())
    assert expected == [root['complete_hex'] for root in current['roots']]
def inspect_part(path, plans, bindings):
    part = document(path); assert part['status'] == 'PASS'
    protected = part['protected']; assert type(protected) is bool
    counts, wrong, retained, generations, raw_cases = Counter(), [], {}, {}, []
    root = Path(part['output'])
    with gzip.open(root / 'observations.jsonl.gz', 'rt') as journal, (root / 'events.jsonl').open() as events:
        for index, spec in enumerate(plans):
            row = json.loads(next(journal)); case = spec['case']; raw = spec['group'] == 'raw-pointer'
            assert row['index'] == index and row['spec'] == spec
            if raw:
                assert case['count'] == 0 or case['left_length'] == 0 or case['right_length'] == 0 or max(case['left_length'], case['right_length']) > MAX_EXTENT
                correct = 0 if max(case['left_length'], case['right_length']) <= MAX_EXTENT and case['count'] == 0 else BAD
                assert correct == case['expected']
            else: correct = comparison(case)
            assert row['correct_return'] == correct
            generation = generations.setdefault('persistent', index) if spec['group'] == 'persistent' else index
            spans = {}
            for side in ('hia', 'original_c'):
                observed = row[side]
                if raw and side == 'original_c':
                    assert observed is None
                    continue
                wanted = correct
                if side == 'hia' and spec['group'] == 'incorrect':
                    wanted = {'ignored-first-byte':0, 'inverted-byte-equality':0,
                              'truncated-count':0, 'right-extent-ignored':(-2) & MASK}[spec['variant']]
                called = side == 'hia' or correct != BAD
                assert observed['called'] is called
                binding = bindings[spec['variant'] if side == 'hia' else 'original_c']
                assert observed['library_before'] == observed['library_after'] == binding
                if raw:
                    assert observed['before'] is None and observed['after'] is None
                    argv = [0, case['left_length'], 0, case['right_length'], case['count']]
                else:
                    addresses, spans[side] = check_memory(observed['before'], case, generation, protected)
                    assert observed['before'] == observed['after']
                    pointers = [addresses[view['root']] + view['offset'] for view in case['views']]
                    argv = [pointers[0], pointers[1], case['count']] if side == 'original_c' else [pointers[0], case['views'][0]['length'], pointers[1], case['views'][1]['length'], case['count']]
                assert observed['argv'] == argv and all(type(word) is int and 0 <= word <= MASK for word in argv)
                signed = wanted - (1 << 64) if side == 'original_c' and wanted >> 63 else wanted
                assert observed['integer_return'] == (signed if called else None) and observed['return_u64'] == (wanted if called else None)
                if called:
                    assert json.loads(next(events)) == dict(index=index, side=side, event='attempt', argv=argv)
                    assert json.loads(next(events)) == dict(index=index, side=side, event='return', integer_return=signed)
                    counts[side + '_calls'] += 1
                    if side == 'original_c': assert -255 <= signed <= 255
                if spec['group'] == 'persistent':
                    if side in retained: continue_memory(retained[side]['after'], observed['before'], case['caller_update'])
                    retained[side] = observed
            if not raw:
                assert all(end <= other or other_end <= start for start, end in spans['hia'] for other, other_end in spans['original_c'])
                counts['readonly_alias_calls'] += len(case['roots_hex']) == 1
                counts['original_c_readonly_alias_calls'] += len(case['roots_hex']) == 1 and row['original_c']['called']
                counts['C_transport_records'] += 1
                counts['C_refusal_records'] += not row['original_c']['called']
                if case['id'].startswith('byte-pair/'):
                    _, first, second = case['id'].split('/')
                    first, second = int(first), int(second)
                    assert 0 <= first < 256 and 0 <= second < 256 and case['count'] == 1
                    assert case['roots_hex'] == [bytes([first]).hex(), bytes([second]).hex()]
                    assert correct == (first - second) & MASK and row['original_c']['called'] is True
                    counts['byte_pair_calls'] += 1
            counts['group/' + spec['group']] += 1
            if spec['group'] == 'incorrect':
                assert row['hia']['return_u64'] != correct
                wrong.append(dict(variant=spec['variant'], case=case['id'], actual=row['hia']['return_u64'], correct=correct, C_called=row['original_c']['called']))
            if raw: raw_cases.append(dict(case=case['id'], lengths=[case['left_length'], case['right_length']], count=case['count'], actual=row['hia']['return_u64']))
        assert journal.read() == '' and events.read() == ''
    assert part['hia_calls'] == counts['hia_calls'] and part['original_c_calls'] == counts['original_c_calls']
    assert part['readonly_alias_calls'] == counts['readonly_alias_calls']
    assert part['raw_pointer_calls'] == counts['group/raw-pointer'] and part['persistent_calls'] == counts['group/persistent']
    assert part['incorrect_calls'] == counts['group/incorrect']
    assert not denied
    return dict(report=identity(path), counts=dict(counts), incorrect_variants=wrong, raw_pointer_cases=raw_cases)


def main():
    root = Path('/tmp/heptakernel-0095-review')
    build_path = Path('/tmp/heptakernel-0095-bcmp-build-r1/report.json')
    native_path = Path('/tmp/heptakernel-0095-bcmp-native-r1/report.json')
    replay_path = Path('/tmp/heptakernel-0095-bcmp-replay-r1/report.json')
    destination = root / 'validation/native-linux-bcmp-v1-20261230'
    sys.path.insert(0, str(root / 'tests'))
    import linux_bcmp_v1_cases as catalog
    def plans(protected):
        if protected:
            for case in catalog.protected_cases(): yield dict(group='protected', variant='correct', case=case)
            for case in catalog.raw_pointer_cases(): yield dict(group='raw-pointer', variant='correct', case=case)
        else:
            for case in catalog.cases(): yield dict(group='ordinary', variant='correct', case=case)
            for case in catalog.persistent_cases(): yield dict(group='persistent', variant='correct', case=case)
            for name, source, case in catalog.variants((root / 'src/linux_bcmp_v1.hepta').read_text()):
                yield dict(group='incorrect', variant=name, case=case)
    build, native, replay = map(document, (build_path, native_path, replay_path))
    assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
    assert native['build_report'] == identity(build_path) and replay['original_report'] == identity(native_path)
    assert build['hia_compiler_processes'] == 15 and build['native_prelink_calls'] == len(build['builds']) == 5
    check_sources(build, root); check_artifacts(build); check_artifacts(native)
    details, bindings = {}, {}
    for name, row in build['builds'].items():
        item = document(bound(row)); details[name] = item
        assert item['status'] == 'COMPILED' and item['subject_compiler_invocations'] == 2 and item['gate_compiler_invocations'] == 1
        assert item['subject_calls'] == item['subject_library_loads'] == item['guest_executions'] == 0
        for key in ('source', 'object', 'library', 'core', 'compiler', 'helper', 'decoder'): bound(item[key])
        bindings[name] = executable(item['library']['path'])
    assert len({row['file_sha256'] for row in bindings.values()}) == 5
    correct_source = (root / 'src/linux_bcmp_v1.hepta').read_bytes()
    assert bound(details['correct']['source']).read_bytes() == correct_source
    for name, text, _ in catalog.variants(correct_source.decode()):
        assert bound(details[name]['source']).read_bytes() == text.encode()
    stacks = {name:max(row['required_stack_bytes'] for row in item['stack'].values()) for name, item in details.items()}
    assert max(stacks.values()) <= 65536
    reference = document(bound(native['reference_report'])); check_sources(reference, root, 'inputs'); check_artifacts(reference)
    assert reference['status'] == 'BUILT' and reference['original_c_compilations'] == reference['original_c_compiler_attempts'] == 2
    assert reference['compiler_driver_processes_started'] == len(reference['commands']) == 7
    assert len(reference['source_inputs']) == 46 and reference['source_preflight']['file_count'] == 23
    assert reference['configuration'] == dict(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS='undefined', size_t_bits=64,
                                              result_bits=32, result_signed=True, original_function_bytes=659)
    original = (root / 'tests/linux_reference/bitmap_replace_locked/lib/string.c').read_bytes()
    unit = bound(reference['source']).read_bytes(); assert len(original) == 18566 and len(reference['regions']) == 2
    for row in reference['regions']:
        raw = original[row['original_offset']:row['original_offset'] + row['bytes']]
        assert sha(raw) == row['sha256'] and raw == unit[row['translation_unit_offset']:row['translation_unit_offset'] + row['bytes']]
    assert sum(row['bytes'] for row in reference['regions']) == 659
    assert [row['count'] for row in reference['dependencies']] == [1, 1]
    for row in reference['dependencies']:
        bound(row['file']); assert row['exact_set'] is True and set(row['inputs']) == {'bcmp-reference.c'}
        assert row['inputs']['bcmp-reference.c'] == reference['source']
    for row in reference['commands']:
        assert row['exit'] == 0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes() == b''; bound(row['stdout'])
        assert row['environment'] == reference['environment']
        if row['compilation']:
            assert '-UCONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS' in row['argv'] and '-nostdinc' in row['argv'] and '-fno-builtin' in row['argv']
    assert sum(row['compilation'] for row in reference['commands']) == 2
    first, second = (bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes() == second.read_bytes()
    check_C_ELF(first); check_C_ELF(second); bindings['original_c'] = executable(bound(reference['library']))
    counts, parts, wrong, raw_cases = Counter(), [], [], []
    for index, kind in enumerate(('ordinary', 'protected')):
        path = bound(native[kind + '_report']); part = document(path)
        assert part['source_inputs'] == build['source_inputs'] and part['build_report'] == native['build_report']
        assert part['reference_report'] == native['reference_report'] and part['protected'] is (kind == 'protected')
        check_sources(part, root); check_artifacts(part)
        for name, library in part['libraries'].items():
            assert library['binding'] == bindings[name]
            assert library['sealed_path'].startswith('/proc/self/fd/') and library['sealed_path'].rsplit('/', 1)[1].isdigit()
            assert 0 < library['text_base'] < 1 << 64
            assert library['file'] == reference['library'] if name == 'original_c' else library['file'] == details[name]['library']
        result = inspect_part(path, plans(kind == 'protected'), bindings); parts.append(result)
        counts.update(result['counts']); wrong.extend(result['incorrect_variants']); raw_cases.extend(result['raw_pointer_cases'])
        for side in ('hia', 'original_c'): assert part[side + '_attempts'] == part[side + '_returns'] == result['counts'][side + '_calls']
        saved = replay['parts'][index]; assert saved['status'] == 'PASS'
        assert saved['counts']['hia_calls'] == result['counts']['hia_calls'] and saved['counts']['original_c_calls'] == result['counts']['original_c_calls']
        assert len(saved['saved_observation_controls']) == (13 if index == 0 else 2)
        assert saved['persistent_sequences'] == (1 if index == 0 else 0)
    assert counts['hia_calls'] == 66881 and counts['original_c_calls'] == 66264
    assert counts['readonly_alias_calls'] == 467 and counts['group/persistent'] == 10
    assert counts['original_c_readonly_alias_calls'] == 334 and counts['byte_pair_calls'] == 65536
    assert counts['group/raw-pointer'] == 24 and counts['group/protected'] == 87 and counts['C_refusal_records'] == 593
    assert len(wrong) == 4 and len(raw_cases) == 24
    for side in ('hia', 'original_c'): assert native[side + '_calls'] == native[side + '_attempts'] == native[side + '_returns'] == counts[side + '_calls']
    assert native['protected_hia_calls'] == 111 and native['subject_library_loads'] == 6 and native['original_c_library_loads'] == 2
    process = document(bound(native['protected_process']))
    assert process['exit'] == 0 and process['error'] is None and process['process_group_stopped'] is True
    assert process['timeout_seconds'] == 300 and process['report_path'] == native['protected_report']['path']
    assert bound(process['stderr']).read_bytes() == b'' and document(bound(process['stdout']))['status'] == 'PASS'
    for key in ('new_subject_calls', 'new_original_c_calls', 'new_compilers', 'new_library_loads', 'new_guests'): assert replay[key] == 0
    assert replay['replayed_hia_calls'] == 66881 and replay['replayed_original_c_calls'] == 66264
    audit = replay['execution_audit']; assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts'] == 15 and audit['rejected_attempts'] == 0 and audit['rejected_events'] == []
    assert all(audit[key] == 0 for key in ('new_ctypes_library_loads', 'new_subject_compiler_processes', 'new_subject_entry_calls'))
    bound(audit['decoder']); bound(audit['decoder_source'])
    assert audit['event_log'] == replay['execution_audit_journal']
    assert [json.loads(line) for line in bound(audit['event_log']).read_text().splitlines()] == audit['static_decoder_events']
    decodes = Counter()
    for row in audit['static_decoder_events']:
        assert row['allowed'] is True and row['event'] == 'subprocess.Popen' and row['executable'] == audit['decoder']
        assert row['cwd'] is None and row['environment'] is None and len(row['matching_subjects']) == 1
        name = row['matching_subjects'][0]; base, code = text_section(details[name]['library']['path'])
        assert row['text_base'] == base and row['text_bytes'] == len(code) and row['text_sha256'] == sha(code)
        assert row['argv'][:-1] == [audit['decoder']['path'], '-D', '-z', '-w', '-b', 'binary', '-m', 'i386:x86-64', '-M', 'intel', '--insn-width=16', '--adjust-vma=' + str(base)]
        assert Path(row['argv'][-1]).name == 'text.bin' and Path(row['argv'][-1]).parent.name.startswith('hepta-boot-stack-')
        decodes[name] += 1
    assert decodes == Counter({name:3 for name in details})
    manifest = document(destination / 'manifest.json'); archive = destination / 'raw-evidence.tar.xz'
    assert manifest['status'] == 'ARCHIVE_READBACK_PASS' and manifest['bound_source_inputs'] == len(build['source_inputs'])
    assert archive.stat().st_size == manifest['archive']['bytes'] and identity(archive)['sha256'] == manifest['archive']['sha256']
    names, logical_bytes, comparisons = set(), 0, 0
    roots = {key.replace('_', '-'):Path(value) for key, value in manifest['original_roots'].items()}
    roots.update({'bound-source':root, 'delivery-source':root})
    with tarfile.open(archive, 'r:xz') as retained:
        for member in retained:
            assert member.isfile() and member.name not in names and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
            names.add(member.name); raw = retained.extractfile(member).read()
            assert dict(bytes=len(raw), mode=member.mode, sha256=sha(raw)) == manifest['files'][member.name]
            logical_bytes += len(raw)
            prefix, relative = member.name.split('/', 1)
            if prefix in roots:
                original = roots[prefix] / relative
                assert original.read_bytes() == raw and original.stat().st_mode & 0o777 == member.mode
                comparisons += 1
    assert names == set(manifest['files']) and len(names) == manifest['members'] and logical_bytes == manifest['logical_bytes']
    assert not denied
    receipt = dict(schema='heptakernel.bcmp-native-independent-readback.v1', status='PASS', reader=identity(__file__),
        build_report=identity(build_path), native_report=identity(native_path), replay_report=identity(replay_path),
        source_inputs=len(build['source_inputs']), reference_source_inputs=46, exact_original_C_function_bytes=659,
        original_C_compilations=2, actual_C_dependency_counts=[1, 1], counts=dict(counts), parts=parts,
        actual_compiled_incorrect_variants=wrong, raw_pointer_cases=raw_cases, stack_required_bytes=stacks,
        replay_static_decoders=dict(decodes), replay_rejected_attempts=0,
        saved_observation_controls=[row['saved_observation_controls'] for row in replay['parts']],
        archive=dict(identity(archive), members=len(names), logical_bytes=logical_bytes,
                     exact_mode_and_byte_readback=True, comparisons_to_original_files=comparisons),
        independent_reader_execution_audit=dict(rejected_attempts=denied, new_subprocesses=0, new_compilers=0,
             new_static_decoders=0, new_library_loads=0, new_HIA_or_original_C_calls=0, new_guests=0),
        raw_C_pointer_calls=0, native_access_order_observed=False, default_runtime_adopted=False,
        full_linux_acceptance='HOLD', fresh_location_restoration_tested=False)
    output = destination / 'independent-readback.json'
    output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status='PASS', counts=dict(counts), archive_members=len(names), receipt=str(output)), sort_keys=True))


if __name__ == '__main__': main()
