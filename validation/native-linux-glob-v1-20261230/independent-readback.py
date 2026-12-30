#!/usr/bin/env python3
"""Read completed glob evidence; no compiler, decoder, library, or target calls."""
import hashlib, json, lzma, struct, sys, tarfile
from collections import Counter
from pathlib import Path

ROOT = Path('/tmp/heptakernel-0095-review')
BUILD = Path('/tmp/heptakernel-0095-glob-build-r1/report.json')
NATIVE = Path('/tmp/heptakernel-0095-glob-native-r1/report.json')
REPLAY = Path('/tmp/heptakernel-0095-glob-replay-r1/report.json')
DEST = ROOT / 'validation/native-linux-glob-v1-20261230'
denied = []
def no_execution(event, arguments):
    if event == 'subprocess.Popen' or event.startswith('ctypes.') or event in {
        'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.fork', 'os.forkpty', 'mmap.__new__'}:
        denied.append(event)
        raise RuntimeError('Independent readback forbids execution: ' + event)
sys.addaudithook(no_execution)
sys.path.insert(0, str(ROOT / 'tests'))
import linux_glob_v1_native_cases as cases

def sha(raw): return hashlib.sha256(raw).hexdigest()
def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))
def document(path): return json.loads(Path(path).read_bytes())
def bound(row):
    assert identity(row['path']) == {key: row[key] for key in ('path', 'bytes', 'sha256')}
    if 'mode' in row: assert Path(row['path']).stat().st_mode & 0o777 == row['mode']
    return Path(row['path'])
def elf_sections(path):
    raw = Path(path).read_bytes(); head = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    assert head[0][:7] == b'\x7fELF\x02\x01\x01' and head[1:4] == (3, 62, 1) and head[11] == 64
    assert 0 < head[13] < head[12] and head[6] + 64 * head[12] <= len(raw)
    headers = [struct.unpack_from('<IIQQQQIIQQ', raw, head[6] + 64 * i) for i in range(head[12])]
    names = headers[head[13]]; table = raw[names[4]:names[4] + names[5]]
    sections = {table[row[0]:].split(b'\0', 1)[0].decode(): row for row in headers}
    assert len(sections) == len(headers)
    return raw, sections
def text_section(path):
    raw, sections = elf_sections(path); row = sections['.text']
    return row[3], raw[row[4]:row[4] + row[5]]
def executable(path):
    raw = Path(path).read_bytes(); _, code = text_section(path)
    return dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(code), text_sha256=sha(code), seals=15)
def c_export_check(path):
    raw, sections = elf_sections(path)
    def content(name):
        row = sections[name]; return raw[row[4]:row[4] + row[5]]
    symbols, strings = content('.dynsym'), content('.dynstr')
    assert len(symbols) % 24 == 0 and sections['.dynsym'][9] == 24
    exports = set()
    for at in range(0, len(symbols), 24):
        name, info, other, section, value, length = struct.unpack_from('<IBBHQQ', symbols, at)
        name = strings[name:].split(b'\0', 1)[0].decode()
        if name:
            assert section != 0
            if info >> 4 in (1, 2) and info & 15 == 2 and other & 3 == 0:
                exports.add(name)
    assert exports == {'reference_linux_glob_match_v1', 'reference_linux_glob_observations_v1'}
    dynamic = content('.dynamic'); assert len(dynamic) % 16 == 0
    assert all(struct.unpack_from('<qQ', dynamic, at)[0] != 1 for at in range(0, len(dynamic), 16))
    return sorted(exports)
def artifacts(report):
    for row in report.get('output_files', {}).values(): bound(row)
def sources(report, subdirectory='source-inputs'):
    for name, row in report['source_inputs'].items():
        path = bound(row); assert path == ROOT / name
        assert (Path(report['output']) / subdirectory / name).read_bytes() == path.read_bytes()
def memory(observed, case, generation, value, side, protected):
    geometry = observed['geometry']; allocations, views = geometry['allocations'], geometry['views']
    assert len(allocations) == len(views) == len(observed['before']) == len(observed['after']) == 2
    assert observed['before'] == observed['after'] and observed['return'] == value
    spans, words = [], []
    for index, role in enumerate(('pattern', 'string')):
        allocation, view = allocations[index], views[index]
        raw = bytes.fromhex(observed['before'][index]); start, size = allocation['offset'], allocation['length']
        base, total = allocation['base'], allocation['bytes']
        assert 0 < base < base + total < 1 << 64 and 64 <= start <= start + size <= total == len(raw)
        assert allocation['body_address'] == base + start
        assert raw[start:start + size].hex() == case['roots'][role]
        assert raw[:start] == bytes([0x91 + index]) * start
        assert all(allocation[key] is protected for key in ('protected', 'readonly_mapping', 'exact_root_end_prot_none'))
        if protected:
            assert start + size == total and total % 4096 == 0
        else:
            assert start == 64 + (generation * 3 + index * 5) % 16
            assert total == start + size + 64 and raw[start + size:] == bytes([0xB1 + index]) * 64
        assert view == dict(role=role, allocation=index, offset=case['offsets'][role],
                            length=case['lengths'][role], address=base + start + case['offsets'][role])
        assert 0 <= view['offset'] <= size and all(type(v) is int for v in (view['offset'], view['length'], view['address']))
        words.extend((view['address'], view['length']))
        assert all(base + total <= other or end <= base for other, end in spans)
        spans.append((base, base + total))
    assert observed['arguments'] == ([] if side == 'counter' else words)
    assert all(type(word) is int and 0 <= word < 1 << 64 for word in observed['arguments'])
    return spans
def pair(events, row, side):
    obs = row[side]
    entry = {'hia': cases.EXPORT, 'reference': 'reference_linux_glob_match_v1',
             'counter': 'reference_linux_glob_observations_v1'}[side]
    prefix = dict(index=row['index'], side=side, entry=entry, arguments=obs['arguments'],
                  executable=obs['executable_before'], before_sha256=[sha(bytes.fromhex(x)) for x in obs['before']])
    assert json.loads(next(events)) == dict(prefix, phase='attempt')
    assert json.loads(next(events)) == dict(prefix, phase='return', return_code=obs['return'],
                                           after_sha256=[sha(bytes.fromhex(x)) for x in obs['after']])
def continued(previous, current, updates):
    old_geometry, geometry = previous['geometry'], current['geometry']
    assert old_geometry['allocations'] == geometry['allocations']
    for old, new in zip(old_geometry['views'], geometry['views'], strict=True):
        assert {key: value for key, value in old.items() if key != 'length'} == {
            key: value for key, value in new.items() if key != 'length'}
    after = [bytearray.fromhex(x) for x in previous['after']]
    for role, value in updates.items():
        index = ('pattern', 'string').index(role); allocation = geometry['allocations'][index]
        raw = bytes.fromhex(value); assert len(raw) == allocation['length']
        at = allocation['offset']; after[index][at:at + len(raw)] = raw
    assert [raw.hex() for raw in after] == current['before']

build, native, replay = map(document, (BUILD, NATIVE, REPLAY))
assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
assert build['hia_compiler_processes'] == 12 and build['native_gate_calls'] == len(build['builds']) == 4
assert native['build_report'] == identity(BUILD) and replay['original_report'] == identity(NATIVE)
sources(build); artifacts(build); artifacts(native)
assert len(build['source_inputs']) == 111
details = {name: document(bound(row)) for name, row in build['builds'].items()}
bindings = {}
for name, item in details.items():
    assert item['status'] == 'COMPILED' and item['subject_compiler_invocations'] == 2 and item['gate_compiler_invocations'] == 1
    assert item['subject_calls'] == item['subject_library_loads'] == item['guest_executions'] == 0
    for key in ('source', 'object', 'library', 'core', 'compiler', 'helper', 'decoder'): bound(item[key])
    bindings[name] = executable(item['library']['path'])
assert len({row['file_sha256'] for row in bindings.values()}) == 4
assert bound(details['correct']['source']).read_bytes() == (ROOT / 'src/linux_glob_v1.hepta').read_bytes()
stack = {name: max(row['required_stack_bytes'] for row in item['stack'].values()) for name, item in details.items()}
assert max(stack.values()) == 25168 and max(stack.values()) <= 65536
reference = document(bound(native['reference_report'])); sources(reference, 'inputs'); artifacts(reference)
assert reference['status'] == 'BUILT' and reference['original_c_compilations'] == reference['original_c_compiler_attempts'] == 2
assert reference['compiler_driver_processes_started'] == len(reference['commands']) == 7
assert reference['source_preflight']['input_count'] == 53 and len(reference['source_inputs']) == 75
assert [row['count'] for row in reference['dependencies']] == [29, 29]
lock = document(ROOT / 'compatibility/native-linux-glob-v1-host-reference-lock.json')
for dep in reference['dependencies']:
    bound(dep['file']); assert dep['exact_set'] is True
    assert set(dep['inputs']) == set(lock['required_actual_C_dependency_files'])
for name, row in reference['staged_inputs'].items():
    assert bound(row['file']).read_bytes() == (ROOT / row['source']).read_bytes()
    assert Path(row['file']['path']).stat().st_mode & 0o777 == row['mode']
for command in reference['commands']:
    assert command['exit'] == 0 and command['error'] is None and command['process_group_stopped'] is True
    assert bound(command['stderr']).read_bytes() == b''; bound(command['stdout'])
    assert command['environment'] == reference['environment']
    if command['compilation']: assert command['argv'][1:1 + len(lock['required_compiler_flags'])] == lock['required_compiler_flags']
assert sum(row['compilation'] for row in reference['commands']) == 2
assert Path(reference['libraries'][0]['file']['path']).read_bytes() == Path(reference['libraries'][1]['file']['path']).read_bytes()
for row in reference['libraries']: c_export_check(bound(row['file']))
reference_binding = executable(bound(reference['library']))
counts, parts, mutants, transitions, retained_groups = Counter(), [], [], [], set()
for part_index, kind in enumerate(('ordinary', 'protected')):
    part = document(bound(native[kind + '_report'])); protected = kind == 'protected'
    assert part['status'] == 'PASS' and part['protected'] is protected and part['source_inputs'] == build['source_inputs']
    assert part['build_report'] == native['build_report'] and part['reference_report'] == native['reference_report']
    sources(part); artifacts(part)
    assert part['native_access_order_observed'] is False and part['readonly_aliasing_qualified'] is False
    assert part['full_backing_allocations_retained'] is True and part['complete_loaded_text_checked'] is True
    assert part['reference_library']['binding'] == reference_binding
    assert part['subject_library_loads'] == (1 if protected else 4) and part['reference_library_loads'] == 1
    plans = cases.protected_plan() if protected else cases.ordinary_plan()
    observed, retained = Counter(), {}
    with lzma.open(Path(part['output']) / 'observations.jsonl.xz', 'rt') as journal, (Path(part['output']) / 'events.jsonl').open() as events:
        for index, plan in enumerate(plans):
            row = json.loads(next(journal)); case = row['case']; group = row['reuse']
            assert row['index'] == index and all(row[key] == value for key, value in plan.items())
            assert row['library'] == row['variant'] and row['library'] in part['libraries']
            expected = cases.expected(case); generation = retained[group]['memory_index'] if group in retained else index
            assert row['memory_index'] == generation
            spans = {}
            for side in ('hia', 'reference', 'counter'):
                wanted = expected['original_entries'] if side == 'counter' else expected['return_code']
                if side == 'hia' and row['variant'] != 'correct': wanted = row['wrong_return']
                binding = bindings[row['library']] if side == 'hia' else reference_binding
                assert row[side]['executable_before'] == row[side]['executable_after'] == binding
                spans[side] = memory(row[side], case, generation, wanted, side, protected)
                pair(events, row, side); observed[side + '_calls'] += 1
            assert all(end <= other or other_end <= start for start, end in spans['hia'] for other, other_end in spans['reference'])
            assert row['counter']['geometry'] == row['reference']['geometry'] and row['counter']['before'] == row['reference']['after']
            observed['original_glob_entries'] += row['counter']['return']
            observed['refusals'] += row['counter']['return'] == 0
            observed['matches'] += row['counter']['return'] == row['reference']['return'] == 1
            observed['no_matches'] += row['counter']['return'] == 1 and row['reference']['return'] == 0
            observed['group/' + row['group']] += 1
            if group is not None:
                retained_groups.add(group); observed['persistent_calls'] += 1
                if group in retained:
                    for side in ('hia', 'reference', 'counter'): continued(retained[group][side], row[side], row['caller_updates'])
                else: assert not row['caller_updates']
                retained[group] = row
                transitions.append(dict(sequence=group, case=case['id'], wrapper_return=row['reference']['return'], original_entries=row['counter']['return']))
            if row['variant'] != 'correct':
                assert row['hia']['return'] != row['reference']['return']
                mutants.append(dict(variant=row['variant'], case=case['id'], hia_return=row['hia']['return'],
                                    original_return=row['reference']['return'], original_entries=row['counter']['return']))
            if row['group'] == 'unsigned-range':
                assert case['literal_return'] == row['hia']['return'] == row['reference']['return']
        assert journal.read() == '' and events.read() == ''
    for side in ('hia', 'reference', 'counter'): assert observed[side + '_calls'] == part['calls'] == part[side + '_attempts'] == part[side + '_returns']
    assert observed['original_glob_entries'] == part['original_glob_entries']
    saved = replay['parts'][part_index]
    assert saved['status'] == 'PASS' and saved['counts']['calls'] == observed['hia_calls']
    assert saved['counts']['original_glob_entries'] == observed['original_glob_entries']
    assert saved['counts']['reference_refusals'] == observed['refusals'] and saved['persistent_sequences'] == len(retained)
    counts.update(observed); parts.append(dict(kind=kind, counts=dict(observed), library_loads=part['subject_library_loads']))
assert counts['hia_calls'] == counts['reference_calls'] == counts['counter_calls'] == 2280
assert counts['original_glob_entries'] == 2135 and counts['refusals'] == 145
assert counts['persistent_calls'] == 16 and len(retained_groups) == 2 and counts['group/unsigned-range'] == 1024
assert len(mutants) == 3 and {row['variant'] for row in mutants} == set(bindings) - {'correct'}
assert len(replay['parts'][0]['saved_observation_controls']) == 10
for key in ('native_calls', 'native_attempts', 'native_returns', 'reference_wrapper_calls', 'reference_getter_calls'): assert native[key] == 2280
assert native['original_glob_entries'] == 2135 and native['protected_native_calls'] == 61
assert native['subject_library_loads'] == 5 and native['reference_library_loads'] == 2
process = document(bound(native['protected_process']))
assert process['exit'] == 0 and process['error'] is None and process['process_group_stopped'] is True
assert bound(process['stderr']).read_bytes() == b'' and document(bound(process['stdout']))['status'] == 'PASS'
assert process['report_path'] == native['protected_report']['path'] and process['timeout_seconds'] == 300
audit = replay['execution_audit']; assert audit['scope_completed'] is True and audit['active'] is False
assert audit['static_decoder_subprocess_attempts'] == 12 and audit['rejected_attempts'] == 0 and audit['rejected_events'] == []
assert all(audit[key] == 0 for key in ('new_ctypes_library_loads', 'new_subject_compiler_processes', 'new_subject_entry_calls'))
bound(audit['decoder']); bound(audit['decoder_source'])
assert audit['event_log'] == replay['execution_audit_journal']
assert [json.loads(line) for line in bound(audit['event_log']).read_text().splitlines()] == audit['static_decoder_events']
decoded = Counter()
for row in audit['static_decoder_events']:
    assert row['allowed'] is True and row['event'] == 'subprocess.Popen' and row['executable'] == audit['decoder']
    assert row['cwd'] is None and row['environment'] is None and len(row['matching_subjects']) == 1
    name = row['matching_subjects'][0]; base, code = text_section(details[name]['library']['path'])
    assert row['text_base'] == base and row['text_bytes'] == len(code) and row['text_sha256'] == sha(code)
    assert row['argv'][:-1] == [audit['decoder']['path'], '-D', '-z', '-w', '-b', 'binary', '-m', 'i386:x86-64', '-M', 'intel', '--insn-width=16', '--adjust-vma=' + str(base)]
    assert Path(row['argv'][-1]).name == 'text.bin' and Path(row['argv'][-1]).parent.name.startswith('hepta-boot-stack-')
    decoded[name] += 1
assert decoded == Counter({name: 3 for name in details})
for key in ('new_native_calls', 'new_reference_wrapper_calls', 'new_reference_getter_calls', 'new_original_glob_entries', 'new_compilers', 'new_library_loads', 'new_guests'): assert replay[key] == 0
assert replay['replayed_native_calls'] == replay['replayed_reference_wrapper_calls'] == replay['replayed_reference_getter_calls'] == 2280
assert replay['replayed_original_glob_entries'] == 2135
manifest = document(DEST / 'manifest.json'); archive = DEST / 'raw-evidence.tar.xz'
assert manifest['status'] == 'ARCHIVE_READBACK_PASS' and manifest['members'] == 845 and manifest['bound_source_inputs'] == 111
assert manifest['preliminary_reference_is_campaign_proof'] is False and manifest['qualified_campaign_c_compilations'] == 2
assert identity(archive)['sha256'] == manifest['archive']['sha256'] == '7febb78e18a584c6c3c18225b6712eaf963d9e54e105bdedaf958134c1dc84d3'
assert archive.stat().st_size == manifest['archive']['bytes'] == 4170824
archive_names, original_comparisons, logical_bytes = set(), 0, 0
roots = {key.replace('_', '-'): Path(value) for key, value in manifest['original_roots'].items()}
roots.update({'bound-source': ROOT, 'delivery-source': ROOT})
with tarfile.open(archive, 'r:xz') as saved:
    for member in saved:
        assert member.isfile() and member.name not in archive_names and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
        archive_names.add(member.name); raw = saved.extractfile(member).read(); expected = manifest['files'][member.name]
        assert dict(bytes=len(raw), mode=member.mode, sha256=sha(raw)) == expected
        logical_bytes += len(raw)
        prefix, relative = member.name.split('/', 1)
        if prefix in roots:
            original = roots[prefix] / relative
            assert original.read_bytes() == raw and original.stat().st_mode & 0o777 == member.mode
            original_comparisons += 1
assert archive_names == set(manifest['files']) and len(archive_names) == 845 and logical_bytes == manifest['logical_bytes'] == 31665100
for name, row in build['source_inputs'].items():
    archived = manifest['files']['bound-source/' + name]
    assert archived['bytes'] == row['bytes'] and archived['sha256'] == row['sha256']
assert not denied
receipt = dict(schema='heptakernel.glob-native-independent-readback.v1', status='PASS',
    reader=identity(__file__), build_report=identity(BUILD), native_report=identity(NATIVE), replay_report=identity(REPLAY),
    counts=dict(counts), parts=parts, actual_compiled_incorrect_variants=mutants, retained_transitions=transitions,
    retained_sequences=sorted(retained_groups), protected_child_exit=process['exit'], stack_required_bytes=stack,
    source_inputs=111, original_C_reference_inputs=75, original_C_complete_checker_inputs=53,
    original_C_dependency_counts=[29, 29], original_C_compilations=2, preliminary_C_build_is_campaign_proof=False,
    replay_static_decoders=dict(decoded), replay_rejected_attempts=0, saved_observation_controls=replay['parts'][0]['saved_observation_controls'],
    archive=dict(identity(archive), members=len(archive_names), logical_bytes=logical_bytes,
                 exact_mode_and_byte_readback=True, comparisons_to_original_files=original_comparisons),
    independent_reader_execution_audit=dict(rejected_attempts=denied, new_subprocesses=0, new_compilers=0,
        new_static_decoders=0, new_library_loads=0, new_HIA_or_original_C_calls=0, new_guests=0),
    native_access_order_observed=False, readonly_aliasing_qualified=False, default_runtime_adopted=False,
    full_linux_acceptance='HOLD', fresh_location_restoration_tested=False)
(DEST / 'independent-readback.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
print(json.dumps(dict(status='PASS', counts=dict(counts), archive_members=len(archive_names),
                     receipt=str(DEST / 'independent-readback.json')), sort_keys=True))
