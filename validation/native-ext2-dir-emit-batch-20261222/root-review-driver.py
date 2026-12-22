#!/usr/bin/env python3
"""Read all retained bytes and recompute coordinator observations without executing HIA."""
import collections
import functools
import hashlib
import json
import lzma
import pathlib
import struct
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT / 'HeptaKernel'
V = REPO / 'validation/native-ext2-dir-emit-batch-20261222'
ARCHIVE = V / 'raw-evidence.tar.xz'
def sha(data):
    return hashlib.sha256(data).hexdigest()
def identity(data):
    return {'bytes': len(data), 'sha256': sha(data)}
raw = ARCHIVE.read_bytes()
assert len(raw) == 2828296 and sha(raw) == 'fb0986596e865936b7b76879c1275947c7804d251490a4cf3efe1ae1ddd64159'
payload, modes = {}, {}
with tarfile.open(ARCHIVE, 'r:xz') as archive:
    members = archive.getmembers()
    assert len(members) == len({m.name for m in members}) == 1802
    for member in members:
        path = pathlib.PurePosixPath(member.name)
        assert member.isfile() and not path.is_absolute() and '..' not in path.parts
        payload[member.name] = archive.extractfile(member).read()
        modes[member.name] = member.mode
manifest_bytes = (V / 'manifest.json').read_bytes()
assert payload['manifest.json'] == manifest_bytes
manifest = json.loads(manifest_bytes)
assert manifest['payload_files'] == len(manifest['files']) == 1801
expected_names = {'manifest.json'}
for entry in manifest['files']:
    name = 'payload/' + entry['path']
    expected_names.add(name)
    assert identity(payload[name]) == {k: entry[k] for k in ('bytes', 'sha256')}, name
    assert modes[name] == entry['mode'], name
assert set(payload) == expected_names
assert sum(len(payload[n]) for n in payload if n != 'manifest.json') == manifest['payload_bytes'] == 34415132

def locate(path):
    for label, root in manifest['canonical_roots'].items():
        if path.startswith(root + '/'):
            return 'payload/' + label + path[len(root):]
    raise AssertionError(('unmapped original path', path))
def read_identity(row):
    data = payload[locate(row['path'])]
    assert identity(data) == {k: row[k] for k in ('bytes', 'sha256')}, row['path']
    return data
def record(name):
    return json.loads(payload[name])

native = record('payload/attempt-r2/campaign-r1/native/report.json')
saved = record('payload/attempt-r2/campaign-r1/saved/report.json')
failed = record('payload/attempt-r1/campaign-r1/native/report.json')
built = record('payload/attempt-r2/campaign-r1/native/build/build-report.json')
assert native['status'] == saved['status'] == 'PASS' and failed['status'] == 'FAIL'
for label, rec in [('native_report', native), ('saved_report', saved), ('failed_attempt_report', failed)]:
    assert json.loads(read_identity(manifest[label])) == rec
for rec in (native, saved, failed):
    prefix = locate(rec['output']) + '/'
    actual = []
    for name in sorted(payload):
        if name.startswith(prefix) and name != prefix + 'report.json' and not name.endswith('.new'):
            actual.append(dict(path=name[len(prefix):], **identity(payload[name]), mode=modes[name]))
    assert actual == rec['artifacts']
    assert rec['actual_guest_executions'] == 0 and not rec['default_runtime_integrated']
    assert rec['new_toolchain_bootstraps'] == rec['new_e2fsprogs_commands'] == rec['new_linux_ext2_mount_or_syscall_calls'] == 0
assert len(built['sources']) == 71
for path, entry in built['sources'].items():
    data = read_identity(entry)
    relative = path.split('/HeptaKernel/', 1)[1]
    assert (REPO / relative).read_bytes() == data, relative
    assert payload['payload/attempt-r2/campaign-r1/native/build/inputs/' + relative] == data

def compilation_count(rec):
    total = 0
    for group, entries in rec['compilation_execution_records'].items():
        assert rec['actual_' + group + '_compilations'] == len(entries)
        for entry in entries:
            command = json.loads(read_identity(entry['command']))
            status = json.loads(read_identity(entry['status']))
            assert entry['process_started'] is True and entry['exit_code'] == 0
            assert status['process_started'] is True and status['exit_code'] == 0
            assert status['status'] == 'PASS' and status['output_capture_complete'] and not status['timed_out']
            assert len(command['argv']) == 1 and command['environment'] == {'PATH': ''}
            total += 1
    return total
assert [compilation_count(r) for r in (failed, native, saved)] == [9, 15, 0]
assert failed['coordinator_calls_completed'] == failed['control_calls_completed'] == 0
assert failed['actual_native_gate_calls'] == 1
assert 'payload/attempt-r1/campaign-r1/native/build/admission/gate-status.json' not in payload

sys.path[:0] = [str(REPO / 'tests'), str(REPO / 'tools')]
import hia_link_scalar_support as elf_support
import ext2_dir_emit_batch_reference as model

def check_compiled(compiled, expected_source):
    assert read_identity(compiled['source']) == expected_source
    obj = read_identity(compiled['object'])
    read_identity(compiled['compiler'])
    assert compiled['identical_real_compilations'] == 2
    assert len(compiled['outputs']) == len(compiled['commands']) == len(compiled['statuses']) == 2
    for output, command, status in zip(compiled['outputs'], compiled['commands'], compiled['statuses']):
        assert read_identity(output) == obj
        cmd, result = json.loads(read_identity(command)), json.loads(read_identity(status))
        assert cmd['argv'] == [compiled['compiler']['path']] and cmd['environment'] == {'PATH': ''}
        assert cmd['stdin_bytes'] == len(expected_source) and cmd['stdin_sha256'] == sha(expected_source)
        assert result['status'] == 'PASS' and result['exit_code'] == 0 and result['process_started']
        assert result['output_capture_complete'] and not result['timed_out']
    parsed = elf_support.elf(obj)
    assert identity(parsed['sections']['.text']['data']) == dict(bytes=compiled['text_bytes'], sha256=compiled['text_sha256'])
    return obj

for name, filename in [('coordinator', 'ext2_dir_emit_batch'), ('linear', 'ext2_dir_linear'),
                       ('snapshot', 'ext2_dir_snapshot'), ('emitter', 'linux_dirent64_batch')]:
    check_compiled(built[name + '_compiled'], (REPO / 'src' / (filename + '.hepta')).read_bytes())
assert built['coordinator_compiled']['object']['sha256'] == 'a2fde8eb8478f46e7d676af05ee42aab416bd5f3d35ed8a919b31dd9de5e87fb'
assert built['coordinator_compiled']['source']['sha256'] == '07954e852ac56d9d86a7c5fadd9908d2a01f3b5a716a5629bb8942de74222e0c'
for key in ('core_binary', 'views_binary', 'disjoint_binary', 'core_original_bootstrap', 'disjoint_original_report'):
    read_identity(built['toolchains'][key])
assert built['toolchains']['new_bootstraps'] == 0

def check_gate(linked):
    output = read_identity(linked['gate_output'])
    read_identity(linked['gate_workspace'])
    status = json.loads(read_identity(linked['gate_status']))
    assert status == dict(actual_return=0, output=linked['gate_output'], workspace=linked['gate_workspace'])
    assert linked['prelink_code'] == 0
    assert len(output) == 256 and output[:8] == b'HIALVO01'
    assert struct.unpack_from('<3Q', output, 8) == (4, 7, 3)
    order = list(struct.unpack_from('<4Q', output, 32))
    assert sorted(order) == [0, 1, 2, 3] and all(order.index(n) < order.index(0) for n in (1, 2, 3))
    assert output[64:] == bytes(192) and order == linked['provider_before_caller_order']
    return order

def check_linked(linked):
    check_gate(linked)
    shared = read_identity(linked['shared'])
    final = elf_support.elf(shared)
    text = final['sections']['.text']
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    intervals, edges, names = [], 0, []
    for entry, observation in zip(linked['objects'], linked['binding']['text']['objects']):
        obj = read_identity(entry)
        original = elf_support.elf(obj)
        exports = [(n, s) for n, s in original['symbols'].items() if s['info'] == 18 and s['section'] == 1]
        assert len(exports) == 1
        name, symbol = exports[0]
        names.append(name)
        start_address = final['symbols'][name]['value'] - symbol['value']
        expected = bytearray(original['sections']['.text']['data'])
        rel = original['sections'].get('.rela.text', {'data': b''})['data']
        assert len(rel) % 24 == 0
        for offset in range(0, len(rel), 24):
            site, info, addend = struct.unpack_from('<QQq', rel, offset)
            target = original['records'][info >> 32]['name']
            assert info & 0xffffffff == 4 and addend == -4
            assert expected[site-1:site+4] == b'\xe8\0\0\0\0'
            displacement = final['symbols'][target]['value'] - 4 - (start_address + site)
            struct.pack_into('<i', expected, site, displacement)
            edges += 1
        start = start_address - text['address']; end = start + len(expected)
        assert 0 <= start <= end <= text['size']
        assert text['data'][start:end] == expected
        assert all(end <= a or b <= start for a, b in intervals)
        intervals.append((start, end))
        assert observation['export'] == name and observation['object_sha256'] == sha(obj)
        assert observation['linked_text_sha256'] == sha(expected)
    assert len(intervals) == 4 and edges == 3
    assert set(names) == {'native_ext2_dir_emit_batch', 'native_ext2_dir_linear',
                          'native_ext2_dir_snapshot', 'native_linux_dirent64_batch'}
    assert linked['binding']['text']['final_text_sha256'] == sha(text['data'])
    assert linked['binding']['complete_loaded_text_unchanged']
    return dict(objects=len(intervals), declared_rel32_edges=edges, complete_text_bytes=len(text['data']))

links = [check_linked(built['linked'])]
mutations = {
    'commit_snapshot_end': ('v109:u64 = const() {"value":104}', 'v109:u64 = const() {"value":48}'),
    'keep_initial_tombstone': ('v129:bool = compare.ne(v127,v128)', 'v129:bool = compare.ge(v127,v128)'),
    'do_not_commit_eof': ('v79:u64 = const() {"value":48}', 'v79:u64 = const() {"value":8}'),
}
source = (REPO / 'src/ext2_dir_emit_batch.hepta').read_text()
assert [x['name'] for x in native['controls']] == list(mutations)
for control in native['controls']:
    old, new = mutations[control['name']]
    assert source.count(old) == 1
    check_compiled(control['compiled'], source.replace(old, new).encode())
    links.append(check_linked(control['linked']))
for gate in saved['gate_replays']:
    check_gate(gate)
assert len(saved['gate_replays']) == 4

native_journal = lzma.decompress(read_identity(native['case_journal']))
saved_journal = lzma.decompress(read_identity(saved['case_journal']))
assert native_journal == saved_journal
rows = [json.loads(line) for line in native_journal.splitlines()]
assert len(rows) == 223
for rec in (native, saved):
    assert rec['coordinator_call_attempts'] == rec['coordinator_calls_completed'] == 220
    assert rec['control_call_attempts'] == rec['control_calls_completed'] == 3
    assert rec['native_gate_call_attempts'] == rec['actual_native_gate_calls'] == 4

@functools.lru_cache(maxsize=12)
def decompress(name):
    return lzma.decompress(payload[name])

def buffer(row, base='payload/attempt-r2/campaign-r1/native/'):
    assert row['file'] == 'buffers/' + row['sha256'] + '.xz'
    compressed = payload[base + row['file']]
    assert len(compressed) == row['compressed_bytes'] and sha(compressed) == row['compressed_sha256']
    raw = decompress(base + row['file'])
    assert identity(raw) == {k: row[k] for k in ('bytes', 'sha256')}
    assert payload['payload/attempt-r2/campaign-r1/saved/' + row['file']] == compressed
    return raw

def check_case_inputs(row, expected):
    assert row['name'] == expected['name'] and row['origin'] == expected['origin']
    for field in ('image', 'context', 'output'):
        assert buffer(row[field]) == expected[field]
    assert row['expected_linear_return'] == expected['linear_return']
    assert buffer(row['expected_linear_payload']) == expected['linear_payload']

count = 0
for index, expected in enumerate(model.selected_cases()):
    check_case_inputs(rows[index], expected)
    count += 1
assert count == 76 and [r['name'] for r in rows[:count]] == native['selected_cases']
for row, expected in zip(rows[-3:], model.control_cases().values()):
    check_case_inputs(row, expected)

whole_context_bytes, whole_output_bytes, guarded_mapping_bytes = 0, 0, 0
for index, row in enumerate(rows):
    image, before, output = (buffer(row[k]) for k in ('image', 'context', 'output'))
    after, output_after = (buffer(row[k]) for k in ('context_after', 'output_after'))
    expected = model.oracle(image, before, output, linear_return=row['expected_linear_return'],
                            linear_payload=buffer(row['expected_linear_payload']))
    assert expected == (row['expected_return'], buffer(row['expected_context']), buffer(row['expected_output']))
    matches = expected == (row['actual_return'], after, output_after)
    assert matches == row['whole_buffer_oracle_matches'] == row['expected_to_match']
    assert row['image_unchanged']
    assert row['ordinal'] == (index + 1 if index < 220 else index - 219)
    assert (row['target'] == 'coordinator') is (index < 220)
    if len(before) == model.CONTEXT:
        assert before[:8] == after[:8] and before[16:32] == after[16:32]
        assert before[120:128] == after[120:128]
        assert row['authoritative_other_words_and_reserved_unchanged'] and row['context_padding_unchanged']
    assert len(row['guarded_memory']) == 3
    for j, (initial, final, salt) in enumerate(((image, image, 137), (before, after, 151), (output, output_after, 173))):
        guard = row['guarded_memory'][j]
        length = len(initial); size = ((length + 64 + 4095) // 4096) * 4096
        assert len(final) == length and guard['logical_bytes'] == length and guard['mapped_bytes'] == size
        prefix = bytes([salt]) * (size - length)
        assert guard['initial_complete_mapping_sha256'] == sha(prefix + initial)
        assert guard['observed_complete_mapping_sha256'] == guard['expected_complete_mapping_sha256'] == sha(prefix + final)
        assert guard['canaries_unchanged'] and guard['complete_mapping_matches'] and guard['exact_logical_end_has_prot_none_page']
        assert guard['readonly_mapping'] is (j == 0)
        guarded_mapping_bytes += size
    whole_context_bytes += len(before)
    whole_output_bytes += len(output)

from ext2_dir_linear_support import image_reference
fixtures, fixture_receipt = image_reference()
maximum_image, maximum_payload, _ = model.linear.maximum_image()
walk_inputs = [('permuted-maximum', maximum_image, maximum_payload, 2, None)]
walk_inputs.extend((f['name'], f['image'], f['directory'], f['inode'], f['listing']) for f in fixtures)
walks = [native['maximum_walk'], *native['fixtures']]
assert len(walk_inputs) == len(walks) == 7
consumed_ordinals = set(range(1, 77))
verified_records = 0
for observed, (name, image, directory, inode, listing) in zip(walks, walk_inputs):
    assert observed['name'] == name
    wanted_records = model.live_records(image, directory)
    if listing is not None:
        listed = []
        for line in listing.splitlines():
            if not line:
                continue
            fields = line.split(b'/')
            assert len(fields) == 8 and fields[0] == fields[-1] == b''
            if int(fields[1]):
                listed.append((int(fields[1]), fields[5], (int(fields[2], 8) >> 12) & 15))
        assert [(x['inode'], model.model.decoded(x['name']), x['dtype']) for x in wanted_records] == listed
    state = model.context(inode=inode, capacity=0)
    actual_records, refusals = [], 0
    ordinals = observed['call_ordinals']
    assert len(ordinals) == observed['coordinator_calls']
    for index, ordinal in enumerate(ordinals):
        assert ordinal not in consumed_ordinals
        consumed_ordinals.add(ordinal)
        row = rows[ordinal - 1]
        capacity = (0, 23, 24, 64, 4096)[index % 5]
        state = state[:16] + struct.pack('<Q', capacity) + state[24:]
        expected = model.case(name + '-call-' + str(index), image, directory,
            before_context=state, output=model.poison(capacity + 17, index & 255),
            origin='single-HIA-complete-directory-walk:' + name)
        check_case_inputs(row, expected)
        state = buffer(row['context_after'])
        code = row['actual_return']
        if code >= 1 << 63:
            assert code == (-22) & ((1 << 64) - 1)
            refusals += 1
        elif code:
            actual_records.extend(model.model.parse_dirents(buffer(row['output_after']), code))
        else:
            assert index == len(ordinals) - 1
    assert rows[ordinals[-1] - 1]['actual_return'] == 0
    assert struct.unpack_from('<Q', state, 8)[0] == len(directory) == observed['final_cursor']
    assert actual_records == wanted_records == observed['composed']
    assert len(actual_records) == observed['live_records'] and refusals == observed['capacity_refusals']
    verified_records += len(actual_records)
assert consumed_ordinals == set(range(1, 221)) and verified_records == 1275
for field in ('selected_cases', 'maximum_walk', 'fixtures', 'control_observations'):
    assert native[field] == saved[field]
for observation, row in zip(native['control_observations'], rows[-3:]):
    assert observation['discrepancy_detected'] and not row['whole_buffer_oracle_matches']
    assert observation['expected_cursor'] == struct.unpack_from('<Q', buffer(row['expected_context']), 8)[0]
    assert observation['actual_cursor'] == struct.unpack_from('<Q', buffer(row['context_after']), 8)[0]

report = dict(
    schema='heptakernel.ext2-dir-emit-batch-root-review.v1', status='PASS',
    archive=dict(path=str(ARCHIVE), **identity(raw), members=1802,
                 payload_files=1801, payload_bytes=34415132,
                 all_complete_bytes_modes_inventory_checked=True),
    manifest=identity(manifest_bytes), complete_current_source_files_checked=71,
    original_reports={key: manifest[key] for key in ('failed_attempt_report', 'native_report', 'saved_report')},
    compilation_counts=dict(failed_attempt=9, native=15, saved=0, total=24),
    actual_recorded_calls=dict(native_coordinator=220, saved_coordinator=220,
        native_controls=3, saved_controls=3, native_gate=4, saved_gate=4,
        failed_attempt_gate=1, failed_attempt_coordinator=0,
        failed_attempt_gate_return_code=None),
    independent_readback=dict(original_native_and_saved_journal_bytes_equal=True,
        unique_original_rows_recomputed=223, selected_cases_regenerated=76,
        complete_walks_regenerated=7, all_records_checked=1275,
        maximum_directory_bytes=1048576, maximum_live_records=1026,
        real_image_directories=6, real_image_live_records=249,
        compiled_cursor_controls_detected=3,
        complete_context_bytes_recomputed=whole_context_bytes,
        complete_output_bytes_recomputed=whole_output_bytes,
        recorded_complete_mapping_bytes_rehashed=guarded_mapping_bytes,
        actual_prior_context_carried_between_walk_calls=True,
        all_linked_object_text_and_declared_rel32_recomputed=links,
        final_coordinator_object_equals_original_source_checkpoint=True),
    reviewer_new_compiler_invocations=0, reviewer_new_kernel_calls=0,
    reviewer_new_guest_executions=0, original_new_bootstraps=0,
    default_runtime_integrated=False, full_linux_acceptance='HOLD',
    scope='Pure retained-byte review and independent-model recomputation. No HIA or guest execution is repeated. Actual loaded-memory binding remains the original retained caller observation; static linked text is independently recomputed here.',
    review_driver=identity(pathlib.Path(__file__).read_bytes()))
out = ROOT / 'root-review-native-r2.json'
out.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps(dict(status=report['status'], report=str(out), **identity(out.read_bytes()),
    members=1802, source_files=71, journal_rows=223, complete_records=1275), sort_keys=True))
