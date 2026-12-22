#!/usr/bin/env python3
"""Independent readback of retained decoder IO observations; no new kernel execution."""
import collections
import hashlib
import json
import pathlib
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent
ARCHIVE = ROOT / 'provenance-v2-io-delivery/validation/current102-provenance-v2-decoder-io-20261222/raw-evidence.tar.xz'
COHORT = ROOT / 'provenance-v2-io-current-cohort'
OUT = ROOT / 'provenance-v2-io-root-review-r1.json'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def identity(data):
    return {'bytes': len(data), 'sha256': digest(data)}

raw = ARCHIVE.read_bytes()
assert len(raw) == 4352064
assert digest(raw) == 'b3d49d6ab096f8551116dc46f70cddf20d2ba4829c8e3ab1f88c196c89f954c0'
payload = {}
with tarfile.open(ARCHIVE, 'r:xz') as archive:
    infos = archive.getmembers()
    assert len(infos) == 771
    assert len({i.name for i in infos}) == len(infos)
    assert all(i.isfile() and not pathlib.PurePosixPath(i.name).is_absolute()
               and '..' not in pathlib.PurePosixPath(i.name).parts for i in infos)
    manifest = json.load(archive.extractfile('manifest.json'))
    entries = manifest['members']
    assert set(i.name for i in infos) == set(entries) | {'manifest.json'}
    original_reads, unavailable = 0, []
    source_index = collections.defaultdict(list)
    for info in infos:
        data = archive.extractfile(info).read()
        payload[info.name] = data
        if info.name == 'manifest.json':
            continue
        entry = entries[info.name]
        assert identity(data) == {k: entry[k] for k in ('bytes', 'sha256')}, info.name
        assert info.mode == entry['mode'], info.name
        source = pathlib.Path(entry['source_path'])
        source_index[str(source)].append(info.name)
        if source.is_file():
            assert source.read_bytes() == data, str(source)
            original_reads += 1
        else:
            unavailable.append(str(source))
    assert sum(len(payload[n]) for n in entries) == manifest['member_bytes'] == 28482198

def record(name):
    return json.loads(payload[name])

def check_recorded_command(prefix, expected_status, expected_rc):
    rec = record(prefix + '/result.json')
    assert rec['status'] == expected_status and rec['returncode'] == expected_rc
    for stream in ('stdout', 'stderr'):
        assert identity(payload[prefix + '/' + stream]) == rec[stream]
    assert rec['source_inputs_before'] == rec['source_inputs_after']
    assert rec['complete_source_bytes_reread'] and rec['source_inputs_unchanged']
    return rec

current = check_recorded_command('observations/current-reader-r2', 'PASS', 0)
assert len(current['source_inputs_before']) == 337
for relative, expected in current['source_inputs_before'].items():
    assert identity(payload['current/HeptaKernel/' + relative]) == expected, relative
    assert identity((COHORT / relative).read_bytes()) == expected, relative
author = check_recorded_command('observations/current-source-check-r1', 'PASS', 0)
failed = record('observations/current-reader-r1-missing-import-inputs/result.json')
assert failed['status'] == 'FAIL' and failed['returncode'] != 0
for stream in ('stdout', 'stderr'):
    assert identity(payload['observations/current-reader-r1-missing-import-inputs/' + stream]) == failed[stream]
final_helper = payload['current/HeptaKernel/tests/current102_provenance_v2_decoder_io.py']
assert len(final_helper) == 33551
assert digest(final_helper) == 'bd7693a0615f3797672d2f772faf793e4a7e0f50ff4be03629caf2aedd263ab2'

suite = record('observations/current-reader-r2/evidence/summary.json')
assert suite['status'] == 'PASS' and suite['tests'] == 14
assert suite['failures'] == 0 and suite['errors'] == 0
assert len(suite['observations']) == 12
assert b'Ran 14 tests' in payload['observations/current-reader-r2/stderr']
assert payload['observations/current-reader-r2/stderr'].rstrip().endswith(b'OK')
reread = record('observations/current-reader-r2/evidence/source_final_reread.json')
assert reread['complete_source_files'] == 274 and reread['all_complete_source_bytes_unchanged']

readers = record('observations/current-reader-r2/evidence/test_all_24_real_predecessor_readers_share_epoch_with_actual_decoder.json')
assert readers['actual_original_reader_calls'] == 72 and readers['readers'] == 24
assert readers['positive_calls'] == 48 and readers['wrong_receipt_rejections'] == 24
assert len(readers['fixtures']) == 24 and len(readers['calls']) == 72
groups = collections.defaultdict(set)
for call in readers['calls']:
    groups[call['owner']].add((call['phase'], call['outcome']))
expected_calls = {('before_decoder', 'READ_EXACT_FIXTURE'),
                  ('after_decoder', 'READ_EXACT_FIXTURE_AGAIN'),
                  ('wrong_receipt', 'ORIGINAL_ASSERTION_REJECTED')}
assert len(groups) == 24 and all(group == expected_calls for group in groups.values())
proof = readers['proof']
assert proof['input_files'] == proof['final_complete_rereads'] == len(readers['input_manifest']) == 307
assert proof['observed_complete_reads'] == 372
assert proof['complete_input_bytes'] == sum(x['bytes'] for x in readers['input_manifest'].values()) == 18999135
io = proof['reviewed_decoder_io']
assert io['exact_io_namespace_bindings'] == 31
assert io['reviewed_decoder_runs'] == io['observed_subprocess_launches'] == 3
assert io['original_channel_read_calls'] == 12 and io['pipe_open_observations'] == 6
assert io['private_directory_opens'] == 3 and io['original_decoder_source_unchanged']
assert len(io['runs']) == 3 and all(run['returncode'] == 0 and run['original_decoder_returned'] for run in io['runs'])
for label, rec in io['source_inputs'].items():
    expected = {k: rec[k] for k in ('bytes', 'sha256')}
    matches = source_index.get(rec['path'], [])
    assert any(identity(payload[n]) == expected for n in matches), label

namespace = record('observations/namespace-r1/summary.json')
assert namespace['status'] == 'PASS' and namespace['independent_cases'] == 6
assert len(namespace['cases']) == 6
namespace_outcomes = []
for case in namespace['cases']:
    prefix = 'observations/namespace-r1/' + case['version'] + '-' + case['case']
    observed = record(prefix + '/result.json')
    assert case['returncode'] == 0 and observed['status'] == 'EXPECTED_OUTCOME'
    assert observed['expectation'] == case['expectation']
    for stream in ('stdout', 'stderr'):
        assert digest(payload[prefix + '.' + stream]) == case[stream + '_sha256']
    assert observed['complete_original_sources_final_reread']
    if case['expectation'] == 'reject':
        assert observed['error'] is not None and observed['decoded'] == []
    else:
        assert observed['error'] is None and len(observed['decoded']) > 0
    if case['case'] != 'normal':
        assert observed['memory_rebound'] and not observed['modified']['disk_modified']
    namespace_outcomes.append({k: case[k] for k in ('version', 'case', 'expectation', 'returncode')})

for collection in (suite, readers, namespace, manifest):
    assert not collection['full_image_differential_qualified']
assert not readers['full_node_qualification']
assert not namespace['prior_lost_evidence_reconstructed']
assert not manifest['missing_historical_pre_reset_raw_recreated']
for key in ('bootstrap_runs', 'guest_executions', 'native_fixture_executions'):
    assert suite[key] == namespace[key] == 0
assert not suite['production_route_integrated'] and not manifest['production_route_integrated']

result = {
    'schema': 'heptakernel.decoder-io-root-review.v1',
    'status': 'PASS',
    'source_cohort_commit': manifest['source_cohort_commit'],
    'archive': {'path': str(ARCHIVE), **identity(raw), 'members': len(payload),
                'payload_members': len(entries), 'payload_bytes': manifest['member_bytes'],
                'all_complete_payload_bytes_modes_inventory_verified': True,
                'original_source_paths_rechecked': original_reads,
                'original_source_paths_unavailable': unavailable},
    'current_source': {'complete_files_checked': 337, 'before_after_equal': True,
                       'final_helper': identity(final_helper)},
    'source_author_check': {'argv': author['argv'], 'returncode': author['returncode']},
    'retained_failed_import_attempt': {'returncode': failed['returncode'], 'status': failed['status']},
    'actual_retained_test_results': {'tests': 14, 'failures': 0, 'errors': 0,
                                     'complete_source_final_reread': 274,
                                     'original_readers': 24, 'original_reader_calls': 72,
                                     'positive_calls': 48, 'wrong_receipt_refusals': 24,
                                     'input_files': 307, 'input_bytes': 18999135,
                                     'observed_complete_reads': 372, 'final_complete_rereads': 307,
                                     'namespace_bindings': 31, 'decoder_runs_in_reader_case': 3,
                                     'namespace_cases': namespace_outcomes},
    'reviewer_new_test_executions': 0,
    'reviewer_new_compiler_invocations': 0,
    'reviewer_new_native_kernel_calls': 0,
    'reviewer_new_guest_executions': 0,
    'full_image_differential_qualified': False,
    'production_route_integrated': False,
    'scope': 'Independent full archive readback and current-source comparison; checks retained actual observations. Synthetic receipt fixtures do not qualify kernel objects or the complete node graph.',
    'review_driver': identity(pathlib.Path(__file__).read_bytes()),
}
OUT.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
print(json.dumps({'status': result['status'], 'archive_members': len(payload),
                  'source_paths_reread': original_reads, 'unavailable_paths': len(unavailable),
                  'report': str(OUT), **identity(OUT.read_bytes())}, sort_keys=True))
