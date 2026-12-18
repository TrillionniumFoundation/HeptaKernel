#!/usr/bin/env python3
"""Inspect an existing content archive; never execute or restore archive code."""
import base64
import hashlib
import json
from pathlib import Path
import tarfile

ROOT = Path('/workspace/scratch/284970d60e09/local-toolchain113')
EVIDENCE = ROOT / 'evidence'
ARCHIVE = ROOT / 'originals.tar.xz'


def identity(data):
    return {
        'bytes': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'git_blob_sha1': hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest(),
    }


expected_encoded = {
    'bytes': 8192844,
    'sha256': '6955e70e7906924bdff449bae15db3d2a8d634719b6629c4ad0a0458e63de816',
    'git_blob_sha1': '02585ca10388d2631016a0eb9eff6077941a55a2',
}
expected_archive = {
    'bytes': 6144632,
    'sha256': '22709f8e73825d1f1676a574de7ccfb44e679fdd58a0c9a2cd65d9af70f15a07',
    'git_blob_sha1': '9b1e2c45e349903915dd88ecd54f9f66e9eb9823',
}
expected_index = {
    'bytes': 39330308,
    'sha256': '9da1440f065736a2364af1237b833eec28372f5e38ae1351c691e9a4ee532ff0',
    'git_blob_sha1': 'd98fb2cdb3e08dd651a8ab6bc449d4a4e3eb6a77',
}
core_sha = '87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
disjoint_sha = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
requested = [
    {'target_relative_path': 'core-compiler/native-compiler', 'basename': 'native-compiler', 'expected_bytes': 673903, 'expected_sha256': core_sha},
    *[{'target_relative_path': 'link-disjoint-compiler/' + n, 'basename': n, 'expected_bytes': 853923, 'expected_sha256': disjoint_sha} for n in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2')],
    {'target_relative_path': 'link-disjoint-compiler/candidate/candidate-seed.hepta', 'basename': 'candidate-seed.hepta'},
    {'target_relative_path': 'link-disjoint-compiler/candidate/candidate-self.hepta', 'basename': 'candidate-self.hepta'},
    {'target_relative_path': 'link-disjoint-compiler/report.json', 'basename': 'report.json', 'expected_sha256': '8cbbfd1f9e278f2b74c7bde337d109f18a88016de2939e10a36e234b764b655f'},
]

wrapped = json.loads((EVIDENCE / 'originals.tar.xz.base64.fetch-original.json').read_text())
encoded = wrapped['original_content'].encode('ascii')
assert wrapped['isError'] is False
assert identity(encoded) == expected_encoded
compressed = ARCHIVE.read_bytes()
assert identity(compressed) == expected_archive
assert base64.b64decode(encoded, validate=True) == compressed
with tarfile.open(ARCHIVE, mode='r|xz') as stream:
    first = next(iter(stream))
    assert first.name == 'index.json' and first.isfile() and first.size == expected_index['bytes']
    raw_index = stream.extractfile(first).read()
assert identity(raw_index) == expected_index
index = json.loads(raw_index)
assert index['schema'] == 'original-evidence-content-archive-index.v1'
entries = index['entries']
objects = index['objects']
assert len(entries) == 26242 == index['entry_count']
assert len(objects) == 1145 == index['stored_object_count']
regular = [e for e in entries if e['kind'] == 'regular']
assert len(regular) == 24558
object_map = {o['member']: o for o in objects}
assert len(object_map) == len(objects)
for entry in regular:
    obj = object_map[entry['object_member']]
    assert (entry['sha256'], entry['git_blob_sha1'], entry['size']) == (obj['sha256'], obj['git_blob_sha1'], obj['bytes'])

results = []
for request in requested:
    wanted_sha = request.get('expected_sha256')
    by_name = [e for e in regular if Path(e['original_path']).name == request['basename']]
    by_hash = [e for e in regular if wanted_sha and e['sha256'] == wanted_sha]
    matching_objects = [o for o in objects if wanted_sha and o['sha256'] == wanted_sha]
    qualified = by_hash if wanted_sha else by_name
    assert not qualified
    results.append({
        **request,
        'matching_original_basename_count': len(by_name),
        'matching_expected_sha256_original_count': len(by_hash) if wanted_sha else None,
        'matching_expected_sha256_object_count': len(matching_objects) if wanted_sha else None,
        'qualified_archive_entries': len(qualified),
        'status': 'MISSING_FROM_VERIFIED_ARCHIVE_INDEX',
    })

output = {
    'schema': 'heptakernel.local-toolchain113-archive-availability.v1',
    'status': 'BLOCKED_MISSING_COMPILER_ORIGINALS',
    'archive_receipt_status': 'PASS',
    'index_receipt_status': 'PASS',
    'source_repository': 'TrillionniumFoundation/HeptaKernel',
    'source_archive_git_readback_blob': '153f4e5094f2b93b4f024fcd1dc75d6450b95ae9',
    'source_archive_local_replay_blob': 'c06d4193ceaa6a318ce74df18ed55bca07817d5b',
    'source_base64': expected_encoded,
    'source_archive': expected_archive,
    'source_index': expected_index,
    'selection_count': len(index['selections']),
    'original_path_count': len(entries),
    'regular_file_count': len(regular),
    'stored_object_count': len(objects),
    'all_regular_index_entries_bind_declared_objects': True,
    'requested_regular_files': results,
    'requested_files_available': sum(r['qualified_archive_entries'] > 0 for r in results),
    'requested_files_restored': 0,
    'archive_index_read_in_memory_only': True,
    'entire_decoded_archive_extracted': False,
    'full_decoded_object_stream_replayed_during_this_inspection': False,
    'source_reports_changed': False,
    'source_absolute_paths_changed': False,
    'compiler_policy_changed': False,
    'archived_code_executed': False,
    'native_guest_linux_executions': 0,
    'remote_process_starts': 0,
    'remote_process_status_or_log_polls': 0,
    'python_binary_restored': False,
    'new_output_budget_bytes': 200000000,
}
output['current_task_directory_logical_bytes_before_report'] = sum(p.stat().st_size for p in ROOT.rglob('*') if p.is_file())
assert output['current_task_directory_logical_bytes_before_report'] < output['new_output_budget_bytes']
(EVIDENCE / 'toolchain-availability-report.json').write_text(json.dumps(output, indent=2) + '\n')
print(json.dumps({'status': output['status'], 'archive_and_index': 'PASS', 'requested_files': len(requested), 'available': 0, 'restored': 0, 'local_bytes_before_report': output['current_task_directory_logical_bytes_before_report']}))
