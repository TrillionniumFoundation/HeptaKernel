#!/usr/bin/env python3
"""Restore exactly eight existing CI files after static identity checks only."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import stat
import zipfile

ROOT = Path('/workspace/scratch/284970d60e09/local-toolchain113')
SOURCE = Path('/workspace/scratch/284970d60e09/local-formatter113/source')
ZIP = Path('/workspace/scratch/284970d60e09/ci-reference115/normal-waitid-reference-4a215107.zip')
DEST = ROOT / 'ci-restored'
EVIDENCE = ROOT / 'evidence'
EXPECTED_ZIP = {'bytes': 15588242, 'sha256': 'db36af82b68464d633ce3ab250cf5ad7d84aa0838a85851dacf629d50c70e7f7'}
EXPECTED_REPORT_SHA = 'ed4dac508a0791b3e94308d37858b28ebd6a54b436d4a4576fa543510459ef75'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(raw):
    return {'bytes': len(raw), 'sha256': sha(raw),
            'git_blob_sha1': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


core_lock_path = SOURCE / 'compatibility/hia-toolchain-lock.json'
lock_path = SOURCE / 'compatibility/hia-link-disjoint-toolchain-lock.json'
core_lock_raw, lock_raw = core_lock_path.read_bytes(), lock_path.read_bytes()
core_lock, lock = json.loads(core_lock_raw), json.loads(lock_raw)
assert core_lock['compiler_sha256'] == '87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
assert lock['compiler_sha256'] == 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
assert lock['compiler_bytes'] == 853923
for prefix in ['base_view_profile', 'base_subview_profile']:
    assert sha((SOURCE / lock[prefix + '_lock']).read_bytes()) == lock[prefix + '_lock_sha256']

archive_raw = ZIP.read_bytes()
assert {'bytes': len(archive_raw), 'sha256': sha(archive_raw)} == EXPECTED_ZIP
del archive_raw
requests = [
    ('build/core-compiler/native-compiler', 'core-compiler/native-compiler', 673903, core_lock['compiler_sha256']),
    *[('build/link-disjoint-compiler/' + name, 'link-disjoint-compiler/' + name, lock['compiler_bytes'], lock['compiler_sha256'])
      for name in ['compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2']],
    ('build/link-disjoint-compiler/candidate/candidate-seed.hepta', 'link-disjoint-compiler/candidate/candidate-seed.hepta', 579027, lock['seed_source_sha256']),
    ('build/link-disjoint-compiler/candidate/candidate-self.hepta', 'link-disjoint-compiler/candidate/candidate-self.hepta', 579037, lock['compiler_source_sha256']),
    ('build/link-disjoint-compiler/report.json', 'link-disjoint-compiler/report.json', 140587, EXPECTED_REPORT_SHA),
]
contents, metadata = {}, {}
with zipfile.ZipFile(ZIP) as archive:
    names = archive.namelist()
    for member, relative, size, expected_sha in requests:
        assert names.count(member) == 1
        info = archive.getinfo(member)
        assert not info.is_dir() and stat.S_ISREG(info.external_attr >> 16)
        assert info.file_size == size
        content = archive.read(info)  # ZipFile also verifies each selected member's CRC.
        assert len(content) == size and sha(content) == expected_sha
        path = PurePosixPath(relative)
        assert not path.is_absolute() and '..' not in path.parts
        contents[relative] = content
        metadata[relative] = {'zip_member': member, 'original_mode': stat.S_IMODE(info.external_attr >> 16), **identity(content)}

report_raw = contents['link-disjoint-compiler/report.json']
report = json.loads(report_raw)
assert report['schema'] == 'heptakernel.hia-link-disjoint-bootstrap.v1' and report['status'] == 'PASS'
assert report['native_successor_rebuilds'] == 3 and report['all_four_native_executables_byte_identical'] is True
assert report['upstream']['authoring_python_manifest_sha256'] == lock['authoring_python_manifest_sha256']
assert report['upstream']['commit'] == lock['core_authoring_commit']
assert report['upstream']['selfhost_source_sha256'] == lock['core_authoring_source_sha256']
assert sha(json.dumps(report['upstream']['authoring_python_sources'], sort_keys=True).encode()) == lock['authoring_python_manifest_sha256']
source_input_readback = {}
for name, wanted in report['source_inputs'].items():
    relative = PurePosixPath(name)
    assert not relative.is_absolute() and '..' not in relative.parts
    observed = sha((SOURCE / name).read_bytes())
    assert observed == wanted, name
    source_input_readback[name] = observed
assert report['producer_sha256'] == lock['native_producer_sha256']
assert report['source_and_producer_reread_unchanged'] is True
assert report['compiler_sha256'] == lock['compiler_sha256']
seed = contents['link-disjoint-compiler/candidate/candidate-seed.hepta']
successor = contents['link-disjoint-compiler/candidate/candidate-self.hepta']
assert seed.split(b'\n', 1)[1] == successor.split(b'\n', 1)[1]
assert seed.split(b'\n', 1)[0].decode() == lock['native_producer_input_header']
assert successor.split(b'\n', 1)[0].decode() == lock['self_rebuild_input_header']
assert sha(seed.split(b'\n', 1)[1]) == report['bootstrap_body_sha256']
assert [s['name'] for s in report['stages']] == ['compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2']
for index, stage in enumerate(report['stages']):
    assert stage['bytes'] == lock['compiler_bytes'] and stage['sha256'] == lock['compiler_sha256']
    assert stage['exit'] == 0 and stage['empty_path'] is True
    assert stage['source_sha256'] == (lock['seed_source_sha256'] if index == 0 else lock['compiler_source_sha256'])
    assert stage['producer_sha256'] == (lock['native_producer_sha256'] if index == 0 else lock['compiler_sha256'])

before_bytes = sum(p.stat().st_size for p in ROOT.rglob('*') if p.is_file())
selected_bytes = sum(len(x) for x in contents.values())
assert before_bytes + selected_bytes < 200000000
vfs = os.statvfs(ROOT)
assert vfs.f_bavail * vfs.f_frsize >= selected_bytes + 16000000
DEST.mkdir(exist_ok=True)
restored = []
for relative, data in contents.items():
    target = DEST / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        assert not target.is_symlink() and target.is_file() and target.read_bytes() == data
    else:
        with target.open('xb') as stream:
            stream.write(data)
    target.chmod(metadata[relative]['original_mode'])
    assert target.read_bytes() == data
    restored.append({'local_path': str(target), **metadata[relative], 'readback_byte_equal': True})
assert len({(p.stat().st_dev, p.stat().st_ino) for p in [DEST / ('link-disjoint-compiler/' + n) for n in ['compiler-seed','compiler','compiler-rebuilt-1','compiler-rebuilt-2']]}) == 4
assert (DEST / 'link-disjoint-compiler/report.json').read_bytes() == report_raw
assert core_lock_path.read_bytes() == core_lock_raw and lock_path.read_bytes() == lock_raw

receipt = {
    'schema': 'heptakernel.ci-compiler115-selective-restoration.v1', 'status': 'PASS',
    'source_artifact': {'repository': 'TrillionniumFoundation/HeptaKernel', 'artifact_id': 17207530102,
                        'run_id': 50247011571, 'name': 'native-hia-task-waitid-normal-linux-reference-4a215107d1fd2cc458d864a3e51d128de96087a1',
                        'archive': EXPECTED_ZIP},
    'source_root_for_static_lock_checks': str(SOURCE), 'destination': str(DEST),
    'restored_regular_files': restored, 'restored_file_count': len(restored), 'restored_logical_bytes': selected_bytes,
    'source_core_lock': identity(core_lock_raw), 'source_disjoint_lock': identity(lock_raw),
    'ci_report': identity(report_raw), 'source_inputs_readback': source_input_readback,
    'ci_report_source_input_count': len(source_input_readback),
    'all_ci_report_source_input_hashes_match_current_reviewed_source': True,
    'ci_report_authoring_python_manifest_entries': len(report['upstream']['authoring_python_sources']),
    'ci_report_authoring_manifest_hash_recomputed': True,
    'upstream_authoring_python_source_files_fetched_or_executed': False,
    'source_report_bytes_reencoded_or_modified': False,
    'source_report_absolute_paths_modified': False,
    'copied_prior_desktop_report': False,
    'compiled_files_are_independent_regular_files': True,
    'compiler_policy_changed': False, 'bootstrap_executed': False,
    'archived_code_executed': False, 'fresh_compilation_executions': 0,
    'native_guest_linux_executions': 0, 'remote_process_starts': 0,
    'python_binary_restored': False, 'unselected_zip_members_extracted': 0,
    'signed_download_url_included': False,
    'current_task_directory_bytes_before_restoration': before_bytes,
    'current_task_directory_bytes_after_restoration_before_receipt': sum(p.stat().st_size for p in ROOT.rglob('*') if p.is_file()),
    'new_output_budget_bytes': 200000000,
}
assert receipt['current_task_directory_bytes_after_restoration_before_receipt'] < receipt['new_output_budget_bytes']
(EVIDENCE / 'ci-compiler115-restoration-receipt.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
print(json.dumps({k: receipt[k] for k in ['status','destination','restored_file_count','restored_logical_bytes','ci_report','ci_report_source_input_count','current_task_directory_bytes_after_restoration_before_receipt','archived_code_executed']}))
