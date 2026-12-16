#!/usr/bin/env python3
"""Read existing sources/artifacts only; never import or run project code."""
from pathlib import Path
import ast
import hashlib
import json
import subprocess
import zipfile

BASE = Path('/tmp/heptakernel-8180/shared-frame-toolchain-audit')
INPUT = BASE / 'inputs'
ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
PINS = {
    'tools/hia_vm_views_overlay.py': '2e070db2beb39ae3cb7757adc8e79e5ca92041ad',
    'tools/hia_user_views_overlay.py': '41e97fc17ad51e97996dbea3cea1fae9279ef978',
    'tools/vm_views_contract.py': '30323355710870075cb8793e573262cd9f5afaf1',
    'tools/userviews_contract.py': '8b3321778f88e19c44f19d63df2f68e7519c6c02',
    'tools/bootstrap_hia_vm_views.py': 'dfb93d6f068f21a9df5c40b512bfcca8596a2dbf',
    'tools/bootstrap_hia_user_views.py': '18c26ab4a3ddab5f7eb7fff7798bd2b256b7d1d5',
    'tests/test_hia_vm_views.py': 'dec09b38322a0d4e3ce57d77a282c49ed4853ffb',
    'tests/test_hia_user_views.py': 'f2a060d67f8e5263c227338346d8209b34808c99',
    'tests/disk_init_vm_frame_build_support.py': '20ca396df19de73938668a0c4f00b25fe17219fe',
    'tests/disk_init_usercopy_frame_build_support.py': '3aae1a599b51a85784197bcfb1e197ca4fcf06ae',
    'docs/native-hia-vm-views.md': '6b12aac4b7f07d32a1092a71cf1d5be8da06f5f6',
}
TARGETS = {
    'vm': ('e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b', 885855),
    'user': ('8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a', 885245),
}


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def file_identity(path):
    return {'path': str(path), **identity(path.read_bytes())}


sources = {}
for path, expected in PINS.items():
    raw = (INPUT / path).read_bytes()
    assert identity(raw)['git_blob'] == expected, path
    if path.endswith('.py'):
        ast.parse(raw)
    sources[path] = file_identity(INPUT / path)

user_qualifier = (INPUT / 'tests/test_hia_user_views.py').read_text()
tree = ast.parse(user_qualifier)
binding = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'terminal_source_binding')
binding_text = '\n'.join(user_qualifier.splitlines()[binding.lineno - 1:binding.end_lineno]) + '\n'
assert 'actual_terminal_bodies_bound_by_separate_runtime=True' in binding_text
assert 'physical_ownership_proved_by_compiler=False' in binding_text
assert 'sha' not in binding_text and 'read_bytes' not in binding_text
vm_overlay = (INPUT / 'tools/hia_vm_views_overlay.py').read_text()
assert 'if known_terminal == 0 and (effect & 16) != 0:' in vm_overlay
assert "return fail(w, 85)" in vm_overlay

scan_roots = ['/workspace/scratch', '/home/agent', '/tmp/heptakernel-8180']
scan = subprocess.run(['rg', '--files', '--hidden', '--no-ignore', '-g', '!**/.git/**',
                       '-g', 'compiler', '-g', 'compiler-seed', '-g', 'compiler-rebuilt-1',
                       '-g', 'compiler-rebuilt-2', *scan_roots], capture_output=True, text=True)
assert scan.returncode == 0 and not scan.stderr
compiler_inventory = [file_identity(Path(path)) for path in sorted(scan.stdout.splitlines())]
target_hashes = {row[0] for row in TARGETS.values()}
matches = [row for row in compiler_inventory if row['sha256'] in target_hashes]

locks = {}
lock_base = ROOT / 'mm-policy-payload-compile-toolchain/link-views-compiler/inputs/compatibility'
for kind, (digest, size) in TARGETS.items():
    path = lock_base / f'hia-{kind}-views-toolchain-lock.json'
    data = json.loads(path.read_bytes())
    assert (data['compiler_sha256'], data['compiler_bytes']) == (digest, size)
    locks[kind] = {'identity': file_identity(path), 'compiler_sha256': digest,
                  'compiler_bytes': size, 'profile': data['profile'],
                  'compiler_source_sha256': data['compiler_source_sha256'],
                  'privileged_imports': data['privileged_imports']}

archive_path = Path('/tmp/heptakernel-8180/runtime90-qualified-readback-49904942363.zip')
with zipfile.ZipFile(archive_path) as archive:
    readback_raw = archive.read('readback.json')
    readback = json.loads(readback_raw)
    archive_reports = {}
    for kind, (digest, size) in TARGETS.items():
        prefix = f'retained/ext2-syscall-{kind}-views-compiler/'
        name = prefix + 'report.json'
        raw = archive.read(name)
        report = json.loads(raw)
        assert report['status'] == 'PASS' and report['compiler_sha256'] == digest
        assert report['artifacts']['compiler-rebuilt-2']['sha256'] == digest
        assert report['artifacts']['compiler-rebuilt-2']['bytes'] == size
        names = [n for n in archive.namelist() if n.startswith(prefix)]
        archive_reports[kind] = {'member': name, 'identity': identity(raw),
                                'source_inputs': len(report['source_inputs']),
                                'artifact_count': len(report['artifacts']),
                                'artifact_bytes_sum': sum(r['bytes'] for r in report['artifacts'].values()),
                                'retained_members': names,
                                'retained_executable_present': prefix + 'compiler-rebuilt-2' in names,
                                'required_compiler_artifact': report['artifacts']['compiler-rebuilt-2']}

report = {
    'schema': 'heptakernel.shared-frame-original-toolchain-static-review.v1',
    'status': 'STATIC_REVIEW_COMPLETE',
    'source_reference': '8771a7a47eb671643df4e5fc942f5c2f2db99771',
    'inputs': sources,
    'locks': locks,
    'user_terminal_binding_function': {
        'source': 'tests/test_hia_user_views.py', 'first_line': binding.lineno,
        'last_line': binding.end_lineno, 'identity': identity(binding_text.encode()),
        'actual_provider_body_bound_by_separate_runtime': True,
        'compiler_claims_physical_ownership': False},
    'findings': {
        'new_external_privileged_coordinator_names_refused_by_original_vm_profile': True,
        'new_external_shared_vm_frame_name_refused_by_original_user_profile': True,
        'original_user_profile_binds_stable_frame_name_and_shape_not_original_body_hash': True,
        'same_object_complete_v2_coordinator_composition_is_a_source_path_to_existing_vm_profile': True,
        'stable_frame_interface_requires_new_exact_v2_provider_qualification': True,
        'renaming_unknown_imports_alone_is_not_qualification': True,
        'old_and_new_same_name_providers_must_not_be_mixed': True},
    'bounded_local_compiler_search': {
        'roots': scan_roots, 'includes_ignored_build_files': True, 'git_object_dirs_excluded': True,
        'names': ['compiler', 'compiler-seed', 'compiler-rebuilt-1', 'compiler-rebuilt-2'],
        'file_count': len(compiler_inventory), 'files': compiler_inventory, 'matches': matches,
        'claim': 'No matching bytes among these named files; not a claim about every file or remote artifact.'},
    'selected_runtime90_archive': {
        'path': str(archive_path), 'bytes': archive_path.stat().st_size,
        'readback_member_identity': identity(readback_raw), 'reports': archive_reports,
        'historical_full_archive_from_retained_readback': {
            'artifact_id': readback['artifact_id'], 'run_id': readback['run_id'],
            'job_id': readback['job_id'], 'source_commit': readback['source_commit'],
            **readback['archive'], 'member_count': readback['archive_member_count']},
        'full_original_archive_reverified_by_this_review': False,
        'new_github_service_attestation_performed': False},
    'required_compile_only_pipeline': [
        'Restore exact original vm/user compiler directories and all report.artifacts from retained qualified full artifact; verify locks, four compiler copies, bridge/source bytes, source inputs, whole directory and historical qualification identities without running qualification subjects.',
        'Freeze source composition with all v2 coordinator bodies in one VM object, declared complete imports/exports, exact context layout and fixed stable frame role ABI; preserve all original compiler locks and historical source inputs.',
        'Bind only the one v2 VM-frame provider and one v2 usercopy provider; reject duplicate names, old-context providers and unqualified missing providers.',
        'When separately authorized, perform two empty-PATH original compilations per complete source; preserve full streams and equal outputs, and inspect all metadata, symbols and declared relocation counts.',
        'When separately authorized, statically link exact verified providers; verify every full text span with only declared call relocation bytes and preserve contract 3/4 metadata; never execute the linked image.',
        'Re-read all source/compiler/tool/stream/artifact bytes and full directory inventories; separate these future compile/static-binding receipts from guest/physical-publication/task-authority/runtime acceptance.'
    ],
    'actions_performed': {'project_module_imports': 0, 'author_executions': 0,
                          'hia_source_evaluations': 0, 'compiler_invocations': 0,
                          'linker_invocations': 0, 'native_prelink_calls': 0,
                          'provider_or_subject_calls': 0, 'native_library_loads': 0,
                          'guest_executions': 0, 'git_ref_mutations': 0},
    'full_linux_acceptance': 'HOLD',
    'current_v2_runtime_activation': False,
    'review_driver': file_identity(Path(__file__)),
}
output = BASE / 'report.json'
raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
output.write_bytes(raw)
assert output.read_bytes() == raw
print(json.dumps({'status': report['status'], 'report': file_identity(output),
                  'sources': len(sources), 'compiler_files': len(compiler_inventory),
                  'matching_compiler_files': len(matches),
                  'historical_profiles': archive_reports,
                  'native_executions': 0}, sort_keys=True))
