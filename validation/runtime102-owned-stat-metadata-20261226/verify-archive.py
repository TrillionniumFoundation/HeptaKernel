#!/usr/bin/env python3
"""Verify the complete downloaded archive and its relocated pure trace model."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_stat_metadata_support as support
import test_disk_init_owned_stat_metadata as original

directory = ROOT / 'validation/runtime102-owned-stat-metadata-20261226'
path = directory / 'runtime102-owned-stat-metadata-evidence.tar.xz'
raw = path.read_bytes()
assert len(raw) == 5990812 and hashlib.sha256(raw).hexdigest() == '9dc8b882f4b34f8696c619549c9840cbf4061179d5b53d70a0f02a1eb2227829'
with tarfile.open(path, 'r:xz') as archive:
    members = archive.getmembers()
    names = [row.name for row in members]
    assert len(names) == len(set(names)) == 976
    assert all(row.isfile() and not Path(row.name).is_absolute() and '..' not in Path(row.name).parts for row in members)
    manifest = support.roles.strict_json(archive.extractfile('MANIFEST.json').read())
    assert manifest['schema'] == 'heptakernel.runtime102-stat-metadata-evidence-archive.v1'
    assert set(names) == {'MANIFEST.json', *manifest['files']}
    assert manifest['complete_new_run_artifacts'] is True and manifest['original_gzip_bytes_preserved'] is True
    assert manifest['external_frozen_runtime_build_trees_included'] is False
    for name, row in manifest['files'].items():
        contents = archive.extractfile(name).read()
        assert len(contents) == row['bytes'] and hashlib.sha256(contents).hexdigest() == row['sha256'], name
    report = support.roles.strict_json(archive.extractfile('run/report.json').read())
    assert report['status'] == 'PASS' and len(report['source_inputs']) == 642
    assert len(report['artifact_files']) == 936 and report['actual_native_calls'] == 85294
    assert {name for name in names if name.startswith('run/')} == {'run/report.json', *('run/' + name for name in report['artifact_files'])}
    for name, row in report['artifact_files'].items():
        assert manifest['files']['run/' + name] == row
    assert set(report['input_snapshots']) == set(report['source_inputs'])
    for index, (name, row) in enumerate(sorted(report['source_inputs'].items())):
        relative = 'inputs/%04d-%s' % (index, Path(name).name)
        snapshot = report['input_snapshots'][name]
        assert snapshot['path'] == str(Path(report['output']) / relative)
        assert manifest['files']['run/' + relative] == snapshot
        assert snapshot['bytes'] == row['bytes'] and snapshot['sha256'] == row['sha256']
    source_names = [name for name in names if name.startswith('source/')]
    assert len(source_names) == 5
    for name in source_names:
        assert archive.extractfile(name).read() == (ROOT / name.removeprefix('source/')).read_bytes(), name
    reference = support.roles.strict_json(archive.extractfile('run/original-path/report.json').read())
    assert reference['status'] == 'COMPILED' and len(reference['source_inputs']) == 49
    metadata = support.roles.strict_json(archive.extractfile('run/' + support.TARGET + '/report.json').read())
    assert metadata['status'] == 'PASS' and len(metadata['source_inputs']) == 222
    for name, row in metadata['source_inputs'].items():
        current = (ROOT / name).read_bytes()
        captured = archive.extractfile('run/' + support.TARGET + '/inputs/' + name).read()
        assert captured == current and len(current) == row['bytes'] and hashlib.sha256(current).hexdigest() == row['sha256'], name
    replay = support.roles.strict_json(archive.extractfile('validation/replay.stdout').read())
    assert replay == report['saved_readback'] and replay['status'] == 'PASS'
    assert not archive.extractfile('validation/replay.stderr').read()
    unit = archive.extractfile('validation/unit.stderr').read().decode()
    assert 'Ran 12 tests in ' in unit and unit.endswith('\nOK\n') and unit.count(' ... ok\n') == 12
    supplementary = {name: manifest['files'][name]['bytes'] for name in names if name.startswith('validation/')}
    print(json.dumps(dict(status='ARCHIVE_PASS', members=len(names), new_run_files=937,
        all_current_adapter_and_recipe_files_equal=True, original_consumer_source_files_equal=222,
        validation_members=supplementary), sort_keys=True), flush=True)
    with tempfile.TemporaryDirectory(prefix='metadata-local-trace-', dir=ROOT.parent) as temp:
        trace_directory = Path(temp)
        trace = trace_directory / 'complete-calls.jsonl.gz'
        trace.write_bytes(archive.extractfile('run/' + support.TARGET + '/complete-calls.jsonl.gz').read())
        assert trace.stat().st_size == metadata['trace']['bytes'] == 33421949
        assert hashlib.sha256(trace.read_bytes()).hexdigest() == metadata['trace']['sha256']
        relocated = copy.deepcopy(metadata)
        relocated['trace'] = support.identity(trace)
        with mock.patch('ctypes.CDLL', side_effect=AssertionError('No subject library load during model replay')), \
             mock.patch('subprocess.run', side_effect=AssertionError('No compiler or tool during model replay')), \
             mock.patch('subprocess.Popen', side_effect=AssertionError('No process during model replay')):
            result = support.trace_readback(original, relocated, trace_directory)
        assert result == report['observation']['trace_readback']
    receipt = dict(schema='heptakernel.runtime102-stat-metadata-local-archive-check.v1', status='PASS',
        archive=dict(path=path.name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()),
        archive_members=976, complete_new_run_files_verified=937, source_files=642,
        current_adapter_and_recipe_files_equal=5, current_original_consumer_sources_equal=222,
        original_reference_source_files=49, full_trace_model_readback=result,
        original_gzip_bytes_preserved=True, trace_receipt_relocated_only_in_memory=True,
        archived_reports_rewritten=False, new_native_calls=0, new_compiler_executions=0,
        new_guest_executions=0, external_runtime_build_trees_reverified_locally=False,
        full_external_runtime_readback='separate recorded fresh process on ai395', full_linux_acceptance='HOLD')
    (directory / 'local-archive-readback.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status='MODEL_READBACK_PASS', ordered_fixtures=result['ordered_fixtures'],
        original_metadata_calls_reread=result['original_counts']['total_native_calls'],
        complete_new_run_files_verified=937, new_native_calls=0, new_compiler_executions=0,
        new_guest_executions=0), sort_keys=True), flush=True)
