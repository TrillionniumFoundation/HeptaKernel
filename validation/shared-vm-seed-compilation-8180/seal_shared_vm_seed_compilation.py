#!/usr/bin/env python3
"""Read and seal completed compile evidence; never execute a recorded command."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import stat
import zipfile

BUILD = Path('/tmp/heptakernel-8180/results/shared-vm-seed-compile-v1')
OUT = Path('/tmp/heptakernel-8180/shared-vm-seed-compile-seal-v1')

def identity(path):
    raw = path.read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
            'mode': stat.S_IMODE(path.stat().st_mode)}

def write_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()
    created = False
    try:
        with path.open('xb') as f:
            created = True
            f.write(raw)
        assert path.read_bytes() == raw
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise
    return identity(path)

def main():
    assert not OUT.exists(), 'fresh seal output'
    report_path = BUILD / 'report.json'
    report_raw = report_path.read_bytes()
    report = json.loads(report_raw)
    assert identity(report_path)['git_blob'] == 'a5c5b8da15f241dc1630867ca167406e8121072a'
    assert report['status'] == 'PASS'
    assert report['actual_tool_process_starts'] == {'original_compiler': 2, 'static_linker': 1}
    assert len(report['commands']) == 3 and all(c['exit_code'] == 0 for c in report['commands'])
    assert report['subject_entries_executed'] == report['native_libraries_loaded'] == report['guest_executions'] == 0
    comparisons = 0
    observed = {}
    for name in ('source_inputs', 'source_snapshots', 'compiler_inputs', 'compiler_snapshots', 'tools', 'tool_snapshots', 'artifact_inventory'):
        observed[name] = {}
        for relative, expected in report[name].items():
            path = Path(expected['path'])
            assert path.is_file() and not path.is_symlink()
            actual = identity(path)
            assert actual == expected, (name, relative)
            observed[name][relative] = actual
            comparisons += 1
    assert len(observed['source_inputs']) == 23 and len(observed['compiler_inputs']) == 43
    assert len(observed['artifact_inventory']) == 77
    exact_files = {p.relative_to(BUILD).as_posix() for p in BUILD.rglob('*') if p.is_file()}
    assert exact_files == set(report['artifact_inventory']) | {'report.json'}
    assert set(observed['compiler_inputs']) == {p.relative_to(Path(report['views_compiler_directory'])).as_posix() for p in Path(report['views_compiler_directory']).rglob('*') if p.is_file()}
    for command in report['commands']:
        for stream in ('stdout', 'stderr'):
            assert identity(Path(command[stream]['path'])) == command[stream]
    obj = (BUILD / 'original.o').read_bytes()
    assert (BUILD / 'compile-1.stdout').read_bytes() == (BUILD / 'compile-2.stdout').read_bytes() == obj
    assert all((BUILD / n).read_bytes() == b'' for n in ('compile-1.stderr', 'compile-2.stderr', 'link.stdout', 'link.stderr'))
    assert report_path.read_bytes() == report_raw
    OUT.mkdir(parents=True)
    complete = {'schema': 'heptakernel.shared-vm-seed-compile-complete-readback.v1', 'status': 'PASS',
                'report': identity(report_path), 'identity_comparisons': comparisons + 1,
                'complete_build_and_compiler_file_sets_equal': True,
                'all_command_stream_identities_match': True, 'two_complete_outputs_equal_original_object': True,
                'input_and_artifact_rows': observed,
                'additional_compiler_linker_subject_invocations': 0,
                'source_report_raw_bytes_preserved': True}
    complete_id = write_json(OUT / 'complete-readback.json', complete)
    members = {}
    for relative, expected in sorted(report['artifact_inventory'].items()):
        path = BUILD / relative
        assert path.resolve() == Path(expected['path']).resolve()
        members['build/' + relative] = path
    members['build/report.json'] = report_path
    members['evidence/complete-readback.json'] = OUT / 'complete-readback.json'
    members['evidence/adapter-combined-output.txt'] = Path('/tmp/heptakernel-8180/seed-compile-adapter-combined-output.txt')
    members['evidence/independent-adapter-review.json'] = Path('/tmp/heptakernel-8180/independent-cross-reviews/shared-vm-seed-compile-static-review.json')
    expected_review = identity(members['evidence/independent-adapter-review.json'])
    assert expected_review['git_blob'] == '129f81a3cd6f7d06494e2e5ca6a77e95e989e8c0'
    member_ids = {name: identity(path) for name, path in members.items()}
    archive_path = OUT / 'shared-vm-seed-compile-v1.zip'
    with zipfile.ZipFile(archive_path, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, path in sorted(members.items()):
            pp = PurePosixPath(name)
            assert not pp.is_absolute() and '..' not in pp.parts and '\\' not in name
            zi = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            zi.create_system = 3
            zi.external_attr = (stat.S_IFREG | member_ids[name]['mode']) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    archive_raw = archive_path.read_bytes()
    with zipfile.ZipFile(archive_path) as z:
        assert len(z.infolist()) == len(members) == len(set(z.namelist())) == 81
        assert set(z.namelist()) == set(members)
        for info in z.infolist():
            assert stat.S_ISREG(info.external_attr >> 16)
            assert stat.S_IMODE(info.external_attr >> 16) == member_ids[info.filename]['mode']
            assert z.read(info) == members[info.filename].read_bytes()
            assert identity(members[info.filename]) == member_ids[info.filename]
    assert archive_path.read_bytes() == archive_raw
    assert report_path.read_bytes() == report_raw
    receipt = {'schema': 'heptakernel.shared-vm-seed-compile-archive.v1', 'status': 'PASS',
               'archive': identity(archive_path), 'member_count': len(members), 'members': member_ids,
               'original_report': identity(report_path), 'complete_readback': complete_id,
               'all_archive_members_equal_retained_original_bytes': True,
               'archive_preserves_all_original_77_artifacts_and_report': True,
               'outer_adapter_output_capture': 'Original exec tool combined output; outer stderr was not separately captured. All three child commands have separate complete stdout and stderr in the original report.',
               'additional_compiler_linker_invocations_during_sealing': 0,
               'subject_entries_executed': 0, 'native_libraries_loaded': 0,
               'native_prelink_entries_executed': 0, 'guest_executions': 0,
               'retained_originals_modified': False, 'remote_archive_readback_claim': False}
    receipt_id = write_json(OUT / 'archive-receipt.json', receipt)
    print(json.dumps({'archive': receipt['archive'], 'complete_readback': complete_id,
                      'archive_receipt': receipt_id, 'members': len(members), 'status': 'PASS'}, sort_keys=True))

if __name__ == '__main__':
    main()
