#!/usr/bin/env python3
"""Verify publication bytes and saved report bindings without target execution."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile

def deny_execution(event, args):
    if event.startswith(('subprocess.', 'ctypes.', 'socket.')) or event in ('os.system', 'os.posix_spawn', 'os.fork', 'os.exec'):
        raise RuntimeError('Publication review is file-only: ' + event)

sys.addaudithook(deny_execution)


def identity(raw, mode):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), mode=mode)


def checked(path, expected):
    state = path.lstat()
    assert stat.S_ISREG(state.st_mode) and not path.is_symlink(), path
    raw = path.read_bytes()
    actual = identity(raw, stat.S_IMODE(state.st_mode))
    assert all(actual[k] == expected[k] for k in actual), str(path)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--handoff', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    directory = root / 'validation/native-linux-int-sqrt-v2-20261230'
    handoff = json.loads(args.handoff.read_bytes())
    assert handoff['status'] == 'FROZEN_PUBLICATION_HANDOFF'
    assert len(handoff['files']) == 16
    assert handoff['archive_members'] == 1642 and handoff['archive_logical_bytes'] == 56157450
    assert handoff['archive']['sha256'] == '6e32d8991b58a318c18d0a3be6d4fb31abf70b10bb79ef5362694d5459ebb1b2'
    for name, row in handoff['files'].items():
        checked(root / name, row)
    manifest = json.loads((directory / 'manifest.json').read_bytes())
    receipt = json.loads((directory / 'receipt.json').read_bytes())
    independent = json.loads((directory / 'independent-readback.json').read_bytes())
    assert manifest['status'] == 'ARCHIVE_READBACK_PASS'
    assert receipt['status'] == 'NATIVE_AND_AUDITED_REPLAY_PASS'
    assert independent['status'] == 'PASS'
    assert manifest['archive'] == receipt['archive'] == handoff['archive']
    checked(directory / 'raw-evidence.tar.xz', manifest['archive'])
    files = manifest['files']
    seen = set()
    logical_bytes = 0
    bound_sources = {}
    reports = {}
    report_names = {'build/report.json': 'build_report', 'native/report.json': 'native_report',
                    'replay/report.json': 'replay_report'}
    with tarfile.open(directory / 'raw-evidence.tar.xz', 'r:xz') as archive:
        for member in archive:
            name = member.name
            path = PurePosixPath(name)
            assert not path.is_absolute() and '..' not in path.parts
            assert member.isfile() and not member.issparse() and name not in seen
            assert name in files
            raw = archive.extractfile(member).read()
            assert identity(raw, member.mode) == files[name], name
            seen.add(name)
            logical_bytes += len(raw)
            if name.startswith('bound-source/'):
                relative = name[len('bound-source/'):]
                checked(root / relative, files[name])
                bound_sources[relative] = raw
            if name in report_names:
                assert files[name] == receipt[report_names[name]]
                reports[name] = json.loads(raw)
    assert seen == set(files)
    assert len(seen) == manifest['members'] == handoff['archive_members'] == receipt['archive_members']
    assert logical_bytes == manifest['logical_bytes'] == handoff['archive_logical_bytes'] == receipt['archive_logical_bytes']
    assert len(bound_sources) == 123 and sum(map(len, bound_sources.values())) == 1492003
    build, native, replay = (reports[n] for n in report_names)
    assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
    assert set(build['source_inputs']) == set(bound_sources)
    for name, row in build['source_inputs'].items():
        assert row['path'] == str(root / name)
        raw = bound_sources[name]
        assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
    for key in ('hia_calls', 'hia_attempts', 'hia_returns', 'original_c_calls',
                'original_c_attempts', 'original_c_returns'):
        assert native[key] == 15370
    assert receipt['ffi_attempt_return_events'] == 61480
    assert receipt['correct_hia_calls'] == 15362 and receipt['deliberately_incorrect_hia_calls'] == 8
    assert receipt['maximum_export_stack_bytes'] == 7792
    assert receipt['wrong_sqrt64_plus_one_full_u64_observed'] == 4294967296
    assert receipt['original_labeled_corpus']['original_rows'] == 15362
    assert receipt['original_labeled_corpus']['repeated_entry_raw_rows'] == 820
    assert receipt['hia_compiler_attempts'] == receipt['hia_compiler_processes'] == 27
    assert receipt['native_gate_calls'] == receipt['compiled_subject_modules'] == 9
    assert receipt['export_stack_proofs'] == 18 and len(receipt['saved_observation_controls']) == 55
    assert receipt['entry_calls'] == handoff['exact_entry_call_counts'] == {
        'native_linux_int_sqrt32_v1': 7685, 'native_linux_int_sqrt64_v1': 7685}
    assert receipt['actual_C_abi'] == {
        'oracle_int_sqrt32': {'parameters': ['unsigned-int32'], 'result': 'unsigned-long64'},
        'oracle_int_sqrt64': {'parameters': ['unsigned-long-long64'], 'result': 'unsigned-int32'}}
    assert receipt['observed_counts']['hia_returns_above_u32'] == 1
    assert receipt['total_retained_c_compile_attempts'] == 5 and receipt['actual_c_compile_failures'] == 1
    assert receipt['qualified_campaign_c_compilations'] == receipt['separate_generation3_reference_preflight_c_compilations'] == 2
    assert receipt['historical_completed_preflights_rerun'] is False and receipt['historical_reports_rewritten'] is False
    audit = replay['execution_audit']
    assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts'] == 18 and audit['rejected_attempts'] == 0
    assert all(audit[k] == 0 for k in ('new_ctypes_library_loads', 'new_subject_compiler_processes',
                                     'new_subject_entry_calls'))
    assert all(replay[k] == 0 for k in ('new_subject_calls', 'new_original_c_calls', 'new_compilers',
                                      'new_library_loads', 'new_guests'))
    checked(root / 'src/linux_int_sqrt_v1.hepta', handoff['unchanged_legacy_hia'])
    report = dict(
        schema='heptakernel.int-sqrt-root-publication-review.v1', status='PASS',
        supplied_publication_files=len(handoff['files']), archive=handoff['archive'],
        archive_members=len(seen), archive_logical_bytes=logical_bytes,
        source_inputs=len(bound_sources), source_bytes=sum(map(len, bound_sources.values())),
        all_publication_bytes_and_modes_verified=True, all_archive_bytes_and_modes_verified=True,
        all_current_bound_sources_match_native_build=True, preserved_hia_source_bytes=2668,
        retained_hia_calls=15370, retained_original_C_calls=15370, retained_FFI_events=61480,
        retained_incorrect_variants=8, retained_maximum_stack_bytes=7792,
        retained_replay_static_decoders=18, wrong_sqrt64_plus_one_complete_u64=4294967296,
        retained_export_stack_proofs=18, retained_saved_observation_controls=55,
        actual_C_abi=receipt['actual_C_abi'], native_ilp32_abi_executed=False,
        historical_C_compile_attempts=3, historical_C_compile_failures=1,
        campaign_C_compile_attempts=2, campaign_C_compile_failures=0,
        new_compiler_invocations=0, new_target_calls=0, new_library_loads=0,
        new_decoder_processes=0, new_guest_executions=0,
        historical_preflights_reexecuted=False, default_runtime_adopted=False,
        full_linux_acceptance='HOLD')
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
