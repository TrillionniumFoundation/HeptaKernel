#!/usr/bin/env python3
"""Verify publication bytes and saved report bindings without target execution."""
import argparse
import hashlib
import io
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
    directory = root / 'validation/native-linux-hweight-v2-20261230'
    handoff = json.loads(args.handoff.read_bytes())
    assert handoff['status'] == 'FROZEN_PUBLICATION_HANDOFF_PASS'
    assert len(handoff['files']) == 23
    assert handoff['archive_members'] == 1850 and handoff['archive_logical_bytes'] == 119160625
    assert handoff['logical_archive']['sha256'] == '354593f9e41504b37fd00c895ee2127021d34e8b0648473e1ef3273db4e51a0c'
    for name, row in handoff['files'].items():
        checked(root / name, row)
    manifest = json.loads((directory / 'manifest.json').read_bytes())
    receipt = json.loads((directory / 'receipt.json').read_bytes())
    independent = json.loads((directory / 'independent-readback.json').read_bytes())
    assert manifest['status'] == 'ARCHIVE_READBACK_PASS'
    assert receipt['status'] == 'NATIVE_AND_AUDITED_REPLAY_PASS'
    assert independent['status'] == 'PASS'
    assert manifest['archive'] == receipt['archive'] == handoff['logical_archive']
    parts = json.loads((directory / 'parts.json').read_bytes())
    assembly = json.loads((directory / 'assembly-readback.json').read_bytes())
    assert parts['status'] == 'PARTS_WRITTEN_AND_READ_BACK' and parts['archive'] == manifest['archive']
    assert parts['chunk_size'] == 8388480 and len(parts['parts']) == 3
    checked(directory / 'manifest.json', parts['source_manifest'])
    checked(directory / 'restore.py', parts['restorer'])
    chunks = []
    offset = 0
    for index, row in enumerate(parts['parts']):
        assert row['name'] == 'raw-evidence.tar.xz.part-' + str(index).zfill(3)
        assert type(row['offset']) is int and row['offset'] == offset and 0 < row['bytes'] <= 8388480
        if index < 2: assert row['bytes'] == 8388480
        chunks.append(checked(directory / row['name'], row))
        offset += row['bytes']
    archive_bytes = b''.join(chunks)
    chunks.clear()
    assert identity(archive_bytes, 0o644) == manifest['archive'] and offset == 17405992
    assert assembly['status'] == 'EXACT_ASSEMBLY_READBACK_PASS'
    assert assembly['byte_for_byte_compared'] is True and assembly['compared_bytes'] == offset
    assert assembly['ordered_part_count'] == 3 and assembly['restoration_process']['exit'] == 0
    assert assembly['restoration_cli_result']['status'] == 'PASS_REASSEMBLED_ARCHIVE'
    assert assembly['restoration_cli_result']['ordered_parts'] == parts['parts']
    assert receipt['publication_distribution']['ordered_parts'] == parts['parts']
    assert receipt['publication_distribution']['logical_archive_repacked'] is False
    files = manifest['files']
    seen = set()
    logical_bytes = 0
    bound_sources = {}
    reports = {}
    report_names = {'build/report.json': 'build_report', 'native/report.json': 'native_report',
                    'replay/report.json': 'replay_report'}
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode='r:xz') as archive:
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
    assert len(bound_sources) == 119 and sum(map(len, bound_sources.values())) == 1373447
    build, native, replay = (reports[n] for n in report_names)
    assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
    assert set(build['source_inputs']) == set(bound_sources)
    for name, row in build['source_inputs'].items():
        assert row['path'] == str(root / name)
        raw = bound_sources[name]
        assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
    for key in ('hia_calls', 'hia_attempts', 'hia_returns', 'original_c_calls',
                'original_c_attempts', 'original_c_returns'):
        assert native[key] == 79725
    assert receipt['ffi_attempt_return_events'] == 318900
    assert receipt['correct_hia_calls'] == 79700 and receipt['deliberately_incorrect_hia_calls'] == 25
    assert receipt['maximum_export_stack_bytes'] == 7744
    assert receipt['wrong_hweight64_full_u64_observed'] == 4294967296
    assert receipt['original_labeled_corpus']['original_rows'] == 79700
    assert receipt['original_labeled_corpus']['repeated_entry_raw_rows'] == 1668
    assert receipt['hia_compiler_attempts'] == receipt['hia_compiler_processes'] == 78
    assert receipt['native_gate_calls'] == receipt['compiled_subject_modules'] == 26
    assert receipt['export_stack_proofs'] == 104 and len(receipt['saved_observation_controls']) == 96
    assert receipt['entry_calls'] == {
        'native_linux_hweight8_v1': 3739, 'native_linux_hweight16_v1': 69019,
        'native_linux_hweight32_v1': 3483, 'native_linux_hweight64_v1': 3484}
    assert receipt['actual_C_abi'] == {
        'oracle_hweight'+str(width): {'parameters': ['unsigned-long-long64' if width==64 else 'unsigned-int32'],
            'result': 'unsigned-long64' if width==64 else 'unsigned-int32'} for width in (8,16,32,64)}
    assert receipt['observed_counts']['c_uint32_calls'] == 76241
    assert receipt['observed_counts']['c_unsigned_long64_calls'] == 3484
    assert receipt['observed_counts']['hweight8_c_upper_bits_calls'] == 2019
    assert receipt['observed_counts']['hweight16_c_upper_bits_calls'] == 1722
    assert receipt['actual_selected_domains']['native_linux_hweight8_v1']['distinct_selected_values'] == 256
    assert receipt['actual_selected_domains']['native_linux_hweight16_v1']['distinct_selected_values'] == 65536
    assert receipt['selected_hweight8_and_hweight16_domains_exhaustively_observed'] is True
    assert receipt['scalar_physical_input_domain_exhaustively_tested'] is False
    assert receipt['native_ilp32_abi_executed'] is False and receipt['fast_multiplier_branch_executed'] is False
    assert receipt['observed_counts']['hia_returns_above_u32'] == 1
    assert receipt['total_retained_c_compile_attempts'] == 4 and receipt['actual_c_compile_failures'] == 0
    assert receipt['qualified_campaign_c_compilations'] == receipt['separate_reference_preflight_c_compilations'] == 2
    assert receipt['historical_completed_preflights_rerun'] is False and receipt['historical_reports_rewritten'] is False
    audit = replay['execution_audit']
    assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts'] == 52 and audit['rejected_attempts'] == 0
    assert all(audit[k] == 0 for k in ('new_ctypes_library_loads', 'new_subject_compiler_processes',
                                     'new_subject_entry_calls'))
    assert all(replay[k] == 0 for k in ('new_subject_calls', 'new_original_c_calls', 'new_compilers',
                                      'new_library_loads', 'new_guests'))
    checked(root / 'src/linux_hweight_v1.hepta', dict(bytes=5304, mode=0o644, sha256='4734b89649c5265a8d9a0bbd17e03941f9034d17348d77b4f7574dcbcd36bb14'))
    history = json.loads((directory / 'independent-readback-history.json').read_bytes())
    assert history['status'] == 'FULL_BYTE_MODE_LIVE_READBACK_PASS'
    assert history['members'] == 24 and history['logical_bytes'] == 334778
    assert history['original_logical_archive_repacked'] is False
    assert history['qualified_source_inputs_unchanged'] == 119
    assert all(history[k] == 0 for k in ('new_compiler_calls','new_decoder_calls','new_library_loads','new_target_calls'))
    checked(directory / 'independent-readback-history.tar.gz', history['archive'])
    history_seen = set(); history_bytes = 0; history_events = {}
    with tarfile.open(directory / 'independent-readback-history.tar.gz', 'r:gz') as archive:
        for member in archive:
            name = member.name; path = PurePosixPath(name)
            assert not path.is_absolute() and '..' not in path.parts and name not in history_seen
            assert member.isfile() and not member.issparse() and name in history['files']
            raw = archive.extractfile(member).read()
            assert identity(raw, member.mode) == {k: history['files'][name][k] for k in ('bytes','sha256','mode')}
            history_seen.add(name); history_bytes += len(raw)
            if name.startswith('final/'):
                assert raw == (directory / name[len('final/'):]).read_bytes()
            if name in ('readback-r1/process.json','readback-r2/process.json'):
                history_events[name] = json.loads(raw)
            if name == 'readback-r1/stderr.txt': assert b"KeyError: 'path'" in raw
    assert history_seen == set(history['files']) and len(history_seen) == 24 and history_bytes == 334778
    assert history_events['readback-r1/process.json']['exit'] == 1
    assert history_events['readback-r2/process.json']['exit'] == 0
    assert history['first_reader']['status'] == 'FAIL' and history['final_reader']['status'] == 'PASS'
    report = dict(
        schema='heptakernel.hweight-root-publication-review.v1', status='PASS',
        supplied_publication_files=len(handoff['files']), archive=handoff['logical_archive'],
        archive_members=len(seen), archive_logical_bytes=logical_bytes,
        source_inputs=len(bound_sources), source_bytes=sum(map(len, bound_sources.values())),
        all_publication_bytes_and_modes_verified=True, all_archive_bytes_and_modes_verified=True,
        all_current_bound_sources_match_native_build=True, preserved_hia_source_bytes=5304,
        retained_hia_calls=79725, retained_original_C_calls=79725, retained_FFI_events=318900,
        retained_incorrect_variants=25, retained_maximum_stack_bytes=7744,
        retained_replay_static_decoders=52, wrong_hweight64_complete_u64=4294967296,
        retained_export_stack_proofs=104, retained_saved_observation_controls=96,
        actual_C_abi=receipt['actual_C_abi'], native_ilp32_abi_executed=False,
        historical_C_compile_attempts=2, historical_C_compile_failures=0,
        campaign_C_compile_attempts=2, campaign_C_compile_failures=0,
        new_compiler_invocations=0, new_target_calls=0, new_library_loads=0,
        new_decoder_processes=0, new_guest_executions=0,
        historical_preflights_reexecuted=False, default_runtime_adopted=False,
        publication_archive_parts=3, publication_archive_bytes=17405992,
        retained_reader_failure_attempts=1, retained_reader_history_members=24,
        retained_root_reader_failure_attempts=1,
        prior_root_reader_history=identity((directory / 'root-review-history.json').read_bytes(), 0o644),
        full_linux_acceptance='HOLD')
    for name, row in handoff['files'].items(): checked(root / name, row)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
