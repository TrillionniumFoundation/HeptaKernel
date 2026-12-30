#!/usr/bin/env python3
"""Verify retained GCD publication bytes without invoking target or decoder code."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile


def deny_execution(event, args):
    if event.startswith(('subprocess.', 'ctypes.', 'socket.')) or event in (
            'os.system', 'os.posix_spawn', 'os.fork', 'os.exec'):
        raise RuntimeError('File-only publication review: ' + event)


sys.addaudithook(deny_execution)


def identity(raw, mode=0o644):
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
    directory = root / 'validation/native-linux-gcd-v2-20261230'
    handoff = json.loads(args.handoff.read_bytes())
    assert handoff['status'] == 'READY_FOR_ROOT_PUBLICATION'
    assert len(handoff['files']) == 21
    for name, row in handoff['files'].items():
        checked(root / name, row)
    manifest = json.loads((directory / 'manifest.json').read_bytes())
    receipt = json.loads((directory / 'receipt.json').read_bytes())
    independent = json.loads((directory / 'independent-readback.json').read_bytes())
    parts = json.loads((directory / 'parts.json').read_bytes())
    assembly = json.loads((directory / 'assembly-readback.json').read_bytes())
    assert manifest['status'] == 'ARCHIVE_READBACK_PASS'
    assert receipt['status'] == 'NATIVE_AND_AUDITED_REPLAY_PASS'
    assert independent['status'] == 'PASS'
    expected_archive = dict(bytes=20351404, mode=0o644,
        sha256='46fda0b4d2d5c0c816a72edee7b903877c2b73d89dc0f56bd2a94ea50d7ef5dd')
    assert manifest['archive'] == receipt['archive'] == parts['archive'] == expected_archive
    assert parts['status'] == 'PARTS_WRITTEN_AND_READ_BACK'
    assert parts['chunk_size'] == 8388480 and len(parts['parts']) == 3
    checked(directory / 'manifest.json', parts['source_manifest'])
    checked(directory / 'restore.py', parts['restorer'])
    chunks = []
    offset = 0
    for index, row in enumerate(parts['parts']):
        assert row['name'] == 'raw-evidence.tar.xz.part-' + str(index).zfill(3)
        assert type(row['offset']) is int and row['offset'] == offset
        assert 0 < row['bytes'] <= 8388480
        if index < 2:
            assert row['bytes'] == 8388480
        chunks.append(checked(directory / row['name'], row))
        offset += row['bytes']
    archive_bytes = b''.join(chunks)
    assert identity(archive_bytes) == expected_archive and offset == 20351404
    assert assembly['status'] == 'EXACT_ASSEMBLY_READBACK_PASS'
    assert assembly['byte_for_byte_compared'] is True and assembly['compared_bytes'] == offset
    assert assembly['restoration_process']['exit'] == 0
    assert assembly['restoration_cli_result']['status'] == 'PASS_REASSEMBLED_ARCHIVE'
    assert assembly['restoration_cli_result']['ordered_parts'] == parts['parts']
    assert receipt['publication_distribution']['ordered_parts'] == parts['parts']
    assert receipt['publication_distribution']['logical_archive_repacked'] is False
    files = manifest['files']
    seen = set()
    logical_bytes = 0
    sources = {}
    saved = {}
    report_names = {'build/report.json': 'build_report', 'native/report.json': 'native_report',
                    'replay/report.json': 'replay_report', 'failed-build/report.json': 'failed_r1_build_report'}
    retained_json = set(report_names) | {'independent-observations/report.json'}
    for run in ['r2', 'r3', 'r4']:
        retained_json.add('independent-history/generation5/gcd-v2-independent-observations-' + run + '/process.json')
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode='r:xz') as archive:
        for member in archive:
            name = member.name
            path = PurePosixPath(name)
            assert not path.is_absolute() and '..' not in path.parts
            assert member.isfile() and not member.issparse() and name not in seen and name in files
            raw = archive.extractfile(member).read()
            assert identity(raw, member.mode) == files[name], name
            seen.add(name)
            logical_bytes += len(raw)
            if name.startswith('bound-source/'):
                rel = name[len('bound-source/'):]
                checked(root / rel, files[name])
                sources[rel] = raw
            if name in retained_json:
                saved[name] = json.loads(raw)
            if name in report_names:
                assert files[name] == receipt[report_names[name]], name
    assert seen == set(files) and len(seen) == manifest['members'] == receipt['archive_members'] == 2716
    assert logical_bytes == manifest['logical_bytes'] == receipt['archive_logical_bytes'] == 96446251
    assert len(sources) == receipt['bound_source_inputs'] == 122
    assert sum(map(len, sources.values())) == receipt['bound_source_bytes'] == 1514435
    build, native, replay = (saved[n] for n in list(report_names)[:3])
    assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
    assert set(build['source_inputs']) == set(sources)
    for name, row in build['source_inputs'].items():
        raw = sources[name]
        assert row['path'] == str(root / name)
        assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256']
    for key in ['hia_calls', 'hia_attempts', 'hia_returns', 'original_c_calls', 'original_c_attempts', 'original_c_returns']:
        assert native[key] == 14913
    assert replay['replayed_hia_calls'] == replay['replayed_original_c_calls'] == 14913
    assert receipt['ffi_attempt_return_events'] == 59652
    assert receipt['correct_hia_calls'] == 14880 and receipt['deliberately_incorrect_hia_calls'] == 33
    assert receipt['hia_compiler_attempts'] == receipt['hia_compiler_processes'] == 102
    assert receipt['compiled_subject_modules'] == receipt['native_gate_calls'] == 34
    assert receipt['export_stack_proofs'] == 68 and receipt['maximum_export_stack_bytes'] == 10000
    assert len(receipt['saved_observation_controls']) == 113
    assert receipt['entry_calls'] == {'native_linux_gcd32_v1': 7232, 'native_linux_gcd64_v1': 7681}
    assert receipt['correct_export_stack_bytes'] == {'native_linux_gcd32_v1': 9904, 'native_linux_gcd64_v1': 9904}
    assert receipt['actual_C_abi'] == {
        'oracle_gcd' + str(w): {'parameters': ['unsigned-long64', 'unsigned-long64'], 'result': 'unsigned-long64'}
        for w in [32, 64]}
    assert receipt['original_labeled_corpus']['original_rows'] == 14880
    assert receipt['original_labeled_corpus']['repeated_entry_raw_pairs'] == 166
    assert receipt['added_wrong_full_u64_observed'] == 4294967296
    assert receipt['actual_r1_compiler_attempts'] == 34 and receipt['completed_r1_compiler_processes'] == 33
    assert receipt['failed_r1_compiler_attempts'] == 1 and receipt['r1_subject_calls'] == 0
    assert receipt['total_actual_hia_compiler_attempts'] == 136
    assert receipt['total_completed_hia_compiler_processes'] == 135
    assert receipt['total_retained_c_compile_attempts'] == 4 and receipt['actual_c_compile_failures'] == 0
    assert receipt['qualified_campaign_c_compilations'] == receipt['separate_reference_preflight_c_compilations'] == 2
    adaptations = receipt['native_mutation_adaptations']
    assert adaptations == build['native_mutation_adaptations'] == manifest['native_mutation_adaptations']
    assert len(adaptations) == 2
    for name, row in adaptations.items():
        assert row['removed_blocks'] == ['subtract', 'correct', 'finish']
        assert row['original_subject']['bytes'] == 6459 and row['native_subject']['bytes'] == 5691
        assert row['reachable_instructions_unchanged'] and row['other_export_unchanged']
        assert row['wrong_return_u64'] == 9
    audit = replay['execution_audit']
    assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts'] == 68 and audit['rejected_attempts'] == 0
    assert all(audit[k] == 0 for k in ['new_ctypes_library_loads', 'new_subject_compiler_processes', 'new_subject_entry_calls'])
    assert all(replay[k] == 0 for k in ['new_subject_calls', 'new_original_c_calls', 'new_compilers', 'new_library_loads', 'new_guests'])
    checked(root / 'src/linux_gcd_v1.hepta', dict(bytes=6487, mode=0o644,
        sha256='0cc3571a4d6618efb7d39ee5e3bbaa39db27717b18a4a69040c22fab0974a442'))
    assert manifest['loss_documentation'] in files
    assert manifest['uncheckpointed_generation4_delta_preflight_raw_lost'] is True
    assert receipt['uncheckpointed_generation4_delta_preflight_raw_lost'] is True
    assert receipt['historical_completed_preflights_rerun'] is False and receipt['historical_reports_rewritten'] is False
    assert len(independent['external_reader_failure_history']) == 2
    for run, code in [('r2', 1), ('r3', 1), ('r4', 0)]:
        assert saved['independent-history/generation5/gcd-v2-independent-observations-' + run + '/process.json']['exit'] == code
    assert saved['independent-observations/report.json']['status'] == 'PASS'
    assert independent['source_inputs'] == 122 and independent['historical_reports_modified'] is False
    for key, value in independent['independent_reader_execution_audit'].items():
        assert value == ([] if key == 'rejected_attempts' else 0)
    assert independent['archive']['members'] == 2716 and independent['archive']['logical_bytes'] == 96446251
    assert independent['archive']['sha256'] == expected_archive['sha256']
    checked(directory / 'independent-readback.py', {**independent['reader'], 'mode': 0o644})
    checked(directory / 'receipt.json', {**independent['published_summary'], 'mode': 0o644})
    for obj in [receipt, manifest, independent]:
        assert obj['native_ilp32_abi_executed'] is False and obj['default_runtime_adopted'] is False
        assert obj['full_linux_acceptance'] == 'HOLD'
    history_path = directory / 'root-review-history.json'
    history = json.loads(history_path.read_bytes())
    assert history['status'] == 'PRESERVED_EXTERNAL_READER_SCHEMA_FAILURE'
    assert history['qualification_inputs_modified'] is False
    for item in history['original_files'].values():
        assert identity(item['text'].encode()) == item['identity']
    assert json.loads(history['original_files']['process.json']['text'])['exit'] == 1
    assert 'FROZEN_PUBLICATION_HANDOFF_PASS' in history['original_files']['stderr.txt']['text']
    result = dict(schema='heptakernel.gcd-root-publication-review.v1', status='PASS',
        supplied_publication_files=21, archive=expected_archive, archive_members=2716,
        archive_logical_bytes=logical_bytes, source_inputs=122, source_bytes=1514435,
        all_publication_bytes_and_modes_verified=True, all_archive_bytes_and_modes_verified=True,
        all_current_bound_sources_match_native_build=True, preserved_hia_source_bytes=6487,
        retained_hia_calls=14913, retained_original_C_calls=14913, retained_FFI_events=59652,
        retained_incorrect_variants=33, retained_maximum_stack_bytes=10000,
        retained_replay_static_decoders=68, retained_export_stack_proofs=68,
        retained_saved_observation_controls=113, retained_compiler_refusals=1,
        retained_file_only_reader_failures=2, retained_root_reader_failure_attempts=1,
        prior_root_reader_history=identity(history_path.read_bytes()), native_mutation_adaptations=adaptations,
        generation4_delta_preflight_raw_loss_disclosed=True,
        actual_C_abi=receipt['actual_C_abi'], native_ilp32_abi_executed=False,
        publication_archive_parts=3, publication_archive_bytes=20351404,
        new_compiler_invocations=0, new_target_calls=0, new_library_loads=0,
        new_decoder_processes=0, new_guest_executions=0, historical_preflights_reexecuted=False,
        default_runtime_adopted=False, full_linux_acceptance='HOLD')
    for name, row in handoff['files'].items():
        checked(root / name, row)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'status': result['status'], 'output': str(args.output), **identity(args.output.read_bytes())}))


if __name__ == '__main__':
    main()
