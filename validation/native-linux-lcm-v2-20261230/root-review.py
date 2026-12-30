#!/usr/bin/env python3
"""File-only publication review for the retained original-C LCM campaign."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile


def deny(event, args):
    if event.startswith(('subprocess.', 'ctypes.', 'socket.')) or event in ('os.system','os.exec','os.fork','os.posix_spawn'):
        raise RuntimeError('Publication review is file-only: ' + event)


sys.addaudithook(deny)


def identity(raw, mode=0o644):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), mode=mode)


def checked(path, expected):
    st = path.lstat()
    assert stat.S_ISREG(st.st_mode) and not path.is_symlink(), path
    raw = path.read_bytes()
    actual = identity(raw, stat.S_IMODE(st.st_mode))
    assert all(actual[k] == expected[k] for k in actual), str(path)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--handoff', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    directory = root / 'validation/native-linux-lcm-v2-20261230'
    handoff = json.loads(args.handoff.read_bytes())
    assert handoff['status'] == 'READY_FOR_ROOT_PUBLICATION'
    for name, row in handoff['files'].items():
        checked(root / name, row)
    manifest = json.loads((directory/'manifest.json').read_bytes())
    receipt = json.loads((directory/'receipt.json').read_bytes())
    independent = json.loads((directory/'independent-readback.json').read_bytes())
    parts = json.loads((directory/'parts.json').read_bytes())
    assembly = json.loads((directory/'assembly-readback.json').read_bytes())
    assert manifest['status'] == 'ARCHIVE_READBACK_PASS'
    assert receipt['status'] == 'NATIVE_AND_AUDITED_REPLAY_PASS'
    assert independent['status'] == 'PASS'
    assert parts['status'] == 'PARTS_WRITTEN_AND_READ_BACK'
    assert manifest['archive'] == receipt['archive'] == parts['archive'] == handoff['full_logical_archive']
    checked(directory/'manifest.json', parts['source_manifest'])
    checked(directory/'restore.py', parts['restorer'])
    assert parts['chunk_size'] == 8388480
    offset = 0
    chunks = []
    for index, row in enumerate(parts['parts']):
        assert row['name'] == 'raw-evidence.tar.xz.part-' + str(index).zfill(3)
        assert type(row['offset']) is int and row['offset'] == offset
        assert 0 < row['bytes'] <= 8388480
        if index + 1 < len(parts['parts']):
            assert row['bytes'] == 8388480
        chunks.append(checked(directory/row['name'], row)); offset += row['bytes']
    raw_archive = b''.join(chunks)
    assert identity(raw_archive) == manifest['archive'] and offset == len(raw_archive)
    assert assembly['status'] == 'EXACT_ASSEMBLY_READBACK_PASS'
    assert assembly['byte_for_byte_compared'] is True and assembly['compared_bytes'] == offset
    assert assembly['restoration_process']['exit'] == 0
    assert assembly['restoration_cli_result']['status'] == 'PASS_REASSEMBLED_ARCHIVE'
    assert assembly['restoration_cli_result']['ordered_parts'] == parts['parts']
    assert receipt['publication_distribution']['ordered_parts'] == parts['parts']
    assert receipt['publication_distribution']['logical_archive_repacked'] is False
    seen = set(); logical = 0; sources = {}; saved = {}
    report_names = {'build/report.json':'build_report', 'native/report.json':'native_report',
                    'replay/report.json':'replay_report'}
    with tarfile.open(fileobj=io.BytesIO(raw_archive), mode='r:xz') as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            assert not path.is_absolute() and '..' not in path.parts
            assert member.isfile() and not member.issparse() and member.name not in seen
            assert member.name in manifest['files']
            raw = archive.extractfile(member).read()
            assert identity(raw, member.mode) == manifest['files'][member.name]
            seen.add(member.name); logical += len(raw)
            if member.name.startswith('bound-source/'):
                rel = member.name[len('bound-source/'):]
                checked(root/rel, manifest['files'][member.name]); sources[rel] = raw
            if member.name in report_names:
                assert manifest['files'][member.name] == receipt[report_names[member.name]]
                saved[member.name] = json.loads(raw)
    assert seen == set(manifest['files'])
    assert len(seen) == manifest['members'] == handoff['archive_members'] == receipt['archive_members']
    assert logical == manifest['logical_bytes'] == handoff['archive_logical_bytes'] == receipt['archive_logical_bytes']
    assert len(sources) == 129 and sum(map(len,sources.values())) == 1620466
    build, native, replay = [saved[name] for name in report_names]
    assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
    assert set(build['source_inputs']) == set(sources)
    for name,row in build['source_inputs'].items():
        assert row['path'] == str(root/name)
        assert len(sources[name]) == row['bytes'] and hashlib.sha256(sources[name]).hexdigest() == row['sha256']
    for key in ['hia_calls','hia_attempts','hia_returns','original_c_calls','original_c_attempts','original_c_returns']:
        assert native[key] == 29803
    assert native['numeric32_correct_full_c_projection_calls'] == 5554
    assert replay['replayed_hia_calls'] == replay['replayed_original_c_calls'] == 29803
    assert receipt['ffi_attempt_return_events'] == 119212
    assert receipt['correct_hia_calls'] == 29760 and receipt['deliberately_incorrect_hia_calls'] == 43
    assert receipt['hia_compiler_attempts'] == receipt['hia_compiler_processes'] == 132
    assert receipt['compiled_subject_modules'] == receipt['native_gate_calls'] == 44
    assert receipt['export_stack_proofs'] == 176 and receipt['maximum_export_stack_bytes'] == 15232
    assert len(receipt['saved_observation_controls']) == 136
    assert receipt['actual_C_abi'] == {
        name:dict(parameters=['unsigned-long64','unsigned-long64'],result='unsigned-long64')
        for name in ['oracle_lcm32','oracle_lcm64','oracle_lcm_not_zero32','oracle_lcm_not_zero64']}
    assert receipt['entry_calls'] == {'native_linux_lcm32_v1':7229, 'native_linux_lcm64_v1':7682,
        'native_linux_lcm_not_zero32_v1':7222, 'native_linux_lcm_not_zero64_v1':7670}
    assert receipt['original_labeled_corpus']['original_rows'] == 29760
    assert receipt['original_labeled_corpus']['repeated_entry_raw_pairs'] == 332
    audit = replay['execution_audit']
    assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts'] == 88 and audit['rejected_attempts'] == 0
    assert all(audit[k] == 0 for k in ['new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'])
    assert all(replay[k] == 0 for k in ['new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'])
    checked(root/'src/linux_lcm_v1.hepta', dict(bytes=12355,mode=0o644,
        sha256='46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995'))
    assert independent['source_inputs'] == 129
    for key,value in independent['independent_reader_execution_audit'].items():
        assert value == ([] if key == 'rejected_attempts' else 0)
    assert independent['archive']['members'] == len(seen) and independent['archive']['logical_bytes'] == logical
    assert independent['archive']['sha256'] == manifest['archive']['sha256']
    checked(directory/'independent-readback.py', {**independent['reader'],'mode':0o644})
    checked(directory/'receipt.json', {**independent['published_summary'],'mode':0o644})
    for value in [receipt, manifest, independent]:
        assert value['native_ilp32_abi_executed'] is False and value['default_runtime_adopted'] is False
        assert value['full_linux_acceptance'] == 'HOLD'
    result = dict(schema='heptakernel.lcm-root-publication-review.v1',status='PASS',
        supplied_publication_files=len(handoff['files']),archive=manifest['archive'],archive_members=len(seen),
        archive_logical_bytes=logical,source_inputs=129,source_bytes=1620466,
        all_publication_bytes_and_modes_verified=True,all_archive_bytes_and_modes_verified=True,
        all_current_bound_sources_match_native_build=True,preserved_hia_source_bytes=12355,
        retained_hia_calls=29803,retained_original_C_calls=29803,retained_FFI_events=119212,
        retained_incorrect_variants=43,retained_maximum_stack_bytes=15232,
        retained_replay_static_decoders=88,retained_export_stack_proofs=176,
        retained_saved_observation_controls=136,retained_correct_numeric32_full_C_differences=5554,
        actual_C_abi=receipt['actual_C_abi'],native_ilp32_abi_executed=False,
        publication_archive_parts=len(parts['parts']),publication_archive_bytes=len(raw_archive),
        new_compiler_invocations=0,new_target_calls=0,new_library_loads=0,
        new_decoder_processes=0,new_guest_executions=0,default_runtime_adopted=False,
        full_linux_acceptance='HOLD')
    for name,row in handoff['files'].items():
        checked(root/name,row)
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',output=str(args.output),**identity(args.output.read_bytes()))))


if __name__=='__main__':main()
