#!/usr/bin/env python3
"""File-only publication review for the retained original-C CRC8 campaign."""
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
    directory = root / 'validation/native-linux-crc8-v1-20261230'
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
            if member.name.startswith('build/') and member.name.endswith('/report.json'):
                saved[member.name] = json.loads(raw)
    assert seen == set(manifest['files'])
    assert len(seen) == manifest['members'] == handoff['archive_members'] == receipt['archive_members']
    assert logical == manifest['logical_bytes'] == handoff['archive_logical_bytes'] == receipt['archive_logical_bytes']
    assert len(sources) == 108 and sum(map(len,sources.values())) == 1225154
    build, native, replay = [saved[name] for name in report_names]
    assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
    assert set(build['source_inputs']) == set(sources)
    for name,row in build['source_inputs'].items():
        assert row['path'] == str(root/name)
        assert len(sources[name]) == row['bytes'] and hashlib.sha256(sources[name]).hexdigest() == row['sha256']
    for key in ['hia_calls','hia_attempts','hia_returns']:
        assert native[key] == 5414
    for key in ['original_c_calls','original_c_attempts','original_c_returns']:
        assert native[key] == 5152
    assert (replay['replayed_hia_calls'], replay['replayed_original_c_calls']) == (5414,5152)
    numbers = dict(ffi_attempt_return_events=21132,correct_hia_calls=5405,
        deliberately_incorrect_hia_calls=9,hia_compiler_attempts=30,hia_compiler_processes=30,
        compiled_subject_modules=10,native_gate_calls=10,export_stack_proofs=30,
        maximum_export_stack_bytes=9904,actual_original_C_void_returns=581,
        actual_original_C_byte_returns=4571,persistent_calls=20,persistent_transitions=19,
        caller_byte_assignments=4,both_called_different_crc_inputs=4,
        pre_call_carry_state_divergent_calls=10,raw_null_hia_calls=190,raw_null_original_C_calls=0)
    for key,value in numbers.items():
        assert receipt[key] == value, key
    controls=[row for group in receipt['saved_observation_controls'] for row in group]
    assert len(controls)==85 and all(row['rejection']=='ValueError' for row in controls)
    assert sum(row['kind']=='saved-record' for row in controls)==71
    assert sum(row['kind']=='ffi-event' for row in controls)==14
    assert receipt['actual_C_abi'] == {
        'oracle_crc8':dict(parameters=['const-void-pointer','const-void-pointer','unsigned-size_t64','unsigned-char8'],result='unsigned-char8'),
        'oracle_crc8_populate_msb':dict(parameters=['void-pointer','unsigned-char8'],result='void'),
        'oracle_crc8_populate_lsb':dict(parameters=['void-pointer','unsigned-char8'],result='void')}
    assert receipt['actual_wide_incorrect_HIA_return'] == 4294967540
    assert receipt['corresponding_original_C_return'] == 244
    assert receipt['HIA_observed_returns_are_never_masked'] is True
    assert set(receipt['export_stacks']) == set(build['builds'])
    for variant,row in build['builds'].items():
        name='build/'+variant+'/report.json'
        assert (manifest['files'][name]['bytes'],manifest['files'][name]['sha256']) == (row['bytes'],row['sha256'])
        assert receipt['export_stacks'][variant] == saved[name]['stack']
        assert independent['stack_proofs_read'][variant] == {key:value['required_stack_bytes'] for key,value in saved[name]['stack'].items()}
    audit = replay['execution_audit']
    assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts'] == 30 and audit['rejected_attempts'] == 0
    assert all(audit[k] == 0 for k in ['new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'])
    assert all(replay[k] == 0 for k in ['new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'])
    checked(root/'src/linux_crc8_v1.hepta',dict(bytes=10549,mode=0o644,
        sha256='fb1bd4d8f33e53264598cb1b645ff119331410e1a640517112527fbc58a284b9'))
    assert len(independent['qualification_source_inputs']) == 108
    assert independent['qualification_source_inputs'] == build['source_inputs']
    for key in ['new_HIA_calls','new_compilers','new_decoders','new_guests','new_library_loads','new_original_C_calls','independent_new_stack_decoders']:
        assert independent[key] == 0
    assert independent['rejected_execution_events'] == []
    ar = independent['archive_readback']
    assert ar['archive'] == manifest['archive'] and ar['members']==len(seen) and ar['logical_bytes']==logical
    assert ar['all_members_matched_live_originals'] is True and ar['exact_member_byte_and_mode_readback'] is True
    checked(directory/'independent-readback.py',{**independent['independent_reader'],'mode':0o644})
    checked(directory/'receipt.json',ar['summary'])
    for key,value in dict(hia_calls=5414,original_c_calls=5152,void_c_calls=581,byte_c_calls=4571,
                          persistent_calls=20,persistent_transitions=19,carry_inputs_divergent_calls=4,
                          carry_state_divergent_calls=10,raw_pointer_calls=190).items():
        assert independent['counts'][key]==value
    history=json.loads((directory/'independent-postpack-history.json').read_bytes())
    history_bytes=checked(directory/'independent-postpack-history.tar.xz',history['archive'])
    assert history['status']=='EXACT_BYTES_AND_MODES_READBACK_PASS'
    assert history['failed_attempts']==history['successful_final_attempts']==1
    assert history['original_qualification_archive_repacked'] is False and history['qualification_sources_modified'] is False
    assert history['original_whole_record_reader_first_attempt_pass'] is True
    assert history['qualification_archive']=={key:manifest['archive'][key] for key in ['bytes','sha256']}
    checked(directory/'independent-readback.py',history['final_readback']['reader'])
    checked(directory/'independent-readback.json',history['final_readback']['report'])
    history_seen=set();history_logical=0
    with tarfile.open(fileobj=io.BytesIO(history_bytes),mode='r:xz') as archive:
        for member in archive:
            path=PurePosixPath(member.name)
            assert not path.is_absolute() and '..' not in path.parts and member.isfile() and not member.issparse()
            assert member.name not in history_seen and member.name in history['files']
            raw=archive.extractfile(member).read();row=history['files'][member.name]
            assert identity(raw,member.mode)=={key:row[key] for key in ['bytes','mode','sha256']}
            history_seen.add(member.name);history_logical+=len(raw)
    assert history_seen==set(history['files']) and len(history_seen)==history['members']==21
    assert history_logical==history['logical_bytes']==472697
    for value in [receipt,manifest,independent]:
        assert value['full_linux_acceptance']=='HOLD'
    assert receipt['default_runtime_adopted'] is manifest['default_runtime_adopted'] is False
    result=dict(schema='heptakernel.crc8-root-publication-review.v1',status='PASS',
        supplied_publication_files=len(handoff['files']),archive=manifest['archive'],archive_members=len(seen),
        archive_logical_bytes=logical,source_inputs=108,source_bytes=1225154,
        all_publication_bytes_and_modes_verified=True,all_archive_bytes_and_modes_verified=True,
        all_current_bound_sources_match_native_build=True,preserved_hia_source_bytes=10549,
        retained_hia_calls=5414,retained_original_C_calls=5152,retained_FFI_events=21132,
        retained_incorrect_variants=9,retained_maximum_stack_bytes=9904,
        retained_replay_static_decoders=30,retained_export_stack_proofs=30,
        retained_saved_observation_controls=85,retained_C_void_calls=581,retained_C_byte_calls=4571,
        retained_persistent_calls=20,retained_transitions=19,retained_caller_updates=4,
        retained_pre_call_carry_divergences=10,retained_actual_different_CRC_arguments=4,
        retained_wrong_HIA_full_u64_return=4294967540,retained_corresponding_C_return=244,
        preserved_postpack_external_reader_failures=1,postpack_history_members=21,
        actual_C_abi=receipt['actual_C_abi'],publication_archive_parts=len(parts['parts']),
        publication_archive_bytes=len(raw_archive),new_compiler_invocations=0,new_target_calls=0,
        new_library_loads=0,new_decoder_processes=0,new_guest_executions=0,
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    for name,row in handoff['files'].items():checked(root/name,row)
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',output=str(args.output),**identity(args.output.read_bytes()))))


if __name__=='__main__':main()
