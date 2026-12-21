#!/usr/bin/env python3
"""Verify the complete uname evidence archive without new native execution."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import sys
import tarfile
import tempfile

ARCHIVE = 'HeptaKernel_Uname64_Native_Evidence_20261221_279157.tar.xz'
ARCHIVE_BYTES = 1182820
ARCHIVE_SHA = '95595e54bac4a78a2bd4f93be206f58bb62c55b30f79c1f7a0a5134fa22aaefe'
TAR_BYTES = 13844480
TAR_SHA = '8f5d94a6153b627177bbdd5a5d5bba8717088df60f06f41200fe2ce92935aa07'
MANIFEST_SHA = 'a1933ea5a8c48b0dd0fb9ec974d188f457b0fc549ed3a7d4a53443cbce7e6399'
BASE = '/home/qian-qi/heptakernel-279157f5dc56/'


def check(value,message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def verify(path,source_root=None):
    path = Path(path).resolve()
    compressed = path.read_bytes()
    check(len(compressed) == ARCHIVE_BYTES and sha(compressed) == ARCHIVE_SHA,
          'archive identity differs')
    raw = lzma.decompress(compressed)
    check(len(raw) == TAR_BYTES and sha(raw) == TAR_SHA,'complete tar stream differs')
    payloads = {}
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as archive:
        members = archive.getmembers()
        check(len(members) == 291 and len({m.name for m in members}) == 291,
              'archive member count/uniqueness differs')
        check(all(m.isfile() and not m.issym() and not m.islnk() for m in members),
              'archive contains nonordinary member')
        manifest_raw = archive.extractfile('manifest.json').read()
        check(sha(manifest_raw) == MANIFEST_SHA,'manifest identity differs')
        manifest = json.loads(manifest_raw)
        files = manifest['files']
        check(manifest['schema'] == 'heptakernel.uname64-evidence-manifest.v1' and
              manifest['file_count'] == len(files) == 290 and manifest['payload_bytes'] == 13353859,
              'manifest shape differs')
        check({m.name for m in members} == {'manifest.json'}|set(files),
              'extra or missing archive members')
        for member in members:
            parts = PurePosixPath(member.name).parts
            check(parts and not member.name.startswith('/') and '..' not in parts,
                  'unsafe member path')
            data = archive.extractfile(member).read()
            if member.name == 'manifest.json':
                check(data == manifest_raw,'manifest readback differs')
                continue
            row = files[member.name]
            check(member.name == 'payload/'+row['path'].lstrip('/') and
                  row['path'].startswith('/') and member.size == row['bytes'] == len(data) and
                  sha(data) == row['sha256'] and member.mode == row['mode'],
                  'member bytes/path/mode differs: '+member.name)
            payloads[row['path']] = data
    check(sum(len(value) for value in payloads.values()) == 13353859,'payload byte total differs')
    def get(relative):
        return payloads[BASE+relative]
    def read(relative):
        return json.loads(get(relative))
    top = read('uname64-native-r1/report.json')
    check(sha(get('uname64-native-r1/report.json')) ==
          '399521f094bb2fcbc18cd14c1d2bef321c2c6639f0126caed5e374f79f5e239a',
          'original native report differs')
    execution = read('uname64-prepare-r1/report.json')
    check(execution['status'] == 'PASS' and len(execution['stages']) == 4 and
          all(row['status'] == 'PASS' and row['returncode'] == 0 for row in execution['stages']),
          'original execution stages did not pass')
    terminal = read('uname64-evidence-r1/connector-completion.json')['terminal']
    check(terminal['job_id'] == '1a29a6b3a3e-d253-5d8b' and terminal['state'] == 'succeeded' and
          terminal['exit_code'] == 0 and terminal['cancelled'] is False and
          terminal['timed_out'] is False,'authoritative original terminal state differs')
    guard = read('uname64-native-r1/protected/report.json')
    check(top['status'] == guard['status'] == 'PASS' and
          top['native_owner_calls'] == 4756 and top['ordinary_counts']['native_calls'] == 4730 and
          guard['native_calls_attempted'] == guard['native_calls_completed'] == 26 and
          top['guest_executions'] == 0 and top['runtime_qualified'] is False and
          top['full_linux_acceptance'] == 'HOLD' and
          top['linux_efault_atomicity_asserted'] is False,'original observation scope differs')
    snapshot = get('uname64-native-r1/linux-reference/snapshot.bin')
    check(len(snapshot) == 390 and sha(snapshot) ==
          '1aff81359e73919cfdb7df1308b6d06b9ee706af5bf982cbb17e3a0f057123c5',
          'original Linux snapshot differs')
    build = read('uname64-native-r1/native/report.json')
    source = read('uname64-prepare-r1/source-manifest.json')
    check(len(build['source_inputs']) == source['files'] == len(source['source_files']) == 106,
          'source input count differs')
    check(set(build['source_inputs']) == set(source['source_files']),'source input inventory differs')
    for relative,row in source['source_files'].items():
        data = get('uname64-source-r1/'+relative)
        archived = get('uname64-native-r1/native/inputs/'+relative)
        check(data == archived and len(data) == row['bytes'] and sha(data) == row['sha256'] and
              row == {key:build['source_inputs'][relative][key] for key in ('bytes','sha256')},
              'source/archived source binding differs: '+relative)
    result = dict(schema='heptakernel.uname64-local-evidence-readback.v1',status='PASS',
        archive=dict(path=str(path),bytes=len(compressed),sha256=sha(compressed)),
        tar_bytes=len(raw),tar_sha256=sha(raw),manifest_sha256=sha(manifest_raw),
        members=291,payload_files=290,payload_bytes=13353859,source_files=106,
        complete_member_bytes_verified=True,original_native_calls=4756,original_linux_calls=14,
        original_guest_executions=0,new_native_calls=0,new_compiler_invocations=0,new_guest_executions=0,
        original_qualification_loader_replayed=False,original_paths_rewritten=False,
        compiler_payloads_external=True,host_tools_external=True,full_linux_acceptance='HOLD')
    if source_root is not None:
        source_root = Path(source_root).resolve()
        for relative,row in source['source_files'].items():
            candidate = source_root/relative
            check(candidate.is_file() and not candidate.is_symlink(),'current source absent/aliased')
            data = candidate.read_bytes()
            check(len(data) == row['bytes'] and sha(data) == row['sha256'],
                  'current source differs: '+relative)
        sys.path[:0] = [str(source_root/'tests'),str(source_root/'tools')]
        import test_x86_uname64 as replay
        check(Path(replay.__file__).resolve() == source_root/'tests/test_x86_uname64.py',
              'replay module origin differs')
        observed_snapshot = replay.validate_linux(read('uname64-native-r1/linux-reference/execute.stdout'))
        check(observed_snapshot == snapshot,'full original Linux reference differs')
        with tempfile.TemporaryDirectory(prefix='uname64-saved-readback-') as directory:
            directory = Path(directory)
            ordinary = directory/'ordinary.jsonl.gz'
            protected = directory/'protected.jsonl.gz'
            ordinary.write_bytes(get('uname64-native-r1/ordinary.jsonl.gz'))
            protected.write_bytes(get('uname64-native-r1/protected/trace.jsonl.gz'))
            ordinary_replay = replay.replay_trace(ordinary,snapshot)
            protected_replay = replay.replay_trace(protected,snapshot,protected=True)
            replay.check_replay_counts(top['ordinary_counts'],ordinary_replay)
            replay.check_replay_counts(guard['counts'],protected_replay)
        result.update(current_source_root=str(source_root),current_sources_byte_equal=True,
                      ordinary_replay=ordinary_replay,protected_replay=protected_replay,
                      all_4756_complete_observation_pairs_replayed=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,default=Path(__file__).with_name(ARCHIVE))
    parser.add_argument('--archive-only',action='store_true',required=True)
    parser.add_argument('--source-root',type=Path)
    args = parser.parse_args()
    check(not sys.flags.optimize and __debug__,'assertions must be enabled')
    print(json.dumps(verify(args.archive,args.source_root),sort_keys=True,indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

