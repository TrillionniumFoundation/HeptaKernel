#!/usr/bin/env python3
"""Preserve failed native attempts with a complete verified member manifest."""
from pathlib import Path
import hashlib
import io
import json
import os
import tarfile
import time

BASE = Path(__file__).resolve().parent
WORK = BASE.parent
DESTINATION = BASE / 'stopped-native-attempt-archives-recovery-r1'
DESTINATION.mkdir(exist_ok=False)
ATTEMPTS = [
    ('frozen096-missing-reference-r1', WORK / 'HeptaKernel-native102/build/native102-local-r1',
     BASE / 'native102-execution.log', None),
    ('frozen096-sigkill-r2', WORK / 'HeptaKernel-native102/build/native102-local-r2',
     BASE / 'native102-execution-r2.log', BASE / 'run_native102.py'),
    ('published08-sigkill-r1', WORK / 'HeptaKernel-native08/build/native102-published08-local-r1',
     BASE / 'native08-execution-r1.log', BASE / 'run_native08.py'),
]


def digest_stream(stream):
    h, count = hashlib.sha256(), 0
    for block in iter(lambda: stream.read(1048576), b''):
        h.update(block)
        count += len(block)
    return dict(bytes=count, sha256=h.hexdigest())


def identity(path):
    with path.open('rb') as stream:
        return digest_stream(stream)


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


summary = dict(schema='local-native-stopped-attempt-custody.v1', status='RUNNING',
               attempts=[], original_build_outcomes_preserved=True,
               full_linux_acceptance='HOLD', runtime_qualified=False,
               original_outputs_removed=False)
write(DESTINATION / 'report.json', summary)
try:
    for name, directory, log, driver in ATTEMPTS:
        started = time.monotonic()
        execution = json.loads((directory / 'execution.json').read_bytes())
        assert execution['status'] == 'FAIL'
        if 'sigkill' in name:
            assert execution['stages'][-1]['exit_code'] == -9
        sources = {}
        for path in sorted(directory.rglob('*')):
            assert not path.is_symlink(), path
            if path.is_file():
                sources['output/' + str(path.relative_to(directory))] = path
        sources['orchestration/driver.log'] = log
        if driver is not None:
            sources['orchestration/driver.py'] = driver
        for item in ('producer-profiles.json', 'execution-environment.json'):
            sources['orchestration/' + item] = BASE / item
        manifest = dict(schema='local-stopped-native-attempt-members.v1', attempt=name,
                        source_commit=execution['source_commit'], original_status='FAIL',
                        stages=execution['stages'], members={})
        for member, path in sources.items():
            assert path.is_file() and not path.is_symlink(), path
            manifest['members'][member] = {**identity(path), 'source_path': str(path)}
        raw = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
        (DESTINATION / (name + '.manifest.json')).write_bytes(raw)
        available = os.statvfs(DESTINATION)
        expected_bytes = sum(row['bytes'] for row in manifest['members'].values())
        assert available.f_bavail * available.f_frsize > expected_bytes + 32 * 1024 * 1024
        archive = DESTINATION / (name + '.tar.gz')
        print(json.dumps(dict(event='archive-started', attempt=name, members=len(sources), bytes=expected_bytes)), flush=True)
        with tarfile.open(archive, 'w:gz', format=tarfile.PAX_FORMAT, compresslevel=6) as tar:
            info = tarfile.TarInfo('MANIFEST.json')
            info.size = len(raw)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(raw))
            for member, path in sources.items():
                tar.add(path, arcname=member, recursive=False)
        seen = set()
        with tarfile.open(archive, 'r:gz') as tar:
            for member in tar:
                assert member.isfile() and member.name not in seen
                seen.add(member.name)
                with tar.extractfile(member) as stream:
                    if member.name == 'MANIFEST.json':
                        assert stream.read() == raw
                    else:
                        actual = digest_stream(stream)
                        expected = manifest['members'][member.name]
                        assert actual == {key: expected[key] for key in ('bytes', 'sha256')}, member.name
        assert seen == set(sources) | {'MANIFEST.json'}
        row = dict(attempt=name, source_commit=execution['source_commit'], original_status='FAIL',
                   archive={'path': str(archive), **identity(archive)},
                   manifest={'path': str(DESTINATION / (name + '.manifest.json')),
                             **identity(DESTINATION / (name + '.manifest.json'))},
                   verified_file_members=len(sources), original_payload_bytes=expected_bytes,
                   elapsed_seconds=time.monotonic() - started, archive_readback='PASS')
        summary['attempts'].append(row)
        write(DESTINATION / 'report.json', summary)
        print(json.dumps(row, sort_keys=True), flush=True)
    summary['status'] = 'PASS_ARCHIVE_CUSTODY_ONLY'
except BaseException as error:
    summary.update(status='FAIL', error=repr(error))
    raise
finally:
    write(DESTINATION / 'report.json', summary)
