#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the retained wrapper evidence without extracting or executing images."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Wrapper evidence verification requires assertions')
HERE = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    report = json.loads((HERE / 'report.json').read_bytes())
    assert report['schema'] == 'heptakernel.callback-wrapper-stack-evidence.v1'
    assert report['status'] == 'PASS'
    for key in ('archive', 'artifact_manifest', 'source_equivalence'):
        row = report[key]
        raw = (HERE / Path(row['path']).name).read_bytes()
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256'], key
    manifest = json.loads((HERE / 'artifact-manifest.json').read_bytes())
    expected = manifest['files']
    assert len(expected) == manifest['file_count'] == report['archive_readback_verified_files'] == 579
    files = {}
    with tarfile.open(HERE / 'artifacts.tar.gz', 'r:gz') as archive:
        members = archive.getmembers()
        assert len(members) == len(expected)
        assert {member.name for member in members} == set(expected)
        for member in members:
            assert member.isfile() and not member.name.startswith('/') and '..' not in Path(member.name).parts
            raw = archive.extractfile(member).read()
            row = expected[member.name]
            assert len(raw) == row['bytes'] and sha(raw) == row['sha256'], member.name
            files[member.name] = raw
    equivalence = json.loads((HERE / 'source-equivalence.json').read_bytes())
    assert equivalence['status'] == 'PASS' and equivalence['union_sources'] == len(equivalence['sources']) == 549
    for key, count in (('native_report', 170), ('compiled_stack_report', 205)):
        row = report[key]
        raw = files[row['path']]
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        campaign = json.loads(raw)
        assert len(campaign['source_inputs']) == count
        for name, source in campaign['source_inputs'].items():
            snapshot = files[str(Path(row['path']).parent / 'inputs' / name)]
            assert len(snapshot) == source['bytes'] and sha(snapshot) == source['sha256']
            assert equivalence['sources'][name]['sha256'] == source['sha256']
    compiled = json.loads(files[report['compiled_stack_report']['path']])
    assert compiled['status'] == 'PASS' and compiled['rejected_controls'] == len(compiled['controls']) == 7
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in compiled['controls'])
    dispatch = compiled['dispatch']
    path = dispatch['provider_call_path']
    assert len(path) == 2 and [row['caller_debt'] for row in path] == [136, 968]
    assert sum(row['caller_debt'] for row in path) + 8 == dispatch['provider_call_entry_debt'] == 1112
    assert dispatch['provider_call']['bound'] == compiled['external_provider_local_bound'] == 3208
    assert dispatch['provider_call_entry_bound'] == compiled['provider_entry_bound_from_dispatch'] == 3352
    assert compiled['callback_finish_peak_bytes'] == 224 + 8 + 3352 == 3584
    for name in ('native_executions', 'guest_executions', 'privileged_host_executions', 'changed_image_executions'):
        assert compiled[name] == report[name] == 0
    assert report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD'
    print(json.dumps(dict(status='PASS', verified_files=len(files),
                         static_controls=7, artifact_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()
