#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back the bounded Linux reference receipt without running a VM."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import struct
import tarfile
from pathlib import Path


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def check(raw, record):
    assert len(raw) == record['bytes']
    assert digest(raw) == record['sha256']


def verify_stream(raw, campaign, controls):
    assert raw[:8] == b'IOVOBS01'
    assert struct.unpack_from('<6Q', raw, 8) == (1, 57, 16472, 24576, 12288, 390)
    uts = raw[56:446]
    names = ('sysname', 'nodename', 'release', 'version', 'machine', 'domainname')
    assert {name: uts[i * 65:(i + 1) * 65].split(b'\0', 1)[0].decode()
            for i, name in enumerate(names)} == campaign['kernel']
    assert campaign['status'] == 'PASS' and not campaign['mismatches']
    assert campaign['calls'] == len(campaign['rows']) == len(controls) == 57
    assert campaign['complete_memory_bytes_compared'] == 57 * 36864
    assert campaign['input_expected_results_serialized'] is False
    position = 446
    for index, (row, control) in enumerate(zip(campaign['rows'], controls)):
        values = struct.unpack_from('<12Q', raw, position)
        position += 96
        assert values[:6] == (index, control['nr'], control.get('fd_kind', 0),
                              control.get('count', len(control['vectors'])),
                              control.get('cursor', 0), control.get('size', 2048))
        result = values[6] if values[6] < (1 << 63) else values[6] - (1 << 64)
        assert row['index'] == index and row['label'] == control['label']
        assert result == row['result'] == row['expected_result'] == control['expected']
        assert values[7] == row['cursor'] == row['expected_cursor']
        assert values[8] == row['size'] == row['expected_size']
        assert values[9:] == (0x01021994, 24576, 12288)
        assert row['filesystem_type'] == 0x01021994
        assert row['status'] == 'PASS' and set(row['checks']) == {
            'result', 'table', 'data', 'file', 'cursor'}
        assert all(row['checks'].values())
        for name, size in (('table', 24576), ('data', 12288), ('file', values[8])):
            content = raw[position:position + size]
            assert len(content) == size and digest(content) == row[name + '_sha256']
            position += size
    assert raw[position:] == b'IOVEND01'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path)
    args = parser.parse_args()
    base = Path(__file__).resolve().parent
    checkpoint = json.loads((base / 'report.json').read_bytes())
    assert checkpoint['status'] == 'PASS'
    assert checkpoint['runtime_qualified'] is False
    assert checkpoint['heptakernel_guest_executions'] == 0
    assert checkpoint['full_linux_acceptance'] == 'HOLD'
    assert checkpoint['target_version'] == '7.3.4' and checkpoint['host_version'] == '6.18.64'
    archive = base / checkpoint['archive']['file']
    check(archive.read_bytes(), checkpoint['archive'])
    index_bytes = (base / checkpoint['index']['file']).read_bytes()
    check(index_bytes, checkpoint['index'])
    index = json.loads(gzip.decompress(index_bytes))
    original = {}
    with tarfile.open(archive, 'r:xz') as saved:
        members = saved.getmembers()
        assert len(members) == len(index) == checkpoint['archived_files']
        assert len({member.name for member in members}) == len(members)
        for member in members:
            assert member.isfile() and member.name in index
            assert not member.name.startswith('/') and '..' not in Path(member.name).parts
            raw = saved.extractfile(member).read()
            check(raw, index[member.name])
            original[member.name] = raw
    assert sum(len(raw) for raw in original.values()) == checkpoint['original_bytes']
    run = json.loads(original['report.json'])
    assert run['status'] == 'PASS' and run['selected_pinned_reference_controls_qualified']
    assert run['all_sources_tools_and_inputs_reread']
    assert run['source_compilation_and_inputs_before_any_probe']
    assert run['runtime_qualified'] is False and run['native_hia_calls'] == 0
    assert run['heptakernel_guest_executions'] == 0 and run['full_linux_acceptance'] == 'HOLD'
    assert run['calls_per_execution'] == checkpoint['controls_per_execution'] == 57
    assert run['pinned_kernel_boots'] == checkpoint['target_boots'] == 2
    assert run['pinned_kernel_calls'] == checkpoint['target_readv_writev_probes'] == 114
    assert run['host_reference_calls'] == checkpoint['host_readv_writev_probes'] == 57
    assert run['complete_memory_bytes_compared'] == checkpoint['complete_table_and_payload_bytes_compared'] == 6303744
    assert run['expected_results_in_guest_inputs'] is checkpoint['expected_results_in_guest_inputs'] is False
    assert set(run['campaigns']) == {'host', 'pc', 'q35'}
    assert run['reference_source'] == checkpoint['reference_source']
    assert run['reference_kernel'] == checkpoint['reference_kernel']
    assert run['reference_configuration'] == checkpoint['reference_configuration']
    assert run['reference_kernel']['sha256'] == '52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88'
    check(original['external-reference/config'], run['reference_configuration'])
    check(original['external-reference/reference-build-report.json'], run['reference_build_report'])
    built = json.loads(original['external-reference/reference-build-report.json'])
    assert built['status'] == 'PASS' and built['kernel_release'] == '7.3.4'
    assert built['bzImage']['sha256'] == run['reference_kernel']['sha256']
    assert built['resolved_config_sha256'] == run['reference_configuration']['sha256']
    by_path = {row['path']: name for name, row in index.items()}
    for path, row in run['source_inputs'].items():
        check(original[by_path[row['snapshot']['path']]], row)
        check(original[by_path[row['snapshot']['path']]], row['snapshot'])
    for key in ('init', 'inputs', 'expected_controls', 'initramfs'):
        check(original[by_path[run[key]['path']]], run[key])
    for command in run['commands']:
        for key in ('stdout', 'stderr'):
            check(original[by_path[command[key]['path']]], command[key])
        assert command['returncode'] in (0, 33)
    controls = json.loads(original['expected-controls.json'])
    streams = {'host': 'host.stdout', 'pc': 'pc-records.bin', 'q35': 'q35-records.bin'}
    for name, filename in streams.items():
        campaign = run['campaigns'][name]
        assert campaign['kernel']['release'] == ('6.18.64' if name == 'host' else '7.3.4')
        assert campaign['target_kernel_execution'] is (name != 'host')
        verify_stream(original[filename], campaign, controls)
        if name != 'host':
            check(original[filename], campaign['records'])
    assert original['host.stdout'][446:] == original['pc-records.bin'][446:] == original['q35-records.bin'][446:]
    assert checkpoint['controlled_observation_streams_byte_identical_after_kernel_identity']
    for path, row in checkpoint['source_files'].items():
        matches = [value for key, value in run['source_inputs'].items() if key.endswith('/' + path)]
        assert len(matches) == 1 and all(matches[0][key] == row[key] for key in ('bytes', 'sha256'))
        if args.repository is not None:
            check((args.repository / path).read_bytes(), row)
    print(json.dumps(dict(status='VERIFIED', original_files=len(original),
                          pinned_kernel_boots=2, pinned_kernel_probes=114,
                          host_probes=57, complete_memory_bytes_compared=6303744,
                          runtime_qualified=False, full_linux_acceptance='HOLD')))


if __name__ == '__main__':
    main()
