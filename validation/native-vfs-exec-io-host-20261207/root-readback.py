#!/usr/bin/env python3
"""Independently inspect retained bytes; never import or execute project code."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def functions(data):
    starts = list(re.finditer(rb'^fn ([A-Za-z0-9_]+)\(', data, re.M))
    return {
        item[1].decode(): data[item.start(): starts[i + 1].start()
                              if i + 1 < len(starts) else len(data)].rstrip(b'\n')
        for i, item in enumerate(starts)
    }


def edits(data, rows):
    for row in rows:
        old, new = row['old'].encode(), row['new'].encode()
        assert old in data, row
        data = data.replace(old, new, 1)
    return data


def text_section(data):
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, names_index = struct.unpack_from('<HHH', data, 58)
    assert stride == 64 and 0 < names_index < count <= 4096
    assert offset + stride * count <= len(data)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
                for i in range(count)]
    names = sections[names_index]
    assert names[4] + names[5] <= len(data)
    strings = data[names[4]:names[4] + names[5]]
    selected = []
    for section in sections:
        assert section[0] < len(strings)
        name = strings[section[0]:].split(b'\0', 1)[0]
        if name == b'.text':
            assert section[1] == 1 and section[4] + section[5] <= len(data)
            selected.append(data[section[4]:section[4] + section[5]])
    assert len(selected) == 1
    return selected[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', action='store_true',
                        help='Also hash the recorded local host inputs/tools.')
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    root = here.parents[1]
    custody = json.loads((here / 'custody.json').read_bytes())
    review = json.loads((here / 'artifact-review.json').read_bytes())
    report_bytes = (here / 'host-report.json').read_bytes()
    report = json.loads(report_bytes)
    assert sha(report_bytes) == custody['host_report']['sha256']
    assert sha((here / 'artifact-review.json').read_bytes()) == custody['static_artifact_review']['sha256']
    manifest_bytes = (here / 'MANIFEST.json').read_bytes()
    assert sha(manifest_bytes) == custody['archive']['manifest_sha256']
    manifest = json.loads(manifest_bytes)['files']
    archive = here / 'originals.tar.xz'
    assert sha(archive.read_bytes()) == custody['archive']['sha256']
    payload = {}
    by_hash = {}
    seen = set()
    with tarfile.open(archive, 'r|xz') as stream:
        for member in stream:
            assert member.isfile() and member.name not in seen
            seen.add(member.name)
            data = stream.extractfile(member).read()
            if member.name == 'MANIFEST.json':
                assert data == manifest_bytes
                continue
            expected = manifest[member.name]
            assert len(data) == expected['bytes'] and sha(data) == expected['sha256'], member.name
            payload[member.name] = data
            by_hash[expected['sha256']] = data
    assert set(payload) == set(manifest) and len(payload) == 505
    assert seen == set(manifest) | {'MANIFEST.json'}
    binding = report['source_binding']
    source = by_hash[binding['source_sha256']]
    old_source = by_hash[binding['io_closure_sha256']]
    assert source.endswith(old_source.split(b'\n', 1)[1])
    old_functions, new_functions = functions(old_source), functions(source)
    assert len(old_functions) == 38 and len(new_functions) == 41
    assert all(new_functions[name] == body for name, body in old_functions.items())
    assert edits(old_functions['vfs_io_syscalls'], binding['entry_edits']) == new_functions['vfs_exec_io_syscalls']
    exec_functions = functions(by_hash[binding['exec_source_sha256']])
    for old_name, adapter in binding['pin_adapters'].items():
        body = edits(exec_functions[old_name], adapter['edits'])
        body = edits(body, adapter['typed_state_parameters'])
        new_name = 'eio_pin_valid' if old_name == 'exec_pin_valid' else 'eio_writable'
        assert body == new_functions[new_name], old_name
    pairs = review['host_object_shared_text_checks']
    assert len(pairs) == 17
    for pair in pairs:
        assert pair['source_sha256'] in by_hash
        object_text = text_section(by_hash[pair['object_sha256']])
        shared_text = text_section(by_hash[pair['shared_sha256']])
        assert object_text == shared_text
        assert len(object_text) == pair['text_bytes'] and sha(object_text) == pair['text_sha256']
    frames = payload['development/guest-v1/run/ok-pc.frames']
    counts, tags, offset = collections.Counter(), [], 0
    while offset < len(frames):
        assert offset + 9 <= len(frames)
        tag = chr(frames[offset])
        length = struct.unpack_from('<Q', frames, offset + 1)[0]
        assert tag in review['failed_guest']['raw_record_counts']
        assert length <= 1048576 and offset + 9 + length <= len(frames)
        counts[tag] += 1
        tags.append(tag)
        offset += 9 + length
    assert dict(counts) == review['failed_guest']['raw_record_counts']
    assert tags[-8:] == review['failed_guest']['raw_record_tail']
    assert payload['development/guest-v1/run/ok-pc.states'] == b''
    process = json.loads(payload['development/guest-v1/run/ok-pc.process.json'])
    assert process['returncode'] == 35
    assert custody['guest']['qualified_guest_runs'] == 0
    assert custody['guest']['new_native_io_records'] == 0
    assert report['campaign']['calls'] == 3195 and report['guards']['calls'] == 30
    assert len(report['controls']) == 11
    assert report['linux_reference']['matching_raw_io_calls'] == 432
    assert report['linux_reference']['inactive_pin_only'] is True
    for path, digest in custody['completed_source_hashes'].items():
        assert sha((root / path).read_bytes()) == digest
    assert sha((root / 'docs/native-vfs-exec-io-host.md').read_bytes()) == custody['documentation_sha256']
    live_inputs, live_tools = 0, 0
    if args.live:
        for path, digest in review['host_input_rereads'].items():
            assert sha(Path(path).read_bytes()) == digest, path
            live_inputs += 1
        for tool in review['host_execution_tool_rereads'].values():
            assert sha(Path(tool['path']).read_bytes()) == tool['sha256']
            live_tools += 1
    result = {
        'schema': 'heptakernel.native-vfs-exec-io-root-artifact-readback.v1',
        'status': 'PASS',
        'scope': 'Read/hash/ELF-section parsing only; no new target qualification.',
        'reader_sha256': sha(Path(__file__).read_bytes()),
        'archive_sha256': custody['archive']['sha256'],
        'manifest_sha256': sha(manifest_bytes),
        'payloads_verified': len(payload),
        'members_verified': len(seen),
        'unchanged_original_io_functions': len(old_functions),
        'entry_and_two_pin_adapters_reconstructed_exactly': True,
        'object_shared_text_pairs_verified': len(pairs),
        'live_host_inputs_verified': live_inputs,
        'live_host_tools_verified': live_tools,
        'retained_failed_guest_counts': dict(sorted(counts.items())),
        'retained_failed_guest_exit': process['returncode'],
        'retained_failed_guest_io_bytes': 0,
        'qualified_guest_runs': 0,
        'new_native_calls': 0,
        'new_vm_runs': 0,
        'full_linux_acceptance': 'HOLD',
    }
    (here / 'root-readback.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
