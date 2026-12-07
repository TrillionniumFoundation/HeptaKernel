#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently read retained IO artifacts; no campaign imports or target execution."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Elf:
    def __init__(self, data):
        self.data = data
        assert data[:4] == b'\x7fELF' and data[5] == 1
        self.wide = data[4] == 2
        if self.wide:
            header = struct.unpack_from('<16sHHIQQQIHHHHHH', data)
            fmt = '<IIQQQQIIQQ'
        else:
            assert data[4] == 1
            header = struct.unpack_from('<16sHHIIIIIHHHHHH', data)
            fmt = '<IIIIIIIIII'
        offset, stride, count, names = header[6], header[11], header[12], header[13]
        self.sections = [struct.unpack_from(fmt, data, offset + i * stride) for i in range(count)]
        strings = self.bytes(self.sections[names])
        self.named = {strings[s[0]:].split(b'\0', 1)[0].decode(): s for s in self.sections}
        self.symbols = {}
        self.undefined = []
        for section in self.sections:
            if section[1] != 2:
                continue
            strings = self.bytes(self.sections[section[6]])
            for at in range(section[4], section[4] + section[5], section[9]):
                if self.wide:
                    name, info, other, index, value, size = struct.unpack_from('<IBBHQQ', data, at)
                else:
                    name, value, size, info, other, index = struct.unpack_from('<IIIBBH', data, at)
                label = strings[name:].split(b'\0', 1)[0].decode()
                if label and index:
                    self.symbols[label] = value
                elif label:
                    self.undefined.append(label)

    def bytes(self, section):
        return self.data[section[4]:section[4] + section[5]]

    def at(self, address, size):
        for section in self.sections:
            if section[1] != 8 and section[3] <= address and address + size <= section[3] + section[5]:
                offset = section[4] + address - section[3]
                return self.data[offset:offset + size]
        raise AssertionError(('unmapped image range', address, size))


def words(data):
    return struct.unpack('<' + 'Q' * (len(data) // 8), data)


def parse(raw):
    sizes = {'G': 24, 'A': 160, 'H': 56, 'B': 128, 'R': 160, 'D': 40}
    result, offset = [], 0
    while offset < len(raw):
        kind, size = chr(raw[offset]), struct.unpack_from('<Q', raw, offset + 1)[0]
        assert size == sizes[kind] and offset + 9 + size <= len(raw)
        result.append((kind, raw[offset + 9:offset + 9 + size]))
        offset += 9 + size
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', required=True, type=Path)
    ap.add_argument('--check-live', action='store_true')
    ap.add_argument('--make-source', type=Path)
    args = ap.parse_args()
    folder = Path(__file__).resolve().parent
    root = folder.parents[1]
    custody = json.loads((folder / 'custody.json').read_text())
    raw_archive = (folder / 'originals.tar.xz').read_bytes()
    assert sha(raw_archive) == custody['archive']['sha256']
    data, by_hash = {}, {}
    with tarfile.open(folder / 'originals.tar.xz') as archive:
        members = archive.getmembers()
        assert all(m.isfile() and not Path(m.name).is_absolute() and '..' not in Path(m.name).parts for m in members)
        assert len({m.name for m in members}) == len(members)
        manifest_bytes = archive.extractfile('MANIFEST.json').read()
        assert sha(manifest_bytes) == custody['archive']['manifest_sha256']
        entries = json.loads(manifest_bytes)['files']
        assert {m.name for m in members} == set(entries) | {'MANIFEST.json'}
        for name, entry in entries.items():
            value = archive.extractfile(name).read()
            assert len(value) == entry['bytes'] and sha(value) == entry['sha256'], name
            data[name] = value
            by_hash[entry['sha256']] = value
    assert len(entries) == 787
    reports = {}
    for label in ('host', 'guest'):
        raw = (folder / custody['reports'][label]['path']).read_bytes()
        assert sha(raw) == custody['reports'][label]['sha256'] and raw in by_hash.values()
        reports[label] = json.loads(raw)
        assert reports[label]['status'] == 'PASS'
    host, guest = reports['host'], reports['guest']
    source_input = next(p for p in host['inputs'] if p.endswith('/src/x86_vfs_io_syscalls.hepta'))
    recorded_root = Path(source_input).parents[1]
    live_counts = {}
    if args.check_live:
        for label, report in reports.items():
            for name, expected in report['inputs'].items():
                path = Path(name)
                if path.is_relative_to(recorded_root):
                    path = root / path.relative_to(recorded_root)
                elif not path.is_absolute():
                    path = root / path
                assert sha(path.read_bytes()) == expected, str(path)
            live_counts[label] = len(report['inputs'])
    for path, expected in custody['integration_inputs'].items():
        assert sha(data['integration-inputs/' + path]) == expected
        if args.check_live:
            actual = args.make_source if path == 'Makefile' and args.make_source else root / path
            assert sha(actual.read_bytes()) == expected, path
    workflow = data['integration-inputs/.github/workflows/native-vfs-io-syscalls.yml'].decode()
    paths = re.findall(r'^      - (.+)$', workflow.split('permissions:\n', 1)[0], re.M)
    assert len(paths) == 2 * len(set(paths))
    required = set(guest['inputs']) | {str(Path(p).relative_to(recorded_root)) for p in host['inputs'] if Path(p).is_relative_to(recorded_root)}
    assert required <= set(paths)
    assert 'make -j2 test-vfs-io-syscalls test-guest-native-vfs-io-syscalls ' in workflow
    object_bytes = by_hash[host['native']['object_sha256']]
    shared_bytes = by_hash[host['native']['shared_sha256']]
    object_elf, shared_elf = Elf(object_bytes), Elf(shared_bytes)
    text = object_elf.bytes(object_elf.named['.text'])
    assert text == shared_elf.bytes(shared_elf.named['.text']) and sha(text) == custody['native_text_sha256']
    builds = [guest['positive_build']] + [row['build'] for row in guest['controls']]
    bindings = 0
    for build in builds:
        elf, image = Elf(by_hash[build['elf_sha256']]), Elf(by_hash[build['image_sha256']])
        assert not elf.undefined
        for symbol, item in build['objects'].items():
            obj = Elf(by_hash[item['object_sha256']])
            native = obj.bytes(obj.named['.text'])
            assert sha(native) == item['native_text_sha256'] and len(native) == item['native_text_size']
            address = elf.symbols[item['symbol']] - item['entry_offset']
            assert elf.at(address, len(native)) == image.at(address, len(native)) == native
            bindings += 1
        assert not {'gopen_route_f0', 'gopen_admit_f0', 'gopen_ram_f0'} & set(elf.symbols)
    rows = guest['observations'] + [row for control in guest['controls'] for row in control['runs']]
    totals = Counter()
    for row in rows:
        raw = by_hash[row['frames_sha256']]
        stream = parse(raw)
        groups = []
        for kind, payload in stream[1:]:
            if kind == 'A':
                groups.append({})
            assert kind not in groups[-1]
            groups[-1][kind] = payload
        assert len(groups) == row['raw_captures']
        for index, group in enumerate(groups):
            a = words(group['A'])
            expected = (a[14], a[13], a[8], a[9], a[10], a[11], a[7], a[6], a[5], a[3], a[2], a[1], a[0], a[12], a[4], a[18])
            assert words(group['B']) == expected
            recorded = row['raw_evidence']['frames'][index]
            assert sha(group['A']) == recorded['raw_sha256'] and sha(group['B']) == recorded['saved_sha256']
            assert sha(group['R']) == recorded['return_sha256']
            assert words(group['R'])[14] == recorded['result'] & ((1 << 64) - 1)
        raw_state = by_hash[row['states_sha256']]
        assert len(raw_state) == len(row['joined']) * 26496
        for index, joined in enumerate(row['joined']):
            block = raw_state[index * 26496:(index + 1) * 26496]
            seq, qlen, ulen, slen, result, qptr, uptr, sptr = words(block[:64])
            assert (seq, qlen, ulen, slen, uptr) == (index + 1, 128, 4096, 8992, 0x600000)
            assert result == joined['native_raw_u32'] == joined['result'] & 0xffffffff
            before_q, after_q = block[64:192], block[13280:13408]
            assert before_q == after_q == groups[joined['phase']]['B']
            slices = {'input': before_q, 'user_before': block[192:4288], 'state_before': block[4288:13280],
                      'user_after': block[13408:17504], 'state_after': block[17504:26496]}
            for key, value in slices.items():
                assert sha(value) == joined[key + '_sha256']
            if row['case'] == 'ok':
                assert joined['independent_state_equal'] and joined['independent_user_equal'] and joined['result_equal']
                if joined['result'] <= 0:
                    assert slices['user_before'] == slices['user_after'] and slices['state_before'] == slices['state_after']
                totals['positive_io_records'] += 1
            else:
                totals['control_io_records'] += 1
        if row['case'] == 'ok':
            totals['positive_raw_captures'] += len(groups)
        else:
            assert row['status'] == 'DETECTED' and row['disagreement_phases']
    original = data['integration-inputs/src/x86_vfs_io_syscalls.hepta'].decode()
    lifecycle = by_hash[host['inputs'][str(recorded_root / 'src/x86_vfs_lifecycle_syscalls.hepta')]].decode()
    functions = lambda s: dict((name, body) for body, name in re.findall(r'^(fn (\w+)\(.*?^end\n)', s, re.M | re.S))
    current, prior = functions(original), functions(lifecycle)
    assert len(prior) == 27 and all(current[name] == body for name, body in prior.items())
    admitted = by_hash[host['inputs'][str(recorded_root / 'src/x86_guest_io_admit.hepta')]].decode()
    assert current['guest_io_admit'] == functions(admitted)['guest_io_admit']
    fixture = guest['derived_fixture']
    before = by_hash[fixture['original_sha256']].decode()
    assert before.count(fixture['before_text']) == 1
    after = before.replace(fixture['before_text'], fixture['after_text'])
    assert after.encode() == by_hash[fixture['derived_sha256']]
    result = {'status': 'PASS', 'archive_sha256': sha(raw_archive), 'archive_payload_files': len(entries),
              'archive_payload_bytes': sum(len(v) for v in data.values()), 'linked_images': len(builds),
              'native_object_image_bindings': bindings, 'raw_streams': len(rows), 'observed_records': dict(totals),
              'live_input_counts': live_counts, 'integration_input_count': len(custody['integration_inputs']),
              'ci_unique_paths': len(set(paths)), 'ci_required_repo_inputs': len(required),
              'unchanged_lifecycle_functions': len(prior), 'unchanged_admission_function': True,
              'new_vm_executions': 0, 'new_host_subject_calls': 0, 'campaign_imports': [],
              'full_linux_acceptance': 'HOLD', 'script_sha256': sha(Path(__file__).read_bytes())}
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
