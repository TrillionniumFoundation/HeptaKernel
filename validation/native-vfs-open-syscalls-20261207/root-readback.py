#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read original openat evidence without importing campaign oracles or executing targets."""
import argparse
from collections import Counter
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def words(data):
    return struct.unpack('<' + 'Q' * (len(data) // 8), data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', required=True, type=Path)
    ap.add_argument('--check-live', action='store_true')
    args = ap.parse_args()
    folder = Path(__file__).resolve().parent
    root = folder.parents[1]
    helper = root / 'validation/native-vfs-io-syscalls-20261207/root-readback.py'
    spec = importlib.util.spec_from_file_location('published_elf_reader', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    Elf = module.Elf
    summary = json.loads((folder / 'summary.json').read_text())
    archive_path = folder / 'originals.tar.xz'
    assert sha(archive_path.read_bytes()) == summary['archive']['sha256']
    by_hash, names = {}, {}
    with tarfile.open(archive_path) as archive:
        members = archive.getmembers()
        assert len({m.name for m in members}) == len(members)
        assert all(m.isfile() and not Path(m.name).is_absolute() and '..' not in Path(m.name).parts for m in members)
        raw_manifest = archive.extractfile('artifact-manifest.json').read()
        assert raw_manifest == gzip.decompress((folder / 'artifact-manifest.json.gz').read_bytes())
        assert sha(raw_manifest) == summary['archive']['manifest_sha256']
        manifest = json.loads(raw_manifest)
        assert {m.name for m in members} == set(manifest) | {'artifact-manifest.json'}
        for name, item in manifest.items():
            raw = archive.extractfile(name).read()
            assert len(raw) == item['bytes'] and sha(raw) == item['sha256'], name
            by_hash.setdefault(item['sha256'], raw)
            names[name] = item['sha256']
    assert len(manifest) == 2630
    reports = {}
    for label in ('host', 'guest', 'exec'):
        raw = gzip.decompress((folder / (label + '-report.json.gz')).read_bytes())
        assert sha(raw) == summary[label]['report_sha256'] and raw == by_hash[sha(raw)]
        reports[label] = json.loads(raw)
        assert reports[label]['status'] == 'PASS' and reports[label]['all_inputs_reread']
    host, guest, execute = (reports[k] for k in ('host', 'guest', 'exec'))
    root_key = next(p for p in host['inputs'] if p.endswith('/src/x86_vfs_open_syscalls.hepta'))
    recorded_root = Path(root_key).parents[1]
    required = set()
    live = {}
    for label, report in reports.items():
        for name, expected in report['inputs'].items():
            path = Path(name)
            if path.is_relative_to(recorded_root):
                relative = path.relative_to(recorded_root)
                required.add(str(relative))
                path = root / relative
            elif not path.is_absolute():
                required.add(str(path))
                path = root / path
            if args.check_live:
                assert sha(path.read_bytes()) == expected, str(path)
        if args.check_live:
            live[label] = len(report['inputs'])
    for name, expected in summary['integration_files_recorded_after_execution'].items():
        assert expected in by_hash
        if args.check_live:
            assert sha((root / name).read_bytes()) == expected, name
    workflow = by_hash[summary['integration_files_recorded_after_execution']['.github/workflows/native-vfs-open-syscalls.yml']].decode()
    paths = re.findall(r'^      - (.+)$', workflow.split('permissions:\n', 1)[0], re.M)
    assert len(paths) == 2 * len(set(paths)) and required <= set(paths)
    assert 'make -j3 test-vfs-open-syscalls test-guest-native-vfs-open-syscalls test-guest-native-vfs-open-exec ' in workflow
    native = host['native']
    obj, shared = Elf(by_hash[native['object_sha256']]), Elf(by_hash[native['shared_sha256']])
    text = obj.bytes(obj.named['.text'])
    assert sha(text) == native['text_sha256'] and len(text) == 35050
    assert text == shared.bytes(shared.named['.text'])
    build_map, bindings = {}, 0
    builds = [(False, b) for b in guest['builds'] + [c['build'] for c in guest['controls']]]
    builds += [(True, b) for b in execute['builds']]
    for is_exec, build in builds:
        elf, image = Elf(by_hash[build['elf_sha256']]), Elf(by_hash[build['image_sha256']])
        assert not elf.undefined and build['native_open_call_sites'] == 1
        spans = sorted(build['owned_spans'])
        assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
        assert all(elf.symbols[name] == start and end > start for start, end, name in spans)
        for item in build['objects'].values():
            obj = Elf(by_hash[item['object_sha256']])
            raw = obj.bytes(obj.named['.text'])
            assert sha(raw) == item['native_text_sha256'] and len(raw) == item['native_text_size']
            address = elf.symbols[item['symbol']] - item['entry_offset']
            assert raw == elf.at(address, len(raw)) == image.at(address, len(raw))
            bindings += 1
        retired = {'gopen_install_f0', 'gopen_dup_f0', 'gopen_close_f0', 'gopen_flags_f0'}
        if not is_exec:
            retired.add('gopen_path_f0')
        assert not retired & set(elf.symbols)
        build_map[(is_exec, build.get('profile', build.get('prefix')), build['case'])] = build
    sizes = {'G': 24, 'A': 160, 'H': 56, 'B': 128, 'R': 160, 'D': 40,
             'U': 176, 'X': 9024, 'P': 9024, 'M': 12288, 'T': 56, 'L': 112,
             'S': 112, 'O': 160, 'C': 16, 'V': 128, 'K': 32, 'Z': 9024,
             'q': 224, 'u': 4096, 'j': 16, 'v': 4096, 'w': 224}
    rows = [(False, r) for r in guest['observations'] + [r for c in guest['controls'] for r in c['runs']]]
    rows += [(True, r) for r in execute['observations']]
    totals = Counter()
    for is_exec, row in rows:
        data = by_hash[row['frames_sha256']]
        groups, offset, kinds = [], 0, []
        while offset < len(data):
            kind = chr(data[offset])
            length = struct.unpack_from('<Q', data, offset + 1)[0]
            expected = (9024 if is_exec else 8992) if kind in ('b', 's') else sizes[kind]
            assert length == expected and offset + 9 + length <= len(data)
            payload = data[offset + 9:offset + 9 + length]
            if kind == 'G':
                assert offset == 0
            else:
                if kind == 'A':
                    groups.append({})
                assert groups and kind not in groups[-1]
                groups[-1][kind] = payload
            kinds.append(kind)
            offset += 9 + length
        expected_captures = row['evidence']['raw_captures'] if is_exec else row['raw_captures']
        assert len(groups) == expected_captures
        observed = []
        for index, group in enumerate(groups):
            raw = words(group['A'])
            saved = (raw[14], raw[13], raw[8], raw[9], raw[10], raw[11], raw[7], raw[6], raw[5], raw[3], raw[2], raw[1], raw[0], raw[12], raw[4], raw[18])
            assert words(group['B']) == saved
            if is_exec:
                assert group['A'] == group['O']
            if 'q' not in group:
                continue
            assert all(key in group for key in ('u', 'b', 'j', 'v', 's', 'w', 'R'))
            assert group['q'] == group['w'] and group['u'] == group['v']
            assert group['q'][:128] == group['B'] and raw[14] == 257
            phase, result = words(group['j'])
            assert phase == index + 1 and words(group['R'])[14] == result
            report = row['open_records'][len(observed)]
            assert report['phase'] == phase and report['result'] == result
            for key, tag in (('request', 'q'), ('user', 'u'), ('before', 'b'), ('after', 's')):
                assert sha(group[tag]) == report[key]
            if result >> 63:
                assert group['b'] == group['s']
            if is_exec:
                assert group['b'][8992:] == group['s'][8992:] and report['pin_bytes_unchanged']
                totals['exec_textbusy_calls'] += int(result == ((1 << 64) - 26))
            if row['case'] == 'ok' or is_exec:
                assert report['full_independent_state_equal']
            observed.append(phase)
        assert len(observed) == row['native_open_calls'] == len(row['open_records'])
        for suffix in ('log', 'trace'):
            assert row[suffix + '_sha256'] in by_hash
        category = 'exec' if is_exec else 'basic_positive' if row['case'] == 'ok' else 'basic_control'
        totals[category + '_captures'] += len(groups)
        totals[category + '_opens'] += len(observed)
        totals[category + '_runs'] += 1
        if is_exec:
            totals['exec_returns'] += sum('R' in g for g in groups)
            totals['exec_exits'] += sum('Z' in g for g in groups)
            totals['exec_publications'] += sum('X' in g for g in groups)
    assert (totals['basic_positive_opens'], totals['basic_control_opens'], totals['exec_opens']) == (150, 112, 300)
    assert (totals['exec_textbusy_calls'], totals['exec_publications'], totals['exec_returns'], totals['exec_exits']) == (76, 44, 1272, 20)
    source = by_hash[native['source_sha256']].decode()
    owner = by_hash[host['source_binding']['owner_source_sha256']].decode()
    functions = lambda s: dict((name, body) for body, name in re.findall(r'^(fn (\w+)\(.*?^end\n)', s, re.M | re.S))
    old, new = functions(owner), functions(source)
    unchanged = host['source_binding']['unchanged_owner_functions']
    assert len(unchanged) == 15
    for name in unchanged:
        body = old[name]
        for target in sorted(unchanged, key=len, reverse=True):
            body = body.replace('fn ' + target + '(', 'fn op_' + target + '(')
            body = body.replace('"function":"' + target + '"', '"function":"op_' + target + '"')
        assert new['op_' + name] == body
    review = json.loads((folder / 'independent-review.json').read_text())
    assert review['status'] == 'PASS' and review['calls'] == 44
    assert review['source_sha256'] == native['source_sha256'] and review['shared_sha256'] == native['shared_sha256']
    assert review['script_sha256'] == sha((folder / 'independent-review.py').read_bytes())
    result = {'status': 'PASS', 'archive_sha256': summary['archive']['sha256'],
              'archive_payload_files': len(manifest), 'archive_file_count_with_manifest': len(members),
              'archive_bytes_with_manifest': sum(x['bytes'] for x in manifest.values()) + len(raw_manifest),
              'linked_images': len(builds), 'native_object_image_bindings': bindings, 'raw_streams': len(rows),
              'observed_counts': dict(totals), 'live_input_counts': live, 'ci_unique_paths': len(set(paths)),
              'ci_required_repo_inputs': len(required), 'unchanged_canonical_helpers_with_renaming': 15,
              'manual_review_calls': review['calls'], 'new_vm_executions': 0, 'new_host_subject_calls': 0,
              'campaign_oracle_imports': [], 'elf_reader': str(helper.relative_to(root)),
              'elf_reader_sha256': sha(helper.read_bytes()), 'script_sha256': sha(Path(__file__).read_bytes()),
              'full_linux_acceptance': 'HOLD'}
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
