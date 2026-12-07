#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read original archives and raw capture records without campaign imports or VM execution."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    data = path.read_bytes()
    if path.suffix == '.gz':
        data = gzip.decompress(data)
    return json.loads(data), data


def archive(path, expected_sha, manifest_name, expected_manifest, external=None):
    assert sha(path.read_bytes()) == expected_sha
    retained = {}
    with tarfile.open(path, 'r:xz') as stream:
        members = stream.getmembers()
        assert len({m.name for m in members}) == len(members)
        assert all(m.isfile() and not Path(m.name).is_absolute() and '..' not in Path(m.name).parts for m in members)
        manifest_bytes = stream.extractfile(manifest_name).read()
        assert sha(manifest_bytes) == expected_manifest
        if external is not None:
            assert manifest_bytes == external
        document = json.loads(manifest_bytes)
        entries = document.get('files', document)
        assert {m.name for m in members} == set(entries) | {manifest_name}
        total = 0
        for name, row in entries.items():
            data = stream.extractfile(name).read()
            assert len(data) == row['bytes'] and sha(data) == row['sha256'], name
            total += len(data)
            if name.endswith('.frames'):
                retained[name] = data
    return {'status': 'PASS', 'sha256': expected_sha, 'manifest_sha256': expected_manifest,
            'payload_files': len(entries), 'entries_including_manifest': len(members),
            'payload_bytes_read': total}, retained


SIZES = {'G': 24, 'A': 160, 'H': 56, 'U': 176, 'B': 128, 'X': 9024,
         'P': 9024, 'M': 12288, 'T': 56, 'L': 112, 'S': 112, 'O': 160,
         'C': 16, 'V': 128, 'R': 160, 'K': 32, 'Z': 9024, 'D': 40}


def records(data):
    offset = 0
    result = []
    while offset < len(data):
        assert len(data) - offset >= 9
        kind = chr(data[offset])
        length = struct.unpack_from('<Q', data, offset + 1)[0]
        assert length == SIZES[kind] and offset + 9 + length <= len(data)
        result.append((kind, data[offset + 9:offset + 9 + length]))
        offset += 9 + length
    return result


def words(data):
    assert len(data) % 8 == 0
    return struct.unpack('<' + 'Q' * (len(data) // 8), data)


def inspect_stream(data, report, control=None):
    assert sha(data) == report['frames_sha256']
    stream = records(data)
    assert stream[0][0] == 'G'
    setup = words(stream[0][1])
    assert setup[:2] == (0, 0) and setup[2] != 0
    groups = []
    for kind, payload in stream[1:]:
        if kind == 'A':
            groups.append([])
        assert groups
        groups[-1].append((kind, payload))
    totals = Counter()
    selected_address = None
    last_publication = None
    witnessed = set()
    for index, group in enumerate(groups):
        count = Counter(k for k, _ in group)
        assert all(n == 1 for n in count.values())
        row = dict(group)
        assert [k for k, _ in group[:2]] == ['A', 'H']
        assert row['A'] == row['O']
        raw, context = words(row['A']), words(row['H'])
        assert context[0] == index + 1
        assert context[1] + 160 == context[6] and context[2] + 224 == context[6]
        assert context[3] & 0x600 == 0 and context[4:6] == (setup[2], 0)
        saved = (raw[14], raw[13], raw[8], raw[9], raw[10], raw[11], raw[7], raw[6],
                 raw[5], raw[3], raw[2], raw[1], raw[0], raw[12], raw[4], raw[18])
        assert words(row['B']) == saved
        totals['raw_captures'] += 1
        if 'U' in row:
            assert last_publication is not None
            assert row['U'] == last_publication + struct.pack('<QQ', 0, 0x45584543534e4150)
            totals['snapshot_reads'] += 1
            witnessed.add(totals['publications'])
        if 'X' in row:
            assert raw[14] == 59 and all(k in row for k in ('P', 'M', 'T'))
            totals['publications'] += 1
        if 'S' in row:
            totals['scalar_calls'] += 1
        if 'L' in row:
            totals['lifecycle_calls'] += 1
        if 'Z' in row:
            assert raw[14] == 60 and index == len(groups) - 1 and 'R' not in row
            assert sha(row['Z']) == report['evidence']['final_state_sha256']
            totals['terminal_exits'] += 1
            continue
        assert [k for k, _ in group[-5:]] == ['O', 'C', 'V', 'R', 'K']
        result, rsp = words(row['C'])
        v = words(row['V'])
        expected = [v[12], v[11], v[10], v[9], v[14], v[8], v[7], v[6],
                    v[2], v[3], v[4], v[5], v[13], v[1], result,
                    v[13], 0x43, v[14], rsp, 0x3b]
        if control and index == control['call_sequence']:
            expected[control['frame_word']] = control['replacement']
            totals['controlled_frame_words'] += 1
        assert words(row['R']) == tuple(expected)
        k = words(row['K'])
        assert k[0] & 15 == 0 and k[0] != context[1]
        assert k[1:] == (setup[2], 0, context[6])
        if selected_address is None:
            selected_address = k[0]
        assert selected_address == k[0]
        if 'X' in row:
            last_publication = row['R']
        totals['selected_returns'] += 1
    evidence = report['evidence']
    for field in ('raw_captures', 'selected_returns'):
        assert totals[field] == evidence[field]
    assert totals['publications'] == len(evidence['publications'])
    assert totals['scalar_calls'] == len(evidence['scalar_calls'])
    assert totals['lifecycle_calls'] == len(evidence['lifecycle_calls'])
    assert totals['snapshot_reads'] == evidence['actual_cpl3_entry_witnesses']
    assert len(witnessed) == len(evidence['distinct_cpl3_entry_snapshots'])
    totals['distinct_entry_snapshots'] = len(witnessed)
    assert bool(totals['terminal_exits']) == evidence['terminal_exit_without_return']
    if control:
        assert report['status'] == 'DETECTED' and totals['controlled_frame_words'] == 1
        assert totals['publications'] == control['publications']
        assert len(report['events']) == 1
        event = report['events'][0]
        assert (event['vector'], event['error'], event['cpl'], event['rip'], event['rsp']) == (
            14, control['error'], 3, control['fault_rip'], control['rsp'])
    else:
        assert report['status'] == 'PASS' and totals['terminal_exits'] == 1
    return dict(totals)


def bindings(root):
    duplicate = (root / 'src/x86_vfs_dupfd_syscalls.hepta').read_text()
    inherited = []
    for name in ('x86_vfs_fcntl_syscalls', 'x86_vfs_lifecycle_syscalls'):
        data = (root / 'src' / (name + '.hepta')).read_text()
        assert duplicate.count(data.split('\n', 1)[1]) == 1
        inherited.append({'source': 'src/' + name + '.hepta', 'sha256': sha(data.encode())})
    def bodies(text):
        return {re.match(r'fn ([^(]+)', body).group(1): body for body in
                re.findall(r'^fn .*?^end\n', text, re.M | re.S)}
    old = bodies((root / 'src/x86_vfs_lifecycle_syscalls.hepta').read_text())['lc_publish_owner']
    for before, after in (
        ('fn lc_publish_owner(', 'fn df_publish('),
        ('start_op:u64 = call(start_q) {"function":"lc_operation"}', 'start_op:u64 = const() {"value":1}'),
        ('fields_op:u64 = call(fields_q) {"function":"lc_operation"}', 'fields_op:u64 = const() {"value":1}'),
    ):
        assert old.count(before) == 1
        old = old.replace(before, after)
    assert bodies(duplicate)['df_publish'] == old
    frame = bodies((root / 'src/x86_vfs_exec_return_frame.hepta').read_text())
    prior = bodies((root / 'src/x86_vfs_syscall_frame.hepta').read_text())
    for name in ('read_req', 'read_frame', 'write_word'):
        body = prior[name]
        for original in ('read_req', 'read_frame', 'write_word'):
            body = body.replace('fn ' + original + '(', 'fn er_' + original + '(')
            body = body.replace('"function":"' + original + '"', '"function":"er_' + original + '"')
        assert frame['er_' + name] == body
    return {'status': 'PASS', 'complete_duplicate_inheritance': inherited,
            'duplication_publisher_exact_declared_edits': 3,
            'constructor_renamed_helpers': 3, 'campaign_oracle_imports': []}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--output', type=Path)
    parser.add_argument('--check-live', action='store_true')
    args = parser.parse_args()
    root = args.root.resolve()
    dup = root / 'validation/native-vfs-dupfd-syscalls-20261207'
    raw = root / 'validation/native-raw-file-exec-20261207'
    custody, custody_bytes = read_json(dup / 'custody.json')
    summary, summary_bytes = read_json(raw / 'summary.json')
    da, _ = archive(dup / 'originals.tar.xz', custody['archive']['sha256'],
                    'MANIFEST.json', custody['archive']['manifest_sha256'])
    _, manifest_bytes = read_json(raw / 'artifact-manifest.json.gz')
    ra, frames = archive(raw / 'originals.tar.xz', summary['archive']['sha256'],
                         'artifact-manifest.json', summary['archive']['manifest_sha256'], manifest_bytes)
    reports = {}
    for name in ('host', 'guest', 'exec'):
        report, data = read_json(dup / (name + '-report.json'))
        assert sha(data) == custody['reports'][name]['sha256'] and report['status'] == 'PASS'
        reports['dupfd-' + name] = report
    for name in ('host', 'guest'):
        report, data = read_json(raw / (name + '-report.json.gz'))
        assert sha(data) == summary[name]['report_sha256'] and report['status'] == 'PASS'
        reports['raw-' + name] = report
    review, _ = read_json(dup / 'independent-review.json')
    assert review['calls'] == 48 and review['ordinary_calls'] + review['protected_calls'] == 48
    assert not review['oracle_imports']
    assert review['script_sha256'] == sha((dup / 'independent-review.py').read_bytes())
    assert review['source_sha256'] == custody['source_sha256'] and review['shared_sha256'] == custody['native_shared_sha256']
    guest = reports['raw-guest']
    joins = []
    positive, controls = Counter(), Counter()
    for row, control in ([(row, None) for row in guest['observations']] +
                         [(row, group['specification']) for group in guest['controls'] for row in group['runs']]):
        name = f"guest/run/{row['profile']}-{row['case']}-{row['board']}.frames"
        counts = inspect_stream(frames[name], row, control)
        (controls if control else positive).update(counts)
        joins.append({'archive_member': name, 'sha256': sha(frames[name]), 'counts': counts})
    assert len(joins) == 28
    assert (positive['raw_captures'], positive['selected_returns'], positive['publications'], positive['distinct_entry_snapshots']) == (1292, 1272, 44, 44)
    assert (controls['raw_captures'], controls['selected_returns'], controls['publications'], controls['controlled_frame_words']) == (332, 332, 14, 8)
    live = {}
    source_binding = None
    workflows = {}
    ci_correction, _ = read_json(Path(__file__).parent / 'ci-correction.json')
    with tarfile.open(raw / 'originals.tar.xz', 'r:xz') as stream:
        ci_before = stream.extractfile(ci_correction['retained_original_archive_member']).read()
    assert sha(ci_before) == ci_correction['before_sha256']
    assert ci_before.count(ci_correction['before_line'].encode()) == ci_correction['replacements']
    ci_after = ci_before.replace(ci_correction['before_line'].encode(), ci_correction['after_lines'].encode())
    assert sha(ci_after) == ci_correction['after_sha256']
    if args.check_live:
        for label, report in reports.items():
            for name, expected in report['inputs'].items():
                path = Path(name)
                if not path.is_absolute():
                    path = root / path
                assert sha(path.read_bytes()) == expected, (label, name)
            live[label] = len(report['inputs'])
        for name, expected in summary['source_files'].items():
            assert sha((root / name).read_bytes()) == expected, name
        correction = custody['documentation_correction']
        for name, expected in custody['integration_inputs'].items():
            if name == correction['path']:
                expected = correction['after_sha256']
            assert sha((root / name).read_bytes()) == expected, name
        for name, expected in summary['integration_files_recorded_after_execution'].items():
            if name == ci_correction['path']:
                assert expected == ci_correction['before_sha256']
                expected = ci_correction['after_sha256']
            assert sha((root / name).read_bytes()) == expected, name
        source_binding = bindings(root)
        import yaml
        for prefix, filename in (('dupfd-', 'native-vfs-dupfd-syscalls.yml'), ('raw-', 'native-raw-file-exec.yml')):
            workflow = yaml.load((root / '.github/workflows' / filename).read_text(), Loader=yaml.BaseLoader)
            wanted = set()
            for label, report in reports.items():
                if label.startswith(prefix):
                    for name in report['inputs']:
                        path = Path(name)
                        if not path.is_absolute():
                            wanted.add(name)
                        elif path.is_relative_to(root):
                            wanted.add(str(path.relative_to(root)))
            push = set(workflow['on']['push']['paths'])
            pull = set(workflow['on']['pull_request']['paths'])
            assert wanted <= push and wanted <= pull, (filename, sorted(wanted - push), sorted(wanted - pull))
            workflows[filename] = {'status': 'PASS', 'required_unique_repository_inputs': len(wanted), 'push_paths': len(push), 'pull_request_paths': len(pull)}
    result = {
        'schema': 'heptakernel.native-vfs-exec-integration-root-review.v1',
        'status': 'PASS', 'script_sha256': sha(Path(__file__).read_bytes()),
        'archive_readback': {'dupfd': da, 'raw_exec': ra},
        'dupfd_custody_sha256': sha(custody_bytes), 'raw_exec_summary_sha256': sha(summary_bytes),
        'independent_dupfd_native_review_calls': 48,
        'raw_stream_positive': dict(positive), 'raw_stream_controls': dict(controls),
        'raw_stream_joins': joins, 'live_inputs_reread': live,
        'source_binding': source_binding, 'ci_dependency_coverage': workflows,
        'post_execution_ci_correction': ci_correction,
        'additional_vm_runs': 0, 'campaign_oracle_imports': [],
        'all_target_code_hia': False, 'full_linux_acceptance': 'HOLD',
        'separate_execution_profiles': True,
    }
    if args.output:
        args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({k: result[k] for k in ('status', 'archive_readback', 'raw_stream_positive', 'raw_stream_controls', 'live_inputs_reread', 'ci_dependency_coverage', 'additional_vm_runs')}, sort_keys=True))


if __name__ == '__main__':
    main()
