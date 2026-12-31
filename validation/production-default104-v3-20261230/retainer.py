#!/usr/bin/env python3
"""Retain completed default104 adoption evidence without executing its verifier.

This new file-only packer does not import repository code, invoke Make, inspect
other durable jobs, or execute a compiler, guest, native image or saved verifier.
Original executable tools are archived as inert file bytes for provenance.
"""
from pathlib import Path
import argparse
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import time

WORK = Path('/home/qian-qi/heptakernel-0095-work')
ACTIVE = WORK/'HeptaKernel'
PREFLIGHT = WORK/'default104-v3-preflight-r1'
ADOPTION = WORK/'default104-v3-adoption-r1'
ENTRY = WORK/'default104-v3-entry-r1'
MANIFEST = WORK/'default104-v3-reviewed-manifest-r3.json'
QUALIFICATION = WORK/'runtime104-delivery-v1/publish/validation/native-disk-init-memory-commit-runtime-v1-20261230/qualified-full24-with-pipeline-replay-r1/qualification.json'
INVENTORY = WORK/'runtime104-latest-main-preflight-r1/report.json'
EXPECTED_PARENT = '1ce3846d04747ebdec7ee3509485196e336286d1'
EXPECTED_MANIFEST = '2554b0634a5f5cdffd5152228e5d40d9823df53bc7988e51c512dfadb6e53eb8'


def require(value, message):
    if not value:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate key '+str(key))
        result[key] = value
    return result


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique_pairs)


def capture(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, 'canonical file '+str(path))
    first = path.lstat()
    require(stat.S_ISREG(first.st_mode), 'regular file '+str(path))
    raw = path.read_bytes()
    last = path.lstat()
    require((first.st_dev, first.st_ino, first.st_size, first.st_mtime_ns, first.st_mode) ==
            (last.st_dev, last.st_ino, last.st_size, last.st_mtime_ns, last.st_mode),
            'file changed '+str(path))
    return raw, dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                    mode=stat.S_IMODE(first.st_mode))


def identity(path):
    return capture(path)[1]


def matches(actual, expected):
    return all(actual[key] == value for key, value in expected.items()
               if key in ('path', 'bytes', 'sha256', 'mode'))


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    require(read(path) == value, 'JSON readback '+str(path))


def verify_seal(directory, status):
    terminal, summary, report = (read(directory/name) for name in
                                ('terminal.json', 'summary.json', 'report.json'))
    require(terminal['schema'] == 'heptakernel.default104-v3.terminal-seal.v1' and
            terminal['status'] == summary['status'] == report['status'] == status,
            'completed controller status differs')
    require(identity(directory/'report.json') == terminal['report'] and
            identity(directory/'summary.json') == terminal['summary'], 'terminal identities differ')
    seal = terminal['terminal_seal']
    require(seal == summary['terminal_seal'] == report['terminal_seal'] and
            seal['no_active_children'] is True and seal['pending_signals'] == [] and
            seal['recorded_signals'] == [], 'unsettled terminal cancellation')
    require(report['expected_main'] == EXPECTED_PARENT, 'completed parent differs')
    for index, row in enumerate(report['processes']):
        normal = row['status'] == 'PASS' and type(row['exit']) is int and row['exit'] == 0 and \
            type(row['pid']) is int and row['pid'] > 0 and row['popen_attempted'] is True and \
            row['terminal_observed'] is True and row['process_group_stopped'] is True and \
            row['cleanup_errors'] == []
        pending_publication_read = status == 'CURRENT_ENTRY_CONTINUITY_PASS' and \
            report['publication_status'] == 'REMOTE_READBACK_PENDING' and \
            index == len(report['processes'])-1 and row['stage'] == 'remote-after-adoption' and \
            row['category'] == 'git' and row['status'] == 'FAIL' and \
            report.get('publication_requires_fresh_read_only_proof') is True and \
            isinstance(report.get('publication_readback_error'), dict) and \
            row['signals_before'] == [] and row['signals_after'] == [] and \
            (row['pid'] is None or
             (row['process_group_stopped'] is True and row['exit'] is not None))
        require(normal or pending_publication_read, 'completed process receipts differ')
    return report


def collect_receipts(value, result):
    if isinstance(value, dict):
        if set(value) == {'path', 'bytes', 'sha256'}:
            require(value['path'] not in result or result[value['path']] == value,
                    'conflicting original receipt')
            result[value['path']] = value
        else:
            for child in value.values():
                collect_receipts(child, result)
    elif isinstance(value, list):
        for child in value:
            collect_receipts(child, result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--operator-receipt', type=Path, required=True)
    parser.add_argument('--operator-receipt-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(__debug__ and sys.flags.isolated and sys.flags.no_site and
            sys.dont_write_bytecode, 'use original Python -I -S -B')
    require(identity(MANIFEST)['sha256'] == EXPECTED_MANIFEST, 'review manifest changed')
    manifest, qualification, inventory = read(MANIFEST), read(QUALIFICATION), read(INVENTORY)
    preflight = verify_seal(PREFLIGHT, 'SOURCE_PREFLIGHT_PASS_NO_ADOPTION')
    adoption = verify_seal(ADOPTION, 'CURRENT_ENTRY_CONTINUITY_PASS')
    entry = read(ENTRY/'report.json')
    require(preflight['bare_make_attempts'] == preflight['bare_make_returns'] == 0 and
            adoption['bare_make_attempts'] == adoption['bare_make_returns'] == 1 and
            adoption['adoption_status'] == 'PASS', 'one and only one adoption required')
    require(all(adoption[key] == 0 for key in ('new_guest_executions',
            'new_compiler_invocations', 'new_native_calls', 'original_guest_boots_repeated')),
            'new execution scope differs')
    require(adoption['original_605_native_inputs_unchanged'] is True and
            adoption['original_605_native_modes_unchanged'] is True and
            adoption['completed_campaign_receipts_unchanged'] is True and
            adoption['actual_git_push'] is False and adoption['default_switch_published'] is False,
            'adoption invariants differ')
    require(identity(ADOPTION/'adoption-result.json') == adoption['adoption_result'],
            'first completed adoption result differs')
    local_result = read(ADOPTION/'adoption-result.json')
    require(local_result['status'] == 'CURRENT_ENTRY_CONTINUITY_PASS' and
            local_result['adoption_status'] == 'PASS', 'local adoption record differs')
    original = qualification['original_candidates']['memory']
    require(qualification['status'] == 'PASS' and qualification['original_pipeline_total_guest_boots'] == 48,
            'original qualification differs')
    require(entry['status'] == 'BUILT' and entry['mode'] == 'adopted' and
            entry['native_objects'] == adoption['native_objects'] == 104 and
            entry['composition_report'] == original['build_report'] and
            entry['kernel'] == adoption['kernel'] == original['kernel'] and
            entry['new_guest_executions'] == 0 and len(entry['commands']) == 1 and
            entry['commands'][0]['stage'] == 'verify-runtime104' and
            entry['commands'][0]['timeout_seconds'] == 7200,
            'qualified104 image, original recursive verifier or entry mode differs')
    require(identity(ENTRY/'report.json') == adoption['entry_report'], 'entry report changed')
    require(preflight['native_source_inputs'] == adoption['native_source_inputs'] ==
            inventory['source_inputs'] and len(inventory['source_inputs']) == 605,
            '605 source identity chain differs')
    require(identity(args.operator_receipt)['sha256'] == args.operator_receipt_sha256,
            'operator receipt changed')
    require(args.output.is_absolute() and args.output.resolve() == args.output and
            args.output.is_relative_to(WORK) and not args.output.is_relative_to(ACTIVE) and
            all(not args.output.is_relative_to(path) and not path.is_relative_to(args.output)
                for path in (PREFLIGHT, ADOPTION, ENTRY)), 'independent output required')
    require(not os.path.lexists(args.output), 'keep previous output; use a fresh directory')
    args.output.mkdir(mode=0o700)
    rows, contents = {}, {}

    def add(name, path, expected=None):
        require(name not in rows and not name.startswith('/') and '..' not in Path(name).parts,
                'unique relative member required')
        raw, actual = capture(path)
        require(expected is None or matches(actual, expected), 'live input differs '+str(path))
        rows[name], contents[name] = actual, raw

    for role, directory in (('preflight', PREFLIGHT), ('adoption', ADOPTION), ('entry', ENTRY)):
        for path in sorted(directory.rglob('*')):
            require(not path.is_symlink(), 'symlink in fresh evidence tree')
            if path.is_file():
                add(role+'/'+str(path.relative_to(directory)), path)
    for name, expected in sorted(inventory['source_inputs'].items()):
        add('native-source/'+name, ACTIVE/name, expected)
    for name, expected in sorted(manifest['candidate_files'].items()):
        add('candidate/'+name, ACTIVE/name,
            {key: expected[key] for key in ('bytes', 'sha256')})
    for path, expected in sorted(adoption['host_tool_inputs'].items()):
        add('original-host-tools/'+path.lstrip('/'), Path(path), expected)
    originals = {}
    collect_receipts(qualification, originals)
    require(len(originals) == 16, 'original receipt set differs')
    for path, expected in sorted(originals.items()):
        original_path = Path(path)
        require(original_path.is_relative_to(WORK), 'unexpected original receipt root')
        add('original-receipts/'+str(original_path.relative_to(WORK)), original_path, expected)
    inputs = {
        'controller-v3-r2.py': WORK/'default104-current-entry-v3-r2.py',
        'reviewed-manifest-r3.json': MANIFEST,
        'nine-files-r3.patch': WORK/'default104-v3-nine-files-r3.patch',
        'independent-controller-review-r2.json': WORK/'default104-v3-independent-controller-review-r2.json',
        'original-residency-r1.json': WORK/'default104-v3-original-residency-r1.json',
        'original-605-readback-r1.json': WORK/'default104-v3-original-605-readback-r1.json',
        'original-qualification.json': QUALIFICATION,
        'original-605-mode-inventory.json': INVENTORY,
        'operator-process-receipt-r1.json': args.operator_receipt,
        'preparation-history-r1.tar.xz': WORK/'default104-v3-preparation-history-r1.tar.xz',
        'preparation-history-r1.json': WORK/'default104-v3-preparation-history-r1.json',
        'retainer-unexecuted-r1.py': WORK/'retain-original-default104-v3-r1.py',
        'retainer-unexecuted-r2.py': WORK/'retain-original-default104-v3-r2.py',
        'independent-reader-unexecuted-r1.py': WORK/'readback-default104-v3-r1.py',
        'independent-reader-r2.py': WORK/'readback-default104-v3-r2.py',
        'publication-docs-unexecuted-r1.py': WORK/'write-default104-publication-docs-r1.py',
        'publication-docs-unexecuted-r2.py': WORK/'write-default104-publication-docs-r2.py',
        'publication-docs-r3.py': WORK/'write-default104-publication-docs-r3.py',
        'archive-splitter-r1.py': WORK/'split-and-check-default104-v3-r1.py',
        'retention-source-corrections-r1.json': WORK/'default104-v3-retention-source-corrections-r1.json',
        'independent-retention-source-review-r1.json': WORK/'default104-v3-independent-retention-source-review-r1.json',
        'retention-source-creator-r1.py': WORK/'prepare-retention-review-corrections-r1.py',
        'retention-source-creator-r2.py': WORK/'prepare-retention-review-corrections-r2.py',
        'retention-source-preparation-history-r1.json': WORK/'default104-v3-retention-source-preparation-history-r1.json',
        Path(__file__).name: Path(__file__).resolve(),
    }
    for name, path in sorted(inputs.items()):
        add('inputs/'+name, path)
    for path, expected in adoption['original_receipts_before'].items():
        require(identity(Path(path)) == expected, 'protected original changed before retention')
    history = read(inputs['preparation-history-r1.json'])
    require(matches(identity(inputs['preparation-history-r1.tar.xz']),
                    {key: history['archive'][key] for key in ('bytes', 'sha256')}),
            'preparation archive bytes differ')
    history_member_names = []
    with tarfile.open(inputs['preparation-history-r1.tar.xz'], 'r:xz') as old:
        for item in old:
            require(item.isfile() and item.name in history['files'], 'preparation member differs')
            expected = history['files'][item.name]
            raw = old.extractfile(item).read()
            require(item.mode == expected['mode'] and item.size == expected['bytes'] and
                    hashlib.sha256(raw).hexdigest() == expected['sha256'],
                    'preparation member bytes/mode differ')
            history_member_names.append(item.name)
    require(len(history_member_names) == len(set(history_member_names)) == history['member_count'] and
            set(history_member_names) == set(history['files']), 'complete preparation set differs')
    archive = args.output/'raw-evidence.tar.xz'
    with archive.open('xb') as stream:
        os.chmod(archive, 0o600)
        with tarfile.open(fileobj=stream, mode='w:xz', format=tarfile.PAX_FORMAT, preset=6) as tar:
            for name in sorted(rows):
                item = tarfile.TarInfo(name)
                item.mode, item.size, item.mtime = rows[name]['mode'], rows[name]['bytes'], 0
                tar.addfile(item, io.BytesIO(contents[name]))
        stream.flush()
        os.fsync(stream.fileno())
    with tarfile.open(archive, 'r:xz') as tar:
        members = tar.getmembers()
        require([item.name for item in members] == sorted(rows), 'archive member order/set differs')
        for item in members:
            expected, raw = rows[item.name], tar.extractfile(item).read()
            require(item.isfile() and item.mode == expected['mode'] and
                    item.size == expected['bytes'] and raw == contents[item.name],
                    'complete archive readback differs')
            live, now = capture(Path(expected['path']))
            require(live == raw and now == expected, 'post-pack live readback differs')
    result = dict(schema='heptakernel.default104-v3.completed-adoption-retention.v1',
        status='ALL_ARCHIVE_AND_ORIGINAL_BYTES_MODES_MATCH', archive=identity(archive),
        files=rows, member_count=len(rows), logical_bytes=sum(row['bytes'] for row in rows.values()),
        actual_preflight=identity(PREFLIGHT/'report.json'), actual_adoption=identity(ADOPTION/'report.json'),
        actual_entry=identity(ENTRY/'report.json'), first_adoption_result=identity(ADOPTION/'adoption-result.json'),
        frozen_parent=EXPECTED_PARENT, native_objects=104, bare_make_attempts=1, bare_make_returns=1,
        actual_entry_recursive_verifier_calls=1, original_recursive_verifier_timeout_seconds=7200,
        old_48_boots_repeated=0, new_compilers=0, new_native_calls=0, new_guest_boots=0,
        packer_executes_qualification=False, packer_imports_repository_code=False,
        preparation_history_members=history['member_count'],
        preparation_archive_container=dict(original=history['archive'],
            private_copy=identity(inputs['preparation-history-r1.tar.xz']),
            original_bytes_exact=True, original_member_modes_exact=True,
            private_container_mode_is_not_an_original_mode_claim=True),
        host_tool_retention='Exact inert bytes/modes only; not a portable replacement OS or a new host qualification.',
        full_linux_acceptance='HOLD', publication_status=adoption['publication_status'],
        finished_unix_ns=time.time_ns())
    save(args.output/'manifest.json', result)
    print(json.dumps(dict(status=result['status'], archive=result['archive'],
        manifest=identity(args.output/'manifest.json'), members=len(rows),
        logical_bytes=result['logical_bytes']), sort_keys=True))


if __name__ == '__main__':
    main()
