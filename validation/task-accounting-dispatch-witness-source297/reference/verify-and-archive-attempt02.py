#!/usr/bin/env python3
"""Passive original-data validation and archive only; no project imports."""
from pathlib import Path
import collections
import hashlib
import json
import os
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / 'task-dispatch-witness-source297'
REF = BASE / 'reference'
OUT = BASE / 'model-attempts/attempt02'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def save(path, raw):
    with path.open('xb') as f:
        os.fchmod(f.fileno(), 0o644)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    require(path.read_bytes() == raw, 'saved readback')


def main():
    original = (OUT / 'pure-byte-model-report.json').read_bytes()
    require(identity(original)['sha256'] == 'e896ec4e69fcb2ce9da10aa8f8438c145c54d4e0455ef93e4231cd025b00dccb', 'report pin')
    report = json.loads(original)
    require(report['status'] == 'PURE_BYTE_MODEL_PASS' and report['pending'] is None, 'terminal report')
    require(report['error'] is None and not report['finalization_errors'] and not report['audit_rejected_events'], 'report errors')
    require(report['reference_revision'] == 3, 'source revision')
    records = report['records']
    raw_rows = [json.loads(line) for line in (OUT / 'raw.jsonl').read_text().splitlines()]
    expected = json.loads((OUT / 'case-inputs-before-model.json').read_bytes())
    journal = [json.loads(line) for line in (OUT / 'journal.jsonl').read_text().splitlines()]
    require(len(records) == len(raw_rows) == len(expected) == 193, 'complete row counts')
    require(len(journal) == 4 * len(records), 'journal rows')
    require(len({row['name'] for row in records}) == len(records), 'unique fixed labels')
    histories = collections.defaultdict(list)
    for index, (row, raw, planned) in enumerate(zip(records, raw_rows, expected)):
        require(row['index'] == raw['index'] == planned['index'] == index, 'sequential indices')
        require(row['verified'] is True and raw['verified'] is False, 'RAW-before-VERIFIED flags')
        require(dict(row, verified=False) == raw, 'complete raw/report byte-record fields')
        require(all(row[key] == value for key, value in planned.items()), 'frozen expected record')
        payload = bytes.fromhex(row['capsule_hex'])
        public = bytes.fromhex(row['public_before_hex'])
        work = bytes.fromhex(row['work_before_hex'])
        after_public = bytes.fromhex(row['public_after_hex'])
        after_work = bytes.fromhex(row['work_after_hex'])
        require(row['capsule_hex'] == row['capsule_after_hex'], 'capsule unchanged')
        require(row['actual_status'] == row['expected_status'], 'full-u64 expected status')
        require(type(row['actual_status']) is int and 0 <= row['actual_status'] < 1 << 64, 'u64 status')
        require(row['public_after_hex'] == row['expected_public_hex'], 'full public expected bytes')
        require(row['work_after_hex'] == row['expected_work_hex'], 'full work expected bytes')
        require(not row['actual_accounting_commit'], 'no accounting entry')
        require(row['real_observe_attempts'] == row['real_observe_returns'], 'real model returned')
        require(row['fixture_attempts'] == row['fixture_returns'], 'fixture returned')
        calls = row['real_observe_returns'] + row['fixture_returns']
        require(calls == row['returned_provider_calls'] == row['expected_provider_calls'], 'provider counts')
        if row['actual_status']:
            require(after_public == public, 'all nonzero public bytes retained')
        if calls == 0:
            require(after_work == work, 'local refusal full work retained')
        else:
            require((len(payload), len(public), len(work)) == (256, 800, 2328), 'provider exact shape')
            require(after_work[112:] == work[112:], 'full original observe private tail')
            require(after_public[160:] == public[160:], 'retained640 unchanged')
            words = [int.from_bytes(payload[i:i+8], 'little') for i in range(0, 256, 8)]
            fields = [1] + [words[i] for i in (4, 5, 6, 7, 8, 9)] + [0]
            fields += [words[i] for i in (15, 23, 21, 24, 25, 27)]
            stage = b''.join(value.to_bytes(8, 'little') for value in fields)
            require(after_work[:112] == stage and row['observation_hex'] == stage.hex(), 'explicit field mapping')
        if not row['shape_only']:
            require((len(payload), len(public), len(work)) == (256, 800, 2328), 'ordinary fixed roots')
        if row['synthetic_provider_status'] is None:
            require(row['fixture_attempts'] == 0, 'ordinary path did not use synthetic fixture')
        else:
            require(row['real_observe_attempts'] == 0, 'fixture did not call old model')
        if row['history'] is not None:
            chain = histories[row['history']]
            if chain:
                previous = records[chain[-1]]
                require(row['public_before_hex'] == previous['public_after_hex'], 'history public continuity')
                require(row['work_before_hex'] == previous['work_after_hex'], 'history private continuity')
            chain.append(index)
        for phase_offset, phase in enumerate(('ATTEMPT', 'RETURN', 'RAW', 'VERIFIED')):
            event = journal[4 * index + phase_offset]
            require((event['index'], event['phase']) == (index, phase), 'four-phase order')
            counts = event['counters']
            require(counts['journal_records'] == 4 * index + phase_offset, 'persisted prior journal count')
            require(counts['attempts'] == index + int(phase_offset > 0), 'ATTEMPT boundary')
            require(counts['returns'] == index + int(phase_offset > 0), 'RETURN-before-journal fact')
            require(counts['raw_records'] == index + int(phase_offset > 1), 'RAW-before-journal fact')
            require(counts['verified'] == index + int(phase_offset > 2), 'VERIFIED-before-journal fact')
    require(set(histories) == set(report['histories']) and len(histories) == 6, 'history set')
    for name, indices in histories.items():
        saved = report['histories'][name]
        last = records[indices[-1]]
        require(len(indices) == 7 and saved['indices'] == indices, 'complete history indices')
        require(saved['public_hex'] == last['public_after_hex'] and
                saved['work_hex'] == last['work_after_hex'], 'history terminal bytes')
    counts = report['counters']
    require(all(counts[key] == len(records) for key in ('attempts', 'returns', 'raw_records', 'verified')), 'all rows completed')
    require(counts['verified_success'] == sum(row['actual_status'] == 0 for row in records), 'actual successes')
    require(counts['verified_refusal'] == sum(row['actual_status'] != 0 for row in records), 'actual refusals')
    require(counts['old_observe_model_attempts'] == counts['old_observe_model_returns'] ==
            sum(row['real_observe_returns'] for row in records), 'actual old model counts')
    require(counts['fixture_provider_attempts'] == counts['fixture_provider_returns'] ==
            sum(row['fixture_returns'] for row in records), 'actual fixture counts')
    require(counts['entry_source_checks'] == 2 * len(records) and counts['journal_records'] == len(journal), 'actual complete evidence counts')
    shape = [row['index'] for row in records if row['shape_only']]
    fixture = [row['index'] for row in records if row['synthetic_provider_status'] is not None]
    ordinary = [row['index'] for row in records if not row['shape_only'] and row['synthetic_provider_status'] is None]
    require(shape == list(range(145, 151)) and fixture == [143, 144], 'model-only exact indices')
    require(ordinary == list(range(143)) + list(range(151, 193)), 'ordinary selection complete')
    require(report['source_before'] == report['source_after'] and report['before_and_after_source_identities_equal'], 'source before/after')
    for label, ident in report['source_before'].items():
        original_path = Path(report['source_original_paths'][label])
        saved_path = OUT / 'inputs' / label
        require(original_path.is_file() and saved_path.is_file() and
                not original_path.is_symlink() and not saved_path.is_symlink(), 'source path types')
        current, saved = original_path.read_bytes(), saved_path.read_bytes()
        require(current == saved and identity(current) == ident, 'fresh complete source saved/current')
        require(stat.S_IMODE(original_path.stat().st_mode) == stat.S_IMODE(saved_path.stat().st_mode) == 0o644, 'source modes')
    stdout_path, stderr_path = REF / 'actual-model-attempt02.stdout', REF / 'actual-model-attempt02.stderr'
    stdout = json.loads(stdout_path.read_bytes())
    require(stdout['status'] == report['status'] and stdout['counters'] == counts, 'full original stdout terminal')
    require(stderr_path.read_bytes() == b'', 'original stderr')
    sdk_path = REF / 'actual-attempt02-tool-originals.json'
    sdk = json.loads(sdk_path.read_bytes())['records']
    launch = sdk['witness297_model_attempt02_actual_launch_sdk']['result']
    terminal = sdk['witness297_model_attempt02_actual_terminal_sdk']['result']
    require(launch['session_id'] == 52091 and terminal['exit_code'] == 0 and
            terminal['chunk_id'] == '0f47d3', 'original actual terminal receipt')
    validation = dict(schema='heptakernel.witness297.attempt02-passive-data-review.v1',
        status='PASSIVE_ORIGINAL_DATA_AND_RETENTION_PASS', original_report=identity(original),
        original_terminal=terminal, actual_counts=counts, checked_records=len(records),
        checked_journal_records=len(journal), ordinary_indices=ordinary,
        shape_only_indices=shape, synthetic_provider_indices=fixture,
        history_indices=dict(histories), complete_current_saved_sources=True,
        complete_raw_expected_actual_and_history_bytes=True,
        row_RAW_verified_false_before_VERIFIED_true_preserved=True,
        actual_process_exit_known=True, process_group_absence_not_separately_measured=True,
        no_project_imports=True, no_model_or_case_execution=True,
        compiler_decoder_DSO_native=0, full_linux_acceptance='HOLD')
    check_path = REF / 'actual-attempt02-passive-data-review.json'
    save(check_path, (json.dumps(validation, indent=2, sort_keys=True) + '\n').encode())
    all_entries = sorted(OUT.rglob('*'))
    require(not any(p.is_symlink() for p in all_entries), 'no symlink in originals')
    paths = [p for p in all_entries if p.is_file()] + [stdout_path, stderr_path, sdk_path,
        check_path, Path(__file__).resolve(), ROOT / 'dispatch297-root-review/model-launch-review-attempt02.json']
    rows = []
    for path in paths:
        require(path.is_file() and not path.is_symlink(), 'regular retained file')
        data = path.read_bytes()
        rows.append(dict(member=path.relative_to(ROOT).as_posix(), original_path=str(path),
                         mode=stat.S_IMODE(path.stat().st_mode), **identity(data)))
    archive = REF / 'actual-attempt02-complete.tar.xz'
    with tarfile.open(archive, 'x:xz') as tf:
        for path in paths:
            tf.add(path, arcname=path.relative_to(ROOT).as_posix(), recursive=False)
    with archive.open('rb') as f:
        os.fsync(f.fileno())
    with tarfile.open(archive, 'r:xz') as tf:
        members = tf.getmembers()
        require([m.name for m in members] == [row['member'] for row in rows], 'complete ordered members')
        for member, row, path in zip(members, rows, paths):
            require(member.isfile() and not member.issym() and not member.islnk(), 'archive ordinary member')
            require(member.mode == row['mode'], 'complete original member mode')
            with tf.extractfile(member) as stream:
                data = stream.read()
            require(data == path.read_bytes() and identity(data) ==
                    {key: row[key] for key in ('bytes', 'sha256', 'git_blob')}, 'complete member byte identity')
    index = dict(schema='heptakernel.witness297.actual-attempt02-complete-archive-index.v1',
        archive=identity(archive.read_bytes()), members=rows, member_count=len(rows),
        raw_bytes=sum(row['bytes'] for row in rows), full_member_byte_and_mode_readback=True,
        passive_review=identity(check_path.read_bytes()), original_execution_terminal=terminal,
        model_reruns=0, project_imports=0, compiler_decoder_DSO_native=0)
    save(REF / 'actual-attempt02-complete.index.json',
         (json.dumps(index, indent=2, sort_keys=True) + '\n').encode())
    print(json.dumps({key: value for key, value in index.items() if key != 'members'}, sort_keys=True))


if __name__ == '__main__':
    main()
