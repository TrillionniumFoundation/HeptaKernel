#!/usr/bin/env python3
"""Verify this terminal checkpoint; do not execute the subject or claim archive transfer."""
from pathlib import Path
import hashlib
import json
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Checkpoint verification requires assertions')
ROOT = Path(__file__).resolve().parent
SOURCE = '51d3e6c1af9ddb7fe661ceaad7369a0c6e9a059b'
TREE = '6ee5c461c218870d9c00348653dc9154baa08762'
ORIGINAL_JOB = '1a290e9e40c-774e-a585'
READBACK_JOB = '1a291868222-774e-ae7a'
REFERENCE_SHA = 'f83a65b2354194b45d7f7b0b8bee350d28454ca3bf48ab21ca9de16208430691'
UTILITY_SHA = '80a82c9ae4c103fc531dc0af6149a069bf94b9c582d4d20c1c8f3e6ab0f69536'


def load(name):
    return json.loads((ROOT / name).read_bytes())


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unwrap(tool):
    assert tool.get('isError') is False
    rows = [row['text'] for row in tool['content'] if row['type'] == 'text']
    assert len(rows) == 1
    return json.loads(rows[0])


def terminal(row, job):
    assert row['job_id'] == job and row['state'] == 'succeeded' and row['exit_code'] == 0
    for key in ('audit_recorded', 'output_complete', 'output_durable', 'terminal_publication_confirmed'):
        assert row[key] is True
    for key in ('cancelled', 'timed_out', 'automatic_retry'):
        assert row[key] is False
    assert row['terminal_publication_protocol'] == 1 and len(row['launch_nonce']) == 32
    for stream in ('stdout', 'stderr'):
        assert row['log_synced'][stream] is True
        assert row['log_truncated'][stream] is False
        assert row['log_errors'][stream] is None
        assert row['log_bytes'][stream]['seen'] == row['log_bytes'][stream]['stored']


def main():
    manifest = load('manifest.json')
    assert manifest['schema'] == 'heptakernel.runtime98-full30-checkpoint-files.v1'
    assert manifest['source_commit'] == SOURCE and manifest['source_tree'] == TREE
    rows = manifest['files']
    assert set(rows) == {p.name for p in ROOT.iterdir() if p.name != 'manifest.json'}
    assert len(rows) == manifest['file_count'] == 15
    for name, row in rows.items():
        assert name == Path(name).name and name not in ('', '.', '..')
        path = ROOT / name
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == row['git_blob']
    original = load('original-terminal.json')
    terminal(original, ORIGINAL_JOB)
    for name, stream in (('outer.stdout', 'stdout'), ('outer.stderr', 'stderr')):
        assert len((ROOT / name).read_bytes()) == original['log_bytes'][stream]['stored']
    outer = [json.loads(line) for line in (ROOT / 'outer.stdout').read_text().splitlines() if line.startswith('{')]
    assert outer[0]['source_inventory'] == 'PASS'
    assert outer[0]['source_files'] == 510 and outer[0]['source_commit'] == SOURCE
    assert len(outer[0]['recovered_exact_git_paths']) == 8
    steps = load('original-four-steps.json')
    assert len(steps) == 4 and [row['index'] for row in steps] == list(range(4))
    assert all(row['exit_code'] == 0 and row['elapsed_seconds'] >= 0 for row in steps)
    assert steps == [row for row in outer if 'exit_code' in row]
    assert sha((ROOT / 'original-four-steps.json').read_bytes()) == 'f48797f656488af18e75a4887ac3bf17877b38f5ef434df38c2140c6900f14b3'
    assert outer[-1]['status'] == 'PASS' and outer[-1]['source_commit'] == SOURCE
    assert (outer[-1]['native_objects'], outer[-1]['campaign_count'], outer[-1]['actual_guest_boots']) == (98, 30, 42)
    stage = [json.loads(line) for line in (ROOT / 'final-stage.stdout').read_text().splitlines()]
    assert len(stage) == 3
    assert sha((ROOT / 'final-stage.stdout').read_bytes()) == 'b48b637a33260b25e061daa8999aaee31377108691111932ede8867c34dc01b7'
    receipts = load('qualification-receipts.json')
    assert receipts == dict(image_verification=stage[0], prior27=stage[1], full30=stage[2])
    image, prior, current = stage
    assert image['status'] == 'VERIFIED' and image['runtime_qualified'] is False
    assert (image['image']['bytes'], image['image']['sha256']) == (2469356, '5dfe3d5f3eca6bfdf701c31e9eec31d17aceb51bae7d2b0a6cc5587e12e07724')
    for row in (prior, current):
        assert row['status'] == 'PASS' and row['source_commit'] == SOURCE
        assert row['native_objects'] == 98 and row['actual_guest_boots'] == 42
    assert prior['campaigns'] == 27 and current['campaign_count'] == 30
    assert (prior['report']['bytes'], prior['report']['sha256']) == (52476693, 'a9b67b562fc99becdd22c5cf5eeb465b00fb9adf1f5528194e6d5111ea494b30')
    assert (current['report']['bytes'], current['report']['sha256']) == (52680527, '79defdfb26d394c51511b3799573d75a602fc7be72925f483ff60fe22fd336ad')
    assert current['report']['path'] == outer[-1]['report']
    saved = load('readback-launch.json')
    readback_terminal = load('readback-terminal.json')
    assert readback_terminal == unwrap(saved['runtime98_readback_terminal'])
    terminal(readback_terminal, READBACK_JOB)
    launch = unwrap(saved['runtime98_readback_launch'])
    request = saved['runtime98_readback_launch_request']
    assert launch['job']['id'] == READBACK_JOB and launch['job']['launch_state'] == 'launched'
    assert launch['job']['request_digest'] == 'f19fc076d5b0aa179be234c2913ca0e7fdb7d1b9de7a511c90753395915792c5'
    assert launch['job']['args'] == request['args']
    assert request['args'] == ['-B', '/home/qq/heptakernel-runtime98-full30-readback-r1-951e7f116f9f.py']
    assert launch['job']['executable'] == request['executable'] == '/usr/bin/python3'
    assert launch['job']['idempotency_key'] == request['idempotency_key']
    uploads = [unwrap(row) for row in saved['runtime98_readback_uploads']]
    for name, pin, row in zip(('reference-driver.py', 'readback-utility.py'), (REFERENCE_SHA, UTILITY_SHA), uploads, strict=True):
        raw = (ROOT / name).read_bytes()
        assert sha(raw) == pin == row['sha256']
        assert len(raw) == row['written'] == row['size']
    read = unwrap(saved['runtime98_readback_stdout'])
    assert read['job_id'] == READBACK_JOB and read['audit_recorded'] is True
    assert read['stdout']['offset'] == read['stderr']['offset'] == 0
    assert read['stdout']['eof'] and read['stderr']['eof']
    raw = (ROOT / 'readback.stdout').read_bytes()
    assert raw == bytes.fromhex(read['stdout']['bytes_hex'])
    assert len(raw) == read['stdout']['size'] == read['stdout']['next_offset'] == 701
    assert read['stderr']['size'] == read['stderr']['next_offset'] == 0
    assert readback_terminal['log_bytes']['stdout']['stored'] == len(raw)
    assert readback_terminal['log_bytes']['stderr']['stored'] == 0
    summary = load('artifact-readback-summary.json')
    assert summary == json.loads(raw) and summary['status'] == 'PASS'
    assert (summary['file_count'], summary['source_files']) == (602, 552)
    assert summary['new_native_entries'] == summary['new_guest_boots'] == 0
    expected = {'archive': (16840736, 'a8f1cc605a249f84b424cf12606b764ce40f66a0596a3079a98e4bf73179bd51'), 'manifest': (161820, '0bdc07a6434f5e8565f3552d79e485005f01100cc096d287671f86aed964ea42'), 'readback': (193206, 'ab1d0d81db06d3affb041e54e0f724f4a26353bb521486010f49e452d45d1949')}
    for key, pin in expected.items():
        assert (summary[key]['bytes'], summary[key]['sha256']) == pin
    cp = load('checkpoint.json')
    assert cp['schema'] == 'heptakernel.runtime98-full30-terminal-checkpoint.v1'
    assert cp['source_commit'] == SOURCE and cp['source_tree'] == TREE
    assert cp['qualification_status'] == cp['remote_readback_status'] == 'PASS'
    assert cp['original_job_id'] == ORIGINAL_JOB and cp['remote_readback_job_id'] == READBACK_JOB
    assert cp['original_job_terminal'] == 'succeeded' and cp['original_exit_code'] == 0
    for key, count in {'original_native_objects':98, 'original_assembly_call_sites':26, 'original_campaign_count':30, 'original_prior_campaign_count':27, 'original_actual_guest_boots':42, 'original_builder_source_files':510, 'original_acceptance_step_count':4, 'remote_source_git_blob_count':552, 'remote_archive_file_count':602}.items():
        assert cp[key] == count
    assert cp['archive'] == summary['archive'] and cp['archive_manifest'] == summary['manifest']
    assert cp['complete_remote_readback_report'] == summary['readback']
    assert cp['archive_transfer_status_at_this_checkpoint'] == 'PENDING'
    assert cp['archive_full_local_byte_verification_at_this_checkpoint'] is False
    assert cp['all_four_original_command_arrays_checked_in_remote_readback'] is True
    assert cp['original_external_driver_path_authenticated'] is False
    assert cp['reference_driver_sha256'] == REFERENCE_SHA
    assert cp['complete_runtime_matrix_qualified'] is cp['full_hia_rewrite_complete'] is False
    assert cp['full_linux_acceptance'] == 'HOLD'
    assert cp['new_compiler_invocations'] == cp['new_native_entries'] == cp['new_guest_boots'] == 0
    print(json.dumps(dict(status='PASS_TERMINAL_CHECKPOINT', source_commit=SOURCE, original_campaigns=30, original_guest_boots=42, original_native_objects=98, included_files=len(rows)+1, archive_transfer='PENDING', complete_archive_verified_locally=False, new_native_entries=0, new_guest_boots=0), sort_keys=True))


if __name__ == '__main__':
    main()
