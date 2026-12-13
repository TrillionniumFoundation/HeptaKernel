#!/usr/bin/env python3
"""Replay retained remote-CI evidence; never execute a guest or native fixture."""

import gzip
import hashlib
import json
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def main():
    root = Path(__file__).resolve().parent
    receipt = json.loads((root / 'receipt.json').read_text())
    head = 'd6badbd4f96d51fd992b1d9e432fe7946d2bb575'
    require(receipt['source_commit'] == head, 'wrong source commit')
    require(receipt['full_linux_acceptance'] == 'HOLD', 'full acceptance changed')
    require(receipt['new_guest_executions_during_this_readback'] == 0, 'execution credit changed')
    for item in receipt['evidence_files']:
        path = (root / item['path']).resolve()
        require(path.is_relative_to(root / 'provenance'), 'invalid evidence path')
        data = path.read_bytes()
        require(len(data) == item['bytes'] and sha256(data) == item['sha256'],
                'evidence bytes changed: ' + item['path'])

    provenance = root / 'provenance'
    run = json.loads((provenance / 'workflow-run.json').read_text())
    jobs = json.loads((provenance / 'workflow-jobs.json').read_text())['jobs']
    artifacts = json.loads((provenance / 'workflow-artifacts.json').read_text())['artifacts']
    require(run['id'] == receipt['ci']['run_id'] == 49044008046, 'wrong run')
    require(run['head_sha'] == head and run['run_attempt'] == 1, 'wrong run head or attempt')
    require(run['status'] == 'completed' and run['conclusion'] == 'success', 'run did not succeed')
    require(len(jobs) == 1 and jobs[0]['id'] == 150856881342, 'wrong job')
    job = jobs[0]
    require(job['run_id'] == run['id'] and job['conclusion'] == 'success', 'job mismatch')
    require(all(step['status'] == 'completed' and step['conclusion'] == 'success'
                for step in job['steps']), 'job step did not succeed')
    require(artifacts == receipt['artifacts'], 'artifact metadata changed')
    require(not receipt['artifact_payloads_downloaded'] and
            not receipt['artifact_payloads_rehashed'] and
            not receipt['per_case_artifact_reports_read'], 'artifact scope changed')

    source = json.loads(gzip.decompress((provenance / 'source-files.json.gz').read_bytes()))
    require(source['source_commit'] == head and source['tree_sha'] == receipt['source_tree'],
            'wrong source snapshot')
    require([{k: v for k, v in item.items() if k != 'utf8'} for item in source['files']]
            == receipt['source_inputs'], 'source manifest changed')
    sources = {}
    for item in source['files']:
        data = item['utf8'].encode('utf-8')
        blob = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
        require(blob == item['git_blob_sha1'] and sha256(data) == item['sha256'] and
                len(data) == item['bytes'], 'source identity changed: ' + item['path'])
        sources[item['path']] = item['utf8']
    require('boot_stack: .skip 262144' in sources['arch/x86_64/disk_init_boot.S'],
            'historical boot stack changed')
    workflow = (provenance / 'native-ext2-vfs-syscall.yml').read_bytes()
    wf = receipt['workflow_source']
    require(sha256(workflow) == wf['sha256'] and len(workflow) == wf['bytes'], 'workflow changed')
    require(hashlib.sha1(b'blob ' + str(len(workflow)).encode() + b'\0' + workflow).hexdigest()
            == wf['git_blob_sha1'], 'workflow Git identity changed')

    log = gzip.decompress((provenance / 'workflow-job.log.gz').read_bytes())
    require(len(log) == receipt['decoded_job_log']['bytes'] and
            sha256(log) == receipt['decoded_job_log']['sha256'], 'decoded log changed')
    lines = log.decode('utf-8').splitlines()
    require(len(lines) == receipt['decoded_job_log']['lines'], 'log line count changed')

    def check_observation(observation):
        timestamp, payload = lines[observation['line'] - 1].split(' ', 1)
        require(timestamp == observation['timestamp_utc'], 'observation time changed')
        require(json.loads(payload) == observation['summary'], 'observation summary changed')
        require(observation['summary']['status'] == 'PASS', 'observation did not pass')

    image = receipt['image']
    check_observation(image['image_identity_log_observation'])
    check_observation(image['object_count_log_observation'])
    observed = image['image_identity_log_observation']['summary']
    require(observed['image'] == {k: image[k] for k in ('bytes', 'path', 'sha256')},
            'image identity changed')
    require(observed['runtime_qualified'] is False and observed['qemu_boots'] == 0,
            'build/cache check gained runtime credit')
    require(image['sha256'] == '0ea0e18e3b963e1cfb1b06210197686560097331dbe3eb9e0f089fccc95de298',
            'wrong historical image')
    require(image['native_objects'] == 77 and image['boot_stack_bytes'] == 262144,
            'historical image scope changed')
    require(image['source_build_status'] == 'BUILT' and
            image['source_build_runtime_qualified'] is False, 'build scope changed')

    campaigns = receipt['campaigns']
    require(len(campaigns) == 6 and len({c['id'] for c in campaigns}) == 6, 'campaign set changed')
    for campaign in campaigns:
        check_observation(campaign['observation'])
        require(campaign['test_source'] in sources, 'missing exact test source')
        offset = campaign['command_start_line'] - 1
        command = [line.split(' ', 1)[1] for line in
                   lines[offset:offset + len(campaign['command_lines'])]]
        require(command == campaign['command_lines'], 'command changed')
        require(command[0].startswith('python3 -B ' + campaign['test_source'] + ' '),
                'test invocation changed')
        require(any('--runtime-report "build/disk-init-runtime/report.json"' in line
                    for line in command), 'runtime argument changed')
        require(offset + len(command) < campaign['observation']['line'],
                'summary precedes invocation')
    observations = {c['id']: c['observation']['summary'] for c in campaigns}
    totals = {
        'guest_boots': sum(s.get('boots', s.get('actual_guest_executions', 0))
                           for s in observations.values()),
        'actual_syscall_entries': sum(s['actual_syscalls'] for s in observations.values()),
        'owned_copied_bytes': sum(s.get('native_copied_bytes', 0) for s in observations.values()),
        'process_nonreturning_calls': observations['process_exit']['actual_syscalls'] -
                                     observations['process_exit']['completed_returns'],
        'delivered_user_page_faults': observations['permission_enforcement']['delivered_page_faults'],
    }
    require(totals == receipt['selected_campaign_totals'], 'derived totals changed')
    require(observations['permission_enforcement']['permission_fault_recovery_qualified'] is False,
            'fault-recovery scope changed')
    print(json.dumps(dict(status='PASS', source_commit=head, selected_campaigns=len(campaigns),
                          selected_totals=totals, new_guest_executions=0,
                          artifact_payloads_rehashed=False, full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    main()
