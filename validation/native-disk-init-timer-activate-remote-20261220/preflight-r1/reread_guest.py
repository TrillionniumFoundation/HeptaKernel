"""Independently reobserve saved runtime102 evidence; never launch a guest."""
from pathlib import Path
from collections import Counter
import hashlib
import json
import re
import sys

assert __debug__ and not sys.flags.optimize
root, saved, output = (Path(value).resolve() for value in sys.argv[1:4])
sys.path[:0] = [str(root / 'tools'), str(root / 'tests')]
import test_disk_init_timer_activate_guest as owner
import disk_init_timer_activate_runtime_build_support as native

output.mkdir(parents=True, exist_ok=False)
sha = lambda raw: hashlib.sha256(raw).hexdigest()
canonical = lambda value: json.loads(json.dumps(value, sort_keys=True))


def identity(path):
    path = Path(path).resolve()
    digest, count = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            digest.update(block)
            count += len(block)
    return dict(path=str(path), bytes=count, sha256=digest.hexdigest())


def original_files():
    result = {}
    for path in sorted(saved.parent.rglob('*')):
        assert not path.is_symlink(), path
        if path.is_file():
            result[str(path.relative_to(saved.parent))] = identity(path)
    return result


def check_machine(machine):
    for row in machine['dumps'].values():
        assert identity(row['file']['path']) == row['file']
        assert row['file']['bytes'] == row['bytes']
    row = machine['cpu_registers_snapshot']
    assert identity(row['path']) == row
    assert canonical(owner.support.cpu_registers(Path(row['path']).read_text())) == machine['cpu']


before = original_files()
report = json.loads(saved.read_bytes())
assert report['schema'] == owner.SCHEMA and report['status'] == 'PASS'
assert report['normal_guest_campaign_qualified'] is True
assert report['runtime_qualified'] is report['full_runtime_matrix_qualified'] is False
assert report['changed_runtime_image_executions'] == 0
built = owner.verify_inputs(report)
assert report['case_plan'] == owner.cases()
assert [row['case'] for row in report['results']] == owner.cases()
manifest_row = report['artifact_manifest']
manifest_path = Path(manifest_row['path'])
assert identity(manifest_path)['sha256'] == manifest_row['sha256']
manifest = json.loads(manifest_path.read_bytes())
actual = {name: dict(bytes=row['bytes'], sha256=row['sha256']) for name,row in before.items()
    if Path(name).name not in ('report.json', 'artifact-manifest.json')}
assert actual == manifest and len(actual) == manifest_row['files']

metadata_path = Path(report['prerequisite_reports']['metadata']['path'])
metadata = json.loads(metadata_path.read_bytes())
assert metadata['schema'] == owner.metadata.SCHEMA and metadata['status'] == 'PASS'
assert (metadata['original_rejected_controls'], metadata['added_timer_controls'],
        metadata['rejected_controls']) == (56, 48, 104)
assert len(metadata['controls']) == len({row['name'] for row in metadata['controls']}) == 104
assert all(row['status'] == 'REJECT' and row['executed'] is False for row in metadata['controls'])
assert metadata['native_executions'] == metadata['guest_executions'] == metadata['changed_image_executions'] == 0
assert metadata['original_source_projection'] == owner.metadata.retained.source_guard.check(root)
for name,row in metadata['original_artifacts'].items():
    assert identity(name) == row
current = built['native']
prefix101 = native.read_preserved_runtime(current)
inputs = native.base.bootcall_inputs(prefix101)
for name in ('linked', 'image'):
    parsed = owner.runtime.elf(Path(built['executable'][name]['path']).read_bytes())
    assert owner.metadata.metadata.bind_image(current['object_paths'], current['object_sha256'],
        current['timer_activate']['caller'], current['timer_activate_selected_provider'], parsed) == metadata['timer_metadata']
    assert owner.metadata.retained.owner.bootcall.bind_image(inputs, parsed) == metadata['retained_bootcall_metadata']

transport = owner.transport.verify_saved(report['prerequisite_reports']['transport']['path'])
assert transport == report['transport_saved_replay']
assert transport['new_native_entries'] == transport['new_compiled_control_calls'] == transport['guest_executions'] == 0
timer_path = Path(report['prerequisite_reports']['timer_component']['path'])
timer = json.loads(timer_path.read_bytes())
assert timer['status'] == 'PASS' and timer['total_native_coordinator_calls'] == 882
assert timer['actual_coordinator_calls'] == 858 and timer['compiled_control_calls'] == 24
assert timer['actual_privileged_terminal_calls'] == timer['guest_executions'] == 0
timer_trace = owner.timer_component.verify_saved(timer_path.parent / 'calls.jsonl.gz')
assert timer_trace == timer['independent_trace_readback']
protected = json.loads((timer_path.parent / 'protected-shapes.json').read_bytes())
assert protected == json.loads((timer_path.parent / 'protected-child.stdout').read_bytes())
assert protected['status'] == 'PASS' and protected['native_calls'] == 12
assert [(row['kind'],row['length']) for row in protected['cases']] == [
    (kind,length) for kind in ('null','protected') for length in owner.timer_component.BAD_SHAPES]
assert all(row['result'] == owner.timer_component.MASK - 21 and row['observations'] == [0] * 42
    for row in protected['cases'])
attempts = [json.loads(line) for line in (timer_path.parent / 'protected-attempts.jsonl').read_text().splitlines()]
assert len(attempts) == 24
for index,row in enumerate(protected['cases']):
    assert attempts[2*index] == dict(kind=row['kind'],length=row['length'],stage='before_call')
    assert attempts[2*index+1] == dict(row,stage='returned')

results = []
for receipt in report['results']:
    case = receipt['case']
    original_path = Path(receipt['original_report']['path'])
    assert identity(original_path) == receipt['original_report']
    original = json.loads(original_path.read_bytes())
    assert original['status'] == 'PASS' and original['runtime_image'] == built['executable']['image']
    folder = output / case['name']
    folder.mkdir()
    fixture = original['fixture']
    assert sha(Path(fixture['image']).read_bytes()) == fixture['image_sha256']
    if case['cohort'] in ('normal', 'process'):
        (folder / 'debug.log').write_bytes((original_path.parent / 'debug.log').read_bytes())
        machine = original['machine']
        check_machine(machine)
        if case['cohort'] == 'normal':
            module = original.get('module')
            if module is not None:
                assert identity(module['path']) == module
            observed = owner.support.observe(folder, built, fixture, machine, case['kind'],
                Path(module['path']) if module is not None else None)
        else:
            observed = owner.process.observe(folder, built, fixture, machine)
        assert canonical(observed) == original['observations']
        machines = [machine]
        actual_syscalls, completed_returns = observed['actual_syscalls'], observed['completed_returns']
    else:
        assert case['cohort'] == 'timer'
        machines = original['machine']['snapshots']
        assert len(machines) == 2
        trace_path = original_path.parent / 'hardware.log'
        assert identity(trace_path) == original['machine']['trace']
        trace = trace_path.read_text()
        all_events = owner.timer.hardware_events(trace)
        events = [event for event in all_events if event['vector'] == 32]
        assert len(re.findall(r'^Servicing hardware INT=0x20$',trace,re.M)) == len(events)
        headers = re.findall(r'^\s*\d+: v=20 e=([0-9a-f]+) i=(\d+) cpl=(\d+)',trace,re.M)
        assert len(headers) == len(events) and all(error == '0000' and origin == '0' and cpl == '3'
            for error,origin,cpl in headers)
        assert all(event['vector'] == 32 for event in all_events if event['cpl'] == 3)
        assert len(events) == machines[-1]['ticks'] == original['actual_cpl3_irqs']
        user = original['program']
        work = [event for event in events if not(user['symbols']['user_pause'] <= event['rip'] < user['symbols']['user_pause_end'])]
        assert len(work) >= 2 and len(work) == original['workload_irq_events']
        wanted = owner.support.expected_calls(fixture)
        observed = []
        for index,machine in enumerate(machines):
            check_machine(machine)
            snapshot_output = folder / ('snapshot-' + str(index))
            snapshot_output.mkdir()
            (snapshot_output / 'debug.log').write_bytes((original_path.parent / ('snapshot-'+str(index)) / 'debug.log').read_bytes())
            observed.append(dict(runtime=owner.support.observe(snapshot_output,built,fixture,machine,'positive'),
                timer=owner.timer.check_timer(machine,built,fixture,events,wanted)))
        assert canonical(observed) == original['observations']
        first,second = machines
        assert second['ticks'] >= first['ticks'] + 8
        assert original['additional_idle_irqs'] == second['ticks'] - first['ticks']
        symbols = built['physical_binding']['symbols']
        _,at0,get0 = owner.timer.kernel_memory(first,symbols)
        _,at1,get1 = owner.timer.kernel_memory(second,symbols)
        for name,size in (('runtime_state',256),('frame_bridge_context',13712),('user_first',8192),
                ('pmm_work',12288),('pmm_metadata',4096),('user_memory_work',12288),('user_memory_claim_state',16),
                ('loader_alias_retire_state',16),('loader_alias_retire_receipt',64),('paging_request',320),('paging_receipt',32),
                ('gs_descriptor',32),('process_state',32)):
            owner.support.compare(get1(name,size),get0(name,size),'Saved resumed timer preserves '+name)
        for name in owner.support.USER_FRAME_NAMES:
            label='allocated-user-'+name
            owner.support.compare(Path(second['dumps'][label]['file']['path']).read_bytes(),
                Path(first['dumps'][label]['file']['path']).read_bytes(),'Saved additional IRQs preserve '+name)
        owner.support.compare(at1(symbols['syscall_top']-160,160),at0(symbols['syscall_top']-160,160),'Saved last syscall frame')
        assert owner.timer.corruption_controls(second,built,fixture,events,wanted) == original['observer_controls']
        assert len(original['observer_controls']) == 8
        actual_syscalls, completed_returns = user['actual_syscall_goal'], len(wanted)
        assert (actual_syscalls,completed_returns) == (original['actual_syscalls'],original['completed_returns'])
    requests = [owner.observe_request(built,machine) for machine in machines]
    timers = [owner.observe_timer(built,machine) for machine in machines]
    assert requests == receipt['request_observations'] and timers == receipt['timer_observations']
    assert (actual_syscalls,completed_returns) == (receipt['actual_syscalls'],receipt['completed_returns'])
    results.append(dict(name=case['name'],cohort=case['cohort'],status='PASS',snapshots=len(machines),
        original_report=identity(original_path),actual_syscalls=actual_syscalls,completed_returns=completed_returns,
        original_observer_reread=True,request_bytes=214*len(machines),timer_bytes=16*len(machines)))

assert len(results) == 14 and Counter(row['cohort'] for row in results) == dict(normal=4,process=6,timer=4)
assert sum(row['snapshots'] for row in results) == 18
assert sum(row['actual_syscalls'] for row in results) == report['actual_syscalls']
assert sum(row['completed_returns'] for row in results) == report['completed_returns']
assert report['actual_syscalls'] - report['completed_returns'] == 6
assert original_files() == before
owner.verify_inputs(report)
result = dict(schema='heptakernel.runtime102-independent-original-evidence-reread.v1',status='PASS',
    original_guest_report=identity(saved),original_files_reread=len(before),original_files_unchanged=True,
    original_case_reports=14,original_machine_snapshots=18,metadata_controls_retained=104,
    transport_saved_replay=transport,timer_saved_trace=timer_trace,protected_shape_results_reread=12,
    complete_request_bytes_compared=3852,complete_timer_observation_bytes_compared=288,
    cases=results,new_native_entries=0,new_guest_executions=0,new_compilations=0,
    runtime_qualified=False,full_runtime_matrix_qualified=False,full_linux_acceptance='HOLD')
(output/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps({key:value for key,value in result.items() if key != 'cases'},sort_keys=True))
