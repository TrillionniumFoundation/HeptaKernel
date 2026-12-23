#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the retained V1 image copied through real user mappings into its active workspace.

The observer writes no live guest memory, registers or code. All old physical
claims remain until halt; the only new writes affect the active workspace snapshot. Legacy
anonymous/user consumers remain stopped in this exclusive BSP experiment.
"""
from __future__ import annotations
import argparse, ast, json, shutil, socket, struct, subprocess, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Pair bootstrap guest requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_task_pair_image_snapshot_v1_runtime as runtime
import test_guest_disk_init_task_pair_image_plan_v1 as planner_previous
import task_pair_image_snapshot_v1_cases as snapshot_model
import test_guest_disk_init_task_pair_domain_bootstrap_v1 as domain_previous
import task_pair_image_plan_v1_cases as image_model
import test_guest_disk_init_workspace_lease_v1 as previous
import default_task_pool_pair_oracle as pair_model
import test_guest_disk_init_task_pair_bootstrap_v1 as paired_previous
import default_task_pair_domain_bootstrap_v1_oracle as domain_model
DOMAIN_MODEL_SHA = "efffaaaa05740ddeabf1500ee37c699b68f2ed8ed8df849997d04493a3d71088"
claim_guest, support, ram = previous.claim_guest, previous.support, previous.ram
sha, identity, write_json = runtime.sha, runtime.identity, runtime.write_json
saved, accessor, snapshot = previous.saved, previous.accessor, previous.snapshot
same_table_word, immutable_text = previous.same_table_word, previous.immutable_text
HardwareBreakpoints = previous.HardwareBreakpoints
MASK, NX, LOW, HIGH = previous.MASK, previous.NX, previous.LOW, previous.HIGH
FAULT_ADDRESS, FAULT_BYTE = previous.FAULT_ADDRESS, previous.FAULT_BYTE
SCHEMA = 'heptakernel.disk-init-task-pair-image-snapshot-guests.v1'
PAIR_BYTES, WORK_BYTES = 49408, 53504
ORACLE_SHA = '0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4'


def lease_observer_derivation():
    return previous_observer_derivations()['functions']['observe_lease']


def prediction(boot):
    assert sha(Path(pair_model.__file__).read_bytes()) == ORACLE_SHA
    status, after, init_info = pair_model.predict('init', (boot, bytes(WORK_BYTES), bytes(PAIR_BYTES)))
    _, work, pair = after
    validate_status, validate_info, calls = 0, None, 0
    if status == 0:
        validate_status, checked, validate_info = pair_model.predict('validate', (boot, pair, work))
        assert validate_status == 0 and checked[:2] == (boot, pair)
        work = checked[2]; calls = 1
    domains = []
    # Predictions choose read-only observation addresses before the native call.
    # They never grant, zero, map or dereference a host physical address.
    candidate = after[1]
    for slot, base in enumerate(pair_model.DOMAIN_OFFSETS):
        domain = candidate[base:base + 16384]
        ready = domain[:8] == b'HKDDOM01'
        frames = list(struct.unpack_from('<6Q', domain, 128)) if ready else []
        if ready:
            low, high = pair_model.WINDOWS[slot]
            assert len(set(frames)) == 6 and all(low <= p < high and p % 4096 == 0 for p in frames)
        domains.append(dict(slot=slot, ready=ready, candidate_physical_pages=frames))
    pages = [p for domain in domains for p in domain['candidate_physical_pages']]
    assert len(pages) == len(set(pages))
    return dict(init_status=status, validate_status=validate_status, validate_calls=calls,
        init_model=init_info, validate_model=validate_info, domains=domains, pages=pages,
        pair=pair, work=work)


def argv(qemu, built, fixture, seed, case, output, descriptors):
    assert case['board'] in ('pc', 'q35') and case['ram_mib'] in (32, 64, 128)
    assert len(descriptors) == len(set(descriptors)) == 2
    assert all(type(fd) is int and fd > 2 for fd in descriptors)
    bus = 'pci.0' if case['board'] == 'pc' else 'pcie.0'
    return [str(qemu), '-machine', case['board'], '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1', '-m', str(case['ram_mib']) + 'M',
        '-nodefaults', '-no-user-config', '-display', 'none', '-serial', 'none', '-no-reboot', '-S',
        '-kernel', built['executable']['image']['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'], **{'node-name':'ext2-file', 'read-only':True, 'auto-read-only':False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file', **{'node-name':'ext2', 'read-only':True, 'auto-read-only':False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-device', 'loader,file=' + str(seed) + ',addr=0x61f000,force-raw=on',
        '-chardev', 'socket,id=qmp,fd=' + str(descriptors[0]), '-mon', 'chardev=qmp,mode=control',
        '-chardev', 'socket,id=gdb,fd=' + str(descriptors[1]), '-gdb', 'chardev:gdb',
        '-d', 'int', '-D', str(Path(output) / 'hardware.log')]


def candidate_dumps(monitor, output, pages):
    output.mkdir(parents=True, exist_ok=False)
    return [monitor.dump(p, 4096, output / ('page-' + str(index) + '.bin')) for index, p in enumerate(pages)]


def run_machine(output, built, fixture, seed, qemu, case):
    s = built['physical_binding']['symbols']; qp, qc = socket.socketpair(); gp, gc = socket.socketpair()
    descriptors = [qc.fileno(), gc.fileno()]
    args = argv(qemu, built, fixture, seed, case, output, descriptors)
    record = dict(command=args, image=built['executable']['image'], case=case, descriptors=descriptors,
        preboot_seed=identity(seed), started_monotonic_ns=time.monotonic_ns(), status='FAIL', control_data_writes=0)
    stdout, stderr = (output / 'qemu.stdout').open('wb'), (output / 'qemu.stderr').open('wb')
    process = monitor = debugger = None
    try:
        process = subprocess.Popen(args, stdout=stdout, stderr=stderr, pass_fds=tuple(descriptors))
        qc.close(); gc.close(); monitor = support.QMP(qp, output / 'qmp.jsonl')
        debugger = HardwareBreakpoints(gp, output / 'hardware-breakpoints.jsonl')
        assert monitor.command('query-status')['running'] is False
        record['poweron_workspace'] = monitor.dump(LOW, HIGH - LOW, output / 'poweron-workspace.bin')
        assert saved(record['poweron_workspace']) == claim_guest.seed_bytes()
        record['poweron_claim'] = monitor.dump(s['workspace_claim_control'], 24640, output / 'poweron-claim.bin')
        assert saved(record['poweron_claim']) == bytes(24640)
        extent = s['__kernel_end'] - s['workspace_lease_before']
        record['poweron_lease_roots'] = monitor.dump(s['workspace_lease_before'], extent, output / 'poweron-lease-roots.bin')
        assert saved(record['poweron_lease_roots']) == bytes(extent)
        first = s['workspace_lease_arguments_site']; debugger.add(first)
        record['prelease_stop_reply'] = debugger.continue_to_stop()
        assert monitor.command('query-status')['running'] is False
        record['before'] = snapshot(monitor, output / 'before', s)
        assert record['before']['cpu']['rip'] == first; debugger.remove(first)
        second = s['task_pair_bootstrap_begin']; debugger.add(second)
        record['prepair_stop_reply'] = debugger.continue_to_stop()
        assert monitor.command('query-status')['running'] is False
        record['prepair'] = snapshot(monitor, output / 'prepair', s)
        assert record['prepair']['cpu']['rip'] == second and record['prepair']['cpu']['rax'] == 0
        get = accessor(record['prepair'], s); predicted = prediction(get('boot_work', 16384))
        record['candidate_pages_before'] = candidate_dumps(monitor, output / 'candidate-pages-before', predicted['pages'])
        record['prepair_pmm'] = support.dump_allocated_user_memory(monitor, record['prepair'], s, output / 'prepair')
        debugger.remove(second)
        record['domain_expected'] = predicted['init_status'] == predicted['validate_status'] == 0
        record['predomain'] = None
        if record['domain_expected']:
            third = s['task_pair_domain_call']; debugger.add(third)
            record['predomain_stop_reply'] = debugger.continue_to_stop()
            assert monitor.command('query-status')['running'] is False
            record['predomain'] = snapshot(monitor, output / 'predomain', s)
            assert record['predomain']['cpu']['rip'] == third
            debugger.remove(third)
        record['preplan'] = None
        if record['domain_expected']:
            fourth = s['task_pair_image_plan_call']; debugger.add(fourth)
            record['preplan_stop_reply'] = debugger.continue_to_stop()
            assert monitor.command('query-status')['running'] is False
            record['preplan'] = snapshot(monitor, output / 'preplan', s)
            assert record['preplan']['cpu']['rip'] == fourth
            debugger.remove(fourth)
        record['presnapshot'] = None
        if record['domain_expected']:
            fifth = s['task_pair_image_snapshot_call']; debugger.add(fifth)
            record['presnapshot_stop_reply'] = debugger.continue_to_stop()
            assert monitor.command('query-status')['running'] is False
            record['presnapshot'] = snapshot(monitor, output / 'presnapshot', s)
            assert record['presnapshot']['cpu']['rip'] == fifth
            record['presnapshot_pmm'] = support.dump_allocated_user_memory(monitor, record['presnapshot'], s, output / 'presnapshot')
            debugger.remove(fifth)
        completion = s['task_pair_image_snapshot_results'] + 16 if record['domain_expected'] else s['task_pair_bootstrap_results'] + 32
        debugger.continue_without_stop()
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            assert process.poll() is None, ('QEMU ended', process.returncode)
            if monitor.physical(completion)[0]:
                monitor.command('stop'); cpu = support.cpu_registers(monitor.human('info registers'))
                if cpu['hlt'] and not cpu['smm']: break
                monitor.command('cont')
            elif monitor.physical(s['runtime_state'] + 15 * 8)[0]:
                raise AssertionError('original runtime fail-stop before pair completion')
            time.sleep(0.03)
        else: raise AssertionError('original pair init/validate completion timeout')
        assert monitor.command('query-status')['running'] is False
        record['after'] = snapshot(monitor, output / 'after', s)
        record['pmm_observation'] = support.dump_allocated_user_memory(monitor, record['after'], s, output / 'after')
        record['candidate_pages_after'] = candidate_dumps(monitor, output / 'candidate-pages-after', predicted['pages'])
        assert not debugger.armed and debugger.data_writes == 0
        monitor.command('quit'); process.wait(timeout=10); assert process.returncode == 0
        record.update(status='EXECUTED', returncode=0, all_hardware_breakpoints_removed=True,
            software_breakpoints=0, register_writes=0, finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        record['error'] = repr(error)
        if process is not None and process.poll() is None:
            try:
                if monitor is not None: monitor.command('quit')
                process.wait(timeout=5)
            except BaseException: process.kill(); process.wait(timeout=5)
        raise
    finally:
        if monitor is not None: monitor.close()
        else: qp.close(); qc.close()
        if debugger is not None: debugger.close()
        else: gp.close(); gc.close()
        stdout.close(); stderr.close(); write_json(output / 'machine.json', record)
    return record


def debugger_binding(output, machine, built):
    s = built['physical_binding']['symbols']
    rows = [json.loads(line) for line in (output / 'hardware-breakpoints.jsonl').read_text().splitlines()]
    requests = [row['payload'] for row in rows if row['direction'] == 'request']
    expected = []
    sites = ['workspace_lease_arguments_site', 'task_pair_bootstrap_begin']
    if machine['domain_expected']: sites.extend(('task_pair_domain_call', 'task_pair_image_plan_call', 'task_pair_image_snapshot_call'))
    for site in sites:
        address = s[site]; expected += [f'Z1,{address:x},1', 'c', f'z1,{address:x},1']
    expected += ['c']; assert requests == expected
    assert all(row['direction'] in ('request', 'response') for row in rows)
    assert all(a['monotonic_ns'] <= b['monotonic_ns'] for a, b in zip(rows, rows[1:]))
    qmp = [json.loads(line) for line in (output / 'qmp.jsonl').read_text().splitlines()]
    allowed = {'qmp_capabilities', 'query-status', 'human-monitor-command', 'stop', 'cont', 'quit'}
    for row in qmp:
        if row['kind'] == 'request':
            assert row['value']['execute'] in allowed
            if row['value']['execute'] == 'human-monitor-command':
                command = row['value']['arguments']['command-line']
                assert command == 'info registers' or command.startswith(('xp /1gx 0x', 'pmemsave 0x'))
    assert machine['all_hardware_breakpoints_removed'] is True
    assert machine['software_breakpoints'] == machine['register_writes'] == machine['control_data_writes'] == 0
    return dict(hardware_breakpoints=len(sites), exact_RSP_requests=requests, all_removed=True,
        software_text_patches=0, register_writes=0, data_byte_writes=0, read_only_QMP_observer=True,
        transcript=identity(output / 'hardware-breakpoints.jsonl'), QMP_transcript=identity(output / 'qmp.jsonl'))


def observe_pair(output, built, fixture, machine):
    lease = observe_lease(output, built, fixture, machine)
    assert lease['active_published'] is True and lease['lease_phase'] == 3
    s, case = built['physical_binding']['symbols'], machine['case']
    initial, before, after = (accessor(machine[name], s) for name in ('before', 'prepair', 'after'))
    stage = machine['prepair']; cpu = stage['cpu']
    assert identity(stage['cpu_registers_snapshot']['path']) == stage['cpu_registers_snapshot']
    assert cpu == support.cpu_registers(Path(stage['cpu_registers_snapshot']['path']).read_text())
    assert cpu['rip'] == s['task_pair_bootstrap_begin'] and cpu['rax'] == 0
    assert cpu['rsp'] == s['boot_top'] and cpu['cpl'] == 0 and cpu['cr3'] == s['pml4']
    assert not cpu['rfl'] & 0x200 and not cpu['smm']; immutable_text(stage, built)
    for name, size in (('task_pair_bootstrap_pair', PAIR_BYTES), ('task_pair_bootstrap_work', WORK_BYTES), ('task_pair_bootstrap_results', 40)):
        assert initial(name, size) == before(name, size) == bytes(size)
    extent = s['__kernel_end'] - s['workspace_lease_before']
    assert saved(machine['poweron_lease_roots']) == bytes(extent)
    stable = [('workspace_claim_control', 24640), ('loader_alias_retire_receipt', 64), ('loader_alias_retire_state', 16),
        ('runtime_state', 512), ('system_context', 122880), ('user_memory_work', 12288), ('boot_work', 16384),
        ('workspace_lease', 128), ('workspace_lease_before', 24576), ('workspace_lease_candidate', 24576),
        ('workspace_lease_request', 128), ('workspace_lease_results', 24)]
    for name, size in stable: assert before(name, size) == after(name, size), ('pair changed prior root', name)
    assert before('user_memory_work', 8) == b'HKUSR001'
    assert struct.unpack_from('<Q', before('workspace_lease', 128), 16)[0] == 3
    assert before('workspace_lease_results', 24) == struct.pack('<3Q', 0, 0, 1)
    old_tables = struct.unpack('<3072Q', before('pml4', 24576)); tables = struct.unpack('<3072Q', after('pml4', 24576))
    assert all(same_table_word(value, old_tables[index], index) for index, value in enumerate(tables))
    assert saved(stage['dumps']['workspace-reservation']) == saved((machine['presnapshot'] or machine['after'])['dumps']['workspace-reservation'])
    predicted = prediction(before('boot_work', 16384))
    wanted = (predicted['init_status'], predicted['validate_status'], 1, predicted['validate_calls'], 1)
    assert struct.unpack('<5Q', after('task_pair_bootstrap_results', 40)) == wanted
    assert after('task_pair_bootstrap_pair', PAIR_BYTES) == predicted['pair']
    assert after('task_pair_bootstrap_work', WORK_BYTES) == predicted['work']
    negative = case['ram_mib'] == 32
    assert predicted['init_status'] == ((-12 & MASK) if negative else 0)
    assert predicted['validate_calls'] == int(not negative)
    assert len(predicted['pages']) == (6 if negative else 12)
    if negative:
        assert predicted['pair'] == bytes(PAIR_BYTES)
        assert predicted['domains'][0]['ready'] and not predicted['domains'][1]['ready']
    else:
        assert predicted['pair'][:8] == b'HKDPAIR1'
        assert all(predicted['pair'][offset:offset+8] == b'HKDDOM01' for offset in pair_model.DOMAIN_OFFSETS)
        assert predicted['pair'][256:16640] == before('boot_work', 16384)
    pmm = support.pmm_observer.observe_pmm(before, s, saved(stage['dumps']['low-memory']), saved(stage['dumps']['extra-metadata']), True)
    assert pmm == machine['prepair_pmm'] == machine['pmm_observation']
    old_pages = pmm['physical_pages']; assert len(old_pages) == 6
    overlap = sorted(set(old_pages) & set(predicted['pages']))
    assert overlap == sorted(old_pages) == sorted(predicted['domains'][0]['candidate_physical_pages'])
    for name in support.USER_FRAME_NAMES:
        key = 'allocated-user-' + name
        assert saved(stage['dumps'][key]) == saved(machine['after']['dumps'][key])
    for address, first, last in zip(predicted['pages'], machine['candidate_pages_before'], machine['candidate_pages_after'], strict=True):
        assert first['address'] == last['address'] == address and first['bytes'] == last['bytes'] == 4096
        assert saved(first) == saved(last)
    model_receipt = json.loads(json.dumps({key:value for key,value in predicted.items()
        if key not in ('pair', 'work')}))
    return dict(status='PASS', original_lease=lease, original_lease_observer=lease_observer_derivation(),
        init_status=predicted['init_status'], validate_status=predicted['validate_status'],
        observed_init_calls=1, observed_validate_calls=predicted['validate_calls'],
        complete_pair_bytes_compared=PAIR_BYTES, complete_work_bytes_compared=WORK_BYTES,
        complete_boot_bytes_compared=16384, pair_sha256=sha(predicted['pair']), work_sha256=sha(predicted['work']),
        independent_original_pair_model=model_receipt, public_pair_published=not negative,
        missing_right_domain_refused=negative, public_pair_zero_on_refusal=negative,
        boot_provenance_genuine_original_producers=True, HKUSR001_preserved=True, old_claim_retyped=False,
        prior_owned_roots_unchanged=[dict(name=name,bytes=size,sha256=sha(after(name,size))) for name,size in stable],
        full_live_table_words_compared=3072, permitted_table_changes='original monotone hardware A/D only',
        old_six_staged_frames=old_pages, overlap_with_uncommitted_left_metadata=overlap,
        all_candidate_frame_bytes_unchanged=len(predicted['pages'])*4096,
        candidate_pair_is_uncommitted_metadata=True, physical_page_initialization_qualified=False,
        ownership_handoff_qualified=False, live_grants=0, physical_page_writes=0,
        IF_clear=True, exclusive_BSP=True, legacy_consumers_stopped=True, full_linux_acceptance='HOLD')


def cases(single=False):
    result = [dict(name=f'{board}-pair-image-snapshot-{ram_mib}', mode='production', board=board, ram_mib=ram_mib,
        variant='b' if ram_mib==128 else 'a', block_size=4096 if ram_mib==128 else 1024)
        for board in ('pc','q35') for ram_mib in (64,128,32)]
    return result[:1] if single else result


def source_paths(built):
    base = json.loads(Path(built['predecessor']['report']['path']).read_bytes())
    paths = set(runtime.source_paths(base)) | {support.disk.USER_PROGRAM_TEMPLATE,
        ROOT / 'tests/replay_disk_init_task_pair_image_snapshot_v1.py'} | {ROOT / name for name in ram.SOURCE_IDENTITIES}
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen: continue
        assert path.is_relative_to(ROOT); seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = ([row.name for row in node.names] if isinstance(node, ast.Import) else
                [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for directory in (ROOT, ROOT/'tools', ROOT/'tests'):
                    if (directory/suffix).is_file(): pending.append(directory/suffix)
    return sorted(paths | seen)


def run_case(output, case, qemu, built, frozen):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(status='FAIL', case=case, image=built['executable']['image'])
    try:
        program = support.user_program(output/'program', frozen, case['variant'])
        fixture = support.make_disk(output/'disk', program, case['block_size'], frozen)
        disk = Path(fixture['image']).read_bytes(); seed = output/'physical-input.bin'; seed.write_bytes(claim_guest.seed_bytes())
        report.update(program=program, fixture=fixture, seed=identity(seed), disk_before_sha256=sha(disk))
        write_json(output/'report.json', report)
        machine = run_machine(output, built, fixture, seed, qemu, case)
        report.update(machine=machine, observations=observe(output, built, fixture, machine))
        assert Path(fixture['image']).read_bytes() == disk
        assert identity(seed) == report['seed'] and identity(built['executable']['image']['path']) == report['image']
        report.update(status='PASS', backing_disk_unchanged=True, complete_backing_disk_bytes_compared=len(disk))
    except BaseException as error: report['error']=repr(error); raise
    finally: write_json(output/'report.json', report)
    return report


def verify(report, *, verify_image=True):
    if not isinstance(report,dict): report=json.loads(Path(report).read_bytes())
    assert report['schema']==SCHEMA and report['status']=='PASS'
    output=Path(report['output']).resolve(); rid=report['runtime_report']; assert identity(rid['path'])==rid
    built=json.loads(Path(rid['path']).read_bytes())
    if verify_image: runtime.verify(built)
    assert report['lease_observer_derivation']==lease_observer_derivation()
    assert report['pair_observer_derivation']==pair_observer_derivation()
    assert report['domain_model_identity']==identity(domain_model.__file__)
    assert report['image_plan_observer_derivation']==image_plan_observer_derivation()
    assert report['image_plan_model_identity']==identity(image_model.__file__)
    assert report['previous_observers']==previous_observer_derivations()
    assert report['snapshot_model_identity']==identity(snapshot_model.__file__)
    assert report['source_inputs']=={str(p.relative_to(ROOT)):identity(p) for p in source_paths(built)}
    for name,row in report['source_inputs'].items(): assert sha((output/'inputs'/name).read_bytes())==row['sha256']
    assert report['qemu']==claim_guest.check_qemu(report['qemu']['wrapper']['path'],report['qemu']['binary']['path'])
    for row in report['fixture_tools'].values(): assert identity(row['path'])==row
    assert report['model_sources']==ram.verify_source_files(ROOT)
    expected=cases(report['single']); assert [r['case'] for r in report['results']]==expected
    for result,case in zip(report['results'],expected,strict=True):
        directory=output/case['name']; assert result==json.loads((directory/'report.json').read_bytes())
        assert result['status']=='PASS' and result['image']==built['executable']['image']
        machine=result['machine']; assert machine==json.loads((directory/'machine.json').read_bytes())
        assert machine['case']==case and machine['image']==result['image']
        assert machine['command']==argv(report['qemu']['wrapper']['path'],built,result['fixture'],result['seed']['path'],case,directory,machine['descriptors'])
        assert machine['started_monotonic_ns']<machine['finished_monotonic_ns']
        assert result['observations']==observe(directory,built,result['fixture'],machine)
        assert identity(result['seed']['path'])==result['seed'] and Path(result['seed']['path']).read_bytes()==claim_guest.seed_bytes()
        disk=Path(result['fixture']['image']).read_bytes(); assert sha(disk)==result['disk_before_sha256']==result['fixture']['image_sha256']
        assert len(disk)==result['complete_backing_disk_bytes_compared'] and result['backing_disk_unchanged'] is True
    observations=[row['observations'] for row in report['results']]
    assert report['guest_boots']==len(expected)
    assert report['observed_image_plan_calls']==sum(row['image_plan']['observed_calls'] for row in observations)
    assert report['genuine_image_plans']==sum(row['image_plan']['ready'] for row in observations)
    assert report['skipped_image_plans']==sum(row['image_plan']['skipped'] for row in observations)
    assert report['genuine_domain_pairs']==sum(row['domain']['ready'] for row in observations)
    assert report['observed_domain_calls']==sum(row['domain']['observed_outer_calls'] for row in observations)
    assert report['skipped_domain_initializations']==sum(row['domain']['skipped'] for row in observations)
    assert report['genuine_pair_publications']==sum(row['public_pair_published'] for row in observations)
    assert report['missing_right_domain_refusals']==sum(row['missing_right_domain_refused'] for row in observations)
    for key in ('live_grants','old_image_page_writes','completed_user_syscalls'): assert report[key]==0
    assert report['actual_snapshot_calls']==sum(row['image_snapshot']['observed_calls'] for row in observations)
    assert report['snapshot_bytes_copied']==20480*report['actual_snapshot_calls']
    assert report['physical_page_writes']==report['workspace_pages_written']==6*report['actual_snapshot_calls']
    assert report['skipped_snapshots']==sum(row['image_snapshot']['skipped'] for row in observations)
    assert report['default_profile_changed'] is report['legacy_claim_retyped'] is False
    assert report['ownership_handoff_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['output_files']==runtime.output_files(output)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'): parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--single',action='store_true')
    args=parser.parse_args(); built=runtime.verify(args.runtime_report)
    output=args.output.resolve(); output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),single=args.single,runtime_report=identity(args.runtime_report),results=[],
        default_profile_changed=False,legacy_claim_retyped=False,ownership_handoff_qualified=False,
        live_grants=0,physical_page_writes=0,workspace_pages_written=0,old_image_page_writes=0,completed_user_syscalls=0,full_linux_acceptance='HOLD')
    try:
        report.update(qemu=claim_guest.check_qemu(args.qemu,args.qemu_binary),
            source_inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths(built)},
            fixture_tools={name:identity(shutil.which(name)) for name in ('as','ld','objdump','mke2fs','debugfs','e2fsck')},
            model_sources=ram.verify_source_files(ROOT),lease_observer_derivation=lease_observer_derivation(),
            pair_observer_derivation=pair_observer_derivation(),domain_model_identity=identity(domain_model.__file__),
            image_plan_observer_derivation=image_plan_observer_derivation(),image_plan_model_identity=identity(image_model.__file__),
            previous_observers=previous_observer_derivations(),snapshot_model_identity=identity(snapshot_model.__file__))
        for name,row in report['source_inputs'].items():
            target=output/'inputs'/name; target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes((ROOT/name).read_bytes())
            assert sha(target.read_bytes())==row['sha256']
        frozen=time.monotonic_ns(); report['all_inputs_frozen_monotonic_ns']=frozen; write_json(output/'report.json',report)
        for case in cases(args.single):
            report['results'].append(run_case(output/case['name'],case,args.qemu.resolve(),built,frozen)); write_json(output/'report.json',report)
        observations=[row['observations'] for row in report['results']]
        report.update(status='PASS',guest_boots=len(observations),genuine_pair_publications=sum(row['public_pair_published'] for row in observations),
            missing_right_domain_refusals=sum(row['missing_right_domain_refused'] for row in observations),
            genuine_domain_pairs=sum(row['domain']['ready'] for row in observations),
            observed_domain_calls=sum(row['domain']['observed_outer_calls'] for row in observations),
            skipped_domain_initializations=sum(row['domain']['skipped'] for row in observations),
            observed_image_plan_calls=sum(row['image_plan']['observed_calls'] for row in observations),
            genuine_image_plans=sum(row['image_plan']['ready'] for row in observations),
            skipped_image_plans=sum(row['image_plan']['skipped'] for row in observations),
            actual_snapshot_calls=sum(row['image_snapshot']['observed_calls'] for row in observations),
            snapshot_bytes_copied=sum(row['image_snapshot']['snapshot_bytes_copied'] for row in observations),
            physical_page_writes=sum(row['image_snapshot']['workspace_pages_written'] for row in observations),
            workspace_pages_written=sum(row['image_snapshot']['workspace_pages_written'] for row in observations),
            skipped_snapshots=sum(row['image_snapshot']['skipped'] for row in observations))
        report['output_files']=runtime.output_files(output); write_json(output/'report.json',report)
        verify(json.loads((output/'report.json').read_bytes()))
    except BaseException as error: report.update(status='FAIL',error=repr(error)); raise
    finally: report['output_files']=runtime.output_files(output); write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','guest_boots','genuine_pair_publications','genuine_domain_pairs','genuine_image_plans','observed_image_plan_calls','actual_snapshot_calls','snapshot_bytes_copied','missing_right_domain_refusals')},sort_keys=True))


def pair_observer_derivation():
    return previous_observer_derivations()['functions']['observe_pair']


def observe_domain(output, built, fixture, machine):
    paired = observe_pair(output, built, fixture, machine)
    assert sha(Path(domain_model.__file__).read_bytes()) == DOMAIN_MODEL_SHA
    s = built['physical_binding']['symbols']
    initial = accessor(machine['prepair'], s)
    after = accessor(machine['after'], s)
    arena = 'task_pair_domain_arena'; result = 'task_pair_domain_results'
    assert initial(arena, 389120) == bytes(389120)
    assert initial(result, 24) == bytes(24)
    status, calls, done = struct.unpack('<3Q', after(result, 24))
    ready = paired['public_pair_published']
    assert machine['domain_expected'] == ready
    details = dict(ready=ready, observed_outer_calls=calls, actual_outer_status=status,
        skipped=not ready, arena_physical_base=s[arena], arena_bytes=389120,
        complete_arena_bytes_compared=389120, resident_end=s['__kernel_end'],
        actual_full_u64_result_checked=True, all_old_roots_preserved=True,
        live_grants=0, physical_page_writes=0, VFS_tail_initialized=False,
        ownership_handoff_qualified=False, ordinary_provider_trace_observed=False)
    if ready:
        assert machine['predomain'] is not None
        stage = machine['predomain']; cpu = stage['cpu']
        assert identity(stage['cpu_registers_snapshot']['path']) == stage['cpu_registers_snapshot']
        assert cpu == support.cpu_registers(Path(stage['cpu_registers_snapshot']['path']).read_text())
        assert cpu['rip'] == s['task_pair_domain_call'] and cpu['rsp'] == s['boot_top']
        assert cpu['cpl'] == 0 and cpu['cr3'] == s['pml4'] and not cpu['rfl'] & 0x200 and not cpu['smm']
        immutable_text(stage, built)
        before = accessor(stage, s)
        request = struct.pack('<8Q', *runtime.domain_request_words(s))
        assert before(arena, 64) == request
        assert before(arena, 389120)[64:] == bytes(389120 - 64)
        assert before(result, 24) == struct.pack('<3Q', 0, 1, 0)
        actual_arguments = [cpu[name] for name in ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')]
        assert actual_arguments == built['domain_binding']['six_word_arguments']
        boot = before('boot_work', 16384); pair = before('task_pair_bootstrap_pair', 49408)
        assert boot == initial('boot_work', 16384) == after('boot_work', 16384)
        assert pair == after('task_pair_bootstrap_pair', 49408)
        for row in paired['prior_owned_roots_unchanged']:
            assert before(row['name'], row['bytes']) == after(row['name'], row['bytes']), row['name']
        for name, size in (('task_pair_bootstrap_work', 53504), ('task_pair_bootstrap_results', 40)):
            assert before(name, size) == after(name, size)
        old_table = struct.unpack('<3072Q', initial('pml4', 24576))
        middle_table = struct.unpack('<3072Q', before('pml4', 24576))
        final_table = struct.unpack('<3072Q', after('pml4', 24576))
        assert all(same_table_word(word, old_table[i], i) for i, word in enumerate(middle_table))
        assert all(same_table_word(word, middle_table[i], i) for i, word in enumerate(final_table))
        assert saved(stage['dumps']['workspace-reservation']) == saved((machine['presnapshot'] or machine['after'])['dumps']['workspace-reservation'])
        assert pair[256:16640] == boot
        assert struct.unpack_from('<Q', boot, 24)[0] == s['__kernel_end']
        code, wanted, info = domain_model.predict((boot, pair, before(arena, 389120)))
        assert code == 0 and wanted[:2] == (boot, pair)
        assert after(arena, 389120) == wanted[2]
        assert (status, calls, done) == (code, 1, 1)
        assert machine['after']['cpu']['rax'] == status
        assert after(arena, 64) == request
        assert struct.unpack_from('<Q', wanted[2], 64 + 24)[0] == 4
        contexts = []
        for slot, at in enumerate(domain_model.BUNDLE_AT):
            body = wanted[2][at:at + domain_model.BUNDLE_BYTES]
            assert body[70112:70112 + 9024] == bytes(9024)
            assert body[159744:163840] == bytes(4096)
            contexts.append(dict(slot=slot, address=s[arena]+at, bytes=len(body),
                complete_bundle_sha256=sha(body), context_bytes=122880,
                VFS_state_offset=70112, VFS_state_zero_bytes=9024, guard_zero_bytes=4096))
        details.update(complete_model_after_sha256=sha(wanted[2]),
            complete_before_sha256=sha(before(arena,389120)),
            request_sha256=sha(request), contexts=contexts,
            actual_call_arguments=actual_arguments, request_bound_to_actual_boot_and_pair=True,
            original_read_only_boot_and_pair_bytes_compared=16384+49408,
            actual_receipt_phase=4, model=json.loads(json.dumps(info)),
            original_pair_observer=pair_observer_derivation())
    else:
        assert machine['predomain'] is None
        assert (status, calls, done) == (0, 0, 0)
        assert after(arena, 389120) == bytes(389120)
        assert machine['after']['cpu']['rax'] == paired['init_status'] == (-12 & MASK)
        details.update(uncalled_zero_is_not_success=True, entire_new_arena_zero=True,
            original_pair_observer=pair_observer_derivation())
    return dict(paired, domain=details)


# Complete old lease observer follows, with its definition name alone changed.


def observe_lease(output, built, fixture, machine):
    s, case = built['physical_binding']['symbols'], machine['case']
    before, after = machine['before'], machine['after']
    get0, get = accessor(before, s), accessor(after, s)
    assert machine['status'] == 'EXECUTED' and machine['returncode'] == 0
    for stage in [before, after] + [machine[name] for name in ('prerepeat', 'postactivation') if name in machine]:
        cpu = stage['cpu']
        assert cpu == support.cpu_registers(Path(stage['cpu_registers_snapshot']['path']).read_text())
        assert identity(stage['cpu_registers_snapshot']['path']) == stage['cpu_registers_snapshot']
        assert cpu['cpl'] == 0 and cpu['cr3'] == s['pml4'] and not cpu['rfl'] & 0x200 and not cpu['smm']
        immutable_text(stage, built)
    assert before['cpu']['rsp'] == after['cpu']['rsp'] == s['boot_top']
    assert before['cpu']['rip'] == s['workspace_lease_arguments_site']
    assert after['cpu']['hlt'] and s['halt_forever'] <= after['cpu']['rip'] <= s['halt_forever'] + 4
    seed = claim_guest.seed_bytes()
    assert saved(machine['poweron_workspace']) == seed
    assert saved(machine['poweron_claim']) == bytes(24640)
    request = struct.pack('<16Q', *runtime.request_words(s, built['variant']))
    assert get0('workspace_lease_request', 128) == get('workspace_lease_request', 128) == request
    unchanged = [('workspace_claim_control', 24640), ('loader_alias_retire_receipt', 64),
        ('loader_alias_retire_state', 16), ('runtime_state', 512), ('system_context', 122880),
        ('user_memory_work', 12288), ('boot_work', 16384)]
    for name, size in unchanged:
        assert get0(name, size) == get(name, size), ('changed original root', name)
    assert get('user_memory_work', 8) == b'HKUSR001'
    admission = support.handoff(saved(before['dumps']['low-memory']), saved(before['dumps']['extra-metadata']),
                                get0('boot_request', 32), get0('boot_work', 16384))
    assert admission['result'] == 0
    value, predicted, info = ram.predict('admit', (get0('boot_work', 16384), bytes(24576)))
    assert value == 0 and predicted[0] == get0('boot_work', 16384)
    claim_header = struct.pack('<8Q', 3, 1, 1, 0, 1048576, 0x620000, 1048576, 1)
    assert get0('workspace_claim_control', 24640) == claim_header + predicted[1]
    retirement = support.observe_loader_alias_retire(get0, s, before['cpu'], calls=1, status=0, retired=True)
    assert get0('workspace_lease', 128) == bytes(128)
    assert get0('workspace_lease_before', 24576) == get0('workspace_lease_candidate', 24576) == bytes(24576)
    pmm = support.pmm_observer.observe_pmm(get, s, saved(after['dumps']['low-memory']),
                                         saved(after['dumps']['extra-metadata']), True)
    assert pmm == machine['pmm_observation']
    assert all(page >= 0xc01000 for page in pmm['physical_pages'])
    original_tables = support.page_tables(get0('pml4', 24576), s, built['physical_binding'], True,
        physical_pages=pmm['physical_pages'], loader_alias_retired=True)
    raw_program = Path(fixture['program']['path']).read_bytes()
    initialized_pages = support.observe_allocated_user_memory(after, pmm,
        expected_stack=None, expected_code=raw_program[:4096],
        expected_data=raw_program[4096:4352] + bytes(16384 - 256))
    fills = support.observe_elf_pages(get, fixture['program'], True)
    for name in ('anon_init_state', 'user_context_state', 'timer_start_state'):
        assert get(name, 16) == bytes(16), ('consumer ran early', name)
    assert get('gs_descriptor', 32) == bytes(32)
    state = struct.unpack('<32Q', get('runtime_state', 256))
    assert state[13] == state[15] == 0 and state[16:18] == (1, 0)
    expected_statuses = [23] if case['mode'] == 'poisoned-payload' else runtime.EXPECTED[built['variant']]
    observed_statuses = list(struct.unpack('<2Q', get('workspace_lease_results', 16)))
    assert observed_statuses == expected_statuses + [0] * (2 - len(expected_statuses))
    assert get('workspace_lease_done', 8) == struct.pack('<Q', 1)
    initial_physical = saved(before['dumps']['workspace-reservation'])
    final_physical = saved((machine['presnapshot'] or after)['dumps']['workspace-reservation'])
    assert initial_physical == seed[:4096] + bytes(1048576) + seed[-4096:]
    wanted_physical = bytearray(initial_physical)
    poison = case['mode'] == 'poisoned-payload'
    if poison:
        wanted_physical[FAULT_ADDRESS - LOW] = FAULT_BYTE
    assert final_physical == wanted_physical
    mapped = case['mode'] in ('production', 'repeat', 'poisoned-payload')
    if mapped:
        lease = [runtime.component.author.LEASE_MAGIC, 1, 5 if poison else 3, 1,
            s['pml4'], s['workspace_lease_request'], s['workspace_claim_control'], s['loader_alias_retire_receipt'],
            s['workspace_lease_before'], s['workspace_lease_candidate'], s['__kernel_end'], 0,
            0 if poison else s['pml4'], 0 if poison else 1048576, 1, 23 if poison else 0]
        assert get('workspace_lease', 128) == struct.pack('<16Q', *lease)
        old = struct.unpack('<3072Q', get0('pml4', 24576))
        snapshot_words = struct.unpack('<3072Q', get('workspace_lease_before', 24576))
        candidate = struct.unpack('<3072Q', get('workspace_lease_candidate', 24576))
        live = struct.unpack('<3072Q', get('pml4', 24576))
        for index in range(3072):
            assert same_table_word(snapshot_words[index], old[index], index), ('snapshot differs', index)
            wanted = (0x620000 + (index - 1568) * 4096) | NX | 3 if 1568 <= index < 1824 else snapshot_words[index]
            assert candidate[index] == wanted, ('candidate differs', index)
            assert same_table_word(live[index], candidate[index], index), ('live differs', index)
        assert all(live[index] == 0 for index in (*range(1552, 1557), 1567, 1824))
        assert all((live[index] & (NX | 7)) == NX | 3 for index in range(1568, 1824))
    else:
        assert get('workspace_lease', 128) == bytes(128)
        assert get('workspace_lease_before', 24576) == get('workspace_lease_candidate', 24576) == bytes(24576)
        old = struct.unpack('<3072Q', get0('pml4', 24576))
        live = struct.unpack('<3072Q', get('pml4', 24576))
        assert all(same_table_word(value, old[index], index) for index, value in enumerate(live))
        assert all(live[index] == 0 for index in range(1567, 1825))
    if case['mode'] == 'repeat':
        prior = accessor(machine['prerepeat'], s)
        for name, size in unchanged + [('workspace_lease', 128), ('workspace_lease_before', 24576),
                                     ('workspace_lease_candidate', 24576), ('workspace_lease_request', 128)]:
            assert prior(name, size) == get(name, size), ('repeat changed', name)
        assert prior('workspace_lease', 128) == struct.pack('<16Q', *lease)
    if poison:
        post = accessor(machine['postactivation'], s)
        expected_pre = list(lease)
        expected_pre[2], expected_pre[15] = 2, 0
        assert post('workspace_lease', 128) == struct.pack('<16Q', *expected_pre)
        for name, size in unchanged:
            assert post(name, size) == get(name, size)
        assert saved(machine['injected_workspace']) == final_physical
        assert saved(machine['postactivation']['dumps']['workspace-reservation']) == initial_physical
    debug = debugger_binding(output, machine, built)
    return dict(status='PASS', mode=case['mode'], native_statuses=expected_statuses,
        lease_phase=5 if poison else 3 if mapped else 0, active_published=mapped and not poison,
        mapped_workspace=mapped, entire_payload_bytes_compared=1048576, guard_bytes_compared=8192,
        immutable_original_roots=[dict(name=name, bytes=size, sha256=sha(get(name, size))) for name, size in unchanged],
        legacy_user_claim_type='HKUSR001', original_claim_complete_bytes_compared=24640,
        original_retirement_complete_bytes_compared=80, original_claim_and_retirement_unchanged=True,
        original_memory_admission=admission, original_retirement=retirement, original_tables=original_tables,
        original_pmm=pmm, initialized_ELF_pages=initialized_pages, original_ELF_fill=fills,
        tables_compared_words=3072, workspace_pages=256 if mapped else 0,
        absent_loader_and_workspace_guards=True, supervisor_writable_NX=mapped,
        request_complete_bytes_compared=128, lease_complete_bytes_compared=128,
        complete_RX_bytes_compared=immutable_text(after, built), debugger=debug,
        anonymous_user_syscall_timer_consumers_not_started=True, completed_user_syscalls=0,
        exclusive_BSP_bootstrap_scope=True, transferable_task_lease_qualified=False,
        SMP_or_NMI_reentry_qualified=False, rollback_status13_executed=False,
        hardware_permission_faults_executed=False, full_linux_acceptance='HOLD')

def derived_observer_complete():
    return True



def image_plan_observer_derivation():
    return previous_observer_derivations()['functions']['observe_domain']


def observe_plan(output, built, fixture, machine):
    domains = observe_domain(output, built, fixture, machine)
    derivation = image_plan_observer_derivation()
    s = built['physical_binding']['symbols']
    initial, after = accessor(machine['prepair'], s), accessor(machine['after'], s)
    plan, result = 'task_pair_image_plan', 'task_pair_image_plan_results'
    assert initial(plan, 1024) == bytes(1024) and initial(result, 24) == bytes(24)
    status, calls, done = struct.unpack('<3Q', after(result, 24))
    ready = domains['domain']['ready']
    info = dict(ready=ready, skipped=not ready, observed_calls=calls, actual_full_u64_status=status,
        complete_plan_bytes_compared=1024, plan_physical_base=s[plan],
        physical_page_writes=0, live_grants=0, ownership_handoff_qualified=False,
        scratch_allocated=False, physical_copy_executed=False, old_claim_retyped=False,
        original_domain_observer=derivation)
    if ready:
        stage = machine['preplan']; assert stage is not None
        cpu = stage['cpu']; assert identity(stage['cpu_registers_snapshot']['path']) == stage['cpu_registers_snapshot']
        assert cpu == support.cpu_registers(Path(stage['cpu_registers_snapshot']['path']).read_text())
        assert cpu['rip'] == s['task_pair_image_plan_call'] and cpu['rsp'] == s['boot_top']
        assert cpu['cpl'] == 0 and cpu['cr3'] == s['pml4'] and not cpu['rfl'] & 0x200 and not cpu['smm']
        immutable_text(stage, built)
        before = accessor(stage, s)
        actual_arguments = [cpu[name] for name in ('rdi','rsi','rdx','rcx','r8','r9')]
        assert actual_arguments == built['image_plan_binding']['six_word_arguments']
        assert before(plan, 1024) == bytes(1024) and before(result, 24) == struct.pack('<3Q',0,1,0)
        assert before('task_pair_domain_results', 24) == struct.pack('<3Q',0,1,1)
        old, pair = before('user_memory_work',256), before('task_pair_bootstrap_pair',49408)
        expected_status, wanted = image_model.reference(old,pair,before(plan,1024))
        assert expected_status == 0 and (status,calls,done) == (0,1,1)
        assert after(plan,1024) == wanted and machine['after']['cpu']['rax'] == status
        stable = [('user_memory_work',12288),('task_pair_bootstrap_pair',49408),
            ('task_pair_bootstrap_work',53504),('task_pair_bootstrap_results',40),
            ('task_pair_domain_arena',389120),('task_pair_domain_results',24),
            ('boot_work',16384),('workspace_claim_control',24640),('loader_alias_retire_receipt',64),
            ('loader_alias_retire_state',16),('workspace_lease',128),('workspace_lease_request',128),
            ('workspace_lease_before',24576),('workspace_lease_candidate',24576),('workspace_lease_results',24),
            ('runtime_state',512),('system_context',122880)]
        for name,size in stable:assert before(name,size) == after(name,size), ('planner changed previous root',name)
        old_tables = struct.unpack('<3072Q', before('pml4',24576)); final_tables = struct.unpack('<3072Q',after('pml4',24576))
        assert all(same_table_word(word,old_tables[i],i) for i,word in enumerate(final_tables))
        assert saved(stage['dumps']['workspace-reservation']) == saved((machine['presnapshot'] or machine['after'])['dumps']['workspace-reservation'])
        assert old[:8] == b'HKUSR001' and pair[:8] == b'HKDPAIR1'
        info.update(expected_status=expected_status, actual_six_word_arguments=actual_arguments,
            genuine_original_claim_sha256=sha(old), genuine_pair_sha256=sha(pair), complete_plan_sha256=sha(wanted),
            descriptor_count=17, required_exclusive_scratch_bytes=20480,
            old_left_same_set=True, all_earlier_roots_preserved=[dict(name=n,bytes=b,sha256=sha(after(n,b))) for n,b in stable],
            numeric_alias_model=image_model.execute_model(old,pair,wanted))
    else:
        assert machine['preplan'] is None and (status,calls,done) == (0,0,0)
        assert after(plan,1024) == bytes(1024)
        info.update(uncalled_zero_is_not_success=True, complete_fresh_output_preserved=True)
    return dict(domains,image_plan=info)


def function_source(path,name):
    raw=Path(path).read_bytes();lines=raw.splitlines(keepends=True)
    nodes=[node for node in ast.parse(raw).body if isinstance(node,ast.FunctionDef) and node.name==name]
    assert len(nodes)==1
    node=nodes[0];return b''.join(lines[node.lineno-1:node.end_lineno])


def previous_observer_derivations():
    assert sha(Path(planner_previous.__file__).read_bytes())=='c93f35e0e28d80ab6f4f503f10d8e5176fad9e375e6d56c3d38cda9894a610ca'
    changes={
      'observe_lease':('observe_lease',[("final_physical = saved(after['dumps']['workspace-reservation'])", "final_physical = saved((machine['presnapshot'] or after)['dumps']['workspace-reservation'])")]),
      'observe_pair':('observe_pair',[("saved(machine['after']['dumps']['workspace-reservation'])", "saved((machine['presnapshot'] or machine['after'])['dumps']['workspace-reservation'])")]),
      'observe_domain':('observe_domain',[("saved(machine['after']['dumps']['workspace-reservation'])", "saved((machine['presnapshot'] or machine['after'])['dumps']['workspace-reservation'])")]),
      'observe_plan':('observe',[("def observe(","def observe_plan("),("saved(machine['after']['dumps']['workspace-reservation'])", "saved((machine['presnapshot'] or machine['after'])['dumps']['workspace-reservation'])")])}
    result={}
    for name,(old_name,replacements) in changes.items():
        old=function_source(planner_previous.__file__,old_name);new=function_source(__file__,name);wanted=old
        for before,after in replacements:
            assert wanted.count(before.encode())==1;wanted=wanted.replace(before.encode(),after.encode(),1)
        assert wanted==new,name
        for before,after in reversed(replacements):wanted=wanted.replace(after.encode(),before.encode(),1)
        assert wanted==old
        result[name]=dict(original=identity(planner_previous.__file__),original_function=runtime.prior.claim.ram.bytes_identity(old),
            derived_function=runtime.prior.claim.ram.bytes_identity(new),replacements=[list(pair) for pair in replacements],complete_forward_and_inverse_equal=True,
            whole_previous_root_and_page_checks_retained=True,workspace_checkpoint='after actual planner, immediately before first snapshot consumer',
            all_remaining_workspace_bytes_and_guards_checked_by_new_consumer=True)
    return dict(functions=result,old_source_immutable=True,unlisted_predicate_changes=0,
        new_consumer_scope='ordinary copy under retained V1 ownership and actual ACTIVE workspace',physical_handoff_qualified=False)


def observe(output, built, fixture, machine):
    planned=observe_plan(output,built,fixture,machine)
    derivations=previous_observer_derivations();s=built['physical_binding']['symbols']
    first,final=accessor(machine['prepair'],s),accessor(machine['after'],s)
    result='task_pair_image_snapshot_results';assert first(result,24)==bytes(24)
    status,calls,done=struct.unpack('<3Q',final(result,24));ready=planned['image_plan']['ready']
    info=dict(ready=ready,skipped=not ready,observed_calls=calls,actual_full_u64_status=status,
        physical_handoff_qualified=False,ownership_handoff_qualified=False,live_grants=0,old_image_page_writes=0,
        original_claim_retained_until_boot_halt=True,old_claim_retyped=False,workspace_pages_written=0,snapshot_bytes_copied=0,
        original_full_observers=derivations,exclusive_BSP_only=True)
    if ready:
        stage=machine['presnapshot'];assert stage is not None
        before=accessor(stage,s);cpu=stage['cpu'];post=machine['after']['cpu']
        assert identity(stage['cpu_registers_snapshot']['path'])==stage['cpu_registers_snapshot']
        assert cpu==support.cpu_registers(Path(stage['cpu_registers_snapshot']['path']).read_text())
        assert cpu['rip']==s['task_pair_image_snapshot_call'] and cpu['rsp']==post['rsp']==s['boot_top']
        assert cpu['cpl']==post['cpl']==0 and cpu['cr3']==post['cr3']==s['pml4']
        assert not cpu['rfl']&0x200 and not post['rfl']&0x200 and not cpu['smm'] and not post['smm']
        assert cpu['cr4']==post['cr4'] and not cpu['cr4']&((1<<21)|(1<<17))
        immutable_text(stage,built);immutable_text(machine['after'],built)
        actual=[cpu[name] for name in ('rdi','rsi','rdx','rcx','r8','r9')]
        assert actual==built['image_snapshot_binding']['six_word_arguments']
        assert before(result,24)==struct.pack('<3Q',0,1,0) and (status,calls,done)==(0,1,1)
        assert before('task_pair_image_plan_results',24)==struct.pack('<3Q',0,1,1)
        old=before('user_memory_work',256);assert old[:8]==b'HKUSR001'
        frames=list(struct.unpack_from('<6Q',old,128));assert len(set(frames))==6
        assert machine['presnapshot_pmm']==machine['prepair_pmm']==machine['pmm_observation']
        names=list(support.USER_FRAME_NAMES);assert len(names)==6
        pages=[]
        for index,name in enumerate(names):
            row=stage['dumps']['allocated-user-'+name]
            assert row['address']==frames[index] and row['bytes']==4096
            body=saved(row);assert body==saved(machine['prepair']['dumps']['allocated-user-'+name])==saved(machine['after']['dumps']['allocated-user-'+name])
            pages.append(body)
        code,data=pages[1],b''.join(pages[2:]);assert len(code)==4096 and len(data)==16384
        old_tables=struct.unpack('<3072Q',before('pml4',24576));after_tables=struct.unpack('<3072Q',final('pml4',24576))
        ignore_ad=MASK^0x60
        assert old_tables[2560]&ignore_ad==frames[1]|5
        for index in range(4):assert old_tables[2564+index]&ignore_ad==frames[2+index]|NX|7
        for index in range(256):assert old_tables[1568+index]&ignore_ad==(0x620000+4096*index)|NX|3
        assert all(same_table_word(word,old_tables[index],index) for index,word in enumerate(after_tables))
        lease=struct.unpack('<16Q',before('workspace_lease',128))
        assert lease[2]==3 and lease[4]==cpu['cr3'] and lease[12]==cpu['cr3'] and lease[13]==1048576
        assert before('workspace_lease_results',24)==struct.pack('<3Q',0,0,1)
        before_physical=saved(stage['dumps']['workspace-reservation']);after_physical=saved(machine['after']['dumps']['workspace-reservation'])
        start=0x620000-LOW;work=before_physical[start:start+24576]
        assert work==bytes(24576)
        wanted_status,wanted=snapshot_model.reference(code,data,work);assert wanted_status==status==post['rax']==0
        expected=before_physical[:start]+wanted+before_physical[start+24576:]
        assert after_physical==expected and len(after_physical)==1048576+8192
        stable=[('user_memory_work',12288),('task_pair_bootstrap_pair',49408),('task_pair_bootstrap_work',53504),
            ('task_pair_bootstrap_results',40),('task_pair_domain_arena',389120),('task_pair_domain_results',24),
            ('task_pair_image_plan',1024),('task_pair_image_plan_results',24),('boot_work',16384),
            ('workspace_claim_control',24640),('loader_alias_retire_receipt',64),('loader_alias_retire_state',16),
            ('workspace_lease',128),('workspace_lease_request',128),('workspace_lease_before',24576),
            ('workspace_lease_candidate',24576),('workspace_lease_results',24),('runtime_state',512),('system_context',122880)]
        for name,size in stable:assert before(name,size)==final(name,size),('snapshot changed retained root',name)
        info.update(actual_six_word_arguments=actual,workspace_pages_written=6,snapshot_bytes_copied=20480,
            complete_workspace_and_guards_bytes_compared=len(expected),complete_output_bytes_compared=24576,
            native_byte_stores=20608,workspace_start=0x620000,workspace_end=0x626000,
            old_claim_sha256=sha(old),source_code_sha256=sha(code),source_data_sha256=sha(data),snapshot_sha256=sha(wanted),
            actual_source_physical_pages=frames[1:],original_stack_page_unchanged=frames[0],
            complete_table_words_compared=3072,hardware_AD_changes_only=True,current_CR3=cpu['cr3'],IF_clear=True,SMAP_clear=True,
            complete_source_bytes_unchanged=24576,all_other_workspace_bytes_preserved=True,
            retained_roots=[dict(name=n,bytes=b,sha256=sha(final(n,b))) for n,b in stable],independent_model=snapshot_model.execute_model(code,data,wanted))
    else:
        assert machine['presnapshot'] is None and (status,calls,done)==(0,0,0)
        assert saved(machine['after']['dumps']['workspace-reservation'])==saved(machine['prepair']['dumps']['workspace-reservation'])
        info.update(uncalled_zero_is_not_success=True,complete_workspace_preserved=True)
    return dict(planned,image_snapshot=info)

if __name__ == "__main__":
    main()
