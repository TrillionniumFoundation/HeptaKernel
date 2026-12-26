#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged disk/guest observer against the explicit 103-object image."""
from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
import re
import sys
import tempfile
import time
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit('Guest qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_device_prepare_string_v1_runtime as candidate
import runtime103_qmp_binding as qmp_binding

SCHEMA = 'heptakernel.disk-init-device-prepare-string-guest.v1'
identity, require, read_receipt = candidate.identity, candidate.require, candidate.read_receipt


def configure(built):
    global support, legacy, fixture_tools, process_observer, timer_observer
    candidate.configure(built['baseline']['report']['path'])
    support = importlib.import_module('disk_init_runtime_support')
    legacy = importlib.import_module('test_disk_init_runtime')
    fixture_tools = importlib.import_module('ext2_fixture_support')
    process_observer = importlib.import_module('test_disk_init_process')
    timer_observer = importlib.import_module('test_disk_init_timer')
    require(support.runtime is candidate.runtime and support.ROOT == candidate.BASELINE_ROOT,
            'Original guest observer was rebound')


def json_value(value):
    return json.loads(json.dumps(value, sort_keys=True, allow_nan=False))


def cases(selected=None):
    basic = []
    for board in ('pc', 'q35'):
        for variant, block_size in (('a', 1024), ('b', 4096)):
            basic.append(dict(name=board + '-' + variant, board=board, variant=variant, block_size=block_size,
                kind='positive', ram_mib=64, module_bytes=1024 if variant == 'b' else 0))
        for kind in ('missing-second', 'bad-elf', 'bad-layout'):
            basic.append(dict(name=board + '-' + kind, board=board, variant='a', block_size=1024,
                             kind=kind, ram_mib=64))
    basic += [dict(name='pc-low-ram', board='pc', variant='a', block_size=1024, kind='low-ram', ram_mib=8),
        dict(name='q35-module-overlap', board='q35', variant='a', block_size=1024,
             kind='module-overlap', ram_mib=64, module_bytes=2 * 1024 * 1024)]
    rows = [dict(row, name=group + '-' + row['name'], group=group, readonly=readonly)
            for group, readonly in (('writable', False), ('readonly', True)) for row in basic]
    for board in ('pc', 'q35'):
        for number, status in ((60, 0), (60, 257), (231, -1)):
            variant = 'a' if number == 60 else 'b'
            rows.append(dict(name=f'process-{board}-{number}-{status}', group='process', board=board,
                variant=variant, block_size=1024 if variant == 'a' else 4096, kind='process',
                ram_mib=64, readonly=False, number=number, exit_status=status))
    for board in ('pc', 'q35'):
        for variant, block_size in (('a', 1024), ('b', 4096)):
            rows.append(dict(name='timer-' + board + '-' + variant, group='timer', board=board,
                variant=variant, block_size=block_size, kind='timer', ram_mib=64, readonly=False))
    if selected is None:
        return rows
    require(selected and len(selected) == len(set(selected)), 'Empty or repeated guest case selection')
    require(set(selected) <= {row['name'] for row in rows}, 'Unknown guest case')
    return [row for row in rows if row['name'] in selected]


def source_inputs(built):
    result = dict(built['source_inputs'])
    for path in legacy.source_paths():
        result[str(path)] = identity(path)
    result[str(Path(__file__).resolve())] = identity(__file__)
    result[str(Path(qmp_binding.__file__).resolve())] = identity(qmp_binding.__file__)
    return dict(sorted(result.items()))


def artifacts(output):
    return {str(p.relative_to(output)): identity(p) for p in sorted(Path(output).rglob('*'))
            if p.is_file() and p != Path(output) / 'report.json'}


def stimulus_binding(case_dir, case, fixture, module):
    """Bind the selected case to the complete syscall table in the real ELF."""
    program = fixture['program']
    process = case['group'] == 'process'
    plan = (process_observer.process_plan(case['number'], case['exit_status']) if process
            else support.stimulus(case['variant']))
    total = len(plan) if process else (66 if case['variant'] == 'a' else 88)
    require(program['variant'] == case['variant'] and program['plan'] == plan and
            program['actual_syscall_goal'] == total, 'Selected case syscall stimulus differs')
    require(fixture['block_size'] == case['block_size'] and
            fixture['missing_second'] is (case['kind'] == 'missing-second') and
            program['bad_magic'] is (case['kind'] == 'bad-elf') and
            program['elf_kind'] == (3 if case['kind'] == 'bad-layout' else 2),
            'Selected case disk or ELF stimulus differs')
    require(program['full_stat_records_observed'] is process and
            program['stat_record_bytes'] == (144 if process else 0) and
            program['stat_records_offset'] == (8192 if process else None),
            'Selected case stat observation differs')
    expected_module_bytes = case.get('module_bytes', 0)
    require((module is not None) == bool(expected_module_bytes), 'Selected case module presence differs')
    if module is not None:
        require(module['path'] == str(case_dir / 'module.bin') and
                len(read_receipt(module)) == expected_module_bytes, 'Selected case module extent differs')
    plan_bytes = support.syscall_plan_bytes(plan)
    require((case_dir / 'program/syscall-plan.bin').read_bytes() == plan_bytes,
            'Saved syscall plan differs from selected case')
    linked = support.elf(read_receipt(program['linked']))
    code = linked['sections']['.text']
    table = linked['symbols']['user_plan']['value'] - code['address']
    require(0 <= table <= len(code['data']) - len(plan_bytes) and
            code['data'][table:table + len(plan_bytes)] == plan_bytes,
            'Linked user ELF contains another syscall table')
    image = read_receipt({key: program[key] for key in ('path', 'bytes', 'sha256')})
    require(program['entry_offset'] == (0x100 if case['variant'] == 'a' else 0x180) and
            program['entry'] == support.CODE + program['entry_offset'] and
            len(code['data']) == program['code_bytes'] and
            candidate.sha(code['data']) == program['code_sha256'] and
            image[program['entry_offset']:program['code_file_bytes']] == code['data'] and
            int.from_bytes(image[16:18], 'little') == program['elf_kind'] and
            image[:4] == (b'\0ELF' if program['bad_magic'] else b'\x7fELF'),
            'Loaded user ELF stimulus differs from its linked text')
    if case['group'] == 'timer':
        expected_registers = dict(zip(timer_observer.ORDER, timer_observer.CANARIES + (program['token'],)))
        require(program['timer_idle_registers'] == expected_registers and
                program['timer_idle_flags'] == 0x202 and program['user_delay_iterations'] == 262144,
                'Selected timer stimulus differs')
    return dict(selected_case_stimulus_bound=True, syscall_plan_rows=len(plan),
                complete_linked_syscall_table_bound=True)


def qmp_observation_binding(case_dir, case, built, journal, snapshots, observation_rows):
    """Account for every monitor read, including the original loader prediction."""
    symbols = built['physical_binding']['symbols']
    allowed = {'xp /32gx 0x%x' % symbols['runtime_state']}
    if case['group'] == 'timer':
        allowed.add('xp /1gx 0x%x' % (symbols['irq_state'] + 8))
    prediction_dumps = []
    path = case_dir / 'user-memory-prediction/prediction.json'
    if path.is_file():
        prediction = qmp_binding.strict_json(path.read_bytes())
        require(prediction['from_actual_loader_records_and_independent_allocator'] is True and
                prediction['from_native_claim_receipt'] is False and
                prediction['physical_frame_contents_used_for_prediction'] is False,
                'Loader prediction provenance differs')
        ranges = {'low-memory': (0, 1048576),
            'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
            'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
        require(set(prediction['inputs']) == set(ranges), 'Loader prediction read inventory differs')
        for name, (address, size) in ranges.items():
            row = prediction['inputs'][name]
            require(row['address'] == address and row['bytes'] == size and
                    row['file']['path'] == str(path.parent / (name + '.bin')) and
                    len(read_receipt(row['file'])) == size, 'Loader prediction dump differs')
            prediction_dumps.append(row)
        pages = prediction['physical_pages']
        require(type(pages) is list and len(pages) == len(set(pages)) == 6 and
                all(type(page) is int and 0 < page < case['ram_mib'] * 1048576 and page % 4096 == 0
                    for page in pages), 'Loader prediction frame inventory differs')
        require(all(snapshot['user_memory_dump_prediction']['physical_pages'] == pages for snapshot in snapshots),
                'Polling reads and saved user frames use different predictions')
        for offset in (support.DONE_OFFSET, support.COUNTER_OFFSET):
            allowed.add('xp /1gx 0x%x' % support.data_word_address(pages, offset))
    return qmp_binding.bind_observations(journal, observation_rows,
        prediction_dumps=prediction_dumps, allowed_physical_reads=allowed)


def machine_binding(case_dir, case, machine, built, fixture, qemu, module):
    require(json.loads((case_dir / 'machine.json').read_bytes()) == machine and machine['returncode'] == 0,
            'Original machine report changed')
    require(machine['image'] == built['executable']['image'], 'Guest used another image')
    stimulus = stimulus_binding(case_dir, case, fixture, module)
    timer = case['group'] == 'timer'
    snapshots = machine['snapshots'] if timer else [machine]
    require(len(snapshots) == (2 if timer else 1) and
            all(s['readonly_media'] is case['readonly'] for s in snapshots), 'Guest media/snapshot scope changed')
    argv = machine['command']
    chars = [argv[i + 1] for i, item in enumerate(argv) if item == '-chardev']
    require(len(chars) == 2 and re.fullmatch(r'socket,id=qmp,fd=\d+', chars[1]) is not None,
            'QMP transport changed')
    bus = 'pci.0' if case['board'] == 'pc' else 'pcie.0'
    expected = [qemu, '-machine', case['board'], '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1',
        '-m', str(case['ram_mib']) + 'M', '-nodefaults', '-no-user-config', '-display', 'none',
        '-serial', 'none', '-no-reboot', '-kernel', built['executable']['image']['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'],
            **{'node-name': 'ext2-file', 'read-only': case['readonly'], 'auto-read-only': False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file',
            **{'node-name': 'ext2', 'read-only': case['readonly'], 'auto-read-only': False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-chardev', 'file,id=debug,path=' + str(case_dir / 'debug.log'),
        '-device', 'isa-debugcon,iobase=0xe9,chardev=debug', '-chardev', chars[1],
        '-mon', 'chardev=qmp,mode=control', '-d', 'int', '-D', str(case_dir / 'hardware.log')]
    if module is not None:
        read_receipt(module)
        expected += ['-initrd', module['path']]
    require(argv == expected, 'Guest command has unaccounted arguments')
    launch = json.loads((case_dir / 'launch.json').read_bytes())
    common = ('command', 'image', 'started_monotonic_ns', 'timeout_seconds', 'termination_method')
    require(all(launch[k] == machine[k] for k in common), 'Original launch receipt changed')
    require((launch['snapshots'] == [] if timer else
             launch['readonly_media'] is case['readonly'] and launch['dumps'] == {}), 'Original launch state differs')
    require(machine['timeout_seconds'] == 180 and machine['started_monotonic_ns'] <
            snapshots[0]['stopped_monotonic_ns'] <= snapshots[-1]['stopped_monotonic_ns'] <
            machine['finished_monotonic_ns'], 'Guest timing scope changed')
    journal = qmp_binding.read_journal((case_dir / 'qmp.jsonl').read_bytes(),
        machine['started_monotonic_ns'], machine['finished_monotonic_ns'])
    observation_rows = []
    for ordinal, snapshot in enumerate(snapshots):
        if timer:
            saved = json.loads((case_dir / ('snapshot-' + str(ordinal)) / 'machine.json').read_bytes())
            require(saved == {k: v for k, v in snapshot.items() if k != 'ticks'} and
                    snapshot['command'] == argv, 'Original timer snapshot report changed')
        cpu = read_receipt(snapshot['cpu_registers_snapshot']).decode()
        require(support.cpu_registers(cpu) == snapshot['cpu'], 'CPU register parse changed')
        pic = read_receipt(snapshot['pic_registers_snapshot']).decode()
        for row in snapshot['dumps'].values():
            raw = read_receipt(row['file'])
            require(len(raw) == row['bytes'], 'Saved physical dump extent changed')
        observation_rows.append(dict(stopped_monotonic_ns=snapshot['stopped_monotonic_ns'],
            cpu_text=cpu, pic_text=pic, dumps=list(snapshot['dumps'].values())))
    strict = qmp_observation_binding(case_dir, case, built, journal, snapshots, observation_rows)
    if timer:
        require(read_receipt(machine['trace']) == (case_dir / 'hardware.log').read_bytes() and
                read_receipt(machine['debug']) == (case_dir / 'debug.log').read_bytes() == b'',
                'Timer trace/debug capture changed')
    return dict(exact_guest_command_bound=True, all_saved_dumps_bound=True, **strict, **stimulus,
        complete_cpu_and_pic_bound=True, saved_snapshots=len(snapshots), readonly_media=case['readonly'],
        guest_image=built['executable']['image'], production_text_patch_commands=0,
        internal_import_calls_directly_traced=False)


def run_process(case_dir, case, args, built, frozen):
    """Retain the original process driver's complete six-case stimulus logic."""
    case_dir.mkdir()
    report = dict(name=case['name'], status='FAIL')
    try:
        program = support.user_program(case_dir / 'program', frozen, case['variant'],
            plan=process_observer.process_plan(case['number'], case['exit_status']), observe_fstat=True)
        fixture = support.make_disk(case_dir / 'disk', program, case['block_size'], frozen)
        initial = Path(fixture['image']).read_bytes()
        machine = support.run_machine(case_dir, case['board'], 64, args.qemu, built, fixture)
        observations = process_observer.observe(case_dir, built, fixture, machine)
        require(Path(fixture['image']).read_bytes() == initial, 'Process workload changed its disk')
        report.update(status='PASS', program=program, fixture=fixture, machine=machine,
            observations=observations, disk_unchanged=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        candidate.write_json(case_dir / 'report.json', report)
    return report


def timer_readback(case_dir, replay_dir, built, result):
    """Replay every original timer check, including both observed boundaries."""
    fixture, machine, user = result['fixture'], result['machine'], result['program']
    raw_trace = (case_dir / 'hardware.log').read_text()
    all_events = timer_observer.hardware_events(raw_trace)
    events = [event for event in all_events if event['vector'] == 32]
    require(len(re.findall(r'^Servicing hardware INT=0x20$', raw_trace, re.M)) == len(events),
            'Timer hardware event count changed')
    headers = re.findall(r'^\s*\d+: v=20 e=([0-9a-f]+) i=(\d+) cpl=(\d+)', raw_trace, re.M)
    require(len(headers) == len(events) and
            all(error == '0000' and origin == '0' and cpl == '3' for error, origin, cpl in headers),
            'Timer hardware event origin changed')
    require(all(event['vector'] == 32 for event in all_events if event['cpl'] == 3) and
            len(events) == machine['snapshots'][-1]['ticks'], 'Timer event/snapshot inventory changed')
    work_events = [event for event in events
                  if not user['symbols']['user_pause'] <= event['rip'] < user['symbols']['user_pause_end']]
    require(len(work_events) >= 2, 'IRQ service did not interleave with workload')
    wanted = support.expected_calls(fixture)
    observed = []
    for index, snapshot in enumerate(machine['snapshots']):
        target = replay_dir / ('snapshot-' + str(index))
        target.mkdir()
        (target / 'debug.log').write_bytes((case_dir / ('snapshot-' + str(index)) / 'debug.log').read_bytes())
        standard = support.observe(target, built, fixture, snapshot, 'positive')
        timer = timer_observer.check_timer(snapshot, built, fixture, events, wanted)
        observed.append(dict(runtime=standard, timer=timer))
    first, second = machine['snapshots']
    require(second['ticks'] >= first['ticks'] + 8, 'Insufficient additional observed timer service')
    symbols = built['physical_binding']['symbols']
    _, at0, get0 = timer_observer.kernel_memory(first, symbols)
    _, at1, get1 = timer_observer.kernel_memory(second, symbols)
    for name, size in (('runtime_state', 256), ('frame_bridge_context', 13712), ('user_first', 8192),
            ('pmm_work', 12288), ('pmm_metadata', 4096), ('user_memory_work', 12288),
            ('user_memory_claim_state', 16), ('loader_alias_retire_state', 16),
            ('loader_alias_retire_receipt', 64), ('paging_request', 320), ('paging_receipt', 32),
            ('gs_descriptor', 32), ('process_state', 32)):
        support.compare(get1(name, size), get0(name, size), 'Resumed timer preserves ' + name)
    for name in support.USER_FRAME_NAMES:
        label = 'allocated-user-' + name
        support.compare(Path(second['dumps'][label]['file']['path']).read_bytes(),
            Path(first['dumps'][label]['file']['path']).read_bytes(), 'Timer preserves complete frame ' + name)
    support.compare(at1(symbols['syscall_top'] - 160, 160), at0(symbols['syscall_top'] - 160, 160),
                    'Last syscall frame unchanged across additional IRQs')
    controls = timer_observer.corruption_controls(second, built, fixture, events, wanted)
    require(json_value(observed) == result['observations'] and controls == result['observer_controls'],
            'Saved timer observations or corruption controls differ')
    require(result['actual_cpl3_irqs'] == len(events) and result['workload_irq_events'] == len(work_events) and
            result['additional_idle_irqs'] == second['ticks'] - first['ticks'] and
            result['actual_syscalls'] == user['actual_syscall_goal'] and result['completed_returns'] == len(wanted),
            'Saved timer execution totals changed')
    return dict(status='PASS', hardware_irqs=len(events), additional_idle_irqs=second['ticks'] - first['ticks'],
                observer_controls=len(controls), complete_cross_snapshot_state_rechecked=True)


def execution_counts(case, result):
    source = result if case['group'] == 'timer' else result['observations']
    return source['actual_syscalls'], source['completed_returns']



def verify(report, *, verify_runtime=True):
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'PASS', 'Expected passing candidate guest report')
    built = json.loads(read_receipt(report['runtime_report']))
    configure(built)
    if verify_runtime:
        candidate.verify(built)
    require(report['runtime_image'] == built['executable']['image'] and
            report['default_profile_changed'] is False and report['full_linux_acceptance'] == 'HOLD',
            'Guest scope changed')
    require(report['source_inputs'] == source_inputs(built) and
            set(report['input_snapshots']) == set(report['source_inputs']), 'Guest source inventory changed')
    for name, row in report['source_inputs'].items():
        require(read_receipt(row) == read_receipt(report['input_snapshots'][name]), 'Guest source snapshot changed')
    for row in report['tools'].values():
        read_receipt(row)
    require(report['tools']['qemu_binary']['sha256'] == legacy.QEMU_SHA256, 'QEMU release changed')
    output = Path(report['output'])
    require(report['artifact_files'] == artifacts(output), 'Guest artifact inventory changed')
    expected = cases(report['selected_cases'])
    require([row['case'] for row in report['results']] == expected, 'Guest case inventory changed')
    replayed_timers = []
    with tempfile.TemporaryDirectory(prefix='runtime103-guest-saved-') as temp:
        for row in report['results']:
            case, result = row['case'], row['result']
            require(result['fixture']['program'] == result['program'], 'Case and disk use different programs')
            case_dir = output / case['name']
            require(result['status'] == 'PASS' and json.loads(read_receipt(row['original_case_report'])) == result and
                    row['original_case_report']['path'] == str(case_dir / 'report.json'),
                    'Original case report changed')
            if 'runtime_image' in result:
                require(result['runtime_image'] == built['executable']['image'], 'Case used another image')
            require(result['program']['created_monotonic_ns'] > report['all_inputs_frozen_monotonic_ns'] >
                    built['image_frozen_monotonic_ns'], 'Program predates frozen candidate/observer')
            require(candidate.sha(Path(result['fixture']['image']).read_bytes()) == result['fixture']['image_sha256'] and
                    result['disk_unchanged'] is True, 'Disk fixture changed')
            module = result.get('module')
            observed_binding = machine_binding(case_dir, case, result['machine'], built, result['fixture'],
                report['tools']['qemu']['path'], module)
            require(row['machine_binding'] == observed_binding, 'Saved machine binding differs')
            replay_dir = Path(temp) / case['name']
            replay_dir.mkdir()
            if case['group'] == 'timer':
                replayed_timers.append(timer_readback(case_dir, replay_dir, built, result))
            else:
                (replay_dir / 'debug.log').write_bytes((case_dir / 'debug.log').read_bytes())
                if case['group'] == 'process':
                    observed = process_observer.observe(replay_dir, built, result['fixture'], result['machine'])
                    expected_file = 'expected-process.json'
                else:
                    observed = support.observe(replay_dir, built, result['fixture'], result['machine'], case['kind'],
                                               Path(module['path']) if module else None)
                    expected_file = 'expected-calls.json'
                    require(candidate.sha(Path(result['fixture']['image']).read_bytes()) ==
                            result['disk_before_sha256'] == result['disk_after_sha256'], 'Disk before/after binding differs')
                require(json_value(observed) == result['observations'], 'Saved original guest observations differ')
                require((replay_dir / expected_file).read_bytes() == (case_dir / expected_file).read_bytes(),
                        'Saved expected workload records differ')
    counts = [execution_counts(row['case'], row['result']) for row in report['results']]
    require(report['boots'] == len(expected) and report['actual_syscalls'] == sum(row[0] for row in counts) and
            report['completed_returns'] == sum(row[1] for row in counts), 'Guest execution totals changed')
    by_group = {name: sum(case['group'] == name for case in expected)
                for name in ('writable', 'readonly', 'process', 'timer')}
    require(report['case_groups'] == by_group and report['full_matrix_qualified'] == (expected == cases()) and
            report['runtime_qualified'] is False, 'Filtered development run was promoted')
    if report['full_matrix_qualified']:
        require((report['boots'], report['actual_syscalls'], report['completed_returns']) == (34, 1074, 1068) and
                by_group == dict(writable=12, readonly=12, process=6, timer=4), 'Full baseline34 matrix differs')
    return dict(status='PASS', saved_cases=len(expected), case_groups=by_group, new_guest_executions=0,
        new_native_host_calls=0, new_compiler_executions=0, full_saved_observations_rechecked=True,
        timer_hardware_irqs=sum(row['hardware_irqs'] for row in replayed_timers),
        timer_observer_controls=sum(row['observer_controls'] for row in replayed_timers))



def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--case', action='append', dest='selected_cases')
    parser.add_argument('--group', action='append', choices=('writable', 'readonly', 'process', 'timer'))
    parser.add_argument('--smoke', action='store_true')
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.qemu, args.qemu_binary, args.output,
                         args.selected_cases, args.smoke, args.group)), 'Readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.qemu, args.qemu_binary, args.output)), 'Missing guest argument')
    require(sum(bool(v) for v in (args.smoke, args.selected_cases, args.group)) <= 1,
            'Choose smoke, cases or groups')
    selected = ['readonly-pc-a'] if args.smoke else args.selected_cases
    if args.group:
        require(len(args.group) == len(set(args.group)), 'Repeated group selection')
        selected = [row['name'] for row in cases() if row['group'] in args.group]
    selected_rows = cases(selected)
    built = candidate.verify(args.runtime_report)
    configure(built)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_report=identity(args.runtime_report),
        runtime_image=built['executable']['image'], selected_cases=selected, results=[],
        default_profile_changed=False, runtime_qualified=False, full_matrix_qualified=False,
        full_linux_acceptance='HOLD', privileged_host_calls=0,
        candidate_native_objects=103, unchanged_original_guest_observers=True,
        internal_import_calls_directly_traced=False, baseline34_matrix=True,
        process_and_timer_bodies_reused=True)
    try:
        sources = source_inputs(built)
        tools = {name: identity(legacy.executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update({name: identity(fixture_tools.executable(name)) for name in ('mke2fs', 'debugfs', 'e2fsck')})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        require(tools['qemu_binary']['sha256'] == legacy.QEMU_SHA256, 'QEMU binary release differs')
        journal = []
        version = candidate.command(output, 'qemu-version', [tools['qemu']['path'], '--version'], journal).decode()
        require('10.0.13' in version, 'QEMU version differs')
        snapshots = candidate.save_inputs(output, sources)
        frozen = time.monotonic_ns()
        require(frozen > built['image_frozen_monotonic_ns'], 'Guest freeze predates candidate')
        report.update(source_inputs=sources, input_snapshots=snapshots, tools=tools,
                      commands=journal, all_inputs_frozen_monotonic_ns=frozen)
        candidate.write_json(output / 'report.json', report)
        for case in selected_rows:
            case_dir = output / case['name']
            run_args = types.SimpleNamespace(qemu=tools['qemu']['path'], readonly_media=case['readonly'])
            if case['group'] == 'timer':
                result = timer_observer.run_case(case_dir, case['board'], case['variant'], case['block_size'],
                                                 run_args, built, frozen)
            elif case['group'] == 'process':
                result = run_process(case_dir, case, run_args, built, frozen)
            else:
                result = legacy.run_case(case_dir, case, run_args, built, frozen)
            result = json_value(result)
            row = dict(case=case, result=result, original_case_report=identity(case_dir / 'report.json'),
                machine_binding=machine_binding(case_dir, case, result['machine'], built, result['fixture'],
                                                tools['qemu']['path'], result.get('module')))
            report['results'].append(row)
            candidate.write_json(output / 'report.json', report)
            print(case['name'] + ' PASS', flush=True)
        require(source_inputs(built) == sources, 'Sources changed during guest qualification')
        counts = [execution_counts(row['case'], row['result']) for row in report['results']]
        report.update(status='PASS', boots=len(report['results']), actual_syscalls=sum(row[0] for row in counts),
            completed_returns=sum(row[1] for row in counts), full_matrix_qualified=selected_rows == cases(),
            case_groups={group: sum(case['group'] == group for case in selected_rows)
                         for group in ('writable', 'readonly', 'process', 'timer')},
            artifact_files=artifacts(output))
        report['saved_replay'] = verify(report, verify_runtime=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        candidate.write_json(output / 'report.json', report)
    print(json.dumps({k: report[k] for k in
        ('status', 'boots', 'actual_syscalls', 'completed_returns', 'case_groups', 'full_matrix_qualified')}))



if __name__ == '__main__':
    main()
