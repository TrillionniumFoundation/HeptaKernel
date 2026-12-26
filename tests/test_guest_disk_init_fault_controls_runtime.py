#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual CPL3 #UD/#GP/#PF and ordinary syscall runs of the explicit runtime102.

The unchanged original disk, QMP and whole-state observers are reused. A frozen
external QEMU launcher adds bounded native entry/return CPU tracing. Neither
production text nor the original live observer is patched.
"""
from __future__ import annotations
import argparse
import importlib
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Guest qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_fault_controls_runtime as candidate
import disk_init_fault_controls_guest_evidence as evidence
import runtime103_qmp_binding as qmp

SCHEMA = 'heptakernel.disk-init-fault-controls-guest.v1'
identity, require, read_receipt = candidate.identity, candidate.require, candidate.read_receipt
PF_ADDRESS = 0x60000000
FAULTS = (
    dict(name='ud2', instruction='ud2', opcode='0f0b', vector=6, error=0,
         software_attempt=None, hardware_error_code=False),
    dict(name='int3-dpl0', instruction='int3', opcode='cc', vector=13, error=26,
         software_attempt=3, hardware_error_code=True),
    dict(name='unmapped-read', instruction='movabsq 0x60000000,%rax',
         opcode='48a10000006000000000', vector=14, error=4,
         software_attempt=None, hardware_error_code=True),
)


def configure(built):
    global support, legacy, fixture_tools, stop_observer
    candidate.configure(built['baseline']['report']['path'])
    support = importlib.import_module('disk_init_runtime_support')
    legacy = importlib.import_module('test_disk_init_runtime')
    fixture_tools = importlib.import_module('ext2_fixture_support')
    stop_observer = importlib.import_module('test_disk_init_stop_paths')
    require(support.runtime is candidate.runtime and support.ROOT == candidate.BASELINE_ROOT and
            tuple(stop_observer.CASES) == FAULTS[:2], 'Original observers or exception stimuli changed')


def json_value(value):
    return json.loads(json.dumps(value, sort_keys=True, allow_nan=False))


def cases(selected=None):
    rows = []
    for board, variant, block_size in (('pc', 'a', 1024), ('q35', 'b', 4096)):
        for fault in FAULTS:
            rows.append(dict(name=board + '-' + fault['name'], board=board, kind='fault',
                             fault=fault, variant=variant, block_size=block_size))
        rows.append(dict(name=board + '-syscalls', board=board, kind='positive',
                         variant=variant, block_size=block_size))
    for ordinal, row in enumerate(rows):
        row['ordinal'] = ordinal
    if selected is None:
        return rows
    require(selected and len(selected) == len(set(selected)) and
            set(selected) <= {row['name'] for row in rows}, 'Unknown or repeated guest cases')
    return [row for row in rows if row['name'] in selected]


def artifacts(output):
    output = Path(output)
    return {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path != output / 'report.json'}


def source_inputs(built):
    sources = dict(built['source_inputs'])
    for path in legacy.source_paths():
        sources[str(path)] = identity(path)
    for path in (Path(__file__).resolve(), Path(evidence.__file__).resolve(), Path(qmp.__file__).resolve(),
                 Path(stop_observer.__file__).resolve()):
        sources[str(path)] = identity(path)
    return dict(sorted(sources.items()))


def save_sources(output, sources):
    snapshots = {}
    for index, (name, row) in enumerate(sorted(sources.items())):
        path = output / 'inputs' / ('%04d-' % index + Path(row['path']).name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(read_receipt(row))
        snapshots[name] = identity(path)
    return snapshots


def trace_points(built):
    symbols = built['physical_binding']['symbols']
    linked = support.elf(read_receipt(built['executable']['linked']))['symbols']
    points = {
        'controls-enter': linked['native_disk_init_fault_controls']['value'],
        'controls-return': symbols['fault_controls_call_return'],
        'publish-enter': linked['native_disk_init_fault_publish']['value'],
        'publish-return': symbols['fault_publish_call_return'],
        'stop-enter': linked['native_disk_init_stop_start']['value'],
        'stop-return': symbols['stop_report_call_return'],
        'controls-refused': symbols['fault_controls_refused'],
    }
    evidence.filter_spec(points)
    require(all(symbols['__kernel_start'] <= value < symbols['__kernel_end'] for value in points.values()),
            'Trace boundary is outside the actual candidate')
    return points


def trace_expectations(case, built, machine):
    if case['kind'] != 'fault':
        return (), {}
    symbols, cpu = built['physical_binding']['symbols'], machine['cpu']
    capture = symbols['fault_top'] - 208
    status = (case['fault']['vector'] << 32) | case['fault']['error']
    stop_rsp = (symbols['fault_top'] - 176 - 8) & ~15
    common = {name: cpu[name] for name in ('cr0', 'cr2', 'cr3', 'cr4')}
    expected = {
        'controls-enter': dict(rsp=capture - 8, rdi=capture, rsi=symbols['fault_stack'], rdx=symbols['fault_top']),
        'controls-return': dict(rsp=capture, rax=0),
        'publish-enter': dict(rsp=capture - 8, rdi=capture, rsi=208, rdx=symbols['fault_record'],
                              rcx=256, r8=symbols['exec_fetch_context'], r9=512),
        'publish-return': dict(rsp=capture, rax=status),
        'stop-enter': dict(rsp=stop_rsp - 8, rdi=symbols['exec_fetch_context'], rsi=512,
                           rdx=symbols['stop_report_state'], rcx=16, r8=status),
        'stop-return': dict(rsp=stop_rsp),
    }
    return evidence.CHAIN, {name: dict(common, **state) for name, state in expected.items()}


def stimulus_binding(case_dir, case, program, fixture):
    require(fixture['program'] == program and fixture['block_size'] == case['block_size'] and
            fixture['missing_second'] is False, 'Selected case disk stimulus differs')
    require(json.loads((case_dir / 'program/program.json').read_bytes()) == program,
            'Saved program descriptor differs')
    require(program['path'] == str(case_dir / 'program/init.elf'), 'Case ELF pathname differs')
    for key, name in (('source', 'user.S'), ('object', 'user.o'), ('linked', 'user-linked.elf')):
        require(program[key]['path'] == str(case_dir / 'program' / name), 'Case program artifact pathname differs')
        read_receipt(program[key])
    image = read_receipt({key: program[key] for key in ('path', 'bytes', 'sha256')})
    linked = support.elf(read_receipt(program['linked']))
    code = linked['sections']['.text']
    require(image[program['entry_offset']:program['code_file_bytes']] == code['data'] and
            len(code['data']) == program['code_bytes'] and
            candidate.sha(code['data']) == program['code_sha256'], 'Disk ELF does not contain the linked stimulus')
    if case['kind'] == 'fault':
        registers = {name: ((0xfedcba9876543210 ^ ((index + 1) * 0x0102030405060709))
                            + case['ordinal'] * 0x1000) & support.MASK
                     for index, name in enumerate(stop_observer.REGISTERS)}
        opcodes = ('49bf', '49be', '49bd', '49bc', '49bb', '49ba', '49b9', '49b8',
                   '48bd', '48bf', '48be', '48ba', '48b9', '48bb', '48b8')
        prefix = bytes.fromhex('68020200009d') + b''.join(
            bytes.fromhex(opcode) + struct.pack('<Q', registers[name])
            for name, opcode in zip(stop_observer.REGISTERS, opcodes, strict=True))
        instruction = bytes.fromhex(case['fault']['opcode'])
        expected_code = prefix + instruction + bytes.fromhex('f390ebfc')
        entry_offset = 0x100 + case['ordinal'] * 0x20
        entry = support.CODE + entry_offset
        expected_symbols = dict(_start=entry, fault_site=entry + len(prefix),
                                fault_after=entry + len(prefix) + len(instruction))
        require(program['case'] == case['fault'] and program['registers'] == registers and
                program['symbols'] == expected_symbols and
                {name: linked['symbols'][name]['value'] for name in expected_symbols} == expected_symbols and
                program['entry'] == entry and program['entry_offset'] == entry_offset and
                program['initial_rsp'] == support.USER_RSP and program['initial_rflags'] == 0x202 and
                program['expected_saved_rflags'] == 0x10202 and
                program['expected_fault_rip'] == expected_symbols['fault_site'] and
                program['expected_cr2'] == (PF_ADDRESS if case['fault']['vector'] == 14 else 0) and
                program['actual_syscall_goal'] == 0 and len(image) == 4352 and
                code['data'] == expected_code, 'Selected architectural fault stimulus differs')
        return dict(selected_fault_instruction_bound=True, all_register_canaries_bound=True,
                    exact_code_bytes=len(expected_code), actual_syscall_goal=0)
    plan = support.stimulus(case['variant'])
    raw = support.syscall_plan_bytes(plan)
    table = linked['symbols']['user_plan']['value'] - code['address']
    require(program['variant'] == case['variant'] and program['plan'] == plan and
            program['actual_syscall_goal'] == (66 if case['variant'] == 'a' else 88) and
            program['bad_magic'] is False and program['elf_kind'] == 2 and
            program['full_stat_records_observed'] is False and
            (case_dir / 'program/syscall-plan.bin').read_bytes() == raw and
            code['data'][table:table + len(raw)] == raw, 'Selected normal syscall stimulus differs')
    return dict(selected_syscall_plan_bound=True, syscall_plan_rows=len(plan),
                actual_syscall_goal=program['actual_syscall_goal'])


def machine_binding(case_dir, case, machine, built, fixture, wrapper, config):
    require(json.loads((case_dir / 'machine.json').read_bytes()) == machine and
            machine['returncode'] == 0 and machine['image'] == built['executable']['image'] and
            machine['readonly_media'] is True, 'Saved machine scope differs')
    argv = machine['command']
    chars = [argv[index + 1] for index, item in enumerate(argv) if item == '-chardev']
    require(len(chars) == 2 and re.fullmatch(r'socket,id=qmp,fd=\d+', chars[1]), 'QMP transport differs')
    bus = 'pci.0' if case['board'] == 'pc' else 'pcie.0'
    expected = [wrapper['path'], '-machine', case['board'], '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1',
        '-m', '64M', '-nodefaults', '-no-user-config', '-display', 'none', '-serial', 'none', '-no-reboot',
        '-kernel', built['executable']['image']['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'],
            **{'node-name': 'ext2-file', 'read-only': True, 'auto-read-only': False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file',
            **{'node-name': 'ext2', 'read-only': True, 'auto-read-only': False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-chardev', 'file,id=debug,path=' + str(case_dir / 'debug.log'),
        '-device', 'isa-debugcon,iobase=0xe9,chardev=debug', '-chardev', chars[1],
        '-mon', 'chardev=qmp,mode=control', '-d', 'int', '-D', str(case_dir / 'hardware.log')]
    require(argv == expected, 'Guest command has unaccounted arguments')
    launch = json.loads((case_dir / 'launch.json').read_bytes())
    evidence.launch_binding(launch, machine)
    require(machine['termination_method'] == 'external QMP stop, memory observation, then QMP quit' and
            machine['timeout_seconds'] == 180 and
            machine['started_monotonic_ns'] < machine['stopped_monotonic_ns'] < machine['finished_monotonic_ns'],
            'Guest launch receipt or lifetime differs')
    executed = evidence.execution_binding(machine, json.loads((case_dir / 'trace-exec.json').read_bytes()),
                                          wrapper, config)
    require(machine['cpu_registers_snapshot']['path'] == str(case_dir / 'cpu-registers.txt') and
            machine['pic_registers_snapshot']['path'] == str(case_dir / 'pic-registers.txt'),
            'CPU or PIC snapshot pathname differs')
    expected_dumps = {'low-memory', 'kernel-memory', 'extra-metadata', 'dma-reservation',
                      'context-reservation', 'snapshot-reservation'} | {
                          'allocated-user-' + name for name in support.USER_FRAME_NAMES}
    require(set(machine['dumps']) == expected_dumps and all(row['file']['path'] == str(case_dir / (name + '.bin'))
            for name, row in machine['dumps'].items()), 'Complete physical snapshot inventory differs')
    cpu = read_receipt(machine['cpu_registers_snapshot']).decode()
    pic = read_receipt(machine['pic_registers_snapshot']).decode()
    require(support.cpu_registers(cpu) == machine['cpu'], 'CPU register parse differs')
    for row in machine['dumps'].values():
        require(len(read_receipt(row['file'])) == row['bytes'], 'Saved physical dump extent differs')
    journal = qmp.read_journal((case_dir / 'qmp.jsonl').read_bytes(),
                              machine['started_monotonic_ns'], machine['finished_monotonic_ns'])
    symbols = built['physical_binding']['symbols']
    allowed = {'xp /32gx 0x%x' % symbols['runtime_state']}
    predictions = []
    path = case_dir / 'user-memory-prediction/prediction.json'
    if path.is_file():
        prediction = qmp.strict_json(path.read_bytes())
        require(prediction['from_actual_loader_records_and_independent_allocator'] is True and
                prediction['from_native_claim_receipt'] is False and
                prediction['physical_frame_contents_used_for_prediction'] is False, 'Prediction provenance differs')
        ranges = {'low-memory': (0, 1048576),
            'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
            'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
        require(set(prediction['inputs']) == set(ranges), 'Prediction dump inventory differs')
        for name, (address, size) in ranges.items():
            row = prediction['inputs'][name]
            require(row['address'] == address and row['bytes'] == size and
                    row['file']['path'] == str(path.parent / (name + '.bin')) and
                    len(read_receipt(row['file'])) == size, 'Prediction dump differs')
            predictions.append(row)
        pages = prediction['physical_pages']
        require(pages == machine['user_memory_dump_prediction']['physical_pages'] and
                type(pages) is list and len(pages) == len(set(pages)) == 6 and
                all(type(page) is int and 0 < page < 64 * 1048576 and page % 4096 == 0 for page in pages),
                'Predicted user frame inventory differs')
        for offset in (support.DONE_OFFSET, support.COUNTER_OFFSET):
            allowed.add('xp /1gx 0x%x' % support.data_word_address(pages, offset))
    strict = qmp.bind_observations(journal, [dict(stopped_monotonic_ns=machine['stopped_monotonic_ns'],
        cpu_text=cpu, pic_text=pic, dumps=list(machine['dumps'].values()))],
        prediction_dumps=predictions, allowed_physical_reads=allowed)
    return dict(exact_guest_command_bound=True, all_saved_dumps_bound=True, **executed, **strict)


def observe(case_dir, case, built, fixture, machine, points, *, replay=False):
    if case['kind'] == 'fault':
        result = stop_observer.observe(case_dir, built, fixture, machine)
        symbols = built['physical_binding']['symbols']
        memory = Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
        address = symbols['trap_14']
        gate = struct.pack('<HHBBHII', address & 65535, 0x18, 1, 0x8e,
                           (address >> 16) & 65535, address >> 32, 0)
        offset = symbols['idt'] + 14 * 16 - symbols['__kernel_start']
        support.compare(memory[offset:offset + 16], gate, 'actual DPL0 IST1 page-fault gate')
    elif replay:
        with tempfile.TemporaryDirectory(prefix='runtime102-normal-replay-') as temp:
            replay_dir = Path(temp)
            (replay_dir / 'debug.log').write_bytes((case_dir / 'debug.log').read_bytes())
            result = support.observe(replay_dir, built, fixture, machine, 'positive')
    else:
        result = support.observe(case_dir, built, fixture, machine, 'positive')
    expected, registers = trace_expectations(case, built, machine)
    trace = evidence.trace((case_dir / 'hardware.log').read_bytes(), points, expected, registers)
    return dict(original_whole_state_observer=json_value(result), native_execution=trace,
                original_immutable_runtime_bytes_checked=True)


def verify(report, *, verify_runtime=True):
    if isinstance(report, (str, Path)):
        report = qmp.strict_json(Path(report).read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'PASS', 'Expected passing candidate guest report')
    built = qmp.strict_json(read_receipt(report['runtime_report']))
    configure(built)
    if verify_runtime:
        candidate.verify(report['runtime_report']['path'], rerun_stack=True, rerun_baseline=True)
    require(report['runtime_image'] == built['executable']['image'] and
            report['default_profile_changed'] is False and report['full_linux_acceptance'] == 'HOLD' and
            report['runtime_qualified'] is False and report['privileged_host_calls'] == 0 and
            report['candidate_native_objects'] == 102 and report['original_live_observer_unchanged'] is True and
            all(report[key] is False for key in ('guest_text_patched', 'general_fault_recovery_qualified',
                'nested_exceptions_qualified', 'signal_delivery_qualified', 'faultable_usercopy_qualified')),
            'Guest acceptance scope differs')
    require(report['source_inputs'] == source_inputs(built) and
            set(report['input_snapshots']) == set(report['source_inputs']), 'Guest source inventory differs')
    for name, row in report['source_inputs'].items():
        require(read_receipt(row) == read_receipt(report['input_snapshots'][name]), 'Source snapshot differs')
    evidence.tool_inventory(report['tools'])
    for row in report['tools'].values():
        read_receipt(row)
    require(report['tools']['qemu_binary']['sha256'] == legacy.QEMU_SHA256, 'QEMU release differs')
    config = report['trace_config']
    require(config == dict(qemu=report['tools']['qemu'], qemu_binary=report['tools']['qemu_binary'],
        image=built['executable']['image'], points=trace_points(built), filter=evidence.filter_spec(trace_points(built))) and
        read_receipt(report['trace_wrapper']).decode() == evidence.wrapper_source(config), 'Frozen trace wrapper differs')
    output = Path(report['output'])
    require(report['artifact_files'] == artifacts(output), 'Guest artifact inventory differs')
    expected = cases(report['selected_cases'])
    require([row['case'] for row in report['results']] == expected, 'Guest case inventory differs')
    totals = dict(boots=0, delivered_exceptions=0, actual_syscalls=0, completed_returns=0, traced_native_calls=0)
    for row in report['results']:
        case, directory = row['case'], output / row['case']['name']
        require(row['status'] == 'PASS' and row['disk_unchanged'] is True and
                json.loads(read_receipt(row['case_report'])) == {key: value for key, value in row.items() if key != 'case_report'},
                'Case report differs')
        require(row['program']['created_monotonic_ns'] > report['all_inputs_frozen_monotonic_ns'] >
                built['image_frozen_monotonic_ns'], 'Guest stimuli predate frozen runtime and observers')
        require(row['stimulus_binding'] == stimulus_binding(directory, case, row['program'], row['fixture']),
                'Saved stimulus binding differs')
        require(row['machine_binding'] == machine_binding(directory, case, row['machine'], built, row['fixture'],
                report['trace_wrapper'], config), 'Saved machine binding differs')
        observed = observe(directory, case, built, row['fixture'], row['machine'], config['points'], replay=True)
        require(observed == row['observations'], 'Complete saved observation replay differs')
        require(identity(row['fixture']['image']) == row['disk_before'] == row['disk_after'],
                'Complete backing disk changed')
        total = observed['original_whole_state_observer']
        totals['boots'] += 1
        totals['delivered_exceptions'] += case['kind'] == 'fault'
        totals['actual_syscalls'] += total['actual_syscalls']
        totals['completed_returns'] += total['completed_returns']
        totals['traced_native_calls'] += observed['native_execution']['actual_native_calls']
    require(all(type(report[key]) is int and report[key] == value for key, value in totals.items()) and
            report['complete_eight_case_campaign'] is (expected == cases()), 'Saved campaign totals differ')
    require(artifacts(output) == report['artifact_files'], 'Replay changed original artifacts')
    return dict(status='PASS', **totals, exact_case_inventory_replayed=True,
                full_records_and_original_observers_replayed=True, native_execution_trace_replayed=True,
                guest_executions_added=0, native_calls_added=0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output', 'verify-report'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--case', action='append', dest='selected_cases')
    args = parser.parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.qemu, args.qemu_binary, args.output, args.selected_cases)),
                'Readback arguments conflict')
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.qemu, args.qemu_binary, args.output)), 'Missing guest argument')
    selected = cases(args.selected_cases)
    built = candidate.verify(args.runtime_report, rerun_stack=True, rerun_baseline=True)
    configure(built)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_report=identity(args.runtime_report),
        runtime_image=built['executable']['image'], selected_cases=args.selected_cases, results=[],
        default_profile_changed=False, runtime_qualified=False, full_linux_acceptance='HOLD',
        privileged_host_calls=0, candidate_native_objects=102, original_live_observer_unchanged=True,
        guest_text_patched=False, general_fault_recovery_qualified=False, nested_exceptions_qualified=False,
        signal_delivery_qualified=False, faultable_usercopy_qualified=False)
    try:
        sources = source_inputs(built)
        tools = {name: identity(legacy.executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update({name: identity(fixture_tools.executable(name)) for name in ('mke2fs', 'debugfs', 'e2fsck')})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        evidence.tool_inventory(tools)
        require(tools['qemu_binary']['sha256'] == legacy.QEMU_SHA256, 'QEMU release differs')
        points = trace_points(built)
        config = dict(qemu=tools['qemu'], qemu_binary=tools['qemu_binary'], image=built['executable']['image'],
                      points=points, filter=evidence.filter_spec(points))
        wrapper = output / 'trace-qemu.py'
        wrapper.write_text(evidence.wrapper_source(config))
        wrapper.chmod(0o700)
        frozen = time.monotonic_ns()
        require(frozen > built['image_frozen_monotonic_ns'], 'Guest freeze predates candidate')
        report.update(source_inputs=sources, input_snapshots=save_sources(output, sources), tools=tools,
            trace_config=config, trace_wrapper=identity(wrapper), all_inputs_frozen_monotonic_ns=frozen)
        candidate.write_json(output / 'report.json', report)
        for case in selected:
            directory = output / case['name']
            directory.mkdir()
            if case['kind'] == 'fault':
                program = stop_observer.user_program(directory / 'program', frozen, case['fault'], case['ordinal'])
                program['expected_cr2'] = PF_ADDRESS if case['fault']['vector'] == 14 else 0
                support.write_json(directory / 'program/program.json', program)
            else:
                program = support.user_program(directory / 'program', frozen, case['variant'])
            fixture = support.make_disk(directory / 'disk', program, case['block_size'], frozen)
            before = identity(fixture['image'])
            stimulus = stimulus_binding(directory, case, program, fixture)
            machine = support.run_machine(directory, case['board'], 64, wrapper, built, fixture, readonly=True)
            binding = machine_binding(directory, case, machine, built, fixture, report['trace_wrapper'], config)
            observed = observe(directory, case, built, fixture, machine, points)
            after = identity(fixture['image'])
            require(before == after, 'Guest changed its complete backing disk')
            row = dict(case=case, status='PASS', program=program, fixture=fixture, machine=machine,
                machine_binding=binding, stimulus_binding=stimulus, observations=observed,
                disk_before=before, disk_after=after, disk_unchanged=True)
            candidate.write_json(directory / 'case-report.json', row)
            row['case_report'] = identity(directory / 'case-report.json')
            report['results'].append(row)
            candidate.write_json(output / 'report.json', report)
            print(case['name'] + ' PASS', flush=True)
        require(source_inputs(built) == sources, 'Sources changed during guest qualification')
        totals = [row['observations']['original_whole_state_observer'] for row in report['results']]
        report.update(status='PASS', boots=len(selected), complete_eight_case_campaign=selected == cases(),
            delivered_exceptions=sum(row['kind'] == 'fault' for row in selected),
            actual_syscalls=sum(row['actual_syscalls'] for row in totals),
            completed_returns=sum(row['completed_returns'] for row in totals),
            traced_native_calls=sum(row['observations']['native_execution']['actual_native_calls'] for row in report['results']),
            artifact_files=artifacts(output))
        report['saved_replay'] = verify(report, verify_runtime=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        candidate.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'boots', 'delivered_exceptions',
        'actual_syscalls', 'completed_returns', 'traced_native_calls', 'complete_eight_case_campaign')}, sort_keys=True))


if __name__ == '__main__':
    main()
