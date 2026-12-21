#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the original twelve disk-init cases on a verified current102 image.

The original program generator, machine runner, case runner and full memory
oracle are called unchanged. This module supplies an explicit current-image
view; it never creates a legacy runtime report or changes an oracle's globals.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import sys
import tempfile
import time
from types import ModuleType

if sys.flags.optimize or not __debug__:
    raise SystemExit('Current102 runtime qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_runtime_support as support
import test_disk_init_runtime as original_cases
import disk_init_getcwd_owned_guest_support as qemu_owner
import disk_init_getcwd_owned_current_support as current
import check_disk_init_getcwd_owned_current_transport as transport

SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-runtime-qualification.v1'
VIEW_SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-observer-view.v1'
EXPORT = 'native_disk_init_getcwd_owned_frame'
PINS = {
    'tests/disk_init_runtime_support.py':
        '3938d093adcbfe1ebda877bfd35b3ede0cf8c77bd83f99bdc5df43c6ee485328',
    'tests/test_disk_init_runtime.py':
        '39f74f8744bc22ebf74e8df6d53174cbe4126dddce29714971fad45a032e6f22',
    'tests/disk_init_getcwd_owned_guest_support.py':
        'a59853c5791c8089d43fcda4c894d25e5e4f6d16868b015cb77b7b380585a037',
}
FALSE_CLAIMS = (
    'runtime_qualified', 'default_runtime_integrated', 'full_linux_qualified',
    'unified_mixed_profile_gate_claimed', 'linux_exit_qualified',
    'execve_qualified', 'generic_process_ownership_qualified',
    'faultable_usercopy_qualified', 'owned_getcwd_semantics_qualified',
    'runtime_result_oracle', 'syscall_call_limit', 'oracle_globals_changed',
)
require, same, sha = current.require, current.same, current.sha
receipt, read_receipt = current.link._receipt, current.read_receipt
integer, read_json = current.link.selection_owner._integer, transport.read_json
write_json = current.write_json


def json_value(raw):
    return json.loads(raw, object_pairs_hook=current.link.selection_owner._pairs,
                      parse_constant=current.link.selection_owner._invalid_constant)


def file_identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return receipt(path, raw)


def oracle_binding():
    rows = {}
    for name, expected in PINS.items():
        path = ROOT / name
        raw = path.read_bytes()
        require(sha(raw) == expected, 'Unchanged oracle source differs: ' + name)
        rows[name] = receipt(path, raw)
    require(original_cases.support is support, 'Original case runner uses another support module')
    functions = {}
    for name in ('user_program', 'run_machine', 'observe'):
        function = getattr(support, name)
        require(function.__globals__ is vars(support), 'Oracle function globals differ: ' + name)
        functions[name] = 'disk_init_runtime_support.' + name
    require(original_cases.run_case.__globals__ is vars(original_cases),
            'Original case runner globals differ')
    for variant in ('a', 'b'):
        plan = support.stimulus(variant)
        require(len(plan) == 22 and all((row['nr'] & 0xffffffff) != 79 for row in plan),
                'The ordinary cohort unexpectedly exercises getcwd')
    return dict(sources=rows, unchanged_functions=functions,
        unchanged_case_runner='test_disk_init_runtime.run_case',
        oracle_globals_changed=False, ordinary_cycle_syscalls=22,
        owned_getcwd_syscalls=0)


def case_matrix():
    cases = []
    for board in ('pc', 'q35'):
        for variant, block_size in (('a', 1024), ('b', 4096)):
            cases.append(dict(name=board + '-' + variant, board=board, variant=variant,
                block_size=block_size, kind='positive', ram_mib=64,
                module_bytes=1024 if variant == 'b' else 0))
        for kind in ('missing-second', 'bad-elf', 'bad-layout'):
            cases.append(dict(name=board + '-' + kind, board=board, variant='a',
                block_size=1024, kind=kind, ram_mib=64))
    cases += [
        dict(name='pc-low-ram', board='pc', variant='a', block_size=1024,
             kind='low-ram', ram_mib=8),
        dict(name='q35-module-overlap', board='q35', variant='a', block_size=1024,
             kind='module-overlap', ram_mib=64, module_bytes=2 * 1024 * 1024),
    ]
    return cases


def observer_view(image, proof_report):
    """Construct only the physical/executable view consumed by the old oracle."""
    require(image.get('schema') == current.SCHEMA and image.get('status') == 'LINKED',
            'Expected the explicit current linked-image report')
    require(proof_report.get('schema') == transport.SCHEMA and proof_report.get('status') == 'PASS',
            'Expected the explicit current transport report')
    for key, value in (('linked_object_count', 102), ('preserved_object_count', 101),
                       ('appended_object_count', 1)):
        integer(image.get(key), value, key)
    require(proof_report.get('complete_current_image_verified') is True and
            proof_report.get('all_sources_and_inputs_reread') is True,
            'Complete current/transport prerequisites are missing')
    proof = proof_report['proof']
    for key, value in (('original_transport_bindings', 29), ('retained_original_functions', 26),
                       ('derived_functions', 3), ('observer_calls', 25)):
        integer(proof.get(key), value, key)
    require(proof.get('all_four_stack_proofs_recomputed') is True and
            proof.get('original_101_object_gate_required') is True and
            proof.get('complete_current_image_verification_required') is True and
            proof.get('original_globals_mutated') is False, 'Transport proof scope differs')
    physical = proof['physical_binding']
    same(physical, image['static_proofs']['physical_binding'], 'Current physical proof differs')
    symbols = physical['symbols']
    required = {
        '__kernel_start', '__kernel_end', 'system_context', 'system_context_end',
        'frame_bridge_context', 'frame_bridge_context_end', 'bridge_context',
        'bridge_context_end', 'saved', 'adapter_request', 'process_state',
        'user_first', 'user_second', 'user_context', 'user_context_end',
        'initial_frame', 'descriptor_state', 'descriptor_state_reserved', 'idt',
        'startup', 'startup_end', 'load_reply', 'stack_request', 'stack_receipt',
        'boot_stack', 'boot_top', 'syscall_stack', 'syscall_top', EXPORT,
    }
    require(required <= set(symbols) and
            all(type(symbols[name]) is int and symbols[name] >= 0 for name in required),
            'Current observer symbols are incomplete or invalid')
    relations = (
        ('system_context_end', 'system_context', 122880),
        ('frame_bridge_context', 'system_context', 65600),
        ('bridge_context', 'frame_bridge_context', 0),
        ('bridge_context_end', 'bridge_context', 13536),
        ('saved', 'bridge_context_end', 0),
        ('adapter_request', 'saved', 128),
        ('process_state', 'adapter_request', 16),
        ('frame_bridge_context_end', 'process_state', 32),
        ('frame_bridge_context_end', 'frame_bridge_context', 13712),
        ('user_second', 'user_first', 4096),
        ('initial_frame', 'user_context', 32),
        ('user_context_end', 'user_context', 192),
        ('descriptor_state', 'idt', 4200),
        ('descriptor_state_reserved', 'user_context', 1200),
        ('load_reply', 'startup', 0),
        ('stack_request', 'startup', 32),
        ('stack_receipt', 'startup', 72),
        ('startup_end', 'startup', 88),
        ('boot_top', 'boot_stack', 65536),
        ('syscall_top', 'syscall_stack', 262144),
    )
    for left, right, delta in relations:
        require(symbols[left] - symbols[right] == delta,
                'Current observer layout differs: ' + left)
    require(symbols['descriptor_state'] + 16 <= symbols['startup'],
            'Descriptor observation overlaps the late aggregate')
    bindings = proof['bindings']
    calls = bindings['native_call_binding']
    require(len(calls) == 25 and calls['bridge']['target_symbol'] == EXPORT and
            calls['bridge']['target'] == symbols[EXPORT] and
            bindings['native_callback_observe_binding']['next_native_export'] == EXPORT and
            bindings['native_anonymous_binding']['frame_export'] == EXPORT,
            'The actual active bridge is not the current102 caller')
    for name in ('boot_stack', 'syscall_stack'):
        same(proof[name], image['static_proofs'][name], 'Current stack proof differs: ' + name)
    images = image['executable_binding']['images']
    require(len(images) == 2 and all(len(row['native']) == 102 for row in images),
            'Both final images must retain the complete102 object binding')
    return dict(schema=VIEW_SCHEMA, native_object_count=102, retained_object_count=101,
        active_bridge=EXPORT, executable={name: image[name] for name in
            ('linked', 'image', 'executable_binding')},
        physical_binding=physical, layout_relations=[list(row) for row in relations],
        transport_proof=proof, legacy_runtime_report=False)


def _verify_transport(path):
    # The unchanged verifier performs current.verify and all29 bindings/four stacks.
    return transport.verify(path)


def prerequisites(image_path, transport_path):
    binding = oracle_binding()
    image_path = Path(image_path).resolve()
    raw = image_path.read_bytes()
    image = read_json(raw)
    require(image.get('schema') == current.SCHEMA and image.get('status') == 'LINKED',
            'Expected the explicit current linked-image prerequisite')
    image_receipt = receipt(image_path, raw)
    proof, proof_receipt = _verify_transport(Path(transport_path).resolve())
    same(proof['image_report'], image_receipt, 'Transport belongs to another current image')
    require(image_path.read_bytes() == raw, 'Image report changed during complete preflight')
    view = observer_view(image, proof)
    return dict(image=image, proof=proof, image_report=image_receipt,
                transport_report=proof_receipt, view=view, oracle_binding=binding)


def source_records(image, proof):
    rows = transport.sources(image)
    for name, row in proof['source_inputs'].items():
        require(name in rows, 'Transport source is outside its complete source closure')
        same(rows[name], row, 'Transport source identity differs')
    paths = {Path(__file__).resolve(), support.disk.USER_PROGRAM_TEMPLATE,
             ROOT / 'tests/test_disk_init_getcwd_owned_current_runtime.py',
             ROOT / 'tests/test_disk_init_getcwd_owned_current_runtime_support.py'}
    modules, seen = [support, original_cases, qemu_owner, current, transport], set()
    while modules:
        module = modules.pop()
        if id(module) in seen:
            continue
        seen.add(id(module))
        name = getattr(module, '__file__', None)
        if name is None:
            continue
        path = Path(name).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file():
            continue
        paths.add(path)
        modules.extend(value for value in vars(module).values() if isinstance(value, ModuleType))
    for path in sorted(paths):
        require(path.is_relative_to(ROOT) and not path.is_symlink(),
                'Observer source is outside the repository')
        name = str(path.relative_to(ROOT)); row = file_identity(path)
        if name in rows:
            same(rows[name], row, 'Observer/source identity collision')
        rows[name] = row
    return dict(sorted(rows.items()))


def capture_inputs(output, inputs):
    root = output / 'inputs'; root.mkdir()
    rows = source_records(inputs['image'], inputs['proof'])
    for name, row in rows.items():
        path = root / 'source' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(read_receipt(row))
    for name in ('image', 'transport'):
        (root / (name + '-report.json')).write_bytes(read_receipt(inputs[name + '_report']))
    return rows


def check_inputs(report, *, full=False):
    image_raw = read_receipt(report['image_report'])
    proof_raw = read_receipt(report['transport_report'])
    image, proof = read_json(image_raw), read_json(proof_raw)
    same(proof['image_report'], report['image_report'], 'Saved transport/image ancestry differs')
    same(observer_view(image, proof), report['observer_view'], 'Saved current observer view differs')
    same(oracle_binding(), report['oracle_binding'], 'Unchanged original oracle differs')
    records = source_records(image, proof)
    same(records, report['source_inputs'], 'Complete observer source inventory differs')
    root = Path(report['output']) / 'inputs'
    expected = {'image-report.json', 'transport-report.json'} | {'source/' + n for n in records}
    found = set()
    for path in root.rglob('*'):
        require(not path.is_symlink(), 'Observer snapshot contains a symlink')
        if path.is_file():
            found.add(str(path.relative_to(root)))
    require(found == expected, 'Observer snapshot inventory differs')
    for name, row in records.items():
        require((root / 'source' / name).read_bytes() == read_receipt(row),
                'Observer source snapshot changed: ' + name)
    require((root / 'image-report.json').read_bytes() == image_raw and
            (root / 'transport-report.json').read_bytes() == proof_raw,
            'Captured prerequisite report changed')
    if full:
        verified = prerequisites(report['image_report']['path'], report['transport_report']['path'])
        for name in ('image_report', 'transport_report'):
            same(verified[name], report[name], 'Complete prerequisite readback differs')
        same(verified['view'], report['observer_view'], 'Recomputed current observer view differs')
    require(read_receipt(report['image_report']) == image_raw and
            read_receipt(report['transport_report']) == proof_raw,
            'Prerequisite changed during observer input readback')
    return report['observer_view']


def tool_records(wrapper, binary):
    tools = {name: file_identity(original_cases.executable(name)) for name in ('as', 'ld', 'objdump')}
    tools.update(python=file_identity(Path(sys.executable).resolve()),
                 qemu=file_identity(wrapper), qemu_binary=file_identity(binary))
    for name in ('mke2fs', 'debugfs', 'e2fsck'):
        tools[name] = file_identity(original_cases.base_fixture.executable(name))
    require(tools['qemu_binary']['sha256'] == original_cases.QEMU_SHA256,
            'The fixed QEMU binary differs')
    binding = qemu_owner.qemu_binding(wrapper, binary)
    same(binding['wrapper'], tools['qemu'], 'Qualified QEMU wrapper differs')
    same(binding['binary'], tools['qemu_binary'], 'Qualified QEMU binary differs')
    return tools, binding


def check_tools(report):
    require(set(report['tools']) == {'as', 'ld', 'objdump', 'python', 'qemu',
        'qemu_binary', 'mke2fs', 'debugfs', 'e2fsck'}, 'Observer tool inventory differs')
    for row in report['tools'].values():
        read_receipt(row)
    same(qemu_owner.qemu_binding(report['tools']['qemu']['path'],
        report['tools']['qemu_binary']['path']), report['qemu_binding'],
        'Qualified QEMU runtime closure changed')
    output = Path(report['output']); commands = report['commands']
    same(json_value((output / 'commands.json').read_bytes()), commands, 'Tool command journal differs')
    require(len(commands) == 1, 'Expected only the QEMU version preparation command')
    row = commands[0]
    same(row['argv'], [report['tools']['qemu']['path'], '--version'], 'QEMU version argv differs')
    integer(row['exit'], 0, 'QEMU version exit')
    require(row['cwd'] == str(ROOT) and row['environment'] is None and row['input_sha256'] is None,
            'QEMU version command context differs')
    for stream in ('stdout', 'stderr'):
        path = output / ('qemu-version.' + stream)
        require(row[stream] == str(path) and sha(path.read_bytes()) == row[stream + '_sha256'],
                'QEMU version command stream differs')
    require(b'10.0.13' in (output / 'qemu-version.stdout').read_bytes(), 'QEMU version differs')


def launch_binding(output, case, machine, wrapper, image, fixture, readonly, module):
    output = Path(output)
    require(type(readonly) is bool and machine['readonly_media'] is readonly,
            'Read-only media policy differs')
    argv = machine['command']
    require(type(argv) is list and all(type(value) is str for value in argv), 'QEMU argv is invalid')
    qmp = [v for v in argv if re.fullmatch(r'socket,id=qmp,fd=[0-9]+', v)]
    require(len(qmp) == 1 and int(qmp[0].rsplit('=', 1)[1]) >= 3, 'QMP descriptor inventory differs')
    bus = 'pci.0' if case['board'] == 'pc' else 'pcie.0'
    expected = [str(wrapper), '-machine', case['board'], '-accel', 'tcg', '-cpu', 'qemu64',
        '-smp', '1', '-m', str(case['ram_mib']) + 'M', '-nodefaults', '-no-user-config',
        '-display', 'none', '-serial', 'none', '-no-reboot', '-kernel', image['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'],
            **{'node-name': 'ext2-file', 'read-only': readonly, 'auto-read-only': False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file',
            **{'node-name': 'ext2', 'read-only': readonly, 'auto-read-only': False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-chardev', 'file,id=debug,path=' + str(output / 'debug.log'),
        '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
        '-chardev', qmp[0], '-mon', 'chardev=qmp,mode=control', '-d', 'int',
        '-D', str(output / 'hardware.log')]
    if module is not None:
        expected += ['-initrd', str(module)]
    same(argv, expected, 'Actual QEMU argv differs from its exact case/image/disk')
    same(machine['image'], image, 'Actual machine image receipt differs')
    integer(machine['returncode'], 0, 'QEMU exit')
    integer(machine['timeout_seconds'], 180, 'QEMU timeout')
    expected_stop = 'user-owned-pause-loop' if case['kind'] == 'positive' else 'runtime-fail-stop'
    require(machine['stopped_reason'] == expected_stop, 'Machine stopped at another boundary')
    require(machine['live_user_observed_at_cpl3'] is (case['kind'] == 'positive'),
            'Recorded privilege observation differs')
    return dict(complete_actual_argv_bound=True, argv_sha256=sha(json.dumps(argv, separators=(',', ':')).encode()),
                image=image, board=case['board'], readonly_media=readonly, stopped_reason=expected_stop)


def journal_binding(output, case, machine, view):
    """Bind every dump to a unique successful read-only QMP request."""
    output = Path(output)
    journal = output / 'qmp.jsonl'
    records = [read_json(line) for line in journal.read_bytes().splitlines()]
    require(records and records[0]['kind'] == 'greeting', 'Missing QMP greeting')
    times = [row['monotonic_ns'] for row in records]
    require(all(type(n) is int for n in times) and times == sorted(times), 'QMP time ordering differs')
    require(machine['started_monotonic_ns'] <= times[0] <= times[-1] <= machine['finished_monotonic_ns'],
            'QMP journal is outside this machine execution')
    requests, replies = [], {}
    for row in records:
        require(row['kind'] in ('greeting', 'request', 'response'), 'Unknown QMP journal row')
        value = row['value']
        if row['kind'] == 'response' and 'id' in value:
            require(type(value['id']) is int and value['id'] not in replies, 'Duplicate QMP response')
            require(1 <= value['id'] <= len(requests), 'QMP response precedes its request')
            require('return' in value and 'error' not in value, 'QMP request did not succeed')
            replies[value['id']] = value['return']
        if row['kind'] != 'request':
            continue
        require(set(value) in ({'execute', 'id'}, {'execute', 'id', 'arguments'}), 'QMP request fields differ')
        integer(value['id'], len(requests) + 1, 'QMP request sequence')
        execute = value['execute']
        require(execute in ('qmp_capabilities', 'human-monitor-command', 'stop', 'cont', 'query-status', 'quit'),
                'QMP command is outside the original read-only vocabulary')
        if execute == 'human-monitor-command':
            require(set(value['arguments']) == {'command-line'}, 'HMP argument inventory differs')
            text = value['arguments']['command-line']
            require(text in ('info registers', 'info pic') or
                    re.fullmatch(r'xp /[0-9]+gx 0x[0-9a-f]+', text) or
                    re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\n]+"', text),
                    'HMP command is outside the read-only vocabulary')
        else:
            require('arguments' not in value, 'Unexpected QMP arguments')
        requests.append(value)
    require(requests and requests[0]['execute'] == 'qmp_capabilities' and
            requests[-1]['execute'] == 'quit' and set(replies) == set(range(1, len(requests) + 1)),
            'QMP request/response closure differs')
    stops = [row['id'] for row in requests if row['execute'] == 'stop']
    require(stops, 'Missing external QMP stop')
    last_stop = stops[-1]
    require(not any(row['execute'] == 'cont' and row['id'] > last_stop for row in requests),
            'QEMU resumed after its final observation stop')
    require(any(row['execute'] == 'query-status' and row['id'] > last_stop and
                type(replies[row['id']]) is dict and replies[row['id']].get('running') is False
                for row in requests), 'Missing stopped-state readback')
    for name, command in (('cpu_registers_snapshot', 'info registers'), ('pic_registers_snapshot', 'info pic')):
        row = machine[name]
        expected_name = 'cpu-registers.txt' if name.startswith('cpu') else 'pic-registers.txt'
        require(row['path'] == str(output / expected_name), 'CPU/PIC snapshot belongs to another case')
        text = read_receipt(row).decode()
        require(any(r['execute'] == 'human-monitor-command' and
                    r['arguments']['command-line'] == command and r['id'] > last_stop and
                    replies[r['id']] == text for r in requests), 'CPU/PIC text lacks its QMP response')
        if command == 'info registers':
            same(support.cpu_registers(text), machine['cpu'], 'Saved CPU register parse differs')
    symbols = view['physical_binding']['symbols']
    declared = dict(machine['dumps'])
    pages = machine['user_memory_dump_prediction']['physical_pages']
    expected_names = {'low-memory', 'kernel-memory', 'extra-metadata', 'dma-reservation', 'context-reservation',
                      'snapshot-reservation' if case['ram_mib'] * 1048576 >= 0xc01000 else 'snapshot-left-page'}
    if pages is not None:
        require(type(pages) is list and all(type(p) is int and p >= 0 and p % 4096 == 0 for p in pages) and
                len(pages) == len(set(pages)) == 6, 'User-frame dump prediction differs')
        expected_names |= {'allocated-user-' + n for n in support.USER_FRAME_NAMES}
    if case.get('module_bytes'):
        expected_names.add('module-0')
    require(set(declared) == expected_names, 'Final dump inventory differs')
    geometry = {'low-memory': (0, 1048576),
                'kernel-memory': (symbols['__kernel_start'], symbols['__kernel_end'] - symbols['__kernel_start']),
                'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
                'dma-reservation': (0x5df000, 0xb000), 'context-reservation': (0x5ef000, 0x2000)}
    if 'snapshot-reservation' in expected_names:
        geometry['snapshot-reservation'] = (0x7ff000, 0x402000)
    else:
        geometry['snapshot-left-page'] = (0x7ff000, 4096)
    if pages is not None:
        geometry.update({'allocated-user-' + n: (p, 4096)
                         for n, p in zip(support.USER_FRAME_NAMES, pages, strict=True)})
    for name, pair in geometry.items():
        require((declared[name]['address'], declared[name]['bytes']) == pair,
                'Final dump geometry differs: ' + name)
    prediction = machine['user_memory_dump_prediction']
    require(prediction['from_actual_loader_records_and_independent_allocator'] is True and
            prediction['from_native_claim_receipt'] is False, 'User-frame dump prediction is not independent')
    integer(prediction['bytes'], 24576 if pages is not None else 0, 'predicted dump bytes')
    expected_commands = {}
    for name, row in declared.items():
        require(row['file']['path'] == str(output / (name + '.bin')), 'Final dump belongs to another case')
        data = read_receipt(row['file'])
        integer(row['bytes'], len(data), 'dump bytes')
        require(type(row['address']) is int and row['address'] >= 0, 'Dump address differs')
        text = f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
        require(text not in expected_commands, 'Duplicate dump request')
        expected_commands[text] = (row, True)
    prediction_path = output / 'user-memory-prediction' / 'prediction.json'
    if case['kind'] == 'positive':
        prediction = read_json(prediction_path.read_bytes())
        same(prediction['physical_pages'], pages, 'Early user-frame prediction differs')
        for name in ('from_actual_loader_records_and_independent_allocator',):
            require(prediction[name] is True, 'Early allocation prediction is not independent')
        require(prediction['from_native_claim_receipt'] is False and
                prediction['physical_frame_contents_used_for_prediction'] is False,
                'Early allocation prediction used native output')
        roots = prediction['inputs']
        geometry = {'low-memory': (0, 1048576),
                    'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
                    'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
        require(set(roots) == set(geometry), 'Early prediction input inventory differs')
        for name, row in roots.items():
            require((row['address'], row['bytes']) == geometry[name] and
                    row['file']['path'] == str(prediction_path.parent / (name + '.bin')),
                    'Early prediction input geometry differs')
            integer(row['bytes'], len(read_receipt(row['file'])), 'early prediction bytes')
            text = f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
            require(text not in expected_commands, 'Early prediction dump is duplicated')
            expected_commands[text] = (row, False)
    else:
        require(not prediction_path.exists(), 'Refused program unexpectedly has a live-user prediction')
    observed = {}
    for request in requests:
        if request['execute'] != 'human-monitor-command':
            continue
        text = request['arguments']['command-line']
        if not text.startswith('pmemsave '):
            continue
        require(text in expected_commands and text not in observed, 'Unbound or duplicate memory dump')
        row, final = expected_commands[text]
        same(replies[request['id']], row['monitor_response'], 'Dump monitor response differs')
        require(not final or request['id'] > last_stop, 'Final dump precedes the final stop')
        observed[text] = request['id']
    require(set(observed) == set(expected_commands), 'A recorded dump lacks its QMP request')
    return dict(qmp_log=file_identity(journal), requests=len(requests), dump_requests=len(observed),
                complete_dump_request_response_binding=True, guest_memory_or_register_writes=0)


def check_case(output, case, result, report, view, *, replay):
    output = Path(output)
    require(result.get('status') == 'PASS', 'Original case did not pass')
    same(result['case'], case, 'Case inventory/order differs')
    same(result['runtime_image'], view['executable']['image'], 'Case uses another image')
    fixture, program, machine = result['fixture'], result['program'], result['machine']
    same(fixture['program'], program, 'Disk and program receipts differ')
    require(fixture['image'] == str(output / 'disk' / 'ext2.img'),
            'Case disk is outside its assigned output')
    same(read_json((output / 'disk' / 'runtime-fixture.json').read_bytes()), fixture,
         'Saved fixture differs')
    same(read_json((output / 'machine.json').read_bytes()), machine, 'Saved machine record differs')
    require(program['path'] == str(output / 'program' / 'init.elf'), 'Program belongs to another case')
    program_receipt = {name: program[name] for name in ('path', 'bytes', 'sha256')}
    raw_program = read_receipt(program_receipt)
    same(read_json((output / 'program' / 'program.json').read_bytes()), program, 'Saved program differs')
    integer(program['actual_syscall_goal'], 66 if case['variant'] == 'a' else 88, 'user instruction cohort')
    same(program['plan'], support.stimulus(case['variant']), 'Original syscall stimulus differs')
    frozen = report['all_inputs_frozen_monotonic_ns']
    require(program['variant'] == case['variant'] and
            program['bad_magic'] is (case['kind'] == 'bad-elf') and
            program['full_stat_records_observed'] is False, 'Original program mode differs')
    integer(program['elf_kind'], 3 if case['kind'] == 'bad-layout' else 2, 'original ELF kind')
    integer(program['frozen_monotonic_ns'], frozen, 'program input freeze')
    integer(fixture['block_size'], case['block_size'], 'ext2 block size')
    require(fixture['missing_second'] is (case['kind'] == 'missing-second'), 'Original fixture mode differs')
    require(type(frozen) is int and program['created_monotonic_ns'] > frozen and
            machine['started_monotonic_ns'] > program['created_monotonic_ns'] and
            machine['finished_monotonic_ns'] >= machine['stopped_monotonic_ns'] >= machine['started_monotonic_ns'],
            'Program or machine predates its input freeze')
    require(result['created_after_runtime_and_observer_freeze'] is True and
            result['disk_unchanged'] is True and result['external_qmp_quit'] is True and
            result['guest_exit_service_used'] is False, 'Case execution scope differs')
    disk = Path(fixture['image']).read_bytes()
    require(sha(disk) == fixture['image_sha256'] == result['disk_before_sha256'] ==
            result['disk_after_sha256'], 'Backing disk changed')
    integer(result['backing_disk_bytes_compared'], len(disk), 'backing disk comparison')
    module = None
    if case.get('module_bytes'):
        module = output / 'module.bin'
        require(result['module']['path'] == str(module), 'Module belongs to another case')
        integer(len(read_receipt(result['module'])), case['module_bytes'], 'boot module bytes')
    else:
        require(result['module'] is None, 'Unexpected boot module')
    launch = launch_binding(output, case, machine, report['tools']['qemu']['path'],
                            view['executable']['image'], fixture, report['readonly_media'], module)
    journal = journal_binding(output, case, machine, view)
    observations = result['observations']
    same(read_json((output / 'observations.json').read_bytes()), observations,
         'Saved observations differ')
    if replay:
        # The unchanged oracle writes two outputs. Replay in a disposable directory
        # so every original report, dump and observation remains byte-for-byte intact.
        with tempfile.TemporaryDirectory(prefix='hepta-current102-runtime-replay-') as name:
            destination = Path(name)
            (destination / 'debug.log').write_bytes((output / 'debug.log').read_bytes())
            observed = support.observe(destination, view, fixture, machine, case['kind'], module)
            same(observed, observations, 'Unchanged full runtime oracle replay differs')
            require((destination / 'expected-calls.json').read_bytes() ==
                    (output / 'expected-calls.json').read_bytes(), 'Expected syscall records differ')
    expected = program['actual_syscall_goal'] if case['kind'] == 'positive' else 0
    integer(observations['actual_syscalls'], expected, 'case syscall count')
    integer(observations['completed_returns'], expected, 'case return count')
    require(observations['native_fixed_layout_refused'] is (case['kind'] == 'bad-layout'),
            'Fixed-layout refusal count differs')
    if module is not None:
        modules = observations['memory_admission']['modules']
        require(len(modules) == 1 and machine['dumps']['module-0']['address'] == modules[0]['start'] and
                machine['dumps']['module-0']['bytes'] == modules[0]['bytes'],
                'Module dump is not bound to the independently decoded loader record')
    require(raw_program == read_receipt(program_receipt), 'User program changed during readback')
    return dict(launch=launch, journal=journal, original_oracle_replayed=replay)


def totals(results):
    require(len(results) == 12, 'The complete original twelve-case cohort is required')
    expected = case_matrix()
    for wanted, result in zip(expected, results, strict=True):
        same(result['case'], wanted, 'Fixed case matrix differs')
        require(result['status'] == 'PASS', 'A fixed case failed')
        count = (66 if wanted['variant'] == 'a' else 88) if wanted['kind'] == 'positive' else 0
        integer(result['observations']['actual_syscalls'], count, 'fixed case syscall count')
        integer(result['observations']['completed_returns'], count, 'fixed case return count')
        require(result['observations']['native_fixed_layout_refused'] is (wanted['kind'] == 'bad-layout'),
                'Fixed case refusal flag differs')
    value = dict(boots=12, successful_programs=4, native_layout_refusals=2,
        actual_syscalls=sum(row['observations']['actual_syscalls'] for row in results),
        completed_returns=sum(row['observations']['completed_returns'] for row in results),
        guest_executions=12, owned_getcwd_syscalls=0)
    integer(value['actual_syscalls'], 308, 'complete ordinary syscall count')
    integer(value['completed_returns'], 308, 'complete ordinary return count')
    integer(sum(row['observations']['native_fixed_layout_refused'] for row in results), 2,
            'complete fixed-layout refusals')
    return value


def artifacts(output):
    output = Path(output); rows = {}
    for path in sorted(output.rglob('*')):
        require(not path.is_symlink(), 'Guest artifact contains a symlink')
        if not path.is_file() or path.relative_to(output).as_posix() in ('report.json', 'artifact-manifest.json'):
            continue
        data = path.read_bytes()
        rows[str(path.relative_to(output))] = dict(bytes=len(data), sha256=sha(data))
    return rows


def check_manifest(report):
    path = Path(report['output']) / 'artifact-manifest.json'
    require(report['artifact_manifest']['path'] == str(path), 'Artifact manifest path differs')
    saved = read_json(read_receipt(report['artifact_manifest']))
    same(saved, artifacts(Path(report['output'])), 'Complete guest artifact inventory or bytes differ')


def run(args):
    require(type(args.readonly_media) is bool, 'Read-only media option differs')
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), validator=file_identity(__file__),
        fixed_disk_init_guest_qualified=False, readonly_media=args.readonly_media,
        full_linux_acceptance='HOLD', native_object_count=102, original_101_retained=True,
        one_runtime_image_for_all_cases=True, complete_current_and_transport_verified=False,
        all_sources_tools_images_and_disks_reread=False, results=[], case_bindings=[],
        **dict.fromkeys(FALSE_CLAIMS, False))
    def save():
        write_json(output / 'report.json', report)
    try:
        inputs = prerequisites(args.image_report, args.transport_report)
        report.update(image_report=inputs['image_report'], transport_report=inputs['transport_report'],
            observer_view=inputs['view'], oracle_binding=inputs['oracle_binding'],
            complete_current_and_transport_verified=True)
        report['source_inputs'] = capture_inputs(output, inputs)
        report['tools'], report['qemu_binding'] = tool_records(args.qemu, args.qemu_binary)
        commands = []
        version = original_cases.command(output, 'qemu-version', [args.qemu, '--version'], commands)
        require(b'10.0.13' in version, 'Qualified QEMU version differs')
        report.update(commands=commands, all_inputs_frozen_monotonic_ns=time.monotonic_ns())
        save()
        for case in case_matrix():
            result = original_cases.run_case(output / case['name'], case, args,
                inputs['view'], report['all_inputs_frozen_monotonic_ns'])
            report['results'].append(result)
            report['case_bindings'].append(check_case(output / case['name'], case, result,
                report, inputs['view'], replay=False))
            save()
        report.update(totals(report['results']))
        check_inputs(report, full=True)
        check_tools(report)
        require(len({row['runtime_image']['sha256'] for row in report['results']}) == 1,
                'Cases did not use a single current image')
        write_json(output / 'artifact-manifest.json', artifacts(output))
        report['artifact_manifest'] = file_identity(output / 'artifact-manifest.json')
        check_manifest(report)
        report.update(status='PASS', fixed_disk_init_guest_qualified=True,
                      all_sources_tools_images_and_disks_reread=True)
    except BaseException as error:
        report.update(status='FAIL', fixed_disk_init_guest_qualified=False, error=repr(error))
        raise
    finally:
        save()
    return report


def verify_saved(path):
    path = Path(path).resolve(); raw = path.read_bytes(); report = read_json(raw)
    require(report.get('schema') == SCHEMA and report.get('status') == 'PASS',
            'Expected a completed current102 ordinary-runtime qualification')
    require(path == Path(report['output']) / 'report.json' and str(Path(report['output']).resolve()) == report['output'],
            'Saved qualification output differs')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported saved qualification claim: ' + name)
    for name in ('fixed_disk_init_guest_qualified', 'original_101_retained',
                 'one_runtime_image_for_all_cases', 'complete_current_and_transport_verified',
                 'all_sources_tools_images_and_disks_reread'):
        require(report.get(name) is True, 'Missing saved qualification condition: ' + name)
    require(type(report.get('readonly_media')) is bool and report.get('full_linux_acceptance') == 'HOLD',
            'Saved qualification scope differs')
    integer(report.get('native_object_count'), 102, 'current image object count')
    same(report['validator'], file_identity(__file__), 'Qualification verifier changed')
    view = check_inputs(report, full=True)
    check_tools(report); check_manifest(report)
    expected = case_matrix()
    require(len(report['results']) == len(report['case_bindings']) == len(expected),
            'Saved fixed-case inventory differs')
    for case, result, saved_binding in zip(expected, report['results'], report['case_bindings'], strict=True):
        directory = Path(report['output']) / case['name']
        same(read_json((directory / 'report.json').read_bytes()), result, 'Saved case report differs')
        bound = check_case(directory, case, result, report, view, replay=True)
        wanted = dict(bound, original_oracle_replayed=False)
        same(wanted, saved_binding, 'Saved launch/journal binding differs')
    for name, value in totals(report['results']).items():
        integer(report.get(name), value, name)
    check_inputs(report); check_tools(report); check_manifest(report)
    require(path.read_bytes() == raw, 'Qualification report changed during saved replay')
    return dict(schema=SCHEMA + '.replay', status='PASS', report=receipt(path, raw),
        saved_guest_executions=12, new_guest_executions=0, new_compiler_invocations=0,
        unchanged_full_oracle_replays=12, fixed_disk_init_guest_qualified=True,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image-report', 'transport-report', 'qemu', 'qemu-binary', 'output', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--readonly-media', action='store_true')
    args = parser.parse_args(argv)
    if args.verify_only is not None:
        require(not args.readonly_media and all(getattr(args, n) is None for n in
            ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')),
            'Saved replay accepts no execution arguments')
        result = verify_saved(args.verify_only)
    else:
        require(all(getattr(args, n) is not None for n in
            ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')),
            'Execution requires current image/transport reports, fixed QEMU and a fresh output')
        for name in ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output'):
            setattr(args, name, getattr(args, name).resolve())
        report = run(args)
        result = dict(status=report['status'], report=file_identity(Path(report['output']) / 'report.json'),
            fixed_disk_init_guest_qualified=report['fixed_disk_init_guest_qualified'],
            boots=report['boots'], actual_syscalls=report['actual_syscalls'],
            default_runtime_integrated=False, full_linux_acceptance='HOLD')
    print(json.dumps(result, sort_keys=True))
    return result
