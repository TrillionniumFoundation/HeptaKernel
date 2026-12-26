#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the unchanged ioctl/cloexec host caller to the complete runtime102.

Saved observation checks cover the complete case catalog, artifacts and root
blobs. They do not replace the original live guarded-root oracle or execute a
library, compiler, guest, Linux reference or HIA subject.
"""
from __future__ import annotations
import ast
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import types

import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_vector_support as vector

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'test-disk-init-ioctl-cloexec-caller'
OBSERVER = 'tests/test_disk_init_ioctl_cloexec_frame.py'
SCHEMA = 'heptakernel.disk-init-fault-controls-cloexec-selection.v1'
ARGUMENTS = {'native-report': 'usercopy_frame_report',
             'owner-report': 'usercopy_providers.cloexec_report',
             'fionread-report': 'usercopy_providers.fionread_report'}
COUNTERS = ('native_caller_calls', 'real_owner_calls', 'controlled_import_calls',
            'successful_cloexec_calls', 'retained_fionread_calls', 'ebadf_returns',
            'enotty_returns', 'internal_eio_returns', 'full_root_bytes_compared',
            'root_blob_logical_bytes', 'root_blob_compressed_bytes')
SUMMARY_KEYS = ('status', 'native_caller_calls', 'real_owner_calls', 'controlled_import_calls',
                'successful_cloexec_calls', 'ebadf_returns', 'enotty_returns', 'internal_eio_returns')
ROW_KEYS = {'case', 'step', 'command', 'status', 'structural_status', 'result', 'owner_result',
            'actual_return_u64', 'calls', 'entered', 'real_owner', 'cloexec',
            'descriptor_flags_before', 'descriptor_flags_after', 'full_root_bytes_compared',
            'before_sha256', 'after_sha256'}
ROOT_BYTES = (160, 4096, 122880)
MASK = (1 << 64) - 1
identity, read, require = roles.identity, roles.read_receipt, roles.require
sha = lambda data: hashlib.sha256(data).hexdigest()


def workflow_inventory(workflow=native.WORKFLOW, makefile=native.MAKEFILE):
    matches = re.findall(r'requested_runtime_targets=(\[[^\n]+\])', Path(workflow).read_text())
    require(len(matches) == 1, 'Cloexec workflow inventory missing or ambiguous')
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(item) is str for item in targets) and
            len(targets) == len(set(targets)) and TARGET in targets, 'Cloexec target inventory differs')
    text = Path(makefile).read_text().replace('\\\n', ' ')
    blocks = re.findall(r'^' + re.escape(TARGET) + r':[^\n]*\n((?:\t[^\n]*\n)+)', text, re.M)
    require(len(blocks) == 1, 'Cloexec original recipe missing or repeated')
    recipe = blocks[0]
    arguments = re.findall(r'--([a-z-]+-report)\s+\$\(call disk_init_component_report,([a-z_.]+)\)', recipe)
    require(len(arguments) == 3 and dict(arguments) == ARGUMENTS and
            re.search(r'\$\(disk_init_runtime_consumer\)\s+' + re.escape(OBSERVER) + r'(?:\s|$)', recipe) and
            len(re.findall(r'\$\(disk_init_runtime_consumer\)', recipe)) == 1 and
            '--runtime-report' not in recipe and
            recipe.count('--linux-reference-report "$(DISK_INIT_CLOEXEC_REFERENCE_REPORT)"') == 1,
            'Cloexec original recipe or independent Linux role changed')
    return dict(workflow=identity(workflow), makefile=identity(makefile), targets=targets,
                target_count=len(targets), selected_target=TARGET, component_arguments=ARGUMENTS,
                independent_input_arguments=['linux-reference-report'])


def module_sources(module, root):
    """Static reachable module closure; do not reconstruct a past sys.modules."""
    root = Path(root).resolve()
    pending, seen, paths = [module], set(), set()
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        filename = getattr(item, '__file__', None)
        if not filename:
            continue
        path = Path(filename).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            continue
        paths.add(path)
        for value in vars(item).values():
            if isinstance(value, types.ModuleType):
                pending.append(value)
            elif isinstance(value, (types.FunctionType, type)):
                owner = sys.modules.get(getattr(value, '__module__', ''))
                if isinstance(owner, types.ModuleType):
                    pending.append(owner)
    return paths


def required_sources(observer):
    return (module_sources(observer, observer.ROOT) | set(observer.native.source_paths()) |
            set(observer.providers.source_paths()) | {observer.linux_reference.SOURCE})


def bind_single_objects(parts, whole):
    require(set(parts) == set(ARGUMENTS.values()), 'Cloexec component report inventory differs')
    result = {}
    for role, part in parts.items():
        require(type(part.get('native')) is dict, 'Cloexec component lacks its single native object')
        # All three original reports have the same part['native'] object shape.
        # Keep the original report role, while using the existing single-object
        # selector. The native15 registry intentionally has no cloexec entry.
        bound = native.bind_component(part, 'usercopy_frame_report', whole)
        require(len(bound) == 1, 'Cloexec single-native component expanded to another graph')
        result[role] = dict(original_report_role=role, selector_shape='single-native', objects=bound)
    require(len({row['objects'][0]['image_object']['path'] for row in result.values()}) == 3,
            'Cloexec components map to repeated candidate objects')
    return result


def select(runtime_path, reference_path):
    candidate, matrix, built, previous = native.select(runtime_path)
    original = Path(previous['original_root'])
    source = original / OBSERVER
    require(source.read_bytes() == (ROOT / OBSERVER).read_bytes(), 'Original cloexec observer changed')
    observer = roles.load_module('_fault_controls_cloexec_original', source)
    wrapper = roles.load_module('_fault_controls_cloexec_original_wrapper', original / native.ORIGINAL_WRAPPER)
    require(observer.ROOT == original and wrapper.ROOT == original,
            'Cloexec original modules use another source root')
    for module in (observer.prior, observer.native, observer.providers, observer.readable,
                   observer.contract, observer.linux_reference):
        path = Path(module.__file__).resolve()
        require(path.is_relative_to(original) and path.read_bytes() == (ROOT / path.relative_to(original)).read_bytes(),
                'Cloexec dependency source role differs')
    base = roles.strict_json(read(built['baseline']['report']))
    components = {role: native.component_receipt(base, role) for role in ARGUMENTS.values()}
    parts = {role: roles.strict_json(read(receipt)) for role, receipt in components.items()}
    observer.native.verify(parts[ARGUMENTS['native-report']])
    observer.providers._verify_cloexec(parts[ARGUMENTS['owner-report']])
    observer.providers._verify_fionread(parts[ARGUMENTS['fionread-report']])
    objects = bind_single_objects(parts, built['executable']['executable_binding']['images'][0]['native'])
    reference, reference_binding = vector.read_reference(reference_path, observer)
    require(reference['cases'] == 222 and reference_binding['readback']['raw_ioctl_observations'] == 738 and
            all(reference['campaigns'][board]['calls'] == 246 for board in ('host', 'pc', 'q35')),
            'Complete original Linux reference case or call inventory differs')
    paths = required_sources(observer) | module_sources(wrapper, original)
    bound = {}
    for path in sorted(paths):
        require(path.is_relative_to(original) and path.read_bytes() == (ROOT / path.relative_to(original)).read_bytes(),
                'Original cloexec dependency differs from reviewed bytes')
        bound[str(path.relative_to(original))] = identity(path)
    wrapper_sources = {str(path.relative_to(original)): identity(path) for path in (
        Path(wrapper.__file__).resolve(), wrapper.MAKEFILE, source, Path(wrapper.retained.__file__).resolve(),
        Path(wrapper.candidate.__file__).resolve(), Path(wrapper.selection.__file__).resolve())}
    selected = dict(schema=SCHEMA, native_selection=previous, original_root=str(original),
        runtime_report=previous['runtime_selection']['runtime_report'], runtime_image=built['executable']['image'],
        components=components, whole_object_bindings=objects, source_roles=bound,
        wrapper_source_inputs=wrapper_sources, linux_reference=reference_binding,
        workflow=workflow_inventory(), selection_adapter=identity(__file__), candidate_native_objects=102,
        original_component_mains_required=True, validator_functions_replaced=False,
        original_caller_has_saved_semantic_verifier=False, new_linux_executions=0,
        guest_execution_credit_transferred=False, whole_runtime_qualified=False)
    return candidate, matrix, built, observer, reference, selected


def source_inputs(candidate, matrix, built, runner, selection):
    result = native.source_inputs(candidate, matrix, built, runner, selection['native_selection'])
    for row in (*selection['source_roles'].values(), *selection['wrapper_source_inputs'].values()):
        result[row['path']] = row
    for path in (Path(__file__), Path(vector.__file__), Path(vector.owned.__file__)):
        result[str(path.resolve())] = identity(path)
    return dict(sorted(result.items()))


def command(selection, python, output):
    original = Path(selection['original_root'])
    argv = [python, '-I', '-S', '-B', str(original / native.ORIGINAL_WRAPPER),
        '--profile', 'frozen-open', '--profile-report',
        selection['native_selection']['runtime_selection']['baseline_report']['path'],
        '--', str(original / OBSERVER)]
    for option, role in ARGUMENTS.items():
        argv += ['--' + option, selection['components'][role]['path']]
    return argv + ['--linux-reference-report', selection['linux_reference']['report']['path'],
                   '--output', str(output)]


def catalog(observer, reference):
    ordinary = list(observer.cases())
    retained = list(observer.reference_cases(reference))
    controls = list(observer.controlled_cases())
    groups = (ordinary, retained, controls)
    require([(len(rows), sum(len(row['commands']) for row in rows)) for rows in groups] ==
            [(334, 546), (162, 162), (26, 26)], 'Original cloexec closed case catalog changed')
    result = ordinary + retained + controls
    require(len({row['label'] for row in result}) == 522 and
            sum(len(row['commands']) for row in ordinary if 'status' in row) == 40,
            'Original cloexec labels or refusal catalog changed')
    return result


def reference_scope(observer, reference):
    selected = list(observer.reference_cases(reference))
    return dict(matched_fixtures=len(selected), matched_calls=sum(len(row['commands']) for row in selected),
        omitted_fixtures=reference['cases']-len(selected),
        omitted_reason='O_NONBLOCK fixture setup exceeds the resident graph status-flag contract',
        numeric_fd_values_rebased_to_resident_slots=True, guest_address_rights_not_executed_on_host=True,
        compared='actual full64 return and target/alias descriptor flags from all three accepted Linux observations')


def root_blobs(report, directory):
    result = {}
    for digest, row in report['complete_root_blobs'].items():
        require(re.fullmatch('[0-9a-f]{64}', digest) is not None and
                set(row) == {'logical_bytes', 'sha256', 'compressed'} and row['sha256'] == digest and
                type(row['logical_bytes']) is int and row['logical_bytes'] in ROOT_BYTES and
                row['compressed']['path'] == str(directory / 'roots' / (digest + '.bin.gz')),
                'Cloexec complete root blob role differs')
        raw = gzip.decompress(read(row['compressed']))
        require(len(raw) == row['logical_bytes'] and sha(raw) == digest,
                'Cloexec complete decompressed root differs')
        result[digest] = raw
    require(result, 'Cloexec root inventory is empty')
    return result


def trace_readback(observer, reference, report, directory):
    directory = Path(directory).resolve()
    expected = [(case, step, command) for case in catalog(observer, reference)
                for step, command in enumerate(case['commands'])]
    require(report['trace']['path'] == str(directory / 'calls.jsonl.gz'), 'Cloexec trace path role differs')
    rows = [roles.strict_json(line) for line in gzip.decompress(read(report['trace'])).splitlines()]
    require(len(rows) == len(expected) == 734, 'Cloexec complete call catalog differs')
    blobs = root_blobs(report, directory)
    referenced, previous = set(), None
    for row, (case, step, command_value) in zip(rows, expected, strict=True):
        require(set(row) == ROW_KEYS and json.dumps(row['case'], sort_keys=True) == json.dumps(case, sort_keys=True) and
                type(row['step']) is int and row['step'] == step and type(row['command']) is int and
                row['command'] == command_value and row['status'] == 'PASS',
                'Cloexec ordered case, full-width command or step differs')
        entered, controlled = 'status' not in case, 'controlled_status' in case
        cloexec = command_value & 0xffffffff in (observer.SET, observer.CLEAR)
        require(row['entered'] is entered and row['real_owner'] is (entered and not controlled) and
                row['cloexec'] is cloexec and type(row['structural_status']) is int and
                row['structural_status'] == case.get('status', 0) and
                row['calls'] == ([19] if entered and controlled and cloexec else []) and
                all(type(value) is int for value in row['calls']) and
                type(row['full_root_bytes_compared']) is int and row['full_root_bytes_compared'] == sum(ROOT_BYTES),
                'Cloexec row execution scope or extent differs')
        require(type(row['actual_return_u64']) is int and 0 <= row['actual_return_u64'] <= MASK and
                (entered and type(row['result']) is int and type(row['owner_result']) is int or
                 not entered and row['result'] is None and row['owner_result'] is None),
                'Cloexec scalar result type differs')
        roots = []
        for key in ('before_sha256', 'after_sha256'):
            require(type(row[key]) is list and len(row[key]) == 3 and
                    all(type(digest) is str and digest in blobs for digest in row[key]), 'Cloexec root reference differs')
            current = [blobs[digest] for digest in row[key]]
            require(tuple(map(len, current)) == ROOT_BYTES, 'Cloexec root roles or extents changed')
            referenced.update(row[key])
            roots.append(current)
        before, after = roots
        require(struct.unpack_from('<Q', after[0], 112)[0] == row['actual_return_u64'] and
                (not entered or row['actual_return_u64'] == row['result'] & MASK),
                'Cloexec return record differs from its complete raw frame')
        for key, values in zip(('descriptor_flags_before', 'descriptor_flags_after'), (before, after), strict=True):
            flags = [struct.unpack_from('<Q', values[2], observer.prior.STATE+264+16*i)[0] for i in range(8)]
            require(type(row[key]) is list and all(type(value) is int for value in row[key]) and row[key] == flags,
                    'Cloexec descriptor record differs from its complete context')
        if step:
            require(previous is not None and before[1:] == previous[1:], 'Cloexec sequential root continuity differs')
        previous = after
    require(referenced == set(blobs), 'Cloexec root inventory has unreferenced or missing blobs')
    actual = [row for row in rows if row['real_owner']]
    counts = dict(native_caller_calls=len(rows), real_owner_calls=len(actual),
        controlled_import_calls=sum('controlled_status' in row['case'] for row in rows),
        successful_cloexec_calls=sum(row['cloexec'] and row['result'] == 0 for row in actual),
        retained_fionread_calls=sum(row['command'] & 0xffffffff == observer.AVAILABLE for row in actual),
        ebadf_returns=sum(row['result'] == -9 for row in actual),
        enotty_returns=sum(row['result'] == -25 for row in actual),
        internal_eio_returns=sum(row['result'] == -5 for row in actual),
        full_root_bytes_compared=sum(row['full_root_bytes_compared'] for row in rows),
        root_blob_logical_bytes=sum(row['logical_bytes'] for row in report['complete_root_blobs'].values()),
        root_blob_compressed_bytes=sum(row['compressed']['bytes'] for row in report['complete_root_blobs'].values()))
    require(all(type(report[key]) is int and report[key] == counts[key] for key in COUNTERS) and
            (counts['native_caller_calls'], counts['real_owner_calls'], counts['controlled_import_calls']) == (734, 668, 26),
            'Cloexec summed original counters differ')
    return dict(ordered_cases=522, ordered_calls=734, ordinary_cases=334, reference_cases=162,
        controlled_cases=26, shape_frame_stopped_refusal_calls=40, original_counters=counts,
        complete_root_blobs=len(blobs), complete_decompressed_root_bytes=sum(map(len, blobs.values())),
        original_live_guard_comparison_claim_preserved=True, saved_guard_bytes=0,
        full_case_catalog_and_artifacts_read_back=True, full_semantic_replay_added_by_adapter=False,
        new_native_calls=0, new_linux_executions=0, new_guest_executions=0)


def doubles_source(observer, controlled):
    source = observer.prior.DOUBLES
    if not controlled:
        for name in ('vfs_fionread_syscalls', 'vfs_dupfd_syscalls'):
            source, count = re.subn(r'uint32_t ' + name + r'\([^}]+}\n', '', source)
            require(count == 1, 'Original real-owner double removal differs')
    return source.encode()


def linked_readback(observer, parts, report, directory):
    directory = Path(directory).resolve()
    require(set(report['tools']) == {'cc', 'ld', 'python'}, 'Cloexec original tool inventory differs')
    for receipt in report['tools'].values():
        read(receipt)
    caller = Path(parts[ARGUMENTS['native-report']]['native']['path'])
    owners = [Path(parts[ARGUMENTS[option]]['native']['path']) for option in ('owner-report', 'fionread-report')]
    require(len(report['commands']) == 4 and len(report['linked_bindings']) == 2,
            'Cloexec original cc/ld or linked-library inventory differs')
    bindings = []
    for index, controlled in enumerate((False, True)):
        name = 'controlled' if controlled else 'original-owners'
        source, obj, library = [directory / (name + suffix) for suffix in ('.c', '.o', '.so')]
        require(source.read_bytes() == doubles_source(observer, controlled), 'Cloexec C import-double source changed')
        objects = [str(caller)] + ([] if controlled else list(map(str, owners))) + [str(obj)]
        commands = [[report['tools']['cc']['path'], '-O2', '-fPIC', '-fno-stack-protector', '-c', str(source), '-o', str(obj)],
                    [report['tools']['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(library), *objects]]
        for offset, command_value in enumerate(commands):
            number = index * 2 + offset
            row = report['commands'][number]
            require(set(row) == {'argv', 'returncode', 'stdout', 'stderr'} and row['argv'] == command_value and
                    type(row['returncode']) is int and row['returncode'] == 0, 'Cloexec original compiler/link command changed')
            for stream in ('stdout', 'stderr'):
                require(row[stream]['path'] == str(directory / f'command-{number}.{stream}'), 'Cloexec command log role changed')
                read(row[stream])
        bound = dict(library=identity(library), caller_binding=observer.contract.linked_binding(caller.read_bytes(), library,
            imports=observer.native.IMPORTS, exports=observer.native.EXPORTS),
            owner_bindings=[] if controlled else observer.providers.linked_object_bindings([path.read_bytes() for path in owners], library))
        require(report['linked_bindings'][index] == bound, 'Cloexec complete linked object text or metadata differs')
        bindings.append(bound)
    return dict(libraries=bindings, exact_c_import_double_sources=2, original_cc_commands=2,
                original_ld_commands=2, new_library_loads=0, new_compiler_executions=0)


def original_sources(observer, report, receipt, selection, directory, frozen_inputs):
    original = Path(selection['original_root'])
    required = {str(path.relative_to(original)) for path in required_sources(observer)}
    require(required <= set(report['source_inputs']) and
            receipt['source_inputs'] == selection['wrapper_source_inputs'], 'Cloexec original source inventory incomplete')
    for name, row in report['source_inputs'].items():
        path = (original / name).resolve()
        require(path.is_relative_to(original) and str(path.relative_to(original)) == name and
                row['path'] == str(path), 'Cloexec original source escaped its role')
        require(frozen_inputs.get(row['path']) == row, 'Cloexec original source was not frozen before execution')
        raw = read(row)
        require(raw == (ROOT / name).read_bytes() and (directory / 'inputs' / name).read_bytes() == raw,
                'Cloexec reviewed source or mandatory full snapshot differs')
    for row in receipt['source_inputs'].values():
        read(row)
    return dict(required_static_source_files=len(required), original_recorded_source_files=len(report['source_inputs']),
        all_original_recorded_sources_and_snapshots_reread=True, ambient_source_inventory_reconstructed=False)


def original_readback(observer, reference, selection, directory, frozen_inputs):
    directory = Path(directory).resolve()
    report_path = directory / 'report.json'
    selection_path = directory.with_name(directory.name + '-selection.json')
    report_file, selection_file = identity(report_path), identity(selection_path)
    report = roles.strict_json(read(report_file))
    receipt = roles.strict_json(read(selection_file))
    baseline = selection['native_selection']['runtime_selection']['baseline_report']
    require(report['schema'] == 'heptakernel.disk-init-ioctl-cloexec-caller.v1' and report['status'] == 'PASS' and
            report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD' and
            all(type(report[key]) is int and report[key] == 0 for key in ('actual_privileged_calls', 'guest_executions')),
            'Original cloexec host-only scope changed')
    require(all(report[key] is True for key in ('real_cloexec_calls_have_no_instrumented_imports',
        'complete_loaded_text_unchanged', 'selected_descriptor_only_changes', 'complete_root_and_guard_comparison',
        'every_source_tool_report_and_root_blob_reread')) and 'complete_retained_scalar_object_identical' not in report,
        'Original cloexec live comparison claims or optional operands changed')
    require(receipt['schema'] == 'heptakernel.disk-init-runtime-profile-consumer.v1' and
            receipt['status'] == receipt['consumer_status'] == 'PASS' and receipt['profile'] == 'frozen-open' and
            receipt['consumer'] == identity(Path(selection['original_root']) / OBSERVER) and
            receipt['profile_report'] == receipt['runtime_report'] == baseline and receipt['native_linked_object_count'] == 101 and
            receipt['image'] == roles.strict_json(read(baseline))['executable']['image'] and
            receipt['consumer_report'] == report_file and receipt['output'] == str(directory) and
            receipt['selection'] is None and receipt['selected_open'] is None and
            all(receipt[key] is True for key in ('original_consumer_main_executed', 'full_runtime_preflight_and_readback',
                'selection_restored', 'consumer_sources_and_argument_receipts_reread')) and
            all(receipt[key] is False for key in ('runtime_qualified', 'guest_credit_transferred', 'validator_functions_replaced',
                'historical_receipts_rewritten', 'consumer_artifact_manifest_modified', 'consumer_runtime_qualified')) and
            receipt['full_linux_acceptance'] == 'HOLD', 'Original cloexec wrapper receipt or scope changed')
    expected = {option: dict(selection['components'][role], role=role) for option, role in ARGUMENTS.items()}
    require(receipt['argument_binding'] == dict(runtime_components=expected,
                independent_input_reports={'linux-reference-report': selection['linux_reference']['report']}) and
            all(report[option.replace('-', '_')] == selection['components'][role] for option, role in ARGUMENTS.items()) and
            report['linux_reference_report'] == selection['linux_reference']['report'] and
            report['linux_reference_readback'] == selection['linux_reference']['readback'] and
            report['reference_scope'] == reference_scope(observer, reference), 'Cloexec component or independent reference role differs')
    argv = command(selection, '/unused/python', directory)
    require(receipt['argv'] == argv[argv.index('--')+1:], 'Original cloexec argv changed')
    sources = original_sources(observer, report, receipt, selection, directory, frozen_inputs)
    trace = trace_readback(observer, reference, report, directory)
    parts = {role: roles.strict_json(read(row)) for role, row in selection['components'].items()}
    linked = linked_readback(observer, parts, report, directory)
    files = native.census(directory)
    expected_files = {'report.json', 'calls.jsonl.gz',
        *(name + suffix for name in ('original-owners', 'controlled') for suffix in ('.c', '.o', '.so')),
        *(f'command-{number}.{stream}' for number in range(4) for stream in ('stdout', 'stderr')),
        *('inputs/' + name for name in report['source_inputs']),
        *('roots/' + digest + '.bin.gz' for digest in report['complete_root_blobs'])}
    require(set(files) == expected_files, 'Cloexec complete original artifact census differs')
    read(report_file)
    read(selection_file)
    return dict(target=TARGET, original_report=report_file, original_selection=selection_file,
        original_counts={key: report[key] for key in COUNTERS}, source_readback=sources, trace_readback=trace,
        linked_readback=linked, complete_artifacts=files, original_stdout_summary={key: report[key] for key in SUMMARY_KEYS},
        wrapper_stdout_summary={key: receipt[key] for key in ('schema', 'status', 'profile', 'consumer_status',
            'runtime_qualified', 'guest_credit_transferred')}, original_python=report['tools']['python'],
        original_consumer_has_verify_saved=False, full_semantic_replay_added_by_adapter=False,
        new_native_calls=0, new_linux_executions=0, new_guest_executions=0, new_compiler_executions=0)


def terminal_logs(launch, observation):
    require(not read(launch['stderr']), 'Cloexec original terminal emitted diagnostics')
    rows = [roles.strict_json(line) for line in read(launch['stdout']).splitlines()]
    require(rows == [observation['original_stdout_summary'], observation['wrapper_stdout_summary']],
            'Cloexec terminal output differs from original caller and wrapper reports')

