#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original owned-stat metadata mains and complete saved trace on runtime102.

Normalization remains host-authored. The reference pathname object is host
only; only the complete admitted provider graph is bound to the candidate.
Saved verification loads no subject library and executes no native call.
"""
from __future__ import annotations
import ast
from collections import Counter
import gzip
import hashlib
from itertools import zip_longest
import json
from pathlib import Path
import re
import struct
import sys
import types

import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'test-disk-init-owned-stat-metadata'
OBSERVER = 'tests/test_disk_init_owned_stat_metadata.py'
BUILDER = 'tests/vfs_path_stat_support.py'
ROLE = 'usercopy_providers_report'
SCHEMA = 'heptakernel.disk-init-fault-controls-stat-metadata-selection.v1'
TRACE_KEYS = {'family', 'group', 'label', 'original_packet', 'normalized_packet',
    'original_reference_packet', 'user_before', 'state_before', 'result', 'stage_after',
    'state_after', 'native_original_path_compared', 'original_native_status',
    'declared_semantic_upgrade', 'all_requests_and_state_preserved'}
COUNTERS = ('packet_calls', 'normalized_metadata_calls', 'original_path_native_calls',
            'total_native_calls', 'complete_root_bytes_compared', 'guard_bytes_checked')
SUMMARY_KEYS = ('status', 'total_native_calls', 'original_path_native_calls', 'complete_root_bytes_compared')
identity, read, require = roles.identity, roles.read_receipt, roles.require


def workflow_inventory(workflow=native.WORKFLOW, makefile=native.MAKEFILE):
    matches = re.findall(r'requested_runtime_targets=(\[[^\n]+\])', Path(workflow).read_text())
    require(len(matches) == 1, 'Metadata workflow inventory missing or repeated')
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(x) is str for x in targets) and
            len(targets) == len(set(targets)) and TARGET in targets, 'Metadata target inventory differs')
    text = Path(makefile).read_text().replace('\\\n', ' ')
    blocks = re.findall(r'^' + re.escape(TARGET) + r':([^\n]*)\n((?:\t[^\n]*\n)+)', text, re.M)
    require(len(blocks) == 1, 'Metadata original recipe missing or repeated')
    dependency, recipe = blocks[0]
    require(dependency.strip() == 'disk-init-runtime', 'Metadata original target prerequisite changed')
    legacy = len(re.findall(r'\$\(disk_init_runtime_consumer\)\s+' + re.escape(BUILDER) + r'(?:\s|$)', recipe))
    direct = len(re.findall(r'\$\(PYTHON\)\s+-B\s+' + re.escape(BUILDER) + r'(?:\s|$)', recipe))
    require((legacy, direct) in ((1, 0), (0, 1)) and
            len(re.findall(r'\$\(disk_init_runtime_consumer\)', recipe)) == 1 + legacy and
            len(re.findall(r'\$\(disk_init_runtime_consumer\)\s+' + re.escape(OBSERVER) + r'(?:\s|$)', recipe)) == 1 and
            re.findall(r'--([a-z-]+-report)\s+\$\(call disk_init_component_report,([a-z_.]+)\)', recipe) ==
                [('provider-report', ROLE)] and
            recipe.count('--core-compiler "$(HEPTA_COMPILER)"') == 1 and
            recipe.count('--views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)"') == 1 and
            recipe.count('--original-path-report "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)-original-path/report.json"') == 1,
            'Metadata original mains, compiler or report roles changed')
    producer = ('$(disk_init_runtime_consumer)' if legacy else '$(PYTHON) -B') + ' ' + BUILDER + \
        ' --core-compiler "$(HEPTA_COMPILER)" --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)"' + \
        ' --output "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)-original-path"'
    consumer = '$(disk_init_runtime_consumer) ' + OBSERVER + \
        ' --provider-report $(call disk_init_component_report,usercopy_providers_report)' + \
        ' --original-path-report "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)-original-path/report.json"' + \
        ' --output "$(DISK_INIT_OWNED_STAT_METADATA_TEST_OUTPUT)"'
    require([' '.join(line.split()) for line in recipe.splitlines()] == [producer, consumer],
            'Metadata recipe has an extra, missing, reordered or duplicated operand or command')
    return dict(workflow=identity(workflow), makefile=identity(makefile), targets=targets,
        target_count=len(targets), selected_target=TARGET, original_mains=[BUILDER, OBSERVER],
        original_make_invoked=False,
        reference_recipe_form='legacy-runtime-wrapper' if legacy else 'direct-independent-producer',
        reference_builder_selection='unchanged main directly; its COMPILED result is not admitted by the old PASS/BUILT wrapper')


def module_sources(module, root):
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


def catalog(observer):
    digest, families, groups = hashlib.sha256(), Counter(), Counter()
    for family, group, label, packet, user, state, reference, wanted in observer.fixtures():
        digest.update(json.dumps([family, group, label], separators=(',', ':')).encode())
        for raw in (packet, user, state, reference, *wanted['after']):
            digest.update(struct.pack('<Q', len(raw)))
            digest.update(raw)
        digest.update(struct.pack('<Q', wanted['status']))
        families[family] += 1
        groups[family + ':' + group] += 1
    require(set(families) == {'path', 'at'} and all(families.values()), 'Metadata original catalog is incomplete')
    count = sum(families.values())
    return dict(fixtures=count, families=dict(families), groups=dict(groups), sha256=digest.hexdigest(),
        packet_calls=count, normalized_metadata_calls=count, original_path_native_calls=families['path'],
        incorrect_normalization_controls=6, total_native_calls=2 * count + families['path'] + 6)


def select(runtime_path, core_path, views_directory):
    candidate, matrix, built, previous = native.select(runtime_path)
    original = Path(previous['original_root'])
    for name in (OBSERVER, BUILDER, native.ORIGINAL_WRAPPER):
        require((original / name).read_bytes() == (ROOT / name).read_bytes(), 'Metadata original source changed: ' + name)
    observer = roles.load_module('_fault_controls_stat_metadata_original', original / OBSERVER)
    wrapper = roles.load_module('_fault_controls_stat_metadata_wrapper', original / native.ORIGINAL_WRAPPER)
    require(observer.ROOT == observer.original_build.ROOT == wrapper.ROOT == original,
            'Metadata original module roots differ')
    baseline = roles.strict_json(read(built['baseline']['report']))
    provider = native.component_receipt(baseline, ROLE)
    part = roles.strict_json(read(provider))
    observer.native.verify(part)
    objects = native.bind_component(part, ROLE, built['executable']['executable_binding']['images'][0]['native'])
    core, views = identity(core_path), identity(Path(views_directory) / 'compiler-rebuilt-2')
    lock = roles.strict_json((original / 'compatibility/hia-toolchain-lock.json').read_bytes())
    require(core['sha256'] == lock['compiler_sha256'], 'Original-path Core compiler does not match its lock')
    qualification = observer.original_build.views.validate_compiler(Path(views['path']).parent)
    case_catalog = catalog(observer)
    paths = (module_sources(observer, original) | module_sources(wrapper, original) |
             set(observer.original_build.source_paths()) | set(observer.native.source_paths()))
    sources = {}
    for path in sorted(paths):
        require(path.is_relative_to(original) and path.read_bytes() == (ROOT / path.relative_to(original)).read_bytes(),
                'Metadata original dependency differs from reviewed source')
        sources[str(path.relative_to(original))] = identity(path)
    wrapper_sources = {str(path.relative_to(original)): identity(path) for path in (
        Path(wrapper.__file__).resolve(), wrapper.MAKEFILE, original / OBSERVER,
        Path(wrapper.retained.__file__).resolve(), Path(wrapper.candidate.__file__).resolve(),
        Path(wrapper.selection.__file__).resolve())}
    selected = dict(schema=SCHEMA, native_selection=previous, original_root=str(original),
        runtime_report=previous['runtime_selection']['runtime_report'], runtime_image=built['executable']['image'],
        provider_report=provider, whole_provider_object_bindings=objects, source_roles=sources,
        wrapper_source_inputs=wrapper_sources, compilers=dict(core=core, views=views),
        views_qualification=qualification, catalog=case_catalog, workflow=workflow_inventory(),
        selection_adapter=identity(__file__), candidate_native_objects=102, original_make_invoked=False,
        original_mains_required=True, validator_functions_replaced=False,
        original_path_object_host_only=True, host_authored_normalization=True,
        actual_frame_normalization_qualified=False, guest_execution_credit_transferred=False,
        whole_runtime_qualified=False)
    return candidate, matrix, built, observer, selected


def source_inputs(candidate, matrix, built, runner, selection):
    result = native.source_inputs(candidate, matrix, built, runner, selection['native_selection'])
    for row in (*selection['source_roles'].values(), *selection['wrapper_source_inputs'].values()):
        result[row['path']] = row
    for path in (Path(__file__), ROOT / 'tests/test_disk_init_fault_controls_stat_metadata.py',
                 ROOT / 'tools/disk_init_fault_controls_stat_metadata.mk'):
        result[str(path.resolve())] = identity(path)
    return dict(sorted(result.items()))


def commands(selection, python, output):
    original, output = Path(selection['original_root']), Path(output)
    reference = output / 'original-path'
    builder = [python, '-I', '-S', '-B', str(original / BUILDER),
        '--core-compiler', selection['compilers']['core']['path'],
        '--views-compiler-dir', str(Path(selection['compilers']['views']['path']).parent), '--output', str(reference)]
    consumer = [python, '-I', '-S', '-B', str(original / native.ORIGINAL_WRAPPER),
        '--profile', 'frozen-open', '--profile-report',
        selection['native_selection']['runtime_selection']['baseline_report']['path'], '--', str(original / OBSERVER),
        '--provider-report', selection['provider_report']['path'],
        '--original-path-report', str(reference / 'report.json'), '--output', str(output / TARGET)]
    return [('original-path-build', builder), ('metadata-main', consumer)]


def admit_output(output, selection, *, existing=False):
    output = Path(output).resolve()
    protected = {Path(selection['original_root']),
        Path(selection['runtime_report']['path']).parent, Path(selection['runtime_image']['path']).parent,
        Path(selection['native_selection']['runtime_selection']['baseline_report']['path']).parent,
        *(Path(row['path']).parent for row in selection['compilers'].values()),
        *(ROOT / name for name in ('.git', '.github', 'arch', 'compatibility', 'src', 'tests', 'toolchains', 'tools'))}
    def protect(value):
        if type(value) is dict:
            if type(value.get('path')) is str and Path(value['path']).is_absolute():
                protected.add(Path(value['path']).resolve().parent)
            for child in value.values():
                protect(child)
        elif type(value) in (list, tuple):
            for child in value:
                protect(child)
    protect(selection)
    source_roles = selection['native_selection']['runtime_selection'].get('source_roles', {})
    if 'candidate_verifier' in source_roles:
        protected.add(Path(source_roles['candidate_verifier']['path']).resolve().parents[1])
    require(all(not (output == root or output.is_relative_to(root) or root.is_relative_to(output))
                for root in protected), 'Metadata output overlaps source, toolchain or prior evidence')
    require(output.is_dir() if existing else not output.exists(), 'Metadata output is not a fresh or retained directory')
    return output


def snapshot_inputs(inputs, snapshots, output):
    require(set(inputs) == set(snapshots), 'Metadata frozen source snapshot membership differs')
    for index, (name, row) in enumerate(sorted(inputs.items())):
        expected = Path(output) / 'inputs' / ('%04d-%s' % (index, Path(name).name))
        require(snapshots[name]['path'] == str(expected) and read(row) == read(snapshots[name]),
                'Metadata source snapshot bytes or output path role differs')


def reference_roles(report, directory):
    directory = Path(directory).resolve()
    obj = report['objects']['path_stat']
    require(report['output'] == str(directory) and obj['path'] == str(directory / 'objects/path-stat.o') and
            obj['source']['path'] == str(directory / 'objects/path-stat.hepta') and
            [row['path'] for row in obj['compile_outputs']] ==
                [str(directory / f'objects/path-stat.compile-{i}.stdout') for i in range(2)] and
            type(obj['empty_PATH_identical_compiles']) is int and obj['empty_PATH_identical_compiles'] == 2 and
            report['shared_library']['path'] == str(directory / 'admission/linked/native_vfs_path_stat.so') and
            set(report['gate_files']) == {'bundle.bin', 'gate-output.bin', 'gate-workspace.bin'} and
            all(row['path'] == str(directory / 'admission' / name) for name, row in report['gate_files'].items()),
            'Original reference artifact roles differ')


def reference_readback(observer, selection, directory, frozen):
    directory = Path(directory).resolve()
    report_file = identity(directory / 'report.json')
    report = roles.strict_json(read(report_file))
    require(report['status'] == 'COMPILED' and report['output'] == str(directory), 'Original reference builder did not complete')
    reference_roles(report, directory)
    observer.original_build.verify(report)
    require(report['compiler_identities'] == selection['compilers'] and
            report['toolchains']['views'] == selection['views_qualification'], 'Original reference compiler roles changed')
    original = Path(selection['original_root'])
    for name, row in report['source_inputs'].items():
        path = Path(name)
        require(path.is_relative_to(original) and frozen.get(name) == row, 'Reference producer source was not frozen')
        raw = read(row)
        require(raw == (ROOT / path.relative_to(original)).read_bytes() and
                raw == (directory / 'inputs' / path.relative_to(original)).read_bytes(), 'Reference source snapshot differs')
    lock_path = observer.original_build.native.UNIFIED_GATE_LOCK
    lock = roles.strict_json(lock_path.read_bytes())
    gate = report['graph']['prelink']['native_gate']
    admission = directory / 'admission'
    gate_raw = (admission / 'gate.o').read_bytes()
    gate_text = observer.elf(gate_raw)['sections']['.text']['data']
    linked_text = observer.elf((admission / 'gate.so').read_bytes())['sections']['.text']['data']
    expected_gate = dict(source_sha256=lock['source_sha256'], object_sha256=lock['object_sha256'],
        loaded_complete_text_sha256=lock['text_sha256'], loaded_complete_text_unchanged=True,
        compiler_sha256=selection['compilers']['core']['sha256'], undefined_symbols=[], profile=lock['profile'],
        lock_sha256=hashlib.sha256(lock_path.read_bytes()).hexdigest(), object_capacity=24, abi_record_capacity=1024,
        output_bytes=256, workspace_bytes=65536, original_16_object_gate_and_locks_unchanged=True)
    require(gate == expected_gate and all(type(gate[key]) is int for key in
                ('object_capacity', 'abi_record_capacity', 'output_bytes', 'workspace_bytes')) and
            (admission / 'gate.hepta').read_bytes() == observer.original_build.native.UNIFIED_GATE_SOURCE.read_bytes() and
            (admission / 'gate.stdout').read_bytes() == gate_raw and not (admission / 'gate.stderr').read_bytes() and
            gate_raw and hashlib.sha256(gate_raw).hexdigest() == gate['object_sha256'] == lock['object_sha256'] and
            gate_text == linked_text and hashlib.sha256(gate_text).hexdigest() ==
                gate['loaded_complete_text_sha256'] == lock['text_sha256'] and
            gate['compiler_sha256'] == selection['compilers']['core']['sha256'] and
            gate['source_sha256'] == lock['source_sha256'] and gate['loaded_complete_text_unchanged'] is True and
            gate['undefined_symbols'] == [] and
            all(not (directory / f'objects/path-stat.compile-{i}.stderr').read_bytes() for i in range(2)),
            'Original reference native gate, compiler output or linked text differs')
    artifacts = native.census(directory)
    expected_files = {'report.json', 'objects/path-stat.hepta', 'objects/path-stat.o',
        *(f'objects/path-stat.compile-{i}.{stream}' for i in range(2) for stream in ('stdout', 'stderr')),
        *('admission/' + name for name in ('gate.hepta', 'gate.stdout', 'gate.stderr', 'gate.o', 'gate.so',
            'bundle.bin', 'gate-output.bin', 'gate-workspace.bin', 'linked/native_vfs_path_stat.so')),
        *('inputs/' + str(Path(name).relative_to(original)) for name in report['source_inputs'])}
    require(set(artifacts) == expected_files, 'Original reference complete artifact inventory differs')
    return dict(report=report_file, status='COMPILED', complete_artifacts=artifacts,
        original_source_and_complete_text_bound=True, original_path_object_host_only=True,
        repeated_views_compile_outputs=2, native_reference_owner_entries=0,
        original_reference_prelink_gate=report['graph']['prelink']['native_gate'],
        actual_reference_prelink_gate_calls=1, actual_hia_compiler_executions=dict(views=2, core=1),
        ordinary_tool_invocations=dict(ld=2, nm=4), original_builder=identity(original / BUILDER))


def normalization_controls(observer):
    """Reconstruct the six original control expectations without invoke/CDLL."""
    case = observer.path_reference.fixture('normalization-controls', 'ordinary-stat', output=0x40200ff9)
    packet, user, state = case.before
    correct = observer.normalized(packet)
    wanted = observer.at_reference.expected(correct, user, state)
    cases = [
        ('swapped-path-and-output', observer.put(correct, 32, observer.word(packet, 32)), user, state, wanted),
        ('leaked-ignored-stat-flags', observer.put(correct, 64, observer.word(packet, 64)), user, state, wanted),
        ('used-path-as-dirfd', observer.put(correct, 24, observer.word(packet, 24)), user, state, wanted),
        ('missed-staging-output', observer.put(correct, 40, observer.word(packet, 32)), user, state, wanted)]
    empty = observer.at_reference.fixture('normalization-controls', 'empty-fd', name=b'\0', dirfd=0,
        output=0x40006011, flags=observer.MASK, state=observer.at_reference.state_of(observer.at_reference.layout()))
    packet, user, state = empty.before
    correct = observer.normalized(packet)
    wanted = observer.at_reference.expected(correct, user, state)
    cases += [('erased-empty-path-flags', observer.put(correct, 64, 0), user, state, wanted),
              ('replaced-real-empty-dirfd', observer.put(correct, 24, -100), user, state, wanted)]
    result = []
    for name, request, user, state, correct_result in cases:
        expected = observer.at_reference.expected(request, user, state)
        require(correct_result['status'] == 0 and
                (expected['status'], expected['after'][1:]) != (correct_result['status'], correct_result['after'][1:]),
                'Original incorrect-normalization control no longer distinguishes its defect')
        result.append(dict(name=name, status='DETECTED', native_result=expected['status'],
                           correct_result=correct_result['status'], normally_returned=True))
    return result


def trace_readback(observer, report, directory):
    directory = Path(directory).resolve()
    require(report['trace']['path'] == str(directory / 'complete-calls.jsonl.gz'), 'Metadata trace role differs')
    read(report['trace'])
    families, groups, statuses, upgrades = Counter(), Counter(), Counter(), []
    compared, sentinel = 0, object()
    with gzip.open(report['trace']['path'], 'rb') as stream:
        for fixture, line in zip_longest(observer.fixtures(), stream, fillvalue=sentinel):
            require(fixture is not sentinel and line is not sentinel, 'Metadata complete ordered case catalog differs')
            row = roles.strict_json(line)
            family, group, label, packet, user, state, reference, original = fixture
            request = observer.normalized(packet)
            selected = observer.at_reference.expected(request, user, state)
            upgrade = observer.path_upgrade(family, group, label, packet, user, state, reference, original, selected)
            require(set(row) == TRACE_KEYS and (row['family'], row['group'], row['label']) == (family, group, label),
                    'Metadata ordered case identity or row inventory differs')
            expected_roots = dict(original_packet=packet.hex(), normalized_packet=request.hex(),
                original_reference_packet=reference.hex(), user_before=user.hex(), state_before=state.hex(),
                stage_after=selected['after'][1].hex(), state_after=selected['after'][2].hex())
            require(all(row[key] == value for key, value in expected_roots.items()) and
                    selected['after'][0] == request and selected['after'][2] == state and
                    type(row['result']) is int and row['result'] == selected['status'] and
                    row['native_original_path_compared'] is (family == 'path') and
                    (row['original_native_status'] is None if family != 'path' else
                        type(row['original_native_status']) is int and row['original_native_status'] == original['status']) and
                    row['declared_semantic_upgrade'] == upgrade and row['all_requests_and_state_preserved'] is True,
                    'Metadata complete roots, native return or declared differential differs')
            families[family] += 1
            groups[family + ':' + group] += 1
            statuses[str(observer.at_reference.signed(row['result']))] += 1
            compared += 448 + 13344 + (13344 if family == 'path' else 0)
            if upgrade is not None:
                upgrades.append(upgrade)
    controls = normalization_controls(observer)
    require(report['incorrect_normalization_controls'] == controls and all(
            type(row['native_result']) is int and type(row['correct_result']) is int and row['normally_returned'] is True
            for row in report['incorrect_normalization_controls']), 'Metadata six normalization controls differ')
    count = sum(families.values())
    calls = 2 * count + families['path'] + len(controls)
    counters = dict(packet_calls=count, normalized_metadata_calls=count, original_path_native_calls=families['path'],
        total_native_calls=calls, complete_root_bytes_compared=compared + len(controls) * 13344,
        guard_bytes_checked=384 * calls)
    require(count > 0 and all(type(report[key]) is int and report[key] == value for key, value in counters.items()) and
            report['groups'] == dict(groups) and report['signed_metadata_returns'] == dict(statuses) and
            report['declared_path_semantic_upgrades'] == upgrades, 'Metadata derived original counters differ')
    return dict(ordered_fixtures=count, families=dict(families), original_counts=counters,
        incorrect_normalization_controls=controls, declared_path_semantic_upgrades=upgrades,
        complete_saved_stage_and_state_replayed=True, original_live_guard_comparison_claim_preserved=True,
        saved_guard_bytes=0, saved_packet_call_outputs=0, saved_original_path_stage_outputs=0,
        additional_native_calls=0, additional_guest_executions=0)


def original_readback(observer, selection, output, frozen):
    output = Path(output).resolve()
    reference = reference_readback(observer, selection, output / 'original-path', frozen)
    directory = output / TARGET
    report_file = identity(directory / 'report.json')
    selection_file = identity(directory.with_name(directory.name + '-selection.json'))
    report, receipt = roles.strict_json(read(report_file)), roles.strict_json(read(selection_file))
    require(report['schema'] == 'heptakernel.disk-init-owned-stat-metadata-native.v1' and report['status'] == 'PASS' and
            report['full_linux_acceptance'] == 'HOLD' and
            all(report[key] is False for key in ('runtime_qualified', 'actual_frame_normalization_qualified',
                'stat_lstat_equal_to_original_native_owner')) and
            all(type(report[key]) is int and report[key] == 0 for key in ('actual_privileged_calls', 'guest_executions')) and
            all(report[key] is True for key in ('host_authored_normalization', 'original_path_source_and_compiled_text_retained',
                'original_path_object_host_only', 'ordinary_input_pages_copied_by_host', 'complete_loaded_text_unchanged',
                'metadata_results_and_complete_stage_equal_to_independent_models',
                'stat_lstat_equal_to_original_native_owner_outside_declared_upgrades',
                'original_native_owner_checked_against_unchanged_model_for_every_fixture', 'canonical_state_and_requests_unchanged')),
            'Original metadata host-only scope or preserved oracle claims differ')
    original = Path(selection['original_root'])
    baseline = selection['native_selection']['runtime_selection']['baseline_report']
    require(receipt['schema'] == 'heptakernel.disk-init-runtime-profile-consumer.v1' and
            receipt['status'] == receipt['consumer_status'] == 'PASS' and receipt['profile'] == 'frozen-open' and
            receipt['consumer'] == identity(original / OBSERVER) and receipt['profile_report'] == receipt['runtime_report'] == baseline and
            receipt['image'] == roles.strict_json(read(baseline))['executable']['image'] and
            receipt['native_linked_object_count'] == 101 and receipt['consumer_report'] == report_file and
            receipt['output'] == str(directory) and receipt['selection'] is None and receipt['selected_open'] is None and
            receipt['source_inputs'] == selection['wrapper_source_inputs'] and
            all(receipt[key] is True for key in ('original_consumer_main_executed', 'full_runtime_preflight_and_readback',
                'selection_restored', 'consumer_sources_and_argument_receipts_reread')) and
            all(receipt[key] is False for key in ('runtime_qualified', 'guest_credit_transferred', 'validator_functions_replaced',
                'historical_receipts_rewritten', 'consumer_artifact_manifest_modified', 'consumer_runtime_qualified')) and
            receipt['full_linux_acceptance'] == 'HOLD', 'Original metadata selection receipt differs')
    require(report['provider_report'] == selection['provider_report'] and report['original_path_report'] == reference['report'] and
            receipt['argument_binding'] == dict(runtime_components={
                'provider-report': dict(selection['provider_report'], role=ROLE)},
                independent_input_reports={'original-path-report': reference['report']}), 'Metadata operand roles differ')
    argv = commands(selection, '/unused/python', output)[1][1]
    require(receipt['argv'] == argv[argv.index('--') + 1:], 'Original metadata argv differs')
    required = {str(path.relative_to(original)) for path in module_sources(observer, original)}
    require(required <= set(report['source_inputs']), 'Original metadata static source closure incomplete')
    for name, row in report['source_inputs'].items():
        path = (original / name).resolve()
        require(path.is_relative_to(original) and str(path.relative_to(original)) == name and
                row['path'] == str(path) and frozen.get(row['path']) == row, 'Metadata original source role was not frozen')
        raw = read(row)
        require(raw == (ROOT / name).read_bytes() and raw == (directory / 'inputs' / name).read_bytes(),
                'Metadata original source or complete snapshot differs')
    for row in receipt['source_inputs'].values():
        read(row)
    provider = observer.native.verify(roles.strict_json(read(selection['provider_report'])))
    old = observer.original_build.verify(roles.strict_json(read(reference['report'])))
    require(report['linked_libraries'] == dict(owned=identity(provider['graph']['linked']['path']),
            original_path=old['shared_library']), 'Original metadata shared-library roles changed')
    replay = trace_readback(observer, report, directory)
    require(replay['ordered_fixtures'] == selection['catalog']['fixtures'] and
            replay['families'] == selection['catalog']['families'] and
            replay['original_counts']['total_native_calls'] == selection['catalog']['total_native_calls'] and
            len(replay['declared_path_semantic_upgrades']) == len(observer.PATH_UPGRADES) == 4,
            'Metadata complete original catalog or four explicit upgrades differs')
    files = native.census(directory)
    require(set(files) == {'report.json', 'complete-calls.jsonl.gz', *('inputs/' + name for name in report['source_inputs'])},
            'Original metadata complete artifact inventory differs')
    return dict(target=TARGET, original_reference=reference, original_report=report_file, original_selection=selection_file,
        original_counts=replay['original_counts'], trace_readback=replay, complete_artifacts=files,
        original_recorded_source_files=len(report['source_inputs']), original_consumer_has_saved_verifier=False,
        original_stdout_summary={key: report[key] for key in SUMMARY_KEYS},
        wrapper_stdout_summary={key: receipt[key] for key in ('schema', 'status', 'profile', 'consumer_status',
            'runtime_qualified', 'guest_credit_transferred')}, additional_native_calls=0, additional_guest_executions=0,
        additional_compiler_executions=0, host_authored_normalization=True, full_linux_acceptance='HOLD')


def terminal_logs(launches, observation):
    require(len(launches) == 2, 'Metadata requires both original mains')
    for row in launches:
        require(not read(row['stderr']), 'Original metadata stage emitted diagnostics')
    builder_rows = [roles.strict_json(line) for line in read(launches[0]['stdout']).splitlines()]
    require(builder_rows == [dict(status='COMPILED', report=observation['original_reference']['report']['path'],
        objects=1, records=1, relocations=0, path_stat_native_entries=0)], 'Original reference builder terminal result differs')
    consumer_rows = [roles.strict_json(line) for line in read(launches[1]['stdout']).splitlines()]
    require(consumer_rows == [observation['original_stdout_summary'], observation['wrapper_stdout_summary']],
            'Original metadata main/wrapper terminal results differ')
