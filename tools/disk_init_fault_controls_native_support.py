#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind original ordinary-native consumers to whole objects in runtime102."""
from __future__ import annotations
import ast
from pathlib import Path
import re
import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/native-ext2-vfs-syscall.yml'
MAKEFILE = ROOT / 'tools/disk_init_runtime.mk'
ORIGINAL_WRAPPER = 'tools/run_disk_init_runtime_consumer.py'
SCHEMA = 'heptakernel.disk-init-fault-controls-native-selection.v1'
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require

# Existing component-report consumers; their original mains are not replaced.
CONSUMERS = (
    ('test-native-disk-init-callback-observe', 'test_disk_init_callback_observe.py',
     {'native-report': 'callback_observe_report'}),
    ('test-disk-init-callback-observe-transport', 'test_disk_init_callback_observe_transport.py',
     {'native-report': 'callback_observe_report'}),
    ('test-native-disk-init-exit-publish', 'test_disk_init_exit_publish.py',
     {'native-report': 'exit_publish_report'}),
    ('test-disk-init-exit-publish-transport', 'test_disk_init_exit_publish_transport.py',
     {'native-report': 'exit_publish_report'}),
    ('test-native-disk-init-fault-publish', 'test_disk_init_fault_publish.py',
     {'native-report': 'fault_publish_report'}),
    ('test-disk-init-fault-publish-transport', 'test_disk_init_fault_publish_transport.py',
     {'native-report': 'fault_publish_report'}),
    ('test-native-disk-init-paging-start', 'test_disk_init_paging_start.py',
     {'native-report': 'paging_start_report'}),
    ('test-native-disk-init-anon-start', 'test_disk_init_anon_start.py',
     {'native-report': 'anon_start_report'}),
    ('test-native-disk-init-exec-start', 'test_disk_init_exec_start.py',
     {'native-report': 'exec_start_report'}),
    ('test-disk-init-owned-path-caller', 'test_disk_init_owned_path_frame.py',
     {'native-report': 'usercopy_frame_report'}),
    ('test-disk-init-owned-open-caller', 'test_disk_init_owned_open_frame.py',
     {'native-report': 'usercopy_frame_report', 'providers-report': 'usercopy_providers_report'}),
    ('test-disk-init-owned-iovec-caller', 'test_disk_init_owned_iovec_frame.py',
     {'native-report': 'usercopy_frame_report', 'providers-report': 'usercopy_providers_report'}),
    ('test-disk-init-owned-piov-caller', 'test_disk_init_owned_piov_frame.py',
     {'native-report': 'usercopy_frame_report', 'providers-report': 'usercopy_providers_report'}),
    ('test-disk-init-owned-piov2-caller', 'test_disk_init_owned_piov2_frame.py',
     {'native-report': 'usercopy_frame_report', 'providers-report': 'usercopy_providers_report'}),
    ('test-disk-init-owned-fionread-caller', 'test_disk_init_owned_fionread_frame.py',
     {'native-report': 'usercopy_frame_report', 'owner-report': 'usercopy_providers.fionread_report'}),
)


def targets(names=None):
    available = [row[0] for row in CONSUMERS]
    if names is None:
        return list(CONSUMERS)
    require(type(names) is list and names and len(names) == len(set(names)) and
            set(names) <= set(available), 'Unknown, repeated or empty native consumer selection')
    return [row for row in CONSUMERS if row[0] in names]


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    matches = re.findall(r'requested_runtime_targets=(\[[^\n]+\])', Path(workflow).read_text())
    require(len(matches) == 1, 'Native workflow inventory missing or ambiguous')
    names = ast.literal_eval(matches[0])
    require(type(names) is list and all(type(n) is str for n in names) and
            len(names) == len(set(names)), 'Native workflow inventory differs')
    text = Path(makefile).read_text().replace('\\\n', ' ')
    for target, script, expected in CONSUMERS:
        blocks = re.findall(r'^' + re.escape(target) + r':[^\n]*\n((?:\t[^\n]*\n)+)', text, re.M)
        require(target in names and len(blocks) == 1, 'Missing native target recipe: ' + target)
        recipe = blocks[0]
        actual = re.findall(r'--([a-z-]+-report)\s+\$\(call disk_init_component_report,([a-z_.]+)\)', recipe)
        require(len(actual) == len(expected) and dict(actual) == expected and
                re.search(r'\$\(disk_init_runtime_consumer\)\s+tests/' + re.escape(script) + r'(?:\s|$)', recipe) and
                '--runtime-report' not in recipe and '--linux-reference-report' not in recipe and
                len(re.findall(r'\$\(disk_init_runtime_consumer\)', recipe)) == 1,
                'Original native target role or recipe changed: ' + target)
    return dict(workflow=identity(workflow), makefile=identity(makefile), targets=names,
                target_count=len(names), selected_targets=[row[0] for row in CONSUMERS])


def component_receipt(base, name):
    row = base['native']
    for key in name.split('.'):
        row = row[key]
    read_receipt(row)
    return row


def object_records(part, role):
    """Select the production graph; host control objects get no kernel credit."""
    if role == 'usercopy_frame_report' or role.endswith('.fionread_report'):
        row = part['native']
        records = [(row['path'], row['object_sha256'])]
    elif role == 'anon_start_report':
        row = part['caller']
        records = [(row['path'], row['object_sha256'])]
    elif role == 'usercopy_providers_report':
        records = list(zip(part['object_paths'], part['object_sha256'], strict=True))
    else:
        records = list(zip(part['graph']['object_paths'], part['graph']['object_sha256'], strict=True))
        caller = part['caller']
        require((caller['path'], caller['object_sha256']) in records, 'Primary native caller is outside its graph')
    require(records and len(records) == len({p for p, _ in records}), 'Empty or repeated native object graph')
    return records


def bind_component(part, role, whole):
    result, selected_paths = [], set()
    for path, digest in object_records(part, role):
        original = identity(path)
        require(original['sha256'] == digest, 'Native component object digest changed')
        matches = [row for row in whole if row['path'] == original['path']]
        relation = 'same-path'
        if not matches:
            # Coordinators retain their own copies of complete input objects.
            # A copy must be unambiguous in the already verified full image.
            matches = [row for row in whole if row['object_sha256'] == digest]
            relation = 'identical-object-copy'
        require(len(matches) == 1 and matches[0]['object_sha256'] == digest,
                'Native component object does not belong to the candidate image')
        loaded = matches[0]
        image_object = identity(loaded['path'])
        require(image_object['path'] == loaded['path'] and image_object['sha256'] == digest,
                'Candidate image object identity changed')
        require(image_object['path'] not in selected_paths,
                'Repeated component mapping to one candidate image object')
        original_bytes, image_bytes = read_receipt(original), read_receipt(image_object)
        require(original_bytes == image_bytes,
                'Complete component and candidate image object bytes differ')
        selected_paths.add(image_object['path'])
        result.append(dict(object=original, image_object=image_object, loaded=loaded,
                           object_relation=relation,
                           complete_object_bytes_compared=len(original_bytes),
                           full_object_bytes_equal=True))
    return result


def select(report_path):
    candidate, matrix, built, prior = roles.select(report_path)
    base = roles.strict_json(read_receipt(built['baseline']['report']))
    original = candidate.BASELINE_ROOT.resolve()
    binding = built['executable']['executable_binding']
    require(binding['all_native_text_bytes_bound'] is True and binding['native_objects'] == 102 and
            binding['original_whole_objects_retained'] == 101 and
            [row['bits'] for row in binding['images']] == [64, 32] and
            binding['images'][0]['native'] == binding['images'][1]['native'],
            'Complete candidate object image binding differs')
    reports, objects = {}, {}
    for role in sorted({role for _, _, arguments in CONSUMERS for role in arguments.values()}):
        report = component_receipt(base, role)
        reports[role] = report
        objects[role] = bind_component(roles.strict_json(read_receipt(report)), role, binding['images'][0]['native'])
    source_roles = {}
    for relative in (ORIGINAL_WRAPPER, *("tests/" + script for _, script, _ in CONSUMERS)):
        selected = original / relative
        require(selected.read_bytes() == (ROOT / relative).read_bytes(),
                'Original native consumer source differs: ' + relative)
        source_roles[relative] = identity(selected)
    selection = dict(schema=SCHEMA, runtime_selection=prior, original_root=str(original),
        original_wrapper=source_roles[ORIGINAL_WRAPPER], components=reports, whole_object_bindings=objects,
        source_roles=source_roles, workflow=workflow_inventory(), selection_adapter=identity(__file__),
        original_baseline_objects=101, candidate_native_objects=102,
        original_component_mains_required=True, validator_functions_replaced=False,
        native_scope='original ordinary-host component tests; import doubles retain original scopes',
        guest_execution_credit_transferred=False, whole_runtime_qualified=False)
    return candidate, matrix, built, selection


def command(row, selection, python, output):
    target, script, arguments = row
    require(row in CONSUMERS, 'Unregistered native consumer')
    original = Path(selection['original_root'])
    argv = [python, '-I', '-S', '-B', str(original / ORIGINAL_WRAPPER),
        '--profile', 'frozen-open', '--profile-report', selection['runtime_selection']['baseline_report']['path'],
        '--', str(original / 'tests' / script)]
    for option, role in arguments.items():
        argv += ['--' + option, selection['components'][role]['path']]
    return argv + ['--output', str(output)]


def source_inputs(candidate, matrix, built, runner, selection):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for row in selection['source_roles'].values():
        result[row['path']] = row
    for path in (Path(__file__).resolve(), WORKFLOW, MAKEFILE):
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def census(directory, exclude=()):
    directory = Path(directory).resolve()
    result = {}
    for path in sorted(directory.rglob('*')):
        require(not path.is_symlink(), 'Native evidence contains a symbolic link')
        if path.is_file() and path.relative_to(directory).as_posix() not in exclude:
            result[path.relative_to(directory).as_posix()] = identity(path)
    return result


def check_original(row, directory, selection):
    """Read the original report and selection receipt without executing them."""
    target, script, arguments = row
    directory = Path(directory).resolve()
    report_path = directory / 'report.json'
    report = roles.strict_json(report_path.read_bytes())
    receipt_path = directory.with_name(directory.name + '-selection.json')
    receipt = roles.strict_json(receipt_path.read_bytes())
    original = Path(selection['original_root'])
    require(receipt['schema'] == 'heptakernel.disk-init-runtime-profile-consumer.v1' and
            receipt['status'] == receipt['consumer_status'] == report['status'] == 'PASS' and
            receipt['profile'] == 'frozen-open' and
            receipt['consumer'] == identity(original / 'tests' / script) and
            receipt['runtime_report'] == selection['runtime_selection']['baseline_report'] and
            receipt['profile_report'] == selection['runtime_selection']['baseline_report'] and
            receipt['native_linked_object_count'] == 101 and
            receipt['original_consumer_main_executed'] is True and
            receipt['full_runtime_preflight_and_readback'] is True and receipt['selection_restored'] is True and
            receipt['consumer_report'] == identity(report_path) and
            receipt['consumer_sources_and_argument_receipts_reread'] is True and
            receipt['output'] == str(directory), 'Original component execution receipt differs')
    require(report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD' and
            all(receipt[name] is False for name in ('runtime_qualified', 'guest_credit_transferred',
                'validator_functions_replaced', 'historical_receipts_rewritten', 'consumer_artifact_manifest_modified')),
            'Original native component scope changed')
    for key in ('guest_executions', 'privileged_calls', 'actual_privileged_calls', 'actual_privileged_provider_calls'):
        if key in report:
            require(type(report[key]) is int and report[key] == 0, 'Host component acquired privileged or guest credit')
    expected = {}
    for option, role in arguments.items():
        component = selection['components'][role]
        require(report[option.replace('-', '_')] == component, 'Original report used another component')
        expected[option] = dict(component, role=role)
    require(receipt['argument_binding'] == dict(runtime_components=expected, independent_input_reports={}),
            'Original component operand binding changed')
    argv = command(row, selection, '/unused/python', directory)
    require(receipt['argv'] == argv[argv.index('--') + 1:], 'Original component argv changed')
    for name, source in report['source_inputs'].items():
        path = Path(source['path']).resolve()
        require(path == (original / name).resolve() and path.is_relative_to(original), 'Original component source escaped its root')
        read_receipt(source)
        require(path.read_bytes() == (ROOT / path.relative_to(original)).read_bytes(),
                'Native component source differs from reviewed source')
        snapshot = directory / 'inputs' / name
        if snapshot.is_file():
            require(snapshot.read_bytes() == path.read_bytes(), 'Original source snapshot changed')
    for source in receipt['source_inputs'].values():
        read_receipt(source)
    for source in report.get('tools', {}).values():
        read_receipt(source)
    counts = {key: value for key, value in report.items() if type(value) is int and
              any(part in key for part in ('calls', 'entries', 'returns', 'cases', 'variants'))}
    require(any(value > 0 for value in counts.values()), 'Original native report has no executed cases')
    return dict(target=target, original_report=identity(report_path), original_selection=identity(receipt_path),
        original_scope_preserved=True, original_counts=counts,
        original_trace_readback=report.get('independent_trace_readback', report.get('saved_replay')),
        complete_artifacts=census(directory), new_guest_executions=0, new_privileged_host_calls=0,
        full_semantic_replay_added_by_adapter=False)
