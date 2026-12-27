# SPDX-License-Identifier: GPL-2.0-only
"""Bind unchanged PMM/claim original mains and their complete runtime102 objects."""
from pathlib import Path
import re

import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_descriptors_support as roots
import disk_init_fault_controls_native_pmm_trace as trace

ROOT = Path(__file__).resolve().parents[1]
require, identity, read = roles.require, roles.identity, roles.read_receipt
SCHEMA = 'heptakernel.disk-init-fault-controls-native-pmm-selection.v1'
CONSUMERS = (
    ('pmm', 'test-native-disk-init-pmm', 'tests/test_disk_init_pmm.py', 'DISK_INIT_PMM_TEST_OUTPUT', 'pmm'),
    ('claim', 'test-native-disk-init-user-memory-claim', 'tests/test_disk_init_user_memory_claim.py',
     'DISK_INIT_USER_MEMORY_CLAIM_TEST_OUTPUT', 'user_memory_claim'),
)


def recipe(root, row):
    _, target, script, variable, _ = row
    text = (Path(root) / 'tools/disk_init_runtime.mk').read_text().replace('\\\n', ' ')
    found = re.findall(r'^' + re.escape(target) + r':([^\n]*)\n((?:\t[^\n]*\n)+)', text, re.M)
    wanted = f'$(disk_init_runtime_consumer) {script} --runtime-report "$(disk_init_runtime_report)" --output "$({variable})"'
    require(len(found) == 1 and found[0][0].split() == ['disk-init-runtime'] and
            ' '.join(found[0][1].split()) == wanted, 'Original complete target recipe changed: ' + target)
    return dict(prerequisites=['disk-init-runtime'], command=wanted)


def observer_inputs(observer):
    paths = set(observer.support.source_paths()) | {Path(observer.__file__).resolve()}
    for name in ('reference', 'allocator_model', 'pmm_reference'):
        if hasattr(observer, name):
            paths.add(Path(getattr(observer, name).__file__).resolve())
    return {str(path.relative_to(observer.ROOT)): identity(path) for path in sorted(paths)}


def select(path):
    candidate, matrix, built, previous = roles.select(path)
    original = candidate.BASELINE_ROOT.resolve()
    base = roles.strict_json(read(previous['baseline_report']))
    pmm, claim = base['native']['pmm'], base['native']['user_memory_claim']
    require(base['native']['pmm_graph'] == claim['graph'] and claim['base_pmm'] == pmm and
            claim['graph']['object_paths'][:3] == pmm['graph']['object_paths'] and
            claim['graph']['object_sha256'][:3] == pmm['graph']['object_sha256'],
            'Original PMM graph or exact three-object claim prefix differs')
    complete = built['executable']['executable_binding']
    require(complete['native_objects'] == 102 and complete['original_whole_objects_retained'] == 101 and
            complete['all_native_text_bytes_bound'] is True and
            [row['bits'] for row in complete['images']] == [64, 32] and
            complete['images'][0]['native'] == complete['images'][1]['native'],
            'Complete candidate object-image binding differs')
    wrapper = roles.load_module('_native_pmm_original_wrapper', original / native.ORIGINAL_WRAPPER)
    require(wrapper.ROOT == original and wrapper.retained is candidate.runtime,
            'Original wrapper belongs to another source tree')
    inventory = native.workflow_inventory()
    observers, bindings, sources, wrapper_sources, input_sets = {}, {}, {}, {}, {}
    for row in CONSUMERS:
        kind, target, script, _, role = row
        raw = (original / script).read_bytes()
        require((script, trace.sha(raw)) == trace.ORIGINALS[kind] and raw == (ROOT / script).read_bytes(),
                'Original main differs from pinned reviewed source: ' + script)
        observer = roles.load_module('_native_pmm_original_' + kind, original / script)
        require(observer.ROOT == observer.support.ROOT == original, 'Original native observer has another source root')
        observers[kind] = observer
        component = base['native'][role]
        observer.support.verify(component)
        graph = component['graph']
        count = 3 if kind == 'pmm' else 4
        require(len(graph['object_paths']) == graph['prelink']['objects'] == count,
                'Original complete component object count differs')
        objects = native.bind_component(graph, 'usercopy_providers_report', complete['images'][0]['native'])
        library = identity(component['shared_library']['path'])
        require(library == component['shared_library'] and library['path'] == graph['linked']['path'] and
                library['sha256'] == graph['linked']['shared_sha256'] and len(objects) == count,
                'Original component shared library or whole-object inventory differs')
        bindings[kind] = dict(role=role, component=component, library=library, objects=objects,
            graph_selector_shape='object-list', original_graph_unchanged=True)
        require(target in inventory['targets'] and recipe(original, row) == recipe(ROOT, row),
                'Original target recipe role changed')
        input_sets[kind] = observer_inputs(observer)
        paths = roots.module_sources(observer, original) | roots.module_sources(wrapper, original)
        paths |= set(candidate.runtime.source_paths()) | {Path(value['path']) for value in input_sets[kind].values()}
        for source in sorted(paths):
            relative = str(source.relative_to(original))
            if relative != 'tools/disk_init_runtime.mk':
                require(source.read_bytes() == (ROOT / relative).read_bytes(),
                        'Original dependency differs from reviewed source: ' + relative)
            sources[relative] = identity(source)
        wrapper_sources[kind] = {str(source.relative_to(original)): identity(source) for source in (
            Path(wrapper.__file__), wrapper.MAKEFILE, original / script,
            Path(wrapper.retained.__file__), Path(wrapper.candidate.__file__), Path(wrapper.selection.__file__))}
    selected = dict(schema=SCHEMA, runtime_selection=previous, original_root=str(original),
        baseline_image=base['executable']['image'], source_roles=dict(sorted(sources.items())),
        wrapper_sources=wrapper_sources, original_observer_inputs=input_sets, component_bindings=bindings,
        workflow=inventory, original_recipes={row[0]: recipe(original, row) for row in CONSUMERS},
        selection_adapter=identity(__file__), original_main_required=True,
        original_baseline_objects=101, candidate_native_objects=102,
        original_pmm_graph_is_exact_claim_prefix=True, actual_runtime102_guest_image_executed=False,
        validator_functions_replaced=False, guest_credit_transferred=False, runtime_qualified=False)
    selected['protected_output_roots'] = sorted(set(roots.protected_output_roots(built, base, selected)) |
        {str(ROOT), str(original), str(candidate.ROOT)})
    return candidate, matrix, built, observers, selected


def source_inputs(candidate, matrix, built, runner, selected):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for row in selected['source_roles'].values():
        result[row['path']] = row
    for path in (Path(__file__), Path(trace.__file__), Path(native.__file__), Path(roots.__file__),
                 Path(roots.trace.__file__), native.WORKFLOW, native.MAKEFILE,
                 ROOT / 'tests/test_disk_init_fault_controls_native_pmm.py'):
        result[str(path.resolve())] = identity(path)
    return dict(sorted(result.items()))


def command(row, selected, python, output):
    original = Path(selected['original_root'])
    baseline = selected['runtime_selection']['baseline_report']['path']
    require(row in CONSUMERS, 'Unregistered original PMM main')
    return [python, '-I', '-S', '-B', str(original / native.ORIGINAL_WRAPPER),
        '--profile', 'frozen-open', '--profile-report', baseline, '--',
        str(original / row[2]), '--runtime-report', baseline, '--output', str(output)]


def process_result(launch, summary):
    require(type(launch['pid']) is int and launch['pid'] > 0, 'Original process id is invalid')
    raw = read(launch['stdout'])
    require(not read(launch['stderr']) and raw.endswith(b'\n') and len(raw.splitlines()) == 2,
            'Original terminal records differ')
    ordinary, wrapper = [roles.strict_json(line) for line in raw.splitlines()]
    require(trace.same_json(ordinary, summary) and
            all(type(value) is int for key, value in ordinary.items() if key != 'status') and
            trace.same_json(wrapper, dict(schema='heptakernel.disk-init-runtime-profile-consumer.v1',
                status='PASS', profile='frozen-open', consumer_status='PASS', runtime_qualified=False,
                guest_credit_transferred=False)), 'Original terminal summary or wrapper scope differs')


def check_original(row, observer, directory, selected):
    kind, target, script, _, _ = row
    directory = Path(directory).resolve()
    report_path = directory / 'report.json'; report_identity = identity(report_path)
    report = roles.strict_json(read(report_identity))
    selection_path = directory.with_name(directory.name + '-selection.json')
    selection_identity = identity(selection_path); receipt = roles.strict_json(read(selection_identity))
    baseline = selected['runtime_selection']['baseline_report']
    argv = command(row, selected, '/unused/python', directory)
    require(receipt['schema'] == 'heptakernel.disk-init-runtime-profile-consumer.v1' and
            receipt['status'] == receipt['consumer_status'] == report['status'] == 'PASS' and
            receipt['profile'] == 'frozen-open' and receipt['consumer'] == selected['source_roles'][script] and
            receipt['profile_report'] == receipt['runtime_report'] == baseline and
            receipt['consumer_report'] == report_identity and receipt['output'] == str(directory) and
            type(receipt['native_linked_object_count']) is int and receipt['native_linked_object_count'] == 101 and
            receipt['argv'] == argv[argv.index('--') + 1:] and receipt['image'] == selected['baseline_image'] and
            receipt['argument_binding'] == dict(runtime_components={'runtime-report': baseline}, independent_input_reports={}) and
            receipt['source_inputs'] == selected['wrapper_sources'][kind] and
            receipt['consumer_runtime_qualified'] is None and receipt['selection'] is None and receipt['selected_open'] is None and
            receipt['full_linux_acceptance'] == 'HOLD' and
            all(receipt[key] is True for key in ('original_consumer_main_executed', 'full_runtime_preflight_and_readback',
                'selection_restored', 'consumer_sources_and_argument_receipts_reread')) and
            all(receipt[key] is False for key in ('runtime_qualified', 'guest_credit_transferred', 'validator_functions_replaced',
                'historical_receipts_rewritten', 'consumer_artifact_manifest_modified')),
            'Original main process receipt differs')
    component = selected['component_bindings'][kind]['component']
    require(report['schema'] == ('heptakernel.disk-init-pmm-host.v1' if kind == 'pmm' else
                'heptakernel.disk-init-user-memory-claim-host.v1') and
            report['output'] == str(directory) and report['runtime_report'] == baseline and
            report['actual_runtime_graph'] is True and report['native_graph'] == component['graph'] and
            report.get('runtime_qualified') is None and report['full_linux_acceptance'] == 'HOLD' and
            type(report['native_guest_executions']) is int and report['native_guest_executions'] == 0 and
            all(report[key] is False for key in ('host_physical_provenance_claimed', 'dynamic_vm_qualified', 'scheduler_qualified')) and
            all(report[key] is True for key in ('complete_loaded_native_text_unchanged', 'every_source_and_tool_reread',
                'reference_independently_authored')), 'Original host qualification scope differs')
    observer.support.verify(component)
    sources = observer_inputs(observer)
    require(report['source_inputs'] == selected['original_observer_inputs'][kind] == sources and
            {str(path.relative_to(directory / 'inputs')) for path in (directory / 'inputs').rglob('*') if path.is_file()} == set(sources),
            'Original source snapshot inventory differs')
    for name, value in sources.items():
        require((directory / 'inputs' / name).read_bytes() == read(value), 'Original source snapshot changed')
    object_support = observer.support.object_support if kind == 'pmm' else observer.support.pmm.object_support
    text = object_support.elf(read(selected['component_bindings'][kind]['library']))['sections']['.text']['data']
    loaded = report['loaded_native_text']
    require(set(loaded) == {'address', 'bytes', 'sha256'} and type(loaded['address']) is int and
            0 < loaded['address'] < 1 << 64 and type(loaded['bytes']) is int and
            loaded['bytes'] == len(text) and loaded['sha256'] == trace.sha(text),
            'Original loaded text observation differs from retained component library')
    replay = trace.readback(kind, observer, report, directory)
    if kind == 'pmm':
        names = ('status', 'coordinator_calls', 'accepted', 'refused', 'allocator_lifetime_calls',
            'whole_root_bytes_compared', 'partial_work_bytes_compared', 'exact_root_bytes_compared',
            'allowed_refusal_scratch_bytes_not_counted')
        calls = report['coordinator_calls'] + report['allocator_lifetime_calls']
    else:
        require(report['physical_page_contents_accessed'] is False and
                all(report[key] is True for key in ('every_tested_refusal_preserved_complete_metadata_receipt_and_private_work',
                    'receipt_bound_to_exact_native_allocation', 'claimed_pages_retained_during_lifetime_checks')),
                'Original claim ownership/refusal scope differs')
        names = ('status', 'pool_initializations', 'claim_calls', 'accepted', 'refused', 'allocator_lifetime_calls',
            'capacity_refusals', 'whole_root_bytes_compared')
        calls = report['pool_initializations'] + report['claim_calls'] + report['allocator_lifetime_calls']
    summary = {name: report[name] for name in names}
    require(all(type(value) is int for key, value in summary.items() if key != 'status') and
            calls == replay['complete_saved_records_replayed'], 'Original native call totals differ')
    require(identity(report_path) == report_identity and identity(selection_path) == selection_identity,
            'Original report or wrapper receipt changed during readback')
    return dict(target=target, original_report=report_identity, original_selection=selection_identity,
        payload_semantic_replay=replay, original_terminal_summary=summary, original_main_native_calls=calls,
        actual_hia_compiler_executions=0, ordinary_linker_executions=0, guest_executions=0,
        original_live_canary_checks_preserved=True, saved_canary_bytes=0,
        physical_page_contents_accessed=False, complete_artifacts=native.census(directory))
