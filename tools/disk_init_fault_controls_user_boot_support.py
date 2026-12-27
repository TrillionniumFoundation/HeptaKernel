# SPDX-License-Identifier: GPL-2.0-only
"""Bind unchanged original user-paging/context mains to the full boot graph."""
from pathlib import Path
import re

import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_descriptors_support as boot
import disk_init_fault_controls_user_boot_trace as trace

ROOT = Path(__file__).resolve().parents[1]
require, identity, read = roles.require, roles.identity, roles.read_receipt
CONSUMERS = (
    ('paging', 'test-native-disk-init-user-paging', 'tests/test_disk_init_user_paging.py', 'DISK_INIT_USER_PAGING_TEST_OUTPUT', 'paging_native'),
    ('context', 'test-native-disk-init-user-context', 'tests/test_disk_init_user_context.py', 'DISK_INIT_USER_CONTEXT_TEST_OUTPUT', 'user_context_native'),
)


def recipe(root, row):
    _, target, script, variable, _ = row
    text = (Path(root) / 'tools/disk_init_runtime.mk').read_text().replace('\\\n', ' ')
    found = re.findall(r'^' + re.escape(target) + r':([^\n]*)\n((?:\t[^\n]*\n)+)', text, re.M)
    wanted = f'$(disk_init_runtime_consumer) {script} --runtime-report "$(disk_init_runtime_report)" --output "$({variable})"'
    require(len(found) == 1 and found[0][0].split() == ['disk-init-runtime'] and
            ' '.join(found[0][1].split()) == wanted, 'Complete original user-boot recipe changed')
    return dict(prerequisites=['disk-init-runtime'], command=wanted)


def observer_inputs(kind, observer):
    if kind == 'paging':
        paths = {observer.SOURCE, observer.ABI, Path(observer.__file__), Path(observer.runtime_observer.__file__)}
    else:
        paths = observer.support.source_paths() | {Path(observer.__file__)}
    return {str(path.relative_to(observer.ROOT)): identity(path) for path in sorted(paths)}


def select(path):
    candidate, matrix, built, _, prior = boot.select(path)
    original = Path(prior['original_root'])
    base = roles.strict_json(read(prior['runtime_selection']['baseline_report']))
    linker = base['tools']['ld']
    read(linker)
    wrapper = roles.load_module('_user_boot_original_wrapper', original / native.ORIGINAL_WRAPPER)
    require(wrapper.ROOT == original and wrapper.retained is candidate.runtime, 'Original wrapper root changed')
    observers, owners, sources, wrappers, inputs = {}, {}, dict(prior['source_roles']), {}, {}
    for row in CONSUMERS:
        kind, target, script, _, owner_role = row
        raw = (original / script).read_bytes()
        require(raw == (ROOT / script).read_bytes() and (script, trace.sha(raw)) == trace.ORIGINALS[kind],
                'Original user-boot source differs from pinned source')
        trace.sources(kind, raw)
        observer = roles.load_module('_user_boot_original_' + kind, original / script)
        require(observer.ROOT == original, 'Original observer belongs to another tree')
        if kind == 'paging':
            require(observer.runtime is candidate.runtime and observer.runtime_observer is matrix.support,
                    'Paging verifier or whole-state observer source role changed')
        else:
            require(observer.support.ROOT == original, 'Context support source role changed')
        observers[kind] = observer
        owner = base['native']['boot_policy'][owner_role]
        require(sum(row['object']['path'] == owner['path'] and row['object']['sha256'] == owner['object_sha256']
                    for row in prior['boot_graph_object_bindings']) == 1, 'Original owner is absent or repeated in the whole graph')
        owners[kind] = dict(role=owner_role, object=owner)
        require(target in prior['workflow']['targets'] and recipe(ROOT, row) == recipe(original, row),
                'Current workflow or original recipe role changed')
        inputs[kind] = observer_inputs(kind, observer)
        paths = boot.module_sources(observer, original) | boot.module_sources(wrapper, original)
        paths |= set(candidate.runtime.source_paths()) | {Path(value['path']) for value in inputs[kind].values()}
        for source in sorted(paths):
            relative = str(source.relative_to(original))
            if relative != 'tools/disk_init_runtime.mk':
                require(source.read_bytes() == (ROOT / relative).read_bytes(), 'Original dependency differs: ' + relative)
            sources[relative] = identity(source)
        wrappers[kind] = {str(source.relative_to(original)): identity(source) for source in (
            Path(wrapper.__file__), wrapper.MAKEFILE, original / script, Path(wrapper.retained.__file__),
            Path(wrapper.candidate.__file__), Path(wrapper.selection.__file__))}
    selected = dict(schema='heptakernel.disk-init-fault-controls-user-boot-selection.v1', boot_selection=prior,
        original_root=str(original), source_roles=dict(sorted(sources.items())), wrapper_sources=wrappers,
        original_observer_inputs=inputs, owners=owners, original_recipes={row[0]: recipe(original, row) for row in CONSUMERS},
        control_linker=linker,
        selection_adapter=identity(__file__), original_main_required=True, candidate_native_objects=102,
        whole_boot_graph_objects=8, runtime_qualified=False, guest_credit_transferred=False,
        validator_functions_replaced=False, actual_runtime102_guest_image_executed=False)
    selected['protected_output_roots'] = sorted(set(prior['protected_output_roots']) | set(boot.protected_output_roots(selected)))
    return candidate, matrix, built, observers, selected


def source_inputs(candidate, matrix, built, runner, selected):
    result = boot.source_inputs(candidate, matrix, built, runner, selected['boot_selection'])
    for row in selected['source_roles'].values():
        result[row['path']] = row
    for path in (Path(__file__), Path(trace.__file__), ROOT / 'tests/test_disk_init_fault_controls_user_boot.py'):
        result[str(path.resolve())] = identity(path)
    return dict(sorted(result.items()))


def command(row, selected, python, directory):
    require(row in CONSUMERS, 'Unregistered original user-boot main')
    root = Path(selected['original_root'])
    baseline = selected['boot_selection']['runtime_selection']['baseline_report']['path']
    return [python, '-I', '-S', '-B', str(root / native.ORIGINAL_WRAPPER), '--profile', 'frozen-open',
        '--profile-report', baseline, '--', str(root / row[2]), '--runtime-report', baseline, '--output', str(directory)]


def process_result(launch, summary):
    require(type(launch['pid']) is int and launch['pid'] > 0, 'Original process id is invalid')
    raw = read(launch['stdout'])
    require(not read(launch['stderr']) and raw.endswith(b'\n') and len(raw.splitlines()) == 2,
            'Original terminal process records differ')
    actual, wrapper = [roles.strict_json(line) for line in raw.splitlines()]
    require(trace.same(actual, summary) and all(type(value) is int for name, value in actual.items() if name != 'status') and
            trace.same(wrapper, dict(schema='heptakernel.disk-init-runtime-profile-consumer.v1', status='PASS',
                profile='frozen-open', consumer_status='PASS', runtime_qualified=False, guest_credit_transferred=False)),
            'Original terminal summary or wrapper scope differs')


def context_controls(observer, report, directory, selected):
    _, catalog = trace.context_catalogs(observer)
    source = read(selected['source_roles']['src/disk_init_user_context.hepta'])
    compiler = selected['boot_selection']['control_compiler']
    qualification = observer.support.views.validate_compiler(Path(compiler['path']).parent)
    require([row['name'] for row in report['compiled_controls']] == [row[0] for row in catalog] and
            type(report['compiled_control_calls']) is int and report['compiled_control_calls'] == 6,
            'Complete original compiled-control inventory changed')
    result = []
    for row, (name, old, new, policy, records) in zip(report['compiled_controls'], catalog, strict=True):
        folder = directory / ('control-' + name)
        require(source.count(old) == 1 and row['native_build']['path'] == str(folder / 'report.json'),
                'Original control mutation or build-report role differs')
        control = roles.strict_json(read(row['native_build']))
        wanted_source = source.replace(old, new, 1)
        obj = folder / 'user-context.o'; part = control['native']; library = control['linked']
        require((folder / 'user-context.hepta').read_bytes() == wanted_source and
                control['binding'] == observer.support.binding() and control['compiler'] == compiler and
                control['compiler_qualification'] == qualification and control['production_source'] is False and
                control['actual_runtime_graph'] is False and type(control['source_identical_compiles']) is int and
                control['source_identical_compiles'] == 2 and type(control['external_imports']) is int and
                control['external_imports'] == 0 and control['selected_source_sha256'] == trace.sha(wanted_source) and
                part['path'] == str(obj) and part['source_sha256'] == trace.sha(wanted_source) and
                part['compiler_sha256'] == compiler['sha256'] and type(part['empty_PATH_identical_compiles']) is int and
                part['empty_PATH_identical_compiles'] == 2, 'Original compiled-control source or compiler identity differs')
        raw = obj.read_bytes()
        require(trace.sha(raw) == part['object_sha256'], 'Original control object changed')
        for index in range(2):
            require((folder / ('user-context.compile-%d.stdout' % index)).read_bytes() == raw and
                    not (folder / ('user-context.compile-%d.stderr' % index)).read_bytes(),
                    'Original repeated native compiler outputs differ')
        parsed = observer.support.elf(raw); text = parsed['sections']['.text']['data']
        require(trace.sha(text) == part['text_sha256'] and len(text) == part['text_bytes'] and
                observer.support.compile_twice.__globals__['abi_records'](obj) == part['abi'] and
                len(part['abi']) == 1 and part['abi'][0]['kind'] == 2 and
                parsed['sections']['.rela.text']['size'] == 0 and
                library['path'] == str(folder / 'user-context.so') and
                observer.support.elf(read(library))['sections']['.text']['data'] == text and
                control['link_command'] == ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
                    '-o', str(folder / 'user-context.so'), str(obj)] and
                not (folder / 'link.stdout').read_bytes() and not (folder / 'link.stderr').read_bytes(),
                'Original linked whole native text, ABI or linker command differs')
        wanted = observer.expected(policy, records, bytes(192))
        observed_status, observed_context = trace.context_mutation_result(observer, name, policy, records)
        require(trace.same(row, dict(name=name, status='REJECTED', expected_status=wanted[0],
                    observed_status=observed_status, expected_context_sha256=trace.sha(wanted[3]),
                    observed_context_sha256=trace.sha(observed_context), native_build=identity(folder / 'report.json'))) and
                (observed_status, observed_context) != (wanted[0], wanted[3]), 'Original mutation result hash oracle differs')
        result.append(dict(name=name, native_object=identity(obj), library=library,
            complete_compiler_outputs_compared=2, source_override_exact=True,
            observed_status=observed_status, observed_context_sha256=trace.sha(observed_context),
            complete_original_output_hashes_reconstructed=True, raw_control_postimages_saved=False))
    return result


def check_original(row, observer, directory, selected):
    kind, target, script, _, _ = row
    directory = Path(directory).resolve(); report_path = directory / 'report.json'
    report_identity = identity(report_path); report = roles.strict_json(read(report_identity))
    selection_path = directory.with_name(directory.name + '-selection.json')
    selection_identity = identity(selection_path); receipt = roles.strict_json(read(selection_identity))
    prior = selected['boot_selection']; baseline = prior['runtime_selection']['baseline_report']
    argv = command(row, selected, '/unused/python', directory)
    require(receipt['schema'] == 'heptakernel.disk-init-runtime-profile-consumer.v1' and
            receipt['status'] == receipt['consumer_status'] == report['status'] == 'PASS' and receipt['profile'] == 'frozen-open' and
            receipt['consumer'] == selected['source_roles'][script] and receipt['profile_report'] == receipt['runtime_report'] == baseline and
            receipt['consumer_report'] == report_identity and receipt['output'] == str(directory) and
            type(receipt['native_linked_object_count']) is int and receipt['native_linked_object_count'] == 101 and
            receipt['argv'] == argv[argv.index('--') + 1:] and receipt['image'] == prior['baseline_image'] and
            receipt['argument_binding'] == dict(runtime_components={'runtime-report': baseline}, independent_input_reports={}) and
            receipt['source_inputs'] == selected['wrapper_sources'][kind] and receipt['consumer_runtime_qualified'] is None and
            receipt['selection'] is None and receipt['selected_open'] is None and receipt['full_linux_acceptance'] == 'HOLD' and
            all(receipt[key] is True for key in ('original_consumer_main_executed', 'full_runtime_preflight_and_readback',
                'selection_restored', 'consumer_sources_and_argument_receipts_reread')) and
            all(receipt[key] is False for key in ('runtime_qualified', 'guest_credit_transferred', 'validator_functions_replaced',
                'historical_receipts_rewritten', 'consumer_artifact_manifest_modified')), 'Original wrapper receipt differs')
    require(report['schema'] == ('heptakernel.disk-init-user-paging-host.v3' if kind == 'paging' else
                'heptakernel.disk-init-user-context-host.v2') and report['runtime_report'] == baseline and
            report['actual_runtime_graph'] is True and report['native_graph'] == prior['boot_graph'] and
            'runtime_qualified' not in report and report['full_linux_acceptance'] == 'HOLD' and
            type(report['actual_guest_executions']) is int and report['actual_guest_executions'] == 0,
            'Original user-boot main graph or scope differs')
    sources = observer_inputs(kind, observer)
    require(report['source_inputs'] == sources == selected['original_observer_inputs'][kind] and
            {str(path.relative_to(directory / 'inputs')) for path in (directory / 'inputs').rglob('*') if path.is_file()} == set(sources),
            'Original main source inventory differs')
    for name, value in sources.items():
        require((directory / 'inputs' / name).read_bytes() == read(value), 'Original source snapshot differs')
    replay = trace.readback(kind, observer, report, directory)
    if kind == 'paging':
        require(report['hardware_tlb_qualified'] is False and report['host_physical_provenance_claimed'] is False and
                all(report[key] is True for key in ('all3072_table_slots_controlled', 'only17_entry_words_published',
                    'all_unpublished_bytes_preserved', 'physical_pages_only_from_adjacent_claim', 'fixed_backing_header_slots_zero',
                    'all15_duplicate_page_pairs_controlled', 'noncontiguous_physical_pages_exercised',
                    'loader_aliases_supervisor_writable_nonexecutable', 'all32_claim_words_controlled',
                    'complete_roots_and_canaries_compared', 'loaded_native_text_unchanged')) and
                type(report['claim_request_bytes']) is int and report['claim_request_bytes'] == 320,
                'Original paging observation scope changed')
        controls, protected = [], None
        summary = {key: report[key] for key in ('status', 'native_calls', 'accepted_calls', 'refusal_calls', 'complete_root_bytes_compared')}
    else:
        require(report['runtime_image'] == prior['baseline_image'] and report['abi'] == observer.support.binding() and
                all(report[key] is False for key in ('numeric_physical_provenance_claimed', 'privileged_cpu_entry_qualified',
                    'irq_state_dereferenced', 'irq_hardware_execution_qualified')) and
                all(report[key] is True for key in ('all_context_bytes_compared', 'all_readonly_input_bytes_compared',
                    'all_general_register_bytes_zero', 'syscall_descriptor_prefix_unchanged',
                    'all_refusals_preserve_every_root', 'guarded_allocation_bounds_preserved',
                    'compiled_controls_rejected', 'complete_trace_reread', 'source_and_loaded_text_reread')) and
                all(type(report[key]) is int and report[key] == value for key, value in
                    (('descriptor_bytes', 32), ('initial_frame_bytes', 160), ('initial_frame_offset', 32), ('irq_state_extent_bytes', 256))),
                'Original context publication scope changed')
        protected = trace.protected_readback(observer, report)
        controls = context_controls(observer, report, directory, selected)
        summary = {key: report[key] for key in ('status', 'native_calls', 'accepted_calls', 'refusal_calls',
            'protected_native_calls', 'compiled_control_calls', 'complete_root_bytes_compared')}
    require(all(type(value) is int for key, value in summary.items() if key != 'status'), 'Noninteger original native total')
    require(identity(report_path) == report_identity and identity(selection_path) == selection_identity,
            'Original report changed during readback')
    production = report['native_calls'] + (7 if protected else 0)
    return dict(target=target, original_report=report_identity, original_selection=selection_identity,
        payload_semantic_replay=replay, protected_original_children=protected, compiled_control_hash_readback=controls,
        original_terminal_summary=summary, original_main_native_calls=production + len(controls),
        original_production_object_native_calls=production, mutated_control_native_calls=len(controls),
        actual_hia_compiler_executions=2 * len(controls), ordinary_linker_executions=len(controls), guest_executions=0,
        original_live_guard_checks_preserved=True, saved_canary_bytes=0,
        complete_artifacts=native.census(directory))
