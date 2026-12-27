# SPDX-License-Identifier: GPL-2.0-only
"""Bind the unchanged descriptor original main to all eight runtime102 boot objects."""
import json
from pathlib import Path
import re
import sys
import types
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_descriptors_trace as trace

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'test-native-disk-init-descriptors'
OBSERVER = 'tests/test_disk_init_descriptor_tables.py'
ORACLE = 'tests/disk_init_descriptor_support.py'
SOURCE = 'src/disk_init_descriptor_tables.hepta'
ABI = 'compatibility/disk-init-descriptor-tables-abi.json'
SCHEMA = 'heptakernel.disk-init-fault-controls-descriptors-selection.v1'
require, identity, read = roles.require, roles.identity, roles.read_receipt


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


def target_recipe(root):
    text = (root / 'tools/disk_init_runtime.mk').read_text().replace('\\\n', ' ')
    found = re.findall(r'^' + re.escape(TARGET) + r':[^\n]*\n((?:\t[^\n]*\n)+)', text, re.M)
    require(len(found) == 1, 'Descriptor target is missing or repeated')
    recipe = found[0]
    require(re.search(r'\$\(disk_init_runtime_consumer\)\s+' + re.escape(OBSERVER) + r'\s', recipe) and
            recipe.count('--runtime-report "$(disk_init_runtime_report)"') == 1 and
            recipe.count('--output "$(DISK_INIT_DESCRIPTOR_TEST_OUTPUT)"') == 1 and
            recipe.count('$(disk_init_runtime_consumer)') == 1,
            'Descriptor original target recipe changed')
    return recipe


def protected_output_roots(*values):
    result = {str(ROOT)}
    def visit(value):
        if type(value) is dict:
            if type(value.get('path')) is str and Path(value['path']).is_absolute():
                result.add(str(Path(value['path']).resolve().parent))
            for child in value.values():
                visit(child)
        elif type(value) in (list, tuple):
            for child in value:
                visit(child)
    for value in values:
        visit(value)
    return sorted(result)


def admit_output(output, protected):
    output = Path(output).resolve()
    for name in protected:
        root = Path(name).resolve()
        require(not output.is_relative_to(root) and not root.is_relative_to(output),
                'Descriptor output overlaps source, toolchain or prior evidence: ' + str(root))
    return output


def wrapper_scope(receipt):
    require(receipt['full_linux_acceptance'] == 'HOLD' and
            receipt['consumer_runtime_qualified'] is None and receipt['selection'] is None and
            receipt['selected_open'] is None, 'Descriptor original wrapper qualification differs')


def process_result(launch):
    require(type(launch['pid']) is int and launch['pid'] > 0,
            'Descriptor original process id is invalid')
    raw = read(launch['stdout'])
    require(not read(launch['stderr']) and raw.endswith(b'\n') and len(raw.splitlines()) == 2,
            'Descriptor original process diagnostics or terminal summaries differ')
    ordinary, wrapper = [roles.strict_json(line) for line in raw.splitlines()]
    require(ordinary == dict(status='PASS', native_calls=5482, accepted_calls=113,
                refusal_calls=5369, complete_root_bytes_compared=35084800) and
            wrapper == dict(schema='heptakernel.disk-init-runtime-profile-consumer.v1',
                status='PASS', profile='frozen-open', consumer_status='PASS', runtime_qualified=False,
                guest_credit_transferred=False) and
            all(type(ordinary[k]) is int for k in ('native_calls', 'accepted_calls', 'refusal_calls',
                'complete_root_bytes_compared')) and wrapper['runtime_qualified'] is False and
            wrapper['guest_credit_transferred'] is False,
            'Descriptor original process terminal counts or scope differ')


def select(runtime_path):
    candidate, matrix, built, previous = roles.select(runtime_path)
    original = candidate.BASELINE_ROOT.resolve()
    for relative in (OBSERVER, ORACLE, SOURCE, ABI, native.ORIGINAL_WRAPPER):
        require((original / relative).read_bytes() == (ROOT / relative).read_bytes(),
                'Descriptor original source differs: ' + relative)
    observer = roles.load_module('_fault_controls_descriptors_original', original / OBSERVER)
    wrapper = roles.load_module('_fault_controls_descriptors_wrapper', original / native.ORIGINAL_WRAPPER)
    require(observer.ROOT == wrapper.ROOT == original and
            observer.runtime is wrapper.retained is candidate.runtime and
            Path(observer.oracle.__file__).resolve() == original / ORACLE,
            'Descriptor observer module roots differ')
    base = roles.strict_json(read(previous['baseline_report']))
    graph = base['native']['boot_graph']
    gate = graph['prelink']
    require((gate['objects'], gate['records'], gate['relocations'], gate['code']) == (8, 11, 3, 0),
            'Original eight-object boot graph changed')
    complete = built['executable']['executable_binding']
    require(complete['native_objects'] == 102 and complete['original_whole_objects_retained'] == 101 and
            complete['all_native_text_bytes_bound'] is True and
            complete['images'][0]['native'] == complete['images'][1]['native'],
            'Descriptor candidate whole-image object binding changed')
    # Reuse the object-list selector shape while retaining the actual boot_graph role.
    objects = native.bind_component(graph, 'usercopy_providers_report', complete['images'][0]['native'])
    require(len(objects) == 8 and sum(Path(row['object']['path']).name == 'descriptor-tables.o'
                                    for row in objects) == 1,
            'Descriptor boot graph is incomplete or ambiguous')
    library = identity(graph['linked']['path'])
    require(library['sha256'] == graph['linked']['shared_sha256'], 'Descriptor host library changed')
    compiler = base['native']['compiler_identities']['views']; read(compiler)
    sources = module_sources(observer, original) | module_sources(wrapper, original)
    sources |= {original / SOURCE, original / ABI, original / 'tools/disk_init_runtime.mk'}
    source_roles = {}
    for path in sorted(sources):
        relative = path.relative_to(original)
        if relative != Path('tools/disk_init_runtime.mk'):
            require(path.read_bytes() == (ROOT / relative).read_bytes(),
                    'Descriptor dependency differs from reviewed source: ' + str(relative))
        source_roles[str(relative)] = identity(path)
    inventory = native.workflow_inventory()
    require(TARGET in inventory['targets'] and target_recipe(original) == target_recipe(ROOT),
            'Descriptor current and original workflow roles differ')
    wrapper_sources = {str(path.relative_to(original)): identity(path) for path in (
        Path(wrapper.__file__), wrapper.MAKEFILE, original / OBSERVER, Path(wrapper.retained.__file__),
        Path(wrapper.candidate.__file__), Path(wrapper.selection.__file__))}
    selected = dict(schema=SCHEMA, runtime_selection=previous, original_root=str(original),
        original_target=TARGET, original_recipe=target_recipe(original), workflow=inventory,
        source_roles=source_roles, wrapper_sources=wrapper_sources,
        boot_graph=graph, boot_graph_library=library, boot_graph_object_bindings=objects,
        boot_graph_selector_shape='object-list', control_compiler=compiler, selection_adapter=identity(__file__),
        original_wrapper=identity(original / native.ORIGINAL_WRAPPER),
        original_observer=identity(original / OBSERVER), candidate_native_objects=102,
        original_main_required=True, validator_functions_replaced=False,
        guest_credit_transferred=False, runtime_qualified=False,
        actual_runtime102_guest_image_executed=False)
    selected['baseline_image'] = base['executable']['image']
    selected['protected_output_roots'] = sorted(set(protected_output_roots(built, base, selected)) |
        {str(original), str(Path(previous['source_roles']['candidate_verifier']['path']).parents[1])})
    return candidate, matrix, built, observer, selected


def source_inputs(candidate, matrix, built, runner, selected):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for row in (*selected['source_roles'].values(), *selected['wrapper_sources'].values()):
        result[row['path']] = row
    for path in (Path(__file__), Path(native.__file__), Path(trace.__file__), native.WORKFLOW, native.MAKEFILE):
        result[str(path.resolve())] = identity(path)
    return dict(sorted(result.items()))


def command(selected, python, output):
    original = Path(selected['original_root'])
    baseline = selected['runtime_selection']['baseline_report']['path']
    return [python, '-I', '-S', '-B', str(original / native.ORIGINAL_WRAPPER),
            '--profile', 'frozen-open', '--profile-report', baseline, '--',
            str(original / OBSERVER), '--runtime-report', baseline, '--output', str(output)]


def control_readback(observer, report, directory, selected):
    source = read(selected['source_roles'][SOURCE]).decode()
    require([row['label'] for row in report['compiled_controls']] == [c[0] for c in trace.CONTROLS],
            'Descriptor compiled-control catalog differs')
    results = []
    for row, (name, old, new) in zip(report['compiled_controls'], trace.CONTROLS, strict=True):
        trace.allocation_ranges(row['allocation_ranges'])
        require(source.count(old) == 1, 'Descriptor source mutation is ambiguous')
        expected_source = source.replace(old, new).encode()
        folder = directory / 'controls' / name
        part, linked = row['build']['native'], row['build']['linked']
        path = folder / (name + '.o')
        require(part['path'] == str(path) and linked['path'] == str(folder / (name + '.so')) and
                row['build']['link_command'] == ['ld', '-shared', '-z', 'noexecstack', '-o', linked['path'], str(path)] and
                (folder / (name + '.hepta')).read_bytes() == expected_source and
                row['source_sha256'] == part['source_sha256'] == trace.sha(expected_source) and
                part['compiler_sha256'] == selected['control_compiler']['sha256'] and
                type(part['empty_PATH_identical_compiles']) is int and part['empty_PATH_identical_compiles'] == 2,
                'Descriptor compiled-control source, compiler or artifact role differs')
        raw = path.read_bytes()
        require(trace.sha(raw) == part['object_sha256'], 'Descriptor control object changed')
        for ordinal in range(2):
            require((folder / (name + f'.compile-{ordinal}.stdout')).read_bytes() == raw,
                    'Descriptor two compiler outputs differ')
            (folder / (name + f'.compile-{ordinal}.stderr')).read_bytes()
        image = observer.runtime.elf(raw)
        text = image['sections']['.text']['data']
        library = observer.runtime.elf(read(linked))
        require(len(text) == part['text_bytes'] and trace.sha(text) == part['text_sha256'] and
                library['sections']['.text']['data'] == text and
                observer.runtime.native.unified.strict.abi_records(path) == part['abi'] and
                not (folder / 'link.stderr').read_bytes() and not (folder / 'link.stdout').read_bytes(),
                'Descriptor complete compiled or linked mutation body differs')
        before, after = trace.control_roots(observer.oracle, name)
        require(row['detected'] is True and type(row['status']) is int and row['status'] == 0 and
                row['outputs_sha256'] == [trace.sha(v) for v in after],
                'Descriptor mutation output hashes differ from independent field encoding')
        results.append(dict(name=name, source=identity(folder / (name+'.hepta')),
            native=identity(path), library=linked, compile_outputs_compared=2,
            independent_output_hash_oracle=True, complete_mutant_output_bytes_retained=False))
    return results


def check_original(observer, directory, selected):
    directory = Path(directory).resolve()
    report_path = directory / 'report.json'
    report = roles.strict_json(report_path.read_bytes())
    selection_path = directory.with_name(directory.name + '-selection.json')
    receipt = roles.strict_json(selection_path.read_bytes())
    wrapper_scope(receipt)
    baseline = selected['runtime_selection']['baseline_report']
    argv = command(selected, '/unused/python', directory)
    require(receipt['status'] == receipt['consumer_status'] == report['status'] == 'PASS' and
            receipt['schema'] == 'heptakernel.disk-init-runtime-profile-consumer.v1' and
            receipt['profile'] == 'frozen-open' and receipt['consumer'] == selected['original_observer'] and
            receipt['profile_report'] == receipt['runtime_report'] == baseline and
            receipt['consumer_report'] == identity(report_path) and receipt['output'] == str(directory) and
            receipt['native_linked_object_count'] == 101 and receipt['argv'] == argv[argv.index('--')+1:] and
            receipt['image'] == selected['baseline_image'] and
            receipt['argument_binding'] == dict(runtime_components={'runtime-report': baseline}, independent_input_reports={}) and
            receipt['source_inputs'] == selected['wrapper_sources'] and
            all(receipt[k] is True for k in ('original_consumer_main_executed', 'full_runtime_preflight_and_readback',
                'selection_restored', 'consumer_sources_and_argument_receipts_reread')) and
            all(receipt[k] is False for k in ('runtime_qualified', 'guest_credit_transferred',
                'validator_functions_replaced', 'historical_receipts_rewritten', 'consumer_artifact_manifest_modified')),
            'Descriptor original-main invocation or selection differs')
    require(report['schema'] == 'heptakernel.disk-init-descriptor-tables-host.v2' and
            report['runtime_report'] == baseline and report['actual_runtime_graph'] is True and
            report['native_graph'] == selected['boot_graph'] and report['random_seed'] == trace.SEED and
            type(report['actual_guest_executions']) is int and report['actual_guest_executions'] == 0 and
            report['privileged_activation_qualified'] is False and report['host_physical_provenance_claimed'] is False and
            report['full_linux_acceptance'] == 'HOLD', 'Descriptor original qualification scope differs')
    require(all(report[k] is True for k in ('complete_roots_and_canaries_compared', 'all256_targets_controlled',
            'all4200_initial_table_bytes_controlled', 'irq32_ist0_all_other_vectors_ist1',
            'distinct_rsp0_irq_and_ist1_fault_stacks', 'irq_stack_size_alignment_extent_and_overlap_refusals',
            'complete_gdt_bit_controls', 'loaded_native_text_unchanged')), 'Descriptor original live checks differ')
    expected_sources = {name: selected['source_roles'][name] for name in (SOURCE, ABI, OBSERVER, ORACLE)}
    require(report['source_inputs'] == expected_sources, 'Descriptor original source roles differ')
    for name, source in expected_sources.items():
        require(read(source) == (directory / 'inputs' / name).read_bytes(), 'Descriptor input snapshot differs')
    for row in receipt['source_inputs'].values():
        read(row)
    require(report['guards'] == dict(status='PASS', native_calls=9, readonly_requests=6, protected_shape_calls=3),
            'Descriptor original live guarded-child result differs')
    replay = trace.readback(observer.oracle, report, directory)
    controls = control_readback(observer, report, directory, selected)
    return dict(target=TARGET, original_report=identity(report_path), original_selection=identity(selection_path),
        original_native_calls=5482, original_guarded_child_calls=9, original_compiled_control_calls=6,
        actual_native_calls_in_original_main=5497, original_hia_compiler_executions=12,
        ordinary_control_linker_executions=6, payload_semantic_replay=replay,
        control_artifact_and_output_hash_readback=controls, original_live_guard_observations_preserved=True,
        complete_artifacts=native.census(directory), new_guest_executions=0,
        privileged_activation_qualified=False, runtime_qualified=False)
