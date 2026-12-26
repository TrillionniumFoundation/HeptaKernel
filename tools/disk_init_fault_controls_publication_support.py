#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply the original publication binding controls to the actual runtime102 ELF pair."""
from __future__ import annotations
import copy
import hashlib
from pathlib import Path
import re
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native

ROOT = Path(__file__).resolve().parents[1]
KINDS = ('callback_observe', 'exit_publish', 'fault_publish')
COUNTS = dict(callback_observe=44, exit_publish=53, fault_publish=37)
TARGETS = ['test-disk-init-' + name.replace('_', '-') + '-binding' for name in KINDS]
require, identity, read = roles.require, roles.identity, roles.read_receipt


def select(report_path):
    candidate, matrix, built, selected = native.select(report_path)
    original = Path(selected['original_root'])
    modules, sources, recipes = {}, {}, {}
    make = native.MAKEFILE.read_text().replace('\\\n', ' ')
    for kind, target in zip(KINDS, TARGETS, strict=True):
        relative = 'tests/test_disk_init_' + kind + '_runtime_binding.py'
        path = original / relative
        require(path.read_bytes() == (ROOT / relative).read_bytes(),
                'Original publication observer differs: ' + kind)
        module = roles.load_module('_fault_controls_publication_' + kind, path)
        require(module.ROOT == original and module.runtime is candidate.runtime,
                'Publication observer imported another source root')
        modules[kind], sources[relative] = module, identity(path)
        found = re.findall(r'^' + re.escape(target) + r':[^\n]*\n((?:\t[^\n]*\n)+)', make, re.M)
        require(target in selected['workflow']['targets'] and len(found) == 1 and
                re.search(r'\$\(disk_init_runtime_consumer\)\s+' + re.escape(relative) + r'(?:\s|$)', found[0]) and
                found[0].count('--runtime-report "$(disk_init_runtime_report)"') == 1,
                'Original publication target recipe changed')
        old = (original / 'tools/disk_init_runtime.mk').read_text().replace('\\\n', ' ')
        old_found = re.findall(r'^' + re.escape(target) + r':[^\n]*\n((?:\t[^\n]*\n)+)', old, re.M)
        require(old_found == found, 'Original publication recipe differs from reviewed recipe')
        recipes[target] = found[0]
    selection = dict(native_selection=selected, original_observer_sources=sources,
        original_target_recipes=recipes, selected_targets=TARGETS, expected_rejected_controls=COUNTS,
        original_consumer_mains_executed=False, unchanged_original_binding_functions_used=True,
        old_runtime_verifier_used_on_candidate=False, original_verifier_functions_replaced=False,
        all_changed_images_unexecuted=True)
    return candidate, matrix, built, modules, selection


def source_inputs(candidate, matrix, built, selection, runner):
    # Import every observer in select() before the ambient source census.
    result = native.source_inputs(candidate, matrix, built, runner, selection['native_selection'])
    for row in selection['original_observer_sources'].values():
        result[row['path']] = row
    result[str(Path(__file__).resolve())] = identity(__file__)
    return dict(sorted(result.items()))


def input_snapshots(sources, snapshots, output):
    output = Path(output)
    require(output.is_absolute() and output.resolve() == output and set(sources) == set(snapshots),
            'Publication snapshot inventory or output role differs')
    for index, (name, receipt) in enumerate(sources.items()):
        expected = output / 'inputs' / ('%04d-%s' % (index, Path(name).name))
        require(snapshots[name]['path'] == str(expected), 'Publication frozen snapshot path role differs')
        require(read(receipt) == read(snapshots[name]), 'Publication source snapshot changed')


def candidate_binding(kind, binding):
    result = copy.deepcopy(binding)
    if kind == 'fault_publish':
        require(result['architecture_capture_and_control_reads_remain_in_assembly'] is True,
                'Original fault publisher contract changed')
        result['architecture_capture_and_control_reads_remain_in_assembly'] = False
        result['architecture_frame_capture_remains_in_assembly'] = True
        result['control_register_capture_owned_by_hia'] = True
    return result


def positive(kind, module, built):
    require(kind in KINDS, 'Unknown publication component')
    base = roles.strict_json(read(built['baseline']['report']))
    owner, runtime = module.owner, module.runtime
    layer = getattr(module, kind + '_layer')(base['native'])
    owner.verify_build(layer)
    count = dict(callback_observe=90, exit_publish=89, fault_publish=88)[kind]
    previous = owner.read_preserved_runtime(layer)
    require(layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == count and
            previous['linked_object_count'] == count - 1 and
            layer['object_paths'][:count - 1] == previous['object_paths'] and
            layer['object_sha256'][:count - 1] == previous['object_sha256'] and
            layer['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [1],
            'Publication predecessor graph differs')
    component = layer[kind]
    gate = component['graph']['prelink']
    require(tuple(gate[key] for key in ('objects', 'records', 'relocations', 'object_capacity', 'code')) ==
            (1, 1, 0, 24, 0), 'Publication graph gate differs')
    paths = [Path(built['executable'][key]['path']) for key in ('linked', 'image')]
    physical = built['physical_binding']
    symbols = physical['symbols']
    binding = getattr(runtime, kind + '_binding')(*paths, symbols)
    require(candidate_binding(kind, binding) ==
            built['physical_transport']['complete_physical_and_transport_bindings'][kind],
            'Actual candidate publication transport differs')
    require(runtime.physical_binding(paths[0]) == physical, 'Candidate physical graph differs')
    images = [runtime.elf(read(built['executable'][key])) for key in ('linked', 'image')]
    graphs = [getattr(owner, kind + '_graph_text_binding')(layer, image) for image in images]
    require([image['bits'] for image in images] == [64, 32] and graphs[0] == graphs[1] and
            set(graphs[0]) == {owner.EXPORT}, 'Complete publication code or metadata differs between ELF containers')
    graph = graphs[0][owner.EXPORT]
    require(graph['text_bytes'] == component['caller']['text_bytes'] and
            graph['metadata_bytes'] > 0 and len(graph['abi_records']) == 1 and not graph['relocations'],
            'Publication ordinary-native graph extent differs')
    whole = built['executable']['executable_binding']['images'][0]['native']
    objects = native.bind_component(component, kind + '_report', whole)
    require(len(objects) == 1 and all(row['full_object_bytes_equal'] for row in objects),
            'Publication component is outside the actual candidate image')
    stack = built['stack_proofs']['syscall']
    fault = built['stack_proofs']['fault']
    require(stack['status'] == fault['status'] == 'PASS' and
            stack['native_regions'] == fault['native_regions'] == 102 and
            stack['configured_stack_bytes'] == 262144 and fault['configured_stack_bytes'] == 16384,
            'Publication candidate stack proof differs')
    result = dict(target=TARGETS[KINDS.index(kind)], original_layer_native_objects=count,
        original_provider_objects=count - 1, production_transport=candidate_binding(kind, binding),
        complete_native_graph=graphs[0], whole_object_bindings=objects,
        candidate_syscall_stack=stack, candidate_fault_stack=fault)
    if kind == 'callback_observe':
        views = runtime.callback_observe_physical_views(symbols, physical['allocated_load_segments'], physical['resident_roots'])
        require(views == physical['native_callback_observe_containment'] and
                views['all_four_active_stacks_excluded'] and views['new_resident_roots'] == 0 and
                stack['actual_callback_kind'] == 'hia-callback-observe-v1' and
                stack['initial_stack_bytes'] == 224 and
                stack['callback']['observer_scalar_frame'] == symbols['syscall_top'] - 160 and
                stack['callback']['observer_scalar_rsp'] == symbols['syscall_top'] - 224,
                'Candidate callback root or stack relationship differs')
        result['physical_views'] = views
    elif kind == 'exit_publish':
        require(binding['root_bytes'] == [32, 512] and
                binding['terminal_selection_kind'] == 'hia-callback-dispatch-v1' and
                binding['terminal_selection_site'] == symbols['callback_dispatch_action_site'] and
                binding['terminal_selection_status_bits'] == binding['coordinator_status_bits'] == 64 and
                binding['complete_bridge_status_transported'] is True and
                binding['terminal_bridge_status_bits'] == 32 and binding['terminal_bridge_status'] == 16 and
                binding['process_address'] == symbols['system_context'] + 79280 == symbols['frame_bridge_context'] + 13680,
                'Candidate terminal selection or process publication differs')
    else:
        require(binding['root_bytes'] == [208, 256, 512] and
                binding['control_word_order'] == ['cr2', 'cr3', 'cr0', 'cr4'] and
                binding['capture_address'] == symbols['fault_top'] - 208 and
                binding['restored_fault_rsp'] == symbols['fault_top'] - 176 and
                binding['temporary_stack_bytes_released'] == 32 and binding['diagnostic_bits'] == 64 and
                binding['diagnostic_forwarded_unchanged_to_fatal_status'] is True,
                'Candidate fault publisher transport differs')
    return layer, images, graph, result


def plan(kind, symbols, graph, layer, output):
    """Closed catalogs from the three original binding tests: 44 + 53 + 37."""
    require(kind in KINDS, 'Unknown publication control kind')
    s, result = symbols, []
    def add(name, mode, **fields):
        result.append(dict(name=name, mode=mode, **fields))
    predecessor = dict(callback_observe='preserved_exit_publish_runtime_report',
        exit_publish='preserved_fault_publish_runtime_report', fault_publish='preserved_paging_start_runtime_report')[kind]
    if kind == 'callback_observe':
        for name, field, value in (('predecessor-digest', 'sha256', '0' * 64),
                ('predecessor-size', 'bytes', layer[predecessor]['bytes'] + 1),
                ('predecessor-path', 'path', str(Path(output) / 'missing.json'))):
            add(name, 'layer', fields=[predecessor, field], value=value)
        site = s['callback_observe_arguments_site']
        targets = [('saved-register-prefix', s['syscall_callback']), ('frame-full-width', site),
            ('rsp-full-width', site + 3), ('runtime-base', site + 9), ('runtime-length', site + 14),
            ('captured-slot-base', site + 21), ('captured-slot-length', site + 26),
            ('native-target', s['callback_observe_call_site'] + 1),
            ('full-status-width', s['callback_observe_call_return']), ('status-branch', s['callback_observe_call_return'] + 5)]
        graph_points = [('native-text', '.text', graph['text_base'], False),
            ('native-metadata', '.hia.abi', graph['metadata_offset'] + graph['metadata_bytes'] - 1, True)]
        symbols_only = ('syscall_callback', 'boot_flow_end', 'callback_observe_arguments_site',
            'callback_observe_call_site', 'callback_observe_call_return', 'callback_observe_guard_return', 'bridge_arguments_site')
    else:
        for name, fields, value in (('predecessor-sha', [predecessor, 'sha256'], '0' * 64),
                ('predecessor-size', [predecessor, 'bytes'], 1),
                ('unchecked-predecessor', [kind + '_predecessor_storage'], 'unchecked')):
            add(name, 'layer', fields=fields, value=value)
        site, returned = s[kind + '_arguments_site'], s[kind + '_call_return']
        if kind == 'exit_publish':
            bridge = s['callback_dispatch_action_site']
            targets = [('process-register', site + 2), ('process-address', site + 3), ('process-length', site + 8),
                ('runtime-register', site + 14), ('runtime-address', site + 15), ('runtime-length', site + 20),
                ('native-call-target', s['exit_publish_call_site'] + 1), ('guard-width', returned),
                ('guard-condition', returned + 4), ('guard-target', returned + 5),
                ('terminal-status', bridge + 3), ('terminal-condition', bridge + 4), ('terminal-target', bridge + 5),
                ('terminal-cli', s['exit_publish_guard_return']), ('terminal-hlt', s['process_halt']),
                ('terminal-loop', s['process_halt'] + 1)]
            graph_points = [('native-first-byte', '.text', graph['text_base'], False),
                ('native-last-byte', '.text', graph['text_base'] + graph['text_bytes'] - 1, False),
                ('metadata-first-byte', '.hia.abi', graph['metadata_offset'], True),
                ('metadata-last-byte', '.hia.abi', graph['metadata_offset'] + graph['metadata_bytes'] - 1, True)]
            symbols_only = ('exit_publish_arguments_site', 'exit_publish_call_site', 'exit_publish_call_return',
                'exit_publish_guard_return', 'process_state', 'exec_fetch_context', 'syscall_top', 'syscall_stack',
                'frame_bridge_context', 'frame_bridge_context_end')
        else:
            targets = [('capture-register', site + 2), ('capture-length', site + 4),
                ('record-address', site + 11), ('record-length', site + 16),
                ('runtime-address', site + 23), ('runtime-length', site + 29),
                ('native-call-target', s['fault_publish_call_site'] + 1), ('restore-register', returned + 2),
                ('restore-extent', returned + 3), ('fatal-cli', s['fatal_status'])]
            graph_points = [('native-first-byte', '.text', graph['text_base'], False),
                ('native-last-byte', '.text', graph['text_base'] + graph['text_bytes'] - 1, False),
                ('native-metadata', '.hia.abi', graph['metadata_offset'] + graph['metadata_bytes'] - 1, True)]
            symbols_only = ('fault_publish_arguments_site', 'fault_publish_call_site', 'fault_publish_call_return',
                'fault_publish_restore_return', 'fault_record', 'exec_fetch_context', 'fault_top', 'fault_stack')
    for index, bits in enumerate((64, 32)):
        for name, address in targets:
            add(str(bits) + '-' + name, 'image', image_index=index, bits=bits, section='.text',
                location=address, section_relative=False, checker='transport')
        for name, section, address, relative in graph_points:
            add(str(bits) + '-' + name, 'image', image_index=index, bits=bits, section=section,
                location=address, section_relative=relative, checker='native-graph')
    for name in symbols_only:
        add('symbol-' + name, 'symbol', symbol=name, delta=1 if kind == 'callback_observe' else 8)
    if kind == 'callback_observe':
        for name in ('runtime_state', 'exec_fetch_context', 'exec_fetch_context_end', 'captured_frame', 'user_context_end'):
            add('physical-' + name, 'physical-symbol', symbol=name, delta=8)
        for name, size in (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144)):
            add('overlap-' + name, 'physical-stack', stack=name, bytes=size)
        add('executable-writable-root', 'physical-permissions')
    require(len(result) == len({row['name'] for row in result}) == COUNTS[kind],
            'Publication control catalog is incomplete or repeated')
    return result


def image_mutation(raw, image, control):
    require(image['bits'] == control['bits'], 'Publication control ELF format differs')
    section = image['sections'][control['section']]
    relative = control['location'] if control['section_relative'] else control['location'] - section['address']
    require(section['type'] == 1 and section['size'] > 0 and 0 <= relative < section['size'] and
            0 <= section['offset'] <= section['offset'] + section['size'] <= len(raw),
            'Publication mutation leaves its complete file-backed section')
    offset = section['offset'] + relative
    changed = raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset + 1:]
    return changed, dict(file_offset=offset, address=section['address'] + relative,
        original_byte=raw[offset], changed_byte=changed[offset], complete_file_bytes_compared=len(raw),
        all_other_file_bytes_identical=True, changed_image_executions=0)


def control_file(path, expected, create):
    path = Path(path)
    require(not path.is_symlink(), 'Publication control artifact is a symbolic link')
    if create:
        with path.open('xb') as stream:
            stream.write(expected)
    raw = path.read_bytes()
    require(raw == expected, 'Publication control changed outside its declared single byte')
    return dict(path=str(path.resolve(strict=True)), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def rejected(action):
    try:
        action()
    except (AssertionError, KeyError, ValueError) as error:
        return type(error).__name__
    raise ValueError('Publication mutation was accepted')


def controls(kind, module, built, layer, images, graph, directory, *, create):
    directory = Path(directory)
    if create:
        directory.mkdir(parents=True, exist_ok=False)
    physical, runtime, owner = built['physical_binding'], module.runtime, module.owner
    symbols = physical['symbols']
    paths = [Path(built['executable'][key]['path']) for key in ('linked', 'image')]
    originals = [read(built['executable'][key]) for key in ('linked', 'image')]
    transport = getattr(runtime, kind + '_binding')
    graph_check = getattr(owner, kind + '_graph_text_binding')
    result = []
    for control in plan(kind, symbols, graph, layer, directory):
        mode, extra = control['mode'], {}
        if mode == 'layer':
            changed = copy.deepcopy(layer)
            target = changed
            for field in control['fields'][:-1]:
                target = target[field]
            target[control['fields'][-1]] = control['value']
            action = lambda: owner.read_preserved_runtime(changed)
        elif mode == 'image':
            index = control['image_index']
            raw, proof = image_mutation(originals[index], images[index], control)
            path = directory / (control['name'] + '.elf')
            extra = dict(artifact=control_file(path, raw, create), mutation=proof)
            pair = list(paths)
            pair[index] = path
            action = (lambda: transport(*pair, symbols)) if control['checker'] == 'transport' else (
                lambda: graph_check(layer, runtime.elf(path.read_bytes())))
        elif mode == 'symbol':
            changed = dict(symbols)
            changed[control['symbol']] += control['delta']
            action = lambda: transport(*paths, changed)
        else:
            changed, loads = dict(symbols), copy.deepcopy(physical['allocated_load_segments'])
            if mode == 'physical-symbol':
                changed[control['symbol']] += control['delta']
            elif mode == 'physical-stack':
                changed[control['stack'] + '_stack'] = symbols['runtime_state']
                changed[control['stack'] + '_top'] = symbols['runtime_state'] + control['bytes']
            else:
                require(mode == 'physical-permissions', 'Unknown publication mutation mode')
                require(any(row['flags'] == 6 for row in loads), 'No writable load to mutate')
                for row in loads:
                    if row['flags'] == 6:
                        row['flags'] = 7
            action = lambda: runtime.callback_observe_physical_views(changed, loads, physical['resident_roots'])
        exception = rejected(action)
        if mode == 'image':
            require(read(extra['artifact']) == raw, 'Publication control changed while its checker ran')
        result.append(dict(control, status='REJECT', exception=exception, executed=False, **extra))
    # A passing unmodified subject must bracket every group of static negatives.
    require(positive(kind, module, built)[3]['complete_native_graph'] == {owner.EXPORT: graph},
            'Original publication graph changed during controls')
    return result
