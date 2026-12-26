#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read retained ordinary-native evidence against unchanged runtime102 objects."""
from __future__ import annotations
import gzip
import hashlib
from pathlib import Path
import re
import struct
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_retained_objects as objects
import disk_init_fault_controls_retained_start as start

ROOT = Path(__file__).resolve().parents[1]
CONSUMERS = native.CONSUMERS[:8]
require, identity, read = roles.require, roles.identity, roles.read_receipt
MASK = (1 << 64) - 1


def receipt_members(value):
    """Locate published receipt records without guessing an enclosing key."""
    if isinstance(value, dict):
        if {'path', 'bytes', 'sha256'} <= set(value):
            yield {key: value[key] for key in ('path', 'bytes', 'sha256')}
        for item in value.values():
            yield from receipt_members(item)
    elif isinstance(value, list):
        for item in value:
            yield from receipt_members(item)


def recipe(makefile, target):
    text = Path(makefile).read_text().replace('\\\n', ' ')
    found = re.findall(r'^' + re.escape(target) + r':[^\n]*\n((?:\t[^\n]*\n)+)', text, re.M)
    require(len(found) == 1, 'Retained native recipe is missing or ambiguous')
    return found[0]


def command_binding(argv, target, selection, directory):
    require(type(argv) is list and len(argv) > 4 and all(type(word) is str for word in argv) and
            Path(argv[0]).name == 'make' and Path(argv[0]).is_absolute() and
            argv[1:4] == ['-j1', '--no-print-directory', target], 'Original make invocation differs')
    values = {}
    for word in argv[4:]:
        key, separator, value = word.partition('=')
        require(separator == '=' and re.fullmatch('[A-Z][A-Z0-9_]*', key) and key not in values and value,
                'Original make variable is unsupported or repeated')
        require(key in {'PYTHON', 'HEPTA_COMPILER', 'QEMU', 'QEMU_BINARY', 'DISK_INIT_RUNTIME_PROFILE'} or
                key.endswith(('_OUTPUT', '_REPORT', '_COMPILER_DIR')), 'Original make variable role differs')
        require(key == 'DISK_INIT_RUNTIME_PROFILE' or Path(value).is_absolute(),
                'Original make tool or artifact pathname is not absolute')
        values[key] = value
    require(values['DISK_INIT_RUNTIME_PROFILE'] == 'frozen-open' and
            values['DISK_INIT_RUNTIME_REPORT'] == selection['runtime_selection']['baseline_report']['path'] and
            Path(values['PYTHON']).is_absolute(), 'Original make runtime or interpreter role differs')
    old_make = Path(selection['original_root']) / 'tools/disk_init_runtime.mk'
    old = recipe(old_make, target)
    require(old == recipe(ROOT / 'tools/disk_init_runtime.mk', target), 'Original native recipe changed')
    outputs = re.findall(r'--output\s+"\$\(([A-Z0-9_]+)\)"', old)
    require(len(outputs) == 1 and values[outputs[0]] == str(directory), 'Original make output role differs')
    return dict(command_arguments=len(argv), variable_assignments=len(values), original_makefile=identity(old_make),
        output_variable=outputs[0], output=str(directory), original_recipe_identical=True,
        original_profile='frozen-open', original_runtime_report=selection['runtime_selection']['baseline_report'])


def campaign_rows(receipt, selection, built):
    campaign = roles.strict_json(read(receipt))
    base = roles.strict_json(read(built['baseline']['report']))
    require(campaign['schema'] == 'heptakernel.baseline101.matrix83-execution.v1' and
            campaign['status'] in ('PASS', 'FAIL') and campaign['profile'] == 'frozen-open' and
            campaign['full_linux_acceptance'] == 'HOLD' and
            campaign['runtime_report'] == selection['runtime_selection']['baseline_report'] and
            campaign['runtime_image'] == base['executable']['image'] and
            campaign['source_root'] == selection['original_root'] and
            all(campaign[key] is True for key in ('baseline_image_unchanged', 'baseline_report_unchanged',
                                                'frozen_source_tracked_tree_unchanged')) and
            campaign['full_matrix_targets'] == campaign['selected_targets'] == 83,
            'Original campaign runtime, source or scope differs')
    names = [row['target'] for row in campaign['results']]
    require(len(names) == len(set(names)) == 83 and set(names) == set(selection['workflow']['targets']),
            'Original campaign target inventory differs')
    directory = Path(receipt['path']).parent
    result = []
    for row in CONSUMERS:
        target = row[0]
        original = next(item for item in campaign['results'] if item['target'] == target)
        require(original['status'] == 'PASS' and original['actual_make_execution'] is True and
                type(original['exit_code']) is int and original['exit_code'] == 0 and
                original['elapsed_seconds'] > 0 and campaign['started_unix'] <= original['started_unix'] <
                original['finished_unix'] <= campaign['finished_unix'], 'Retained native target did not complete')
        log_dir = directory / 'logs83' / target
        for key, filename in (('command_receipt', 'command.json'), ('stdout', 'stdout'), ('stderr', 'stderr')):
            require(original[key]['path'] == str(log_dir / filename), 'Retained make log path role differs')
            read(original[key])
        require(original['stderr']['bytes'] == 0, 'Retained native make command has diagnostics')
        argv = roles.strict_json(read(original['command_receipt']))
        make = recipe(Path(selection['original_root']) / 'tools/disk_init_runtime.mk', target)
        output_names = re.findall(r'--output\s+"\$\(([A-Z0-9_]+)\)"', make)
        require(len(output_names) == 1, 'Retained native output variable is ambiguous')
        selected = [word.split('=', 1)[1] for word in argv if word.startswith(output_names[0] + '=')]
        require(len(selected) == 1, 'Retained native output assignment is ambiguous')
        output = Path(selected[0])
        require(output.is_absolute() and output.is_relative_to(directory / 'targets' / target / 'build'),
                'Retained native output left its original target directory')
        bound = command_binding(argv, target, selection, output)
        candidates = [file for file in receipt_members(original['reports']) if file['path'] == str(output / 'report.json')]
        require(candidates and all(file == candidates[0] for file in candidates),
                'Original campaign lacks one unambiguous final native report receipt')
        result.append(dict(target=target, original_execution=original,
                           original_command_binding=bound, report=candidates[0]))
    return dict(original_campaign=receipt, original_campaign_status=campaign['status'],
        original_complete_83_target_qualification=campaign['complete_83_target_qualification'],
        original_source_head=campaign['source_head'], original_image=campaign['runtime_image'], results=result)


def receipts(value):
    """Reread nested original file identities without changing their path roles."""
    found = {}
    def visit(row):
        if isinstance(row, dict):
            if {'path', 'bytes', 'sha256'} <= set(row):
                file = {key: row[key] for key in ('path', 'bytes', 'sha256')}
                read(file)
                require(file['path'] not in found or found[file['path']] == file,
                        'Conflicting retained file identities')
                found[file['path']] = file
            for item in row.values():
                visit(item)
        elif isinstance(row, list):
            for item in row:
                visit(item)
    visit(value)
    return dict(sorted(found.items()))


def callback_transport(rows, frames, counts):
    """Replay every saved payload; the old trace does not contain guard bytes."""
    require(tuple(frames) == (0, 1, 255, 65535, 0xffffffff, 1 << 32, (1 << 32) + 1,
            (1 << 47) - 1, 1 << 47, (1 << 63) - 1, 1 << 63, MASK) and
            tuple(counts) == (0, 1, MASK - 1, MASK), 'Original callback case domain changed')
    wanted = [(frame, count, repeat) for frame in frames for count in counts for repeat in (0, 1)]
    require(type(rows) is list and len(rows) == len(wanted) == 96,
            'Retained callback transport case inventory differs')
    previous = None
    for row, case in zip(rows, wanted, strict=True):
        require(set(row) == {'frame', 'initial_count', 'repeat', 'expected_callback_rsp', 'returned',
                'before_runtime', 'before_slot', 'after_runtime', 'after_slot'} and
                all(type(row[key]) is int for key in ('frame', 'initial_count', 'repeat',
                    'expected_callback_rsp', 'returned')) and
                (row['frame'], row['initial_count'], row['repeat']) == case,
                'Retained callback transport case ordering or scalar type differs')
        frame, count, repeat = case
        rsp = row['expected_callback_rsp']
        require(0 < rsp <= MASK and rsp % 16 == 0 and row['returned'] == 0,
                'Retained callback stack observation or full-width result differs')
        before = bytes.fromhex(row['before_runtime'])
        slot = bytes.fromhex(row['before_slot'])
        require(len(before) == 512 and len(slot) == 8, 'Retained callback root extent differs')
        if repeat:
            require(previous is not None and (before, slot) == previous,
                    'Retained callback reused allocation does not continue its prior output')
        else:
            require(struct.unpack_from('<Q', before, 32)[0] == count,
                    'Retained callback initial count differs')
        after = bytearray(before)
        struct.pack_into('<Q', after, 16, 12)
        struct.pack_into('<Q', after, 32, (struct.unpack_from('<Q', before, 32)[0] + 1) & MASK)
        struct.pack_into('<Q', after, 184, rsp)
        struct.pack_into('<Q', after, 192, frame)
        expected = (bytes(after), struct.pack('<Q', frame))
        require((bytes.fromhex(row['after_runtime']), bytes.fromhex(row['after_slot'])) == expected,
                'Retained callback full payload or untouched bytes differ')
        previous = expected
    return dict(calls_reread=96, reused_allocations_reread=48, payload_bytes_replayed=49920,
        full_width_scalars_replayed=True, wrapped_count_replayed=True,
        guard_bytes_replayed=0, random_seed_reconstructed=False, extra_native_executions=0)


def original_module(script, selection, report):
    root = Path(selection['original_root'])
    relative = 'tests/' + script
    expected = selection['source_roles'][relative]
    require(report['source_inputs'][relative] == expected and
            read(expected) == (ROOT / relative).read_bytes(), 'Retained observer source role changed')
    module = roles.load_module('_fault_controls_retained_' + Path(script).stem, expected['path'])
    require(Path(module.__file__).resolve() == root / relative and module.ROOT == root,
            'Retained observer imported another root')
    return module


def protected_replay(module, report):
    saved = roles.strict_json(read(report['protected_trace']))
    require(saved == report['protected_shapes'] and saved['status'] == 'PASS' and
            saved['native_calls'] == 19 and saved['all_payload_pointers_inaccessible'] is True and
            saved['aliased_valid_roots_qualified'] is False,
            'Retained inaccessible-payload shape evidence differs')
    require([tuple(row['lengths']) for row in saved['cases']] == module.shape_cases() and
            len(saved['cases']) == 19, 'Retained protected shape catalog differs')
    attempts = [roles.strict_json(line) for line in read(report['protected_attempts']).splitlines()]
    require(len(attempts) == 38, 'Retained protected attempt inventory differs')
    callback = 'callback_observe' in Path(module.__file__).name
    fields = ('lengths', 'frame', 'callback_rsp') if callback else ('lengths',)
    for i, row in enumerate(saved['cases']):
        require(row['result'] == MASK - 21 and
                (not callback or (row['frame'] == MASK and row['callback_rsp'] == 1 << 63)),
                'Retained inaccessible-payload refusal differs')
        require(attempts[2 * i] == dict({key: row[key] for key in fields}, stage='before_call') and
                attempts[2 * i + 1] == dict(row, stage='returned'),
                'Retained protected call and return journal differs')
    child = Path(report['protected_trace']['path']).with_name('protected-child.stdout')
    require(roles.strict_json(child.read_bytes()) == saved, 'Retained protected child output differs')
    return dict(calls_reread=19, journal_rows_reread=38, child_output=identity(child),
        extra_native_executions=0, new_host_faults=0)


def primary_scope(script, primary):
    fixed = {
        'test_disk_init_paging_start.py': dict(original_graph_coordinator_calls=94,
            controlled_graph_coordinator_calls=107, original_provider_admitted_calls=83,
            observed_controlled_import_calls=96, original_graph_shape_refusals=11,
            controlled_graph_shape_refusals=11, compiled_control_calls=17),
        'test_disk_init_anon_start.py': dict(production_coordinator_calls=107,
            observed_controlled_import_calls=96, shape_refusals=11, compiled_control_calls=16),
        'test_disk_init_exit_publish.py': dict(guarded_original_calls=219,
            guarded_shape_refusals=19, boundary_replays=8, compiled_control_calls=22),
    }.get(script, {})
    require(all(type(primary[key]) is int and primary[key] == value for key, value in fixed.items()),
            'Original retained closed case totals differ')


def publication_catalog(module, report):
    script = Path(module.__file__).name
    required = {'publication_probes', 'compiled_order_controls', 'publication_probe_readback',
                'protected_trace', 'protected_shapes', 'protected_attempts', 'seed'}
    require(required <= set(report), 'Retained publication or protected-case evidence is missing')
    original_names = (['original-' + kind for kind in module.ORDER_KINDS]
        if script == 'test_disk_init_callback_observe.py' else
        ['original-process-number-read', 'original-runtime-number-write'])
    control_names = [item[0] for item in module.order_controls()]
    require([item['name'] for item in report['publication_probes']] == original_names and
            [item['name'] for item in report['compiled_order_controls']] == control_names and
            [item['probe']['name'] for item in report['compiled_order_controls']] == control_names,
            'Retained publication probe catalog is incomplete or repeated')


def transport_catalog(module, saved):
    script = Path(module.__file__).name
    require(script in ('test_disk_init_exit_publish_transport.py', 'test_disk_init_fault_publish_transport.py'),
            'Unknown retained transport catalog')
    seed = bytes.fromhex(saved['seed'])
    require(len(seed) == 32, 'Retained transport seed extent differs')
    original = [row[0] for row in module.cases(seed)]
    require(len(original) == 212, 'Original transport case generator changed')
    expected = original + [dict(replay_of=index) for index in (0, 8, 80, 211)]
    rows = saved['calls']
    refused_count = 11 if 'exit_publish' in script else 15
    require([row['kind'] for row in rows] == ['transport'] * 216 + ['shape-refusal'] * refused_count and
            [row['case'] for row in rows[:216]] == expected,
            'Retained transport primary or replay catalog differs')
    if 'exit_publish' in script:
        shapes = module.refusal_shapes()
    else:
        require(module.SIZES == (208, 256, 512), 'Original fault transport root geometry changed')
        shapes = []
        for index, size in enumerate(module.SIZES):
            for declared in (0, size - 1, size + 1, size + 8):
                lengths = list(module.SIZES)
                lengths[index] = declared
                shapes.append(tuple(lengths))
        shapes.extend(((207, 255, 511), (216, 264, 520), (0, 0, 0)))
    require(len(shapes) == len(set(shapes)) == refused_count and
            [tuple(row['declared']) for row in rows[216:]] == shapes,
            'Retained transport refusal catalog differs')
    total = 0
    for index, (row, lengths) in enumerate(zip(rows[216:], shapes, strict=True)):
        require(row['returned'] == MASK - 21 and all(type(size) is int for size in row['declared']),
                'Retained transport refusal status or scalar type differs')
        require(len(row['before']) == len(row['after']) == len(module.SIZES),
                'Retained transport refusal root count differs')
        for root, (required, declared, before, after) in enumerate(zip(module.SIZES, lengths,
                row['before'], row['after'], strict=True)):
            payload = hashlib.shake_256(seed + b'refusal' + struct.pack('<QQ', index, root)).digest(max(required, declared))
            guarded = module.GUARD + payload + module.GUARD
            require(bytes.fromhex(before) == bytes.fromhex(after) == guarded,
                    'Retained transport refusal seeded payload or guard differs')
            total += len(guarded)
    return dict(ordinary_case_catalog=212, reused_outputs=4, exact_refusal_shapes=refused_count,
                refusal_guarded_bytes_replayed=total, extra_native_executions=0)


def semantic_replay(row, report, selection, module=None):
    target, script, _ = row
    module = original_module(script, selection, report) if module is None else module
    result = {'native_objects_and_compiler_controls': objects.check(module, report)}
    if script in ('test_disk_init_paging_start.py', 'test_disk_init_anon_start.py'):
        result['closed_start_catalog'] = start.check(module, report)
    if script == 'test_disk_init_callback_observe_transport.py':
        result['primary'] = callback_transport(roles.strict_json(read(report['traces'])), module.FRAMES, module.COUNTS)
        require(module.fixture_source() == read(report['fixture_source']), 'Retained callback fixture source changed')
        library = report['library']['path']
        parsed = module.runtime.elf(read(report['library']))
        symbols = {name: part['value'] for name, part in parsed['symbols'].items()}
        part = roles.strict_json(read(report['native_report']))
        require(report['native_object'] == part['caller'] and
                module.native.text_bindings({module.native.EXPORT: part['caller']}, library) == report['native_binding'] and
                module.runtime.callback_observe_binding(library, library, symbols) == report['production_transport_binding'],
                'Retained callback complete native text or production transport differs')
        require(report['native_entries'] == report['normal_host_returns'] == 96 and
                report['payload_bytes_compared'] == 49920 and report['reused_allocations'] == 48,
                'Retained callback original count fields differ')
    else:
        trace_key = 'traces' if script.endswith('_transport.py') else 'trace'
        expected_key = 'saved_replay' if trace_key == 'traces' else 'independent_trace_readback'
        raw_trace = read(report[trace_key])
        if trace_key == 'traces':
            result['closed_transport_catalog'] = transport_catalog(module, roles.strict_json(gzip.decompress(raw_trace)))
        result['primary'] = module.verify_saved(report[trace_key]['path'])
        require(result['primary'] == report[expected_key], 'Original retained trace replay differs: ' + target)
        require(result['primary'].get('native_calls_added', result['primary'].get('extra_native_executions')) == 0,
                'Original saved reader acquired native execution credit')
        primary_scope(script, result['primary'])
    if script in ('test_disk_init_callback_observe.py', 'test_disk_init_exit_publish.py'):
        publication_catalog(module, report)
        seed = read(report['seed'])
        require(len(seed) == 32, 'Retained publication seed extent differs')
        probes = [module.verify_publication_probe(item, seed) for item in report['publication_probes']]
        probes += [module.verify_publication_probe(item['probe'], seed) for item in report['compiled_order_controls']]
        require(probes == report['publication_probe_readback'] and
                len(probes) == (8 if 'callback_observe' in script else 5),
                'Retained publication order replay differs')
        result['publication_order'] = probes
        result['inaccessible_payload_shapes'] = protected_replay(module, report)
    return result


def check_report(row, receipt, selection):
    report = roles.strict_json(read(receipt))
    target, script, arguments = row
    require(row in CONSUMERS and report['status'] == 'PASS' and report['runtime_qualified'] is False and
            report['full_linux_acceptance'] == 'HOLD' and report['guest_executions'] == 0,
            'Retained native report scope differs')
    if 'privileged_operations' in report:
        require(report['privileged_operations'] is False, 'Retained component contains privileged operations')
    for key in ('privileged_calls', 'privileged_host_executions',
                'actual_privileged_provider_calls', 'original_privileged_provider_calls'):
        if key in report:
            require(type(report[key]) is int and report[key] == 0, 'Retained native report contains privileged executions')
    for option, role in arguments.items():
        require(report[option.replace('-', '_')] == selection['components'][role],
                'Retained native report selected another component')
    original, directory = Path(selection['original_root']), Path(receipt['path']).parent
    require(Path(receipt['path']) == directory / 'report.json', 'Retained report pathname role differs')
    module = original_module(script, selection, report)
    transport = script.endswith('_transport.py')
    ambient_inventory = script in ('test_disk_init_paging_start.py', 'test_disk_init_anon_start.py')
    if ambient_inventory:
        # The immutable campaign index binds the producer's then-loaded
        # module inventory. This reader has a different interpreter state.
        paths = {Path(module.__file__).resolve(), module.DOUBLE, *module.native.source_paths()}
        if script == 'test_disk_init_paging_start.py':
            paths.update((Path(module.architectural.__file__).resolve(),
                          module.architectural.ABI, module.architectural.SOURCE))
    elif not transport:
        paths = module.source_paths()
    elif script == 'test_disk_init_callback_observe_transport.py':
        paths = [Path(module.__file__), module.runtime.BOOT, original / 'tools/build_disk_init_runtime.py']
    else:
        paths = [Path(module.__file__), module.BOOT, module.ABI]
    required_sources = {str(Path(path).relative_to(original)) for path in paths}
    published_sources = set(report['source_inputs'])
    require(required_sources <= published_sources if ambient_inventory else required_sources == published_sources,
            'Retained original complete source inventory differs')
    for relative, source in report['source_inputs'].items():
        path = (original / relative).resolve()
        require(path.is_relative_to(original) and source['path'] == str(path) and
                read(source) == (ROOT / relative).read_bytes(), 'Retained native source differs from reviewed implementation')
        snapshot = directory / 'inputs' / relative
        if not transport:
            require(snapshot.is_file(), 'Retained original source snapshot is missing')
            require(snapshot.read_bytes() == read(source), 'Retained native source snapshot differs')
    original_files = receipts(report)
    unpublished = None
    if 'artifact_manifest' in report:
        manifest = roles.strict_json(read(report['artifact_manifest']))
        for relative, file in manifest.items():
            require(file['path'] == str(directory / relative) and
                    (directory / relative).resolve().is_relative_to(directory), 'Retained artifact manifest escaped its root')
            if relative == 'report.json':
                # This exact original main writes artifacts.json before its final
                # PASS report. Bind the current final report to the campaign index;
                # preserve the old prepublication identity without claiming bytes.
                require(script == 'test_disk_init_callback_observe.py' and file != receipt and
                        set(file) == {'path', 'bytes', 'sha256'},
                        'Unexpected retained prepublication report receipt')
                unpublished = file
                continue
            read(file)
    before = native.census(directory)
    replay = semantic_replay(row, report, selection, module)
    require(native.census(directory) == before, 'Saved native reader changed retained artifacts')
    require(receipts(report) == original_files, 'Saved native reader changed an original input')
    return dict(target=target, original_report=receipt, complete_artifacts=before,
        original_file_receipts=original_files, saved_semantic_readback=replay,
        source_inventory_binding=dict(published_original_sources=len(published_sources),
            required_static_sources=len(required_sources),
            original_campaign_index_binds_complete_inventory=True,
            ambient_import_inventory_reconstructed=False),
        original_counts={key: value for key, value in report.items() if type(value) is int and
            any(part in key for part in ('calls', 'entries', 'returns', 'cases', 'variants'))},
        new_native_calls=0, new_guest_executions=0, new_compiler_executions=0,
        original_main_reexecuted=False, original_guard_observations_preserved=True,
        original_manifest_prepublication_report=unpublished,
        prepublication_report_bytes_reconstructed=False,
        full_original_campaign_reexecuted=False, full_linux_acceptance='HOLD')
