# SPDX-License-Identifier: GPL-2.0-only
"""Bind original cold-built boot-memory objects and raw observations to runtime102."""
import json
from pathlib import Path
import re
import subprocess

import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_descriptors_support as boot
import disk_init_fault_controls_boot_memory_trace as trace

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'test-native-disk-boot-memory'
MAKEFILE = 'tools/disk_boot_memory.mk'
require, identity, read = roles.require, roles.identity, roles.read_receipt
INVENTORY_SCRIPT = '''import importlib.util,json,pathlib,sys
path=pathlib.Path(sys.argv[1]).resolve()
spec=importlib.util.spec_from_file_location("_original_boot_memory_inventory",path)
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
print(json.dumps({str(p):module.build.identity(p) for p in module.build.memory_source_paths()},sort_keys=True))
'''


def recipe(root):
    text = (Path(root) / MAKEFILE).read_text().replace('\\\n', ' ')
    matches = re.findall(r'^' + TARGET + r':([^\n]*)\n((?:\t[^\n]*\n)+)', text, re.M)
    wanted = '$(PYTHON) -B tests/test_disk_boot_memory.py --core-compiler "$(HEPTA_COMPILER)" ' + \
        '--views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" ' + \
        '--disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" --output "$(NATIVE_DISK_BOOT_MEMORY_OUTPUT)"'
    require(len(matches) == 1 and not matches[0][0].strip() and ' '.join(matches[0][1].split()) == wanted,
            'Original direct cold-build recipe changed')
    return dict(prerequisites=[], command=wanted)


def select(path):
    candidate, matrix, built, prior = roles.select(path)
    original = candidate.BASELINE_ROOT.resolve()
    require((original / trace.ORIGINAL[0]).read_bytes() == (ROOT / trace.ORIGINAL[0]).read_bytes(),
            'Original boot-memory observer source differs')
    trace.sources((original / trace.ORIGINAL[0]).read_bytes())
    observer = roles.load_module('_fault_controls_original_boot_memory', original / trace.ORIGINAL[0])
    require(observer.ROOT == observer.build.ROOT == original, 'Original boot-memory module roots differ')
    base = roles.strict_json(read(prior['baseline_report']))
    memory_receipt = base['native']['memory_report']; memory = roles.strict_json(read(memory_receipt))
    observer.build.verify_memory(memory)
    graph = memory['graph']; full = built['executable']['executable_binding']
    require(full['native_objects'] == 102 and full['original_whole_objects_retained'] == 101 and
            full['all_native_text_bytes_bound'] is True and [image['bits'] for image in full['images']] == [64, 32] and
            full['images'][0]['native'] == full['images'][1]['native'] and
            graph['object_paths'] == base['native']['boot_graph']['object_paths'][:4] and
            graph['object_sha256'] == base['native']['boot_graph']['object_sha256'][:4],
            'Original four-object memory prefix or complete candidate binding differs')
    objects = native.bind_component(graph, 'usercopy_providers_report', full['images'][0]['native'])
    require(len(objects) == 4 and set(memory['objects']) == {'owner', 'mmap', 'e820', 'reservation'} and
            graph['object_paths'][0] == memory['objects']['owner']['path'], 'Original memory owner role differs')
    compilers = {name: base['native']['compiler_identities'][name] for name in ('core', 'views', 'disjoint')}
    tools = {name: base['tools'][name] for name in ('ld', 'nm')}
    for row in (*compilers.values(), *tools.values()):
        read(row)
    sources = boot.module_sources(observer, original) | set(candidate.runtime.source_paths()) | {original / MAKEFILE}
    source_roles = {}
    for source in sorted(sources):
        relative = str(source.relative_to(original))
        if relative != 'tools/disk_init_runtime.mk':
            require(source.read_bytes() == (ROOT / relative).read_bytes(), 'Original source differs: ' + relative)
        source_roles[relative] = identity(source)
    workflow = native.workflow_inventory()
    require(TARGET in workflow['targets'] and recipe(original) == recipe(ROOT), 'Original workflow recipe differs')
    selected = dict(schema='heptakernel.disk-init-fault-controls-boot-memory-selection.v1', runtime_selection=prior,
        original_root=str(original), original_main=identity(original / trace.ORIGINAL[0]),
        original_recipe=identity(original / MAKEFILE), recipe=recipe(original), workflow=workflow,
        source_roles=source_roles, memory_report=memory_receipt, retained_graph=graph,
        retained_library=memory['shared_library'], retained_object_bindings=objects,
        compiler_identities=compilers, tools=tools, selection_adapter=identity(__file__),
        candidate_native_objects=102, original_direct_cold_build_required=True,
        historical_reports_rewritten=False, validator_functions_replaced=False,
        original_host_component_runtime_flag_preserved=True, runtime_qualified=False, guest_credit_transferred=False)
    selected['protected_output_roots'] = boot.protected_output_roots(built, base, selected)
    return candidate, matrix, built, observer, selected


def source_inputs(candidate, matrix, built, runner, selected):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for row in selected['source_roles'].values():
        result[row['path']] = row
    for path in (Path(__file__), Path(trace.__file__), Path(native.__file__), Path(boot.__file__),
                 ROOT / MAKEFILE, native.WORKFLOW, ROOT / 'tests/test_disk_init_fault_controls_boot_memory.py'):
        result[str(path.resolve())] = identity(path)
    return dict(sorted(result.items()))


def command(selected, python, output):
    compilers = selected['compiler_identities']
    return [python, '-I', '-S', '-B', selected['original_main']['path'],
        '--core-compiler', compilers['core']['path'], '--views-compiler-dir', str(Path(compilers['views']['path']).parent),
        '--disjoint-compiler-dir', str(Path(compilers['disjoint']['path']).parent), '--output', str(output)]


def inventory(selected, python, temporary):
    argv = [python, '-I', '-S', '-B', '-c', INVENTORY_SCRIPT, selected['original_main']['path']]
    environment = dict(PATH='/usr/bin:/bin', TMPDIR=str(temporary))
    result = subprocess.run(argv, cwd=selected['original_root'], env=environment, capture_output=True, timeout=60)
    require(result.returncode == 0 and result.stderr == b'' and result.stdout.endswith(b'\n'),
            'Fresh original import/source inventory failed')
    rows = roles.strict_json(result.stdout)
    require(type(rows) is dict and rows, 'Original source inventory is empty')
    root = Path(selected['original_root'])
    for name, value in rows.items():
        path = Path(name)
        require(value['path'] == name and path.is_relative_to(root) and
                str(path.relative_to(root)) in selected['source_roles'] and
                value == selected['source_roles'][str(path.relative_to(root))],
                'Original native source inventory escaped the reviewed closure')
        read(value)
    return rows, dict(command=argv, cwd=selected['original_root'], environment=environment,
        returncode=0, stdout_sha256=trace.sha(result.stdout), stderr_bytes=0,
        new_native_calls=0, new_hia_compiler_executions=0)


def check_execution(path, selected, output):
    receipt = identity(path); record = roles.strict_json(read(receipt))
    require(record['schema'] == 'heptakernel.disk-init-fault-controls-boot-memory-original-execution.v1' and
        record['status'] == 'PASS' and record['original_main'] == selected['original_main'] and
        record['original_recipe'] == selected['original_recipe'] and record['compiler_identities'] == selected['compiler_identities'] and
        record['baseline_report'] == selected['runtime_selection']['baseline_report'] and
        record['runtime_report'] == selected['runtime_selection']['runtime_report'] and
        record['command'] == command(selected, record['tools']['python']['path'], output) and
        record['cwd'] == selected['original_root'] and set(record['tools']) == {'python', 'ld', 'nm'} and
        {name: record['tools'][name] for name in ('ld', 'nm')} == selected['tools'] and
        record['original_report'] == identity(output / 'report.json') and
        all(record[key] is False for key in ('automatic_retry', 'original_make_executed', 'runtime_qualified')) and
        record['full_linux_acceptance'] == 'HOLD' and
        all(type(record[key]) is int and record[key] == value for key, value in
            (('returncode', 0), ('timeout_seconds', 1800), ('actual_original_main_native_calls', 105),
             ('actual_hia_compiler_executions', 9), ('ordinary_linker_executions', 2),
             ('ordinary_native_prelink_gate_calls', 1), ('guest_executions', 0))), 'Original direct-main execution differs')
    require(type(record['pid']) is int and record['pid'] > 0 and
        all(type(record[key]) is int for key in ('started_monotonic_ns', 'finished_monotonic_ns')) and
        0 < record['started_monotonic_ns'] < record['finished_monotonic_ns'] and
        set(record['environment']) == {'PATH', 'TMPDIR'} and record['environment']['PATH'] == '/usr/bin:/bin' and
        Path(record['environment']['TMPDIR']).is_absolute(), 'Original process or environment ordering differs')
    for row in record['tools'].values(): read(row)
    for stream in ('stdout', 'stderr'):
        require(record[stream]['path'] == str(Path(path).parent / ('original.' + stream)), 'Original log pathname differs')
    raw = read(record['stdout'])
    require(not read(record['stderr']) and raw.endswith(b'\n') and len(raw.splitlines()) == 1,
            'Original direct-main terminal diagnostics differ')
    summary = dict(status='PASS', native_calls=105, accepted_calls=23, refusal_calls=59, replay_refusals=23, exact_receipt_bytes=2944)
    require(trace.same(roles.strict_json(raw), summary), 'Original native terminal summary differs')
    return receipt, record


def check_original(observer, directory, selected, sources):
    directory = Path(directory).resolve()
    report_id = identity(directory / 'report.json'); report = roles.strict_json(read(report_id))
    require(report['schema'] == 'heptakernel.disk-boot-memory-host.v2' and report['status'] == 'PASS' and
        report['runtime_qualified'] is True and report['actual_loader_provenance'] is False and
        report['full_linux_acceptance'] == 'HOLD' and
        all(report[key] is True for key in ('complete_raw_roots_guards_addresses',
            'host_process_virtual_addresses_only', 'all_sources_reread', 'complete_loaded_text_unchanged')) and
        report['limitations'] == ['host fixtures do not establish actual physical firmware provenance',
            'loader supplies stable low metadata; entire extra window is E820-admitted before any high read',
            'exclusive BSP static reservations; no generic allocator or release'], 'Original component qualification scope differs')
    part = report['native']; prior = roles.strict_json(read(selected['memory_report']))
    require(trace.same(part, roles.strict_json((directory / 'native/report.json').read_bytes())) and
        part['schema'] == 'heptakernel.disk-boot-memory-native-build.v1' and part['status'] == 'COMPILED' and
        part['runtime_qualified'] is part['host_physical_authenticity_claimed'] is False and
        part['full_linux_acceptance'] == 'HOLD' and part['native_prelink_pass'] is part['every_original_source_reread'] is True and
        part['compiler_identities'] == selected['compiler_identities'] and part['tools'] == selected['tools'] and
        part['output'] == str(directory / 'native') and
        report['source_inputs'] == part['source_inputs'] == sources,
        'Original cold-build input, component or tool inventory differs')
    observer.build.verify_memory(part)
    require(part['toolchains'] == dict(views=observer.build.views.validate_compiler(Path(selected['compiler_identities']['views']['path']).parent),
            disjoint=observer.build.disjoint.validate_compiler(Path(selected['compiler_identities']['disjoint']['path']).parent)),
            'Original compiler qualification differs')
    inputs = directory / 'native/inputs'; root = Path(selected['original_root'])
    relative = {str(Path(name).relative_to(root)): value for name, value in sources.items()}
    require({str(path.relative_to(inputs)) for path in inputs.rglob('*') if path.is_file()} == set(relative),
            'Original complete source snapshot inventory differs')
    for name, value in relative.items():
        require((inputs / name).read_bytes() == read(value), 'Original source snapshot changed')
    graph = part['graph']
    require(graph['object_sha256'] == prior['graph']['object_sha256'] and
        trace.same(graph['prelink'], prior['graph']['prelink']) and
        trace.same(part['closure'], prior['closure']) and
        read(part['shared_library']) == read(selected['retained_library']),
        'Cold four-object graph, native gate receipt or complete linked ELF differs from the admitted original')
    object_bindings = []
    for index, (name, original_source) in enumerate([('owner', observer.build.SOURCE), *observer.build.PROVIDERS.items()]):
        row = part['objects'][name]; folder = directory / 'native/objects'
        wanted_source = original_source.read_bytes() if name == 'owner' else observer.build.adapted_source(name, original_source.read_bytes())
        require(row['path'] == str(folder / (name + '.o')) and
            row['source_identity']['path'] == str(folder / (name + '.hepta')) and
            row['complete_body_preserved_except_public_definition'] is (name != 'owner') and
            row['complete_source_unchanged'] is (name == 'owner') and
            type(row['empty_PATH_identical_compiles']) is int and row['empty_PATH_identical_compiles'] == 2 and
            (folder / (name + '.hepta')).read_bytes() == wanted_source and
            graph['object_paths'][index] == row['path'], 'Original compiler output or object-role order differs')
        raw = (folder / (name + '.o')).read_bytes()
        for ordinal in range(2):
            require((folder / (name + '.compile-%d.stdout' % ordinal)).read_bytes() == raw and
                    not (folder / (name + '.compile-%d.stderr' % ordinal)).read_bytes(),
                    'Original two complete compiler output files differ')
        retained = selected['retained_object_bindings'][index]
        require(raw == read(retained['object']) == read(retained['image_object']),
                'Fresh whole object differs from its same-role runtime102 object')
        object_bindings.append(dict(object=identity(row['path']), image_object=retained['image_object'],
            complete_object_bytes_compared=len(raw), full_object_bytes_equal=True, role=name))
    gate = directory / 'native/admission'
    gate_raw = (gate / 'gate.o').read_bytes()
    native_gate = graph['prelink']['native_gate']
    require((gate / 'gate.stdout').read_bytes() == gate_raw and not (gate / 'gate.stderr').read_bytes() and
        (gate / 'gate.hepta').read_bytes() == (root / 'src/hia_view_prelink24.hepta').read_bytes() and
        trace.sha(gate_raw) == native_gate['object_sha256'] and
        observer.build.object_elf(gate_raw)['sections']['.text']['data'] ==
        observer.build.object_elf((gate / 'gate.so').read_bytes())['sections']['.text']['data'],
        'Complete original prelink compiler source, output or linked text differs')
    text = observer.build.object_elf(read(part['shared_library']))['sections']['.text']['data']
    require(set(report['loaded_text']) == {'address', 'bytes', 'sha256'} and
        type(report['loaded_text']['address']) is int and report['loaded_text']['address'] > 0 and
        type(report['loaded_text']['bytes']) is int and report['loaded_text']['bytes'] == len(text) and
        report['loaded_text']['sha256'] == trace.sha(text) and
        type(report['native_frozen_monotonic_ns']) is int and report['native_frozen_monotonic_ns'] > 0,
        'Original loaded-text live observation metadata differs')
    replay = trace.readback(observer, report, directory)
    require(identity(directory / 'report.json') == report_id, 'Original host report changed during readback')
    return dict(original_report=report_id, original_native_report=identity(directory / 'native/report.json'),
        whole_object_bindings=object_bindings, complete_retained_library_bytes_equal=True,
        complete_native_prelink_receipt_equal=True, full_original_payload_replay=replay,
        original_main_native_calls=105, ordinary_native_prelink_gate_calls=1,
        actual_hia_compiler_executions=9, ordinary_linker_executions=2, guest_executions=0,
        original_host_component_runtime_qualified=True, runtime_qualified=False,
        original_loaded_text_live_checks_preserved=True, loaded_host_process_memory_reread=False,
        original_artifacts=native.census(directory))
