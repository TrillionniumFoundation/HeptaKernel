#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read original host object graphs and compiler controls without loading them.

The runtime selector has already verified each retained native build. This
reader additionally binds the host campaign's compiler controls and linked
files, which use object_sha256 rather than the ordinary file-receipt schema.
No compiler, dynamic loader, native gate, or subject entrypoint is invoked.
"""
from __future__ import annotations

from pathlib import Path
import hashlib

import disk_init_fault_controls_matrix_support as roles

require, identity, read = roles.require, roles.identity, roles.read_receipt
sha = lambda raw: hashlib.sha256(raw).hexdigest()
HOSTS = {
    'test_disk_init_callback_observe.py': (32, 4),
    'test_disk_init_exit_publish.py': (22, 3),
    'test_disk_init_fault_publish.py': (32, 0),
    'test_disk_init_paging_start.py': (17, 0),
    'test_disk_init_anon_start.py': (16, 0),
}
TRANSPORTS = {
    'test_disk_init_callback_observe_transport.py',
    'test_disk_init_exit_publish_transport.py',
    'test_disk_init_fault_publish_transport.py',
}


def canonical(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True),
            'Retained object path is not its original resolved pathname')
    return path


def object_readback(native, row, compiler, source, *, anon=False, original=None):
    """Check saved output bytes, source, compiler, full metadata and two runs."""
    path = canonical(row['path'])
    require(path.suffix == '.o' and type(source) is bytes,
            'Retained object or source role differs')
    raw = path.read_bytes()
    require(sha(raw) == row['object_sha256'], 'Retained compiled object changed')
    source_path = canonical(path.with_suffix('.hepta'))
    require(source_path.read_bytes() == source and row['source_sha256'] == sha(source),
            'Retained exact source replacement changed')
    require(type(row['empty_PATH_identical_compiles']) is int and
            row['empty_PATH_identical_compiles'] == 2,
            'Retained compiler repetition count differs')
    read(compiler)
    parser = native.contract.elf if anon else native.elf
    parsed = parser(raw)
    text = parsed['sections']['.text']['data']
    require(type(row['text_bytes']) is int and row['text_bytes'] == len(text) and
            row['text_sha256'] == sha(text), 'Retained compiled text identity differs')
    if anon:
        require(row['source'] == identity(source_path) and row['compiler'] == compiler and
                type(row['actual_privileged_executions']) is int and
                row['actual_privileged_executions'] == 0,
                'Retained anon compiler, source, or execution role differs')
        metadata = native.contract.inspect_object(raw, imports=native.IMPORTS, exports=native.EXPORTS)
        require(metadata == row['contract'], 'Retained anon contract differs')
        prefix = ''
    else:
        require(row['compiler_sha256'] == compiler['sha256'], 'Retained control selected another compiler')
        metadata = native.abi_records(path)
        require(metadata == row['abi'], 'Retained complete ABI records differ')
        sections = parsed['sections']
        require({name for name in sections if name.startswith('.hia.')} == {'.hia.abi'},
                'Retained ordinary control contains another metadata contract')
        abi = sections['.hia.abi']
        require((abi['type'], abi['flags'], abi['alignment'], abi['size']) ==
                (1, 0, 8, 32 + 320 * len(metadata)), 'Retained ordinary metadata envelope differs')
        if original is not None:
            require(metadata == original['abi'] and abi['data'] ==
                    native.elf(Path(original['path']).read_bytes())['sections']['.hia.abi']['data'],
                    'Retained control ABI or reserved metadata differs from its original caller')
        if hasattr(native, 'inspect_caller'):
            native.inspect_caller(row)
        prefix = path.stem + '.'
    runs = []
    for generation in range(2):
        stdout = canonical(path.with_name(f'{prefix}compile-{generation}.stdout'))
        stderr = canonical(path.with_name(f'{prefix}compile-{generation}.stderr'))
        require(stdout.read_bytes() == raw and stderr.read_bytes() == b'',
                'Retained compiler output or diagnostic changed')
        runs.append(dict(stdout=identity(stdout), stderr=identity(stderr)))
    require(path.read_bytes() == raw and source_path.read_bytes() == source,
            'Retained object or source changed while reading')
    return dict(object=identity(path), source=identity(source_path), compiler=compiler,
                compile_outputs=runs, metadata=metadata)


def linked_readback(native, caller, linked, *, anon=False):
    """Use the unchanged original complete-text binder, never ctypes.CDLL."""
    library = linked['library']
    before = read(library)
    if anon:
        raw = canonical(caller['path']).read_bytes()
        require(sha(raw) == caller['object_sha256'], 'Retained linked caller changed')
        binding = native.contract.linked_binding(raw, library['path'],
            imports=native.IMPORTS, exports=native.EXPORTS)
    else:
        binding = native.text_bindings({native.EXPORT: caller}, library['path'])
    require(binding == linked['text_binding'] and read(library) == before,
            'Retained complete linked text differs')
    return dict(library=library, text_binding=binding)


def native_graph(module, part):
    """Reread the qualified original objects and their original linked graph."""
    native = module.native
    anon = Path(module.__file__).name == 'test_disk_init_anon_start.py'
    require(part['schema'] == native.SCHEMA and part['status'] == 'COMPILED' and
            part['binding'] == native.source_binding(), 'Retained original native build role differs')
    source = native.SOURCE.read_bytes()
    compiler = part['compiler'] if anon else part['compilers']['disjoint']
    result = dict(caller=object_readback(native, part['caller'], compiler, source, anon=anon))
    if anon:
        require(part['new_native_object_count'] == 1 and part['original_provider_not_executed'] is True and
                part['native_prelink_gate'] is False and part['actual_privileged_executions'] == 0,
                'Retained anon graph contains privileged execution or a substituted gate')
        return result
    for receipt in part['compilers'].values():
        read(receipt)
    rows = {native.EXPORT: part['caller']}
    paging = Path(module.__file__).name == 'test_disk_init_paging_start.py'
    if paging:
        require(set(part['providers']) == {native.PROVIDER}, 'Retained paging provider inventory differs')
        provider = part['providers'][native.PROVIDER]
        result['provider'] = object_readback(native, provider, part['compilers']['views'],
                                             native.PROVIDER_SOURCE.read_bytes())
        rows[native.PROVIDER] = provider
    graph = part['graph']
    require(graph['object_paths'] == [row['path'] for row in rows.values()] and
            graph['object_sha256'] == [row['object_sha256'] for row in rows.values()],
            'Retained original graph selected another object')
    gate = graph['prelink']
    require(tuple(gate[key] for key in ('objects', 'records', 'relocations', 'object_capacity', 'code')) ==
            ((2, 3, 1, 24, 0) if paging else (1, 1, 0, 24, 0)) and
            gate['admitted_object_sha256'] == graph['object_sha256'], 'Retained original gate graph differs')
    for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'),
                        ('gate-workspace.bin', 'workspace_sha256')):
        receipt = part['gate_files'][name]
        read(receipt)
        require(receipt['sha256'] == gate[field], 'Retained original gate file differs')
    before = read(part['shared_library'])
    require(part['shared_library']['path'] == graph['linked']['path'] and
            part['shared_library']['sha256'] == graph['linked']['shared_sha256'],
            'Retained original shared library role differs')
    binding = native.text_bindings(rows, part['shared_library']['path'])
    require(binding == part['native_text_binding'] and read(part['shared_library']) == before,
            'Retained original whole graph text differs')
    result.update(original_linked_graph=dict(library=part['shared_library'], text_binding=binding),
                  gate_files=part['gate_files'])
    return result


def controls_readback(module, report, part):
    """Bind each control to the original script's closed replacement catalog."""
    script, native = Path(module.__file__).name, module.native
    expected_counts = HOSTS[script]
    directory = canonical(report['output'])
    anon = script == 'test_disk_init_anon_start.py'
    compiler = part['compiler'] if anon else part['compilers']['disjoint']
    source = native.SOURCE.read_bytes()
    result = []
    catalogs = [('compiled_controls', module.controls(), 'control', expected_counts[0])]
    if expected_counts[1]:
        catalogs.append(('compiled_order_controls', module.order_controls(), 'order-control', expected_counts[1]))
    else:
        require('compiled_order_controls' not in report, 'Unexpected retained order-control catalog')
    for key, catalog, prefix, count in catalogs:
        rows = report[key]
        require(type(rows) is list and len(rows) == len(catalog) == count and
                [row['name'] for row in rows] == [item[0] for item in catalog] and
                len({row['name'] for row in rows}) == count, 'Retained compiled-control inventory differs')
        for index, (row, specification) in enumerate(zip(rows, catalog, strict=True)):
            name, before, after, _ = specification
            require(row['source_change'] == dict(before=before, after=after) and before != after and
                    source.count(before.encode()) == 1, 'Retained control source replacement catalog differs')
            compiled = row['native']
            object_path = directory / f'{prefix}-{index}' / 'control.o'
            library_path = (directory / f'{prefix}-{index}.so') if anon else object_path.with_suffix('.so')
            require(compiled['path'] == str(object_path) and row['linked']['library']['path'] == str(library_path),
                    'Retained control object or library changed its original path role')
            changed = source.replace(before.encode(), after.encode(), 1)
            observed = object_readback(native, compiled, compiler, changed, anon=anon,
                                       original=None if anon else part['caller'])
            linked = linked_readback(native, compiled, row['linked'], anon=anon)
            result.append(dict(name=name, catalog=key, **observed, linked=linked))
    return result


def controlled_import(module, report, part):
    native = module.native
    directory = canonical(report['output'])
    double = report['test_double_object']
    require(double['path'] == str(directory / 'provider-observer.o'), 'Retained C observer path role differs')
    read(double)
    relative = str(module.DOUBLE.relative_to(module.ROOT))
    require(report['source_inputs'][relative] == identity(module.DOUBLE), 'Retained C observer source differs')
    command = report['commands'][0]
    require(command['argv'] == [report['tools']['cc']['path'], '-O2', '-fPIC', '-ffreestanding', '-fno-builtin',
            '-fno-stack-protector', '-Wall', '-Wextra', '-Werror', '-c', str(module.DOUBLE), '-o', double['path']] and
            command['returncode'] == 0 and read(command['stdout']) == b'' and read(command['stderr']) == b'',
            'Retained C observer compilation command differs')
    require(report['controlled_library']['library']['path'] == str(directory / 'controlled-import.so'),
            'Retained controlled import library path role differs')
    anon = Path(module.__file__).name == 'test_disk_init_anon_start.py'
    linked = linked_readback(native, part['caller'], report['controlled_library'], anon=anon)
    return dict(object=double, source=report['source_inputs'][relative], linked=linked,
                original_privileged_provider_execution_credit=0)


def transport_readback(module, report, part):
    native, script = module.native, Path(module.__file__).name
    library = report['library']
    directory = canonical(Path(library['path']).parent)
    for key, filename in (('fixture_source', 'transport.S'), ('fixture_observer', 'transport.o'),
                          ('library', 'transport.so')):
        require(report[key]['path'] == str(directory / filename), 'Retained transport artifact path role differs')
        read(report[key])
    require(read(report['fixture_source']) == module.fixture_source() and report['native_object'] == part['caller'],
            'Retained transport source or native object differs')
    callback = script == 'test_disk_init_callback_observe_transport.py'
    linked = linked_readback(native, part['caller'], dict(library=library,
        text_binding=report['native_binding' if callback else 'original_native_text_binding']))
    if callback:
        parsed = module.runtime.elf(read(library))
        symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
        production = module.runtime.callback_observe_binding(library['path'], library['path'], symbols)
    else:
        production = module.transport_binding(library['path'])
    require(production == report['production_transport_binding'], 'Retained production transport bytes differ')
    read(report['fixture_observer'])
    return dict(fixture_source=report['fixture_source'], fixture_observer=report['fixture_observer'],
                linked=linked, production_transport_binding=production)


def check(module, report):
    script = Path(module.__file__).name
    require(script in HOSTS or script in TRANSPORTS, 'Unsupported retained ordinary-native observer')
    part = roles.strict_json(read(report['native_report']))
    original = native_graph(module, part)
    result = dict(original_native_report=report['native_report'], original_native_graph=original)
    if script in TRANSPORTS:
        require('compiled_controls' not in report and 'compiled_order_controls' not in report,
                'Retained transport contains an unexpected compiled-control catalog')
        result['transport'] = transport_readback(module, report, part)
        controls = []
    else:
        controls = controls_readback(module, report, part)
        if script in ('test_disk_init_paging_start.py', 'test_disk_init_anon_start.py'):
            result['controlled_import'] = controlled_import(module, report, part)
    result.update(compiled_controls=controls, compiled_control_objects_reread=len(controls),
        exact_original_source_replacements_replayed=True, linked_file_text_reread=True,
        live_loaded_memory_reread=False, additional_compiler_executions=0,
        additional_native_executions=0, additional_dynamic_library_loads=0,
        native_build_verification_previously_required_by_runtime_selection=True)
    read(report['native_report'])
    return result
