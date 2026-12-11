#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the closed disk/VFS, ELF preparation and boot-memory native graphs.

The existing gates independently admit 28, 5 and 4 ordinary objects. Six
privileged terminals are separately bound. The final 43-object link binds
every native text byte and all 47 declared rel32 calls; it does not claim a
43-object gate or cross-profile prelink admission.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys
import time

if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

import disk_init_memory_build_support as memory

ROOT = memory.ROOT
PACKAGE_ROOT = Path(__file__).resolve().parents[1]
SOURCE = PACKAGE_ROOT/'src/elf64_fixed_prepare.hepta'
ABI = PACKAGE_ROOT/'compatibility/elf64-fixed-prepare-abi.json'
HOST_RUNNER = Path(__file__).with_name('test_elf64_fixed_prepare.py')
baseline, unified = memory.baseline, memory.unified
disjoint, views = memory.disjoint, memory.views
EXPORT = 'native_disk_exec_prepare'
EXPORTS = {**memory.EXPORTS, 'prepare': EXPORT}
PROVIDER_NAMES = ('load', 'plan', 'fill', 'stack')
PROVIDERS = {name: baseline.PROVIDERS[name] for name in PROVIDER_NAMES}
COMPILERS = ('core-compiler', 'kernel-compiler-dir', 'views-compiler-dir',
             'subviews-compiler-dir', 'disjoint-compiler-dir',
             'capture-compiler-dir', 'user-frame-compiler-dir')
sha, identity, image_elf = memory.sha, memory.identity, memory.image_elf
disk, object_elf = memory.disk, memory.object_elf
sealed_objects, verify_originals = memory.sealed_objects, memory.verify_originals
_run, write_json = memory._run, memory.write_json


def prepare_source_paths():
    paths = {SOURCE, ABI, HOST_RUNNER, Path(__file__).resolve(),
             baseline.METADATA_ABI, baseline.ADMISSION_SOURCE,
             Path(baseline.__file__).resolve(), *PROVIDERS.values(),
             ROOT/'tests/test_elf64_load_segments.py',
             *disjoint.input_paths(), *views.input_paths(),
             *unified.prelink_input_paths()}
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def source_paths():
    return sorted(set(memory.source_paths()) | set(prepare_source_paths()))


def load_abi():
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.elf64-fixed-prepare-abi.v1'
    assert abi['source'] == 'src/elf64_fixed_prepare.hepta'
    assert abi['source_sha256'] == sha(SOURCE.read_bytes())
    assert abi['profile'] == 'hepta.hia.program.disjoint.v1'
    assert abi['export'] == EXPORT and abi['result'] == 'u64'
    assert abi['arguments'] == ['image:readbuf', 'request:readbuf', 'work:mutbuf']
    assert abi['request_bytes'] == 32 and abi['image_max_bytes'] == 65536
    assert abi['request_words'] == [1, 0x40000000, 0x40004000, 0x40002000]
    assert abi['receipt_magic'] == int.from_bytes(b'HELF0001', 'little')
    assert abi['receipt_version'] == 1
    layout = abi['work_layout']
    assert layout['work_bytes'] == 98304 and layout['receipt_bytes'] == 128
    assert layout['request_words'] == abi['request_words']
    assert layout['regions'] == {
        'metadata': [128, 32], 'admission_scratch': [160, 64],
        'selector': [224, 16], 'plans': [240, 200],
        'fill_receipts': [440, 80], 'stack_request': [520, 40],
        'stack_receipt': [560, 16], 'code': [4096, 4096],
        'data': [8192, 16384], 'stack': [24576, 4096],
        'fill_packet': [28672, 65584]}
    assert abi['closed_graph'] == dict(objects=5, abi_records=9,
                                      rel32_calls=4, gate_capacity=24)
    assert abi['partition'] == dict(disk_vfs_objects=28, disk_vfs_abi_records=63,
        disk_vfs_rel32=40, memory_objects=4, privileged_objects=6,
        total_objects=43, cross_graph_externs=0, unified_gate_claimed=False)
    baseline.load_abi()
    return abi


def _merge_sources(*groups):
    result = {}
    for group in groups:
        for path, row in group.items():
            assert path not in result or result[path] == row
            result[path] = row
    return result


def _snapshot(output, sources):
    for index, (name, row) in enumerate(sorted(sources.items())):
        path = Path(name)
        relative = (path.relative_to(ROOT) if path.is_relative_to(ROOT)
                    else Path('external')/str(index).zfill(3)/path.name)
        target = output/'inputs'/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = path.read_bytes()
        assert sha(raw) == row['sha256']
        target.write_bytes(raw)


def _closure(paths):
    return memory._closure(paths)


def _graph(output, compiler, paths, hashes, exported, expected):
    output.mkdir(parents=True, exist_ok=False)
    admitted = unified.admit_and_link(compiler, output, list(map(Path, paths)),
        exported=exported, expected_object_sha256=hashes)
    graph = dict(object_paths=paths, object_sha256=hashes, **admitted)
    files = {name: identity(output/name) for name in
             ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')}
    shared = identity(admitted['linked']['path'])
    _verify_graph(graph, files, shared, expected)
    return graph, files, shared


def _verify_graph(graph, files, shared, expected):
    count, records, calls, capacity = expected
    paths, hashes = graph['object_paths'], graph['object_sha256']
    assert len(paths) == len(set(paths)) == len(hashes) == count
    for path, digest in zip(paths, hashes, strict=True):
        assert sha(Path(path).read_bytes()) == digest
    gate = graph['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'],
            gate['object_capacity'], gate['code']) == (*expected, 0)
    assert gate['admitted_object_sha256'] == hashes
    assert gate['complete_readonly_input_unchanged'] and gate['immutable_link_inputs']
    assert gate['native_gate']['loaded_complete_text_unchanged']
    for name, field in (('bundle.bin', 'input_sha256'),
                        ('gate-output.bin', 'output_sha256'),
                        ('gate-workspace.bin', 'workspace_sha256')):
        row = files[name]
        assert identity(row['path']) == row and row['sha256'] == gate[field]
    assert identity(shared['path']) == shared
    assert shared['path'] == graph['linked']['path']
    assert shared['sha256'] == graph['linked']['shared_sha256']
    assert not graph['linked']['undefined_symbols']
    assert graph['linked']['admitted_objects_match_linked_objects']
    assert [row['object_sha256'] for row in graph['linked']['bindings']] == hashes
    assert all(row['only_declared_rel32_changed'] for row in graph['linked']['bindings'])
    _closure(paths)


def build_prepare(output, args, *, provider_report=None):
    """Build the five-object host graph; optionally reuse verified provider bytes."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    sources = {str(path): identity(path) for path in prepare_source_paths()}
    compilers = dict(core=Path(args.core_compiler).resolve(),
        views=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2',
        disjoint=Path(args.disjoint_compiler_dir).resolve()/'compiler-rebuilt-2')
    report = dict(schema='heptakernel.elf64-fixed-prepare-native-build.v1',
        status='FAIL', output=str(output), source_inputs=sources, objects={},
        runtime_qualified=False, host_physical_page_mapping_claimed=False,
        full_linux_acceptance='HOLD', provider_reuse_report=None)
    try:
        report['abi'] = load_abi()
        report['abi_identity'] = identity(ABI)
        report['toolchains'] = dict(views=views.validate_compiler(compilers['views'].parent),
            disjoint=disjoint.validate_compiler(compilers['disjoint'].parent))
        lock = json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(compilers['core'].read_bytes()) == lock['compiler_sha256']
        report['compiler_identities'] = {n: identity(p) for n, p in compilers.items()}
        report['tools'] = {n: identity(Path(shutil.which(n)).resolve()) for n in ('ld', 'nm')}
        original = None
        if provider_report is not None:
            provider_report = Path(provider_report).resolve()
            original = json.loads(provider_report.read_bytes())
            baseline.verify_build(original)
            assert original['status'] == 'COMPILED'
            assert original['compiler_identities']['views'] == report['compiler_identities']['views']
            report['provider_reuse_report'] = identity(provider_report)
            sources = _merge_sources(sources, original['source_inputs'])
            report['source_inputs'] = sources
        compiled = output/'objects'
        compiled.mkdir()
        for name, path in [('owner', SOURCE), *PROVIDERS.items()]:
            raw = path.read_bytes()
            source = raw if name == 'owner' else baseline.adapted_source(name, raw)
            if original is not None and name != 'owner':
                row = dict(original['ordinary_provider_adaptations'][name])
                assert Path(row['source_identity']['path']).read_bytes() == source
            else:
                compiler = compilers['disjoint' if name == 'owner' else 'views']
                row = unified.strict.compile_twice(compiler, compiled, name, source)
                row.update(source_identity=identity(compiled/(name+'.hepta')),
                    compile_outputs=[identity(compiled/(name+f'.compile-{i}.stdout')) for i in range(2)])
            row.update(original_source_identity=identity(path),
                exported=EXPORT if name == 'owner' else baseline.EXPORTS[name],
                complete_source_unchanged=name == 'owner',
                complete_body_preserved_except_public_definition=name != 'owner',
                reused_provider_object=original is not None and name != 'owner')
            if name != 'owner':
                assert len(row['abi']) == 1 and row['abi'][0]['kind'] == 2
                assert row['abi'][0]['calls'] == 0
            report['objects'][name] = row
        paths = [report['objects'][n]['path'] for n in ('owner', *PROVIDER_NAMES)]
        hashes = [report['objects'][n]['object_sha256'] for n in ('owner', *PROVIDER_NAMES)]
        graph, files, shared = _graph(output/'admission', compilers['core'],
            paths, hashes, EXPORT, (5, 9, 4, 24))
        report.update(graph=graph, gate_files=files, shared_library=shared,
                      closure=_closure(paths))
        _snapshot(output, sources)
        verify_prepare(report)
        verify_prepare(json.loads(json.dumps(report, sort_keys=True)))
        report.update(status='COMPILED', native_prelink_pass=True,
            json_roundtrip_verified=True, every_original_source_reread=True,
            native_frozen_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        write_json(output/'report.json', report)
    return report


def verify_prepare(built):
    assert built['schema'] == 'heptakernel.elf64-fixed-prepare-native-build.v1'
    for group in ('source_inputs', 'compiler_identities', 'tools'):
        for row in built[group].values():
            assert identity(row['path']) == row
    assert identity(ABI) == built['abi_identity'] and built['abi'] == load_abi()
    original = None
    if built['provider_reuse_report'] is not None:
        receipt = built['provider_reuse_report']
        assert identity(receipt['path']) == receipt
        original = json.loads(Path(receipt['path']).read_bytes())
        baseline.verify_build(original)
    graph = built['graph']
    assert set(built['objects']) == {'owner', *PROVIDER_NAMES}
    for index, (name, path) in enumerate([('owner', SOURCE), *PROVIDERS.items()]):
        row = built['objects'][name]
        source = path.read_bytes() if name == 'owner' else baseline.adapted_source(name, path.read_bytes())
        assert identity(path) == row['original_source_identity']
        assert identity(row['source_identity']['path']) == row['source_identity']
        assert Path(row['source_identity']['path']).read_bytes() == source
        assert row['source_sha256'] == sha(source)
        assert row['compiler_sha256'] == built['compiler_identities']['disjoint' if name == 'owner' else 'views']['sha256']
        assert row['exported'] == (EXPORT if name == 'owner' else baseline.EXPORTS[name])
        assert row['complete_source_unchanged'] == (name == 'owner')
        assert row['complete_body_preserved_except_public_definition'] == (name != 'owner')
        assert graph['object_paths'][index] == row['path']
        assert graph['object_sha256'][index] == row['object_sha256']
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        for receipt in row['compile_outputs']:
            assert identity(receipt['path']) == receipt and Path(receipt['path']).read_bytes() == raw
        text = object_elf(raw)['sections']['.text']['data']
        assert sha(text) == row['text_sha256'] and len(text) == row['text_bytes']
        assert unified.strict.abi_records(Path(row['path'])) == row['abi']
        if name != 'owner':
            assert len(row['abi']) == 1 and row['abi'][0]['kind'] == 2 and row['abi'][0]['calls'] == 0
        reused = original is not None and name != 'owner'
        assert row['reused_provider_object'] == reused
        if reused:
            prior = original['ordinary_provider_adaptations'][name]
            assert row['path'] == prior['path'] and row['object_sha256'] == prior['object_sha256']
            assert row['source_identity'] == prior['source_identity']
            assert row['compile_outputs'] == prior['compile_outputs']
    _verify_graph(graph, built['gate_files'], built['shared_library'], (5, 9, 4, 24))
    assert _closure(graph['object_paths']) == built['closure']
    assert built['closure']['exports'] == sorted([EXPORT, *(baseline.EXPORTS[n] for n in PROVIDER_NAMES)])
    assert built['closure']['imports'] == sorted(baseline.EXPORTS[n] for n in PROVIDER_NAMES)


def build(output, args):
    """Build all 43 objects with the same seven compiler options as disk-init."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-prepare-native-build.v1',
        status='FAIL', output=str(output), runtime_qualified=False,
        unified_43_object_gate_claimed=False, mixed_profile_prelink_claimed=False,
        full_linux_acceptance='HOLD')
    try:
        original = baseline.build(output/'disk-exec', args)
        boot = memory.build_memory(output/'boot-memory', args)
        prepared = build_prepare(output/'elf-prepare', args,
            provider_report=output/'disk-exec/report.json')
        old = original['ordinary_graph']
        removed = {original['ordinary_provider_adaptations'][n]['path'] for n in PROVIDER_NAMES}
        selected = [(p, h) for p, h in zip(old['object_paths'], old['object_sha256'], strict=True) if p not in removed]
        paths, hashes = [p for p, _ in selected], [h for _, h in selected]
        assert len(removed) == 4 and len(paths) == 28
        graph, files, shared = _graph(output/'disk-vfs-admission',
            Path(original['compiler_identities']['core']['path']),
            paths, hashes, EXPORTS['bridge'], (28, 63, 40, 32))
        terminals = original['object_paths'][32:]
        terminal_hashes = original['object_sha256'][32:]
        assert len(terminals) == len(terminal_hashes) == 6
        sources = _merge_sources(original['source_inputs'], boot['source_inputs'],
            prepared['source_inputs'], {str(p): identity(p) for p in source_paths()})
        report.update(source_inputs=sources, exports=EXPORTS, abi=load_abi(),
            baseline_report=identity(output/'disk-exec/report.json'),
            memory_report=identity(output/'boot-memory/report.json'),
            prepare_report=identity(output/'elf-prepare/report.json'),
            baseline_verifier=identity(Path(baseline.__file__).resolve()),
            memory_verifier=identity(Path(memory.__file__).resolve()),
            compiler_identities=original['compiler_identities'], tools=original['tools'],
            toolchains=original['toolchains'], standalone=original['standalone'],
            disk_vfs_graph=graph, disk_vfs_gate_files=files, disk_vfs_shared_library=shared,
            elf_graph=prepared['graph'], boot_graph=boot['graph'],
            object_paths=paths+prepared['graph']['object_paths']+boot['graph']['object_paths']+terminals,
            object_sha256=hashes+prepared['graph']['object_sha256']+boot['graph']['object_sha256']+terminal_hashes,
            disk_vfs_object_count=28, elf_object_count=5, boot_object_count=4,
            standalone_object_count=6, linked_object_count=43, declared_rel32_calls=47,
            closed_graphs=dict(disk_vfs=_closure(paths), elf_prepare=prepared['closure'],
                               boot_memory=boot['closure']))
        _snapshot(output, sources)
        verify_build(report)
        verify_build(json.loads(json.dumps(report, sort_keys=True)))
        report.update(status='COMPILED', independently_admitted_closed_graphs=True,
            every_original_source_reread=True, json_roundtrip_verified=True,
            native_frozen_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        write_json(output/'report.json', report)
    return report


def verify_build(built):
    """Verify three closed graphs without passing this graph to an old verifier."""
    assert built['schema'] == 'heptakernel.disk-init-prepare-native-build.v1'
    for name in ('baseline_report', 'memory_report', 'prepare_report',
                 'baseline_verifier', 'memory_verifier'):
        assert identity(built[name]['path']) == built[name]
    original = json.loads(Path(built['baseline_report']['path']).read_bytes())
    boot = json.loads(Path(built['memory_report']['path']).read_bytes())
    prepared = json.loads(Path(built['prepare_report']['path']).read_bytes())
    baseline.verify_build(original)
    memory.verify_memory(boot)
    verify_prepare(prepared)
    assert all(item['status'] == 'COMPILED' for item in (original, boot, prepared))
    for group in ('source_inputs', 'compiler_identities', 'tools'):
        for row in built[group].values():
            assert identity(row['path']) == row
    for source_set in (original['source_inputs'], boot['source_inputs'], prepared['source_inputs']):
        assert all(built['source_inputs'].get(path) == row for path, row in source_set.items())
    assert built['compiler_identities'] == original['compiler_identities']
    assert built['tools'] == original['tools'] and built['toolchains'] == original['toolchains']
    for item in (boot, prepared):
        assert all(built['compiler_identities'][name] == row for name, row in item['compiler_identities'].items())
    assert built['exports'] == EXPORTS and built['abi'] == load_abi()
    assert built['standalone'] == original['standalone']
    assert built['elf_graph'] == prepared['graph'] and built['boot_graph'] == boot['graph']
    assert prepared['provider_reuse_report'] == built['baseline_report']
    old = original['ordinary_graph']
    removed = {original['ordinary_provider_adaptations'][n]['path'] for n in PROVIDER_NAMES}
    selected = [(p, h) for p, h in zip(old['object_paths'], old['object_sha256'], strict=True) if p not in removed]
    paths, hashes = [p for p, _ in selected], [h for _, h in selected]
    graph = built['disk_vfs_graph']
    assert graph['object_paths'] == paths and graph['object_sha256'] == hashes
    _verify_graph(graph, built['disk_vfs_gate_files'], built['disk_vfs_shared_library'], (28, 63, 40, 32))
    terminals, terminal_hashes = original['object_paths'][32:], original['object_sha256'][32:]
    assert len(terminals) == len(set(terminals)) == len(terminal_hashes) == 6
    assert {r['path']: r['object_sha256'] for r in built['standalone'].values()} == dict(zip(terminals, terminal_hashes, strict=True))
    assert built['object_paths'] == paths+prepared['graph']['object_paths']+boot['graph']['object_paths']+terminals
    assert built['object_sha256'] == hashes+prepared['graph']['object_sha256']+boot['graph']['object_sha256']+terminal_hashes
    assert len(built['object_paths']) == len(set(built['object_paths'])) == len(built['object_sha256']) == 43
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    assert (built['disk_vfs_object_count'], built['elf_object_count'], built['boot_object_count'],
            built['standalone_object_count'], built['linked_object_count']) == (28, 5, 4, 6, 43)
    closures = dict(disk_vfs=_closure(paths), elf_prepare=prepared['closure'], boot_memory=boot['closure'])
    assert built['closed_graphs'] == closures
    for name, left in closures.items():
        for other, right in closures.items():
            if name != other:
                assert not set(left['exports']) & set(right['exports'])
                assert not set(left['imports']) & set(right['exports'])
    for path in terminals:
        parsed = object_elf(Path(path).read_bytes())
        assert not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9))
    assert sum(built[name]['prelink']['relocations'] for name in ('disk_vfs_graph', 'elf_graph', 'boot_graph')) == built['declared_rel32_calls'] == 47
    assert not built['unified_43_object_gate_claimed'] and not built['mixed_profile_prelink_claimed']


# Retain all sealed-input, native-text and ELF load checks from the memory
# builder. Only closed-graph totals and the final 43-object accounting differ.
def linked_binding(built, linked, image):
    """Resolve only declared rel32 calls, compare every native text/load byte."""
    verify_build(built)
    files = [Path(linked).read_bytes(), Path(image).read_bytes()]
    parsed = [image_elf(raw) for raw in files]
    assert [p['bits'] for p in parsed] == [64, 32]
    results, previous = [], None
    for raw, final in zip(files, parsed):
        assert final['kind'] == 2 and final['entry'] == final['symbols']['_start']['value']
        allocated = {name: (s['address'], s['size'], s['flags'], s['type'], s['data'])
                     for name, s in final['sections'].items() if s['flags'] & 2}
        if previous is not None:
            assert allocated == previous
        previous = allocated
        loads = [row for row in final['segments'] if row['type'] == 1]
        assert loads and all(row['address'] == row['physical'] for row in loads)
        ordered = sorted(loads, key=lambda row: row['address'])
        assert all(0x100000 <= row['address'] < row['address'] + row['memory_bytes'] <= 0x3ff000
                   and row['flags'] in (5, 6) for row in ordered)
        assert all(a['address'] + a['memory_bytes'] <= b['address'] for a, b in zip(ordered, ordered[1:]))
        for name, section in final['sections'].items():
            if not section['flags'] & 2 or not section['size']:
                continue
            start, end = section['address'], section['address'] + section['size']
            owners = [row for row in loads if row['address'] <= start and end <= row['address'] + row['memory_bytes']]
            assert len(owners) == 1, name
            owner = owners[0]
            assert bool(section['flags'] & 1) == bool(owner['flags'] & 2)
            assert not section['flags'] & 4 or owner['flags'] & 1
            if section['type'] != 8:
                offset = owner['offset'] + start - owner['address']
                assert offset + section['size'] <= owner['offset'] + owner['file_bytes']
                assert raw[offset:offset + section['size']] == section['data']
        native = []
        for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
            original_bytes = Path(path).read_bytes()
            assert sha(original_bytes) == digest
            original = object_elf(original_bytes)
            text = original['sections']['.text']
            exports = {name: row for name, row in original['symbols'].items()
                       if row['info'] == 18 and row['section'] == text['index']}
            assert exports
            bases = {final['symbols'][name]['value'] - row['value'] for name, row in exports.items()}
            assert len(bases) == 1
            base = bases.pop()
            wanted = bytearray(text['data'])
            relocations = []
            relocation = original['sections'].get('.rela.text', dict(size=0, data=b''))
            assert all(not row['size'] or name == '.rela.text'
                       for name, row in original['sections'].items() if row['type'] in (4, 9))
            for at in range(0, relocation['size'], 24):
                offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
                target_name = original['records'][info >> 32]['name']
                target = final['symbols'][target_name]['value']
                assert info & 0xffffffff == 4 and addend == -4
                assert 1 <= offset and offset + 4 <= len(wanted)
                assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
                displacement = target + addend - base - offset
                assert -(1 << 31) <= displacement < 1 << 31
                struct.pack_into('<i', wanted, offset, displacement)
                relocations.append(dict(offset=offset, target=target_name, address=target, displacement=displacement))
            assert disk.block.section_bytes_at(final, base, len(wanted)) == wanted
            native.append(dict(path=path, object_sha256=digest, text_base=base,
                text_bytes=len(wanted), original_text_sha256=sha(text['data']),
                loaded_text_sha256=sha(wanted), exports={name: final['symbols'][name]['value'] for name in exports},
                relocations=relocations))
        results.append(dict(bits=final['bits'], native=native, load_segments=loads))
    assert results[0]['native'] == results[1]['native']
    assert sum(len(row['relocations']) for row in results[0]['native']) == \
        sum(built[name]['prelink']['relocations'] for name in ('disk_vfs_graph', 'elf_graph', 'boot_graph'))
    assert len(results[0]['native']) == 43
    intervals = sorted((row['text_base'], row['text_base'] + row['text_bytes'])
                       for row in results[0]['native'])
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    final=parsed[0]
    assert final['symbols']['__kernel_start']['value']==0x100000
    top=final['symbols']['__kernel_end']['value']
    assert top%4096==0 and 0x100000<top<=0x3ff000
    assert max(row['address']+row['memory_bytes'] for row in final['segments'] if row['type']==1)<=top
    return dict(images=results, all_native_text_bytes_bound=True,
                kernel_reserved_interval=[0x100000,top],
                independently_admitted_graph_objects=[28,5,4],
                linked_object_count=43,declared_rel32_calls=47,
                unified_43_object_gate_claimed=False,
                allocated_sections_identical=True, loaded_bytes_checked=True,
                separately_bound_privilege_objects=len(built['standalone']),
                mixed_profile_prelink_claimed=False)


def link_native(output, observer, linker, built):
    """Link exact sealed inputs and return the final ELF64/ELF32 identities."""
    verify_build(built)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output / 'guest.elf', output / 'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'], built['object_sha256']) as native:
        _run(output, 'link', [built['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', linker, '-o', linked,
            *boot['paths'], *native['paths']], pass_fds=boot['descriptors'] + native['descriptors'])
        verify_originals([observer], boot['payloads'])
        verify_originals(built['object_paths'], native['payloads'])
        sealing = dict(objects=len(native['paths']), object_sha256=native['sha256'],
                       seals=native['seals'], observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id,
                  linker=linker_id, sealed_inputs=sealing, executable_binding=proof,
                  image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:
        parser.add_argument('--'+name, type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        report = json.loads(args.verify_only.read_bytes())
        if report['schema'] == 'heptakernel.elf64-fixed-prepare-native-build.v1':
            verify_prepare(report)
        else:
            verify_build(report)
        print(json.dumps(dict(status='VERIFIED', schema=report['schema'])))
        return
    required = ('core-compiler', 'views-compiler-dir', 'disjoint-compiler-dir') if args.prepare_only else COMPILERS
    if args.output is None or any(getattr(args, name.replace('-', '_')) is None for name in required):
        parser.error('building requires --output and '+', '.join('--'+name for name in required))
    report = (build_prepare if args.prepare_only else build)(args.output, args)
    print(json.dumps(dict(status=report['status'], schema=report['schema'],
        objects=5 if args.prepare_only else report['linked_object_count'])))


if __name__ == '__main__':
    main()
