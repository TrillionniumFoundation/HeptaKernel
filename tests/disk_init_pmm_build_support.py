#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal the bounded boot PMM owner and two unchanged native HIA providers."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import build_hia_linux_vfs_dispatch as unified
import hia_link_scalar_support as object_support
import hia_link_views_support as view_support
import disk_init_resource_layout as resource_layout

SOURCE = ROOT / 'src/disk_init_arena_pmm.hepta'
ABI = ROOT / 'compatibility/disk-init-pmm-abi.json'
EXPORT = 'native_disk_init_pmm'
PROVIDERS = {
    'discover': (ROOT / 'src/pmm_multi_init.hepta', 'native_disk_init_pmm_discover'),
    'pages': (ROOT / 'src/pmm_multi_arena.hepta', 'native_disk_init_pmm_pages'),
}
PROFILE = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
sha = lambda data: hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def source_paths():
    paths = {SOURCE, ABI, Path(__file__).resolve(),
        *resource_layout.source_paths(),
        ROOT / 'src/disk_boot_memory.hepta',
        ROOT / 'compatibility/disk-boot-memory-abi.json',
        ROOT / 'compatibility/hia-toolchain-lock.json',
        *(path for path, _ in PROVIDERS.values()),
        *disjoint.input_paths(), *views.input_paths(),
        *unified.prelink_input_paths()}
    for module in (disjoint, views, unified, unified.strict,
                   object_support, view_support):
        paths.add(Path(module.__file__).resolve())
    for name in ('hia_object_snapshot.py', 'hia_view_prelink24.py',
                 'hia_view_prelink32.py'):
        paths.add(ROOT / 'tools' / name)
    paths.add(ROOT / 'tests/test_hia_link_scalar.py')
    return sorted(paths)


def adapted_source(name):
    path, public = PROVIDERS[name]
    original = path.read_bytes()
    header, body = original.split(b'\n', 1)
    assert header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    match = re.match(rb'fn ([A-Za-z_0-9]+)\(', body)
    assert match is not None
    prior = match.group(1)
    assert body.count(b'fn ' + prior + b'(') == 1
    assert not re.search(rb'"function"\s*:\s*"' + prior + rb'"', body)
    changed = body.replace(b'fn ' + prior + b'(', b'fn ' + public.encode() + b'(', 1)
    assert changed.replace(b'fn ' + public.encode() + b'(', b'fn ' + prior + b'(', 1) == body
    return PROFILE + b'exports(' + public.encode() + b')\n' + changed


def binding():
    resource_layout.restore_source(str(SOURCE.relative_to(ROOT)))
    contract = json.loads(ABI.read_bytes())
    source = SOURCE.read_bytes()
    assert contract['schema'] == 'heptakernel.disk-init-pmm-abi.v1'
    assert contract['source'] == 'src/disk_init_arena_pmm.hepta'
    assert contract['source_sha256'] == sha(source)
    assert contract['profile'] == 'hepta.hia.program.disjoint.v1'
    assert contract['export'] == EXPORT and contract['result'] == 'u64'
    assert contract['arguments'] == ['boot:readbuf', 'work:mutbuf', 'metadata:mutbuf']
    assert contract['exact_root_bytes'] == [16384, 12288, 4096]
    assert contract['allocator_window'] == [0xc01000, 0x4000000]
    assert contract['permanent_prefix_reservation'] == [0, 0xc01000]
    assert contract['maximum_window_pages'] == 13311
    assert contract['maximum_arenas'] == 32
    assert contract['metadata_capacity_bytes'] == 4096
    assert contract['metadata_upper_bound_bytes'] == 4027
    assert contract['work_regions'] == dict(receipt=[0,128],
        init_request=[128,4176], init_reply=[4320,32], count_request=[4352,32],
        count_reply=[4384,24], staged_metadata=[4416,4096])
    assert contract['untouched_work_regions'] == [[4304,16],[4408,8],[8512,3776]]
    assert contract['closed_graph'] == dict(objects=3, abi_records=5,
        rel32_calls=2, native_gate_capacity=24, cross_graph_imports=0)
    assert contract['full_linux_acceptance'] == 'HOLD'
    assert source.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
                            + b'exports(' + EXPORT.encode() + b')\n')
    prior = json.loads((ROOT / contract['boot_input']['abi']).read_bytes())
    assert prior['schema'] == contract['boot_input']['schema']
    assert prior['source_sha256'] == sha((ROOT / 'src/disk_boot_memory.hepta').read_bytes())
    assert prior['receipt_offset'] == 32 and prior['receipt_version'] == 2
    assert prior['work_layout']['regions']['canonical'] == [3800,3072]
    assert prior['work_layout']['regions']['reservation_request'] == [9984,1072]
    providers = {}
    for name, (path, public) in PROVIDERS.items():
        assert contract['providers'][name] == dict(source=str(path.relative_to(ROOT)),
            source_sha256=sha(path.read_bytes()), linked_export=public,
            original_body_preserved_except_public_definition=True)
        providers[name] = dict(source=identity(path), adapted_source_sha256=sha(adapted_source(name)))
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
                providers=providers, admitted_boot_source=identity(ROOT / 'src/disk_boot_memory.hepta'))


def closure(paths):
    records = [row for path in paths for row in view_support.abi_records(Path(path))]
    exports = [row['name'] for row in records if row['kind'] == 2]
    imports = [row['name'] for row in records if row['kind'] == 1]
    assert len(exports) == len(set(exports)) and set(imports) <= set(exports)
    return dict(exports=sorted(exports), imports=sorted(imports), closed=True)


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-pmm-native-build.v1', status='FAIL',
        output=str(output), objects={}, runtime_qualified=False,
        actual_runtime_graph=False, full_linux_acceptance='HOLD')
    try:
        report['binding'] = binding()
        report['source_inputs'] = {str(path):identity(path) for path in source_paths()}
        compilers = dict(core=Path(args.core_compiler).resolve(),
            views=Path(args.views_compiler_dir).resolve() / 'compiler-rebuilt-2',
            disjoint=Path(args.disjoint_compiler_dir).resolve() / 'compiler-rebuilt-2')
        report['toolchains'] = dict(views=views.validate_compiler(compilers['views'].parent),
            disjoint=disjoint.validate_compiler(compilers['disjoint'].parent))
        lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(compilers['core'].read_bytes()) == lock['compiler_sha256']
        report['compiler_identities'] = {name:identity(path) for name,path in compilers.items()}
        report['tools'] = {name:identity(Path(shutil.which(name)).resolve()) for name in ('ld','nm')}
        compiled = output / 'objects'
        compiled.mkdir()
        for name in ('coordinator', *PROVIDERS):
            path = SOURCE if name == 'coordinator' else PROVIDERS[name][0]
            source = path.read_bytes() if name == 'coordinator' else adapted_source(name)
            compiler = compilers['disjoint' if name == 'coordinator' else 'views']
            row = unified.strict.compile_twice(compiler, compiled, name, source)
            row.update(original_source=identity(path), source=identity(compiled / (name+'.hepta')),
                original_body_preserved_except_public_definition=name != 'coordinator',
                complete_coordinator_source_unchanged=name == 'coordinator',
                compile_outputs=[identity(compiled / (name+f'.compile-{i}.stdout')) for i in range(2)])
            report['objects'][name] = row
        paths = [row['path'] for row in report['objects'].values()]
        hashes = [row['object_sha256'] for row in report['objects'].values()]
        admission = output / 'admission'
        admission.mkdir()
        graph = unified.admit_and_link(compilers['core'], admission,
            list(map(Path,paths)), exported=EXPORT, expected_object_sha256=hashes)
        report['graph'] = dict(object_paths=paths, object_sha256=hashes, **graph)
        report['closure'] = closure(paths)
        report['gate_files'] = {name:identity(admission/name)
            for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        report['shared_library'] = identity(graph['linked']['path'])
        for name,row in report['source_inputs'].items():
            target = output / 'inputs' / Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            data = Path(name).read_bytes()
            assert sha(data) == row['sha256']
            target.write_bytes(data)
        verify(report)
        report.update(status='COMPILED', every_source_and_tool_reread=True,
                      native_prelink_pass=True, complete_native_text_bound=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify(built):
    assert built['binding'] == binding()
    for group in ('source_inputs','compiler_identities','tools'):
        for row in built[group].values():
            assert identity(row['path']) == row
    assert set(built['source_inputs']) == {str(path) for path in source_paths()}
    graph = built['graph']
    assert len(graph['object_paths']) == len(graph['object_sha256']) == 3
    for index,name in enumerate(('coordinator',*PROVIDERS)):
        path = SOURCE if name == 'coordinator' else PROVIDERS[name][0]
        wanted = path.read_bytes() if name == 'coordinator' else adapted_source(name)
        row = built['objects'][name]
        assert identity(path) == row['original_source']
        assert identity(row['source']['path']) == row['source']
        assert Path(row['source']['path']).read_bytes() == wanted
        assert row['source_sha256'] == sha(wanted)
        assert row['compiler_sha256'] == built['compiler_identities']['disjoint' if name == 'coordinator' else 'views']['sha256']
        assert graph['object_paths'][index] == row['path']
        assert graph['object_sha256'][index] == row['object_sha256']
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        text = object_support.elf(raw)['sections']['.text']['data']
        assert (len(text),sha(text)) == (row['text_bytes'],row['text_sha256'])
        assert view_support.abi_records(Path(row['path'])) == row['abi']
        for receipt in row['compile_outputs']:
            assert identity(receipt['path']) == receipt
            assert Path(receipt['path']).read_bytes() == raw
    gate = graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code']) == (3,5,2,24,0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    assert closure(graph['object_paths']) == built['closure']
    assert built['closure'] == dict(exports=sorted([EXPORT,*[value[1] for value in PROVIDERS.values()]]),
        imports=sorted(value[1] for value in PROVIDERS.values()),closed=True)
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        row = built['gate_files'][name]
        assert identity(row['path']) == row and row['sha256'] == gate[field]
    shared = built['shared_library']
    assert identity(shared['path']) == shared
    assert shared['path'] == graph['linked']['path']
    assert shared['sha256'] == graph['linked']['shared_sha256']
    output = Path(built['output'])
    for name,row in built['source_inputs'].items():
        assert sha((output/'inputs'/Path(name).relative_to(ROOT)).read_bytes()) == row['sha256']
