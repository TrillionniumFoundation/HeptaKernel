#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build two ordinary anonymous-VM policy providers for the default layout.

These objects only transform caller-owned books and shadow tables. They do
not allocate, clear physical pages, publish a live PDE or implement a syscall
coordinator. The original fixture providers and compiler locks stay unchanged.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Anonymous VM binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import bootstrap_hia_link_views as views
import build_hia_linux_vfs_dispatch as unified
import hia_link_scalar_support as object_support
import hia_link_views_support as view_support

ABI = ROOT / 'compatibility/disk-init-anon-model-abi.json'
PROFILE = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
ORIGINAL_PROFILE = b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n'
EXPORTS = {'map': 'native_disk_init_anon_map', 'shadow': 'native_disk_init_anon_shadow'}
SOURCES = {name: ROOT / ('src/disk_init_anon_' + name + '.hepta') for name in EXPORTS}
ORIGINALS = {name: ROOT / ('src/guest_anon_' + name + '.hepta') for name in EXPORTS}
EDITS = {
    'map': (
        ('f0__map_found__base', 0x40000000, 0x40200000),
        ('f0__protect_address__lo', 0x40000000, 0x40200000),
        ('f0__protect_address__hi', 0x40040000, 0x40240000),
        ('f0__protect_begin__base', 0x40000000, 0x40200000),
        ('f0__unmap_address__lo', 0x40000000, 0x40200000),
        ('f0__unmap_address__hi', 0x40040000, 0x40240000),
        ('f0__unmap_begin__base', 0x40000000, 0x40200000),
        ('f0__proposal_value__lo', 0x400000, 0xc01000),
        ('f0__proposal_value__hi', 0xc00000, 0x4000000),
        ('valid_book__range__lo', 0x400000, 0xc01000),
        ('valid_book__range__hi', 0xc00000, 0x4000000),
    ),
    'shadow': (
        ('valid_book_at__range__lo', 0x400000, 0xc01000),
        ('valid_book_at__range__hi', 0xc00000, 0x4000000),
    ),
}
sha = lambda data: hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def source_paths():
    paths = {ABI, Path(__file__).resolve(), *SOURCES.values(), *ORIGINALS.values(),
             ROOT / 'compatibility/hia-toolchain-lock.json', *views.input_paths(),
             *unified.prelink_input_paths(), ROOT / 'tests/test_hia_link_scalar.py'}
    for module in (views, unified, unified.strict, object_support, view_support):
        paths.add(Path(module.__file__).resolve())
    for name in ('hia_object_snapshot.py', 'hia_view_prelink24.py', 'hia_view_prelink32.py'):
        paths.add(ROOT / 'tools' / name)
    return sorted(paths)


def _line(variable, value):
    return ('  ' + variable + ':u64 = const() {"value":' + str(value) + '}\n').encode()


def adapted_source(name):
    original = ORIGINALS[name].read_bytes()
    assert original.startswith(ORIGINAL_PROFILE)
    body = original[len(ORIGINAL_PROFILE):]
    old_definition = b'fn f0('
    new_definition = b'fn ' + EXPORTS[name].encode() + b'('
    assert body.startswith(old_definition) and body.count(old_definition) == 1
    assert b'"function":"f0"' not in body
    changed = body.replace(old_definition, new_definition, 1)
    for variable, before, after in EDITS[name]:
        old, new = _line(variable, before), _line(variable, after)
        assert changed.count(old) == 1 and new not in changed, (name, variable)
        changed = changed.replace(old, new, 1)
    restored = changed
    for variable, before, after in reversed(EDITS[name]):
        old, new = _line(variable, before), _line(variable, after)
        assert restored.count(new) == 1
        restored = restored.replace(new, old, 1)
    assert restored.replace(new_definition, old_definition, 1) == body
    return PROFILE + b'exports(' + EXPORTS[name].encode() + b')\n' + changed


def provider_binding(name):
    original, adapted = ORIGINALS[name].read_bytes(), adapted_source(name)
    assert SOURCES[name].read_bytes() == adapted
    return dict(source=str(SOURCES[name].relative_to(ROOT)), source_sha256=sha(adapted),
        original_source=str(ORIGINALS[name].relative_to(ROOT)), original_source_sha256=sha(original),
        export=EXPORTS[name], original_public_definition='f0', public_definition_only_renamed=True,
        constant_edits=[dict(variable=variable, before=before, after=after)
                        for variable, before, after in EDITS[name]],
        inverse_adaptation_is_byte_identical=True,
        original_body_preserved_except_listed_constants_and_public_definition=True)


def binding():
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-anon-model-abi.v1'
    assert abi['profile'] == 'hepta.hia.program.link-views.v1'
    assert abi['virtual_window'] == [0x40200000, 0x40240000]
    assert abi['physical_policy_window'] == [0xc01000, 0x4000000]
    assert abi['window_pages'] == 64 and abi['page_bytes'] == 4096
    assert abi['book'] == dict(bytes=544, magic=int.from_bytes(b'HKVM0001', 'little'),
        version=1, header_bytes=32, generation_minimum=1, frame_count=64,
        fields=['magic', 'version', 'generation', 'count', 'frames[64]'])
    assert abi['map'] == dict(request_admission_bytes=64, request_transition_header_bytes=32,
        maximum_transition_request_bytes=544, reply_bytes=32, state_bytes=544,
        result='u32', arguments=['request:readbuf', 'reply:mutbuf', 'state:mutbuf'],
        reply_fields=['status', 'value', 'first', 'pages'], admission_operation=0,
        transition_operations=list(range(1, 12)), generation_increment=1,
        partial_mprotect_prefix_retained=True)
    assert abi['shadow'] == dict(request_bytes=5216, reply_bytes=16, state_bytes=4096,
        result='u32', arguments=['request:readbuf', 'reply:mutbuf', 'state:mutbuf'],
        request_regions=dict(header=[0,32], old_book=[32,544], new_book=[576,544],
                             current_table=[1120,4096]),
        reply_fields=['status', 'changed_entries'], table_entries=512, owned_entries=64,
        all_unowned_entries_zero=True, hardware_accessed_dirty_mask=0x60)
    assert abi['closed_graph'] == dict(objects=2, abi_records=2, rel32_calls=0,
        native_gate_capacity=24, cross_graph_imports=0)
    assert abi['scope'] == dict(pmm_ownership_authenticated=False, physical_allocation=False,
        physical_zeroing=False, live_page_table_publication=False, syscall_coordinator=False,
        standalone_contract_qualifies_default_runtime=False, smp=False)
    assert abi['full_linux_acceptance'] == 'HOLD'
    providers = {name:provider_binding(name) for name in EXPORTS}
    assert abi['providers'] == providers
    return dict(abi=identity(ABI), contract=abi, providers=providers,
                complete_original_to_new_adaptation_verified=True)


def closure(paths):
    records = [row for path in paths for row in view_support.abi_records(Path(path))]
    exports = [row['name'] for row in records if row['kind'] == 2]
    imports = [row['name'] for row in records if row['kind'] == 1]
    assert len(exports) == len(set(exports)) and not imports
    return dict(exports=sorted(exports), imports=[], closed=True)


def write_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + '.new')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-anon-model-build.v1', status='COMPILING',
        output=str(output), objects={}, runtime_qualified=False,
        actual_runtime_graph=False, full_linux_acceptance='HOLD', exports=EXPORTS)
    try:
        report['binding'] = binding()
        report['source_inputs'] = {str(path):identity(path) for path in source_paths()}
        compilers = dict(core=Path(args.core_compiler).resolve(),
            views=Path(args.views_compiler_dir).resolve() / 'compiler-rebuilt-2')
        report['toolchains'] = dict(views=views.validate_compiler(compilers['views'].parent))
        lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(compilers['core'].read_bytes()) == lock['compiler_sha256']
        report['compiler_identities'] = {name:identity(path) for name,path in compilers.items()}
        report['tools'] = {name:identity(Path(shutil.which(name)).resolve()) for name in ('ld','nm')}
        compiled = output / 'objects'
        compiled.mkdir()
        for name in EXPORTS:
            row = unified.strict.compile_twice(compilers['views'], compiled, name, SOURCES[name].read_bytes())
            row.update(original_source=identity(ORIGINALS[name]), adapted_source=identity(SOURCES[name]),
                source=identity(compiled / (name + '.hepta')),
                complete_original_to_new_adaptation_verified=True,
                compile_outputs=[identity(compiled / (name + f'.compile-{i}.stdout')) for i in range(2)])
            report['objects'][name] = row
        paths = [row['path'] for row in report['objects'].values()]
        hashes = [row['object_sha256'] for row in report['objects'].values()]
        admission = output / 'admission'; admission.mkdir()
        linked = unified.admit_and_link(compilers['core'], admission, list(map(Path, paths)),
            exported=EXPORTS['map'], expected_object_sha256=hashes)
        report['graph'] = dict(object_paths=paths, object_sha256=hashes, **linked)
        report['closure'] = closure(paths)
        report['gate_files'] = {name:identity(admission/name)
            for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        report['shared_library'] = identity(linked['linked']['path'])
        for name,row in report['source_inputs'].items():
            target = output / 'inputs' / Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            data = Path(name).read_bytes(); assert sha(data) == row['sha256']
            target.write_bytes(data)
        verify(report)
        report.update(status='COMPILED', every_source_and_tool_reread=True,
                      native_prelink_pass=True, complete_native_text_bound=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify(built):
    assert built['schema'] == 'heptakernel.disk-init-anon-model-build.v1'
    assert built['status'] in ('COMPILING', 'COMPILED')
    assert built['binding'] == binding() and built['exports'] == EXPORTS
    assert set(built['objects']) == set(EXPORTS)
    for group in ('source_inputs','compiler_identities','tools'):
        for row in built[group].values():
            assert identity(row['path']) == row
    assert set(built['source_inputs']) == {str(path) for path in source_paths()}
    assert views.validate_compiler(Path(built['compiler_identities']['views']['path']).parent) == built['toolchains']['views']
    core_lock = json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert built['compiler_identities']['core']['sha256'] == core_lock['compiler_sha256']
    graph = built['graph']
    assert len(graph['object_paths']) == len(graph['object_sha256']) == 2
    for index,name in enumerate(EXPORTS):
        row = built['objects'][name]
        assert identity(ORIGINALS[name]) == row['original_source']
        assert identity(SOURCES[name]) == row['adapted_source']
        assert identity(row['source']['path']) == row['source']
        assert Path(row['source']['path']).read_bytes() == SOURCES[name].read_bytes() == adapted_source(name)
        assert row['source_sha256'] == sha(adapted_source(name))
        assert row['compiler_sha256'] == built['compiler_identities']['views']['sha256']
        assert graph['object_paths'][index] == row['path']
        assert graph['object_sha256'][index] == row['object_sha256']
        raw = Path(row['path']).read_bytes(); assert sha(raw) == row['object_sha256']
        text = object_support.elf(raw)['sections']['.text']['data']
        assert (len(text),sha(text)) == (row['text_bytes'],row['text_sha256'])
        assert view_support.abi_records(Path(row['path'])) == row['abi']
        for receipt in row['compile_outputs']:
            assert identity(receipt['path']) == receipt and Path(receipt['path']).read_bytes() == raw
    gate = graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code']) == (2,2,0,24,0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    assert closure(graph['object_paths']) == built['closure'] == dict(exports=sorted(EXPORTS.values()), imports=[], closed=True)
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        row = built['gate_files'][name]
        assert identity(row['path']) == row and row['sha256'] == gate[field]
    shared = built['shared_library']
    assert identity(shared['path']) == shared
    assert shared['path'] == graph['linked']['path'] and shared['sha256'] == graph['linked']['shared_sha256']
    output = Path(built['output'])
    for name,row in built['source_inputs'].items():
        assert sha((output/'inputs'/Path(name).relative_to(ROOT)).read_bytes()) == row['sha256']
    assert not built['runtime_qualified'] and not built['actual_runtime_graph']
    assert built['full_linux_acceptance'] == 'HOLD'
    return built
