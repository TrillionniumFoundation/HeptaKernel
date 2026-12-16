#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind and compile the ordinary, read-only combined anonymous/heap ownership guard."""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Ownership binding requires Python assertions')
import disk_init_anon_model_build_support as common
ROOT = common.ROOT
SOURCE = ROOT/'src/disk_init_combined_ownership.hepta'
ABI = ROOT/'compatibility/disk-init-combined-ownership-abi.json'
AUTHOR = ROOT/'tools/author_disk_init_combined_ownership.py'
EXPORTS = {'ownership': 'native_disk_init_combined_ownership'}
identity, sha, write_json = common.identity, common.sha, common.write_json


def source_paths():
    inherited = set(common.source_paths())
    inherited -= {common.ABI, *common.SOURCES.values(), *common.ORIGINALS.values()}
    return sorted(inherited | {SOURCE, ABI, AUTHOR, Path(__file__).resolve(),
        ROOT/'tools/author_hia_scalar_prelink.py',ROOT/'tools/author_disk_init_anon_ownership.py',
        ROOT/'src/disk_init_anon_ownership.hepta',ROOT/'compatibility/disk-init-anon-ownership-abi.json',
        ROOT/'tests/test_disk_init_combined_ownership.py',ROOT/'docs/native-disk-init-combined-ownership.md'})


def binding():
    abi = json.loads(ABI.read_bytes())
    data = SOURCE.read_bytes()
    assert abi['schema'] == 'heptakernel.disk-init-combined-ownership-abi.v1'
    assert abi['source_sha256'] == sha(data) == abi['authoring']['source_sha256']
    assert abi['root_bytes'] == [12288, 12288, 5184]
    assert abi['arguments'] == ['pool:readbuf', 'claim:readbuf', 'combined_owner:readbuf']
    assert abi['result'] == 'u64' and abi['effects'] == ['read', 'trap']
    assert abi['export'] == EXPORTS['ownership']
    assert abi['owner_state'] == dict(metadata_offset=0,metadata_capacity=4096,
        mmap_book_offset=4096,heap_book_offset=4640,book_bytes=544,book_slots=[64,64],logical_slots=128)
    assert abi['physical_policy_window']==[0xc01000,0x4000000] and abi['physical_page_bytes']==4096
    assert abi['physical_capacity_increased'] is False
    assert abi['publication']['exact_initial_plus_both_ledgers_occupied_set'] is True
    assert abi['publication']['independent_heap_ledger_unchecked'] is False
    original=ROOT/abi['original_source']['path']
    assert sha(original.read_bytes())==abi['original_source']['sha256']=='31e8e87d19032bbbf9af116315aa1d204f8be8cddd67b7715078d491cbd901cf'
    import author_disk_init_combined_ownership as authoring
    _,unchanged=authoring.authoring_source()
    assert unchanged==abi['authoring']['unchanged_function_sha256'] and len(unchanged)==11
    assert abi['authoring']['changed_functions']==list(authoring.CHANGED_FUNCTIONS)
    assert sha((ROOT/'tools/author_disk_init_anon_ownership.py').read_bytes())==abi['authoring']['original_author_sha256']
    assert abi['statuses'] == dict(success=0, invalid_shape_pool_claim_header_or_book=-22,
                                   metadata_or_ownership_mismatch=-5)
    assert data.startswith(b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
                           b'exports(native_disk_init_combined_ownership)\n')
    assert all(token not in data for token in
        (b'import ', b':mutbuf', b'buffer.store(', b'borrow.mut', b'x86.', b'effects(read,write'))
    assert abi['default_runtime_integrated'] is False and abi['full_linux_acceptance'] == 'HOLD'
    return dict(abi=identity(ABI), source=identity(SOURCE), author=identity(AUTHOR), contract=abi)


def build(output, args):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    built = dict(schema='heptakernel.disk-init-combined-ownership-build.v1', status='COMPILING',
        output=str(output), exports=EXPORTS, runtime_qualified=False, actual_runtime_graph=False,
        physical_memory_access=False,physical_capacity_increased=False,logical_slots=128,
        physical_capacity_source='unchanged original pool geometry',full_linux_acceptance='HOLD')
    try:
        built['binding'] = binding()
        built['source_inputs'] = {str(p): identity(p) for p in source_paths()}
        core = Path(args.core_compiler).resolve()
        views = Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2'
        built['toolchains'] = dict(views=common.views.validate_compiler(views.parent))
        lock = json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes()) == lock['compiler_sha256']
        built['compiler_identities'] = {k:identity(v) for k,v in dict(core=core,views=views).items()}
        built['tools'] = {k:identity(Path(shutil.which(k)).resolve()) for k in ('ld','nm')}
        objects = output/'objects'; objects.mkdir()
        row = common.unified.strict.compile_twice(views, objects, 'ownership', SOURCE.read_bytes())
        row['source'] = identity(objects/'ownership.hepta')
        row['compile_outputs'] = [identity(objects/f'ownership.compile-{i}.stdout') for i in range(2)]
        built['objects'] = dict(ownership=row)
        paths = [Path(row['path'])]; hashes = [row['object_sha256']]
        admission = output/'admission'; admission.mkdir()
        linked = common.unified.admit_and_link(core, admission, paths,
            exported=EXPORTS['ownership'], expected_object_sha256=hashes)
        built['graph'] = dict(object_paths=list(map(str,paths)), object_sha256=hashes, **linked)
        built['closure'] = common.closure(paths)
        built['gate_files'] = {n:identity(admission/n) for n in
                              ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        built['shared_library'] = identity(linked['linked']['path'])
        for name,row in built['source_inputs'].items():
            target = output/'inputs'/Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            data = Path(name).read_bytes(); assert sha(data) == row['sha256']
            target.write_bytes(data)
        verify(built)
        built.update(status='COMPILED', native_prelink_pass=True,
                     complete_native_text_bound=True, every_source_and_tool_reread=True)
    except BaseException as error:
        built.update(status='FAIL',error=repr(error)); raise
    finally:
        write_json(output/'report.json', built)
    return built


def verify(built):
    assert built['schema'] == 'heptakernel.disk-init-combined-ownership-build.v1'
    assert built['status'] in ('COMPILING','COMPILED')
    assert built['binding'] == binding() and built['exports'] == EXPORTS
    assert set(built['source_inputs']) == set(map(str,source_paths()))
    for group in ('source_inputs','compiler_identities','tools'):
        for item in built[group].values(): assert identity(item['path']) == item
    assert common.views.validate_compiler(Path(built['compiler_identities']['views']['path']).parent) == built['toolchains']['views']
    row = built['objects']['ownership']
    assert row['compiler_sha256'] == built['compiler_identities']['views']['sha256']
    assert row['source_sha256'] == sha(SOURCE.read_bytes())
    assert identity(row['source']['path']) == row['source']
    assert Path(row['source']['path']).read_bytes() == SOURCE.read_bytes()
    raw = Path(row['path']).read_bytes(); assert sha(raw) == row['object_sha256']
    text = common.object_support.elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text)) == (row['text_bytes'],row['text_sha256'])
    assert common.view_support.abi_records(Path(row['path'])) == row['abi']
    for item in row['compile_outputs']:
        assert identity(item['path']) == item and Path(item['path']).read_bytes() == raw
    graph = built['graph']; gate = graph['prelink']
    assert graph['object_paths'] == [row['path']] and graph['object_sha256'] == [row['object_sha256']]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code']) == (1,1,0,24,0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    assert common.closure(graph['object_paths']) == built['closure'] == dict(exports=list(EXPORTS.values()),imports=[],closed=True)
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        item = built['gate_files'][name]
        assert identity(item['path']) == item and item['sha256'] == gate[field]
    assert identity(built['shared_library']['path']) == built['shared_library']
    assert built['shared_library']['sha256'] == graph['linked']['shared_sha256']
    for name,item in built['source_inputs'].items():
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes()) == item['sha256']
    assert not built['runtime_qualified'] and not built['actual_runtime_graph']
    return built
