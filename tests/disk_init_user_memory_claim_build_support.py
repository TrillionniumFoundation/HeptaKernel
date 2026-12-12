#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal six-page initial user-memory claiming with the three unchanged native PMM objects."""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import disk_init_pmm_build_support as pmm
ROOT,sha,identity,write_json=pmm.ROOT,pmm.sha,pmm.identity,pmm.write_json
SOURCE=ROOT/'src/disk_init_user_memory_claim.hepta'
ABI=ROOT/'compatibility/disk-init-user-memory-claim-abi.json'
EXPORT='native_disk_init_user_memory_claim'


def source_paths():
    return sorted(set(pmm.source_paths())|{SOURCE,ABI,Path(__file__).resolve()})


def binding():
    c=json.loads(ABI.read_bytes());s=SOURCE.read_bytes()
    assert c['schema']=='heptakernel.disk-init-user-memory-claim-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==sha(s)
    assert c['profile']=='hepta.hia.program.disjoint.v1' and c['export']==EXPORT and c['result']=='u64'
    assert c['arguments']==['pool:readbuf','metadata:mutbuf','work:mutbuf'] and c['exact_root_bytes']==[12288,4096,12288]
    assert c['allocator_window']==[0xc01000,0x4000000] and c['page_bytes']==4096 and c['page_count']==6
    assert c['purpose_initial_user_memory']==2 and c['alignment_pages']==1
    assert c['page_order']==['stack','code','data0','data1','data2','data3']
    assert c['user_virtual_addresses']==[0x40002000,0x40000000,0x40004000,0x40005000,0x40006000,0x40007000]
    assert c['loader_alias']==dict(base=0x610000,bytes=20480,page_order=['code','data0','data1','data2','data3'],supervisor_only=True,writable=True,executable=False,established_by_separate_paging_owner=True)
    assert c['work_regions']==dict(receipt=[0,256],allocator_request=[256,32],allocator_reply=[288,24],current_metadata=[320,4096],before_metadata=[4416,4096],staged_receipt=[8512,256])
    assert c['untouched_work_regions']==[[312,8],[8768,3520]]
    assert c['allocator_request_sequence']==[[2,0,0,0]]+[[0,1,0,0]]*6+[[2,0,0,0]]
    assert c['closed_graph']==dict(objects=4,abi_records=7,rel32_calls=3,native_gate_capacity=24,original_pmm_objects=3,cross_graph_imports=0)
    assert c['receipt']['fields']==['magic','version','page_count','page_bytes','used_metadata_bytes','arena_count','free_before','free_after','alignment_pages','purpose','pool_low','pool_high','stack_virtual_address','code_virtual_address','data_virtual_address','loader_alias','stack_physical','code_physical','data0_physical','data1_physical','data2_physical','data3_physical','stack_arena','code_arena','data0_arena','data1_arena','data2_arena','data3_arena','reserved0','reserved1','reserved2','reserved3']
    assert c['receipt']['magic']==int.from_bytes(b'HKUSR001','little') and c['receipt']['magic_published_last']
    assert c['receipt']['root']=='work' and c['receipt']['offset']==0 and c['receipt']['bytes']==256
    assert c['receipt']['physical_pages_offset']==128 and c['receipt']['arena_indices_offset']==176
    assert c['full_linux_acceptance']=='HOLD'
    assert s.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,original_pmm_binding=pmm.binding())


def build(output,args,base_pmm=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    r=dict(schema='heptakernel.disk-init-user-memory-claim-native-build.v1',status='FAIL',output=str(output),actual_runtime_graph=False,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        r['binding']=binding();original=pmm.build(output/'base-pmm',args) if base_pmm is None else base_pmm;pmm.verify(original);r['base_pmm']=original
        r['source_inputs']={str(p):identity(p) for p in source_paths()}
        compiler=Path(args.disjoint_compiler_dir).resolve()/'compiler-rebuilt-2';core=Path(args.core_compiler).resolve()
        r['compiler_identities']=dict(disjoint=identity(compiler),core=identity(core))
        for name in ('core','disjoint'):assert r['compiler_identities'][name]==original['compiler_identities'][name]
        r['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('ld','nm')}
        compiled=output/'objects';compiled.mkdir()
        row=pmm.unified.strict.compile_twice(compiler,compiled,'user-memory-claim',SOURCE.read_bytes())
        row.update(original_source=identity(SOURCE),source=identity(compiled/'user-memory-claim.hepta'),complete_source_unchanged=True,compile_outputs=[identity(compiled/f'user-memory-claim.compile-{i}.stdout') for i in range(2)])
        r['native']=row;paths=original['graph']['object_paths']+[row['path']];hashes=original['graph']['object_sha256']+[row['object_sha256']]
        gate=output/'admission';gate.mkdir();admitted=pmm.unified.admit_and_link(core,gate,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        r['graph']=dict(object_paths=paths,object_sha256=hashes,**admitted);r['closure']=pmm.closure(paths)
        r['gate_files']={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')};r['shared_library']=identity(admitted['linked']['path'])
        for name,value in r['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);data=Path(name).read_bytes();assert sha(data)==value['sha256'];target.write_bytes(data)
        verify(r);r.update(status='COMPILED',original_three_objects_exactly_retained=True,original_pmm_graph_is_exact_prefix=True,native_prelink_pass=True,every_source_and_tool_reread=True,complete_native_text_bound=True)
    except BaseException as error:r['error']=repr(error);raise
    finally:write_json(output/'report.json',r)
    return r


def verify(built):
    assert built['binding']==binding();original=built['base_pmm'];pmm.verify(original)
    for group in ('source_inputs','compiler_identities','tools'):
        for value in built[group].values():assert identity(value['path'])==value
    assert set(built['source_inputs'])=={str(p) for p in source_paths()}
    row,graph=built['native'],built['graph']
    assert graph['object_paths']==original['graph']['object_paths']+[row['path']]
    assert graph['object_sha256']==original['graph']['object_sha256']+[row['object_sha256']]
    assert identity(SOURCE)==row['original_source'] and identity(row['source']['path'])==row['source']
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes() and row['source_sha256']==sha(SOURCE.read_bytes())
    assert row['compiler_sha256']==built['compiler_identities']['disjoint']['sha256']
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256'];text=pmm.object_support.elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text))==(row['text_bytes'],row['text_sha256']) and pmm.view_support.abi_records(Path(row['path']))==row['abi']
    for value in row['compile_outputs']:assert identity(value['path'])==value and Path(value['path']).read_bytes()==raw
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(4,7,3,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256'] and pmm.closure(graph['object_paths'])==built['closure']
    assert built['closure']==dict(exports=sorted(original['closure']['exports']+[EXPORT]),imports=sorted(original['closure']['imports']+['native_disk_init_pmm_pages']),closed=True)
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        value=built['gate_files'][name];assert identity(value['path'])==value and value['sha256']==gate[field]
    value=built['shared_library'];assert identity(value['path'])==value and value['path']==graph['linked']['path'] and value['sha256']==graph['linked']['shared_sha256']
    for name,value in built['source_inputs'].items():assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==value['sha256']
