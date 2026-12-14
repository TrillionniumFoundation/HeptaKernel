#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict ordinary graph for private default-layout executable materialization."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec image-plan qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_fd_plan_build_support as fd
import disk_init_elf_pages_support as pages
import bootstrap_hia_link_views as views
from hia_link_views_support import abi_records
sha,identity,elf=fd.sha,fd.identity,fd.elf
stack,disjoint,unified,write_json=fd.stack,fd.disjoint,fd.unified,fd.write_json
SOURCE=ROOT/'src/disk_init_exec_image_plan.hepta'
ABI=ROOT/'compatibility/disk-init-exec-image-plan-abi.json'
DOC=ROOT/'docs/native-disk-init-exec-image-plan.md'
EXPORT='native_disk_init_exec_image_plan'
VALIDATE=EXPORT+'_validate'
EXPORTS=(EXPORT,VALIDATE)
ROLES=('caller','fd_plan','fd_close','metadata','layout','pages','fill')
SCHEMA='heptakernel.disk-init-exec-image-plan-native.v1'
SOURCE_SHA256='63f9fd67b2334ecf8a3916c9037d494e496791809c91e0331e5663fa020fb59b'
ABI_SHA256='48bfd330b1e60758fa9ce8568dc597c9a525b3e06b5d8c5749dfd286641d911c'
RECORDS=json.loads(r'''{"caller":[["native_disk_init_exec_image_plan",2,[6,7],1,14,4,0,1],["native_disk_init_exec_image_plan_validate",2,[6,6,7],1,14,6,0,1],["native_disk_init_exec_fd_plan",1,[6,6,7],1,14,6,1,1],["native_disk_exec_load",1,[6,7,7],3,14,6,1,1],["native_disk_init_elf_layout",1,[6,6,7],3,14,6,1,1],["native_disk_init_elf_pages",1,[7,7,7],3,14,6,1,1]],"fd_plan":[["native_disk_init_exec_fd_plan",2,[6,6,7],1,14,6,0,1],["native_disk_init_exec_fd_plan_validate",2,[6,6,6],1,10,6,0,1],["fd_exec_close",1,[6,7,7],3,14,6,1,1]],"fd_close":[["fd_exec_close",2,[6,7,7],3,14,6,0,1]],"metadata":[["native_disk_exec_load",2,[6,7,7],3,14,6,0,1]],"layout":[["native_disk_init_elf_layout",2,[6,6,7],3,14,6,0,1]],"pages":[["native_disk_exec_plan",2,[6,7,7],3,14,6,0,1],["native_disk_init_elf_pages",2,[7,7,7],3,14,6,0,1],["native_disk_exec_fill",1,[6,7,7],3,14,6,5,1]],"fill":[["native_disk_exec_fill",2,[6,7,7],3,14,6,0,1]]}''')
PROVIDER_PINS=json.loads(r'''{"fd_plan":{"source_sha256":"8469921b5baddbdc105a92c79531c1a93c67472355e9f00b78cc1461181e4134","object_sha256":"d71157e5b693dc0dbab938519998ba0adf4b24c1b512f123ca73b8cf38035c59"},"fd_close":{"source_sha256":"7789f716b5e3292d775e355185546a358c98274d3f5fc69d91ed9bc7fde9ba8b","object_sha256":"2d00884ac4fb2527592400ba294e13db7a6a2f89486310a5a8bffef3353eb8d4"},"metadata":{"source_sha256":"2b17b72c120241525610c8101df5f3323cf96f2b2381d0cd9f3419a3286d3109","object_sha256":"f60b9da5ce77ed2ab1ad5166ac6bc28f60fe7e77b7653006ed90becf82424113"},"layout":{"source_sha256":"8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6","object_sha256":"029b291ed2df971abb56e1e045a98201b01c43902851008c21b29fccdfe843ee"},"pages":{"source_sha256":"1dedd05b6d9c6d1cf7521f8f307ff9453361073baad97902c7dcbae1eeec6ea0","object_sha256":"9938dde4987757951bcce5707d6337a0c7ea07183e3611d3e6ef8910f8eb347d"},"fill":{"source_sha256":"97499a1f3e5797552f4c839bc134e2131d41c6b58fd25367f2a7a7c76b939eb0","object_sha256":"e16743d1bd567efc069b530e07fbb07899afc49db1628ecd88907de606388a7a"}}''')
FUNCTIONS=(EXPORT,VALIDATE,'eip_fd','eip_candidate','eip_metadata','eip_layout','eip_pages',
    'eip_publish','eip_header','eip_read','eip_mut_word','eip_write','eip_copy','eip_equal')
SOURCE_PATHS=dict(fd_plan='src/disk_init_exec_fd_plan.hepta',
    fd_close='src/vfs_fd_exec_close.hepta',metadata='src/elf64_load_metadata.hepta',
    layout='src/disk_init_elf_layout.hepta',pages='src/disk_init_elf_pages.hepta',
    fill='src/elf64_page_fill.hepta')
ORIGINAL_SOURCE_SHA256=dict(fd_plan='8469921b5baddbdc105a92c79531c1a93c67472355e9f00b78cc1461181e4134',
    fd_close='354516391617eeffa0c31a639b93c47c691c8ba9dfd318e8e332eacc8d787798',
    metadata='d43ba3291340e7302dd6b0925e5884a48ff78bde3a4abc35977a45d3bd207014',
    layout='8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6',
    pages='1dedd05b6d9c6d1cf7521f8f307ff9453361073baad97902c7dcbae1eeec6ea0',
    fill='02204a5015f27aa51a37423f0e384cbeb782e4a597778390883dc0b515f48b34')

def own_source_paths():
    return {SOURCE,ABI,DOC,Path(__file__).resolve(),
        *(ROOT/name for name in SOURCE_PATHS.values()),
        ROOT/'compatibility/elf64-load-metadata-abi.json',
        ROOT/'compatibility/disk-init-elf-layout-abi.json',
        *pages.source_paths(),*stack.source_paths()}

def source_paths():
    paths=own_source_paths()|set(fd.source_paths())|set(views.input_paths())
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[x.name for x in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+x.name for x in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def provider_sources():
    original={role:(ROOT/name).read_bytes() for role,name in SOURCE_PATHS.items()}
    assert {role:sha(raw) for role,raw in original.items()}==ORIGINAL_SOURCE_SHA256
    result=dict(original)
    result['fd_close']=fd.provider_source()
    result['metadata']=pages.baseline.adapted_source('load',original['metadata'])
    result['fill']=pages.baseline.adapted_source('fill',original['fill'])
    for role,raw in result.items():
        assert sha(raw)==PROVIDER_PINS[role]['source_sha256'],role
    return result

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();contract=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert contract['schema']=='heptakernel.disk-init-exec-image-plan-abi.v1'
    assert contract['source']==str(SOURCE.relative_to(ROOT)) and contract['source_sha256']==SOURCE_SHA256
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    assert contract['exports']==[
        dict(name=EXPORT,parameters=['readbuf','mutbuf'],result='u64',effects=['read','write','trap'],
             exact_root_bytes=[9072,43752],machine_argument_words=4),
        dict(name=VALIDATE,parameters=['readbuf','readbuf','mutbuf'],result='u64',effects=['read','write','trap'],
             exact_root_bytes=[9072,43752,43752],machine_argument_words=6)]
    assert (contract['input']['bytes'],contract['input']['candidate_file_bytes'])==(9072,4096)
    assert contract['plan']['bytes']==43752 and contract['plan']['image']==[18688,4096]
    assert contract['plan']['saved_input']==[192,9072]
    regions=contract['plan']['regions']
    assert [(x['offset'],x['bytes']) for x in regions]==[
        (0,128),(128,18384),(18512,32),(18544,40),(18584,64),(18648,4136),(22784,20480),(43264,488)]
    assert all(a['offset']+a['bytes']==b['offset'] for a,b in zip(regions,regions[1:]))
    assert regions[-1]['offset']+regions[-1]['bytes']==43752
    assert contract['plan']['ready_magic_hex']=='0x31474d4958454b48'
    assert contract['plan']['status_offsets']==dict(fd=88,metadata=96,layout=104,pages=112)
    assert contract['ordinary_graph']==dict(objects=7,abi_records=16,external_call_relocations=10,
        caller_import_calls=4,unchanged_provider_objects=6,native_gate_capacity=24,privileged_imports=0)
    assert contract['fixed_layout']['all_data_pages_bss'] is True
    assert contract['fixed_layout']['candidate_exact_4096_implies_second_segment_file_bytes']==0
    assert contract['ownership']['ready_is_not_live_publication'] is True
    assert contract['ownership']['validation_is_not_a_lock_or_commit'] is True
    assert contract['ownership']['publication_atomic'] is False
    assert contract['failures']['prepare_failure_outer_ready_zero'] is True
    assert contract['failures']['prepare_after_shapes_clears_plan_before_semantic_preflight'] is True
    assert contract['failures']['validation_recompute_may_publish_complete_workspace_even_if_supplied_plan_is_rejected'] is True
    assert contract['retained_providers']==[dict(role=role,**PROVIDER_PINS[role],whole_object_preserved=True)
        for role in ROLES[1:]]
    assert contract['runtime_qualified'] is False and contract['full_linux_acceptance']=='HOLD'
    assert contract['actual_image_replacements']==contract['guest_executions']==0
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[x.encode() for x in FUNCTIONS]
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.',b'atomic.'))
    imported=[r[0] for r in RECORDS['caller'] if r[1]==1]
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)==[x.encode() for x in imported]
    assert all(raw.count(('"function":"'+name+'"').encode())==1 for name in imported)
    sources=provider_sources()
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=contract,
        original_fd_binding=fd.source_binding(),original_pages_binding=pages.binding(),
        provider_sources={role:dict(original=identity(ROOT/SOURCE_PATHS[role]),
            derived_sha256=sha(sources[role]),whole_original_object_sha256=PROVIDER_PINS[role]['object_sha256'])
            for role in ROLES[1:]})

def inspect_object(row,role):
    """Inspect ordinary original objects and separately compiled normal-return controls."""
    assert role in ROLES
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={r[0] for r in RECORDS[role] if r[1]==2}
    for symbol in exports.values():
        assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS[role]
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(records))
    assert metadata['data'][:8]==b'HIALVW01'
    imports={r['name']:r['calls'] for r in records if r['kind']==1};counts=dict.fromkeys(imports,0)
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*sum(imports.values())
    assert all(not value['size'] or name=='.rela.text'
        for name,value in parsed['sections'].items() if value['type'] in (4,9))
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4
        target=parsed['records'][info>>32]['name'];assert target in imports
        assert 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1:offset+4]==b'\xe8'+bytes(4)
        counts[target]+=1
    assert counts==imports
    return raw,parsed,exports,records

def inspect_caller(row):
    return inspect_object(row,'caller')

def text_bindings(objects,library):
    assert set(objects)==set(ROLES)
    final=elf(Path(library).read_bytes());result={};intervals=[];metadata=bytearray()
    for role in ROLES:
        row=objects[role]
        raw,parsed,exports,records=inspect_object(row,role)
        section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
        assert len(bases)==1
        base=bases.pop();wanted=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            target=parsed['records'][info>>32]['name'];address=final['symbols'][target]['value']
            displacement=address+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=address,displacement=displacement))
        assert fd.prior.fetch.disk.block.section_bytes_at(final,base,len(wanted))==wanted
        intervals.append((base,base+len(wanted)))
        result[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=symbol['value'],
                bytes=symbol['size']) for name,symbol in exports.items()},abi_records=records)
        original_metadata=parsed['sections']['.hia.abi']
        metadata.extend(bytes((-len(metadata))%original_metadata['alignment']))
        metadata.extend(original_metadata['data'])
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    final_metadata=final['sections']['.hia.abi']
    assert (final_metadata['type'],final_metadata['flags'],final_metadata['alignment'])==(1,0,8)
    assert final_metadata['data']==metadata and len(metadata)==5344
    return dict(objects=result,complete_text_intervals_disjoint=True,
        both_exports_bound_to_same_whole_caller=True,complete_supplied_provider_texts_bound=True,
        metadata=dict(bytes=len(metadata),sha256=sha(metadata),object_order=list(ROLES),
            alignment=8,exact_complete_sections_concatenated=True),
        all_ten_native_import_relocations_bound=True,mixed_privileged_prelink_claim=False)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096
        assert required<=65536
        measured[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:measured[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]['required_stack_bytes'],
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        standalone_only=True,complete_transitive_providers_analyzed=True,
        validate_full_recomputation_included=True,full_runtime_callback_stack_proof_required=True,
        actual_syscall_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='exec-image-plan'):
    return fd.compile_source(output,compiler,source,name=name)

def build(output,*,core_compiler,views_compiler_dir,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        live_image_commit_implemented=False,component_entry_calls=0,privileged_operations_executed=0,
        guest_executions=0,actual_image_replacements=0,default_execve_route_changed=False,
        full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve()
        viewdir=Path(views_compiler_dir).resolve();disjointdir=Path(disjoint_compiler_dir).resolve()
        qualifications=dict(views=views.validate_compiler(viewdir),
            disjoint=disjoint.validate_compiler(disjointdir))
        corelock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==corelock['compiler_sha256']
        compilers=dict(core=identity(core),views=identity(viewdir/'compiler-rebuilt-2'),
            disjoint=identity(disjointdir/'compiler-rebuilt-2'))
        fdb=fd.build(output/'fd-component',core_compiler=core,disjoint_compiler_dir=disjointdir)
        compiled=output/'objects';compiled.mkdir()
        objects=dict(caller=compile_source(compiled,Path(compilers['disjoint']['path']),
            SOURCE.read_bytes(),name='exec-image-plan'),fd_plan=fdb['caller'],fd_close=fdb['provider'])
        sources=provider_sources()
        for role in ROLES[3:]:
            compiler=compilers['disjoint' if role=='pages' else 'views']['path']
            objects[role]=compile_source(compiled,compiler,sources[role],name=role)
        for role,row in objects.items():
            inspect_object(row,role)
            if role!='caller':assert row['object_sha256']==PROVIDER_PINS[role]['object_sha256']
        paths=[objects[role]['path'] for role in ROLES]
        hashes=[objects[role]['object_sha256'] for role in ROLES]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,
            expected_object_sha256=hashes)
        files={}
        for role,row in objects.items():
            obj=Path(row['path']);prefix=obj.stem
            files[role]={p.name:identity(p) for p in sorted(obj.parent.glob(prefix+'.*')) if p.is_file()}
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,
            compiler_qualifications=qualifications,compilers=compilers,
            fd_component_report=identity(output/'fd-component/report.json'),
            object_order=list(ROLES),objects=objects,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),
            shared_library=identity(graph['linked']['path']),
            native_text_binding=text_bindings(objects,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']),
            gate_files={name:identity(admission/name) for name in
                ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files=files,native_object_count=7,external_provider_count=6,
            unchanged_whole_provider_objects=6,privileged_provider_count=0,
            candidate_file_bytes=4096,private_plan_bytes=43752,live_mutable_roots=0)
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compiler_qualifications']==dict(
        views=views.validate_compiler(Path(result['compilers']['views']['path']).parent),
        disjoint=disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent))
    assert result['compilers']['core']['sha256']==json.loads(
        (ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert identity(result['fd_component_report']['path'])==result['fd_component_report']
    fdb=fd.verify(json.loads(Path(result['fd_component_report']['path']).read_bytes()))
    objects=result['objects'];assert set(objects)==set(ROLES)
    assert result['object_order']==list(ROLES)
    assert objects['fd_plan']==fdb['caller'] and objects['fd_close']==fdb['provider']
    sources=dict(caller=SOURCE.read_bytes(),**provider_sources())
    for role,row in objects.items():
        raw,parsed,exports,records=inspect_object(row,role)
        assert row['source_sha256']==sha(sources[role])
        compiler='disjoint' if role in ('caller','fd_plan','fd_close','pages') else 'views'
        assert row['compiler_sha256']==result['compilers'][compiler]['sha256']
        assert row['empty_PATH_identical_compiles']==2
        obj=Path(row['path']);assert obj.with_suffix('.hepta').read_bytes()==sources[role]
        if role!='caller':assert row['object_sha256']==PROVIDER_PINS[role]['object_sha256']
        files=result['compile_files'][role]
        assert set(files)=={p.name for p in obj.parent.glob(obj.stem+'.*') if p.is_file()}
        for item in files.values():assert identity(item['path'])==item
        for generation in range(2):
            assert obj.with_name(f'{obj.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert obj.with_name(f'{obj.stem}.compile-{generation}.stderr').read_bytes()==b''
    graph=result['graph']
    assert graph['object_paths']==[objects[role]['path'] for role in ROLES]
    assert graph['object_sha256']==[objects[role]['object_sha256'] for role in ROLES]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(7,16,10,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert graph['linked']['admitted_objects_match_linked_objects'] is True
    assert result['native_text_binding']==text_bindings(objects,graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert set(result['stack']['exports'])==set(EXPORTS)
    assert (result['native_object_count'],result['external_provider_count'],
        result['unchanged_whole_provider_objects'],result['privileged_provider_count'])==(7,6,6,0)
    assert (result['candidate_file_bytes'],result['private_plan_bytes'],result['live_mutable_roots'])==(4096,43752,0)
    assert result['runtime_qualified'] is result['live_image_commit_implemented'] is False
    assert result['default_execve_route_changed'] is False
    assert result['component_entry_calls']==result['privileged_operations_executed']==0
    assert result['guest_executions']==result['actual_image_replacements']==0
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,views_compiler_dir=args.views_compiler_dir,
        disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        exports=list(EXPORTS),caller_text_bytes=result['objects']['caller']['text_bytes'],
        standalone_required_stack_bytes=result['stack']['required_stack_bytes'],
        component_entry_calls=result['component_entry_calls'],runtime_qualified=False)))
if __name__=='__main__':main()
