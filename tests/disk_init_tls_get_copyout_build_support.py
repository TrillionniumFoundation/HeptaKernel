#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile one User-view GET caller and bind four original complete providers."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('GET copyout binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_tls_get_copyout as author
import bootstrap_hia_user_views as producer
import userviews_contract as contract
import disk_init_tls_owner_build_support as owner
import disk_init_usercopy_plan_build_support as user_plan
import disk_init_usercopy_transfer_build_support as transfer
from hia_link_views_support import abi_records
SOURCE,ABI,EXPORT=author.SOURCE,author.ABI,author.EXPORT
SCHEMA='heptakernel.disk-init-tls-get-copyout-native.v1'
IMPORTS={author.VALIDATE:([6,6,6],1,10,1),author.PLAN:([6,6,7],1,14,1),author.COPY:([6,6,7],1,30,1)}
EXPORTS={EXPORT:([7,7,7],1,30,0)}
ROLES=('caller','arch_plan','usercopy_plan','ownership','transfer')
PROVIDER_EXPORTS={'arch_plan':('native_disk_init_arch_prctl_plan',author.VALIDATE),
 'usercopy_plan':(author.PLAN,),'ownership':('native_disk_init_anon_ownership',),'transfer':(author.COPY,)}
sha,identity,elf=owner.sha,owner.identity,owner.elf
write_json=owner.planner.write_json
stack=owner.stack
sealed_objects,verify_originals=transfer.standalone.sealed_objects,transfer.standalone.verify_originals
DOC=ROOT/'docs/native-disk-init-tls-get-copyout.md'

def own_source_paths():
    return {SOURCE,ABI,Path(author.__file__).resolve(),Path(__file__).resolve(),DOC,author.HELPERS,
        ROOT/'tests/linux_reference/arch_prctl_get_copyout_init.c',
        ROOT/'tests/linux_arch_prctl_get_copyout_reference.py',
        ROOT/'tests/linux_reference/arch_prctl_get_copyout_putuser.S',
        ROOT/'compatibility/linux-shmem-reference-lock.json'}

def source_paths():
    paths=(own_source_paths()|set(owner.source_paths())|set(user_plan.source_paths())|
        set(transfer.source_paths())|set(producer.input_paths())|set(stack.source_paths()))
    todo=[Path(__file__).resolve()];seen=set()
    while todo:
        path=todo.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:names=[node.module,*(node.module+'.'+a.name for a in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for item in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if item.is_file():todo.append(item)
    return sorted(paths|seen)

def source_binding():
    raw,c=author.compose()
    assert SOURCE.read_bytes()==raw and ABI.read_bytes()==(json.dumps(c,indent=2,sort_keys=True)+'\n').encode()
    assert c['profile']=='hepta.hia.program.userviews.v1' and c['export']==EXPORT
    assert c['register_words']==6 and c['effect_mask']==30 and c['typed_metadata']['records']==4
    assert c['exact_root_bytes']==dict(raw=160,tls=1024,owned_work=122880,legacy_work=8192)
    assert c['publication']['tls_only_write']==[928,936]
    assert c['publication']['owned_private_write_ranges']==[[79448,79704],[66016,66024]]
    assert c['owned']['required_complete_prefix']==c['owned']['required_terminal_return']==8
    assert c['new_private_resident_bytes']==c['new_privileged_import_names']==c['tls_prelink_records_added']==0
    assert not c['mixed_profile_prelink_claimed'] and not c['runtime_qualified'] and c['full_linux_acceptance']=='HOLD'
    assert not any(token in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    assert set(n.decode() for n in re.findall(rb'^import (\w+)\(',raw,re.M))==set(IMPORTS)
    assert all(raw.count(('\"function\":\"'+name+'\"').encode())==signature[3] for name,signature in IMPORTS.items())
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(Path(author.__file__).resolve()),
        contract=c,complete_recomposition_byte_identical=True)

def _report(value):
    if isinstance(value,(str,Path)):
        path=Path(value).resolve();data=json.loads(path.read_bytes())
    else:
        data=value;path=Path(data['output']).resolve()/'report.json'
        assert json.loads(path.read_bytes())==data
    return data,identity(path)

def _raw_identity(row):
    path=Path(row['path']).resolve();actual=identity(path)
    wanted=row.get('object_sha256',row.get('sha256'))
    assert actual['sha256']==wanted
    if 'bytes' in row:assert actual['bytes']==row['bytes']
    return actual

def select_providers(*,providers_runtime_report=None,provider_reports=None):
    assert (providers_runtime_report is None)!=(provider_reports is None)
    runtime=None;runtime_id=None
    if providers_runtime_report is not None:
        runtime,runtime_id=_report(providers_runtime_report)
        assert runtime['schema']=='heptakernel.disk-init-tls-frame-runtime-native-build.v1'
        assert runtime['status']=='COMPILED' and runtime['linked_object_count']==103
        assert len(runtime['object_paths'])==len(runtime['object_sha256'])==len(set(runtime['object_paths']))==103
        owned,owned_id=_report(runtime['tls_provider_reports']['owner']['path'])
        assert owned_id==runtime['tls_provider_reports']['owner']
        planned,planned_id=_report(runtime['usercopy_providers']['planner'])
        copied,copied_id=_report(runtime['usercopy_transfer'])
    else:
        assert set(provider_reports)=={'tls_owner','usercopy_plan','transfer'}
        owned,owned_id=_report(provider_reports['tls_owner'])
        planned,planned_id=_report(provider_reports['usercopy_plan'])
        copied,copied_id=_report(provider_reports['transfer'])
    owner.verify(owned);user_plan.verify(planned);transfer.verify(copied)
    inputs={'tls_owner':owned_id,'usercopy_plan':planned_id,'transfer':copied_id}
    original={'arch_plan':_raw_identity(owned['objects']['planner']),
        'usercopy_plan':_raw_identity(planned['objects']['plan']),
        'ownership':_raw_identity(planned['objects']['ownership']),
        'transfer':_raw_identity(copied['standalone']['usercopy_transfer'])}
    assert len({v['sha256'] for v in original.values()})==4
    rows={};ledger=[]
    if runtime is not None:
        for index,(p,digest) in enumerate(zip(runtime['object_paths'],runtime['object_sha256'],strict=True)):
            raw=Path(p).read_bytes();assert sha(raw)==digest
            ledger.append((index,p,digest,raw))
        assert _raw_identity(runtime['tls_frame']['objects']['planner'])==original['arch_plan']
        assert ledger[99][1]==original['arch_plan']['path']
    for role,origin in original.items():
        raw=Path(origin['path']).read_bytes()
        if runtime is None:chosen=origin;index=None
        else:
            matches=[(i,p,digest,data) for i,p,digest,data in ledger if data==raw]
            assert len(matches)==1,(role,len(matches))
            index,path,digest,_=matches[0];chosen=identity(path)
            assert chosen['sha256']==origin['sha256']==digest
            if role=='ownership' and chosen['path']!=origin['path']:
                shared=[v for v in runtime['shared_usercopy_providers'] if
                    v['provider_path']==origin['path'] and v['retained_path']==chosen['path']]
                assert len(shared)==1 and shared[0]['complete_object_bytes_identical']
                assert shared[0]['object_sha256']==digest and shared[0]['exports']==['native_disk_init_anon_ownership']
        parsed=elf(raw);section=parsed['sections']['.text']
        exports={n for n,s in parsed['symbols'].items() if s['info']==18 and s['section']==section['index']}
        assert exports==set(PROVIDER_EXPORTS[role]),(role,exports)
        rows[role]=dict(object=chosen,qualified_original=origin,runtime_ledger_index=index,
            complete_original_object_identical=True,exports=sorted(exports))
    ordinary=[r for role in ('arch_plan','usercopy_plan','ownership') for r in abi_records(Path(rows[role]['object']['path']))]
    assert len(ordinary)==5 and all(r['contract']==1 and r['effects']&16==0 for r in ordinary)
    assert len([r for r in ordinary if r['kind']==1])==1
    assert [r['name'] for r in ordinary if r['kind']==1]==['native_disk_init_anon_ownership']
    tc=copied['binding']['contract']
    assert tc['argument']=='plan:u64,plan_bytes:u64,owners:u64,owners_bytes:u64,stage:u64,stage_bytes:u64'
    assert tc['view_parameters']==['readbuf','readbuf','mutbuf'] and tc['root_bytes']==[192,65600,4096]
    assert tc['effect_mask']==30 and tc['result']=='u64' and tc['public_symbol_rename_only']
    return dict(mode='runtime103' if runtime is not None else 'independent-original-provider-reports',
        runtime_report=runtime_id,provider_reports=inputs,providers=rows,
        ordinary_records=ordinary,transfer_contract=tc,
        runtime_ledger_object_count=103 if runtime is not None else 0,
        complete_runtime_ledger_reread=runtime is not None)

def compile_source(output,compiler,source=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve();raw=SOURCE.read_bytes() if source is None else source
    source_path=output/'tls-get-copyout.hepta';source_path.write_bytes(raw)
    results=[];outputs={}
    for i in range(2):
        p=subprocess.run([str(compiler)],input=raw,capture_output=True,env={'PATH':''},timeout=90)
        for name in ('stdout','stderr'):
            path=output/f'compile-{i}.{name}';path.write_bytes(getattr(p,name));outputs[path.name]=identity(path)
        assert p.returncode==0 and p.stdout.startswith(b'\x7fELF'),(p.returncode,p.stderr)
        results.append(p.stdout)
    assert results[0]==results[1]
    path=output/'tls-get-copyout.o';path.write_bytes(results[0])
    observed=contract.inspect_object(results[0],imports=IMPORTS,exports=EXPORTS)
    assert len(observed['records'])==4 and len(observed['relocations'])==3
    return dict(path=str(path),object_sha256=sha(results[0]),source=identity(source_path),
        source_sha256=sha(raw),original_source=identity(SOURCE),compiler=identity(compiler),
        empty_PATH_identical_compiles=2,contract=observed,text_bytes=observed['text_bytes'],
        text_sha256=observed['text_sha256'],compile_outputs=outputs)

def graph_bindings(objects,library):
    final=elf(Path(library).read_bytes());text=final['sections']['.text'];rows=[]
    assert not any(s['size'] for s in final['sections'].values() if s['type'] in (4,9))
    ordinary=b''
    for role in ROLES:
        meta=objects[role];raw=Path(meta['path']).read_bytes();assert identity(meta['path'])==meta
        original=elf(raw);part=original['sections']['.text']
        names={n:s for n,s in original['symbols'].items() if s['info']==18 and s['section']==part['index']}
        assert set(names)==(set(EXPORTS) if role=='caller' else set(PROVIDER_EXPORTS[role]))
        bases={final['symbols'][n]['value']-s['value'] for n,s in names.items()};assert len(bases)==1;base=bases.pop()
        for n,s in names.items():
            actual=final['symbols'][n]
            assert (actual['info'],actual['other'],actual['size'])==(s['info'],s['other'],s['size'])
            assert actual['section']==text['index']
        expected=bytearray(part['data']);relocations=[]
        assert all(not s['size'] or name=='.rela.text' for name,s in original['sections'].items() if s['type'] in (4,9))
        rel=original['sections'].get('.rela.text',dict(size=0,data=b''))
        assert rel['size']%24==0
        for at in range(0,rel['size'],24):
            off,info,addend=struct.unpack_from('<QQq',rel['data'],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=off<=len(expected)-4
            assert expected[off-1]==0xe8 and expected[off:off+4]==bytes(4)
            target=original['records'][info>>32]['name']
            allowed=set(IMPORTS) if role=='caller' else {'native_disk_init_anon_ownership'} if role=='usercopy_plan' else set()
            assert target in allowed
            disp=final['symbols'][target]['value']-4-base-off;assert -(1<<31)<=disp<1<<31
            struct.pack_into('<i',expected,off,disp)
            relocations.append(dict(offset=off,target=target,displacement=disp))
        start=base-text['address'];assert start>=0 and text['data'][start:start+len(expected)]==expected
        if '.hia.abi' in original['sections']:
            assert role in ('arch_plan','usercopy_plan','ownership');ordinary+=original['sections']['.hia.abi']['data']
        rows.append(dict(role=role,object=meta,text_base=base,text_bytes=len(expected),original_text_sha256=sha(part['data']),
            linked_text_sha256=sha(bytes(expected)),relocations=relocations,all_export_fields_bound=True))
    assert sum(len(r['relocations']) for r in rows)==4
    caller=Path(objects['caller']['path']).read_bytes()
    assert final['sections']['.hia.uabi']['data']==elf(caller)['sections']['.hia.uabi']['data']
    assert final['sections']['.hia.uabi']['flags']==0 and final['sections']['.hia.uabi']['size']==1312
    assert final['sections']['.hia.abi']['data']==ordinary
    assert {n for n in final['sections'] if n.startswith('.hia.')}=={'.hia.uabi','.hia.abi'}
    return dict(objects=rows,complete_native_objects_bound=5,external_rel32_calls=4,
        userview_metadata_bytes=1312,ordinary_metadata_bytes=len(ordinary),metadata_ordinary_contract_not_substituted=True)

def measure_stack(library):
    path=Path(library).resolve();before=identity(path);parsed=elf(path.read_bytes());text=parsed['sections']['.text']
    decoder=Path(shutil.which('objdump')).resolve();did=identity(decoder)
    ins=stack.decode(text['data'],text['address'],decoder);symbols={n:s['value'] for n,s in parsed['symbols'].items()}
    ranges=[(text['address'],text['address']+text['size'])]
    a=stack.Analyzer(ins,ranges,symbols,-1,262144);bound=a.function(symbols[EXPORT]);functions=len(a.functions)
    provider_bounds={}
    for name in (author.VALIDATE,author.PLAN,'native_disk_init_anon_ownership',author.COPY):
        b=stack.Analyzer(ins,ranges,symbols,-1,262144);provider_bounds[name]=b.function(symbols[name])['bytes']
    policy=stack.load_policy();direct=bound['bytes']+8
    required=direct*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert required<=262144
    assert identity(path)==before and identity(decoder)==did
    return dict(library=before,decoder=did,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
        export_stack_bytes=bound['bytes'],with_one_call_return_bytes=direct,required_stack_bytes=required,
        intended_fixed_syscall_stack_bytes=262144,reachable_functions=functions,
        provider_stack_bytes=provider_bounds,critical_chain=bound['chain'],
        standalone_complete_five_object_graph=True,full_runtime_stack_proof_required=True,
        actual_syscall_stack_not_proved_here=True,native_calls_executed=0)

def build(output,*,user_views_compiler_dir,providers_runtime_report=None,provider_reports=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        native_executions=0,privileged_host_executions=0,guest_executions=0,
        mixed_profile_prelink_claimed=False,full_linux_acceptance='HOLD')
    try:
        binding=source_binding();selection=select_providers(providers_runtime_report=providers_runtime_report,provider_reports=provider_reports)
        directory=Path(user_views_compiler_dir).resolve();compiler=directory/'compiler-rebuilt-2'
        qualification=producer.validate_compiler(directory)
        tools={n:identity(Path(shutil.which(n)).resolve()) for n in ('ld','nm','objdump')}
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        caller=compile_source(output/'objects',compiler)
        objects={'caller':identity(caller['path']),**{role:selection['providers'][role]['object'] for role in ROLES[1:]}}
        paths=[objects[role]['path'] for role in ROLES];hashes=[objects[role]['sha256'] for role in ROLES]
        library=output/'get-copyout-static-only.so'
        with sealed_objects(paths,hashes) as sealed:
            argv=[tools['ld']['path'],'-shared','-Bsymbolic','--no-undefined','--build-id=none',
                '-z','noexecstack','-z','max-page-size=0x1000','-e',EXPORT,'-o',str(library),*map(str,sealed['paths'])]
            p=subprocess.run(argv,capture_output=True,pass_fds=sealed['descriptors'],timeout=60)
            (output/'link.stdout').write_bytes(p.stdout);(output/'link.stderr').write_bytes(p.stderr)
            assert p.returncode==0,(p.returncode,p.stderr)
            verify_originals(paths,sealed['payloads'])
            sealing=dict(object_sha256=hashes,seals=sealed['seals'],complete_original_objects_reread=True)
        p=subprocess.run([tools['nm']['path'],'-u',str(library)],capture_output=True,timeout=30)
        (output/'undefined.stdout').write_bytes(p.stdout);(output/'undefined.stderr').write_bytes(p.stderr)
        assert p.returncode==0 and not p.stdout.strip()
        ordinary=contract.bind_ordinary_providers(caller['contract'],selection['ordinary_records'])
        assert {v['name'] for v in ordinary}=={author.VALIDATE,author.PLAN}
        result.update(status='COMPILED',binding=binding,source_inputs=sources,compiler=identity(compiler),
            compiler_qualification=qualification,tools=tools,native=caller,objects=objects,object_roles=list(ROLES),
            providers=selection['providers'],provider_selection=selection,
            providers_runtime_report=selection['runtime_report'],provider_reports=selection['provider_reports'],
            graph=dict(object_paths=paths,object_sha256=hashes,objects=5,rel32_calls=4,sealed_inputs=sealing),
            linked_library=identity(library),native_text_binding=graph_bindings(objects,library),
            ordinary_import_bindings=ordinary,privileged_import_binding=dict(name=author.COPY,
                parameters=[6,6,7],result=1,effects=30,register_words=6,
                provider_profile='hepta.hia.program.kernel-tlb.v1',typed_kernel_buffer_contract_claimed=False,
                provider_object=objects['transfer'],complete_original_contract=selection['transfer_contract']),
            native_object_count=5,new_caller_objects=1,original_provider_objects=4,
            userview_abi_records=4,caller_external_call_sites=3,transitive_external_call_sites=4,
            stack=measure_stack(library))
        result['artifacts']={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file()}
        verify(result);result['every_source_tool_and_object_reread']=True
    except BaseException as e:result.update(status='FAIL',error=repr(e));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding() and result['object_roles']==list(ROLES)
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    compiler=Path(result['compiler']['path']);assert identity(compiler)==result['compiler']
    assert producer.validate_compiler(compiler.parent)==result['compiler_qualification']
    for row in result['tools'].values():assert identity(row['path'])==row
    if result['providers_runtime_report'] is not None:
        selection=select_providers(providers_runtime_report=result['providers_runtime_report']['path'])
        assert identity(result['providers_runtime_report']['path'])==result['providers_runtime_report']
    else:selection=select_providers(provider_reports={k:v['path'] for k,v in result['provider_reports'].items()})
    assert selection==result['provider_selection']
    assert result['providers']==selection['providers'] and result['provider_reports']==selection['provider_reports']
    row=result['native'];raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert row['source_sha256']==sha(SOURCE.read_bytes()) and row['original_source']==identity(SOURCE)
    assert identity(row['source']['path'])==row['source'] and Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    assert row['compiler']==result['compiler'] and row['empty_PATH_identical_compiles']==2
    assert set(row['compile_outputs'])=={f'compile-{i}.{s}' for i in range(2) for s in ('stdout','stderr')}
    for name,item in row['compile_outputs'].items():
        assert identity(item['path'])==item
        if name.endswith('.stdout'):assert Path(item['path']).read_bytes()==raw
        else:assert item['bytes']==0
    observed=contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)
    assert observed==row['contract'] and (row['text_bytes'],row['text_sha256'])==(observed['text_bytes'],observed['text_sha256'])
    expected={'caller':identity(row['path']),**{role:selection['providers'][role]['object'] for role in ROLES[1:]}}
    assert result['objects']==expected
    paths=[expected[role]['path'] for role in ROLES];hashes=[expected[role]['sha256'] for role in ROLES]
    assert result['graph']['object_paths']==paths and result['graph']['object_sha256']==hashes
    assert (result['graph']['objects'],result['graph']['rel32_calls'])==(5,4)
    assert result['graph']['sealed_inputs']['object_sha256']==hashes and result['graph']['sealed_inputs']['complete_original_objects_reread']
    assert result['linked_library']==identity(result['linked_library']['path'])
    assert result['native_text_binding']==graph_bindings(expected,result['linked_library']['path'])
    assert result['ordinary_import_bindings']==contract.bind_ordinary_providers(observed,selection['ordinary_records'])
    assert result['privileged_import_binding']['provider_object']==expected['transfer']
    assert result['privileged_import_binding']['complete_original_contract']==selection['transfer_contract']
    assert not result['privileged_import_binding']['typed_kernel_buffer_contract_claimed']
    assert result['stack']==measure_stack(result['linked_library']['path'])
    assert (result['native_object_count'],result['new_caller_objects'],result['original_provider_objects'])==(5,1,4)
    assert (result['userview_abi_records'],result['caller_external_call_sites'],result['transitive_external_call_sites'])==(4,3,4)
    for name,item in result['artifacts'].items():assert Path(item['path'])==Path(result['output'])/name and identity(item['path'])==item
    assert result['native_executions']==result['privileged_host_executions']==result['guest_executions']==0
    assert not result['runtime_qualified'] and not result['mixed_profile_prelink_claimed']
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('output','user-views-compiler-dir'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--providers-runtime-report',type=Path)
    for name in ('tls-owner-report','usercopy-plan-report','transfer-report'):p.add_argument('--'+name,type=Path)
    a=p.parse_args()
    reports=None if a.providers_runtime_report else dict(tls_owner=a.tls_owner_report,usercopy_plan=a.usercopy_plan_report,transfer=a.transfer_report)
    r=build(a.output,user_views_compiler_dir=a.user_views_compiler_dir,
        providers_runtime_report=a.providers_runtime_report,provider_reports=reports)
    print(json.dumps(dict(status=r['status'],report=str(Path(r['output'])/'report.json'),
        objects=5,new_caller_objects=1,export_stack_bytes=r['stack']['export_stack_bytes']),sort_keys=True))
if __name__=='__main__':main()
