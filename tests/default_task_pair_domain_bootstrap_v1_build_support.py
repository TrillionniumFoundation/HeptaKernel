#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind eight complete ordinary objects before any paired bootstrap execution."""
from __future__ import annotations
import argparse,ast,importlib,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_default_task_pair_domain_bootstrap_v1 as author
import default_task_domain_bootstrap_v2_build_support as prior
import default_task_pool_pair_build_support as paired
import hia_tls_prelink as prelink
import compact_frames
import bootstrap_hia_compact as compact_release
from hia_link_views_support import abi_records
sha,identity,elf,stack=prior.sha,prior.identity,prior.elf,prior.stack
SCHEMA='heptakernel.default-task-pair-domain-bootstrap-native.v1'
ROLES=('outer','bootstrap','vm_state','paging','owner_v2','pair','discover','pages')
NOPS=prior.NOPS|{bytes.fromhex('662e0f1f840000000000')}
PAIR_OBJECT='a4b646a5182111025971418fed389b73f3690650a73ce82e47709776c2123174'
EXPORTS=(author.EXPORT,*prior.EXPORTS,*paired.EXPORTS)
COMPACT_LOCK=ROOT/'compatibility/hia-compact/toolchain-lock.json'
COMPACT_SHA256='cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f'
FIELDS=('name','kind','parameters','result','effects','register_words','calls','contract')

def source_paths():
    paths=set(prior.source_paths())|set(paired.source_paths())|{
        Path(__file__).resolve(),Path(author.__file__).resolve(),author.SOURCE,author.ABI,
        Path(prelink.__file__).resolve(),prelink.SOURCE,prelink.LOCK,
        Path(compact_frames.__file__).resolve(),COMPACT_LOCK,*(ROOT/name for name in author.PINS)}
    todo=[p for p in paths if p.suffix=='.py'];seen=set()
    while todo:
        path=todo.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[a.name for a in node.names] if isinstance(node,ast.Import) else []
            if isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+a.name for a in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if candidate.is_file():todo.append(candidate)
    return sorted(paths|seen)

def source_binding():
    source=author.SOURCE.read_bytes();assert source==author.compose()
    assert author.ABI.read_bytes()==author.encoded(author.contract())
    functions,exports=compact_frames.source_shapes(source)
    assert exports==[author.EXPORT] and len(functions)==14
    lock=json.loads(COMPACT_LOCK.read_bytes())
    assert sha(COMPACT_LOCK.read_bytes())==author.PINS[str(COMPACT_LOCK.relative_to(ROOT))]
    assert lock['profile']==author.PROFILE=='hepta.hia.program.compact.v1'
    assert lock['compiler_sha256']==COMPACT_SHA256 and lock['compiler_bytes']==867375
    assert lock['compact_layout']==dict(maximum_values=4,maximum_scalar_results=1,
        scratch_bytes=80,private_result_offset=64,export_result_bytes=16,mode_flag_offset=744)
    return dict(source=identity(author.SOURCE),abi=identity(author.ABI),author=identity(author.__file__),
        contract=author.contract(),single=prior.source_binding(),pair=paired.source_binding(),
        compact_release_lock=identity(COMPACT_LOCK),compact_source_shapes=functions,
        seven_original_provider_objects_retained=True,existing_prelink_gate_unchanged=True,
        original_single_v1_and_v2_sources_unchanged=True)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();parsed=elf(raw)
    assert sha(raw)==row['object_sha256'] and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    section=parsed['sections']['.text'];assert row['text_bytes']==section['size']
    assert row['text_sha256']==sha(section['data']) and row['source_sha256']==sha(author.SOURCE.read_bytes())
    records=abi_records(Path(row['path']))
    expected=[[author.EXPORT,2,[6,6,7],1,14,6,0,1],
        [author.IMPORTS[0][0],1,[6,6,7],1,14,6,1,1],
        [author.IMPORTS[1][0],1,[6,6,7],1,14,6,2,1]]
    assert records==row['abi'] and [[r[k] for k in FIELDS] for r in records]==expected
    assert {n for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==section['index']}=={author.EXPORT}
    assert {n for n,r in parsed['symbols'].items() if n and r['section']==0}=={n for n,_,_ in author.IMPORTS}
    assert parsed['sections']['.rela.text']['size']==72
    return compact_frames.inspect(raw,author.SOURCE.read_bytes(),compact=True)

def inventory(output):
    output=Path(output)
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*'))
            if p.is_file() and p!=output/'report.json'}

def released_compiler(compiler,release_report):
    """Bind an exact released executable and its frozen qualification record.

    This is a local lock/record check, not a replay of remote qualification
    artifacts. The old release's raw artifact validation remains a separate
    operator-host observation. Its historic subject calls are never counted here.
    """
    lock=json.loads(COMPACT_LOCK.read_bytes());record=json.loads(Path(release_report).read_bytes())
    actual=identity(compiler);assert (actual['bytes'],actual['sha256'])==(867375,COMPACT_SHA256)
    assert record['schema']=='heptakernel.hia-compact-bootstrap.v1'
    assert record['status']=='PASS' and record['released'] is True
    assert record['compiler_sha256']==lock['compiler_sha256']
    assert record['source_inputs_sha256']==compact_release.identity_digest(record['source_inputs'])==lock['source_inputs_sha256']
    assert len(record['source_inputs'])==53
    assert record['native_successor_rebuilds']==3 and record['all_four_native_executables_byte_identical'] is True
    assert record['old_profile_locks_unchanged'] is record['source_and_producers_reread_unchanged'] is True
    assert record['authoring_shape']==lock['authoring_shape'] and record['private_layout']==lock['private_layout']
    qualification=compact_release.qualification_summary(record['qualification'])
    assert qualification==lock['qualification']
    assert compact_release.identity_digest(qualification)==record['qualification_sha256']==lock['qualification_sha256']
    return dict(compiler=actual,release_report=identity(release_report),release_lock=identity(COMPACT_LOCK),
        frozen_source_map_sha256=lock['source_inputs_sha256'],qualification_sha256=lock['qualification_sha256'],
        exact_released_binary=True,local_frozen_record_check=True,
        remote_raw_qualification_replayed_by_this_function=False,historic_subject_calls_added=0,
        historic_compiler_entry_calls_added=0)

def compile_observation(row,source,compiler):
    raw=Path(row['path']).read_bytes();path=Path(row['path'])
    assert row['object_sha256']==sha(raw) and row['source_sha256']==sha(source)
    assert row['empty_PATH_identical_compiles']==2 and row['compiler_sha256']==compiler['sha256']
    assert path.with_suffix('.hepta').read_bytes()==source
    for n in range(2):
        assert path.with_name(f'{path.stem}.compile-{n}.stdout').read_bytes()==raw
        assert not path.with_name(f'{path.stem}.compile-{n}.stderr').read_bytes()
    return raw

def provider_rows(directory):
    directory=Path(directory).resolve();manifest_path=directory/'manifest.json'
    manifest=json.loads(manifest_path.read_bytes());assert set(manifest)=={'discover','pages'}
    binding=paired.source_binding();rows={}
    for role in ('discover','pages'):
        path=directory/('pool-pair-'+role+'.o');raw=path.read_bytes();parsed=elf(raw)
        assert manifest[role]['sha256']==sha(raw)==paired.PROVIDER_OBJECT_SHA256[role]
        assert manifest[role]['size']==len(raw) and manifest[role]['version']
        text=parsed['sections']['.text'];row=dict(path=str(path),object_sha256=sha(raw),
            text_bytes=text['size'],text_sha256=sha(text['data']),
            source_sha256=binding['providers'][role]['adapted_source_sha256'],abi=abi_records(path))
        paired.inspect_object(row,role);rows[role]=row
    return rows,identity(manifest_path)

def build(output,single_report,provider_directory,compact_compiler,compact_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),subject_calls=0,guest_executions=0,
        privileged_operations=0,physical_page_accesses=0,physical_ownership_grants=0,
        table_activations=0,default_runtime_connected=False,full_linux_acceptance='HOLD')
    try:
        old=prior.verify(json.loads(Path(single_report).read_bytes()))
        release=released_compiler(compact_compiler,compact_report)
        providers,transport=provider_rows(provider_directory);binding=source_binding()
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        objects_dir=output/'objects';objects_dir.mkdir();objects={}
        for role in prior.ROLES:
            original=old['objects'][role];target=objects_dir/(role+'.o')
            target.write_bytes(Path(original['path']).read_bytes())
            objects[role]=dict(original,path=str(target),retained_original=identity(original['path']))
        for role,original in providers.items():
            target=objects_dir/(role+'.o');target.write_bytes(Path(original['path']).read_bytes())
            objects[role]=dict(original,path=str(target),retained_original=identity(original['path']))
        objects['pair']=paired.compile_source(objects_dir,Path(old['compilers']['disjoint']['path']),
            paired.SOURCE.read_bytes(),name='pool-pair-original')
        assert objects['pair']['object_sha256']==PAIR_OBJECT;paired.inspect_object(objects['pair'],'caller')
        objects['outer']=prior.vm.owner.compile_source(objects_dir,Path(compact_compiler),
            author.SOURCE.read_bytes(),name='pair-domain-bootstrap-v1')
        frames=inspect_caller(objects['outer'])
        legacy_source=author.SOURCE.read_bytes().replace(author.PROFILE.encode(),b'hepta.hia.program.disjoint.v1',1)
        legacy_dir=output/'legacy-frame-comparison';legacy_dir.mkdir()
        legacy=prior.vm.owner.compile_source(legacy_dir,Path(old['compilers']['disjoint']['path']),
            legacy_source,name='pair-domain-bootstrap-v1-disjoint')
        legacy_raw=compile_observation(legacy,legacy_source,old['compilers']['disjoint'])
        frame_comparison=compact_frames.compare(Path(objects['outer']['path']).read_bytes(),legacy_raw,author.SOURCE.read_bytes())
        rows=[objects[r] for r in ROLES];library=output/'pair-domain-bootstrap-v1.so'
        with prelink.admitted_objects(output/'admission',[r['path'] for r in rows],
                [r['object_sha256'] for r in rows],Path(old['compilers']['core']['path'])) as admitted:
            command=[shutil.which('ld'),'-shared','-Bsymbolic','--no-undefined','-z','noexecstack','-o',str(library),*map(str,admitted['paths'])]
            process=subprocess.run(command,pass_fds=admitted['descriptors'],capture_output=True,timeout=60)
            (output/'link-command.json').write_bytes(author.encoded(command))
            (output/'link.stdout').write_bytes(process.stdout);(output/'link.stderr').write_bytes(process.stderr)
            assert process.returncode==0 and not process.stderr
            graph=admitted['inventory'];assert (graph['objects'],graph['records'],graph['calls'])==(8,26,14)
            bound=text_binding(admitted['payloads'],library,EXPORTS);gate=admitted['gate']
        report.update(source_binding=binding,source_inputs=sources,single_reference=identity(single_report),
            compact_release_reference=release,compact_release_report=identity(compact_report),
            legacy_caller=legacy,provider_directory=str(Path(provider_directory).resolve()),
            provider_transport=transport,objects=objects,object_roles=list(ROLES),
            compilers=dict(old['compilers'],compact=identity(compact_compiler)),
            compact_frames=frames,compact_legacy_frame_comparison=frame_comparison,
            retained_objects=6,newly_compiled_objects=2,legacy_comparison_objects=1,
            subject_compiler_invocations=6,graph_subject_compiler_invocations=4,
            legacy_comparison_compiler_invocations=2,native_gate_invocations=1,
            legacy_subject_calls_added=0,compiler_qualification_subject_calls_added=0,
            admission=graph,gate=gate,library=identity(library),text_binding=bound)
        report['stack']=measure(library,receipt=output/'stack.json')
        report.update(status='COMPILED',artifacts=inventory(output));verify(report)
    except BaseException as error:
        report['status']='FAIL';report['error']=repr(error);raise
    finally:
        report['artifacts']=inventory(output);(output/'report.json').write_bytes(author.encoded(report))
    return report

def verify(report):
    assert report['schema']==SCHEMA and report['status']=='COMPILED';output=Path(report['output'])
    for field in ('single_reference','compact_release_report','provider_transport'):
        assert identity(report[field]['path'])==report[field]
    old=prior.verify(json.loads(Path(report['single_reference']['path']).read_bytes()))
    assert report['compilers']==dict(old['compilers'],compact=identity(report['compilers']['compact']['path']))
    assert report['compact_release_reference']==released_compiler(report['compilers']['compact']['path'],report['compact_release_report']['path'])
    assert report['source_binding']==source_binding()
    assert set(report['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report['source_inputs'].items():
        assert identity(ROOT/name)==row and (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    providers,transport=provider_rows(report['provider_directory']);assert transport==report['provider_transport']
    assert report['object_roles']==list(ROLES) and set(report['objects'])==set(ROLES)
    originals=dict(old['objects'],**providers);raws=[]
    for role in ROLES:
        row=report['objects'][role];raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        if role=='outer':
            assert report['compact_frames']==inspect_caller(row)
            compile_observation(row,author.SOURCE.read_bytes(),report['compilers']['compact'])
        elif role=='pair':
            assert row['object_sha256']==PAIR_OBJECT;paired.inspect_object(row,'caller')
            compile_observation(row,paired.SOURCE.read_bytes(),report['compilers']['disjoint'])
        else:
            original=originals[role]
            assert row==dict(original,path=row['path'],retained_original=identity(original['path']))
            assert raw==Path(original['path']).read_bytes()
        raws.append(raw)
    legacy_source=author.SOURCE.read_bytes().replace(author.PROFILE.encode(),b'hepta.hia.program.disjoint.v1',1)
    legacy_raw=compile_observation(report['legacy_caller'],legacy_source,report['compilers']['disjoint'])
    assert report['compact_legacy_frame_comparison']==compact_frames.compare(raws[0],legacy_raw,author.SOURCE.read_bytes())
    assert (output/'admission/objects.bundle').read_bytes()==prelink.bundle(raws)
    graph=prelink.inspect_order(raws,(output/'admission/gate-output.bin').read_bytes())
    assert graph==report['admission'] and (graph['objects'],graph['records'],graph['calls'])==(8,26,14)
    prior.verify_gate(output,report['gate'],report['compilers'])
    assert identity(report['library']['path'])==report['library']
    assert text_binding([raws[i] for i in graph['order']],report['library']['path'],EXPORTS)==report['text_binding']
    assert report['stack']==measure(report['library']['path'])
    assert json.loads((output/'stack.json').read_bytes())==report['stack']
    assert report['artifacts']==inventory(output)
    assert (report['retained_objects'],report['newly_compiled_objects'],report['subject_compiler_invocations'],report['native_gate_invocations'])==(6,2,6,1)
    assert (report['graph_subject_compiler_invocations'],report['legacy_comparison_compiler_invocations'],report['legacy_comparison_objects'])==(4,2,1)
    assert all(report[k]==0 for k in ('subject_calls','guest_executions','privileged_operations',
        'physical_page_accesses','physical_ownership_grants','table_activations',
        'legacy_subject_calls_added','compiler_qualification_subject_calls_added'))
    assert report['default_runtime_connected'] is False and report['full_linux_acceptance']=='HOLD'
    return report

def text_binding(raws,library,exports_expected):
    content=Path(library).read_bytes();final=elf(content)
    assert struct.unpack_from('<HHI',content,16)==(3,62,1)
    section=final['sections']['.text'];rows,intervals,metadata,exports=[],[],{},{}
    for raw in raws:
        parsed=elf(raw);original=parsed['sections']['.text']
        public={n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==original['index']}
        assert public and not set(public)&set(exports)
        placements={final['symbols'][n]['value']-r['value'] for n,r in public.items()};assert len(placements)==1
        base=placements.pop();wanted=bytearray(original['data']);relocations=[];touched=set()
        for offset,info,addend in struct.iter_unpack('<QQq',parsed['sections'].get('.rela.text',dict(data=b''))['data']):
            assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted)
            assert wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4)
            assert not touched&set(range(offset,offset+4));touched.update(range(offset,offset+4))
            target=parsed['records'][info>>32];assert target['section']==0
            destination=final['symbols'][target['name']]
            assert destination['info']==18 and destination['section']==section['index']
            displacement=destination['value']+addend-base-offset;assert -(1<<31)<=displacement<1<<31
            struct.pack_into('<i',wanted,offset,displacement)
            relocations.append(dict(offset=offset,target=target['name'],address=destination['value'],displacement=displacement))
        start=base-section['address'];assert start>=0 and section['data'][start:start+len(wanted)]==wanted
        for name,row in public.items():
            actual=final['symbols'][name]
            assert actual['value']==base+row['value'] and all(actual[k]==row[k] for k in ('info','other','size'))
            exports[name]=actual['value']
        intervals.append((base,base+len(wanted)))
        for name,row in parsed['sections'].items():
            if name.startswith('.hia.'):
                assert (row['type'],row['flags'],row['alignment'])==(1,0,8)
                metadata[name]=metadata.get(name,b'')+row['data']
            if row['type'] in (4,9):assert row['size']==0 or name=='.rela.text'
            if row['flags']&2 and name!='.text':assert row['size']==0
        rows.append(dict(object_sha256=sha(raw),base=base,bytes=len(wanted),original_text_sha256=sha(original['data']),
            linked_text_sha256=sha(wanted),exports={n:exports[n] for n in public},relocations=relocations))
    assert len(rows)==8 and len(exports)==14 and sum(len(r['relocations']) for r in rows)==14
    assert set(exports)==set(exports_expected)
    assert {n:r['value'] for n,r in final['symbols'].items() if r['info']==18 and r['section']==section['index']}==exports
    assert not any(r['size'] for r in final['sections'].values() if r['type'] in (4,9))
    assert not any(r['name'] and r['section']==0 for r in final['records'])
    intervals.sort()
    assert intervals[0][0]==section['address'] and intervals[-1][1]==section['address']+section['size']
    gaps=[];decoder=Path(shutil.which('objdump')).resolve()
    instructions=stack.decode(section['data'],section['address'],decoder)
    for left,right in zip(intervals,intervals[1:]):
        assert left[1]<=right[0] and right[0]-left[1]<16
        at=left[1]
        while at<right[0]:
            instruction=instructions[at]
            assert instruction.raw in NOPS and at+len(instruction.raw)<=right[0]
            gaps.append(dict(address=at,bytes_hex=instruction.raw.hex()));at+=len(instruction.raw)
        assert at==right[0]
    assert {n for n in final['sections'] if n.startswith('.hia.')}==set(metadata)
    for name,data in metadata.items():
        row=final['sections'][name]
        assert (row['type'],row['flags'],row['alignment'],row['address'])==(1,0,8,0) and row['data']==data
    forbidden={'rdmsr','wrmsr','swapgs','syscall','sysret','sysretq','iret','iretq','cli','sti','hlt','in','out',
        'invlpg','lidt','lgdt','ltr','wrfsbase','wrgsbase','rdfsbase','rdgsbase','int','int3','int1','vmmcall','vmcall'}
    for address,instruction in instructions.items():
        if instruction.operation=='cs':
            assert instruction.raw==bytes.fromhex('662e0f1f840000000000') and address in {g['address'] for g in gaps}
        assert instruction.operation not in forbidden
        implicit_zero=instruction.raw==b'\xf3\xaa' and instruction.operation=='rep' and instruction.operands=='stos BYTE PTR es:[rdi],al'
        assert implicit_zero or not re.search(r'\b(?:cs|ds|es|fs|gs|ss|cr[0-9]|dr[0-9])\b',instruction.operands)
    return dict(objects=rows,complete_object_bytes_bound=True,canonical_nop_gaps=gaps,
        metadata={n:dict(bytes=len(b),sha256=sha(b)) for n,b in metadata.items()},
        original_vm_and_paging_text_retained=True,whole_explicit_owner_v2_retained=True,
        native_exports=exports,entire_text_has_no_privileged_transition=True)

def measure(library,exports=EXPORTS,receipt=None):
    parsed=elf(Path(library).read_bytes());section=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump')).resolve()
    instructions=stack.decode(section['data'],section['address'],decoder)
    policy=stack.load_policy();assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    result=dict(status='FAIL',exports={},fixed_stack_bytes=65536,multiplier=3,reserve=4096,
        library=identity(library),checker=identity(stack.__file__),policy=identity(stack.POLICY),
        decoder=identity(decoder),full_image_stack_qualified=False)
    for name in exports:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        result['exports'][name]=dict(bytes=bound['bytes'],required=3*(bound['bytes']+8)+4096,
            chain=bound['chain'],reachable_functions=len(analyzer.functions))
    result['maximum_required']=max(r['required'] for r in result['exports'].values())
    result['within_fixed_budget']=result['maximum_required']<=65536
    if receipt is not None:Path(receipt).write_bytes(author.encoded(result))
    assert result['within_fixed_budget'],result
    result['status']='PASS'
    if receipt is not None:Path(receipt).write_bytes(author.encoded(result))
    return result

def main():
    parser=argparse.ArgumentParser()
    for name in ('output','single-native-report','provider-directory','compact-compiler',
                 'compact-release-report','verify-report'):
        parser.add_argument('--'+name,type=Path)
    args=parser.parse_args()
    if args.verify_report:report=verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert all((args.output,args.single_native_report,args.provider_directory,
                    args.compact_compiler,args.compact_release_report))
        report=build(args.output,args.single_native_report,args.provider_directory,
            args.compact_compiler,args.compact_release_report)
    print(json.dumps(dict(status=report['status'],output=report['output'],native_objects=8,
        maximum_stack_required=report['stack']['maximum_required'],subject_calls=0),sort_keys=True))

if __name__=='__main__':main()
