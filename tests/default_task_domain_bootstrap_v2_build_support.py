#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind private domain bootstrap to retained VM/paging and explicit owner v2."""
from __future__ import annotations
import argparse, ast, json, re, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Assertions are required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_default_task_domain_bootstrap_v2 as author
import default_task_domain_vm_state_build_support as vm
import default_task_domain_owner_v2_build_support as owner2
import hia_tls_prelink as prelink
from hia_link_views_support import abi_records
sha,identity,elf,stack=vm.sha,vm.identity,vm.elf,vm.stack
SCHEMA='heptakernel.default-task-domain-bootstrap-native.v2'
ROLES=('bootstrap','vm_state','paging','owner_v2')
EXPORTS=(author.EXPORT,*vm.EXPORTS)
FIELDS=('name','kind','parameters','result','effects','register_words','calls','contract')
NOPS={bytes.fromhex(x) for x in ('90','6690','0f1f00','0f1f4000','0f1f440000',
    '660f1f440000','0f1f8000000000','0f1f840000000000','660f1f840000000000')}

def source_paths():
    paths=set(vm.source_paths())|set(owner2.source_paths())|{
        Path(__file__).resolve(),Path(author.__file__).resolve(),author.SOURCE,author.ABI,
        Path(prelink.__file__).resolve(),prelink.SOURCE,prelink.LOCK,*(ROOT/name for name in author.PINS)}
    todo=[p for p in paths if p.suffix=='.py'];seen=set()
    while todo:
        path=todo.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[n.name for n in node.names] if isinstance(node,ast.Import) else []
            if isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+n.name for n in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if candidate.is_file():todo.append(candidate)
    return sorted(paths|seen)

def source_binding():
    assert author.SOURCE.read_bytes()==author.compose()
    assert author.ABI.read_bytes()==author.encoded(author.contract())
    original=vm.source_binding();selected=owner2.source_binding()
    assert json.loads(owner2.ABI.read_bytes())['exports']==json.loads(vm.owner.ABI.read_bytes())['exports']
    return dict(source=identity(author.SOURCE),abi=identity(author.ABI),author=identity(author.__file__),
        contract=author.contract(),original_vm_binding=original,selected_owner_v2_binding=selected,
        original_owner_v1_contract_reissued_for_v2=False,
        original_paging_and_vm_objects_retained=True,explicit_owner_v2_selection=True)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();parsed=elf(raw)
    assert sha(raw)==row['object_sha256'] and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    text=parsed['sections']['.text']
    assert row['text_bytes']==text['size'] and row['text_sha256']==sha(text['data'])
    assert row['source_sha256']==sha(author.SOURCE.read_bytes())
    expected=[[author.EXPORT,2,[6,6,7],1,14,6,0,1]];kinds={'readbuf':6,'mutbuf':7}
    for name,parameters,effects in author.IMPORTS:
        params=[kinds[k] for k in parameters.split(',')]
        expected.append([name,1,params,1,14 if 'write' in effects else 10,2*len(params),1,1])
    records=abi_records(Path(row['path']))
    assert records==row['abi'] and [[r[k] for k in FIELDS] for r in records]==expected
    assert {n for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}=={author.EXPORT}
    assert {n for n,r in parsed['symbols'].items() if n and r['section']==0}=={n for n,_,_ in author.IMPORTS}
    assert parsed['sections']['.rela.text']['size']==5*24
    return dict(records=records,text_bytes=text['size'],text_sha256=sha(text['data']),external_calls=5)

def text_binding(raws,library):
    content=Path(library).read_bytes();final=elf(content)
    assert struct.unpack_from('<HHI',content,16)==(3,62,1)
    section=final['sections']['.text'];rows,intervals,metadata,exports=[],[],{},{}
    for raw in raws:
        parsed=elf(raw);original=parsed['sections']['.text']
        public={n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==original['index']}
        assert public and not set(public)&set(exports)
        placements={final['symbols'][n]['value']-r['value'] for n,r in public.items()};assert len(placements)==1
        base=placements.pop();wanted=bytearray(original['data']);relocations=[];touched=set()
        for offset,info,addend in struct.iter_unpack('<QQq',parsed['sections']['.rela.text']['data']):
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
    assert len(rows)==4 and len(exports)==9 and sum(len(r['relocations']) for r in rows)==9
    assert set(exports)==set(EXPORTS)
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
    for instruction in instructions.values():
        assert instruction.operation not in forbidden
        implicit_zero=instruction.raw==b'\xf3\xaa' and instruction.operation=='rep' and instruction.operands=='stos BYTE PTR es:[rdi],al'
        assert implicit_zero or not re.search(r'\b(?:cs|ds|es|fs|gs|ss|cr[0-9]|dr[0-9])\b',instruction.operands)
    return dict(objects=rows,complete_object_bytes_bound=True,canonical_nop_gaps=gaps,
        metadata={n:dict(bytes=len(b),sha256=sha(b)) for n,b in metadata.items()},
        original_vm_and_paging_text_retained=True,whole_explicit_owner_v2_retained=True,
        native_exports=exports,entire_text_has_no_privileged_transition=True)

def measure(library,receipt=None):
    parsed=elf(Path(library).read_bytes());section=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items()};decoder=Path(shutil.which('objdump')).resolve()
    instructions=stack.decode(section['data'],section['address'],decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    result=dict(status='FAIL',exports={},fixed_stack_bytes=65536,multiplier=3,reserve=4096,
        library=identity(library),decoder=identity(decoder),checker=identity(stack.__file__),
        policy=identity(stack.POLICY),full_image_stack_qualified=False)
    try:
        for name in EXPORTS:
            analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
            bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
            result['exports'][name]=dict(bytes=bound['bytes'],required=3*(bound['bytes']+8)+4096,
                chain=bound['chain'],reachable_functions=len(analyzer.functions))
        result['maximum_required']=max(r['required'] for r in result['exports'].values())
        assert result['maximum_required']<=65536,result
        result['status']='PASS';return result
    finally:
        if receipt is not None:Path(receipt).write_bytes(author.encoded(result))

def inventory(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def build(output,vm_report,owner_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),subject_calls=0,guest_executions=0,
        privileged_operations=0,physical_page_accesses=0,physical_ownership_grants=0,
        table_activations=0,default_runtime_connected=False,full_linux_acceptance='HOLD')
    try:
        old=vm.verify(json.loads(Path(vm_report).read_bytes()))
        selected=owner2.verify(json.loads(Path(owner_report).read_bytes()))
        assert old['compilers']==selected['compilers'];binding=source_binding()
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        originals=dict(vm_state=old['caller'],paging=old['paging'],owner_v2=selected['caller'])
        objects_dir=output/'objects';objects_dir.mkdir();objects={}
        for role,original in originals.items():
            target=objects_dir/(role+'.o');target.write_bytes(Path(original['path']).read_bytes())
            objects[role]=dict(original,path=str(target),retained_original=identity(original['path']))
        objects['bootstrap']=vm.owner.compile_source(objects_dir,Path(old['compilers']['disjoint']['path']),
            author.SOURCE.read_bytes(),name='domain-bootstrap-v2')
        inspect_caller(objects['bootstrap']);rows=[objects[r] for r in ROLES];library=output/'domain-bootstrap-v2.so'
        with prelink.admitted_objects(output/'admission',[r['path'] for r in rows],
                [r['object_sha256'] for r in rows],Path(old['compilers']['core']['path'])) as admitted:
            argv=[shutil.which('ld'),'-shared','-Bsymbolic','--no-undefined','-z','noexecstack',
                  '-o',str(library),*map(str,admitted['paths'])]
            process=subprocess.run(argv,pass_fds=admitted['descriptors'],capture_output=True,timeout=60)
            (output/'link-command.json').write_bytes(author.encoded(argv))
            (output/'link.stdout').write_bytes(process.stdout);(output/'link.stderr').write_bytes(process.stderr)
            assert process.returncode==0 and not process.stderr,process.stderr
            graph,gate=admitted['inventory'],admitted['gate']
            assert (graph['objects'],graph['records'],graph['calls'])==(4,17,9)
            bound=text_binding(admitted['payloads'],library)
        report.update(source_binding=binding,source_inputs=sources,
            vm_reference=identity(vm_report),owner_v2_reference=identity(owner_report),
            objects=objects,object_roles=list(ROLES),compilers=old['compilers'],
            retained_objects=3,newly_compiled_objects=1,subject_compiler_invocations=2,native_gate_invocations=1,
            admission=graph,gate=gate,library=identity(library),text_binding=bound)
        report['stack']=measure(library,output/'stack.json')
        report.update(status='COMPILED',artifacts=inventory(output));verify(report)
    except BaseException as error:
        report['status']='FAIL';report['error']=repr(error);raise
    finally:
        report['artifacts']=inventory(output);(output/'report.json').write_bytes(author.encoded(report))
    return verify(json.loads((output/'report.json').read_bytes()))

def verify_gate(output,receipt,compilers):
    lock=json.loads(prelink.LOCK.read_bytes());gate=output/'admission'
    assert (gate/'gate.hepta').read_bytes()==prelink.SOURCE.read_bytes()
    raw=(gate/'gate.o').read_bytes()
    assert sha(raw)==lock['object_sha256'] and (gate/'gate.stdout').read_bytes()==raw
    assert not (gate/'gate.stderr').read_bytes()
    body=elf(raw)['sections']['.text']['data'];loaded=elf((gate/'gate.so').read_bytes())
    assert loaded['sections']['.text']['data']==body and sha(body)==lock['text_sha256']
    assert receipt==dict(compiler_sha256=compilers['core']['sha256'],source_sha256=sha(prelink.SOURCE.read_bytes()),
        object_sha256=sha(raw),loaded_complete_text_sha256=sha(body),loaded_complete_text_unchanged=True,
        lock_sha256=sha(prelink.LOCK.read_bytes()),undefined_symbols=[])
    assert len((gate/'gate-workspace.bin').read_bytes())==65536

def verify(report):
    assert report['schema']==SCHEMA and report['status']=='COMPILED';output=Path(report['output'])
    for field in ('vm_reference','owner_v2_reference'):assert identity(report[field]['path'])==report[field]
    old=vm.verify(json.loads(Path(report['vm_reference']['path']).read_bytes()))
    selected=owner2.verify(json.loads(Path(report['owner_v2_reference']['path']).read_bytes()))
    assert old['compilers']==selected['compilers']==report['compilers']
    assert report['source_binding']==source_binding()
    assert set(report['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report['source_inputs'].items():
        assert identity(ROOT/name)==row and (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    assert report['object_roles']==list(ROLES) and set(report['objects'])==set(ROLES)
    originals=dict(vm_state=old['caller'],paging=old['paging'],owner_v2=selected['caller']);raws=[]
    for role in ROLES:
        row=report['objects'][role];raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        if role=='bootstrap':
            inspect_caller(row)
            assert row['empty_PATH_identical_compiles']==2 and row['compiler_sha256']==report['compilers']['disjoint']['sha256']
            path=Path(row['path']);assert path.with_suffix('.hepta').read_bytes()==author.SOURCE.read_bytes()
            for n in range(2):
                assert path.with_name(f'{path.stem}.compile-{n}.stdout').read_bytes()==raw
                assert not path.with_name(f'{path.stem}.compile-{n}.stderr').read_bytes()
        else:
            original=originals[role]
            assert row==dict(original,path=row['path'],retained_original=identity(original['path']))
            assert raw==Path(original['path']).read_bytes()
        raws.append(raw)
    assert (output/'admission/objects.bundle').read_bytes()==prelink.bundle(raws)
    graph=prelink.inspect_order(raws,(output/'admission/gate-output.bin').read_bytes())
    assert graph==report['admission'] and (graph['objects'],graph['records'],graph['calls'])==(4,17,9)
    verify_gate(output,report['gate'],report['compilers'])
    assert identity(report['library']['path'])==report['library']
    assert text_binding([raws[i] for i in graph['order']],report['library']['path'])==report['text_binding']
    assert measure(report['library']['path'])==report['stack'] and report['artifacts']==inventory(output)
    assert (report['retained_objects'],report['newly_compiled_objects'],report['subject_compiler_invocations'],report['native_gate_invocations'])==(3,1,2,1)
    assert all(report[k]==0 for k in ('subject_calls','guest_executions','privileged_operations',
        'physical_page_accesses','physical_ownership_grants','table_activations'))
    assert report['default_runtime_connected'] is False and report['full_linux_acceptance']=='HOLD'
    return report

def main():
    p=argparse.ArgumentParser()
    for name in ('output','vm-native-report','owner-v2-native-report','verify-report'):p.add_argument('--'+name,type=Path)
    args=p.parse_args()
    if args.verify_report:result=verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert args.output and args.vm_native_report and args.owner_v2_native_report
        result=build(args.output,args.vm_native_report,args.owner_v2_native_report)
    print(json.dumps(dict(status=result['status'],output=result['output'],native_objects=4,
        maximum_stack_required=result['stack']['maximum_required'])))

if __name__=='__main__':main()
