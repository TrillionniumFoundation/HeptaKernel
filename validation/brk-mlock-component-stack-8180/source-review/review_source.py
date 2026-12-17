#!/usr/bin/env python3
"""Read-only source/AST delta review. Does not import or run any reviewed tool."""
from pathlib import Path
import ast
import hashlib
import json
import re

ROOT=Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
HERE=ROOT/'brk-mlock-stack-independent-review'
READS={}

def identity(raw):
    return {'bytes':len(raw),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),'sha256':hashlib.sha256(raw).hexdigest()}

def read(path,blob):
    p=ROOT/path;b=p.read_bytes()
    assert identity(b)['git_blob']==blob,(path,identity(b))
    READS[str(p)]=b
    return b.decode()

def functions(source):
    return {n.name:ast.get_source_segment(source,n) for n in ast.parse(source).body if isinstance(n,ast.FunctionDef)}

def apply_delta(old,patch):
    oldlines=old.splitlines(True);patchlines=patch.splitlines(True);result=[];at=0;i=2
    while i<len(patchlines):
        match=re.fullmatch(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@[^\n]*\n',patchlines[i]);assert match,patchlines[i]
        start=int(match[1])-1;assert start>=at
        result+=oldlines[at:start];at=start;i+=1;old_count=new_count=0
        while i<len(patchlines) and not patchlines[i].startswith('@@ '):
            line=patchlines[i];prefix=line[0];payload=line[1:]
            if prefix in (' ','-'):
                assert oldlines[at]==payload;at+=1;old_count+=1
            if prefix in (' ','+'):
                result.append(payload);new_count+=1
            assert prefix in (' ','-','+')
            i+=1
        assert old_count==int(match[2]or 1) and new_count==int(match[4]or 1)
    result+=oldlines[at:]
    return ''.join(result)

def main():
    observer=read('brk-mlock-stack-work/tools/inspect_disk_init_brk_mlock_text.py','372a52ea7fe5568f79c6f4d257f400ff89feaa0c')
    driver=read('brk-mlock-stack-work/tools/check_disk_init_brk_mlock_component_stack.py','77f8f4b7359234c94e7aad50018cbb72c123d889')
    old_observer=read('brk-data-stack-work/tools/inspect_disk_init_brk_data_text.py','6ec19b94e8995a134b36aac19cf425b372c88100')
    old_driver=read('brk-data-stack-work/tools/check_disk_init_brk_data_component_stack.py','2d221921ab51f8fd0dda8c6dfb7dfbf3c76c938e')
    helper=read('views-stack-review/tools/check_disk_init_views_component_stack.py','6e9e75f1a4e3293e481e36c28636c350fd8a39bc')
    analyzer=read('views-stack-review/original/check_disk_init_boot_stack.py','21dc285a6edaff200e0207a59ad6c95a097646c6')
    policy=read('views-stack-review/original/disk-init-boot-stack-abi.json','69d99ca24efd3b8eae23675a713657bfe5342869')
    source_delta=read('brk-mlock-stack-work/source-delta.json','43142ef0a36f4068344edacbb5f82a10f9658e3a')
    for name,old,new in [('objdump-observer.patch',old_observer,observer),('stack-analysis.patch',old_driver,driver)]:
        p=ROOT/'brk-mlock-stack-work'/name;b=p.read_bytes();READS[str(p)]=b
        assert apply_delta(old,b.decode())==new
    a,b=functions(old_driver),functions(driver)
    unchanged=[k for k in a if a[k]==b[k]]
    assert unchanged==['need','identity','read','save','json_bytes','parse_elf','actual_relocations','load_original_model']
    assert b['analyze_roots'].replace('these three requested','these two requested').replace('all_96_objects_byte_bound','all_94_objects_byte_bound')==a['analyze_roots']
    assert b['read_disassembly'].replace('brk-mlock-objdump-observation','brk-data-objdump-observation')==a['read_disassembly']
    assert observer.replace('bdcb3cbe6d3a70b6ef2ada494339e7909e4a52d576b17c5549ec383333625e4c','d244d1d1bb50e16ddc46eb1d134fb51fb448a78d7af302feb4ddda3324629a12').replace('brk-mlock-objdump','brk-data-objdump')==old_observer
    tree=ast.parse(driver);ot=ast.parse(observer)
    roots=next(ast.literal_eval(n.value)for n in tree.body if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='ROOTS'for t in n.targets))
    assert roots==('native_disk_init_brk_mlock_admission','native_disk_init_brk_mlock_syscall','native_linux_may_expand_vm')
    def processes(t):return [n for n in ast.walk(t)if isinstance(n,ast.Call)and isinstance(n.func,ast.Attribute)and isinstance(n.func.value,ast.Name)and n.func.value.id=='subprocess']
    assert len(processes(tree))==0 and len(processes(ot))==1 and processes(ot)[0].func.attr=='Popen'
    assert 'subprocess'not in [n.names[0].name for n in tree.body if isinstance(n,ast.Import)]
    puredefs=['ProofError','require','Instruction','direct_target','push_pop_register','immediate','_frame_access','Analyzer']
    pureconstants=['ENTER_TAIL','CONDITIONAL','ORDINARY','READ_ONLY','SP_NAMES','BP_NAMES','R12_NAMES','REG64']
    selected=[];names=[]
    for n in ast.parse(analyzer).body:
        name=n.name if isinstance(n,(ast.FunctionDef,ast.ClassDef))else n.targets[0].id if isinstance(n,ast.Assign)and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)else None
        if isinstance(n,ast.ImportFrom)and n.module=='__future__':
            assert ast.dump(n,include_attributes=False)==ast.dump(ast.parse('from __future__ import annotations').body[0],include_attributes=False)
            name='__future__.annotations'
        if name in puredefs+pureconstants+['__future__.annotations']:
            assert name not in names;names.append(name);selected.append(n)
    assert set(names)==set(puredefs+pureconstants+['__future__.annotations'])
    p=json.loads(policy);assert (p['minimum_capacity_multiple'],p['additional_reserve_bytes'])==(3,4096)
    actual=read('brk-mlock-analysis-01/report.json','9e1dcc93f5f396a8a9dec3144058132987bd8074')
    actual_review=read('brk-mlock-analysis-seal/independent-review.json','6d857114f35d187bce1ac84c53fb9787ed4d31fb')
    j=json.loads(actual);ar=json.loads(actual_review)
    assert j['image']==ar['image'] and j['candidate_object_count']==96 and ar['status']=='PASS'
    exports={name for row in j['candidate_objects']for name in row['exports']}
    assert len(exports)==107 and set(roots)<=exports and len(j['commands'][0]['argv'])==106
    assert hashlib.sha256((ROOT/'brk-mlock-analysis-01/analysis.elf').read_bytes()).hexdigest()=='bdcb3cbe6d3a70b6ef2ada494339e7909e4a52d576b17c5549ec383333625e4c'
    tool=Path('/usr/bin/x86_64-linux-gnu-objdump');toolraw=tool.read_bytes();assert not tool.is_symlink() and hashlib.sha256(toolraw).hexdigest()=='96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f'
    for path,raw in READS.items():assert Path(path).read_bytes()==raw
    result={
        'schema':'heptakernel.brk-mlock-component-stack-preexecution-independent-review.v1',
        'status':'STATIC_SOURCE_REVIEW_PASS','blocking_findings':[],
        'observer':identity(observer.encode()),'stack_driver':identity(driver.encode()),
        'baseline_observer':identity(old_observer.encode()),'baseline_driver':identity(old_driver.encode()),
        'observer_inverse_two_substitutions_exact':True,'all_complete_unified_deltas_reproduced_original_candidate_bytes':True,
        'unchanged_complete_driver_functions':unchanged,'analyze_roots_only_comment_and_report_field_spelling_changed':True,
        'read_disassembly_only_schema_changed':True,'fixed_roots':list(roots),
        'fixed_helper':identity(helper.encode()),'original_analyzer':identity(analyzer.encode()),'original_policy':identity(policy.encode()),
        'selected_original_AST_nodes':names,'selected_original_AST_count':17,
        'selected_original_AST_sha256':hashlib.sha256(ast.dump(ast.Module(body=selected,type_ignores=[]),include_attributes=False).encode()).hexdigest(),
        'analyzer_or_candidate_AST_executions_by_reviewer':0,'objdump_compiler_linker_subject_provider_library_guest_calls_by_reviewer':0,
        'exact_observer_subprocess_sites':1,'stack_checker_subprocess_sites':0,'candidate_tools_executed_by_reviewer':False,
        'actual_image_binding':ar['image'],'actual_image_independent_review':identity(actual_review.encode()),'fixed_objdump':identity(toolraw),
        'findings_closed_by_existing_fixed_design':[
            'Observer permits only one original pinned objdump process against the fixed copied image with empty PATH. Its complete streams, tool/image/source snapshots and failure cleanup remain unchanged.',
            'The stack checker imports no linker adapter and invokes no child process. It recomputes all 96 text placements, 130 original relocation operands, complete ABI concatenation and both 107-export symbol tables from the fixed actual link receipt/image.',
            'Pinned helper source is compiled directly from the same verified raw bytes; the original Analyzer is selected as 8 definitions, 8 constants and the original future directive, with its existing closure and final-source checks. No project pyc import or runtime builder main is used.',
            'Original Analyzer state merges, native-frame entry, checked explicit stack references, per-call alignment, recursion refusal and unknown reachable effects remain unchanged.',
            'Every reachable CALL is rechecked as caller_debt + 8 + child bound. Each root adds exactly one incoming CALL8 before the unchanged 3x + 4096 policy; external assembly caller debt is explicitly excluded.',
            'Unknown or indirect controls in retained independent architectural routes may be listed only outside all analyzed root closures; the original Analyzer and independent CFG ownership check both refuse reachable unsupported controls.',
            'UD2 is an explicit synchronous stopping boundary. Exception entry, interrupt nesting, whole boot/syscall stack, memory safety, normal user return and full runtime qualification remain false.',
            'All observation bytes, actual graph artifacts, saved decoded transcript and input ledger entries are reread. Final PASS bytes are read twice; failure removes an unverified PASS before writing a separate failed receipt.',
        ],
        'actual_three_root_bounds_computed_by_this_review':False,
        'resource_observation_not_code_defect':{'workspace_free_bytes_observed_during_review':12017664,'old_94_objdump_stdout_bytes_previously_observed':33476639,'old_94_decoded_transcript_bytes_previously_observed':37511547,'root_notified_before_any_new_observation':'Root is retiring only its independently archive-backed old output caches. No such old output is required or reread by this review.'},
        'scope':{'source_review_only':True,'new_objdump_observation_performed':False,'new_original_analyzer_run_performed':False,'assembly_caller_debt_included':False,'exceptions_or_interrupts_included':False,'runtime_activation':False,'full_linux_acceptance':'HOLD'},
        'input_files':{path:identity(raw)for path,raw in sorted(READS.items())},
    }
    raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode();target=HERE/'review.json'
    with target.open('xb')as f:f.write(raw)
    assert target.read_bytes()==raw
    print(json.dumps({'status':result['status'],'review':identity(raw),'reviewed_files':len(READS),'candidate_executions':0,'objdump_calls':0},sort_keys=True))

if __name__=='__main__':
    main()
