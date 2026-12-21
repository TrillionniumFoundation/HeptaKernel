import ast,builtins,copy,gc,hashlib,json,re,sys,textwrap,time,traceback
from pathlib import Path
ROOT=Path('/home/qq/heptakernel-a34-20261220-recovery-r1')
STAGE=ROOT/'build/a34-runtime98-release-r2/ci-compatibility-r1'
RUNTIME=ROOT/'build/a34-runtime98-ai395-r2'
REPORT=STAGE/'targeted-execution-report.json'
started=time.time()
def identity(path):
    p=Path(path).resolve()
    h=hashlib.sha256();size=0
    with p.open('rb') as f:
        while chunk:=f.read(1048576):h.update(chunk);size+=len(chunk)
    return dict(path=str(p),bytes=size,sha256=h.hexdigest())
def authenticated_report(receipt):
    assert identity(receipt['path'])==receipt
    return json.loads(Path(receipt['path']).read_bytes())
def sha_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()
def blocks(content):
    ls=content.splitlines();out=[];i=0
    while i<len(ls):
        m=re.search(r"\bpython3\b.*<<['\"]?([A-Za-z0-9_]+)['\"]?",ls[i])
        if m:
            terminator=m.group(1);first=i+1;j=first
            while j<len(ls) and ls[j].strip()!=terminator:j+=1
            assert j<len(ls),'unterminated heredoc'
            code=textwrap.dedent('\n'.join(ls[first:j]))+'\n'
            out.append(dict(code=code,first_source_line=first+1,tree=ast.parse(code)))
            i=j
        i+=1
    return out
def names_loaded(node):
    local={q.id for q in ast.walk(node) if isinstance(q,ast.Name) and isinstance(q.ctx,ast.Store)}
    return {q.id for q in ast.walk(node) if isinstance(q,ast.Name) and isinstance(q.ctx,ast.Load)}-local
def target_names(node):
    if isinstance(node,(ast.Assign,ast.AnnAssign)):
        targets=node.targets if isinstance(node,ast.Assign) else [node.target]
        return {q.id for t in targets for q in ast.walk(t) if isinstance(q,ast.Name)}
    return set()
def compare_trees(a,b,where,changes):
    assert type(a) is type(b),(where,type(a).__name__,type(b).__name__)
    if isinstance(a,ast.Constant) and a.value!=b.value:
        assert type(a.value) is int and type(b.value) is int and (a.value,b.value) in {(97,98),(26,25),(96,97)},(where,a.value,b.value)
        changes.append(dict(ast_path=where,line=a.lineno,before=a.value,after=b.value))
        return
    if isinstance(a,ast.AST):
        for name in a._fields:compare_trees(getattr(a,name),getattr(b,name),where+'.'+name,changes)
    elif isinstance(a,list):
        assert len(a)==len(b),(where,len(a),len(b))
        for index,(x,y) in enumerate(zip(a,b)):compare_trees(x,y,where+'['+str(index)+']',changes)
    else:assert a==b,(where,a,b)
def assert_execute(node,env,filename):
    module=ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(node)],type_ignores=[]))
    exec(compile(module,filename,'exec'),env,env)
result=dict(schema='heptakernel.runtime98-ci-targeted-execution.v1',status='RUNNING',
    staging_root=str(STAGE),source_root=str(ROOT),runtime_root=str(RUNTIME),
    full_github_workflows_executed=False,full_ci_matrix_executed=False,
    guest_tests_reexecuted=False,binding_campaigns_reexecuted=False,
    qualification_records_modified=False,full_linux_acceptance='HOLD',files=[])
try:
    manifest_path=STAGE/'source-manifest.json'
    manifest=json.loads(manifest_path.read_bytes())
    result['source_manifest']=identity(manifest_path)
    assert len(manifest['files'])==9
    runtime_path=RUNTIME/'image/report.json'
    runtime_identity=identity(runtime_path)
    built=json.loads(runtime_path.read_bytes());native=built['native']
    executable=built['executable']['executable_binding'];aggregate=executable['bootcall_aggregate']
    result['runtime_report']=runtime_identity
    assert built['status']=='BUILT'
    assert built['native_linked_object_count']==native['linked_object_count']==98
    assert len(native['object_paths'])==len(native['object_sha256'])==98
    assert len(built['native_call_binding'])==25
    result['runtime_facts']=dict(native_objects=98,assembly_call_sites=25,base_native_object_count=executable['base_native_object_count'],aggregate_inventory=aggregate['object_inventory_count'])
    result['runtime_images']=[]
    for key in ('linked','image'):
        receipt=built['executable'][key];assert identity(receipt['path'])==receipt
        result['runtime_images'].append(dict(kind=key,identity=receipt))
    source_inputs=built['source_inputs']
    for relative,receipt in source_inputs.items():
        assert identity(ROOT/relative)==receipt,relative
        captured=Path(built['output'])/'inputs'/relative
        current=identity(captured);assert current['bytes']==receipt['bytes'] and current['sha256']==receipt['sha256'],relative
    result['source_inputs_reread']=len(source_inputs)
    bootstrap='arch/x86_64/disk_init_syscall_start_boot.S'
    assert bootstrap in source_inputs
    result['new_bootstrap']=source_inputs[bootstrap]
    result['native_object_inputs_reread']=[]
    for p,sha in zip(native['object_paths'],native['object_sha256']):
        ident=identity(p);assert ident['sha256']==sha
        result['native_object_inputs_reread'].append(ident)
    freeze_identity=identity(RUNTIME/'source-freeze.json')
    total_direct=total_contract=total_receipts=total_static_asserts=total_dynamic_asserts=total_constant_changes=0
    for row in manifest['files']:
        staged=Path(row['staged']['path']);original=Path(row['original']['path'])
        assert identity(staged)==row['staged']
        assert identity(original)==row['original']
        assert identity(ROOT/row['path'])==row['working_source']
        before=original.read_text();after=staged.read_text()
        assert sha_blob(staged.read_bytes())==row['git_blob_sha']
        old_blocks,new_blocks=blocks(before),blocks(after)
        assert old_blocks and len(old_blocks)==len(new_blocks)
        one=dict(path=row['path'],staged=row['staged'],git_blob_sha=row['git_blob_sha'],
            python_heredocs_parsed=len(new_blocks),constant_changes=[],direct_runtime_guards=[],
            runtime_prefixes=[],campaign_field_contracts=[],receipt_field_contracts=[],
            current_source_unchanged=True)
        assert after.count('      - '+bootstrap+'\n')==row['added_bootstrap_filters']
        assert after.count('            '+bootstrap+'\n')==1
        one['new_bootstrap_path_filters']=row['added_bootstrap_filters']
        one['new_bootstrap_artifact_paths']=1
        one['historical_transport_97_assertions_preserved']=before.count("observer_transport['normal_host_returns'] == 97")==after.count("observer_transport['normal_host_returns'] == 97")
        assert one['historical_transport_97_assertions_preserved']
        for block_index,(old,new) in enumerate(zip(old_blocks,new_blocks)):
            changes=[];compare_trees(old['tree'],new['tree'],'module',changes)
            one['constant_changes'].extend(dict(heredoc=block_index,**x) for x in changes)
            if not changes:continue
            base_env=dict(built=built,native=native,executable=executable,aggregate=aggregate,
                runtime_path=runtime_path,runtime_identity=runtime_identity,identity=identity,
                authenticated_report=authenticated_report,Path=Path,json=json,hashlib=hashlib,
                __builtins__=builtins.__dict__)
            old_asserts=[q for q in ast.walk(old['tree']) if isinstance(q,ast.Assert)]
            new_asserts=[q for q in ast.walk(new['tree']) if isinstance(q,ast.Assert)]
            assert len(old_asserts)==len(new_asserts)
            for prev,node in zip(old_asserts,new_asserts):
                if ast.dump(prev,include_attributes=False)==ast.dump(node,include_attributes=False):continue
                labels=dict(original_source_line=old['first_source_line']+prev.lineno-1,
                    staged_source_line=new['first_source_line']+node.lineno-1,
                    before=ast.get_source_segment(old['code'],prev),
                    after=ast.get_source_segment(new['code'],node))
                deps=names_loaded(node)
                if deps<=set(base_env)|set(builtins.__dict__):
                    old_rejected=False
                    try:assert_execute(prev,base_env,'prior/'+row['path'])
                    except AssertionError:old_rejected=True
                    assert old_rejected,labels
                    assert_execute(node,base_env,'staged/'+row['path'])
                    one['direct_runtime_guards'].append(dict(**labels,old_runtime98_result='ASSERTION_REJECTED',staged_runtime98_result='PASS'))
                    total_direct+=1
                else:
                    prev_cmps=[q for q in ast.walk(prev) if isinstance(q,ast.Compare)]
                    node_cmps=[q for q in ast.walk(node) if isinstance(q,ast.Compare)]
                    fields=[]
                    assert len(prev_cmps)==len(node_cmps)
                    for old_cmp,new_cmp in zip(prev_cmps,node_cmps):
                        if ast.dump(old_cmp,include_attributes=False)==ast.dump(new_cmp,include_attributes=False):continue
                        assert isinstance(new_cmp.left,ast.Subscript) and isinstance(new_cmp.left.slice,ast.Constant)
                        field=new_cmp.left.slice.value
                        expected={'current_runtime_native_object_count':98,'current_native_object_count':98,'unchanged_native_object_count':98,'assembly_call_sites':25}[field]
                        assert len(new_cmp.ops)==len(new_cmp.comparators)==1 and isinstance(new_cmp.ops[0],ast.Eq)
                        assert isinstance(new_cmp.comparators[0],ast.Constant) and new_cmp.comparators[0].value==expected
                        actual=len(built['native_call_binding']) if field=='assembly_call_sites' else len(native['object_paths'])
                        assert actual==expected
                        fields.append(dict(field=field,expected=expected,actual_runtime_value=actual,status='PASS_CONTRACT_PROJECTION'))
                        total_contract+=1
                    assert fields,labels
                    one['campaign_field_contracts'].append(dict(**labels,full_assertion_executed=False,unavailable_campaign_symbols=sorted(deps-set(base_env)-set(builtins.__dict__)),fields=fields))
            old_keywords=[q for q in ast.walk(old['tree']) if isinstance(q,ast.keyword)]
            new_keywords=[q for q in ast.walk(new['tree']) if isinstance(q,ast.keyword)]
            assert len(old_keywords)==len(new_keywords)
            for old_kw,new_kw in zip(old_keywords,new_keywords):
                if ast.dump(old_kw,include_attributes=False)==ast.dump(new_kw,include_attributes=False):continue
                assert new_kw.arg in {'native_objects','native_object_count','assembly_call_sites'}
                assert isinstance(old_kw.value,ast.Constant) and isinstance(new_kw.value,ast.Constant)
                actual=len(built['native_call_binding']) if new_kw.arg=='assembly_call_sites' else len(native['object_paths'])
                assert new_kw.value.value==actual
                one['receipt_field_contracts'].append(dict(field=new_kw.arg,before=old_kw.value.value,after=new_kw.value.value,actual_runtime_value=actual,source_line=new['first_source_line']+new_kw.lineno-1,status='PASS_CONTRACT_PROJECTION',full_receipt_emitted=False))
                total_receipts+=1
            body=new['tree'].body
            start=next((i for i,n in enumerate(body) if isinstance(n,ast.Assert) and names_loaded(n)&{'built','native'}),None)
            assert start is not None
            env=dict(base_env);executed=[];dynamic={}
            stop_reason=None
            filename='targeted-prefix/'+row['path']+'/'+str(block_index)
            for node in body[start:]:
                if target_names(node)&{'reports','out','receipt','summary','output','guest_reports'}:
                    stop_reason=dict(line=new['first_source_line']+node.lineno-1,reason='campaign or output boundary',source=ast.get_source_segment(new['code'],node));break
                missing=names_loaded(node)-set(env)-set(builtins.__dict__)
                if missing:
                    stop_reason=dict(line=new['first_source_line']+node.lineno-1,reason='campaign inputs outside this targeted execution',missing=sorted(missing),source=ast.get_source_segment(new['code'],node));break
                assert isinstance(node,(ast.Assert,ast.Assign,ast.For)),type(node).__name__
                assert_lines={q.lineno for q in ast.walk(node) if isinstance(q,ast.Assert)}
                def trace(frame,event,arg):
                    if event=='line' and frame.f_code.co_filename==filename and frame.f_code.co_name=='<module>' and frame.f_lineno in assert_lines:
                        dynamic[frame.f_lineno]=dynamic.get(frame.f_lineno,0)+1
                    return trace
                sys.settrace(trace)
                try:assert_execute(node,env,filename)
                finally:sys.settrace(None)
                executed.append(dict(line=new['first_source_line']+node.lineno-1,kind=type(node).__name__,assertion_statements=len(assert_lines),source=ast.get_source_segment(new['code'],node)))
            static_count=sum(q['assertion_statements'] for q in executed);dynamic_count=sum(dynamic.values())
            total_static_asserts+=static_count;total_dynamic_asserts+=dynamic_count
            one['runtime_prefixes'].append(dict(heredoc=block_index,status='PASS',executed_statements=executed,
                assertion_statements=static_count,actual_assertion_evaluations=dynamic_count,
                actual_assertion_evaluations_by_source_line={str(new['first_source_line']+k-1):v for k,v in sorted(dynamic.items())},stop_boundary=stop_reason))
            env.clear();del env;gc.collect()
        assert one['direct_runtime_guards'],row['path']
        total_constant_changes+=len(one['constant_changes'])
        result['files'].append(one)
        print(json.dumps(dict(workflow=row['path'],status='PASS_TARGETED',direct_guards=len(one['direct_runtime_guards']),campaign_contract_assertions=len(one['campaign_field_contracts']),receipt_fields=len(one['receipt_field_contracts'])),sort_keys=True),flush=True)
    assert identity(runtime_path)==runtime_identity
    assert identity(RUNTIME/'source-freeze.json')==freeze_identity
    for relative,receipt in source_inputs.items():assert identity(ROOT/relative)==receipt,relative
    for row in manifest['files']:assert identity(ROOT/row['path'])==row['working_source']
    result['totals']=dict(workflows=len(result['files']),direct_runtime_guards_executed=total_direct,
        old_guards_rejected=total_direct,new_guards_passed=total_direct,
        runtime_prefix_assertion_statements=total_static_asserts,runtime_prefix_actual_assertion_evaluations=total_dynamic_asserts,
        campaign_field_contract_projections=total_contract,receipt_field_contract_projections=total_receipts,
        authorized_ast_constant_changes=total_constant_changes)
    result['source_freeze']=freeze_identity
    result['frozen_sources_and_original_workflows_unchanged']=True
    result['limits']=[
        'Actual R2 report, both real images, 98 native input objects and 511 source inputs were reread.',
        'Changed direct runtime guards and preceding runtime-only assertion blocks were executed; historical authenticated prefix checks were retained.',
        'Campaign assertions requiring reports outside the completed R2 seven-check suite were not executed; only their changed current object/call count contracts were compared to actual R2 values.',
        'Receipt count fields were checked without fabricating or emitting full GitHub workflow receipts.',
        'No complete GitHub workflow, 82-project matrix, rebuild, guest boot or binding campaign was rerun.',
        'Python heredoc syntax and allowed AST-only numerical differences were checked; GitHub Actions YAML was not executed.'
    ]
    result['status']='PASS_TARGETED_COMPATIBILITY'
except BaseException as exc:
    result['status']='FAIL_TARGETED_COMPATIBILITY'
    result['error']=dict(type=type(exc).__name__,message=str(exc),traceback=traceback.format_exc())
    raise
finally:
    result['elapsed_seconds']=time.time()-started
    REPORT.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(report=identity(REPORT),status=result['status'],totals=result.get('totals'),error=result.get('error')),sort_keys=True),flush=True)
