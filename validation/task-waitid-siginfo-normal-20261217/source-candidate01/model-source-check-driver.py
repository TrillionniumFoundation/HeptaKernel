#!/usr/bin/env python3
"""Source and extracted pure-data checks only; no project imports or native calls."""
import ast, hashlib, json, struct, sys, traceback
from collections import Counter
from pathlib import Path

TASK=Path('/tmp/heptakernel-waitid-siginfo103')
AUTHOR=Path('/tmp/heptakernel-waitid-siginfo-normal-101/source')
OUTPUT=TASK/'evidence/model-preflight03'
OUTPUT.mkdir(exist_ok=False)
def ident(path):
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
files=[TASK/'source/tests/task_waitid_siginfo_normal_build_support.py',
       TASK/'source/tests/test_task_waitid_siginfo_normal.py']
frozen=[AUTHOR/'src/task_waitid_siginfo_normal.hepta',AUTHOR/'compatibility/task-waitid-siginfo-normal-abi.json',
        AUTHOR/'tools/author_task_waitid_siginfo_normal.py',AUTHOR/'docs/native-task-waitid-siginfo-normal.md']
report=dict(status='STARTED',scope='source syntax and extracted pure data, not project qualification',
    python=ident(Path(sys.executable).resolve()),version=sys.version,inputs=[ident(p) for p in files+frozen],
    project_imports=0,author_executions=0,project_prepare_executions=0,compiler_invocations=0,
    ctypes_calls=0,hia_entries=0,linux_wait_calls=0,guest_executions=0)
try:
    parsed=[]
    for path in files:
        text=path.read_text();tree=ast.parse(text,filename=str(path));compile(text,str(path),'exec')
        parsed.append(tree)
    report['ast_checks']=report['python_compile_source_checks']=2
    tree=parsed[1]
    constants={'MASK','READY','GUARD','TAIL','SIZES','OFFSETS','WRITTEN','PRESERVED','SEED','CONTROL_ROWS','EXPECTED_BASELINE_ENTRIES','EXPECTED_SOURCE_CONTROLS','EXPECTED_ROOT_REUSES','EXPECTED_SAVED_LINUX_ENTRIES'}
    functions={'words','word','changed','pattern','context','public_result','prediction','make_case',
        'campaign','inventory','decode_guarded','execution_cases','rejection_reasons','oracle_controls',
        'linux_comparison_cases'}
    selected=[]
    for node in tree.body:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id in constants for t in node.targets):selected.append(node)
        elif isinstance(node,ast.FunctionDef) and node.name in functions:selected.append(node)
    assert {n.name for n in selected if isinstance(n,ast.FunctionDef)}==functions
    code=ast.Module(body=selected,type_ignores=[])
    namespace=dict(struct=struct,hashlib=hashlib,Counter=Counter,sha=lambda raw:hashlib.sha256(raw).hexdigest())
    exec(compile(code,'extracted-pure-formatter-model','exec'),namespace)
    seed=namespace['SEED'];rows=namespace['campaign'](seed);allrows=namespace['execution_cases'](seed)
    metrics=namespace['inventory'](allrows)
    labels={r['label']:r for r in rows};assert len(labels)==len(rows)
    result_counts=Counter();reason_counts=Counter();written=preserved=0
    for spec in rows:
        result,after,info=namespace['prediction'](spec['before'],spec['lengths'])
        assert result==spec['expected_result'] and after==spec['expected_after'] and info==spec['model']
        assert after[:2]==spec['before'][:2] and after[2][128:]==spec['before'][2][128:]
        result_counts[str(result)]+=1;reason_counts[str(info['refusal_stage'])]+=1
        if result==0:
            assert all(after[2][i]==spec['before'][2][i] for i in namespace['PRESERVED'])
            assert info['written_bytes']==24 and info['preserved_siginfo_bytes']==104
            written+=24;preserved+=104
        else:assert after==spec['before'];preserved+=128
    source=frozen[0].read_bytes();control_checks=[]
    original_branches=[line for line in source.splitlines() if line.startswith((b'block ',b'  branch ',b'  jump '))]
    for name,old,new,witness in namespace['CONTROL_ROWS']:
        assert source.count(old)==1 and old!=new and witness in labels
        assert labels[witness]['reset_slots']==()
        variant=source.replace(old,new,1)
        assert variant!=source and variant.endswith(b'\n') and not variant.endswith(b'\n\n')
        assert [line for line in variant.splitlines() if line.startswith((b'block ',b'  branch ',b'  jump '))]==original_branches
        control_checks.append(dict(name=name,witness=witness,occurrences=1,
            source_sha256=hashlib.sha256(variant).hexdigest(),branch_graph_unchanged=True,
            compiled=False))
    assert len(control_checks)==24
    oracle=namespace['oracle_controls'](rows)
    # Synthetic mapping data exercise only the extracted pure adapter. They
    # are not passed to any report verifier and are never called observations.
    cases=[];records=[];uid=1000
    for case_index in range(32):
        code=(0,1,2,63,127,128,254,255)[case_index%8];pid=100+case_index;calls=[]
        for stage in range(8):
            disposition=1 if stage<2 else (3 if stage<6 else 2)
            observe=int(stage in (1,2,3,4,7))
            after=11 if stage<5 else 12
            public=namespace['public_result'](disposition=disposition,observe=observe,pid=pid,exit_byte=code,after=after,event=11)
            before=bytes((0x5b+13*case_index+29*stage+7*i)&255 for i in range(256))
            payloads=(namespace['context'](uid=uid),public,before[64:192])
            expected,formatted,model=namespace['prediction'](payloads,namespace['SIZES'])
            assert expected==0
            after_bytes=before[:64]+formatted[2]+before[192:]
            fields=[struct.unpack_from('<I',after_bytes,64+offset)[0] for offset in namespace['OFFSETS']]
            call=dict(stage=stage,before=before.hex(),after=after_bytes.hex(),
                normal=dict(linux_return=-10 if stage>=6 else 0),raw_offset=1000+case_index*10000+stage*700,
                decoded_siginfo=dict(zip(('signo','errno','code','pid','uid','status'),fields)))
            calls.append(call)
            work=public+bytes(416)
            records.append(dict(entry='step',case=case_index,stage=stage,result=0,lengths=[64,128,544],
                allocation_bytes=[64,128,544],after=['','',(b'\x69'*64+work+b'\xb7'*64).hex()],
                index=case_index*9+stage+int(stage>=2)))
        cases.append(dict(index=case_index,calls=calls))
        records.append(dict(entry='publish',index=case_index*9+2))
    synthetic=dict(uid=uid,cases=cases,actual_waitid_returns=256)
    mapped=namespace['linux_comparison_cases'](seed,synthetic,records)
    assert len(mapped)==256
    combined=namespace['inventory'](namespace['execution_cases'](seed,mapped))
    assert combined['entry_count']==1656 and combined['categories']=={'model':1376,'source-control':24,'saved-linux':256}
    assert combined['actual_address_reuse_obligations']==480
    assert combined['destination_root_reuses_without_host_reset']==160
    assert combined['explicit_read_input_refreshes']==320
    negatives=[]
    for label in ('padding','pid','echild-errno','prior-status','wrong-shape','old-ready','uid-overflow','duplicate'):
        obs=json.loads(json.dumps(synthetic));rs=json.loads(json.dumps(records))
        if label in ('padding','pid','echild-errno'):
            stage=6 if label=='echild-errno' else 2
            row=obs['cases'][0]['calls'][stage];raw=bytearray.fromhex(row['after'])
            at=12 if label=='padding' else (16 if label=='pid' else 4)
            raw[64+at]^=1;row['after']=raw.hex()
        elif label=='prior-status':rs[0]['result']=1
        elif label=='wrong-shape':rs[0]['lengths'][2]=543
        elif label=='old-ready':
            raw=bytearray.fromhex(rs[0]['after'][2]);raw[64]^=1;rs[0]['after'][2]=raw.hex()
        elif label=='uid-overflow':obs['uid']=1<<32
        else:rs.append(rs[0])
        try:namespace['linux_comparison_cases'](seed,obs,rs)
        except AssertionError:negatives.append(label)
        else:raise AssertionError('Synthetic malformed mapping accepted: '+label)
    report['synthetic_saved_mapping']=dict(rows=len(mapped),refused=negatives,
        combined_plan_summary={k:v for k,v in combined.items() if k!='entries'},real_linux_records=0,real_component_records=0)
    report.update(status='SOURCE_AND_PURE_MODEL_PASS',baseline_cases=len(rows),planned_entries=len(allrows),
        metrics=metrics,result_counts=dict(result_counts),refusal_stages=dict(reason_counts),
        modeled_written_bytes=written,modeled_preserved_bytes=preserved,source_controls=control_checks,
        pure_oracle_controls=oracle)
    (OUTPUT/'plan.json').write_text(json.dumps(metrics,sort_keys=True,indent=2)+'\n')
    assert [ident(p) for p in files+frozen]==report['inputs']
except BaseException as error:
    report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
    (OUTPUT/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    raise
(OUTPUT/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],baseline_cases=len(rows),planned_entries=len(allrows),
    categories=metrics['categories'],root_reuses=metrics['actual_address_reuse_obligations'],
    source_controls=len(control_checks),pure_oracle_refusals=oracle['rejected'],actual_native_entries=0),sort_keys=True))
