#!/usr/bin/env python3
"""Source/stdlib-only checks. Never import a project module or load native component code."""
import ast,copy,gzip,hashlib,json,re,struct,subprocess,sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
BASE=Path(__file__).resolve().parent
WORK=BASE.parent
SOURCE=BASE/'source/tests'
OUT=BASE/'source-only-checks-revision2'
OUT.mkdir(exist_ok=False)
COUNTS=dict(ast_parse_calls=0,python_compile_calls=0,extracted_stdlib_only_modules_executed=0,
    project_imports=0,HIA_compiler_calls=0,C_compiler_calls=0,component_native_calls=0,h_calls=0,git_writes=0)

def digest(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(raw),sha256=digest(raw),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def write_json(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def parsed(path):
    COUNTS['ast_parse_calls']+=1;return ast.parse(path.read_bytes(),filename=str(path))
def extracted(path,variables,functions,extra=None):
    tree=parsed(path);selected=[]
    for node in tree.body:
        if isinstance(node,ast.Assign) and all(isinstance(t,ast.Name) and t.id in variables for t in node.targets):selected.append(node)
        if isinstance(node,ast.FunctionDef) and node.name in functions:selected.append(node)
    found={node.name for node in selected if isinstance(node,ast.FunctionDef)}
    assert found==set(functions),(path,found,set(functions))
    ns=dict(struct=struct,hashlib=hashlib,Counter=Counter,sha=digest)
    if extra:ns.update(extra)
    COUNTS['python_compile_calls']+=1
    code=compile(ast.Module(body=selected,type_ignores=[]),str(path),'exec')
    exec(code,ns);COUNTS['extracted_stdlib_only_modules_executed']+=1
    return ns,tree

host=SOURCE/'test_task_waitid_normal_siginfo_step.py'
builder=SOURCE/'task_waitid_normal_siginfo_step_build_support.py'
for path in (builder,host):
    tree=parsed(path);COUNTS['python_compile_calls']+=1;compile(tree,str(path),'exec')
    first_project=next(n.lineno for n in tree.body if isinstance(n,ast.Import)
        and any(x.name.startswith('task_') for x in n.names))
    guard=next(n for n in tree.body if isinstance(n,ast.If) and 'sys.flags.optimize' in ast.unparse(n.test))
    assert guard.lineno<first_project and any(isinstance(n,ast.Raise) for n in ast.walk(guard))

variables={'MASK','MAGIC','READY','WNOWAIT','SIZES','GUARD','TAIL','FIELDS','PROVIDER_VARIANTS','CONTROL_ROWS'}
functions={'word','words','changed','pattern','canonical','ledger','request','normal_prediction','format_prediction',
    'prediction','protected_payloads','protocol_payloads','rejection_reasons','assert_before','campaign','inventory',
    'planned_metrics','controlled_source','guarded','verify_guarded','oracle_controls','provider_witness',
    'validate_observation','verify_plan','new_history','verify_continuity','collect_observation_summary'}
ns,tree=extracted(host,variables,functions)
seed=hashlib.sha256(b'HeptaKernel normal waitid staged ledger and siginfo histories v1').digest()
rows=ns['campaign'](seed);metrics=ns['verify_plan'](rows);checks=ns['oracle_controls'](rows)
write_json(OUT/'model-case-inventory.json',ns['inventory'](rows))
write_json(OUT/'comparator-negative-controls.json',checks)
assert checks['rejection_count']==994

old_owner=BASE/'original-inputs/tests/test_task_terminal_wait.py'
old_normal=BASE/'original-inputs/tests/test_task_waitid_normal_step.py'
old_formatter=WORK/'wait-family-100/publication105/files/tests/test_task_waitid_siginfo_normal.py'
owner_model,_=extracted(old_owner,{'MASK','MAGIC'},{'canonical'})
normal_model,_=extracted(old_normal,{'MASK','WNOWAIT','READY','SIZES'},
    {'normalize_scalar','prediction'},dict(original=SimpleNamespace(canonical=owner_model['canonical']),word=ns['word'],words=ns['words']))
formatter_model,_=extracted(old_formatter,{'MASK','READY','SIZES','OFFSETS','WRITTEN','PRESERVED'},
    {'prediction'},dict())
normal_comparisons=formatter_comparisons=0
for row in rows:
    q,live,work=row['before'];got=ns['normal_prediction'](q[:64],live[:128])
    old_status,old_after,_=normal_model['prediction']((q[:64],live[:128],work[384:928]),(64,128,544))
    assert got[0]==old_status and got[1]==old_after[1]
    assert (work[384:512] if got[2] is None else got[2])==old_after[2][:128]
    normal_comparisons+=1
    uid=ns['word'](q,72)
    if got[0]==0 and uid<=0xffffffff:
        status,sig=ns['format_prediction'](got[2],uid,work[128:256])
        original_status,original_after,_=formatter_model['prediction']((ns['words'](1,0,uid,0),got[2],work[128:256]),(32,128,128))
        assert status==original_status and sig==original_after[2];formatter_comparisons+=1

def module(path,source_hash):
    raw=path.read_bytes();assert digest(raw)==source_hash
    return SimpleNamespace(SOURCE=path,SOURCE_SHA256=source_hash,
        FUNCTIONS=tuple(x.decode() for x in re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)),
        IMPORTS=tuple(x.decode() for x in re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)))
native=module(WORK/'waitid-composition107/source/src/task_waitid_normal_siginfo_step.hepta',
    '7f1871c0871e00458e8bcf3cd2356d0d4531864a008b039c4348cb940abf0809')
native.normal=module(WORK/'wait-family-100/caller-sources/src/task_waitid_normal_step.hepta',
    'ed8241250a392f968d0b5d9b6123ff629d21d800a9e0ab569d84655d367e8a1a')
native.formatter=module(WORK/'wait-family-100/publication105/files/src/task_waitid_siginfo_normal.hepta',
    'b2c0ec6a185455f2064b613a41a2b2327118806e227282edc78656ca361bc58d')
native.re=re;ns['native']=native
source_controls=[]
for name,role,old,new,witness in ns['CONTROL_ROWS']:
    actual_role,raw=ns['controlled_source'](name);assert actual_role==role
    path=OUT/'controlled-source-candidates'/f'{name}.hepta';path.parent.mkdir(exist_ok=True);path.write_bytes(raw)
    source_controls.append(dict(name=name,role=role,witness=witness,identity=identity(path),
        compiled=False,executed=False,fully_owned_ordinary_variant=True))
write_json(OUT/'controlled-source-candidates.json',source_controls)

run_node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
calls=[n for n in ast.walk(run_node) if isinstance(n,ast.Call)]
phases={}
for call in calls:
    if isinstance(call.func,ast.Name) and call.func.id=='emit_journal':
        value=call.args[1]
        stage=next(k.value.value for k in value.keywords if k.arg=='stage')
        phases[stage]=call.lineno
entry=next(n.lineno for n in calls if isinstance(n.func,ast.Name) and n.func.id=='function')
snapshots=[n.lineno for n in calls if isinstance(n.func,ast.Attribute) and n.func.attr=='snapshot' and n.lineno>entry]
validated=next(n.lineno for n in calls if isinstance(n.func,ast.Name) and n.func.id=='validate_observation')
assert phases['ATTEMPT']<entry<phases['RETURN']<min(snapshots)<phases['RAW']<validated<phases['VERIFIED']
phase_order=dict(phases,component_entry_line=entry,first_after_snapshot_line=min(snapshots),semantic_assertion_line=validated)

history=ns['new_history']();proofs=[];next_pointer=0x10000000
negative_replay_controls=[];replay_negative_done=False;synthetic_cases=0
def must_reject(name,callback):
    try:callback()
    except AssertionError:negative_replay_controls.append(dict(name=name,rejected=True))
    else:raise AssertionError(('negative-control-was-accepted',name))

with gzip.open(OUT/'synthetic-model-trace.jsonl.gz','wt') as stream:
    for index,case in enumerate(rows,1):
        before=[];identifiers=[];addresses=[];refresh={}
        for slot,payload in enumerate(case['before']):
            if slot in case['reuse']:
                previous,previous_slot=case['reuse'][slot]
                identifier=history['case_roots'][previous][previous_slot]
                old=history['terminal'][identifier];pointer=history['allocations'][identifier][0]+ns['GUARD']
                value=old
                if slot in case['refresh']:
                    refresh[str(slot)]=old.hex();value=old[:64]+payload[:96]+old[160:]
            else:
                identifier=case['name']+'/'+str(slot);pointer=next_pointer;next_pointer+=0x10000
                value=b'\x69'*64+payload+b'\xb7'*64
            before.append(value);identifiers.append(identifier);addresses.append(str(pointer))
        payloads=tuple(value[64:-64] for value in before)
        variant=case['variant'] if case['variant'] in ns['PROVIDER_VARIANTS'] else None
        expected,after_payloads,info=ns['prediction'](payloads,case['lengths'],variant)
        after_payloads=list(after_payloads)
        if info['staged']:
            mutable=bytearray(after_payloads[2]);mutable[600]=(index*31)&255;after_payloads[2]=bytes(mutable)
        # This deliberately injected return mismatch exercises the negative-control
        # bookkeeping only. It is never claimed as executing a changed HIA source.
        returned=expected^(1<<32) if case['negative_control'] else expected
        after=ns['guarded'](tuple(after_payloads))
        record=dict(allocation_ids=identifiers,addresses=addresses,
            allocation_ranges=[[int(p)-64,int(p)+len(value)+64] for p,value in zip(addresses,case['before'],strict=True)],
            before_request_refresh_guarded_hex=refresh)
        if case['reuse'] and not replay_negative_done:
            altered=list(before);changed_value=bytearray(altered[2]);changed_value[64+600]^=1;altered[2]=bytes(changed_value)
            must_reject('unlogged-private-reset-on-reuse',lambda:ns['verify_continuity'](case,record,copy.deepcopy(history),altered,after))
            moved=copy.deepcopy(record);moved['addresses'][1]=str(int(moved['addresses'][1])+16)
            moved['allocation_ranges'][1]=[value+16 for value in moved['allocation_ranges'][1]]
            must_reject('same-allocation-id-address-moved',lambda:ns['verify_continuity'](case,moved,copy.deepcopy(history),before,after))
            replay_negative_done=True
        if case['refresh'] and not any(r['name']=='missing-explicit-request-refresh' for r in negative_replay_controls):
            omitted=copy.deepcopy(record);omitted['before_request_refresh_guarded_hex']={}
            must_reject('missing-explicit-request-refresh',lambda:ns['verify_continuity'](case,omitted,copy.deepcopy(history),before,after))
        if case['variant']=='formatter-version-two' and not any(r['name']=='provider-refusal-committed-live-ledger' for r in negative_replay_controls):
            bad=list(after_payloads);bad[1]=bad[2][256:384]+bad[1][128:]
            must_reject('provider-refusal-committed-live-ledger',lambda:ns['provider_witness'](case,returned,payloads,bad))
            bad=list(after_payloads);mutable=bytearray(bad[2]);mutable[0]^=1;bad[2]=bytes(mutable)
            must_reject('provider-refusal-published-prefix',lambda:ns['provider_witness'](case,returned,payloads,bad))
            bad=list(after_payloads);mutable=bytearray(bad[2]);mutable[256:384]=payloads[1][:128];bad[2]=bytes(mutable)
            must_reject('provider-refusal-without-real-private-consumption',lambda:ns['provider_witness'](case,returned,payloads,bad))
        ns['verify_continuity'](case,record,history,before,after)
        got,proof=ns['validate_observation'](case,returned,before,after)
        assert got==tuple(after_payloads);proofs.append(proof)
        stream.write(json.dumps(dict(kind='SYNTHETIC_MODEL_ONLY_NO_NATIVE_EXECUTION',index=index,name=case['name'],
            model_return_u64=str(returned),artificial_address_record=record,
            before_guarded_hex=[value.hex() for value in before],after_guarded_hex=[value.hex() for value in after],
            model_comparator_proof=proof),sort_keys=True)+'\n')
        synthetic_cases+=1
summary=ns['collect_observation_summary'](rows,proofs,history)
assert synthetic_cases==1826 and len(negative_replay_controls)==6
write_json(OUT/'model-replay-negative-controls.json',negative_replay_controls)

# A separate replay consumes the saved synthetic bytes. It still has no native
# report, compiler, shared library, ctypes roots, or actual process addresses.
replayed_history=ns['new_history']();replayed_proofs=[];synthetic_readback=0
with gzip.open(OUT/'synthetic-model-trace.jsonl.gz','rt') as stream:
    for case,line in zip(rows,stream,strict=True):
        row=json.loads(line);assert row['kind']=='SYNTHETIC_MODEL_ONLY_NO_NATIVE_EXECUTION'
        assert row['name']==case['name'] and row['index']==synthetic_readback+1
        before=tuple(bytes.fromhex(value) for value in row['before_guarded_hex'])
        after=tuple(bytes.fromhex(value) for value in row['after_guarded_hex'])
        ns['verify_continuity'](case,row['artificial_address_record'],replayed_history,before,after)
        _,proof=ns['validate_observation'](case,int(row['model_return_u64']),before,after)
        assert proof==row['model_comparator_proof'];replayed_proofs.append(proof);synthetic_readback+=1
assert ns['collect_observation_summary'](rows,replayed_proofs,replayed_history)==summary

optimized=[]
for path in (builder,host):
    completed=subprocess.run([sys.executable,'-I','-S','-B','-O',str(path),'--help'],capture_output=True,timeout=20)
    assert completed.returncode==1 and completed.stdout==b'' and b'requires assertions' in completed.stderr
    optimized.append(dict(source=identity(path),exit_code=completed.returncode,
        stdout_utf8=completed.stdout.decode(),stderr_utf8=completed.stderr.decode(),project_import_reached=False))
write_json(OUT/'optimized-mode-rejections-original.json',optimized)

inputs=[identity(path) for path in (Path(__file__),builder,host,old_owner,old_normal,old_formatter,
    native.SOURCE,native.normal.SOURCE,native.formatter.SOURCE)]
result=dict(schema='heptakernel.waitid-composition-support-source-only-check.v1',
    status='SOURCE_MODEL_PASS_NOT_NATIVE',counts=COUNTS,source_identities=inputs,
    planned_metrics=metrics,source_control_candidates=len(source_controls),
    source_control_candidates_compiled=0,source_control_candidates_executed=0,
    independent_normal_model_cross_checks=normal_comparisons,
    independent_formatter_model_cross_checks=formatter_comparisons,
    comparator_negative_controls_rejected=checks['rejection_count'],
    continuity_and_commit_negative_controls_rejected=len(negative_replay_controls),
    synthetic_model_comparator_cases=synthetic_cases,synthetic_saved_readback_cases=synthetic_readback,
    synthetic_addresses_are_not_process_addresses=True,synthetic_return_values_are_not_native_observations=True,
    all_unknown_normal_private_scratch_bytes_preserved_in_synthetic_reuse=True,
    host_native_entry_phase_source_order=phase_order,optimized_mode_rejections=len(optimized),
    native_graph_measured=False,native_stack_measured=False,native_execution_qualified=False,
    runtime_qualified=False,full_linux_acceptance='HOLD',
    artifacts={str(p.relative_to(OUT)):identity(p) for p in sorted(OUT.rglob('*')) if p.is_file()})
write_json(OUT/'source-model-check-report.json',result)
assert json.loads((OUT/'source-model-check-report.json').read_bytes())==result
print(json.dumps({key:result[key] for key in ('status','counts','planned_metrics',
    'independent_normal_model_cross_checks','independent_formatter_model_cross_checks',
    'comparator_negative_controls_rejected','continuity_and_commit_negative_controls_rejected',
    'synthetic_model_comparator_cases','synthetic_saved_readback_cases')},sort_keys=True))
