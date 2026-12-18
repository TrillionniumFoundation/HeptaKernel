#!/usr/bin/env python3
"""Exercise exact host statement fragments with Python-only journal failure callbacks."""
import ast,hashlib,json
from pathlib import Path
BASE=Path(__file__).resolve().parent
HOST=BASE/'source/tests/test_task_waitid_normal_siginfo_step.py'
RAW=HOST.read_bytes();TREE=ast.parse(RAW,filename=str(HOST))
RUN=next(n for n in TREE.body if isinstance(n,ast.FunctionDef) and n.name=='run')
LOOP=next(n for n in ast.walk(RUN) if isinstance(n,ast.For) and any(
    isinstance(child,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='actual' for t in child.targets)
    for child in n.body))
BODY=LOOP.body
NEW_COUNTS=next(n for n in TREE.body if isinstance(n,ast.FunctionDef) and n.name=='new_counts')
namespace={};exec(compile(ast.Module(body=[NEW_COUNTS],type_ignores=[]),str(HOST),'exec'),namespace)
actual_pos=next(i for i,n in enumerate(BODY) if isinstance(n,ast.Assign) and any(
    isinstance(t,ast.Name) and t.id=='actual' for t in n.targets))
raw_pos=next(i for i,n in enumerate(BODY) if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call)
    and isinstance(n.value.func,ast.Attribute) and isinstance(n.value.func.value,ast.Name)
    and n.value.func.value.id=='counts' and any(k.arg=='raw_records' for k in n.value.keywords))
verified_start=next(i for i,n in enumerate(BODY) if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call)
    and isinstance(n.value.func,ast.Attribute) and isinstance(n.value.func.value,ast.Name)
    and n.value.func.value.id=='proofs' and n.value.func.attr=='append')
def stage(node):
    if not(isinstance(node,ast.Expr) and isinstance(node.value,ast.Call)
        and isinstance(node.value.func,ast.Name) and node.value.func.id=='emit_journal'):return None
    return next(k.value.value for k in node.value.args[1].keywords if k.arg=='stage')
verified_end=next(i for i,n in enumerate(BODY) if stage(n)=='VERIFIED')
fragments=[('return',BODY[actual_pos:actual_pos+3],None),('raw',BODY[raw_pos:raw_pos+2],None)]
fragments += [('verified-'+label,BODY[verified_start:verified_end+1],variant)
    for label,variant in (('baseline',None),('provider','formatter-version-two'),('control','request-shape-95'))]
rows=[]
for name,fragment,variant in fragments:
    counts=namespace['new_counts']();stub_calls=[];events=[]
    if name=='raw':counts.update(attempts=1,returns=1)
    if name.startswith('verified'):counts.update(attempts=1,returns=1,raw_records=1,source_checks=2)
    def returned_python_stub(*args):stub_calls.append('python-stub-not-native');return 4294967296
    def failed_journal(stream,value):events.append(value['stage']);raise OSError('synthetic journal write failure')
    local=dict(counts=counts,function=returned_python_stub,args=[],emit_journal=failed_journal,
        journal=None,index=1,case=dict(name='synthetic-phase',negative_control=variant=='request-shape-95'),
        raw_line='synthetic raw record\n',sha=lambda data:hashlib.sha256(data).hexdigest(),
        proofs=[],proof=dict(synthetic=True),variant=variant,
        PROVIDER_VARIANTS=('formatter-version-two','formatter-high-status','normal-high-status'),
        current_sources=dict(synthetic=True))
    code=compile(ast.Module(body=fragment,type_ignores=[]),str(HOST),'exec')
    try:exec(code,local)
    except OSError as error:assert str(error)=='synthetic journal write failure'
    else:raise AssertionError(('journal-failure-not-raised',name))
    if name=='return':assert counts['returns']==1 and counts['state']=='RETURNED_RAW_NOT_SAVED' and len(stub_calls)==1
    elif name=='raw':assert counts['raw_records']==1 and counts['state']=='RAW_SAVED_NOT_CHECKED'
    else:
        assert counts['verified']==1 and counts['state']=='ENTRY_VERIFIED'
        field='caller_controls' if variant=='request-shape-95' else ('provider_witnesses' if variant else 'baseline')
        assert counts[field]==1
    rows.append(dict(name=name,stage=events,counts_after_exception=counts,
        python_return_stub_calls=len(stub_calls),component_native_calls=0,
        exact_source_fragment=''.join(RAW.decode().splitlines(keepends=True)[fragment[0].lineno-1:fragment[-1].end_lineno])))
assert len(rows)==5
old=BASE/'revisions/revision1/tests/test_task_waitid_normal_siginfo_step.py'
OLD_TREE=ast.parse(old.read_bytes())
old_functions={node.name:ast.dump(node,include_attributes=False) for node in OLD_TREE.body if isinstance(node,ast.FunctionDef)}
new_functions={node.name:ast.dump(node,include_attributes=False) for node in TREE.body if isinstance(node,ast.FunctionDef)}
assert set(old_functions)==set(new_functions)
assert [name for name in old_functions if old_functions[name]!=new_functions[name]]==['run']
result=dict(schema='heptakernel.waitid-composition-source-phase-counter-check.v1',
    status='SOURCE_FRAGMENT_MODEL_PASS_NOT_NATIVE',source=dict(path=str(HOST),bytes=len(RAW),sha256=hashlib.sha256(RAW).hexdigest()),
    rejected_journal_error_paths=len(rows),cases=rows,changed_functions_since_revision1=['run'],
    unchanged_function_AST_count=len(new_functions)-1,ast_parse_calls=2,python_compile_calls=6,
    extracted_stdlib_only_fragments_executed=6,project_imports=0,HIA_compiler_calls=0,C_compiler_calls=0,
    component_native_calls=0,h_calls=0,git_writes=0,native_execution_qualified=False,full_linux_acceptance='HOLD')
path=BASE/'phase-counter-revision2-report.json';path.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
assert json.loads(path.read_bytes())==result
print(json.dumps(dict(status=result['status'],cases=len(rows),source_sha256=result['source']['sha256'],
    unchanged_function_AST_count=result['unchanged_function_AST_count'],component_native_calls=0)))
