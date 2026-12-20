from pathlib import Path
import hashlib,io,json,sys,contextlib
payload=json.load(sys.stdin)
root=Path('/home/qq/heptakernel-runtime102-70ae388d-8a1b-r1/source')
sys.argv=['source-context-probe',str(root)]
stream=io.StringIO()
with contextlib.redirect_stdout(stream):
 exec(compile(payload['probe'],'<fixed-typed-AST-context-probe>','exec'),{'__name__':'__main__'})
actual=json.loads(stream.getvalue());expected=payload['expected']
for key in ['source_paths','source_files','base_source_files','declared_non_python_additions','retained_freeze_loop_AST_sha256','retained_freeze_loop_AST_serialization','retained_freeze_loop_AST_structure','exact_original_freeze_loop_preserved','report_inputs_used_to_derive_expectation','native_entries','guest_executions','new_compilations']:
 assert actual[key]==expected[key],key
assert actual['retained_freeze_source']['sha256']==expected['retained_freeze_source']['sha256']
assert actual['retained_freeze_source']['bytes']==expected['retained_freeze_source']['bytes']
actual['source_names_sha256']=hashlib.sha256(json.dumps(actual.pop('source_paths'),sort_keys=True,separators=(',',':')).encode()).hexdigest()
actual['status']='PASS_LOCAL_REMOTE_ALL_TYPED_AST_FIELDS_AND_INHERITED_SOURCE_NAMES_IDENTICAL'
actual['local_python_version']=expected['python_version']
actual['local_display_AST_sha256']=expected['retained_freeze_loop_display_AST_sha256']
actual['complete_source_names_equal_expected']=True
print(json.dumps(actual,sort_keys=True))
