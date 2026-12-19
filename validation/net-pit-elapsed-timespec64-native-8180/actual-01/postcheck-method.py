import hashlib,json,pathlib,stat
p=pathlib.Path('/workspace/scratch/8180d1087e74/source-review-02/pit-elapsed-unit-01')
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def require(ok,label):
 if not ok: raise RuntimeError(label)
prep=json.loads((p/'preparation.json').read_bytes())
recipe=json.loads((p/'expected-recipe.json').read_bytes())
linked=json.loads((p/'linked-byte-review.json').read_bytes())
term=json.loads((p/'terminal-records.json').read_bytes())
require(term['preparation']['exit_code']==0,'preparation terminal')
require(term['compile']['terminal']['exit_code']==0 and term['compile']['terminal']['chunk_id']=='1f399b','compile terminal')
require(term['linked_byte_review']['exit_code']==0 and term['linked_byte_review']['chunk_id']=='9823bf','link review terminal')
require(term['unit']['terminal']['exit_code']==0 and term['unit']['terminal']['chunk_id']=='eab98d','original unit terminal')
require(prep['source_commit']=='ae2d7ccd53fea55165b38628e81035de9cb53834','original source commit')
require(prep['compiler_argv']==recipe['compile_link']['argv'],'complete compiler argv')
require(prep['expected_summary']==recipe['expected_success'],'original expected recipe')
inputs=[]
for row in prep['inputs']:
 q=p/row['path'];require(q.is_file() and not q.is_symlink(),'regular input '+row['path'])
 actual=ident(q.read_bytes())
 require(actual=={k:row[k] for k in actual},'whole input '+row['path'])
 inputs.append({'path':row['path'],**actual})
require(len(inputs)==9,'nine original inputs')
gcc=pathlib.Path(prep['compiler']['path'])
gccid=ident(gcc.read_bytes())
require(gccid=={k:prep['compiler'][k] for k in gccid},'whole GCC driver')
exe=p/'pit-elapsed-lower-unit'
require(exe.is_file() and not exe.is_symlink(),'regular executable')
exid=ident(exe.read_bytes());require(exid==linked['executable'],'whole linked executable')
stdout=(p/'unit.stdout').read_bytes()
expected=(json.dumps(recipe['expected_success'],separators=(',',':'))+'\n').encode()
require(stdout==expected,'complete stdout bytes and exact single final JSON')
summary=json.loads(stdout)
for name in ['compile.stdout','compile.stderr','unit.stderr']:
 require((p/name).read_bytes()==b'','empty '+name)
require(linked['module_text_bytes']==4016 and linked['metadata_bytes']==1344,'complete linked byte coverage')
require(all(linked[k] for k in ['all_other_candidate_text_bytes_equal','all_provider_text_bytes_equal','all_metadata_bytes_equal','all_nine_staged_inputs_and_gcc_driver_unchanged']),'original linked observations')
require(linked['resolved_relocation']=={'offset':1333,'type':4,'symbol_index':3,'addend':-4,'target':'native_linux_ns_to_timespec64','target_address':4205934,'signed_displacement':2549,'bytes':4},'one observed shared call relocation')
files={}
for name in ['preparation.json','expected-recipe.json','linked-byte-review.json','terminal-records.json','compile.stdout','compile.stderr','unit.stdout','unit.stderr']:
 files[name]=ident((p/name).read_bytes())
report={
 'schema':'heptakernel.pit-elapsed-ordinary-unit-actual.v1',
 'status':'PASS_FINITE_NATIVE_PIT_ELAPSED_LOWER_TIMESPEC64',
 'source_commit':prep['source_commit'],
 'execution_owner':'ROOT',
 'original_executions':{'HIA_compiler_invocations':0,'C_driver_compile_link_invocations':1,'unit_processes':1,'unit_export_calls':summary['calls'],'provider_recompiled':False,'internal_provider_calls_instrumented':False},
 'original_terminal_chunks':{'preparation':term['preparation']['chunk_id'],'compile':term['compile']['terminal']['chunk_id'],'linked_byte_review':term['linked_byte_review']['chunk_id'],'unit':term['unit']['terminal']['chunk_id']},
 'inputs':inputs,'compiler':{'path':str(gcc),**gccid},
 'compiler_argv':prep['compiler_argv'],'compiler_environment':prep['compiler_environment'],
 'compile_timeout_seconds':45,'unit_argv':prep['unit_argv'],'unit_timeout_seconds':20,
 'executable':exid,'original_files':files,'observed_unit_summary':summary,
 'linked_review':{'path':'linked-byte-review.json',**files['linked-byte-review.json']},
 'post_unit_whole_checks':{'all_nine_original_inputs_unchanged':True,'GCC_driver_unchanged':True,'executable_unchanged':True,'complete_stdout_equals_frozen_recipe_bytes':True,'compile_stdout_stderr_empty':True,'unit_stderr_empty':True},
 'scope':{'ordinary_C_arithmetic_composition':True,'typed_u32_result_checked':True,'whole_backing_allocation_checked':True,'whole_linked_HIA_text_bytes_checked':4016,'whole_linked_metadata_bytes_checked':1344,'one_external_HIA_call_relocation_resolved':True,'short_buffer_no_write_checked':True,'full_u64_input_space_exhaustive':False,'real_clock_exercised':False,'actual_kernel_caller_adoption':False,'time_syscalls_implemented':False,'custom_loader_used':False,'gate_used':False,'guest_used':False,'invalid_pointers_passed':False,'old_stopped_paths_resumed':False,'whole_linux_rewrite_closed':False}
}
out=p/'actual-result.json';require(not out.exists(),'no original report overwrite')
raw=(json.dumps(report,indent=2)+'\n').encode();out.write_bytes(raw);out.chmod(0o600)
print(json.dumps({'actual_result':ident(raw),'observed_summary':summary,'postcheck_new_compiler_invocations':0,'postcheck_new_unit_processes':0}))
