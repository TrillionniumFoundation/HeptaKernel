from pathlib import Path
import hashlib,json
root=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01")
r=root/'unit'
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
p=json.loads((r/'preparation.json').read_bytes())
t=json.loads((root/'original-execution.json').read_bytes())
link=json.loads((r/'linked-byte-review.json').read_bytes())
compiled=json.loads((root/'compilation/report.json').read_bytes())
assert all(v['terminal']['exit_code']==0 for v in t.values())
assert compiled['status']=='PASS_COMPILATION_ONLY' and compiled['actual_compiler_calls']==2
assert len(compiled['commands'])==2 and all(c['returncode']==0 for c in compiled['commands'])
raw=(r/'unit.stdout').read_bytes();s=json.loads(raw)
assert raw==(json.dumps(s,separators=(',',':'))+'\n').encode()
assert set(s)=={'status','calls','selected','idle','invalid','complete_cycles','groups','whole_scheduler_qualified'}
assert s['status']=='PASS_FINITE_READY_CHOOSE_BIT_SCAN' and s['whole_scheduler_qualified'] is False
assert s['calls']==p['expected_calls']==345052 and s['complete_cycles']==p['expected_complete_cycles']==7100
assert (s['selected'],s['idle'],s['invalid'])==(309663,2212,33177)
assert s['groups']==p['expected_group_counts'] and sum(s['groups'])==s['calls']
for name in ['unit.stderr','compile.stdout','compile.stderr']:assert (r/name).read_bytes()==b''
for pin in p['inputs']:assert ident((r/pin['path']).read_bytes())=={k:pin[k] for k in ['bytes','sha256','git_blob']}
assert ident((r/'ready-claim-selector-unit').read_bytes())==link['executable']
assert ident(Path(p['compiler']['path']).read_bytes())=={k:p['compiler'][k] for k in ['bytes','sha256','git_blob']}
assert ident((root/'compilation/compiler').read_bytes())==compiled['compiler']
for c in compiled['commands']:
 prefix='ready-claim-selector-'+str(c['ordinal'])
 assert ident((root/'compilation'/(prefix+'.o')).read_bytes())==c['stdout']
 assert ident((root/'compilation'/(prefix+'.stderr')).read_bytes())==c['stderr']
assert (root/'compilation/ready-claim-selector-1.o').read_bytes()==(root/'compilation/ready-claim-selector-2.o').read_bytes()==(r/'candidate.o').read_bytes()
assert (r/'compiler-report.json').read_bytes()==(root/'compilation/report.json').read_bytes()
assert compiled['components'][0]['object']==link['candidate']
assert compiled['components'][0]['canonical']['text']==link['complete_HIA_text']
assert compiled['components'][0]['canonical']['metadata']==link['complete_HIA_metadata']
record={'schema':'heptakernel.ready-claim-selector-ordinary-unit-actual.v1','status':'PASS_EXACT_CALLER_ARITHMETIC_SLICE_NATIVE_AND_COMPLETE_LINKED_BYTES','source_commit':p['source_commit'],'source_caller_git_blob':p['source_caller_git_blob'],'pure_slice_git_blob':p['pure_slice_git_blob'],'source_relation_git_blob':'27694b39289562380e4dcf3464f4ba45b7ff3f6b','preparation':ident((r/'preparation.json').read_bytes()),'original_execution':ident((root/'original-execution.json').read_bytes()),'compiler_report':ident((root/'compilation/report.json').read_bytes()),'linked_byte_review':ident((r/'linked-byte-review.json').read_bytes()),'candidate_object':link['candidate'],'executable':link['executable'],'compiler':p['compiler'],'actual_execution':{'new_HIA_compiler_invocations':2,'C_compile_and_link_driver_invocations':1,'unit_process_invocations':1,'target_calls':s['calls'],'new_guest_calls':0,'whole_kernel_module_compiled':False,'atomic_claim_invoked':False,'old_stopped_path_resumed':False},'unit_summary':s,'complete_HIA_text_bytes_checked':link['module_text_bytes'],'complete_HIA_metadata_bytes_checked':link['metadata_bytes'],'external_relocations':0,'all_inputs_compilers_and_executable_unchanged_after_run':True,'streams':{n:ident((r/n).read_bytes()) for n in ['compile.stdout','compile.stderr','unit.stdout','unit.stderr']},'qualification':{'finite_exact_caller_arithmetic_slice':True,'complete_static_linked_text_and_metadata':True,'whole_kernel_profile_compilation':False,'atomic_claim_or_concurrency':False,'scheduler':False,'runtime_memory_snapshot':False,'new_distinct_library_component':False,'whole_system_gate_closed':False,'full_linux_rewrite_complete':False}}
raw=(json.dumps(record,indent=2)+'\n').encode()
with (root/'actual-result.json').open('xb') as f:f.write(raw)
assert (root/'actual-result.json').read_bytes()==raw
print(json.dumps({'status':record['status'],'report':ident(raw),'summary':s,'complete_HIA_text_bytes':link['module_text_bytes'],'complete_HIA_metadata_bytes':link['metadata_bytes']}))
