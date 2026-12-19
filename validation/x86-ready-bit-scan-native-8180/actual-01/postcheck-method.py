from pathlib import Path
import json,hashlib
r=Path('/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-unit-01')
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
p=json.loads((r/'preparation.json').read_bytes())
t=json.loads((r/'terminal-records.json').read_bytes())
link=json.loads((r/'linked-byte-review.json').read_bytes())
assert t['compile']['terminal']['exit_code']==0 and t['unit']['terminal']['exit_code']==0 and t['linked_byte_review']['exit_code']==0
raw=(r/'unit.stdout').read_bytes()
summary=json.loads(raw)
assert raw==(json.dumps(summary,separators=(',',':'))+'\n').encode()
assert set(summary)=={'status','calls','selected','idle','invalid','complete_cycles','groups','whole_scheduler_qualified'}
assert summary['status']=='PASS_FINITE_READY_CHOOSE_BIT_SCAN' and summary['whole_scheduler_qualified'] is False
assert summary['calls']==p['expected_calls']==345052
assert summary['complete_cycles']==p['expected_complete_cycles']==7100
assert summary['groups']==p['expected_group_counts']
assert all(type(summary[k]) is int and summary[k]>=0 for k in ['calls','selected','idle','invalid','complete_cycles'])
assert summary['selected']+summary['idle']+summary['invalid']==summary['calls']==sum(summary['groups'])
for name in ['unit.stderr','compile.stdout','compile.stderr']:
 assert (r/name).read_bytes()==b''
for pin in p['inputs']:
 assert ident((r/pin['path']).read_bytes())=={k:pin[k] for k in ('bytes','sha256','git_blob')}
assert ident((r/'ready-bit-scan-unit').read_bytes())==link['executable']
assert ident(Path(p['compiler']['path']).read_bytes())=={k:p['compiler'][k] for k in ('bytes','sha256','git_blob')}
record={'schema':'heptakernel.ready-bit-scan-ordinary-unit-actual.v1','status':'PASS_FINITE_SCALAR_COMPOSITION_AND_COMPLETE_LINKED_BYTES','source_commit':p['source_commit'],'preparation':ident((r/'preparation.json').read_bytes()),'terminal_records':ident((r/'terminal-records.json').read_bytes()),'linked_byte_review':ident((r/'linked-byte-review.json').read_bytes()),'fixture':p['inputs'][0],'candidate_object':link['candidate'],'provider_object':link['provider'],'executable':link['executable'],'compiler':p['compiler'],'actual_execution':{'new_HIA_compiler_invocations':0,'C_compile_and_link_driver_invocations':1,'compile_returncode':0,'unit_process_invocations':1,'unit_returncode':0,'unit_timeout_seconds':30,'target_calls':summary['calls'],'new_guest_calls':0,'provider_original_campaign_replayed':False,'old_native_path_resumed':False},'unit_summary':summary,'complete_HIA_module_text_bytes_checked':link['module_text_bytes'],'complete_HIA_metadata_bytes_checked':link['metadata_bytes'],'resolved_call_relocations':1,'all_inputs_compiler_and_executable_unchanged_after_run':True,'streams':{name:ident((r/name).read_bytes()) for name in ['compile.stdout','compile.stderr','unit.stdout','unit.stderr']},'qualification':{'finite_ready_selector_composition':True,'complete_static_linked_text_metadata_and_relocation':True,'runtime_memory_snapshot':False,'actual_kernel_caller_adoption':False,'scheduler_preemption':False,'performance_claim':False,'whole_system_gate_closed':False,'full_linux':False}}
data=(json.dumps(record,indent=2)+'\n').encode()
with (r/'actual-result.json').open('xb') as f:f.write(data)
assert (r/'actual-result.json').read_bytes()==data
print(json.dumps({'report':ident(data),'status':record['status'],'summary':summary,'linked_module_text_bytes':link['module_text_bytes'],'linked_metadata_bytes':link['metadata_bytes'],'executable':link['executable'],'input_rechecks':True}))
