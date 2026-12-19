from pathlib import Path
import json,hashlib
r=Path('/workspace/scratch/8180d1087e74/source-review-02/ns-time-unit-01')
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
p=json.loads((r/'preparation.json').read_bytes())
t=json.loads((r/'terminal-records.json').read_bytes())
link=json.loads((r/'linked-byte-review.json').read_bytes())
assert t['compile']['terminal']['exit_code']==0 and t['unit']['terminal']['exit_code']==0 and t['linked_byte_review']['exit_code']==0
raw=(r/'unit.stdout').read_bytes()
assert raw==p['expected_stdout'].encode()
assert (r/'unit.stderr').read_bytes()==b'' and (r/'compile.stdout').read_bytes()==b'' and (r/'compile.stderr').read_bytes()==b''
summary=json.loads(raw)
assert summary['status']=='PASS_FINITE_NS_TIME_PAIR' and summary['calls']==312840 and summary['short_calls']==250272 and summary['success_calls']==62568
for pin in p['inputs']:
 assert ident((r/pin['path']).read_bytes())=={k:pin[k] for k in ('bytes','sha256','git_blob')}
assert ident((r/'ns-time-unit').read_bytes())==link['executable']
assert ident(Path(p['compiler']['path']).read_bytes())=={k:p['compiler'][k] for k in ('bytes','sha256','git_blob')}
record={'schema':'heptakernel.ns-time-ordinary-unit-actual.v1','status':'PASS_FINITE_ORDINARY_C_ARITHMETIC_UNIT_AND_LINKED_BYTES','source_commit':p['source_commit'],'preparation':ident((r/'preparation.json').read_bytes()),'terminal_records':ident((r/'terminal-records.json').read_bytes()),'linked_byte_review':ident((r/'linked-byte-review.json').read_bytes()),'source':p['inputs'][2],'fixture':p['inputs'][0],'object':link['object'],'executable':link['executable'],'compiler':p['compiler'],'actual_execution':{'new_HIA_compiler_invocations':0,'C_compile_and_link_driver_invocations':1,'compile_returncode':0,'unit_process_invocations':1,'unit_returncode':0,'unit_timeout_seconds':20,'target_calls':summary['calls'],'new_guest_calls':0,'old_native_path_resumed':False},'unit_summary':summary,'whole_allocation_bytes_compared':summary['calls']*135,'typed_u32_results_checked':True,'allocation_canaries_and_unused_capacity_checked':True,'whole_HIA_text_checked_in_linked_image':link['complete_HIA_text'],'whole_HIA_metadata_checked_in_linked_image':link['complete_HIA_metadata'],'all_inputs_compiler_and_executable_unchanged_after_run':True,'streams':{name:ident((r/name).read_bytes()) for name in ['compile.stdout','compile.stderr','unit.stdout','unit.stderr']},'qualification':{'finite_component_native_behavior':True,'complete_static_linked_text_and_metadata':True,'runtime_memory_snapshot':False,'full_s64_exhaustive':False,'actual_kernel_caller_adoption':False,'whole_time_subsystem':False,'whole_system_gate_closed':False,'full_linux':False}}
out=(json.dumps(record,indent=2)+'\n').encode()
with (r/'actual-result.json').open('xb') as f:f.write(out)
assert (r/'actual-result.json').read_bytes()==out
print(json.dumps({'report':ident(out),'status':record['status'],'summary':summary,'whole_allocation_bytes_compared':record['whole_allocation_bytes_compared'],'executable':link['executable'],'input_rechecks':True}))
