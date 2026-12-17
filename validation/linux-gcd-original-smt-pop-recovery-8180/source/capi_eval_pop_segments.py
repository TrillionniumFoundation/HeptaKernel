#!/usr/bin/env python3
"""The unchanged GCD SMT stream, observed at each original pop on one context."""
from pathlib import Path
import ctypes, hashlib, json, os, sys, time
LIB=Path('/usr/lib/x86_64-linux-gnu/libz3.so.4')
SOURCE_ID={"bytes":10621,"sha256":"809dfedfd83c83f112dddbe056c5174488c5936754b6d5cae2c60d6ece1389ad","git_blob":"ad37a440c8d1a8d4040c66a547dbe96657b8df3f"}
LIBRARY_ID={"bytes":27751664,"sha256":"7accc397d4ac387468b09489bdaff9d82bfac4ca6a7e339b8fbb2167edf9c1c0","git_blob":"6c800bc6fc484da3297c0f35176ef5f89cc5a818"}
SEGMENTATION_ID={"bytes":8730,"sha256":"258a90dde445c0f8480d6e1e36b92d562ca72bd052293f91dca262083e3fbdb7","git_blob":"372ca919d40fb6f1508a03eeb33e95a57f30d83f"}
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
assert len(sys.argv)==3
source,metadata=map(Path,sys.argv[1:])
raw=source.read_bytes();before=ident(LIB.read_bytes())
assert not metadata.exists() and b'\0' not in raw and ident(raw)==SOURCE_ID
assert before==LIBRARY_ID
plan_path=source.parent/'segmentation.json'
plan_raw=plan_path.read_bytes();assert ident(plan_raw)==SEGMENTATION_ID
plan=json.loads(plan_raw)
assert plan['original_source']==SOURCE_ID
assert (plan['query_count'],plan['evaluation_call_count'],plan['fresh_contexts'])==(19,20,1)
assert (plan['expected_unsat'],plan['expected_sat_controls'])==(14,5)
parts=[];cursor=0
for entry in plan['parts']:
 assert entry['index']==len(parts)+1 and entry['offset']==cursor
 end=entry['end_offset'];assert isinstance(end,int) and cursor<end<=len(raw)
 chunk=raw[cursor:end]
 assert ident(chunk)=={k:entry[k] for k in ('bytes','sha256','git_blob')}
 if entry['query_ordinal'] is not None:
  assert entry['query_ordinal']==entry['index'] and entry['index']<=19
  assert chunk.endswith(b'(pop 1)\n') and chunk.count(b'(check-sat)\n')==1
  assert chunk.count(b'(push 1)\n')==1 and chunk.count(b'(pop 1)\n')==1
  assert chunk.count(('(echo "'+entry['marker']+'")\n').encode('ascii'))==1
 else:
  assert entry['index']==20 and chunk==b'(exit)\n'
 parts.append(chunk);cursor=end
assert len(parts)==20 and cursor==len(raw) and b''.join(parts)==raw
segments=source.parent/'segments';assert not segments.exists();segments.mkdir(mode=0o700)
def save(path,data):
 with path.open('xb') as f:
  f.write(data);f.flush();os.fsync(f.fileno())
 assert path.read_bytes()==data
 return ident(data)
def record(path,value):
 return save(path,json.dumps(value,sort_keys=True,indent=2).encode()+b'\n')
for entry,chunk in zip(plan['parts'],parts):
 save(segments/('%02d.smt2'%entry['index']),chunk)
z=ctypes.CDLL(str(LIB));P=ctypes.c_void_p;H=ctypes.CFUNCTYPE(None,P,ctypes.c_uint)
for name,args,result in [('Z3_get_full_version',[],ctypes.c_char_p),('Z3_mk_config',[],P),('Z3_del_config',[P],None),('Z3_mk_context',[P],P),('Z3_del_context',[P],None),('Z3_set_error_handler',[P,H],None),('Z3_get_error_code',[P],ctypes.c_uint),('Z3_eval_smtlib2_string',[P,ctypes.c_char_p],ctypes.c_char_p)]:
 f=getattr(z,name);f.argtypes=args;f.restype=result
version=z.Z3_get_full_version().decode('ascii');assert version=='4.13.3.0'
errors=[]
@H
def handler(context,error):errors.append(int(error))
cfg=z.Z3_mk_config();assert cfg
ctx=z.Z3_mk_context(cfg);z.Z3_del_config(cfg);assert ctx
z.Z3_set_error_handler(ctx,handler)
start=time.monotonic();completed=[];outputs=[];code=None
record(source.parent/'engine-start.json',{
 'schema':'heptakernel.gcd-original-smt-pop-segment-engine-start.v1',
 'library_path':str(LIB),'library_before':before,'full_version':version,
 'original_source':ident(raw),'segmentation':ident(plan_raw),
 'fresh_contexts':1,'planned_SMT_evaluation_calls':20,'planned_queries':19,
 'source_rewritten':False,'whole_original_input_partition':plan,
 'API_documentation':'https://z3prover.github.io/api/html/group__capi.html',
 'actual_complete_result':None})
journal=(source.parent/'segment-events.jsonl').open('xb')
def event(value):
 journal.write(json.dumps(value,sort_keys=True,separators=(',',':')).encode()+b'\n')
 journal.flush();os.fsync(journal.fileno())
try:
 for entry,chunk in zip(plan['parts'],parts):
  began=time.monotonic()
  event({'phase':'before_eval','index':entry['index'],'query_ordinal':entry['query_ordinal'],
   'marker':entry['marker'],'input':ident(chunk),'elapsed_seconds':began-start})
  out=z.Z3_eval_smtlib2_string(ctx,chunk)
  code=int(z.Z3_get_error_code(ctx))
  assert out is not None
  out=bytes(out)
  output_id=save(segments/('%02d.stdout'%entry['index']),out)
  sys.stdout.buffer.write(out);sys.stdout.buffer.flush();os.fsync(sys.stdout.fileno())
  item={'index':entry['index'],'query_ordinal':entry['query_ordinal'],'marker':entry['marker'],
   'input':ident(chunk),'returned_output':output_id,'API_error_code':code,
   'API_error_callback_codes':list(errors),'elapsed_seconds':time.monotonic()-began}
  record(segments/('%02d.json'%entry['index']),item)
  completed.append(item);outputs.append(out)
  event({'phase':'after_eval',**item})
  assert code==0 and errors==[]
finally:
 journal.close()
 z.Z3_del_context(ctx)
 result={'schema':'heptakernel.gcd-original-smt-pop-segment-c-api-engine.v1',
  'library_path':str(LIB),'library_before':before,'library_after':ident(LIB.read_bytes()),
  'full_version':version,'original_source':ident(raw),'source_after':ident(source.read_bytes()),
  'segmentation':ident(plan_raw),'segmentation_after':ident(plan_path.read_bytes()),
  'source_passed_byte_for_byte_in_one_call':False,
  'source_passed_byte_for_byte_across_all_calls':len(completed)==20 and b''.join(parts)==raw,
  'function':'Z3_eval_smtlib2_string','fresh_contexts':1,
  'planned_SMT_evaluation_calls':20,'completed_SMT_evaluation_calls':len(completed),
  'planned_queries':19,'completed_queries':sum(x['query_ordinal'] is not None for x in completed),
  'source_rewritten':False,'source_exit_command_retained':True,
  'source_exit_call_completed':len(completed)==20,'API_error_code':code,
  'API_error_callback_codes':errors,'returned_output':ident(b''.join(outputs)),
  'completed_segments':completed,'elapsed_seconds':time.monotonic()-start,
  'CLI_executable_used':False,'official_GitHub_CI_result':None,
  'API_documentation':'https://z3prover.github.io/api/html/group__capi.html'}
 record(metadata,result)
assert result['library_before']==result['library_after'] and result['original_source']==result['source_after']
assert result['segmentation']==result['segmentation_after'] and len(completed)==20
assert result['completed_queries']==19 and result['source_passed_byte_for_byte_across_all_calls']
assert code==0 and errors==[]
