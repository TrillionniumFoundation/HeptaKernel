#!/usr/bin/env python3
"""One unchanged SMT-LIB command stream evaluated by the installed Z3 C API."""
from pathlib import Path
import ctypes, hashlib, json, sys, time
LIB=Path('/usr/lib/x86_64-linux-gnu/libz3.so.4')
SOURCES={'4de56cf2834882fa1c662506e954512d7c57e63d','ad37a440c8d1a8d4040c66a547dbe96657b8df3f','33bf7a7ac0e5d3038f0e8681dd6b0a585df6f9f0','d21a37902f8a39354c6d6210ace805392d57b1d1'}
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
assert len(sys.argv)==3
source,metadata=map(Path,sys.argv[1:])
raw=source.read_bytes();before=ident(LIB.read_bytes())
assert not metadata.exists() and b'\0' not in raw and ident(raw)['git_blob'] in SOURCES
assert before['git_blob']=='6c800bc6fc484da3297c0f35176ef5f89cc5a818'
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
start=time.monotonic();out=None;code=None
try:
 out=z.Z3_eval_smtlib2_string(ctx,raw);code=int(z.Z3_get_error_code(ctx));assert out is not None
 sys.stdout.buffer.write(out);sys.stdout.buffer.flush()
finally:
 z.Z3_del_context(ctx)
 result={'schema':'heptakernel.original-smt-local-z3-c-api-engine.v1','library_path':str(LIB),'library_before':before,'library_after':ident(LIB.read_bytes()),'full_version':version,'original_source':ident(raw),'source_after':ident(source.read_bytes()),'source_passed_byte_for_byte_in_one_call':True,'function':'Z3_eval_smtlib2_string','fresh_contexts':1,'SMT_evaluation_calls':1,'source_rewritten':False,'source_exit_command_retained':True,'API_error_code':code,'API_error_callback_codes':errors,'returned_output':ident(out) if out is not None else None,'elapsed_seconds':time.monotonic()-start,'CLI_executable_used':False,'official_GitHub_CI_result':None,'API_documentation':'https://z3prover.github.io/api/html/group__capi.html'}
 with metadata.open('xb') as f:f.write(json.dumps(result,sort_keys=True,indent=2).encode()+b'\n')
assert result['library_before']==result['library_after'] and result['original_source']==result['source_after']
assert code==0 and errors==[]
