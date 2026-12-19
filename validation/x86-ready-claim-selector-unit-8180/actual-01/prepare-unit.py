from pathlib import Path
import hashlib,json,os,stat
root=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01")
out=root/'unit'
pins=json.loads("[{\"to\":\"fixture.c\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01/source-tree/tests/x86_ready_choose_bit_scan_fixture.c\",\"bytes\":9217,\"sha256\":\"506def97c78727f597750cd7cc60013536a7d09ba1d513ab5152d45c715384ab\",\"git_blob\":\"abb995870b5e89eac8d2bd6033cd601e2129c0b8\"},{\"to\":\"candidate.o\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01/compilation/ready-claim-selector-1.o\",\"bytes\":3152,\"sha256\":\"f131aad2ebcac4bca986f2a995fa21cdc8298552c0cf5aabefa0553d839866f6\",\"git_blob\":\"e7eea477796762ee50412cdb36cf23cf17bc5493\"},{\"to\":\"slice.hepta.in\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01/source-tree/validation/x86-ready-claim-bit-scan-adoption-8180/preparation/ready-claim-selector-slice.hepta.in\",\"bytes\":2786,\"sha256\":\"320462de9ccc1aac4f467b2ea937f0a5b9d28fdabc3916a1864b41a9cb0ade11\",\"git_blob\":\"860020714f716fa1fdda65674bca75c8bb7e157c\"},{\"to\":\"compiler-report.json\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01/compilation/report.json\",\"bytes\":4916,\"sha256\":\"4d329fcfe14862b22847eb503a4ae67e07138fd5790c9d684f3dd550c13fa4ad\",\"git_blob\":\"0286b55dc0dc618df221ba152ee24303dcc4b8b2\"}]")
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
raws={}
for pin in pins:
 q=Path(pin['from']);assert stat.S_ISREG(q.lstat().st_mode)
 b=q.read_bytes();assert ident(b)=={k:pin[k] for k in ['bytes','sha256','git_blob']},pin['to']
 raws[pin['to']]=b
compiler=json.loads(Path('/workspace/scratch/8180d1087e74/source-review-02/ns-time-unit-01/preparation.json').read_bytes())['compiler']
assert ident(Path(compiler['path']).read_bytes())=={k:compiler[k] for k in ['bytes','sha256','git_blob']}
flags=['-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic-errors','-fno-lto','-fno-pie','-no-pie','-Wl,--build-id=none','-Wl,-z,noexecstack','-Dnative_x86_ready_choose_bit_scan=f2']
assert not out.exists();out.mkdir(mode=0o700)
for n,b in raws.items():
 with (out/n).open('xb') as f:f.write(b)
 (out/n).chmod(0o600);assert (out/n).read_bytes()==b
argv=[compiler['path']]+flags+[str(out/'fixture.c'),str(out/'candidate.o'),'-o',str(out/'ready-claim-selector-unit')]
record={'schema':'heptakernel.ready-claim-selector-unit-preparation.v1','status':'INPUTS_STAGED_NO_C_OR_UNIT_LAUNCH','source_commit':"47056b2d570e4ff30546766bbf90666a9332d6fc",'source_caller_git_blob':'e84c5d490e0d556a386af425a5f10414087d9bba','pure_slice_git_blob':'860020714f716fa1fdda65674bca75c8bb7e157c','inputs':[{'path':n,**ident(b)} for n,b in raws.items()],'compiler':compiler,'compiler_argv':argv,'compiler_environment':{'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(out)},'compile_timeout_seconds':30,'unit_argv':[str(out/'ready-claim-selector-unit')],'unit_timeout_seconds':30,'expected_calls':345052,'expected_complete_cycles':7100,'expected_group_counts':[90114,16380,14560,2016,100,512,178880,16384,26106],'function_binding':'C preprocessor alias native_x86_ready_choose_bit_scan=f2; exact unchanged ordinary fixture and exact caller f2/f3 slice','HIA_compiler_calls_in_this_preparation':0,'C_build_calls':0,'unit_processes':0,'whole_kernel_module_compiled':False,'atomic_claim_invoked':False,'old_native_path_resumed':False}
raw=(json.dumps(record,indent=2)+'\n').encode()
with (out/'preparation.json').open('xb') as f:f.write(raw)
assert (out/'preparation.json').read_bytes()==raw
print(json.dumps({'preparation':ident(raw),'compiler':compiler,'compiler_argv':argv,'inputs':len(raws),'C_build_calls':0,'unit_processes':0}))
