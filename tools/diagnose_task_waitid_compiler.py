#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record a released compiler rejection; never execute the waitid component.

The exact released compiler emits an ELF form of its unchanged compiler body
solely to expose its existing private diagnostic state. This is diagnostic
evidence, not qualification of a replacement compiler or of the waitid image.
"""
from __future__ import annotations
import argparse,ctypes,hashlib,json,os,platform,struct,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Compiler diagnostics require assertions')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    ROOT=Path(__file__).resolve().parents[1]
    W=args.output.resolve();W.mkdir(parents=True,exist_ok=False)
    C=args.compiler_dir.resolve()
    S=ROOT/'src/task_waitid_admit.hepta'
    LOCK=ROOT/'compatibility/hia-link-disjoint-toolchain-lock.json'
    ABI=ROOT/'compatibility/task-waitid-admit-abi.json'
    lock=json.loads(LOCK.read_bytes());contract=json.loads(ABI.read_bytes())
    def sha(b):return hashlib.sha256(b).hexdigest()
    def ident(p):
     p=Path(p);r=p.read_bytes();return dict(path=str(p),bytes=len(r),sha256=sha(r),git_blob=hashlib.sha1(b'blob '+str(len(r)).encode()+b'\0'+r).hexdigest())
    def save(p,v):p.write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
    inputs=[S,C/'compiler-rebuilt-2',C/'candidate/candidate-self.hepta',C/'report.json',LOCK,ABI]
    before={str(p):ident(p) for p in inputs}
    report=dict(schema='heptakernel.waitid-released-compiler-diagnostic.v1',status='RUNNING',
     diagnostic_only=True,component_native_entries=0,guest_executions=0,host_waitid_syscalls=0,
     compiler_cli_attempts=0,compiler_cli_returns=0,diagnostic_compiler_entry_attempts=0,
     diagnostic_compiler_entry_returns=0,source_inputs_before=before,commands=[],
     full_linux_acceptance='HOLD')
    save(W/'report.json',report)
    def run(name,argv,timeout):
     row=dict(name=name,argv=argv,timeout_seconds=timeout);report['commands'].append(row);save(W/'report.json',report)
     t=time.monotonic()
     with (W/(name+'.stdout')).open('xb') as out,(W/(name+'.stderr')).open('xb') as err:
      r=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=timeout,check=False)
     row.update(exit_code=r.returncode,duration_seconds=time.monotonic()-t,stdout=ident(W/(name+'.stdout')),stderr=ident(W/(name+'.stderr')))
     save(W/'report.json',report)
     assert r.returncode==0,(name,r.returncode)
    try:
     assert sys.platform=='linux' and platform.machine()=='x86_64'
     assert lock['profile']=='hepta.hia.program.disjoint.v1'
     report['execution_python']=dict(executable=sys.executable,version=sys.version)
     report['host_kernel']=platform.uname()._asdict()
     assert before[str(S)]['sha256']==contract['source_sha256']
     assert before[str(C/'compiler-rebuilt-2')]['sha256']==lock['compiler_sha256']
     assert before[str(C/'candidate/candidate-self.hepta')]['sha256']==lock['compiler_source_sha256']
     original=(C/'candidate/candidate-self.hepta').read_bytes()
     head,body=original.split(b'\n',1)
     assert head.decode()==lock['self_rebuild_input_header']
     assert head==b'hia-asm.v1 hepta.hia.disjoint-compiler.v1 selfhost_exec'
     projected=b'hia-asm.v1 hepta.hia.disjoint-compiler.v1 selfhost_elf\n'+body
     (W/'diagnostic-compiler.hepta').write_bytes(projected)
     report['compiler_body_unchanged']=projected.split(b'\n',1)[1]==body
     report['only_compiler_output_container_changed']='selfhost_exec to selfhost_elf; source-body bytes unchanged'
     report['diagnostic_compiler_source']=ident(W/'diagnostic-compiler.hepta')
     report['compiler_cli_attempts']=1;save(W/'report.json',report)
     t=time.monotonic()
     r=subprocess.run([str(C/'compiler-rebuilt-2')],input=projected,env={'PATH':''},capture_output=True,timeout=300,check=False)
     report['compiler_cli_returns']=1
     (W/'compiler.stdout').write_bytes(r.stdout);(W/'compiler.stderr').write_bytes(r.stderr)
     report['compiler_cli_result']=dict(argv=[str(C/'compiler-rebuilt-2')],exit_code=r.returncode,empty_PATH=True,
      duration_seconds=time.monotonic()-t,stdout=ident(W/'compiler.stdout'),stderr=ident(W/'compiler.stderr'))
     save(W/'report.json',report)
     assert r.returncode==0 and r.stdout[:6]==b'\x7fELF\x02\x01'
     assert struct.unpack_from('<HHI',r.stdout,16)==(1,62,1)
     assert r.stderr==b''
     (W/'compiler.o').write_bytes(r.stdout)
     linker=Path('/usr/bin/ld').resolve();report['linker']=ident(linker)
     run('link',[str(linker),'-shared','-z','defs','-z','noexecstack','-o',str(W/'compiler.so'),str(W/'compiler.o')],60)
     libid=ident(W/'compiler.so');library=ctypes.CDLL(str(W/'compiler.so'));fn=library.f0
     fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t]*3;fn.restype=ctypes.c_uint32
     raw=S.read_bytes();specs=[('source',len(raw)),('output',1048576),('workspace',2097152)]
     roots=[];guard=64
     for name,size in specs:
      buf=ctypes.create_string_buffer(size+2*guard);base=ctypes.addressof(buf)
      ctypes.memset(base,0x5a,size+2*guard);ctypes.memset(base+guard,0,size)
      roots.append((name,size,buf,base))
     ctypes.memmove(roots[0][3]+guard,raw,len(raw))
     intervals=[(b,b+size+2*guard) for _,size,_,b in roots]
     assert all(a[1]<=b[0] or b[1]<=a[0] for i,a in enumerate(intervals) for b in intervals[i+1:])
     beforebytes={name:bytes(buf) for name,_,buf,_ in roots}
     report['diagnostic_compiler_entry_attempts']=1;save(W/'report.json',report)
     status=int(fn(*[x for _,size,_,base in roots for x in (base+guard,size)]))
     report['diagnostic_compiler_entry_returns']=1
     afterbytes={name:bytes(buf) for name,_,buf,_ in roots}
     prefix=afterbytes['workspace'][guard:guard+512];(W/'workspace-prefix.bin').write_bytes(prefix)
     report.update(diagnostic_status_u32=status,workspace_prefix=ident(W/'workspace-prefix.bin'),
      workspace_words=[str(x) for x in struct.unpack('<64Q',prefix)],
      diagnostic_reason_u64=str(struct.unpack_from('<Q',prefix,40)[0]),
      source_cursor_u64=str(struct.unpack_from('<Q',prefix,0)[0]),
      token_start_u64=str(struct.unpack_from('<Q',prefix,24)[0]),
      phase_u64=str(struct.unpack_from('<Q',prefix,48)[0]),diagnostic_compiler_library=libid)
     for name,size,buf,base in roots:
      assert afterbytes[name][:guard]==beforebytes[name][:guard]
      assert afterbytes[name][-guard:]==beforebytes[name][-guard:]
     assert afterbytes['source']==beforebytes['source']
     assert ident(W/'compiler.so')==libid and ident(linker)==report['linker']
     if 0<status<=1048576:
      (W/'diagnostic-output.bin').write_bytes(afterbytes['output'][guard:guard+status])
      report['diagnostic_output']=ident(W/'diagnostic-output.bin')
     report.update(status='DIAGNOSTIC_COMPLETE',all_root_guards_unchanged=True,source_buffer_unchanged=True,
      no_component_output_executed=True,released_compiler_or_policy_modified=False)
    except BaseException as error:
     report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
     raise
    finally:
     report['source_inputs_after']={str(p):ident(p) for p in inputs}
     report['original_inputs_unchanged']=report['source_inputs_after']==before
     save(W/'report.json',report)
     print(json.dumps(report,sort_keys=True),flush=True)
     assert report['original_inputs_unchanged']

if __name__=='__main__':
    main()
