#!/usr/bin/env python3
"""Actual qualified disjoint x86-64 compiler ordinary public call envelope (not kernel ABI)."""
import argparse,ctypes,hashlib,json,os,re,struct,subprocess,sys,tempfile
from pathlib import Path
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
PROFILE='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-2500:]))
 return p.stdout
def shape(s,r,m):
 names=[f's{i}' for i in range(s)]+[f'r{i}' for i in range(r)]+[f'm{i}' for i in range(m)]
 types=['u64']*s+['readbuf']*r+['mutbuf']*m
 args=','.join(f'{n}:{t}' for n,t in zip(names,types));plain=','.join(names);sig=','.join(types)
 effects='read,write,trap' if m else 'read,trap' if r else 'trap'
 return names,types,args,plain,sig,effects
def sources(s,r,m):
 names,types,args,plain,sig,effects=shape(s,r,m)
 lines=[PROFILE,'exports(probe_provider)',f'fn probe_provider({args}) -> (u64) effects({effects}) entry(start)',f'block start({args})','  z:u64 = const() {"value":0}','  idx:usize = const() {"value":0}']
 last='z'
 for i,(name,typ) in enumerate(zip(names,types)):
  weight=i+11;prefix=f'a{i}'
  lines+=[f'  {prefix}weight:u64 = const() {{"value":{weight}}}']
  if typ=='u64':v=name
  else:
   lines+=[f'  {prefix}len:usize = buffer.len({name})',f'  {prefix}l:u64 = int.cast({prefix}len) {{"mode":"wrap"}}',f'  {prefix}b:u8 = buffer.load({name},idx)',f'  {prefix}u:u64 = int.cast({prefix}b) {{"mode":"wrap"}}',f'  {prefix}mix:u64 = int.add.wrap({prefix}l,{prefix}u)'];v=prefix+'mix'
   if typ=='mutbuf':
    lines+=[f'  {prefix}out:u8 = const() {{"value":{101+i}}}',f'  _ = buffer.store({name},idx,{prefix}out)']
  lines+=[f'  {prefix}product:u64 = int.mul.wrap({v},{prefix}weight)',f'  {prefix}sum:u64 = int.add.wrap({last},{prefix}product)'];last=prefix+'sum'
 lines+=[f'  ret({last})','end','']
 provider='\n'.join(lines).encode()
 consumer='\n'.join([PROFILE,'exports(probe_consumer)',f'import probe_provider({sig}) -> (u64) effects({effects})',f'fn probe_consumer({args}) -> (u64) effects({effects}) entry(start)',f'block start({args})',f'  result:u64 = call({plain}) {{"function":"probe_provider"}}','  ret(result)','end','']).encode()
 return provider,consumer
def execute(path,s,r,m,names):
 names0,types,*_=shape(s,r,m);u=ctypes.c_uint64;p=ctypes.c_void_p
 l=ctypes.CDLL(str(path));observed={}
 for name in names:
  fn=getattr(l,name);fn.argtypes=[typ for t in types for typ in ([u] if t=='u64' else [p,u])];fn.restype=u
  calls=[]
  for seed in range(3):
   args=[];buffers=[];expect=0
   for i,t in enumerate(types):
    if t=='u64':
     v=(0x123456789abcdef0+0x1000103*(i+1)+seed*0x2721)&((1<<64)-1);args.append(v)
    else:
     n=1+((i+seed)%8);b=(17+i+seed)&255;payload=bytes([b])+bytes((j+3*i+seed)&255 for j in range(1,n))
     raw=b'\x73'*16+payload+b'\x8c'*16;buf=ctypes.create_string_buffer(raw,len(raw));args.extend([ctypes.addressof(buf)+16,n])
     expected_raw=b'\x73'*16+(bytes([101+i])+payload[1:] if t=='mutbuf' else payload)+b'\x8c'*16;buffers.append((buf,expected_raw));v=n+b
    expect=(expect+v*(i+11))&((1<<64)-1)
   value=fn(*args)
   if value!=expect or any(b.raw!=v for b,v in buffers):raise AssertionError((name,s,r,m,seed,value,expect))
   calls.append(value)
  observed[name]=calls
 return observed
def c_consumer(s,r,m):
 names,types,*_=shape(s,r,m)
 decl=', '.join(v for typ in types for v in (['uint64_t'] if typ=='u64' else ['const uint8_t *' if typ=='readbuf' else 'uint8_t *','size_t'])) or 'void'
 lines=['#include <stdint.h>','#include <stddef.h>','#include <string.h>',f'extern uint64_t probe_provider({decl});',f'extern uint64_t probe_consumer({decl});','int main(void){']
 for function in ('probe_provider','probe_consumer'):
  for seed in range(3):
   lines.append(' {');args=[];expect=0;checks=[]
   for i,t in enumerate(types):
    if t=='u64':
     v=(0x123456789abcdef0+0x1000103*(i+1)+seed*0x2721)&((1<<64)-1);args.append(f'UINT64_C({v})')
    else:
     n=1+((i+seed)%8);b=(17+i+seed)&255
     payload=bytes([b])+bytes((j+3*i+seed)&255 for j in range(1,n));raw=b'\x73'*16+payload+b'\x8c'*16
     exp=b'\x73'*16+(bytes([101+i])+payload[1:] if t=='mutbuf' else payload)+b'\x8c'*16
     lines.append(f' uint8_t a{i}[{len(raw)}]={{'+','.join(map(str,raw))+'};')
     lines.append(f' const uint8_t e{i}[{len(exp)}]={{'+','.join(map(str,exp))+'};')
     args.extend([f'a{i}+16',str(n)]);checks.append(f' if(memcmp(a{i},e{i},sizeof(a{i})))return 3;');v=n+b
    expect=(expect+v*(i+11))&((1<<64)-1)
   lines.append(f' if({function}('+','.join(args)+f')!=UINT64_C({expect}))return 2;')
   lines+=checks;lines.append(' }')
 lines+=[' return 0;','}','']
 return '\n'.join(lines).encode()
def compile_one(comp,source):
 p=subprocess.run([str(comp)],input=source,capture_output=True,env={'PATH':''});q=subprocess.run([str(comp)],input=source,capture_output=True,env={'PATH':''})
 assert (p.returncode,p.stdout,p.stderr)==(q.returncode,q.stdout,q.stderr)
 return p,{'source_sha256':sha(source),'exit':p.returncode,'emitted_bytes':len(p.stdout),'emitted_sha256':sha(p.stdout),'stderr_sha256':sha(p.stderr),'cold_equal':True}
def obj_meta(path):
 hdr=run('readelf','-Wh',path).decode();assert 'ELF64' in hdr and 'Advanced Micro Devices X86-64' in hdr
 sections=run('readelf','-WS',path).decode();assert '.hia.abi' in sections
 rel=run('readelf','-Wr',path).decode();nm=run('nm','-u',path).decode()
 return {'typed_plt32':rel.count('R_X86_64_PLT32'),'undefined_symbols':sorted(line.split()[-1] for line in nm.splitlines() if line.strip()),'elf_target':'ELF64 x86-64 ET_REL','abi_section_present':True}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 cases=[(s,r,m) for s in range(9) for r in range(5) for m in range(5) if s+r+m<=8 and s+2*(r+m)<=10]
 outcomes=[];actual_calls=0;actual_C_calls=0;failures=[];admitted=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for s,r,m in cases:
   physical=s+2*(r+m);provider,consumer=sources(s,r,m)
   pp,pinfo=compile_one(comp,provider);cp,cinfo=compile_one(comp,consumer)
   item={'scalar':s,'read_views':r,'mutable_views':m,'logical':s+r+m,'physical':physical,'provider':pinfo,'consumer':cinfo}
   if pp.returncode==0:
    assert pp.stdout.startswith(b'\x7fELF');(d/'p.o').write_bytes(pp.stdout);item['provider'].update(obj_meta(d/'p.o'));assert pinfo['typed_plt32']==0 and pinfo['undefined_symbols']==[]
   else:assert not pp.stdout
   if cp.returncode==0:
    assert cp.stdout.startswith(b'\x7fELF');(d/'c.o').write_bytes(cp.stdout);item['consumer'].update(obj_meta(d/'c.o'));assert cinfo['typed_plt32']==1 and cinfo['undefined_symbols']==['probe_provider']
   else:assert not cp.stdout
   if pp.returncode==0 and cp.returncode==0:
    so=d/'joint.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'p.o',d/'c.o','-o',so)
    assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so) and b'NEEDED' not in run('readelf','-Wd',so)
    # Isolated actual ABI calls; a compiler error cannot terminate the root verifier.
    child=subprocess.run([sys.executable,str(Path(__file__).resolve()),'child',str(so),str(s),str(r),str(m)],capture_output=True)
    if child.returncode:
     item['actual_execution']={'exit':child.returncode,'stderr_sha256':sha(child.stderr)};failures.append([s,r,m])
    else:
     obs=json.loads(child.stdout);assert len(obs)==2 and obs['probe_provider']==obs['probe_consumer'];item['actual_execution']={'exit':0,'values':obs,'joint_elf_sha256':sha(so.read_bytes())};actual_calls+=6;admitted.append([s,r,m])
     csrc=c_consumer(s,r,m);(d/'caller.c').write_bytes(csrc);cp_rows=[]
     for cname,copt in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
      co=d/f'{cname}.o';ce=d/f'{cname}-caller'
      run('cc','-std=c11',*copt,'-ffile-prefix-map='+str(d)+'=.','-c','caller.c','-o',co,cwd=d)
      run('cc',*copt,co,'-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:joint.so','-o',ce,cwd=d);assert run(ce)==b''
      cp_rows.append({'profile':cname,'object_sha256':sha(co.read_bytes()),'elf_sha256':sha(ce.read_bytes()),'exit':0,'actual_calls':6});actual_C_calls+=6
     item['external_C_abi']={'source_sha256':sha(csrc),'profiles':cp_rows}

   elif pp.returncode==0:
    so=d/'direct.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'p.o','-o',so)
    child=subprocess.run([sys.executable,str(Path(__file__).resolve()),'child-direct',str(so),str(s),str(r),str(m)],capture_output=True);item['actual_direct_only']={'exit':child.returncode,'stdout_sha256':sha(child.stdout),'stderr_sha256':sha(child.stderr)}
    if child.returncode==0:actual_calls+=3
    else:failures.append([s,r,m])
   outcomes.append(item)
  # Distinct typed consumer with missing provider truly refuses ordinary link at a boundary.
  p,c=sources(2,1,1);(d/'cp.o').write_bytes(compile_one(comp,c)[0].stdout)
  missing=subprocess.run(['ld','-shared','--no-undefined',str(d/'cp.o'),'-o',str(d/'bad.so')],capture_output=True);assert missing.returncode and b'probe_provider' in missing.stderr
  # Return arity: exact ordinary void/one/two signatures, no fabricated kernel ABI.
  ret_results=[]
  for k in (0,1,2):
   sig=['','u64','u64,u64'][k];ret=['','value','value,value'][k]
   code='\n'.join([PROFILE,'exports(arity_probe)',f'fn arity_probe(value:u64) -> ({sig}) effects(trap) entry(start)','block start(value:u64)',f'  ret({ret})','end','']).encode()
   rr,desc=compile_one(comp,code);desc['scalar_result_count']=k
   if rr.returncode==0:
    (d/'r.o').write_bytes(rr.stdout);desc.update(obj_meta(d/'r.o'));run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'r.o','-o',d/'arity.so')
    if k<=1:
     # The result checks are in independent processes because a changed ABI
     # must never be assumed safe when a new header is admitted.
     script='import ctypes,sys;l=ctypes.CDLL(sys.argv[1]);f=l.arity_probe;f.argtypes=[ctypes.c_uint64];f.restype='+('None' if k==0 else 'ctypes.c_uint64')+';v=f(123456);assert '+('v is None' if k==0 else 'v==123456')
     child=subprocess.run([sys.executable,'-c',script,str(d/'arity.so')],capture_output=True);desc['actual_ordinary_return_exit']=child.returncode;assert child.returncode==0;actual_calls+=1
   else:assert not rr.stdout
   ret_results.append(desc)
  # A wide byte-buffer load was directly refused in the fixed profile, not inferred.
  wide='\n'.join([PROFILE,'exports(load_probe)','fn load_probe(input:readbuf) -> (u64) effects(read,trap) entry(start)','block start(input:readbuf)','  i:usize = const() {"value":0}','  v:u64 = buffer.load(input,i)','  ret(v)','end','']).encode()
  wp,wide_result=compile_one(comp,wide);assert wp.returncode and not wp.stdout
  # Exact observed envelope: total physical wrapper slots, not logical argument count.
  failures6=[x for x in outcomes if x['physical']<=6 and x.get('actual_execution',{}).get('exit')!=0]
  unexpected_over=[x for x in outcomes if x['physical']>6 and (x['provider']['exit']==0 or x['consumer']['exit']==0)]
  report={'schema':'hia-disjoint-ordinary-abi-envelope-v1','status':'PASS_ENVELOPE_OBSERVED' if not failures else 'HOLD_EXECUTION_FAILURE','compiler_sha256':COMP,'profile':PROFILE,'cases':len(cases),'actual_admitted_cases':len(admitted),'actual_calls':actual_calls,'actual_external_C_abi_calls':actual_C_calls,'admitted_cases':admitted,'under_or_equal_6_failures':[[x['scalar'],x['read_views'],x['mutable_views']] for x in failures6],'over_6_accepted_compilations':[[x['scalar'],x['read_views'],x['mutable_views']] for x in unexpected_over],'execution_failures':failures,'missing_provider_exit':missing.returncode,'scalar_return_arity':ret_results,'wide_buffer_load_rejection':wide_result,'outcomes':outcomes,'scope':'Observed fixed compiler on ordinary anonymous caller-owned disjoint byte views and scalar values only, no actual kernel ABI, hardware, syscall, privilege, networking, or deployment. Widths are physical SysV wrapper argument slots. Never inferred general compiler correctness or actual cross-target results.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','cases','actual_admitted_cases','actual_calls','actual_external_C_abi_calls','under_or_equal_6_failures','over_6_accepted_compilations','execution_failures')}))
if __name__=='__main__':
 if len(sys.argv)>1 and sys.argv[1].startswith('child'):
  _,mode,p,s,r,m=sys.argv;print(json.dumps(execute(p,int(s),int(r),int(m),['probe_provider'] if mode=='child-direct' else ['probe_provider','probe_consumer']),sort_keys=True))
 else:main()
