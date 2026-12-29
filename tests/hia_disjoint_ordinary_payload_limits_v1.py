#!/usr/bin/env python3
"""Qualified disjoint compiler exact ordinary synthetic source-size frontiers; no kernel execution."""
import argparse,hashlib,json,re,struct,subprocess,sys,tempfile
from pathlib import Path
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
PROFILE='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,timeout=60,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-2500:]))
 return p.stdout
def function_case(n):
 lines=[PROFILE,'exports(probe)','fn probe() -> (u64) effects(trap) entry(start)','block start()','  first:u64 = const() {"value":0}'];last='first'
 for i in range(1,n):
  lines += [f'  v{i}:u64 = call() {{"function":"f{i}"}}',f'  sum{i}:u64 = int.add.wrap({last},v{i})'];last=f'sum{i}'
 lines += [f'  ret({last})','end']
 for i in range(1,n):
  lines += [f'fn f{i}() -> (u64) effects(trap) entry(start)','block start()',f'  v:u64 = const() {{"value":{i}}}','  ret(v)','end']
 return ('\n'.join(lines)+'\n').encode(),n*(n-1)//2
def block_case(n):
 assert n>=2
 lines=[PROFILE,'exports(probe)','fn probe() -> (u64) effects(trap) entry(start)','block start()','  zero:u64 = const() {"value":0}','  one:u64 = const() {"value":1}','  jump b1(zero,one)']
 for i in range(1,n):
  lines += [f'block b{i}(v{i}:u64,o{i}:u64)',f'  x{i}:u64 = int.add.wrap(v{i},o{i})']
  lines += [f'  ret(x{i})' if i==n-1 else f'  jump b{i+1}(x{i},o{i})']
 lines+=['end']
 return ('\n'.join(lines)+'\n').encode(),n-1
def instruction_case(n):
 assert n>=2
 lines=[PROFILE,'exports(probe)','fn probe() -> (u64) effects(trap) entry(start)','block start()','  zero:u64 = const() {"value":0}','  one:u64 = const() {"value":1}'];last='zero'
 for i in range(n-2):
  lines.append(f'  v{i}:u64 = int.add.wrap({last},one)');last=f'v{i}'
 lines+=[f'  ret({last})','end']
 return ('\n'.join(lines)+'\n').encode(),n-2
def actual_counts(source):
 a=source.decode().splitlines()
 return {'functions':sum(l.startswith('fn ') for l in a),'blocks':sum(l.startswith('block ') for l in a),'nonterminator_instructions':sum(bool(re.match(r'^  (?:\w+:\w+|_) = ',l)) for l in a),'terminators':sum(l.startswith(('  ret(','  jump ','  branch ')) for l in a)}
def compile_case(comp,source):
 def one():
  try:
   r=subprocess.run([str(comp)],input=source,capture_output=True,env={'PATH':''},timeout=60)
   return r.returncode,r.stdout,r.stderr
  except subprocess.TimeoutExpired as e:return 'TIMEOUT',e.stdout or b'',e.stderr or b''
 a=one();b=one()
 return a,b
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 cases=[('function',i) for i in [1,32,64,127,128,129,130]]+[('block',i) for i in [2,256,1024,1535,1536,1537,1540]]+[('instruction',i) for i in [2,1024,4096,8190,8191,8192,8193,8200]]
 factories={'function':function_case,'block':block_case,'instruction':instruction_case};outcomes=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for axis,n in cases:
   source,value=factories[axis](n);counts=actual_counts(source);r,q=compile_case(comp,source)
   result={'axis':axis,'target_count':n,'literal_counts':counts,'source_bytes':len(source),'source_sha256':sha(source),'compiler_exit':r[0],'object_bytes':len(r[1]),'object_sha256':sha(r[1]),'stderr_sha256':sha(r[2]),'cold_results_equal':r==q,'expected_value':value}
   if r==q and r[0]==0:
    assert r[1].startswith(b'\x7fELF')
    o=d/'probe.o';o.write_bytes(r[1]);so=d/'probe.so'
    h=run('readelf','-Wh',o).decode();assert 'ELF64' in h and 'Advanced Micro Devices X86-64' in h
    assert not run('nm','-u',o).strip() and '.hia.abi' in run('readelf','-SW',o).decode()
    run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
    assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
    # Native host ordinary stack, explicitly not a 16 KiB kernel-bound stack.
    csrc=f'#include <stdint.h>\nextern uint64_t probe(void);\nint main(void){{return probe()==UINT64_C({value})?0:2;}}\n'.encode()
    (d/'consumer.c').write_bytes(csrc);exe=d/'consumer'
    run('cc','-std=c11','-O2','-ffile-prefix-map='+str(d)+'=.','consumer.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:probe.so','-o',exe,cwd=d)
    child=subprocess.run([str(exe)],capture_output=True,timeout=30)
    result['actual_external_C_value_exit']=child.returncode;result['consumer_sha256']=sha(csrc);result['consumer_elf_sha256']=sha(exe.read_bytes());result['linked_elf_sha256']=sha(so.read_bytes())
    for v in [o,so,exe]:v.unlink()
   elif r==q and isinstance(r[0],int) and r[0]!=0 and not r[1]:result['observed_refusal']=True
   else:result['unclassified']=True
   outcomes.append(result)
 summaries={}
 for axis in factories:
  group=[x for x in outcomes if x['axis']==axis];summaries[axis]={'accepted_counts':[x['target_count'] for x in group if x.get('actual_external_C_value_exit')==0],'rejected_counts':[x['target_count'] for x in group if x.get('observed_refusal')],'unclassified':[x['target_count'] for x in group if x.get('unclassified') or (x['compiler_exit']==0 and x.get('actual_external_C_value_exit')!=0)]}
 report={'schema':'hia-disjoint-ordinary-payload-limits-v1','status':'OBSERVED_FIXED_PROFILE_LIMITS','compiler_sha256':COMP,'profile':PROFILE,'cases':len(cases),'known_lock_reported_payload_limits':{'functions':128,'blocks':1536,'instructions':8192},'actual_caller_acceptances':sum(x.get('actual_external_C_value_exit')==0 for x in outcomes),'summaries':summaries,'outcomes':outcomes,'scope':'Synthetic anonymous scalar arithmetic functions, acyclic blocks and pure sequential value instructions only. Exact observed fixed compiler frontiers, not general language/compiler correctness, not actual kernel code or 16 KiB stack qualification. No hardware, system state, or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','cases','actual_caller_acceptances','summaries')}))
if __name__=='__main__':main()
