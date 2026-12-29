#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first four exact anonymous supplied-byte numeric composition graphs."""
import argparse,ctypes as C,hashlib,json,os,re,statistics,struct,subprocess,sys,time
from pathlib import Path
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
QP='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
DEC='0277c9bba4fffc7257069921211fd0513e80c0ef6567e6ac4a52a672f7ca7499'
BASE_HEAD='c57941431caba6ed59d7915001327555a0f606ce'
PROVIDER_HEAD='3c78b658a546dda7de75016cdae07be6dd7a777e'
NEW_SOURCE='a2e6d70a951452c4a7458de577bb88b577e30c195527f933984abff7990c1eed'
NEW_OBJECT='c1955d947a042054b912ffa96cf10ae9a2beec7f4b267cb3bb40915c0e228dbe'
NEW_RECEIPT='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'
MAX=(1<<64)-1
N='linux_sched_supplied_memweight_v1'
NAME='native_'+N
IMPS={'orig':{'native_linux_hweight8_value_v1':1,'native_linux_hweight64_value_v1':1},'packed':{'native_linux_hweight64_value_v1':2}}
LABELS=['orig-canon','orig-nibble','packed-canon','packed-nibble']
HARNESS=r'''
#include <stdint.h>
typedef uint64_t (*fptr)(const void*,size_t);
typedef struct{const void *p;size_t n;uint64_t want;} bench_row;
uint64_t original_value(const void*p,size_t n){return memweight(p,n);}
uint64_t bench(fptr f,const bench_row*rows,size_t count){
 uint64_t sum=0;for(size_t j=0;j<count;j++){const bench_row*r=&rows[j];uint64_t x=f(r->p,r->n);if(x!=r->want)__builtin_trap();sum+=x;}return sum;
}
'''
class Row(C.Structure):_fields_=[('p',C.c_void_p),('n',C.c_size_t),('want',C.c_uint64)]
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def load_remote(a):
 root=a.remote_input.resolve();repo=root/'repo';bundle=root/'bundle'
 manifest=json.loads((root/'manifest.json').read_bytes());assert len(manifest)==31
 assert sha((root/'manifest.json').read_bytes())=='b053e7918350c26fa400d135815635c0b93476b501669f368be423836c4d15f4'
 for r in manifest:
  x=(root/r['folder']/r['path']).read_bytes();assert (sha(x),blob(x),len(x))==(r['sha256'],r['blob'],r['bytes'])
  if r['folder']=='repo':assert r['ref']==BASE_HEAD
 assert sha((repo/'tests/linux_sched_supplied_xxh64_stack_decoder_v1.py').read_bytes())==DEC
 sys.path.insert(0,str(repo/'tests'))
 from test_linux_sched_nice_values_v1_native import run
 from test_linux_sched_supplied_memweight_v1_native import rows,byte,ccode,native,call
 from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
 from test_linux_sched_supplied_crc64_stack_v1 import names_count
 from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
 return repo,bundle,run,rows,byte,ccode,native,call,compile_hia,names_count,analyze
def main():
 p=argparse.ArgumentParser()
 for n in ('remote-input','provider-root','compiler','qemu-i386','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--worker',choices=['C',*LABELS]);a=p.parse_args();b=a.build.resolve()
 repo,bundle,run,rows,byte,ccode,native,call,compile_hia,names_count,analyze=load_remote(a)
 if a.worker:
  report=json.loads((b/'semantic.json').read_bytes());assert report['status']=='PASS' and report['strict_first']
  keep=[];rr=[];total=0;trans=hashlib.sha256()
  for n,o,m,s in rows():
   d=bytes(byte(n,i,m,s) for i in range(n));v=sum(x.bit_count() for x in d);x=C.create_string_buffer(b'\x91'*(8+o)+d+b'\xf5'*16);keep.append((x,sha(bytes(x))));rr.append(Row(C.addressof(x)+8+o,n,v));total+=v;trans.update(struct.pack('<I',v))
  assert trans.hexdigest()==report['full_transcript_sha256'];arr=(Row*len(rr))(*rr);lib=C.CDLL(str(b/'bench.so'))
  if a.worker=='C':f=lib.original_value
  else:
   path=b/(a.worker+'-0.so');q=report['graphs'][a.worker][0];assert q['strict_pass'] and sha(path.read_bytes())==q['library_sha256'];f=native(C.CDLL(str(path)))
  bf=lib.bench;bf.argtypes=[C.c_void_p,C.POINTER(Row),C.c_size_t];bf.restype=C.c_uint64;ptr=C.cast(f,C.c_void_p);ts=[]
  for _ in range(3):
   t=time.perf_counter_ns();v=bf(ptr,arr,len(arr));ts.append((time.perf_counter_ns()-t)/len(arr));assert v==total
  assert all(sha(bytes(x))==w for x,w in keep);print(json.dumps(dict(label=a.worker,first_ns_per_call=ts[0],hot_ns_per_call=ts[1:],median_hot_ns_per_call=statistics.median(ts[1:]),checked_calls=3*len(rr),rows=len(rr),transcript_sha256=trans.hexdigest())));return
 fs=os.statvfs(a.resource_root.resolve());assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 co=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==QP
 b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
 old=(repo/'src/linux_sched_supplied_memweight_v1.hepta').read_bytes();packed=(repo/'src/linux_sched_supplied_memweight_tail_packed_v2.hepta').read_bytes();canon=(bundle/'src/linux_hweight_values_v1.hepta').read_bytes()
 newroot=a.provider_root.resolve();new=(newroot/'src/linux_hweight_nibble8_v4.hepta').read_bytes();nr=(newroot/'validation/native-linux-hweight-nibble8-v4-20261225/report.json').read_bytes();assert sha(new)==NEW_SOURCE and sha(nr)==NEW_RECEIPT
 oldrec=json.loads((repo/'validation/native-linux-sched-supplied-memweight-v1-20261224/receipt.json').read_bytes());hist=json.loads((repo/'validation/native-linux-sched-supplied-memweight-tail-packed-v2-20261225/receipt.json').read_bytes())
 assert sha(old)==oldrec['source_sha256'] and sha(packed)==hist['new_source_sha256'];assert sha(canon)==oldrec['provider_source_sha256']
 assert old.split(b'block tail(',1)[0].replace(b'import native_linux_hweight8_value_v1(u64) -> (u64) effects(trap)\n',b'')==packed.split(b'block tail(',1)[0]
 assert json.loads(nr)['new'][1:]==[NEW_SOURCE,NEW_OBJECT] and json.loads(nr)['old'][1:]==[sha(canon),oldrec['provider_object_sha256']]
 callers={'orig':old,'packed':packed};providers={'canon':canon,'nibble':new}
 objects={}
 for name,src in {**callers,**providers}.items():
  pp=[compile_hia(co,src,b,name+'-'+x,IMPS.get(name,{})) for x in ('a','b')];assert pp[0].read_bytes()==pp[1].read_bytes();objects[name]=pp
 assert sha(objects['orig'][0].read_bytes())==oldrec['object_sha256'] and sha(objects['packed'][0].read_bytes())==hist['static']['new'][0]['object_sha256']
 assert sha(objects['canon'][0].read_bytes())==oldrec['provider_object_sha256'] and sha(objects['nibble'][0].read_bytes())==NEW_OBJECT
 def strict(cs,ps,objs,tag):
  so=b/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so])
  ns,count=names_count([cs,ps])
  try:
   st=analyze(so,count,ns);gate=len(st['entries'])==5 and all(x['old_16KiB_engineering_bound_pass'] for x in st['entries'].values())
   return so,dict(strict_pass=gate,static=st,library_sha256=sha(so.read_bytes()))
  except AssertionError as e:return so,dict(strict_pass=False,decoder_refusal=str(e),library_sha256=sha(so.read_bytes()))
 graph={}
 for c,cs in callers.items():
  for p,ps in providers.items():
   tag=c+'-'+p;graph[tag]=[]
   for i in (0,1):
    oo=[objects[c][i],objects[p][i]];so,st=strict(cs,ps,oo if not i else oo[::-1],tag+'-'+str(i));graph[tag].append(st)
 # No actual invocation until all four complete two-object graph gates, in
 # both cold orders and all five exports, have passed. HOLD never executes.
 static=dict(status='PASS' if all(x['strict_pass'] for v in graph.values() for x in v) else 'HOLD',graphs=graph,strict_first=True,actual_invocations=0)
 (b/'static.json').write_text(json.dumps(static,sort_keys=True,indent=2)+'\n')
 if static['status']!='PASS':print(json.dumps(static));return
 fs={tag:[native(C.CDLL(str(b/(tag+'-'+str(i)+'.so')))) for i in (0,1)] for tag in LABELS}
 rr=rows();want=[];stream=hashlib.sha256();ta=0;classes={32:[0,0,0],64:[0,0,0]}
 for n,o,m,s in rr:
  d=bytes(byte(n,i,m,s) for i in range(n));v=sum(x.bit_count() for x in d);want.append(v);stream.update(struct.pack('<I',v))
  assert all(call(f,d,o)==v for vf in fs.values() for f in vf)
  tail=d[n//8*8:]
  if tail:
   p=0
   for x in tail:p=(p<<8)|x
   assert p<1<<56 and p.bit_count()==sum(x.bit_count() for x in tail);ta+=1
  for bits,counts in classes.items():
   w=bits//8;prefix=min(n,(-o)%w);mid=(n-prefix)//w*w
   for k,v in enumerate((prefix,mid,n-prefix-mid)):counts[k]+=bool(v)
 assert len(rr)==6881 and ta==6144 and stream.hexdigest()==hist['full_transcript_sha256']==oldrec['transcript_sha256'];assert {str(k):v for k,v in classes.items()}==oldrec['alignment_nonempty_prefix_middle_tail']
 expected=struct.pack('<'+'I'*len(want),*want);cp=b/'original.c';cp.write_text(ccode(bundle,rr));profiles={}
 for w in (32,64):
  target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
  for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
   elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr);raw=run([q,elf] if w==32 else [elf]);assert raw==expected
   profiles[f'{w}-{label}']=dict(cases=len(rr),elf_sha256=sha(elf.read_bytes()),output_sha256=sha(raw))
 invalid=empty=0
 for v in fs.values():
  for f in v:
   for n in (4097,65536,MAX):assert f(None,n)==MAX;invalid+=1
   assert f(None,0)==0;empty+=1
 missing=[]
 for c in callers:
  neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/(c+'-missing.so')),str(objects[c][0])],capture_output=True);assert neg.returncode and all(k.encode() in neg.stderr for k in IMPS[c]);missing.append(c)
 variants={'orig':[('skip-tail',b'total:u64 = int.add.wrap(ba,count)',b'total:u64 = int.add.wrap(ba,ba)',b'\xff',8),('omit-high-byte',b'a7:u64 = int.add.wrap(a6,w7)',b'a7:u64 = int.add.wrap(a6,a6)',b'\0'*7+b'\xff',8)],'packed':[('skip-tail',b'total_t:u64 = int.add.wrap(ca,count_t)',b'total_t:u64 = int.add.wrap(ca,ca)',b'\xff',8),('omit-high-byte',b'a7:u64 = int.add.wrap(a6,w7)',b'a7:u64 = int.add.wrap(a6,a6)',b'\0'*7+b'\xff',8),('wrong-packed-tail-shift',b'eight_b:u64 = const() {"value":8}',b'eight_b:u64 = const() {"value":7}',b'\xff\xff',16)]}
 mutants=[]
 for c,vs in variants.items():
  for k,x,y,d,v in vs:
   src=callers[c];assert src.count(x)==1;ms=src.replace(x,y);mo=compile_hia(co,ms,b,c+'-mut-'+k,IMPS[c])
   for p,ps in providers.items():
    tag=c+'-'+p+'-mut-'+k;so,st=strict(ms,ps,[mo,objects[p][0]],tag)
    if st['strict_pass']:assert call(native(C.CDLL(str(so))),d,0)!=v
    mutants.append(dict(name=tag,strict=st,executed=st['strict_pass'],detected=st['strict_pass']))
 def wrong_return(src,width):
  marker=f'fn native_linux_hweight{width}_value_v1'.encode();i=src.index(marker);j=src.index(b'\nend',i);fn=src[i:j];m=re.search(rb'(\w+):u64 = [^\n]+\n  ret\(\1\)',fn);assert m
  changed=fn[:m.start()]+m[1]+b':u64 = const() {"value":0}\n  ret('+m[1]+b')'+fn[m.end():]
  return src[:i]+changed+src[j:]
 wrong=[]
 for p,ps in providers.items():
  for width in (8,64):
   ms=wrong_return(ps,width);mo=compile_hia(co,ms,b,p+'-wrong'+str(width),{})
   for c,cs in callers.items():
    tag=c+'-'+p+'-wrong'+str(width);so,st=strict(cs,ms,[objects[c][0],mo],tag)
    expect_wrong=width==64 or c=='orig';detected=None
    if st['strict_pass']:
     d=b'\xff' if width==8 else b'\xff'*8;v=len(d)*8;detected=call(native(C.CDLL(str(so))),d,0)!=v;assert detected==expect_wrong
    wrong.append(dict(name=tag,strict=st,executed=st['strict_pass'],expected_caller_change=expect_wrong,observed_caller_change=detected))
 guards=[];host=repo/'tests/fixtures/linux_sched_supplied_memweight_tail_packed_v2/guard.c'
 for tag in LABELS:
  for i in (0,1):
   so=b/(tag+'-'+str(i)+'.so');exe=b/('guard-'+tag+'-'+str(i));run(['gcc','-O2','-pthread',host,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU '+NAME.encode()+rb'$',run(['nm','-D',exe]),re.M)
   g=json.loads(run([exe]));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'read_only_input_bytes':4096,'actual_calls':29,'stack_guard_faults':2,'input_guard_faults':2,'read_only_input_write_faults':1};guards.append(dict(graph=tag,order=i,guard=g,consumer_sha256=sha(exe.read_bytes())))
 complete=all(x['executed'] for x in mutants+wrong)
 rec=dict(status='PASS' if complete else 'HOLD_MUTANT_STATIC',scope='anonymous synthetic supplied-byte count mathematical values only, no actual memory, addresses, device or kernel',base_head=BASE_HEAD,provider_head=PROVIDER_HEAD,strict_first=True,graphs=graph,original_C_profiles=profiles,original_C_rows=6*len(rr),historical_rows=len(rr),native_calls=8*len(rr),nonempty_tail_rows=ta,alignment_nonempty_prefix_middle_tail=classes,full_transcript_sha256=stream.hexdigest(),invalid_no_access=invalid,null_zero=empty,missing_provider_refusals=missing,source_mutants=mutants,wrong_provider_controls=wrong,guards=guards,guard_source_sha256=sha(host.read_bytes()),source_sha256={k:sha(v) for k,v in {**callers,**providers}.items()},object_sha256={k:sha(v[0].read_bytes()) for k,v in objects.items()},provider_receipt_sha256=sha(nr),live_kernel_calls=0,deployment=False)
 (b/'semantic.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
 if not complete:print(json.dumps({'status':rec['status']}));return
 prefix=cp.read_text().split('struct row {unsigned n,off,mode,seed;};',1)[0];bc=b/'bench.c';bc.write_text(prefix+HARNESS);run(['gcc','-m64','-O2','-fno-builtin','-fno-strict-aliasing','-fPIC','-shared',bc,'-o',b/'bench.so'])
 trials=[];groups={}
 for baseline,candidate in [('orig-canon','orig-nibble'),('packed-canon','packed-nibble'),('C','orig-nibble'),('C','packed-nibble')]:
  pair=baseline+'/'+candidate;tt=[]
  for j,label in enumerate([baseline,candidate,candidate,baseline,candidate,baseline,baseline,candidate]):
   cmd=[sys.executable,__file__,'--remote-input',a.remote_input,'--provider-root',a.provider_root,'--compiler',co,'--qemu-i386',q,'--resource-root',a.resource_root,'--build',b,'--worker',label]
   t=json.loads(run(cmd,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));assert t['transcript_sha256']==rec['full_transcript_sha256'];tt.append(dict(pair=pair,position=j,**t))
  trials+=tt
  groups[pair]={k:[statistics.median([x[k] for x in tt if x['label']==z]) for z in (baseline,candidate)] for k in ('first_ns_per_call','median_hot_ns_per_call')}
 rec.update(timing_groups=groups,timing_trials=trials,matched_timed_calls=sum(t['checked_calls'] for t in trials),timing_harness_sha256=sha(bc.read_bytes()),timing_scope='same checked ordinary caller original anonymous 6881 rows, C LP64 valid numerical domain, both native checks retained; first sweep fresh process after prep not physical cache flush; true i386 correctness separate')
 (b/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':rec['status'],'groups':groups,'calls':rec['matched_timed_calls']}))
if __name__=='__main__':main()
