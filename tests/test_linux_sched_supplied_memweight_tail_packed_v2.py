#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first anonymous supplied-byte bit population, pure packed tail reduction."""
import argparse,ctypes as C,hashlib,json,os,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_supplied_memweight_v1_native import ROOT,N,LOCK,PROVIDER,IMPORTS,rows,byte,ccode,native,call
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
OLD=ROOT/'src'/(N+'.hepta')
NEW=Path(__file__).resolve().parents[1]/'src/linux_sched_supplied_memweight_tail_packed_v2.hepta'
HOST=Path(__file__).resolve().parent/'fixtures/linux_sched_supplied_memweight_tail_packed_v2/guard.c'
PRIOR=ROOT/'validation/native-linux-sched-supplied-memweight-v1-20261224/receipt.json'
NEW_IMP={'native_linux_hweight64_value_v1':2}
def strict(b,src,pb,objs,tag):
 so=b/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so]);ns,c=names_count([src,pb]);st=analyze(so,c,ns);assert all(x['old_16KiB_engineering_bound_pass'] for x in st['entries'].values());return so,st
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();root=a.source_bundle.resolve();fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 lock=json.loads(LOCK.read_bytes());assert sha(co.read_bytes())==PIN==lock['compiler_sha256'] and sha(q.read_bytes())==lock['qemu_i386_sha256']
 for path,v in lock['paths'].items():
  x=(root/path).read_bytes();assert (len(x),sha(x),blob(x))==(v['bytes'],v['sha256'],v['blob'])
 prior=json.loads(PRIOR.read_bytes());old=OLD.read_bytes();new=NEW.read_bytes();pb=(root/PROVIDER).read_bytes();assert sha(old)==prior['source_sha256'] and sha(pb)==prior['provider_source_sha256']
 assert old.split(b'block tail(',1)[0].replace(b'import native_linux_hweight8_value_v1(u64) -> (u64) effects(trap)\n',b'')==new.split(b'block tail(',1)[0]
 ps=[compile_hia(co,pb,b,'provider-'+k,{}) for k in ('a','b')];assert ps[0].read_bytes()==ps[1].read_bytes() and sha(ps[0].read_bytes())==lock['provider_object_sha256']==prior['provider_object_sha256']
 static={};objects={}
 for label,src,imp in [('old',old,IMPORTS),('new',new,NEW_IMP)]:
  oo=[compile_hia(co,src,b,label+'-'+k,imp) for k in ('a','b')];assert oo[0].read_bytes()==oo[1].read_bytes()
  if label=='old':assert sha(oo[0].read_bytes())==prior['object_sha256']
  objects[label]=oo;rec=[]
  for i,o in enumerate(oo):
   so,st=strict(b,src,pb,[o,ps[i]] if i==0 else [ps[i],o],f'{label}-{i}');rec.append(dict(order=i,static=st,object_sha256=sha(o.read_bytes()),library_sha256=sha(so.read_bytes())))
  static[label]=rec
 # All existing full pure numerical two-object graphs were strictly allowed first.
 oldf=native(C.CDLL(str(b/'old-0.so')));newfs=[native(C.CDLL(str(b/f'new-{i}.so'))) for i in (0,1)]
 rs=rows();cp=b/'original.c';cp.write_text(ccode(root,rs));profiles={};want=[];h=hashlib.sha256();tails=0;classes={32:[0,0,0],64:[0,0,0]}
 for n,o,m,s in rs:
  d=bytes(byte(n,i,m,s) for i in range(n));v=sum(x.bit_count() for x in d);want.append(v);assert all(call(f,d,o)==v for f in [oldf,*newfs]);h.update(struct.pack('<I',v))
  tail=d[n//8*8:];assert len(tail)<8
  if tail:
   packed=0
   for x in tail:packed=(packed<<8)|x
   assert packed<1<<56 and packed.bit_count()==sum(x.bit_count() for x in tail);tails+=1
  for bits,counts in classes.items():
   w=bits//8;prefix=min(n,(-o)%w);middle=(n-prefix)//w*w;tail_n=n-prefix-middle
   for j,k in enumerate((prefix,middle,tail_n)):counts[j]+=bool(k)
 assert len(rs)==prior['comparison_rows']==6881 and h.hexdigest()==prior['transcript_sha256'] and {str(k):v for k,v in classes.items()}==prior['alignment_nonempty_prefix_middle_tail']
 expected=struct.pack('<'+'I'*len(want),*want)
 for w in (32,64):
  target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
  for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
   elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
   raw=run([q,elf] if w==32 else [elf]);assert raw==expected;profiles[f'{w}-{label}']=dict(output_sha256=sha(raw),elf_sha256=sha(elf.read_bytes()),cases=len(rs))
 invalid=empty=0
 for f in newfs:
  for n in (4097,65536,MAX):assert f(None,n)==MAX;invalid+=1
  assert f(None,0)==0;empty+=1
 neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(objects['new'][0])],capture_output=True);assert neg.returncode and b'native_linux_hweight64_value_v1' in neg.stderr
 mutations=[]
 for tag,x,y,d,v in [('skip-tail',b'total_t:u64 = int.add.wrap(ca,count_t)',b'total_t:u64 = int.add.wrap(ca,ca)',b'\xff',8),('omit-high-byte',b'a7:u64 = int.add.wrap(a6,w7)',b'a7:u64 = int.add.wrap(a6,a6)',b'\0'*7+b'\xff',8),('wrong-packed-tail-shift',b'eight_b:u64 = const() {"value":8}',b'eight_b:u64 = const() {"value":7}',b'\xff\xff',16)]:
  ss=new.replace(x,y);assert ss!=new;o=compile_hia(co,ss,b,tag,NEW_IMP);so,st=strict(b,ss,pb,[o,ps[0]],tag);assert call(native(C.CDLL(str(so))),d,0)!=v;mutations.append(dict(name=tag,object_sha256=sha(o.read_bytes()),static=st['entries']['native_'+N]))
 guards=[]
 for label in ('old','new'):
  for i in (0,1):
   so=b/f'{label}-{i}.so';exe=b/f'guard-{label}-{i}';run(['gcc','-O2','-pthread',HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
   g=json.loads(run([exe]));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'read_only_input_bytes':4096,'actual_calls':29,'stack_guard_faults':2,'input_guard_faults':2,'read_only_input_write_faults':1};guards.append(dict(label=label,order=i,actual_guard=g,consumer_sha256=sha(exe.read_bytes())))
 rec=dict(status='PASS',scope='anonymous bounded caller-supplied copied byte value population only, no actual kernel memory/address/state',historical_rows=len(rs),nonempty_tail_rows=tails,actual_native_new_calls=2*len(rs),actual_native_old_calls=len(rs),actual_original_C_rows=6*len(rs),original_C_profiles=profiles,alignment_nonempty_prefix_middle_tail=classes,full_transcript_sha256=h.hexdigest(),prior_receipt_sha256=sha(PRIOR.read_bytes()),original_lock_sha256=sha(LOCK.read_bytes()),old_source_sha256=sha(old),new_source_sha256=sha(new),provider_source_sha256=sha(pb),provider_object_sha256=sha(ps[0].read_bytes()),provider_relocations=2,tail_uses_one_hweight64_if_nonempty=True,strict_first=True,static=static,invalid_no_access_calls=invalid,null_zero_calls=empty,compiled_mutants=mutations,missing_provider_refused=True,guards=guards,guard_source_sha256=sha(HOST.read_bytes()),live_kernel_calls=0,deployment=False)
 (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'rows':len(rs),'tails':tails,'entries':[r['static']['entries']['native_'+N] for r in static['new']],'guards':guards}))
if __name__=='__main__':main()
