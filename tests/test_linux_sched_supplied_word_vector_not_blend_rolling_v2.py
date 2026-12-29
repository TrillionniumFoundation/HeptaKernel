#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first isolated anonymous numeric word complement/blend rolling-byte alternative."""
import argparse,json,os,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_word_vector_not_blend_v1_native import ROOT,N,LOCK,width,extent,model,data,cases,native,call,ccode
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
from test_linux_sched_supplied_word_vector_not_blend_stack_v1 import guard_rows,run_guard,HOST
PRIOR=ROOT/'validation/native-linux-sched-supplied-word-vector-not-blend-v1-20261224/receipt.json'
STRICT=ROOT/'validation/native-linux-sched-supplied-word-vector-not-blend-stack-alt-v1-20261224/receipt.json'
OLD=ROOT/'src/linux_sched_supplied_word_vector_not_blend_stack_alt_v1.hepta'
NEW=ROOT/'src/linux_sched_supplied_word_vector_not_blend_rolling_v2.hepta'
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve()
 fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
 oldr=json.loads(PRIOR.read_bytes());sr=json.loads(STRICT.read_bytes());assert sha(STRICT.read_bytes())=='2f0de0ad8fa549e879ef0a6b6900be8b544f54d62d9316365aef92743b152f5b' and sr['status']=='PASS'
 d={}
 for n,v in lock['paths'].items():
  x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(v['bytes'],v['sha256'],v['blob']);d[n]=x
 old=OLD.read_bytes();new=NEW.read_bytes();assert sha(old)==sr['alt_source_sha256']
 # Exact same shape/preflight, first read, NOT branch and final store loop.
 assert old[:old.index(b'block mix(')]==new[:new.index(b'block mix(')]
 assert old[old.index(b'block store('):old.index(b'fn read_word(')]==new[new.index(b'block store('):new.index(b'fn read_word(')]
 static={};libs={}
 for label,src in [('old',old),('new',new)]:
  objs=[compile_hia(co,src,b,label+'-'+k,{}) for k in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes()
  if label=='old':assert sha(objs[0].read_bytes())==sr['alt_object_sha256']
  names,count=names_count([src]);records=[]
  for k,o in enumerate(objs):
   so=b/f'{label}-{k}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so])
   st=analyze(so,count,names);assert st['entries']['native_'+N]['old_16KiB_engineering_bound_pass'];records.append(dict(object_sha256=sha(o.read_bytes()),library_sha256=sha(so.read_bytes()),static=st))
  static[label]=records
 # Only after every exact old/new image passes the unchanged strict gate.
 import ctypes
 oldf=native(ctypes.CDLL(str(b/'old-0.so')));newfs=[native(ctypes.CDLL(str(b/f'new-{k}.so'))) for k in (0,1)]
 rr=cases();expected={32:bytearray(),64:bytearray()};counts={32:0,64:0}
 for j,(n,m,p0,s) in enumerate(rr):
  x=data(n,m,p0,s);want=model(x,n,m);w=width(m);expected[w]+=want;counts[w]+=1
  assert all(call(f,x,n,m,j%8)==(0,want) for f in [oldf,*newfs])
  if m&2:
   size=extent(n,m);aa=int.from_bytes(x[:size],'little');bb=int.from_bytes(x[size:2*size],'little');mm=int.from_bytes(x[2*size:],'little')
   assert (aa^((aa^bb)&mm)).to_bytes(size,'little')==want
 assert len(rr)==oldr['comparison_rows']==sr['comparison_rows']
 profiles={}
 for w in (32,64):
  assert sha(expected[w])==oldr['profiles'][str(w)+'-O0']['output_sha256']
  cp=b/f'original-{w}.c';cp.write_text(ccode(d,rr,w));target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
  for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
   elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
   raw=run([q,elf] if w==32 else [elf]);assert raw==expected[w];profiles[f'{w}-{label}']=dict(rows=counts[w],elf_sha256=sha(elf.read_bytes()),output_sha256=sha(raw))
 invalid=empty=0
 for f in newfs:
  for m in range(4):
   assert f(None,0,0,m,None,0)==0;empty+=1
   for n in (32769,MAX):assert call(f,b'',n,m,outsize=0)==(ERR,None);invalid+=1
   for n in (1,width(m),32768):
    x=data(n,m,5,7);il0=len(x);ol0=extent(n,m)
    for il,ol in ((0,ol0),(il0-1,ol0),(il0+1,ol0),(MAX,ol0),(il0,0),(il0,ol0-1),(il0,ol0+1),(il0,MAX)):
     assert f(None,il,n,m,None,ol)==ERR;invalid+=1;assert call(f,x,n,m,il=il,ol=ol)==(ERR,None);invalid+=1
  for m in (4,5,MAX):assert call(f,b'',0,m,outsize=0)==(ERR,None);invalid+=1
 mutants=[]
 for tag,oldpart,newpart,n,m,p0 in [('wrong-xor-blend',b'filtered:u64 = bit.and(delta,maskv)',b'filtered:u64 = bit.or(delta,maskv)',33,2,2),('wrong-read-increment',b'eight_read:u64 = const() {"value":8}',b'eight_read:u64 = const() {"value":7}',33,0,5),('wrong-write-increment',b'eight_write:u64 = const() {"value":8}',b'eight_write:u64 = const() {"value":7}',33,0,5)]:
  ms=new.replace(oldpart,newpart);assert ms!=new;mo=compile_hia(co,ms,b,tag,{});so=b/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,mo]);ns,cc=names_count([ms]);st=analyze(so,cc,ns);assert st['entries']['native_'+N]['old_16KiB_engineering_bound_pass']
  f=native(ctypes.CDLL(str(so)));x=data(n,m,p0,7);assert call(f,x,n,m)!=(0,model(x,n,m));mutants.append(dict(name=tag,strict=st['entries']['native_'+N],object_sha256=sha(mo.read_bytes())))
 rows,header=guard_rows(b);assert sha(header.read_bytes())==sr['guard_rows_sha256'];guards=[]
 for k in (0,1):
  g,eh=run_guard(b,b/f'new-{k}.so',rows,'new-'+str(k));assert g['status']=='PASS';guards.append(dict(order=k,actual_guard=g,consumer_sha256=eh))
 out=dict(status='PASS',scope='ordinary anonymous supplied numerical value arrays only, mathematical blend mask; no actual bitmap/system/permissions/resources',historical_rows=len(rr),new_native_calls=2*len(rr),old_strict_native_calls=len(rr),original_C_profiles=profiles,invalid_no_write_calls=invalid,empty_null_calls=empty,compiled_mutants=mutants,strict_first=True,static=static,guard_rows_sha256=sha(header.read_bytes()),guards=guards,original_prior_receipt_sha256=sha(PRIOR.read_bytes()),prior_strict_receipt_sha256=sha(STRICT.read_bytes()),new_source_sha256=sha(new),old_source_sha256=sha(old),original_unqualified_old_not_executed=True,live_kernel_calls=0,deployment=False)
 (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'counts':counts,'guards':guards,'static':[x['static']['entries'] for x in static['new']]}))
if __name__=='__main__':main()
