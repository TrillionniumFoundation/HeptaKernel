#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first fixed-field emission for ordinary anonymous numerical word masks only."""
import argparse,ctypes,json,os,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR,MAX
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_word_value_stack_v1 import HOST,make_rows,emit
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
import test_linux_sched_supplied_word_zero_masks_v1_native as word
ROOT=word.ROOT;N=word.N
PRIOR=ROOT/'validation/native-linux-sched-supplied-word-zero-masks-v1-20261224/receipt.json'
STRICT=ROOT/'validation/native-linux-sched-supplied-word-stack-alt-v1-20261224/receipt.json'
OLD=ROOT/'src/linux_sched_supplied_word_zero_masks_stack_alt_v1.hepta'
NEW=ROOT/'src/linux_sched_supplied_word_zero_masks_field_emit_v2.hepta'
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve()
 fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 lock=json.loads(word.LOCK.read_bytes());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
 prior=json.loads(PRIOR.read_bytes());strict=json.loads(STRICT.read_bytes());assert sha(STRICT.read_bytes())=='707ecce4769f526aa92051d445d651dd5b525148a06b3fd7958ee33fe01df2ef'
 sr=next(x for x in strict['results'] if x['group']=='word-zero-masks');assert sr['status']=='PASS'
 original={}
 for n,v in lock['paths'].items():
  d=(root/n).read_bytes();assert (len(d),sha(d),blob(d))==(v['bytes'],v['sha256'],v['blob']);original[n]=d
 old=OLD.read_bytes();new=NEW.read_bytes();assert sha(old)==sr['alt_source_sha256'] and old.split(b'block finish(',1)[0]==new.split(b'block finish(',1)[0]
 static={}
 for label,src in [('old',old),('new',new)]:
  objs=[compile_hia(co,src,b,label+'-'+k,{}) for k in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes()
  if label=='old':assert sha(objs[0].read_bytes())==sr['alt_object_sha256']
  names,count=names_count([src]);records=[]
  for k,o in enumerate(objs):
   so=b/f'{label}-{k}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so])
   st=analyze(so,count,names);assert st['entries']['native_'+N]['old_16KiB_engineering_bound_pass'];records.append(dict(object_sha256=sha(o.read_bytes()),library_sha256=sha(so.read_bytes()),static=st))
  static[label]=records
 # Strict gate already passed on all these exact images, not an execution-first test.
 oldf=word.native(ctypes.CDLL(str(b/'old-0.so')));newfs=[word.native(ctypes.CDLL(str(b/f'new-{k}.so'))) for k in (0,1)]
 profiles={};groups={};count=0
 for w in (32,64):
  rr=word.cases(w)
  for be in (False,True):
   mode=int(w==64)+2*int(be);key=f'{"BE" if be else "LE"}-{w}';vals=[word.model(x,mode) for x in rr];count+=len(rr)
   transcript=struct.pack('<'+'Q'*(5*len(rr)),*(z for v in vals for z in v));assert sha(transcript)==prior['groups'][key]['transcript_sha256']
   for i,(x,v) in enumerate(zip(rr,vals)):assert all(word.call(f,x,mode,i%8)==(0,v) for f in [oldf,*newfs])
   groups[key]=dict(rows=len(rr),transcript_sha256=sha(transcript))
   cp=b/f'original-{key}.c';cp.write_text(word.ccode(original[word.H],original[word.W],rr));target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin','-DCONFIG_64BIT']
   if be:target.append('-D__BIG_ENDIAN')
   for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
    elf=b/f'original-{key}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
    raw=run([q,elf] if w==32 else [elf]);assert raw==transcript;profiles[f'{key}-{label}']=dict(rows=len(rr),elf_sha256=sha(elf.read_bytes()),output_sha256=sha(raw))
 assert count==prior['comparison_rows']==sr['comparison_rows']==89004
 bad=shape=0
 for f in newfs:
  for x in (1<<32,MAX):
   for m in (0,2):assert word.call(f,x,m)==(ERR,None);bad+=1
  for m in (4,5,MAX):assert word.call(f,0,m)==(ERR,None);bad+=1
  for l in (0,1,39,41,MAX):assert f(0,0,None,l)==ERR;shape+=1;assert word.call(f,0,0,length=l)==(ERR,None);shape+=1
 mutants=[]
 for tag,oldpart,newpart,x,m in [('wrong-field-order',b'call(out_fo,start0,out_fr)',b'call(out_fo,start0,out_fd)',0,2),('wrong-fixed-byte-shift',b'eight_b:u64 = const() {"value":8}',b'eight_b:u64 = const() {"value":7}',0,2)]:
  ms=new.replace(oldpart,newpart);assert ms!=new;mo=compile_hia(co,ms,b,tag,{});so=b/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,mo]);ns,cc=names_count([ms]);st=analyze(so,cc,ns);assert st['entries']['native_'+N]['old_16KiB_engineering_bound_pass']
  f=word.native(ctypes.CDLL(str(so)));assert word.call(f,x,m)!=(0,word.model(x,m));mutants.append(dict(name=tag,strict=st['entries']['native_'+N],object_sha256=sha(mo.read_bytes())))
 guardrows=make_rows(0);header=emit(b,guardrows);assert sha(header.read_bytes())==sr['model_guard_rows_sha256']
 guards=[]
 for k in (0,1):
  so=b/f'new-{k}.so';exe=b/f'guard-{k}';run(['gcc','-O2','-pthread','-Wall','-Wextra','-I'+str(b),'-DGROUP=0',HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
  proc=subprocess.run([str(exe)],capture_output=True,timeout=30);assert proc.returncode==0;g=json.loads(proc.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(guardrows),'stack_guard_faults':2};guards.append(dict(order=k,actual_guard=g,consumer_sha256=sha(exe.read_bytes())))
 out=dict(status='PASS',scope='ordinary anonymous supplied unsigned numerical mask values only, no actual text scanning, addresses, permissions, system or device',historical_rows=count,new_native_calls=2*count,old_strict_native_calls=count,original_C_profiles=profiles,groups=groups,invalid_mode_or_width_no_write=bad,invalid_shape_no_write=shape,compiled_mutants=mutants,strict_first=True,static=static,guards=guards,guard_rows_sha256=sha(header.read_bytes()),prior_value_receipt_sha256=sha(PRIOR.read_bytes()),prior_strict_receipt_sha256=sha(STRICT.read_bytes()),new_source_sha256=sha(new),old_source_sha256=sha(old),original_unqualified_old_not_executed=True,live_kernel_calls=0,deployment=False)
 (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'rows':count,'guards':guards,'static':[x['static']['entries'] for x in static['new']]}))
if __name__=='__main__':main()
