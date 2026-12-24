#!/usr/bin/env python3
"""Selected exact standalone mathematical components 1,2,4; short immutable value smoke."""
import argparse,ctypes as C,hashlib,json,math,random,struct,subprocess,sys
from pathlib import Path
from inventory import inventory,HERE,PROVENANCE
sys.path.insert(0,str(PROVENANCE));import build
from build import elf,ident,sha,require,COMPILER,disk
from link_string_component import run,stage,guarded
build.TYPES.update({'bool':5})
MASK=(1<<64)-1
MASK128=(1<<128)-1
def limbs(x):return ((x&MASK128)>>64,x&MASK)
def limits(k):
 w=8<<(k&3)
 return (-(1<<(w-1)),(1<<(w-1))-1) if k>=4 else (0,(1<<w)-1)
def math_rows(i):
 if i==1:
  def prime(x):return x>=2 and all(x%p for p in range(2,math.isqrt(x)+1))
  for x in list(range(2,258))+[997,1024,65521,65535]:
   n=x+1
   while not prime(n):n+=1
   for w in ['','32']:
    yield 'native_linux_slow_is_prime_number'+w+'_v1',(x,),int(prime(x))
    yield 'native_linux_slow_next_prime_number'+w+'_v1',(x,),n
  for x in [0,1,2,15,16,17,255,256,257,65535,65536,0xffffffff]:
   for n in ['int_sqrt32_v1','int_sqrt64_v1','int_sqrt64_typed_v1','int_sqrt_u32_typed_v1']:
    yield 'native_linux_'+n,(x,),math.isqrt(x)
 if i==2:
  for k in range(8):
   lo,hi=limits(k)
   yield 'native_linux_type_max_bits_v1',(k,),hi
   yield 'native_linux_type_min_bits_v1',(k,),lo&MASK
   for src in range(8):
    sl,sh=limits(src)
    for x in sorted({sl,sh,0,1}):
     ov=int(not lo<=x<=hi)
     yield 'native_linux_type_overflows_value_v1',(x&MASK,src,k),ov
     yield 'native_linux_overflows_type_projection_v1',(1,src,k,x&MASK),ov
     yield 'native_linux_castable_type_projection_v1',(1,src,k,x&MASK),1-ov
   for x in [0,1,127,128,255,256,(1<<64)-1,1<<64,1<<100]:
    fit=int(lo<=x<=hi)
    for sign in ['u','i']:
     yield 'native_linux_'+sign+'128_overflows_type_v1',(1,k,*limbs(x)),1-fit
     yield 'native_linux_'+sign+'128_castable_type_v1',(1,k,*limbs(x)),fit
   for x in [-1,-128,-129,-(1<<63),-(1<<100)]:
    fit=int(lo<=x<=hi)
    yield 'native_linux_i128_overflows_type_v1',(1,k,*limbs(x)),1-fit
    yield 'native_linux_i128_castable_type_v1',(1,k,*limbs(x)),fit
 if i==4:
  vals=[0,1,(1<<64)-1,1<<64,1<<127,(1<<128)-1,123456789,1<<96]
  for x in vals:
   for y in vals:
    for sign in ['u','i']:
     a,b=(x,y) if sign=='u' else tuple(v-(1<<128) if v>>127 else v for v in (x,y))
     q=(*limbs(x),*limbs(y))
     yield 'native_linux_'+sign+'128_less_value_v1',q,int(a<b)
     for mode,z in [(0,min(a,b)),(1,max(a,b)),(2,b if a==0 else a if b==0 else min(a,b))]:
      hi,lo=limbs(z)
      yield 'native_linux_'+sign+'128_minmax_low_v1',(mode,*q),lo
      yield 'native_linux_'+sign+'128_minmax_high_v1',(mode,*q),hi
  for x in vals:
   for y in vals:
    for z in vals[:3]:
     q=(*limbs(x),*limbs(y),*limbs(z));lo,hi=sorted((y,z));clamp=min(max(x,lo),hi)
     for name,result in [('min3',min(x,y,z)),('max3',max(x,y,z))]:
      rh,rl=limbs(result);yield 'native_linux_u128_'+name+'_low_v1',q,rl;yield 'native_linux_u128_'+name+'_high_v1',q,rh
     q=(*limbs(x),*limbs(lo),*limbs(hi));rh,rl=limbs(clamp)
     yield 'native_linux_u128_clamp_low_v1',q,rl;yield 'native_linux_u128_clamp_high_v1',q,rh
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--compiler',required=True,type=Path);p.add_argument('--source-dir',required=True,type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--component',required=True,type=int,choices=[1,2,4]);a=p.parse_args()
 o=a.output.resolve();disk(o.parent,True);require(not o.exists(),'existing output');cc=a.compiler.resolve();require(sha(cc.read_bytes())==COMPILER,'wrong compiler');r,rows,edges=inventory();c=r['components'][a.component];seq=c['sources'];pins=dict(zip(seq,c['objects']));s=set(seq);ee=[e for e in edges if e[0] in s];require(all(e[2] in s for e in ee),'open component')
 o.mkdir();sides=[];all_info=[];streams=[];total=0
 for tag,order in [('forward',seq),('reverse',seq[::-1])]:
  d=o/tag;d.mkdir();objects={};export={}
  for b in order:
   raw=(a.source_dir/(b+'.hepta')).read_bytes();row=rows[b];require(ident(raw)=={'bytes':row['bytes'],'sha256':row['sha256'],'git_blob':b},'wrong source identity')
   obj=run([cc],input=raw,cwd=d,env={'PATH':'','LC_ALL':'C'});require(sha(obj)==pins[b],'wrong object');info=elf(obj,row);pth=d/(b+'.o');pth.write_bytes(obj);objects[b]=pth;export.update(row['exports'])
   if tag=='forward':all_info.append({'source_blob':b,**info})
   stage(o)
  libpath=d/'component.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*objects.values(),'-o',libpath])
  require(not run(['nm','-u',libpath]).strip(),'undefined final graph');dyn={l.split()[-1] for l in run(['nm','-D','--defined-only',libpath]).decode().splitlines()};require(dyn==set(export),'wrong dynamic export set')
  require(b'NEEDED' not in run(['readelf','-dW',libpath]) and b'There are no relocations' in run(['readelf','-Wr',libpath]),'unexpected dynamic relocs or dependence')
  controls=[]
  for provider in sorted({b for a,n,b in ee if a!=b}):
   users=[n for a,n,b in ee if b==provider and a!=b]
   out=d/('missing-'+provider+'.so');z=subprocess.run(['ld','-shared','--no-undefined',*map(str,(p for b,p in objects.items() if b!=provider)),'-o',str(out)],capture_output=True)
   require(z.returncode!=0 and not out.exists() and any(n.encode() in z.stderr for n in users),'missing provider not refused');controls.append({'provider':provider,'returncode':z.returncode,'stderr_sha256':sha(z.stderr)})
  z=subprocess.run(['ld','-shared','--no-undefined',*map(str,objects.values()),str(next(iter(objects.values()))),'-o',str(d/'duplicate.so')],capture_output=True);require(z.returncode!=0 and not (d/'duplicate.so').exists(),'duplicate accepted')
  lib=C.CDLL(str(libpath));bindings={};ct={'u64':C.c_uint64,'u32':C.c_uint32,'bool':C.c_bool}
  for n,(args,res,eff) in export.items():
   if any(t not in ct for t in args):continue
   f=getattr(lib,n);f.argtypes=[ct[t] for t in args];f.restype=ct[res[0]];bindings[n]=f
  st=hashlib.sha256();count=0;names=set()
  for n,args,want in math_rows(a.component):
   actual=int(bindings[n](*args));require(actual==want,'smoke mismatch '+n+' '+str(args)+' '+str(actual)+' '+str(want))
   st.update(n.encode()+b'\0'+struct.pack('<'+'Q'*len(args),*args)+struct.pack('<Q',actual));count+=1;names.add(n)
  if a.component==1:
   f=lib.native_linux_slow_prime_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
   for x in range(2,65):
    for mode in [0,1]:
     raw=struct.pack('<QQ',mode,x);inp,ip,before=guarded(raw);out,op,old=guarded(bytes([0xcc])*8);want=next(w for n,args,w in math_rows(1) if n==['native_linux_slow_is_prime_number_v1','native_linux_slow_next_prime_number_v1'][mode] and args==(x,))
     require(f(ip,16,op,8)==0 and bytes(inp)==before and bytes(out)==old[:16]+struct.pack('<Q',want)+old[24:],'packet mismatch')
     count+=1;st.update(raw+struct.pack('<Q',want))
   names.add('native_linux_slow_prime_values_v1')
  streams.append(st.hexdigest());total+=count
  require(names==set(export),'not all exports smoke-tested')
  sides.append({'order':tag,'elf':ident(libpath.read_bytes()),'dynamic_exports':sorted(dyn),'undefined_count':0,'needed_count':0,'dynamic_reloc_count':0,'missing_provider_controls':controls,'duplicate_provider_exit':z.returncode,'actual_smoke_calls':count,'smoke_names':sorted(names),'smoke_transcript_sha256':st.hexdigest()});stage(o)
 require(len(set(streams))==1,'different cold order transcriptions')
 report={'status':'PASS_NEW_EXACT_STANDALONE_MATH_COMPONENT','component_inventory':ident((HERE/'inventory.json').read_bytes()),'component':c,'objects':all_info,'sides':sides,'actual_smoke_calls':total,'all_exports_smoked':True,'independent_model_only':True,'scope':'only ordinary supplied arithmetic, no actual kernel/system state or actual toolchain use','whole_linux_acceptance':'HOLD','production_changed':False,'whole_381_graph_linked':False,'actual_kernel_caller_qualified':False,'stack_requalified':False,'stage_total_bytes':sum(p.stat().st_size for p in o.rglob('*') if p.is_file())}
 (o/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('objects','sides','component')},sort_keys=True))
if __name__=='__main__':main()
