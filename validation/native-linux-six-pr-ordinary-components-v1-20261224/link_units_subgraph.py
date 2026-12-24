#!/usr/bin/env python3
"""Five ordinary supplied unit-conversion objects, explicit closed subgraph, not component zero."""
import argparse,ctypes as C,hashlib,json,struct,subprocess,sys
from pathlib import Path
from inventory import inventory,HERE,PROVENANCE
sys.path.insert(0,str(PROVENANCE))
from build import elf,ident,sha,require,COMPILER,disk
from link_string_component import run,stage
ROOT=HERE.parents[1];MASK=(1<<64)-1
ROOTS=['1658504a78e13fbc05c9305bee0ed1e629960b45','2b1f6a35d4b1b3e1d426fb13f2dbef45545458b8','512dbb022e10042fa32d7d8f0fb50d92ed273f1b','c17fadadaffabe9d81bbfb06a4f310d443f992ef']
DIV='cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61'
MODELS={'linux_temperature_units_values_v1_compare':'6f7f6bb9274f6272411039e04a75a8770c08fa2c4a1f6c5ef012d453bee2f4a1','linux_temperature_units_ilp32_values_v1_compare':'19c24d2c10ce87194e7b27c7109a0b852e803b12d7c289e36019fa8c823d111f','linux_jiffies_forward_units_values_v1_compare':'b74943ebbe7f9a8d33ba32b9d02462deb8cb5dd2558c7bf49e649867adf7defc'}
def model_rows():
 import importlib
 sys.path.insert(0,str(ROOT/'tests'))
 mod={}
 for n,h in MODELS.items():
  require(sha((ROOT/'tests'/(n+'.py')).read_bytes())==h,'wrong prior independent model');mod[n]=importlib.import_module(n)
 temp=mod[next(iter(MODELS))];il=mod['linux_temperature_units_ilp32_values_v1_compare'];j=mod['linux_jiffies_forward_units_values_v1_compare']
 for op in range(11):
  for t in [-2147483648,-273150,-273,-100,-1,0,1,100,273,273150,2147483647,2147483648]:
   for o in ([-273150,0,273150] if op==6 else [0]):
    row=(op,t&MASK,o&MASK);tv,tvout=temp.model(row);iv,ivout=il.model(row)
    yield 'native_linux_temperature_valid_v1',row,int(tv)
    yield 'native_linux_temperature_value_v1',row,tvout
    for suffix,(isvalid,want) in [('_direct_v2',(tv,tvout)),('_ilp32_v1',(iv,ivout))]:
     n='native_linux_temp_'+il.SLUG[op]+suffix
     yield n,(t&MASK,o&MASK,0),int(isvalid)
     yield n,(t&MASK,o&MASK,1),want
 for i,n in enumerate(j.NAMES):
  for hz in j.HZ:
   for x in [0,1,2,100,1024,0xffffffff,MASK]:yield n,(hz,x,1),j.model(i,hz,x,1)
  yield n,(0,0,1),0
 for a in [-123456789,-17,-1,0,1,17,123456789]:
  for b in [-997,-3,-1,1,3,997]:
   q=abs(a)//abs(b)*(-1 if (a<0)!=(b<0) else 1);r=a-q*b
   yield 'native_linux_div64_s64_scalar_v1',(a,b),q
   yield 'native_linux_div64_s64_remainder_scalar_v1',(a,b),r
   yield 'native_linux_div_s64_scalar_v1',(a,b),q
   yield 'native_linux_div_s64_remainder_scalar_v1',(a,b),r
 for a in [0,1,17,0xffffffff,MASK]:
  for b in [1,3,997,1<<32]:
   yield 'native_linux_div64_u64_scalar_v1',(a,b),a//b
   yield 'native_linux_div64_u64_remainder_scalar_v1',(a,b),a%b
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--compiler',required=True,type=Path);p.add_argument('--source-dir',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
 o=a.output.resolve();disk(o.parent,True);require(not o.exists(),'existing output');cc=a.compiler.resolve();require(sha(cc.read_bytes())==COMPILER,'wrong compiler')
 inv,rows,edges=inventory();giant=inv['components'][0];allowed=set(ROOTS+[DIV]);g=set(ROOTS)
 while True:
  new=g|{b for a,n,b in edges if a in g}
  if new==g:break
  require(new<=allowed,'unexpected dependency; do not read');g=new
 require(g==allowed and g<=set(giant['sources']),'wrong closed subgraph');seq=sorted(g);ee=[e for e in edges if e[0] in g];require(all(e[2] in g for e in ee),'open closure')
 pins=dict(zip(giant['sources'],giant['objects']));o.mkdir();object_records=[];results=[];ct={'u64':C.c_uint64,'i64':C.c_int64,'i32':C.c_int32}
 for tag,order in [('forward',seq),('reverse',seq[::-1])]:
  d=o/tag;d.mkdir();objects={};exports={}
  for b in order:
   row=rows[b];raw=(a.source_dir/(b+'.hepta')).read_bytes();require(ident(raw)=={'bytes':row['bytes'],'sha256':row['sha256'],'git_blob':b},'source mismatch')
   obj=run([cc],cwd=d,input=raw,env={'PATH':'','LC_ALL':'C'});require(sha(obj)==pins[b],'machine mismatch');info=elf(obj,row)
   path=d/(b+'.o');path.write_bytes(obj);objects[b]=path;exports.update(row['exports'])
   if tag=='forward':object_records.append({'source_blob':b,**info})
   stage(o)
  so=d/'units.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*objects.values(),'-o',so])
  require(not run(['nm','-u',so]).strip(),'unresolved');dyn={l.split()[-1] for l in run(['nm','-D','--defined-only',so]).decode().splitlines()};require(dyn==set(exports),'wrong export roster')
  require(b'NEEDED' not in run(['readelf','-dW',so]) and b'There are no relocations' in run(['readelf','-Wr',so]),'dynamic dependency or reloc')
  miss=d/'missing.so';z=subprocess.run(['ld','-shared','--no-undefined',*map(str,[v for b,v in objects.items() if b!=DIV]),'-o',str(miss)],capture_output=True)
  require(z.returncode!=0 and not miss.exists() and b'native_linux_div64_' in z.stderr,'missing provider not refused')
  lib=C.CDLL(str(so));bindings={}
  for n,(args,res,_) in exports.items():
   f=getattr(lib,n);f.argtypes=[ct[t] for t in args];f.restype=ct[res[0]];bindings[n]=f
  h=hashlib.sha256();count=0;names=set()
  for n,args,want in model_rows():
   got=bindings[n](*args);require(got==want,'ordinary mismatch '+n+' '+str(args));count+=1;names.add(n)
   h.update(n.encode()+b'\0'+struct.pack('<'+'Q'*len(args),*(x&MASK for x in args))+struct.pack('<Q',got&MASK))
  require(names==set(exports),'unexercised export');stage(o)
  results.append({'order':tag,'elf':ident(so.read_bytes()),'exports':sorted(dyn),'undefined':0,'needed':0,'dynamic_relocs':0,'missing_provider_exit':z.returncode,'missing_provider_stderr_sha256':sha(z.stderr),'actual_smoke_calls':count,'transcript_sha256':h.hexdigest()})
 require(results[0]['transcript_sha256']==results[1]['transcript_sha256'],'order mismatch')
 rep={'status':'PASS_ISOLATED_ORDINARY_UNIT_CONVERSION_SUBGRAPH','scope':'only explicit supplied anonymous temperatures/units/HZ and signed/unsigned arithmetic, no real sensor/time/system/configuration','whole_274_component_linked':False,'whole_381_graph_linked':False,'whole_linux_acceptance':'HOLD','production_changed':False,'actual_kernel_caller_qualified':False,'component_inventory':ident((HERE/'inventory.json').read_bytes()),'explicit_root_sources':ROOTS,'exact_closed_subgraph':seq,'typed_edges':ee,'objects':object_records,'sides':results,'prior_independent_model_pins':MODELS,'actual_smoke_calls':sum(x['actual_smoke_calls'] for x in results),'all_exports_smoked':True,'stack_requalified':False,'stage_bytes':sum(p.stat().st_size for p in o.rglob('*') if p.is_file())}
 (o/'receipt.json').write_text(json.dumps(rep,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in rep.items() if k not in ('objects','sides')},sort_keys=True))
if __name__=='__main__':main()
