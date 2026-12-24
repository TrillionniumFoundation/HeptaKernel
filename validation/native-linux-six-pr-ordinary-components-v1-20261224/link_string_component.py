#!/usr/bin/env python3
"""Isolated exact two-object early-NUL string component, anonymous private bytes only."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from inventory import inventory,HERE,PROVENANCE
sys.path.insert(0,str(PROVENANCE))
from build import elf,ident,sha,require,COMPILER,disk
BAD=1<<63;E2BIG=(1<<64)-7
def run(argv,**kw):
 z=subprocess.run(list(map(str,argv)),capture_output=True,timeout=30,**kw);require(z.returncode==0,'tool failed '+str(z.returncode));return z.stdout
def stage(d):
 require(sum(p.stat().st_size for p in d.rglob('*') if p.is_file())<=12*(1<<20),'stage size ceiling')
def model_len(data,n):
 if n>65536:return BAD
 z=data[:n].find(b'\0')
 if z>=0:return z
 return n if len(data)>=n else BAD
def model_copy(data,old,n,pad):
 if n==0 or n>2147483647:return E2BIG,old
 if n>65536 or n>len(old):return BAD,old
 z=model_len(data,n)
 if z==BAD:return BAD,old
 if z==n:return E2BIG,data[:n-1]+b'\0'+old[n:]
 end=n if pad else z+1
 return z,data[:z]+bytes(end-z)+old[end:]
def guarded(raw,lo=16,hi=16):
 backing=(C.c_ubyte*(lo+len(raw)+hi))();original=bytes([0xa6])*lo+raw+bytes([0x5b])*hi;C.memmove(backing,original,len(original));return backing,C.addressof(backing)+lo,original
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--compiler',required=True,type=Path);p.add_argument('--source-dir',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
 cc=a.compiler.resolve();require(sha(cc.read_bytes())==COMPILER,'wrong compiler');o=a.output.resolve();disk(o.parent,True);require(not o.exists(),'existing output')
 r,rows,edges=inventory();c=r['components'][9];seq=c['sources'];require(seq==['51c611d40a8ebd4aadf00cc828b80a927317d3a1','bb3eeb9f489df5c7dbf1f33759a4a383c65dadf6'],'wrong component')
 o.mkdir();pins=dict(zip(seq,c['objects']));sides=[];libs=[];all_info=[]
 for tag,ordered in [('forward',seq),('reverse',seq[::-1])]:
  d=o/tag;d.mkdir();objects=[]
  for b in ordered:
   raw=(a.source_dir/(b+'.hepta')).read_bytes();row=rows[b];require(ident(raw)=={k:row[k] if k!='git_blob' else b for k in ['bytes','sha256','git_blob']},'wrong fixed source')
   obj=run([cc],input=raw,cwd=d,env={'PATH':'','LC_ALL':'C'});require(sha(obj)==pins[b],'wrong object identity');info=elf(obj,row)
   pth=d/(b+'.o');pth.write_bytes(obj);objects.append(pth);stage(o)
   if tag=='forward':all_info.append({'source_blob':b,**info})
  lib=d/'component.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*objects,'-o',lib])
  require(not run(['nm','-u',lib]).strip(),'unresolved final graph')
  expected={n for b in seq for n in rows[b]['exports']};dynamic={l.split()[-1] for l in run(['nm','-D','--defined-only',lib]).decode().splitlines()}
  require(dynamic==expected and len(dynamic)==3,'wrong dynamic exports')
  require(b'NEEDED' not in run(['readelf','-dW',lib]) and b'There are no relocations' in run(['readelf','-Wr',lib]),'unexpected dynamic dependencies or relocations')
  caller=d/(seq[0]+'.o');bad=d/'missing.so';z=subprocess.run(['ld','-shared','--no-undefined',str(caller),'-o',str(bad)],capture_output=True);require(z.returncode!=0 and not bad.exists() and b'native_linux_strnlen_early_nul_v1' in z.stderr,'missing import not refused')
  z2=subprocess.run(['ld','-shared','--no-undefined',*map(str,objects),str(objects[0]),'-o',str(d/'duplicate.so')],capture_output=True);require(z2.returncode!=0 and not(d/'duplicate.so').exists(),'duplicate provider not refused')
  sides.append({'order':tag,'elf':ident(lib.read_bytes()),'dynamic_exports':sorted(dynamic),'undefined_count':0,'dynamic_relocation_count':0,'needed_count':0,'missing_provider_exit':z.returncode,'duplicate_provider_exit':z2.returncode,'missing_provider_stderr_sha256':sha(z.stderr),'duplicate_provider_stderr_sha256':sha(z2.stderr)})
  lib=C.CDLL(str(lib));f=lib.native_linux_strnlen_early_nul_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64];f.restype=C.c_uint64
  g=lib.native_linux_sized_strscpy_scalar_early_nul_v1;h=lib.native_linux_sized_strscpy_pad_scalar_early_nul_v1
  for fun in (g,h):fun.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64];fun.restype=C.c_uint64
  libs.append((f,g,h));stage(o)
 rng=random.Random(20261224);cases=[]
 for length in (0,1,2,3,7,8,15,16,31,32,63,64):
  for zero in (None,0,length//2,length-1):
   if zero is not None and not 0<=zero<length:continue
   data=bytes(rng.randrange(1,256) for _ in range(length))
   if zero is not None:data=data[:zero]+b'\0'+data[zero+1:]
   for n in sorted({0,1,length//2,length,length+1,65537,2147483648}):
    for cap in sorted({0,1,min(n,64),64}):cases.append((data,n,cap))
 stream=hashlib.sha256();calls=invalid=truncated=0
 for data,n,cap in cases:
  old=bytes([0xcc])*cap;wantlen=model_len(data,n)
  for f,g,h in libs:
   inp,ptr,before=guarded(data);require(f(ptr,len(data),n)==wantlen and bytes(inp)==before,'length mismatch or source changed');calls+=1
   for pad,fun in [(False,g),(True,h)]:
    out,op,oldall=guarded(old);want,new=model_copy(data,old,n,pad)
    rc=fun(op,len(old),ptr,len(data),n)
    require(rc==want and bytes(out)==oldall[:16]+new+oldall[16+cap:] and bytes(inp)==before,'copy/guard mismatch')
    calls+=1;invalid+=rc==BAD;truncated+=rc==E2BIG
    stream.update(struct.pack('<QQ?',n,cap,pad)+struct.pack('<Q',len(data))+data+struct.pack('<Q',rc)+new)
 stage(o)
 report={'status':'PASS_NEW_EXACT_ISOLATED_COMPONENT_9','scope':'two ordinary copied anonymous byte views, independent user-space short smoke only','production_changed':False,'whole_linux_acceptance':'HOLD','whole_381_graph_linked':False,'actual_kernel_caller_qualified':False,'component_inventory':ident((HERE/'inventory.json').read_bytes()),'component':c,'objects':all_info,'sides':sides,'cases':len(cases),'actual_native_calls':calls,'copy_adapter_invalid':invalid,'copy_truncated':truncated,'all_canaries_and_input_preserved':True,'independent_model_only':True,'historical_original_c_receipts_unchanged':True,'stack_requalified':False,'transcript_sha256':stream.hexdigest(),'stage_total_bytes':sum(p.stat().st_size for p in o.rglob('*') if p.is_file())}
 (o/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('objects','sides','component')},sort_keys=True))
if __name__=='__main__':main()
