#!/usr/bin/env python3
"""Four fixed ordinary arithmetic objects, one ELF, original copied numeric fold only."""
import argparse,ctypes as C,hashlib,json,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PROVENANCE=HERE.parent/'native-linux-six-pr-ordinary-machine-provenance-v1-20261224'
sys.path.insert(0,str(PROVENANCE))
from build import exact_roster,elf,ident,sha,require,COMPILER,disk
BLOBS=['15495aa17246001a74a784c2e796393dea88f69b','289ae2f05e2ce2f02c7034b1bbf0231ea3761583','3eaa0f860a85220117a4df21fb50cb36121894bb','b7726b81864d67696159e8697beb1f95e26a1c63']
NAMES=['native_linux_sched_supplied_modnn_fold_values_v1','native_linux_sched_supplied_modnn_remainder_link_v2','native_linux_sched_supplied_modnn_hybrid_link_v3']
ORIGINAL={'git_blob':'a2848f6907e3da1cedfe4466a28997325530d67a','sha256':'d8d879dad18b7ff6f50926a8d0d3be55d1cc20afd2ae86fb3d05252030a5fc13'}
def run(a,**kw):
 p=subprocess.run(list(map(str,a)),capture_output=True,timeout=30,**kw)
 require(p.returncode==0,'subprocess failed: '+str(p.returncode))
 return p.stdout
def cases():
 min32=-(1<<31);max32=(1<<31)-1;seed=0x61c88647
 for m in range(1,31):
  n=(1<<m)-1
  for x in range(512):yield x,m,n,True
  for x in (min32,min32+1,-1,0,1,n-1,n,n+1,2*n-1,2*n,2*n+1,3*n-1,3*n,3*n+1,max32-1,max32):
   if min32<=x<=max32:yield x,m,n,True
  for _ in range(512):
   seed=(1664525*seed+1013904223)&0xffffffff
   yield seed-(1<<32) if seed>>31 else seed,m,n,True
 for m,n in [(0,0),(0,1),(31,2147483647),(32,0),(1,0),(1,2),(30,0),(30,1073741824)]:
  for x in [-1,0,1,min32,max32]:yield x,m,n,False
 for x in [min32-1,max32+1,-(1<<63),(1<<63)-1]:
  for m in [1,15,30]:yield x,m,(1<<m)-1,False
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for name in ['compiler','source-dir','original-header','output']:ap.add_argument('--'+name,type=Path,required=True)
 a=ap.parse_args();o=a.output.resolve();disk(o.parent,True);require(not o.exists(),'existing output');cc=a.compiler.resolve();require(sha(cc.read_bytes())==COMPILER,'wrong compiler')
 rows,idx,_,_=exact_roster();u=(PROVENANCE/'update.json').read_bytes();catalog=json.loads(u);pins={x['source_blob']:x['object_sha256'] for x in catalog['selected_objects']}
 hdr=a.original_header.read_bytes();require(all(ident(hdr)[k]==v for k,v in ORIGINAL.items()),'wrong original header')
 orig=hdr.decode();start=orig.index('static inline int rs_modnn(');end=orig.index('\n}',start)+2
 body=orig[start:end];first=orig.index('struct rs_codec {');last=orig.index('\n\tuint16_t',first);fields=orig[first:last]+'\n};'
 require(fields.split()==['struct','rs_codec','{','int','mm;','int','nn;','};'],'copied fields differ')
 o.mkdir();original=o/'original.c';original.write_text(fields+'\n'+body+'\nint original_fold(int x,int m,int n){struct rs_codec local={m,n};return rs_modnn(&local,x);}\n')
 cprofiles=[];cfuncs=[]
 for opt,flags in [('O0',[]),('O2',[]),('O1',['-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  so=o/('original-'+opt+'.so');run(['gcc','-shared','-fPIC','-'+opt,*flags,'-Wall','-Wextra','-Werror',original,'-o',so])
  lib=C.CDLL(str(so));f=lib.original_fold;f.argtypes=[C.c_int32]*3;f.restype=C.c_int32;cfuncs.append(f);cprofiles.append({'profile':opt+(' UBSan' if flags else ''),'object':ident(so.read_bytes())})
 sides=[];natives=[];obj_ids=[]
 for tag,seq in [('forward',BLOBS),('reverse',BLOBS[::-1])]:
  d=o/tag;d.mkdir();objects=[]
  for b in seq:
   raw=(a.source_dir/(b+'.hepta')).read_bytes();r=rows[b];require(ident(raw)=={'git_blob':b,'sha256':r['sha256'],'bytes':r['bytes']},'wrong fixed source')
   obj=run([cc],input=raw,cwd=d,env={'PATH':'','LC_ALL':'C'});require(sha(obj)==pins[b],'wrong compiled object')
   info=elf(obj,r);p=d/(b+'.o');p.write_bytes(obj);objects.append(p)
   if tag=='forward':obj_ids.append({'blob':b,**info})
  libpath=d/'joint.so';run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',libpath])
  require(not run(['nm','-u',libpath]).strip(),'undefined final graph')
  expected={n for b in seq for n in rows[b]['exports']}
  dynamic={x.split()[-1] for x in run(['nm','-D','--defined-only',libpath]).decode().splitlines()}
  require(expected==dynamic and len(expected)==5,'wrong linked exports')
  require(b'NEEDED' not in run(['readelf','-dW',libpath]),'unexpected external dependency')
  lib=C.CDLL(str(libpath));fs=[]
  for name in NAMES:
   f=getattr(lib,name);f.argtypes=[C.c_int64,C.c_uint64,C.c_uint64];f.restype=C.c_int64;fs.append(f)
  natives.append(fs);sides.append({'order':tag,'elf':ident(libpath.read_bytes()),'actual_dynamic_exports':sorted(expected)})
  # Wrong composition negative controls: missing provider, duplicate symbol/provider.
  for name,oo in [('missing-remainder',[p for p in objects if p.stem!=BLOBS[-1]]),('duplicate-provider',objects+[d/(BLOBS[-1]+'.o')])]:
   r=subprocess.run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*map(str,oo),'-o',str(d/(name+'.so'))],capture_output=True)
   require(r.returncode!=0 and not (d/(name+'.so')).exists(),'bad link accepted')
   sides[-1][name]={'returncode':r.returncode,'stderr_sha256':sha(r.stderr)}
 h=hashlib.sha256();valid=bad=0
 for x,m,n,ok in cases():
  expected=(x if x<0 else x%n) if ok else -(1<<63)
  vals=[f(x,m,n) for fs in natives for f in fs]
  require(vals==[expected]*6,'native mismatch')
  if ok:
   require([f(x,m,n) for f in cfuncs]==[expected]*3,'original C mismatch');valid+=1
  else:bad+=1
  h.update(struct.pack('<qQQq',x,m,n,expected))
 report={'status':'PASS_SMALL_EXACT_SELECTED_ARITHMETIC_JOINT','whole_linux_acceptance':'HOLD','actual_kernel_caller_qualified':False,'production_changed':False,'actual_graph_scope':'only four fixed ordinary arithmetic objects; supplied integers; no codec/state/system','static_inventory':idx,'provenance_receipt':ident(u),'compiler_sha256':COMPILER,'original_header':ident(hdr),'original_excerpt_sha256':sha(body.encode()),'original_projection':ident(original.read_bytes()),'objects':obj_ids,'sides':sides,'original_c_profiles':cprofiles,'comparison_rows':valid+bad,'original_defined_rows':valid,'adapter_refusals':bad,'actual_native_calls':6*(valid+bad),'actual_original_c_calls':3*valid,'transcript_sha256':h.hexdigest(),'actual_exported_names':5,'declared_typed_imports':2,'actual_plt32_calls':sum(x['actual_typed_PLT32_calls'] for x in obj_ids),'whole_381_graph_linked':False,'stack_requalified':False}
 (o/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('objects','sides','original_c_profiles')},sort_keys=True))
if __name__=='__main__':main()
