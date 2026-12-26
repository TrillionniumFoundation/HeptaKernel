#!/usr/bin/env python3
"""Build the exact attested ordinary math v15 userspace library and typed catalog."""
import hashlib,json,os,pathlib,re,shutil,subprocess,sys,tempfile
P=pathlib.Path
checkout,compiler,external,closure,out=map(P,sys.argv[1:6])
checkout,compiler,external,closure,out=[p.resolve() for p in (checkout,compiler,external,closure,out)]
PIN="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
HEAD="2c849f7913840d7b34e8757671a2030caa0ac7f7"
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def run(*args):return subprocess.check_output([str(v) for v in args],text=True)
assert sha(compiler.read_bytes())==PIN,"compiler pin"
assert run('git','-C',checkout,'rev-parse','HEAD').strip()==HEAD,"source commit"
assert not out.exists(),"refuse existing pack destination"
assert out.parent.is_dir(),"explicit existing destination parent required"
rawreceipt=(closure/'receipt.json').read_bytes();rawpaths=(closure/'paths.txt').read_bytes()
assert blob(rawreceipt)=="61849f43657bfaab738e8995b6a48b46ba0611f7"
assert blob(rawpaths)=="dc8846b97fc65dd3348f7cb8098e4d1a9e3046f8"
receipt=json.loads(rawreceipt);assert receipt['checkout']==HEAD
ext='external/pr434/src/linux_bit_scan_v1.hepta';paths=rawpaths.decode().splitlines()+[ext];assert len(paths)==len(set(paths))==92
exports={};imports={};raw={}
fn=r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)'
imp=r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)'
for path in paths:
 p=external if path==ext else checkout/path;b=p.read_bytes();s=b.decode();q=receipt['sources'][path]
 assert blob(b)==q['blob'] and sha(b)==q['sha256'],path
 if path!=ext:assert run('git','-C',checkout,'rev-parse','HEAD:'+path).strip()==q['blob']
 raw[path]=b
 names=re.search(r'^exports\((.*?)\)',s,re.M).group(1).split(',');assert names==q['exports']
 functions={n:([x.split(':')[1] for x in a.split(',') if x],r,e.split(',') if e else []) for n,a,r,e in re.findall(fn,s,re.M)}
 for n in names:
  assert n not in exports;exports[n]=(path,functions[n])
 imports[path]={n:([x for x in a.split(',') if x],r,e.split(',') if e else []) for n,a,r,e in re.findall(imp,s,re.M)}
edges=[]
for path,d in imports.items():
 for n,sig in d.items():
  owner,decl=exports[n];assert owner!=path and sig==decl
  edges.append({'caller':path,'symbol':n,'provider':owner,'signature':[','.join(sig[0]),sig[1],','.join(sig[2])]})
assert sorted(edges,key=lambda x:(x['caller'],x['symbol']))==sorted(receipt['typed_edges'],key=lambda x:(x['caller'],x['symbol']))
assert len(exports)==221 and len(edges)==264
ctype={'u64':'uint64_t','i64':'int64_t','u32':'uint32_t','i32':'int32_t','u8':'uint8_t','bool':'bool'}
catalog={'source_head':HEAD,'compiler_sha256':PIN,'closure_receipt_blob':blob(rawreceipt),'external_provider_commit':receipt['external_provider_commit'],'abi':'x86-64 SysV ordinary userspace; borrowed buffers are caller-owned test data only. No kernel ABI or production call replacement.','exports':{},'typed_edges':sorted(edges,key=lambda x:(x['caller'],x['symbol']))}
header=['/* Generated from exact ordinary HIA v15 ABI; not a kernel header. */','#ifndef HEPTAKERNEL_ORDINARY_MATH_V15_H','#define HEPTAKERNEL_ORDINARY_MATH_V15_H','#include <stdint.h>','#include <stdbool.h>','#include <stddef.h>','#ifdef __cplusplus','extern "C" {','#endif','']
for n,(path,(args,result,effects)) in sorted(exports.items()):
 params=[]
 for i,t in enumerate(args):
  if t=='readbuf':params += [(f'const void *',f'arg{i}_bytes'),('size_t',f'arg{i}_len')]
  elif t=='mutbuf':params += [('void *',f'arg{i}_bytes'),('size_t',f'arg{i}_len')]
  else:params.append((ctype[t],f'arg{i}'))
 assert len(params)<=6
 cargs=', '.join(t+' '+arg for t,arg in params) if params else 'void'
 declaration=ctype[result]+' '+n+'('+cargs+');';header.append(declaration)
 catalog['exports'][n]={'source':path,'source_blob':receipt['sources'][path]['blob'],'object_sha256':receipt['sources'][path]['object_sha256'],'hia_arguments':args,'hia_result':result,'effects':effects,'c_declaration':declaration}
header.extend(['','#ifdef __cplusplus','}','#endif','#endif',''])
# Optional local-buffer fixtures are tiny ordinary owned memory; no privileged
# function, actual kernel pointer, vDSO entry or state is exercised.
smoke='''#include "ordinary_math_v15.h"
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
int main(void){
 if(native_linux_div_u64_scalar_v1(UINT64_MAX,7)!=UINT64_MAX/7)return 1;
 if(native_linux_div_u64_remainder_scalar_v1(UINT64_MAX,7)!=UINT64_MAX%7)return 2;
 if(native_linux_xprod64_scalar_v1(UINT64_MAX,1,true)!=1)return 3;
 if(!native_linux_i128_less_value_v1(UINT64_MAX,0,0,0))return 4;
 if(native_linux_align_mixed_projection_v1(0,1,0,2,5,2)!=4)return 5;
 if(native_linux_sector_round_alias_flags_v1(1,3,5,UINT64_C(4294967296))!=10)return 6;
 const uint8_t input[36]={3,0,0,0,1,0,0,0,2,0,0,0,1,0,0,0,2,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0};
 /* Use a correctly sized original ordinary degree-2 descriptor separately. */
 const uint8_t polynomial[40]={3,0,0,0,1,0,0,0,2,0,0,0,1,0,0,0,2,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0};
 uint8_t output[12]={'x','x','x','x','x','x','x','x','x','x','x','x'};
 const uint8_t expected[12]={'x','x','x','x',1,0,0,0,'x','x','x','x'};
 if(native_linux_polynomial_calc32_linked_v1(polynomial,sizeof(polynomial),output+4,4)!=0)return 7;
 if(memcmp(output,expected,sizeof(expected)))return 8;
 if(native_linux_polynomial_calc32_linked_v1(input,sizeof(input),output+4,3)!=UINT64_MAX-21)return 9;
 if(memcmp(output,expected,sizeof(expected)))return 10;
 return 0;
}
'''
stage=P(tempfile.mkdtemp(prefix='.math-v15-',dir=out.parent))
try:
 objdir=stage/'objects';objdir.mkdir();objects=[]
 for i,path in enumerate(paths):
  o=objdir/f'{i:02d}.o';o.write_bytes(subprocess.check_output([str(compiler)],input=raw[path],env={'PATH':''}));objects.append(o)
  q=receipt['sources'][path];assert sha(o.read_bytes())==q['object_sha256'],path
  actual={l.split()[-1] for l in run('nm','-u',o).splitlines() if l.strip()}
  assert actual==set(imports[path])
  rel=run('readelf','-Wr',o)
  assert {n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in actual}==q['plt32_import_counts']
 lib=stage/'ordinary_math_v15.so';subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(lib),*map(str,objects)])
 assert sha(lib.read_bytes())==receipt['links'][0]['sha256'],"exact historical forward link"
 assert 'NEEDED' not in run('readelf','-Wd',lib)
 assert not run('nm','-u',lib).strip()
 defined={l.split()[-1] for l in run('nm','-D','--defined-only',lib).splitlines()}
 assert defined==set(exports)
 hp=stage/'ordinary_math_v15.h';hp.write_text('\n'.join(header))
 cp=stage/'catalog.json';cp.write_text(json.dumps(catalog,indent=2,sort_keys=True)+'\n')
 sc=stage/'smoke.c';sc.write_text(smoke);exe=stage/'smoke'
 subprocess.check_call(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',str(sc),'-L'+str(stage),'-l:ordinary_math_v15.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
 subprocess.check_call([str(exe)],env={'PATH':''})
 result={'source_head':HEAD,'compiler_sha256':PIN,'closure_receipt_blob':blob(rawreceipt),'object_count':len(objects),'exports':len(exports),'typed_edges':len(edges),'actual_plt32_sites':sum(sum(q['plt32_import_counts'].values()) for q in receipt['sources'].values()),'library_sha256':sha(lib.read_bytes()),'historical_forward_link_byte_identical':True,'library_dynamic_dependencies':0,'header_sha256':sha(hp.read_bytes()),'catalog_sha256':sha(cp.read_bytes()),'ordinary_c_header_foreign_call_guard_controls':10,'ordinary_c_header_foreign_call_exit':0,'scope':'exact user-space ordinary math pack, not kernel link/boot or native other-target ABI; no original caller substitution'}
 (stage/'receipt.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 assert not out.exists()
 os.rename(stage,out)
 print(json.dumps(result,indent=2,sort_keys=True))
finally:
 if stage.exists():shutil.rmtree(stage)
