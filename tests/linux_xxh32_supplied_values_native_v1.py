#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original XXH32 ordinary copied numerical bytes, noncryptographic."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/xxh32_values_locked'
PINS={'lib/xxhash.c':('4125b3e3cf7f1a97c0c41ee9a802d70fd7e8efe8','fe80d5f464d91450bb0eb3c69d57093bb35f4585e0498400f6e1fa63faaef797'),'include/linux/xxhash.h':('587122e2c29cbb8a7842f6269e02c130174e5831','a351f69b7fa3e7117d05104917d7d58fe0bb82315057bcc10190ef3811f1c99e')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='7618e66bc2605778adfcd8c3ff19ac074b3531e466888030f0c73d0da7e7e3d9';OBJ='d50848975f40d83056817937d225b6392d5e699177f3f942aaf9cbaa4b18ffe0';BAD=1<<63;MASK=(1<<32)-1
P1,P2,P3,P4,P5=2654435761,2246822519,3266489917,668265263,374761393
def sha(b):return hashlib.sha256(b).hexdigest()
def orig(p):
 b=(REF/p).read_bytes();assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),sha(b))==PINS[p];return b
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def rot(x,n):return ((x<<n)|(x>>(32-n)))&MASK
def model(b,seed):
 i=0
 if len(b)>=16:
  v=[(seed+P1+P2)&MASK,(seed+P2)&MASK,seed,(seed-P1)&MASK]
  while i+16<=len(b):
   for j in range(4):v[j]=rot((v[j]+int.from_bytes(b[i:i+4],'little')*P2)&MASK,13)*P1&MASK;i+=4
  h=sum(rot(x,n) for x,n in zip(v,[1,7,12,18]))&MASK
 else:h=(seed+P5)&MASK
 h=(h+len(b))&MASK
 while i+4<=len(b):h=rot((h+int.from_bytes(b[i:i+4],'little')*P3)&MASK,17)*P4&MASK;i+=4
 while i<len(b):h=rot((h+b[i]*P5)&MASK,11)*P1&MASK;i+=1
 h^=h>>15;h=h*P2&MASK;h^=h>>13;h=h*P3&MASK;h^=h>>16;return h
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c=orig('lib/xxhash.c');h=orig('include/linux/xxhash.h');assert b'xxh32(' in h
 macro=c[c.index(b'#define xxh_rotl32'):c.index(b'#define xxh_rotl64')];constants=c[c.index(b'static const uint32_t PRIME32_1'):c.index(b'static const uint64_t PRIME64_1')]
 body=c[c.index(b'static uint32_t xxh32_round('):c.index(b'EXPORT_SYMBOL(xxh32);')]
 src=(R/'src/linux_xxh32_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_xxh32_supplied_values_v1.py','--check').decode().strip()==SOURCE
 pre=b'''#include <stdint.h>
#include <stddef.h>
static uint32_t get_unaligned_le32(const uint8_t*p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
'''
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(pre+macro+constants+body)
  def native(b,name,pin=None):
   o=run(comp,input=b,env={'PATH':''});assert o==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(o)==pin);p=d/(name+'.o');p.write_bytes(o);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);l=ctypes.CDLL(str(so));f=l.native_linux_xxh32_supplied_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;return f,sha(o),sha(so.read_bytes())
  f,ob,elf=native(src,'native',OBJ);refs=[]
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so);l=ctypes.CDLL(str(so));g=l.xxh32;g.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint32];g.restype=ctypes.c_uint32;refs.append(g)
  rng=random.Random(20261224);rows=[(b'',0,0),(b'a',0,1),(b'abc',0,2)]
  assert [model(x,s) for x,s,_ in rows]==[0x02cc5d05,0x550d7456,0x32d153ff]
  for n in range(4097):rows.append((rng.randbytes(n),rng.getrandbits(32),n%8))
  for n in [0,1,3,4,7,8,15,16,17,31,32,33,63,64,65,127,128,129,4095,4096]:
   for q in range(8):
    for seed in (0,MASK):rows.append((bytes((i*53+q)%256 for i in range(n)),seed,q))
  st=hashlib.sha256();generated=0
  for b,seed,align in rows:
   want=model(b,seed)
   # Original C's p+4 comparison has a physically padded backing allocation.
   # HIA receives only the exact logical view; no extra byte is part of its ABI.
   raw=b'\xa5'*(16+align)+b+b'\x73'*16;p=ctypes.create_string_buffer(raw,len(raw));ptr=ctypes.addressof(p)+16+align
   assert f(ptr,len(b),seed)==want and p.raw==raw
   for g in refs:assert g(ptr,len(b),seed)==want and p.raw==raw
   st.update(struct.pack('<IIBI',len(b),seed,align,want)+hashlib.sha256(b).digest());generated+=len(b)
  p=ctypes.create_string_buffer(b'\xa5'*32,32);assert f(ctypes.addressof(p),4097,0)==BAD and f(ctypes.addressof(p),16,1<<32)==BAD and p.raw==b'\xa5'*32
  assert f(None,0,0)==model(b'',0) # native-only null/empty, no original null pointer arithmetic claim
  a0=src.index(b'fn round32(');b0=src.index(b'fn rot32(',a0);sl=src[a0:b0];needle=b'p2:u32 = const() {"value":2246822519}';assert sl.count(needle)==1
  wrong,wo,we=native(src[:a0]+sl.replace(needle,b'p2:u32 = const() {"value":2246822517}')+src[b0:],'wrong-round')
  test=bytes(range(16));p=ctypes.create_string_buffer(test,16);got=wrong(p,16,0);assert got!=model(test,0)
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_xxh32_supplied_values_v1'};static=sm.analyze(d/'native.so',6)
  guard=R/'tests/fixtures/linux_xxh32_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  proc=subprocess.run([str(d/'guard')],capture_output=True);g=json.loads(proc.stdout) if proc.returncode==0 else {'status':'HOLD','exit':proc.returncode,'stderr':proc.stderr.decode()}
  if proc.returncode==0:assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':8,'guard_faults':2}
  out={'schema':'ordinary-xxh32-supplied-values-v1','status':'PASS_VALUE_SEMANTICS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_macro_sha256':sha(macro),'exact_original_constants_sha256':sha(constants),'exact_original_body_sha256':sha(body),'source_sha256':SOURCE,'object_sha256':ob,'elf_sha256':elf,'compiler_sha256':COMP,'actual_native_calls':len(rows),'actual_original_C_calls':len(rows)*3,'all_lengths_0_to_4096':4097,'generated_bytes':generated,'full_transcript_sha256':st.hexdigest(),'known_vectors':[0x02cc5d05,0x550d7456,0x32d153ff],'native_only_null_empty_pass':True,'malformed_domain_no_write':2,'compiled_wrong_round':{'object_sha256':wo,'actual':got,'expected':model(test,0)},'static_stack':static,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Noncryptographic ordinary XXH32 on explicitly supplied immutable bytes and u32 seed; read view <=4096, output u32. Exact original algorithm/constant/rotate bodies in original C, explicit LE unaligned host helper, padded backing enables original pointer compare with no logical extra byte. HIA only exact copied view; no streaming state, actual files/network/kernel, authentication or security/production claim.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':out['status'],'rows':len(rows),'actual_C':len(rows)*3,'stack_bound':static['entries']['native_linux_xxh32_supplied_values_v1']['old_engineering_formula_bytes'],'guard':g['status']}))
if __name__=='__main__':main()
