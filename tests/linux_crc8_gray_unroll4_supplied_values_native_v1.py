#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original CRC8 supplied table and bytes, non-security numerical checksum."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/crc8_values_locked'
PINS={'lib/crc/crc8.c':('329c52158c4557f99f2e8a5e3bd6cc648d9b9286','c7b4e1b3996a6ec237431a9ab8f1504e6a140456583043f8add0d01964c3c5b7'),'include/linux/crc8.h':('674045c59a044f0b9f4eb5bbe35ba49257527bf5','6f8af04b45a3cd30e140c307d7e6a5170be8818e7f3bf4438b51ecb4ea131b92')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='802819d0725a691d098a1a7b9ac853d84c07b40b802e4b05be7ce294f96c0230';OBJ='2ea721ad58868f31096ce340d1adb04038c02313bf3a5d5c1e306bc5ea374251';BAD=1<<63
def sha(b):return hashlib.sha256(b).hexdigest()
def orig(p):
 b=(REF/p).read_bytes();assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),sha(b))==PINS[p];return b
def body(b,m):
 i=b.index(m);return b[i:b.index(b'\n}',i)+2]
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def table(poly,lsb):
 out=[]
 for v in range(256):
  for _ in range(8):
   v=((v>>1)^(poly if v&1 else 0)) if lsb else (((v<<1)&255)^(poly if v&128 else 0))
  out.append(v)
 return bytes(out)
def calc(tab,data,state):
 for b in data:state=tab[state^b]
 return state
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--unroll-source',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c,h=(orig(p) for p in PINS);define=next(l for l in h.splitlines() if l.startswith(b'#define CRC8_TABLE_SIZE'));assert define.split()[-1]==b'256'
 exact=b'\n'.join(body(c,m) for m in (b'void crc8_populate_msb(',b'void crc8_populate_lsb(',b'u8 crc8('))
 src=(R/'src/linux_crc8_gray_unroll4_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE
 unroll=a.unroll_source.read_bytes();assert sha(unroll)=='cc202fb6ae50b5dbb13442b4fc266316a8f066b974822c29d54914aa635f1913'
 mark=b'fn native_linux_crc8_supplied_values_v1(';assert src[src.index(mark):]==unroll[unroll.index(mark):]
 oldsrc=(R/'src/linux_crc8_supplied_values_v1.hepta').read_bytes();assert sha(oldsrc)=='658b88f27dca93a278932b3cfb3ef765afbe23cbb4eead02f972fbbb4ba1a129'
 assert src[:src.index(b'fn populate(')]==oldsrc[:oldsrc.index(b'fn populate(')]
 gray_digest=hashlib.sha256()
 for q in range(2):
  for poly in range(256):
   t=1 if q else 128;basis=[0]*8
   for k in range(8):
    t=((t>>1)^(poly if t&1 else 0)) if q else (((t<<1)&255)^(poly if t&128 else 0))
    basis[7-k if q else k]=t
   out=bytearray(256);seen={0};cur=0;prev=0
   for i in range(1,256):
    gr=i^(i>>1);low=i&-i;assert gr^prev==low and gr not in seen
    cur^=basis[low.bit_length()-1];out[gr]=cur;seen.add(gr);prev=gr
   assert len(seen)==256 and out==table(poly,q)
   gray_digest.update(bytes([q,poly])+out)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;\n'+define+b'\n'+exact+b'\n')
  def native(b,name,pin=None):
   o=run(comp,input=b,env={'PATH':''});assert o==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(o)==pin);p=d/(name+'.o');p.write_bytes(o);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);l=ctypes.CDLL(str(so));m=l.native_linux_crc8_populate_msb_supplied_v1;s=l.native_linux_crc8_populate_lsb_supplied_v1
   for f in (m,s):f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
   f=l.native_linux_crc8_supplied_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;return (m,s,f),sha(o),sha(so.read_bytes())
  nf,ob,elf=native(src,'native',OBJ);refs=[]
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so);l=ctypes.CDLL(str(so));m=l.crc8_populate_msb;s=l.crc8_populate_lsb
   for f in (m,s):f.argtypes=[ctypes.c_void_p,ctypes.c_uint8];f.restype=None
   f=l.crc8;f.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint8];f.restype=ctypes.c_uint8;refs.append((m,s,f))
  tabs={};stream=hashlib.sha256()
  for q in range(2):
   for poly in range(256):
    expected=table(poly,q);tabs[q,poly]=expected
    for n,f in enumerate([nf[q],*[x[q] for x in refs]]):
     p=ctypes.create_string_buffer(b'\xa5'*16+b'\x19'*256+b'\x73'*16,288);ptr=ctypes.addressof(p)+16
     if n==0:assert f(ptr,256,poly)==0
     else:f(ptr,poly)
     assert p.raw==b'\xa5'*16+expected+b'\x73'*16
    stream.update(bytes([q,poly])+expected)
  assert calc(tabs[0,7],b'123456789',0)==0xf4 and calc(tabs[1,0x8c],b'123456789',0)==0xa1
  rng=random.Random(20261224);rows=[(tabs[0,7],b'123456789',0),(tabs[1,0x8c],b'123456789',0)]
  for n in range(4097):rows.append((tabs[n%2,n%256],rng.randbytes(n),rng.randrange(256)))
  for i in range(512):rows.append((rng.randbytes(256),rng.randbytes(rng.randrange(257)),rng.randrange(256)))
  for tab,data,seed in rows:
   want=calc(tab,data,seed);t=ctypes.create_string_buffer(b'\xa5'*16+tab+b'\x73'*16,288);b=ctypes.create_string_buffer(b'\x39'*16+data+b'\x83'*16,len(data)+32);pt=ctypes.addressof(t)+16;pb=ctypes.addressof(b)+16
   assert nf[2](pt,256,pb,len(data),seed)==want
   for x in refs:assert x[2](pt,pb,len(data),seed)==want
   assert t.raw==b'\xa5'*16+tab+b'\x73'*16 and b.raw==b'\x39'*16+data+b'\x83'*16
   stream.update(hashlib.sha256(tab).digest()+hashlib.sha256(data).digest()+bytes([seed,want]))
  extra=0;erng=random.Random(20261225)
  for n in (0,1,2,3,4,5,7,8,9,4092,4093,4094,4095,4096):
   t=erng.randbytes(256);data=erng.randbytes(n);tb=ctypes.create_string_buffer(t,256);want=calc(t,data,255)
   for suffix in (b'\xff'*8,bytes(8)):
    db=ctypes.create_string_buffer(data+suffix,len(data)+8)
    assert nf[2](tb,256,db,n,255)==want and all(x[2](tb,db,n,255)==want for x in refs) and db.raw==data+suffix and tb.raw==t;extra+=1
  bad=0
  for f in nf[:2]:
   for n,poly in [(255,7),(257,7),(256,256),(0,0)]:
    p=ctypes.create_string_buffer(b'\xa5'*288,288);assert f(ctypes.addressof(p)+16,n,poly)==BAD and p.raw==b'\xa5'*288;bad+=1
  tab=ctypes.create_string_buffer(tabs[0,7],256);data=ctypes.create_string_buffer(bytes(16),16)
  for tl,il,s in [(255,16,0),(257,16,0),(256,4097,0),(256,16,256)]:
   assert nf[2](tab,tl,data,il,s)==BAD;bad+=1
  assert nf[2](tab,256,None,0,123)==123
  needle=b'bshift:u64 = select(blsb,br,bl)';assert src.count(needle)==1;wrong,wo,we=native(src.replace(needle,b'bshift:u64 = select(blsb,bl,br)'),'wrong-direction');p=ctypes.create_string_buffer(256);assert wrong[0](p,256,7)==0 and p.raw!=tabs[0,7]
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_crc8_populate_msb_supplied_v1','native_linux_crc8_populate_lsb_supplied_v1','native_linux_crc8_supplied_values_v1'};static=sm.analyze(d/'native.so',4);assert static['engineering_pass']==3
  guard=R/'tests/fixtures/linux_crc8_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':8,'guard_faults':2}
  out={'schema':'ordinary-crc8-gray-unroll4-supplied-tables-values-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'original_exact_bodies_sha256':sha(exact),'original_table_define_sha256':sha(define),'source_sha256':SOURCE,'object_sha256':ob,'elf_sha256':elf,'compiler_sha256':COMP,'population_calls_native':512,'population_calls_original_C':1536,'every_table_entries_per_profile':512*256,'crc_rows':len(rows),'crc_calls_original_C':len(rows)*3,'native_actual_calls':512+len(rows),'total_original_C_calls':1536+len(rows)*3,'all_4097_lengths':True,'arbitrary_supplied_table_rows':512,'full_transcript_sha256':stream.hexdigest(),'known_vector_crcs':[0xf4,0xa1],'malformed_no_write_or_access':bad,'null_empty_native_only':True,'wrong_bit_order_compiled_object':wo,'gray_permutation_all_tables':512,'gray_independent_transcript_sha256':gray_digest.hexdigest(),'exact_prior_unroll_accumulator_source_preserved':True,'additional_poison_rows':extra,'additional_native_calls':extra,'additional_C_calls':3*extra,'static_stack':static,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Anonymous ordinary supplied 8-bit polynomial table numeric projection, write-only Gray traversal with once-computed basis and exact previous unroll4 supplied-table accumulator. Explicit caller-owned table output 256 bytes, calculation uses arbitrary copied table/bytes 0..4096 and supplied crc. Exact original three C bodies and all 256 polynomials both orders. No actual packet, device, security/authentication, file, system, kernel or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','native':out['native_actual_calls'],'original_C':out['total_original_C_calls'],'table_entries':out['every_table_entries_per_profile'],'stack_pass':3}))
if __name__=='__main__':main()
