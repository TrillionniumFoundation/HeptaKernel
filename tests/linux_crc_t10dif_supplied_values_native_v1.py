#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generic original T10 checksum on anonymous supplied values, no real storage."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/crc_t10_values_locked'
PINS={'lib/crc/crc-t10dif-main.c':('08dde238e89ff52e6e6296931471d38897015650','b11ff4162329ddeff73e48040c4fbdb00a29f117be9a8cb80412b6b93651564b'),'include/linux/crc-t10dif.h':('ecc8bc2dd7f4c2c7cafafe49f03d1d2e106e030d','fdcd43b79cd6a4db07478cae47110036ed18af8c327c7c29716416279d413986')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='424ac1614296843bd6b1f3a2b788f57aaeba2aaf025e971d25e1e6e699667c9b';OBJ='f69d1d46c57c6796fdbd2ad0daac0f2c861c69296c0ebf57fac4a82ab2dec360';BAD=1<<63
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def orig(p):
 b=(REF/p).read_bytes();assert (blob(b),sha(b))==PINS[p];return b
def body(b,m):
 i=b.index(m);return b[i:b.index(b'\n}',i)+2]
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def crc(data,s):
 v=s
 for x in data:
  v^=x<<8
  for _ in range(8):v=((v<<1)&65535)^(0x8bb7 if v&32768 else 0)
 return v
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','prng-root','crc47-root','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c,h=(orig(p) for p in PINS);t=c[c.index(b'static const u16 t10_dif_crc_table'):c.index(b'static inline u16 __maybe_unused')]
 vals=[int(v,16) for v in re.findall(rb'0x([0-9a-fA-F]+)',t)];assert vals==[crc(bytes([i]),0) for i in range(256)]
 exact=t+body(c,b'static inline u16 __maybe_unused\ncrc_t10dif_generic(')+b'\n#define crc_t10dif_arch crc_t10dif_generic\n'+body(c,b'u16 crc_t10dif_update(')
 kt=(a.crc47_root/'tests/linux_reference/crc47_values_locked/lib/crc/tests/crc_kunit.c').read_bytes();assert sha(kt)=='89612b6fa9b63a63a0d8ae8826812c6210dacbe9a914bd06d3dbc326f3fc41c9'
 fixture=(a.crc47_root/'tests/fixtures/linux_crc47_values_v1/crc7_sequential.c').read_bytes();assert sha(fixture)=='48ee365db4cb5718487f160cde5aad459c6c7a7e2c5a6bf6c43376b34e6f7c35'
 host=fixture.decode().replace('typedef uint8_t u8;','typedef uint8_t u8;typedef uint16_t u16;').replace('native_linux_crc7_be_supplied_values_v1','native_linux_crc_t10dif_supplied_values_v1').replace('static u8 crc7_be(u8 crc','static u16 crc_t10dif_update(u16 crc').replace('if(v>255)abort();return (u8)v','if(v>65535)abort();return (u16)v').replace('#include "crc7.inc"','#include "t10.inc"').replace('crc7_be_test(&t)','crc_t10dif_test(&t)')
 pr=a.prng_root/'tests/linux_reference/taus113_values_locked';p1=(pr/'lib/random32.c').read_bytes();p2=(pr/'include/linux/prandom.h').read_bytes();assert sha(p1)=='fe8a3f3006001da36b4eed8a4ecb39e51a2afd8a29b9b1bf00c7f91e1daffb48' and sha(p2)=='6ea0da29077c11c6343c7713bbab3c3357d1bc004f2554bb8eb7f9dbe7c505e2'
 prng=b'\n'.join([body(p2,b'static inline u32 __seed('),body(p2,b'static inline void prandom_seed_state('),body(p1,b'u32 prandom_u32_state('),body(p1,b'void prandom_bytes_state(')])
 decl=kt[kt.index(b'struct crc_variant {'):kt.index(b'static u32 rand32')]
 common=b'\n'.join(body(kt,m) for m in (b'static u32 rand32(',b'static u64 rand64(',b'static u64 crc_mask(',b'static u64 crc_ref(',b'static u64 generate_random_initial_crc(',b'static size_t generate_random_length('))
 loop=kt[kt.index(b'static void crc_test('):kt.index(b'\n\tcrc_interrupt_context_test(test, v);')]+b'\n}\n';wrapper=body(kt,b'static u64 crc_t10dif_wrapper(');variant=kt[kt.index(b'static const struct crc_variant crc_variant_crc_t10dif'):kt.index(b'static void crc_t10dif_benchmark(')];seq=common+b'\n'+loop+wrapper+b'\n'+variant
 src=(R/'src/linux_crc_t10dif_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_crc_t10dif_supplied_values_v1.py','--check').decode().strip()==SOURCE
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);pre=b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;typedef uint16_t u16;\n#define __maybe_unused\n';(d/'original.c').write_bytes(pre+exact+b'\n');(d/'host.c').write_text(host)
  for n,b in [('prng.inc',prng),('types.inc',decl),('t10.inc',b'#define __maybe_unused\n'+exact),('sequential.inc',seq)]:(d/n).write_bytes(b+b'\n')
  def native(b,name,pin=None):
   ob=run(comp,input=b,env={'PATH':''});assert ob==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(ob)==pin);o=d/(name+'.o');o.write_bytes(ob);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);l=ctypes.CDLL(str(so));f=l.native_linux_crc_t10dif_supplied_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;return f,sha(ob),sha(so.read_bytes())
  f,ob,elf=native(src,'native',OBJ);refs=[];profiles=[];canonical=None
  for n,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(n+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so);l=ctypes.CDLL(str(so));g=l.crc_t10dif_update;g.argtypes=[ctypes.c_uint16,ctypes.c_void_p,ctypes.c_size_t];g.restype=ctypes.c_uint16;refs.append(g)
   for q in (0,1):
    exe=f'seq-{n}-{q}';run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.','-I.',*flags,'-DHOST_NATIVE='+str(q),'host.c',*(['-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so'] if q else []),'-o',exe,cwd=d)
    out=run(d/exe);assert out.rstrip().endswith(b'SUMMARY 1000 0')
    if canonical is None:canonical=out
    else:assert canonical==out
    profiles.append({'profile':exe,'actual_assertions':1000,'transcript_sha256':sha(out),'exit':0})
  rng=random.Random(20261224);rows=[(b'123456789',0)];assert crc(*rows[0])==0xd0db
  rows.extend((rng.randbytes(n),rng.randrange(65536)) for n in range(1024))
  rows.extend((rng.randbytes(n),s) for n in [1024,1025,4095,4096,8191,8192,16383,16384] for s in (0,65535))
  rows.extend((rng.randbytes(rng.randrange(4097)),rng.randrange(65536)) for _ in range(256));stream=hashlib.sha256()
  for data,seed in rows:
   want=crc(data,seed);b=ctypes.create_string_buffer(b'\xa5'*16+data+b'\x73'*16,len(data)+32);p=ctypes.addressof(b)+16;assert f(p,len(data),seed)==want
   for g in refs:assert g(seed,p,len(data))==want
   assert b.raw==b'\xa5'*16+data+b'\x73'*16;stream.update(struct.pack('<IHH',len(data),seed,want)+hashlib.sha256(data).digest())
  b=ctypes.create_string_buffer(1);assert f(b,16385,0)==BAD and f(b,1,65536)==BAD and f(None,0,123)==123
  needle=b'poly:u64 = const() {"value":35767}';assert src.count(needle)==1;wrong,wo,we=native(src.replace(needle,b'poly:u64 = const() {"value":35765}'),'wrong');p=ctypes.create_string_buffer(b'\1',1);assert wrong(p,1,0)!=crc(b'\1',0)
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_crc_t10dif_supplied_values_v1'};stack=sm.analyze(d/'native.so',2);assert stack['engineering_pass']==1
  guard=R/'tests/fixtures/linux_crc_t10_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g0=json.loads(run(d/'guard'));assert g0=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':5,'guard_faults':2}
  out={'schema':'ordinary-crc-t10dif-supplied-values-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_original_generic_and_public_sha256':sha(exact),'original_table_all256_match_polynomial':True,'original_KUnit_file_sha256':sha(kt),'original_sequential_slice_sha256':sha(seq),'temporary_host_adapter_sha256':sha(host.encode()),'source_sha256':SOURCE,'object_sha256':ob,'elf_sha256':elf,'compiler_sha256':COMP,'original_KUnit_sequential_host_profiles':profiles,'additional_rows':len(rows),'additional_native_calls':len(rows),'additional_original_C_calls':len(rows)*3,'additional_transcript_sha256':stream.hexdigest(),'known_crc_123456789_seed0':0xd0db,'invalid_no_access':2,'null_empty_native_only':True,'compiled_wrong_poly_object':wo,'static_stack':stack,'actual_guard':g0,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Ordinary copied numerical bytes0..16384 and explicit u16 seed, exact original generic and public wrapper with generic alias, all256 original table entries independent bit math. Actual original sequential KUnit ordinary host part memory guard page; no actual storage/device integrity, security usage, architecture dispatch, IRQ/timing, kernel or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','seq_profiles':len(profiles),'additional_rows':len(rows),'stack_pass':1}))
if __name__=='__main__':main()
