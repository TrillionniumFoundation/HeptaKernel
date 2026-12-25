#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original CRC4 and CRC7 copied public numerical values with sequential upstream CRC7 tests."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/crc47_values_locked'
PINS={'lib/crc/crc4.c':('8e83fbe60bdc9929983bcb7961f9d7f02946e08a','e528fce63c5d5f6d9c7f799e42928d02e0ba6a60b40c1f4fd2cddc4a5ccef745'),'lib/crc/crc7.c':('46b95d7ac6ce0a3ce85392f4793393d29dde2c98','9f7d560bd9a699e0e6f45aa8846463ab0fba1f7d642195869001acd87abc5065'),'lib/crc/tests/crc_kunit.c':('9428cd913625367dc9a4cafe45d7744938df41c7','89612b6fa9b63a63a0d8ae8826812c6210dacbe9a914bd06d3dbc326f3fc41c9'),'include/linux/crc4.h':('bd2c90556a06b4f4f509743df46a52e74f55ab68','c1c88040086e8a27835c5516d673b5ea21d594152268b6be7ea17b0321732b84'),'include/linux/crc7.h':('61d34749e437ddebb819278409569ba736999270','906df5912afaa72fb825a1aaaf0ea6f701ac23a42d5981b1e7a225e95f0fea43')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='b6ee22ab8e47b13e79c9dcec6e4468b7d10c2af0316413ecf53166470f179f7d';OBJ='d05db8f5a8be38b14c348fd13ef189f946fac0ebe3f2fbd230f1d844bb0d73ea';BAD=1<<63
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
def ref7(v):
 for _ in range(8):v=((v<<1)&255)^(18 if v&128 else 0)
 return v
def crc7(b,s):
 for x in b:s=ref7(s^x)
 return s
def crc4(c,x,bits):
 x&=(1<<bits)-1
 for i in range(((bits+3)&~3)-4,-1,-4):
  v=c^((x>>i)&15)
  for _ in range(4):v=((v<<1)&15)^(7 if v&8 else 0)
  c=v
 return c
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--prng-root',required=True,type=Path);ap.add_argument('--crc4-source',required=True,type=Path);ap.add_argument('--crc4-proof',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();pr=a.prng_root.resolve();assert sha(comp.read_bytes())==COMP
 c4=orig('lib/crc/crc4.c');c7=orig('lib/crc/crc7.c');kt=orig('lib/crc/tests/crc_kunit.c');orig('include/linux/crc4.h');orig('include/linux/crc7.h')
 table4=c4[c4.index(b'static const uint8_t crc4_tab'):c4.index(b'/**\n * crc4 -')];table7=c7[c7.index(b'static const u8 crc7_be_syndrome_table'):c7.index(b'/**\n * crc7_be -')]
 vals=[int(x,16) for x in re.findall(rb'0x([0-9a-f]+)',table7)];assert len(vals)==256 and vals==[ref7(i) for i in range(256)]
 exact4=table4+body(c4,b'uint8_t crc4(');exact7=table7+body(c7,b'u8 crc7_be(')
 t=pr/'tests/linux_reference/taus113_values_locked';p1=(t/'lib/random32.c').read_bytes();p2=(t/'include/linux/prandom.h').read_bytes()
 assert sha(p1)=='fe8a3f3006001da36b4eed8a4ecb39e51a2afd8a29b9b1bf00c7f91e1daffb48' and sha(p2)=='6ea0da29077c11c6343c7713bbab3c3357d1bc004f2554bb8eb7f9dbe7c505e2'
 prng=b'\n'.join([body(p2,b'static inline u32 __seed('),body(p2,b'static inline void prandom_seed_state('),body(p1,b'u32 prandom_u32_state('),body(p1,b'void prandom_bytes_state(')])
 decl=kt[kt.index(b'struct crc_variant {'):kt.index(b'static u32 rand32')]
 seq=b'\n'.join(body(kt,m) for m in (b'static u32 rand32(',b'static u64 rand64(',b'static u64 crc_mask(',b'static u64 crc_ref(',b'static u64 generate_random_initial_crc(',b'static size_t generate_random_length('))
 loop=kt[kt.index(b'static void crc_test('):kt.index(b'\n\tcrc_interrupt_context_test(test, v);')]+b'\n}\n'
 wrapper=body(kt,b'static u64 crc7_be_wrapper(');variant=kt[kt.index(b'static const struct crc_variant crc_variant_crc7_be'):kt.index(b'static void crc7_be_benchmark(')]
 seq+=b'\n'+loop+wrapper+b'\n'+variant
 src=(R/'src/linux_crc47_fold_block4_joint_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE
 oldsrc=(R/'src/linux_crc47_supplied_values_v1.hepta').read_bytes();assert sha(oldsrc)=='7f71d9216777e9a6698905c018dc3b269329fda1483f7644c4c3024c5a8d9299'
 c4src=a.crc4_source.read_bytes();c7src=(R/'src/linux_crc47_block4_supplied_values_v1.hepta').read_bytes();assert sha(c4src)=='9895d3311e77579c3c8585779c8ab52d12c849e6a42b56452e9f3cd35fd05d10' and sha(c7src)=='9025fc5810503d8ee28f2430cca3f5e3bcd1753119714c1394289b8cfb41b50b'
 f4=c4src[c4src.index(b'fn native_linux_crc4'):];f7=c7src[c7src.index(b'fn native_linux_crc7'):];assert src==c7src[:c7src.index(b'fn native_linux_crc4')]+f4+f7
 assert sha(a.crc4_proof.read_bytes())=='79ec058652116d412594562bd6b4d6dfb46622c005701458ac889e60f9677efe'
 sp=importlib.util.spec_from_file_location('independent_crc4_proof',a.crc4_proof);proof=importlib.util.module_from_spec(sp);sp.loader.exec_module(proof);groups=proof.rows();assert [len(g) for g in groups]==[5120,66560,131056,6144]
 lo=[ref7(i) for i in range(16)];hi=[ref7(i<<4) for i in range(16)];assert all(lo[i&15]^hi[i>>4]==vals[i] for i in range(256))
 def pack(xs):return sum(v<<(8*i) for i,v in enumerate(xs))
 assert [pack(x) for x in (lo[:8],lo[8:],hi[:8],hi[8:])]==[9109755412456149504,17220862107016528528,11433789292336656896,2030692744785473666]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;\n'+exact4+b'\n'+exact7+b'\n')
  fixture=R/'tests/fixtures/linux_crc47_values_v1/crc7_sequential.c';(d/'host.c').write_bytes(fixture.read_bytes())
  for name,b in [('prng.inc',prng),('types.inc',decl),('crc7.inc',exact7),('sequential.inc',seq)]:(d/name).write_bytes(b+b'\n')
  def native(b,name,pin=None):
   obj=run(comp,input=b,env={'PATH':''});assert obj==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(obj)==pin);o=d/(name+'.o');o.write_bytes(obj);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);l=ctypes.CDLL(str(so));f=l.native_linux_crc4_supplied_values_v1;g=l.native_linux_crc7_be_supplied_values_v1;f.argtypes=[ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;g.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];g.restype=ctypes.c_uint64;return f,g,sha(obj),sha(so.read_bytes())
  f,g,ob,elf=native(src,'native',OBJ);refs=[];profiles=[];canonical=None
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so);l=ctypes.CDLL(str(so));x=l.crc4;y=l.crc7_be;x.argtypes=[ctypes.c_uint8,ctypes.c_uint64,ctypes.c_int];x.restype=ctypes.c_uint8;y.argtypes=[ctypes.c_uint8,ctypes.c_void_p,ctypes.c_size_t];y.restype=ctypes.c_uint8;refs.append((x,y))
   for q in (0,1):
    exe=f'seq-{name}-{q}';run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.','-I.',*flags,'-DHOST_NATIVE='+str(q),'host.c',*(['-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so'] if q else []),'-o',exe,cwd=d)
    out=run(d/exe);assert out.rstrip().endswith(b'SUMMARY 1000 0')
    if canonical is None:canonical=out
    else:assert out==canonical
    profiles.append({'profile':exe,'actual_assertions':1000,'transcript_sha256':sha(out),'exit':0})
  rng=random.Random(20261224);rows4=[(c,bits,x) for c in range(16) for bits in range(64) for x in (0,1,(1<<64)-1,0x123456789abcdef0,rng.getrandbits(64))]
  rows7=[(bytes([i]),0) for i in range(256)]+[(rng.randbytes(n),rng.randrange(256)) for n in [0,1,2,7,8,9,63,64,65,4095,4096,16383,16384]]+[(rng.randbytes(rng.randrange(4097)),rng.randrange(256)) for _ in range(512)]
  st=hashlib.sha256()
  for c,bits,x in rows4:
   want=crc4(c,x,bits);assert f(c,x,bits)==want
   for p,q in refs:assert p(c,x,bits)==want
   st.update(struct.pack('<BBQB',c,bits,x,want))
  for b,s in rows7:
   want=crc7(b,s);raw=b'\xa5'*16+b+b'\x73'*16;buf=ctypes.create_string_buffer(raw,len(raw));p=ctypes.addressof(buf)+16;assert g(p,len(b),s)==want
   for x,y in refs:assert y(s,p,len(b))==want
   assert buf.raw==raw;st.update(struct.pack('<IBB',len(b),s,want)+hashlib.sha256(b).digest())
  exhaustive=hashlib.sha256()
  for seed in range(256):
   for byte in range(256):
    b=bytes([byte]);buf=ctypes.create_string_buffer(b,1);want=ref7(seed^byte)
    assert g(buf,1,seed)==want and all(y(seed,buf,1)==want for _,y in refs) and buf.raw==b
    exhaustive.update(bytes([seed,byte,want]))
  ex4=hashlib.sha256()
  for seed in range(256):
   for pos4 in range(4):
    for byte in range(256):
     b=bytearray(4);b[pos4]=byte;raw=bytes(b);buf=ctypes.create_string_buffer(raw,4);want=crc7(raw,seed)
     assert g(buf,4,seed)==want and all(y(seed,buf,4)==want for _,y in refs) and buf.raw==raw
     ex4.update(bytes([seed,pos4,byte,want]))
  fold_ex=hashlib.sha256()
  for group in groups:
   for c,x,bits,want in group:
    assert f(c,x,bits)==want and all(p(c,x,bits)==want for p,_ in refs)
    fold_ex.update(struct.pack('<BBQB',c,bits,x,want))
  bad4=[(16,0,4),(0,0,64),(0,0,(1<<64)-1)];assert all(f(*x)==BAD for x in bad4)
  p=ctypes.create_string_buffer(1);assert g(p,16385,0)==BAD and g(p,1,256)==BAD and g(None,0,0)==0
  (d/'ub.c').write_text('#include <stdint.h>\nextern uint8_t crc4(uint8_t,uint64_t,int);\nint main(void){return crc4(0,0,64);}\n');run('cc','-O2','-fsanitize=undefined','-fno-sanitize-recover=all','-ffile-prefix-map='+str(d)+'=.','ub.c','original.c','-o','ub',cwd=d);u=subprocess.run([str(d/'ub')],capture_output=True);assert u.returncode!=0 and b'shift exponent 64' in u.stderr
  needle=b'q0_tl0:u64 = const() {"value":1302699280813524480}';assert src.count(needle)==1;wf,wg,wo,we=native(src.replace(needle,b'q0_tl0:u64 = const() {"value":1302699280813524736}'),'wrong-block');p=ctypes.create_string_buffer(b'\1\0\0\0',4);assert wg(p,4,0)!=crc7(b'\1\0\0\0',0)
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_crc4_supplied_values_v1','native_linux_crc7_be_supplied_values_v1'};stack=sm.analyze(d/'native.so',2);assert stack['engineering_pass']==2
  guard=R/'tests/fixtures/linux_crc47_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
  g0=json.loads(run(d/'guard'));assert g0=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':8,'guard_faults':2}
  report={'schema':'ordinary-crc4-fold-crc7-block4-joint-supplied-values-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_crc4_sha256':sha(exact4),'exact_crc7_sha256':sha(exact7),'original_crc7_table_all_256_matches_bit_math':True,'original_prng_source_pins':[sha(p1),sha(p2)],'original_prng_bodies_sha256':sha(prng),'exact_sequential_KUnit_slice_sha256':sha(seq),'original_sequential_profiles':profiles,'original_IRQ_context_test':'NOT_RUN','original_performance_benchmark':'NOT_RUN','source_sha256':SOURCE,'object_sha256':ob,'elf_sha256':elf,'compiler_sha256':COMP,'additional_crc4_rows':len(rows4),'additional_crc7_rows':len(rows7),'additional_original_C_calls':3*(len(rows4)+len(rows7)),'additional_native_calls':len(rows4)+len(rows7),'additional_transcript_sha256':st.hexdigest(),'invalid_native_controls':len(bad4)+2,'strict_original_crc4_64_shift_control':{'exit':u.returncode,'diagnostic':u.stderr.decode()},'compiled_wrong_crc7_block4':wo,'additional_exhaustive_block_position_seed_rows':262144,'additional_exhaustive_block_native_calls':262144,'additional_exhaustive_block_C_calls':3*262144,'additional_exhaustive_block_transcript_sha256':ex4.hexdigest(),'crc4_fold_source_exact_independent_candidate':True,'crc7_block4_source_exact_independent_candidate':True,'crc4_fold_function_sha256':sha(f4),'crc7_block4_function_sha256':sha(f7),'crc4_additional_independent_rows':sum(map(len,groups)),'crc4_additional_native_calls':sum(map(len,groups)),'crc4_additional_original_C_calls':3*sum(map(len,groups)),'crc4_additional_transcript_sha256':fold_ex.hexdigest(),'crc7_linear_decomposition_all_256':True,'additional_exhaustive_one_byte_seed_rows':65536,'additional_exhaustive_native_calls':65536,'additional_exhaustive_C_calls':3*65536,'additional_exhaustive_transcript_sha256':exhaustive.hexdigest(),'static_stack':stack,'actual_guard':g0,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Independent exact composition of previously reviewed CRC4 scalar fold and CRC7 four-byte linear block candidate only; CRC4 bits0..63 (original shift64 UB), CRC7 exact explicit copied bytes0..16384 and raw starting byte preserving original left aligned contract behavior. Original sequential 1000-row test body under actual host guard page, exact deterministic original supplied PRNG algorithm and C reference, IRQ and kernel timer excluded; no actual packets, real device, authentication/security or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','original_sequential_profiles':len(profiles),'additional_crc4':len(rows4),'additional_crc7':len(rows7),'stack_pass':2}))
if __name__=='__main__':main()
