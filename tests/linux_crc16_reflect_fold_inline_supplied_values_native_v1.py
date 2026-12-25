#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original ordinary CRC16/CCITT/ITU-T copied numeric bytes, actual byte-provider reuse."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/crc16_values_locked'
PINS={'lib/crc/crc16.c':('931660a8cbaaa2261987cd6a8ea32338ea034319','e2916771fef3d5a2bc6ae18740dffb2ded44e1e08e117a9c7d4b8bd27cd45fda'),'lib/crc/crc-ccitt.c':('f8692c3de101a65bf711bed9abe90c3fcfc25a1c','43f8a5343521c239c53635eb4d29d4514e0cb3836facb8515812087aed3b6d6d'),'lib/crc/crc-itu-t.c':('6e413a290f54f53c6ec327af86d6ae6f903cd108','7e49b43033e98b436c53273d528ffb89839a881da27386a8b0d0336048dbfa3e'),'include/linux/crc16.h':('b861d969b161c859f0d417b3d6d81dc3e489e5b8','2640c4c08fd1740522014dd862d56e5e88281c7a9225b69eb2eccc37f61cf5e6'),'include/linux/crc-ccitt.h':('cd4f420231bab97e8c90b5e2490edbe566fc04c9','f35942e1409e4315e22f3664a9e4ada4b3a9c6762091279de9b0129dd500867f'),'include/linux/crc-itu-t.h':('2f991a427aded803da2bf7365662e18eb76451a3','52c39a25363812428ad3ec2e441690ea12b7bcb9e63874077919682b86f9b9d7')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='22e607f228eb7faeecaad9dd2062acc4f7355a716c827d29614fb6c971de17ae';OBJ='56e686d22cbc7ac28892a9b3a6f2a8a6c4d7db62282674c12e5ec6a46b0e1c40';BAD=1<<63
PROVIDER=('8283425ba06790c37bfb20f9758d8ea9219fbbb272922086674f8ca2a12df57c','7cfcfb84bb89c7b097bf7a6559d60705558c7b7fa4407a260088275716ba63ce')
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
def crc(data,s,mode):
 # Compute the polynomial reference tables independently, then fold bytes.
 p=(0xa001,0x8408,0x1021)[mode];v=s
 for x in data:
  if mode==2:
   v^=x<<8
   for _ in range(8):v=((v<<1)&65535)^(p if v&32768 else 0)
  else:
   v^=x
   for _ in range(8):v=(v>>1)^(p if v&1 else 0)
 return v
def main():
 ap=argparse.ArgumentParser()
 for name in ('compiler','provider-root','prng-root','crc47-root','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c16,ccitt,itu,h16,hcc,hitu=(orig(p) for p in PINS)
 exact=[]
 for file,table_start,fn,hd,inline in [(c16,b'static const u16 crc16_table',b'u16 crc16(',None,None),(ccitt,b'u16 const crc_ccitt_table',b'u16 crc_ccitt(',hcc,b'static inline u16 crc_ccitt_byte('),(itu,b'const u16 crc_itu_t_table',b'u16 crc_itu_t(',hitu,b'static inline u16 crc_itu_t_byte(')]:
  at=file.index(table_start);end=file.index(b'};',at)+2;table=file[at:end];exact.append(table+b'\n'+(body(hd,inline)+b'\n' if hd else b'')+body(file,fn))
 cbody=b'\n'.join(exact)
 kt=(a.crc47_root/'tests/linux_reference/crc47_values_locked/lib/crc/tests/crc_kunit.c').read_bytes();assert sha(kt)=='89612b6fa9b63a63a0d8ae8826812c6210dacbe9a914bd06d3dbc326f3fc41c9'
 original_fixture=(a.crc47_root/'tests/fixtures/linux_crc47_values_v1/crc7_sequential.c').read_bytes();assert sha(original_fixture)=='48ee365db4cb5718487f160cde5aad459c6c7a7e2c5a6bf6c43376b34e6f7c35'
 host=original_fixture.decode().replace('typedef uint8_t u8;','typedef uint8_t u8;typedef uint16_t u16;').replace('crc7_sequential','crc16_sequential').replace('crc7_be','crc16').replace('static u8 crc16(u8 crc','static u16 crc16(u16 crc').replace('if(v>255)abort();return (u8)v','if(v>65535)abort();return (u16)v').replace('#include "crc7.inc"','#include "crc16.inc"')
 assert 'native_linux_crc16_supplied_values_v1' in host and 'crc16_test(&t)' in host
 pr=a.prng_root/'tests/linux_reference/taus113_values_locked';p1=(pr/'lib/random32.c').read_bytes();p2=(pr/'include/linux/prandom.h').read_bytes()
 assert sha(p1)=='fe8a3f3006001da36b4eed8a4ecb39e51a2afd8a29b9b1bf00c7f91e1daffb48' and sha(p2)=='6ea0da29077c11c6343c7713bbab3c3357d1bc004f2554bb8eb7f9dbe7c505e2'
 prng=b'\n'.join([body(p2,b'static inline u32 __seed('),body(p2,b'static inline void prandom_seed_state('),body(p1,b'u32 prandom_u32_state('),body(p1,b'void prandom_bytes_state(')])
 decl=kt[kt.index(b'struct crc_variant {'):kt.index(b'static u32 rand32')]
 seq=b'\n'.join(body(kt,m) for m in (b'static u32 rand32(',b'static u64 rand64(',b'static u64 crc_mask(',b'static u64 crc_ref(',b'static u64 generate_random_initial_crc(',b'static size_t generate_random_length('))
 loop=kt[kt.index(b'static void crc_test('):kt.index(b'\n\tcrc_interrupt_context_test(test, v);')]+b'\n}\n';wrapper=body(kt,b'static u64 crc16_wrapper(');variant=kt[kt.index(b'static const struct crc_variant crc_variant_crc16'):kt.index(b'static void crc16_benchmark(')];seq+=b'\n'+loop+wrapper+b'\n'+variant
 src=(R/'src/linux_crc16_reflect_fold_inline_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE
 oldsrc=(R/'src/linux_crc16_supplied_values_v1.hepta').read_bytes();assert sha(oldsrc)=='e321f054105cfac724f4dd5cee179474eaac66a2c97f0562f90241c1eba0a3e0' and src[:src.index(b'block reflect(')]==oldsrc[:oldsrc.index(b'block reflect(')] and src[src.index(b'block other('):]==oldsrc[oldsrc.index(b'block other('):oldsrc.index(b'fn modbus_step(')]
 def fold(v):
  lo=v&255;hi=v>>8;p=lo^(lo>>4);p^=p>>2;p^=p>>1;p&=1
  return hi^(((lo^(lo<<1))&255)<<6)^((p^(lo>>7))<<14)^((p<<15)|p)
 assert all(fold(v)==crc(bytes([0]),v,0) for v in range(65536))
 pb=(a.provider_root/'src/linux_crc16_byte_values_v1.hepta').read_bytes();assert sha(pb)==PROVIDER[0] and blob(pb)=='22f12536047d26305ea7fe13584d01827b393d59'
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'original.c').write_bytes(b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;typedef uint16_t u16;\n'+cbody+b'\n');(d/'host.c').write_text(host)
  for n,b in [('prng.inc',prng),('types.inc',decl),('crc16.inc',exact[0]),('sequential.inc',seq)]:(d/n).write_bytes(b+b'\n')
  def compiled(b,name,pin=None):
   obj=run(comp,input=b,env={'PATH':''});assert obj==run(comp,input=b,env={'PATH':''}) and (pin is None or sha(obj)==pin);p=d/(name+'.o');p.write_bytes(obj);return p
  own=compiled(src,'own',OBJ);provider=compiled(pb,'provider',PROVIDER[1]);rel=run('readelf','-Wr',own);assert rel.count(b'R_X86_64_PLT32')==2 and b'native_linux_crc_ccitt_byte_value_v1' in rel and b'native_linux_crc_itu_t_byte_value_v1' in rel
  names=['crc16','crc_ccitt','crc_itu_t']
  def link(name,objs):
   so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);l=ctypes.CDLL(str(so));ff=[]
   for n in names:
    f=getattr(l,'native_linux_'+n+'_supplied_values_v1');f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;ff.append(f)
   return ff,sha(so.read_bytes())
  natives=[link('forward',[own,provider]),link('reverse',[provider,own])]
  missing=subprocess.run(['ld','-shared','--no-undefined',str(own),'-o',str(d/'missing.so')],capture_output=True);assert missing.returncode!=0
  refs=[];profiles=[];canonical=None
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so);l=ctypes.CDLL(str(so));ff=[]
   for n in names:
    f=getattr(l,n);f.argtypes=[ctypes.c_uint16,ctypes.c_void_p,ctypes.c_size_t];f.restype=ctypes.c_uint16;ff.append(f)
   refs.append(ff)
   for q,order in [(0,'original'),(1,'forward'),(1,'reverse')]:
    exe=f'seq-{name}-{order}';run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.','-I.',*flags,'-DHOST_NATIVE='+str(q),'host.c',*(['-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so'] if q else []),'-o',exe,cwd=d)
    out=run(d/exe);assert out.rstrip().endswith(b'SUMMARY 1000 0')
    if canonical is None:canonical=out
    else:assert out==canonical
    profiles.append({'profile':exe,'actual_assertions':1000,'transcript_sha256':sha(out),'exit':0})
  rng=random.Random(20261224);rows=[(b'123456789',0)]
  assert [crc(rows[0][0],0,i) for i in range(3)]==[0xbb3d,0x2189,0x31c3]
  rows.extend((rng.randbytes(n),rng.randrange(65536)) for n in range(1024))
  rows.extend((rng.randbytes(n),s) for n in [1024,1025,2047,2048,4095,4096,8191,8192,16383,16384] for s in (0,65535))
  rows.extend((rng.randbytes(rng.randrange(4097)),rng.randrange(65536)) for _ in range(256))
  stream=hashlib.sha256()
  for data,seed in rows:
   b=ctypes.create_string_buffer(b'\xa5'*16+data+b'\x73'*16,len(data)+32);p=ctypes.addressof(b)+16
   for i in range(3):
    want=crc(data,seed,i)
    for ff,_ in natives:assert ff[i](p,len(data),seed)==want
    for ff in refs:assert ff[i](seed,p,len(data))==want
    stream.update(struct.pack('<IH BH',len(data),seed,i,want)+hashlib.sha256(data).digest())
   assert b.raw==b'\xa5'*16+data+b'\x73'*16
  exhaustive=hashlib.sha256();z=ctypes.create_string_buffer(bytes([0]),1)
  for v in range(65536):
   want=fold(v)
   for ff,_ in natives:assert ff[0](z,1,v)==want
   for ff in refs:assert ff[0](v,z,1)==want
   assert z.raw==bytes([0]);exhaustive.update(struct.pack('<HH',v,want))
  b=ctypes.create_string_buffer(b'X'*16,16)
  for ff,_ in natives:
   for f in ff:assert f(b,16385,0)==BAD and f(b,16,65536)==BAD and f(None,0,123)==123
  needle=b'fold_fourteen:u64 = const() {"value":14}';assert src.count(needle)==1;wrong=compiled(src.replace(needle,b'fold_fourteen:u64 = const() {"value":13}'),'wrong');ww,_=link('wrong',[wrong,provider]);p=ctypes.create_string_buffer(b'\1',1);assert ww[0](p,1,0)!=crc(b'\1',0,0)
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);stack=[]
  for order in ('forward','reverse'):
   so=d/(order+'.so');sm.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'};st=sm.analyze(so,6);assert st['engineering_pass']==5;stack.append(st)
  guard=R/'tests/fixtures/linux_crc16_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());guards=[]
  for order in ('forward','reverse'):
   exe='guard-'+order;run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so','-o',exe,cwd=d)
   g=json.loads(run(d/exe));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':2};guards.append(g)
  out={'schema':'ordinary-crc16-reflect-fold-inline-ccitt-itu-supplied-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_three_original_bodies_sha256':sha(cbody),'original_crc_kunit_sha256':sha(kt),'original_sequential_slice_sha256':sha(seq),'temporary_crc16_host_adapter_sha256':sha(host.encode()),'source_sha256':SOURCE,'object_sha256':OBJ,'compiler_sha256':COMP,'provider_commit':'5f1f6405a41854008b0ec53fae9d1bd1b89da013','provider_source_and_object':PROVIDER,'provider_typed_PLT32':2,'actual_two_linked_elf_sha256':[x[1] for x in natives],'missing_provider_exit':missing.returncode,'actual_KUnit_sequential_host_profiles':profiles,'IRQ_and_kernel_timing':'NOT_RUN','additional_rows_per_algorithm':len(rows),'additional_native_actual_calls':len(rows)*6,'additional_original_C_calls':len(rows)*9,'additional_transcript_sha256':stream.hexdigest(),'known_vectors':[0xbb3d,0x2189,0x31c3],'malformed_no_access':12,'null_empty_native_only':6,'compiled_wrong_fold_object':sha(wrong.read_bytes()),'unchanged_other_functions_source_bytes':True,'all_65536_reflected_mixed_values_python_math':True,'additional_exhaustive_mixed_rows':65536,'additional_exhaustive_native_calls':131072,'additional_exhaustive_C_calls':196608,'additional_exhaustive_transcript_sha256':exhaustive.hexdigest(),'static_stack_profiles':stack,'actual_guard_profiles':guards,'guard_source_sha256':sha(guard.read_bytes()),'scope':'Independent ordinary anonymous supplied reflected CRC16 fold candidate; copied byte lengths up to 16384, explicit 16-bit checksum seed, exact original CRC16/CCITT/ITU-T algorithm bodies and original inline tables, actual two preexisting canonical byte providers. Original CRC16 sequential host part 1000 tests/9 profiles, actual guard page, no actual IRQ/kernel timers/packets/security/system/file/production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','seq_profiles':len(profiles),'additional_rows':len(rows),'stack_pass':5}))
if __name__=='__main__':main()
