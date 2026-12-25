#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original generic CRC32 LE/BE/C copied values, actual prior byte provider graph."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];REF=R/'tests/linux_reference/crc32_values_locked'
PINS={'lib/crc/crc32-main.c':('fbb90c9006e5e4aa85260ffe152722859ac85869','83cf1aab62cf8a05e352fb4acc1fa8cda514ebd4f5601c95e42fa9126a7fb2cb'),'lib/crc/gen_crc32table.c':('9a7f31658e3554f386ccc2b90fb99694203469d4','b2d4fe27ca5ae1cdd14bc3fc2919b62568817dd9dccd9da8a35b41a24f3df3fe'),'include/linux/crc32poly.h':('ccab711295fab8d78f9c1dae81dc553dad9ce3a9','c977dc568f0d746b6184dd1230cc922fd1a300c6813892f40b3a2efffd76c92f'),'include/linux/crc32.h':('da78b215ff2e9365188cf6318c111163c0c7af32','1e9d1d38fecd017f477975f5da59a6ae6c81e9b55274c33dc1f39302ac6ce9ca')}
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='78e734c1956f3994f90bfbf433902e80add5fa0bd72a869f71892f54435a9b34';OBJ='887686de21ff3099eddbd98f28dea170807e899d86e34c25cc2fb4e706b158c3';BAD=1<<63;MASK=(1<<32)-1
PROVIDERS={'linux_blk_crc32_le_byte_scalar_v1':('b0f344c3d8df6a55280b976fb74d62fef462f762','8f7a3610827c5d93cb7dc2c8716be076479070448a96e0ecbfb6990369cfc20e','1b2c4f5ee1371b287f2c2ffad10d6e5bbf6ceda15106d31ac0f9b711d5680e53'),'linux_crc32_be_c_byte_values_v1':('186471a1e6a7a863a354871e8baa240952ee92b9','b547a847a704a09c8fdb4675447080e72e2f4dba8eb228b29ac66db2dad15a49','886ed74a92d549299003f3dbff20ec8b414097150485d741ec4575bc6a9b42cc')}
NAMES=['crc32_le','crc32_be','crc32c']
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
 p=(0xedb88320,0x04c11db7,0x82f63b78)[mode];v=s
 for x in data:
  if mode==1:
   v^=x<<24
   for _ in range(8):v=((v<<1)&MASK)^(p if v&0x80000000 else 0)
  else:
   v^=x
   for _ in range(8):v=(v>>1)^(p if v&1 else 0)
 return v
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','provider-le-root','provider-extra-root','prng-root','crc47-root','basis-le-source','basis-extra-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 c,g,poly,h=(orig(p) for p in PINS)
 generics=b'\n'.join(body(c,b'static inline u32 __maybe_unused\n'+n.encode()+b'_base(') for n in NAMES)
 maps=b'\n'.join(x for x in c.splitlines() if x.startswith(b'#define crc32') and b'_arch' in x);assert len(maps.splitlines())==3
 wrappers=b'\n'.join(body(c,b'u32 '+n.encode()+b'(') for n in NAMES);exact=generics+b'\n'+maps+b'\n'+wrappers
 kt=(a.crc47_root/'tests/linux_reference/crc47_values_locked/lib/crc/tests/crc_kunit.c').read_bytes();assert sha(kt)=='89612b6fa9b63a63a0d8ae8826812c6210dacbe9a914bd06d3dbc326f3fc41c9'
 fixture=(a.crc47_root/'tests/fixtures/linux_crc47_values_v1/crc7_sequential.c').read_bytes();assert sha(fixture)=='48ee365db4cb5718487f160cde5aad459c6c7a7e2c5a6bf6c43376b34e6f7c35'
 pr=a.prng_root/'tests/linux_reference/taus113_values_locked';p1=(pr/'lib/random32.c').read_bytes();p2=(pr/'include/linux/prandom.h').read_bytes();assert sha(p1)=='fe8a3f3006001da36b4eed8a4ecb39e51a2afd8a29b9b1bf00c7f91e1daffb48' and sha(p2)=='6ea0da29077c11c6343c7713bbab3c3357d1bc004f2554bb8eb7f9dbe7c505e2'
 prng=b'\n'.join([body(p2,b'static inline u32 __seed('),body(p2,b'static inline void prandom_seed_state('),body(p1,b'u32 prandom_u32_state('),body(p1,b'void prandom_bytes_state(')])
 decl=kt[kt.index(b'struct crc_variant {'):kt.index(b'static u32 rand32')]
 common=b'\n'.join(body(kt,m) for m in (b'static u32 rand32(',b'static u64 rand64(',b'static u64 crc_mask(',b'static u64 crc_ref(',b'static u64 generate_random_initial_crc(',b'static size_t generate_random_length('))
 loop=kt[kt.index(b'static void crc_test('):kt.index(b'\n\tcrc_interrupt_context_test(test, v);')]+b'\n}\n'
 src=(R/'src/linux_crc32_basis_inline_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE
 oldsrc=(R/'src/linux_crc32_supplied_values_v1.hepta').read_bytes();assert sha(oldsrc)=='11a6b363dc1853b8ab6926d789c9c0c32ae0b1bfb4c3b818f6ab2dd74170fd00'
 le=a.basis_le_source.read_bytes();be=a.basis_extra_source.read_bytes();assert sha(le)=='1a3d1f607a510ce3696e9ed0888e2797868b8cff084a2879a6c4d171d61158a8' and sha(be)=='bf9f5bc76c3392ed79ed2a70a5e06527bd27fcec093b7a30f0753325846c2a5f'
 reconstructed=oldsrc.decode();providers_text={}
 for text in (le.decode(),be.decode()):
  for match in re.finditer(r'(?ms)^fn (\w+)\((.*?)\) -> .*?^block start\(.*?\)\n(.*?)^end\n',text):providers_text[match.group(1)]=(match.group(2),match.group(3))
 for name,(params,providerbody) in providers_text.items():
  needle='  val:u32 = call(s_crc,b) {"function":"'+name+'"}';assert reconstructed.count(needle)==1
  lines=providerbody.splitlines();assert lines[-1]=='  ret(result)'
  defs=[re.match(r'  (\w+):',line).group(1) for line in lines[:-1]];mp={key:'inl_'+key for key in defs};mp[params.split(':')[0]]='s_crc';mp['octet']='b';mp['result']='val'
  inline='\n'.join(re.sub(r'\b('+'|'.join(map(re.escape,sorted(mp,key=len,reverse=True)))+r')\b',lambda m:mp[m.group()],line) for line in lines[:-1])
  reconstructed=reconstructed.replace(needle,inline)
 reconstructed='\n'.join(line for line in reconstructed.splitlines() if not line.startswith('import '))+'\n';assert reconstructed.encode()==src
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/'lib/crc').mkdir(parents=True);(d/'include/linux').mkdir(parents=True);(d/'include/generated').mkdir(parents=True)
  (d/'lib/crc/gen_crc32table.c').write_bytes(g);(d/'include/linux/crc32poly.h').write_bytes(poly);(d/'include/generated/autoconf.h').write_bytes(b'')
  run('cc','-std=c11','-O2','-ffile-prefix-map='+str(d)+'=.','lib/crc/gen_crc32table.c','-o','generator',cwd=d);tables=run(d/'generator')
  for mode,name in enumerate(('crc32table_le','crc32table_be','crc32ctable_le')):
   a0=tables.index(name.encode());end=tables.index(b'};',a0);vals=[int(v,16) for v in re.findall(rb'0x([0-9a-f]+)',tables[a0:end])];assert vals==[crc(bytes([i]),0,mode) for i in range(256)]
  pre=b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;typedef uint32_t u32;\n#define __maybe_unused\n#define ____cacheline_aligned\n'
  (d/'original.c').write_bytes(pre+tables+b'\n'+exact+b'\n')
  for name,b in [('prng.inc',prng),('types.inc',decl)]: (d/name).write_bytes(b+b'\n')
  (d/'crc32_body.inc').write_bytes(b'#define __maybe_unused\n#define ____cacheline_aligned\n'+tables+b'\n'+exact+b'\n')
  def compiled(b,name,want=None):
   ob=run(comp,input=b,env={'PATH':''});assert ob==run(comp,input=b,env={'PATH':''}) and (want is None or sha(ob)==want);o=d/(name+'.o');o.write_bytes(ob);return o
  own=compiled(src,'own',OBJ);rel=run('readelf','-Wr',own);assert rel.count(b'R_X86_64_PLT32')==0 and not run('nm','-u',own).strip()
  providers=[]
  for root,(name,pins) in zip((a.provider_le_root,a.provider_extra_root),PROVIDERS.items()):
   b=(root/'src'/(name+'.hepta')).read_bytes();assert (blob(b),sha(b))==pins[:2];providers.append(compiled(b,name,pins[2]))
  def link(name,objs):
   so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);l=ctypes.CDLL(str(so));ff=[]
   for n in NAMES:
    f=getattr(l,'native_linux_'+n+'_supplied_values_v1');f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;ff.append(f)
   return ff,sha(so.read_bytes())
  natives=[link('forward',[own,*providers]),link('reverse',[*providers[::-1],own])]
  misses=[]
  standalone,_=link('standalone',[own])
  for i in range(2):
   oldown=compiled(oldsrc,'old-own-'+str(i),'ad3b83a0b367d46c8304f0d96d6dcc09743940ad711487425598cb9136f51bf3')
   p=subprocess.run(['ld','-shared','--no-undefined',str(oldown),str(providers[1-i]),'-o',str(d/f'missing-{i}.so')],capture_output=True);assert p.returncode!=0;misses.append(p.returncode)
  refs=[];profiles=[];canonical={}
  for c_name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(c_name+'.so');run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.',*flags,'-shared','-fPIC',d/'original.c','-o',so);l=ctypes.CDLL(str(so));ff=[]
   for n in NAMES:
    f=getattr(l,n);f.argtypes=[ctypes.c_uint32,ctypes.c_void_p,ctypes.c_size_t];f.restype=ctypes.c_uint32;ff.append(f)
   refs.append(ff)
   for n in NAMES:
    n0=n.encode();wr=body(kt,b'static u64 '+n0+b'_wrapper(');variant=kt[kt.index(b'static const struct crc_variant crc_variant_'+n0):kt.index(b'static void '+n0+b'_benchmark(')]
    (d/'sequential.inc').write_bytes(common+b'\n'+loop+wr+b'\n'+variant+b'\n')
    host=fixture.decode().replace('crc7_be',n).replace('static u8 '+n+'(u8 crc','static u32 '+n+'(u32 crc').replace('if(v>255)abort();return (u8)v','if(v>4294967295ULL)abort();return (u32)v').replace('#include "crc7.inc"','#include "crc32_body.inc"')
    assert 'native_linux_'+n+'_supplied_values_v1' in host
    (d/'host.c').write_text(host)
    for q,order in [(0,'original'),(1,'forward'),(1,'reverse')]:
     exe=f'{n}-{c_name}-{order}';run('cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.','-I.',*flags,'-DHOST_NATIVE='+str(q),'host.c',*(['-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so'] if q else []),'-o',exe,cwd=d)
     out=run(d/exe);assert out.rstrip().endswith(b'SUMMARY 1000 0')
     if n not in canonical:canonical[n]=out
     else:assert out==canonical[n]
     profiles.append({'variant':n,'profile':exe,'actual_assertions':1000,'transcript_sha256':sha(out),'exit':0})
  rng=random.Random(20261224);rows=[(b'123456789',0),(b'123456789',MASK)]
  rows.extend((rng.randbytes(n),rng.getrandbits(32)) for n in range(1024))
  rows.extend((rng.randbytes(n),s) for n in [1024,1025,4095,4096,8191,8192,16383,16384] for s in (0,MASK))
  rows.extend((rng.randbytes(rng.randrange(4097)),rng.getrandbits(32)) for _ in range(192));stream=hashlib.sha256()
  for data,seed in rows:
   b=ctypes.create_string_buffer(b'\xa5'*16+data+b'\x73'*16,len(data)+32);p=ctypes.addressof(b)+16
   for mode in range(3):
    want=crc(data,seed,mode)
    for ff,_ in natives:assert ff[mode](p,len(data),seed)==want
    for ff in refs:assert ff[mode](seed,p,len(data))==want
    stream.update(struct.pack('<IIBI',len(data),seed,mode,want)+hashlib.sha256(data).digest())
   assert b.raw==b'\xa5'*16+data+b'\x73'*16
  ex=hashlib.sha256()
  for mode in range(3):
   for high in (0,*[1<<k for k in range(24)]):
    seed=high if mode==1 else high<<8
    for byte in range(256):
     data=bytes([byte]);want=crc(data,seed,mode);buf=ctypes.create_string_buffer(data,1)
     for ff,_ in natives:assert ff[mode](buf,1,seed)==want
     assert standalone[mode](buf,1,seed)==want
     for ff in refs:assert ff[mode](seed,buf,1)==want
     assert buf.raw==data;ex.update(struct.pack('<IIB',seed,want,byte))
  b=ctypes.create_string_buffer(b'A'*16,16)
  for ff,_ in natives:
   for f in ff:assert f(b,16385,0)==BAD and f(b,16,1<<32)==BAD and f(None,0,123)==123
  needle=b'inl_basis0:u64 = const() {"value":1996959894}';assert src.count(needle)==1
  wrong=compiled(src.replace(needle,b'inl_basis0:u64 = const() {"value":1996959895}'),'wrong-inline');wf,_=link('wrong',[wrong]);t=ctypes.create_string_buffer(b'\1',1);assert wf[0](t,1,0)!=crc(b'\1',0,0)
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);stack=[]
  for order in ('forward','reverse'):
   so=d/(order+'.so');sm.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'};st=sm.analyze(so,6);assert st['engineering_pass']==6;stack.append(st)
  guard=R/'tests/fixtures/linux_crc32_values_v1/guard.c';(d/'guard.c').write_bytes(guard.read_bytes());guards=[]
  for order in ('forward','reverse'):
   exe='guard-'+order;run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so','-o',exe,cwd=d)
   g0=json.loads(run(d/exe));assert g0=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':2};guards.append(g0)
  out={'schema':'ordinary-generic-crc32-basis-inline-supplied-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':PINS,'exact_generic_public_bodies_sha256':sha(exact),'actual_original_generator_table_sha256':sha(tables),'actual_original_generated_table_entries':768,'original_KUnit_file_sha256':sha(kt),'exact_original_sequential_loop_sha256':sha(loop),'source_sha256':SOURCE,'native_object_sha256':OBJ,'compiler_sha256':COMP,'fixed_provider_commit':'3ed9b3e2e9c4ff420921ebb4a224fc8384844328','provider_pins':PROVIDERS,'actual_PLT32_relocations':0,'old_provider_missing_exits':misses,'standalone_candidate_link_actual':True,'exact_source_inline_reconstruction':True,'additional_basis_state_byte_rows':19200,'additional_basis_native_calls':57600,'additional_basis_C_calls':57600,'additional_basis_transcript_sha256':ex.hexdigest(),'actual_linked_elf_sha256':[x[1] for x in natives],'missing_provider_exits':misses,'actual_sequential_KUnit_host_profiles':profiles,'additional_rows_per_algorithm':len(rows),'additional_native_calls':len(rows)*6,'additional_original_C_calls':len(rows)*9,'additional_transcript_sha256':stream.hexdigest(),'known_raw_crc_seed0':[crc(b'123456789',0,i) for i in range(3)],'malformed_no_access':12,'null_empty_native_only':6,'compiled_wrong_inline_basis_sha256':sha(wrong.read_bytes()),'static_stack_profiles':stack,'actual_guard_profiles':guards,'guard_source_sha256':sha(guard.read_bytes()),'prior_LE_special_numeric_wrapper':{'path':'src/linux_blk_efi_crc_v1.hepta','blob':'47aeea748a5ae7cd07cf790a169d5be1e5a41a52','scope':'prior independent fixed encoded seed/raw-and-complemented 0..512 supplied values, not a new generic original function here; no actual EFI use'},'scope':'Generic original CRC32 LE/BE/C values only, independent source-level inlining of three already reviewed basis scalar bodies, original range guards and actual original generator table. Old provider export objects still separately linked for joint evidence, no new wrapper dependency. Anonymous copied immutable bytes up to 16384 and explicit u32 seed. Original 1000-row sequential CRC test per variant/9 profiles on host actual input guard, no actual IRQ or timing, architecture dispatch, packet/network/real file, security/authentication or kernel production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','sequential_profiles':len(profiles),'additional_rows':len(rows),'stack_pass':6}))
if __name__=='__main__':main()
