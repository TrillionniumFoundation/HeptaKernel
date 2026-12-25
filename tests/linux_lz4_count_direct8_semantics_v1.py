#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact prior copied anonymous prefix rows, original local C and strict guarded replay."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
import linux_lz4_count_supplied_values_native_v1 as base
run=base.run;sha=base.sha
S='6ac6e08d2b312395f5c3d649ccd6a37abcdef6d88c0a7d20b36a491b3525280f';O='c7677f604d38be4876f8f4f21e53e06f3096f9c318bb7f34830539acbb74de3c';BAD=1<<63
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(base.BASE.read_bytes())=='74b0364dd9fc2c555ef4a2372e63579d66b931c534972e7d99875c0c75c3116e';sp=importlib.util.spec_from_file_location('scalar_ref',base.BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 prior=R/'validation/native-linux-lz4-count-supplied-values-v1-20261224/report.json';assert sha(prior.read_bytes())=='a245fb43105c4ac8eec6c1745a24d29bef565616c91af7c6a049f7285c8a66a9';pr=json.loads(prior.read_bytes());c,defs,h=(m.orig(p) for p in m.PINS);arch=defs[defs.index(b'#if defined(CONFIG_64BIT)'):defs.index(b'/*-************************************\n *\tConstants')];code=arch+b'\n'+b'\n'.join(m.body(defs,x) for x in (b'static FORCE_INLINE U16 LZ4_read16(',b'static FORCE_INLINE U32 LZ4_read32(',b'static FORCE_INLINE size_t LZ4_read_ARCH(',b'static FORCE_INLINE unsigned int LZ4_NbCommonBytes(',b'static FORCE_INLINE unsigned int LZ4_count('));assert sha(code)==pr['exact_original_excerpts_sha256']
 old=(R/'src/linux_lz4_count_supplied_values_v1.hepta').read_bytes();provider=(R/'src/linux_lz4_supplied_scalar_v1.hepta').read_bytes();src=(R/'src/linux_lz4_count_direct8_values_v1.hepta').read_bytes();assert sha(old)==base.SOURCE and sha(provider)==m.SOURCE and sha(src)==S;author=R/'tools/author_linux_lz4_count_direct8_values_v1.py';assert run(sys.executable,author,'--check').decode().strip()==S
 # Full original seed/case ordering, including boundary and alignment cases.
 rng=random.Random(20261224);rows=[(n,first,rng.getrandbits(32),n%8,first%8) for n in range(65) for first in {0,n//2,n}];rows.extend((n,first,rng.getrandbits(32),first%8,n%8) for n in [127,128,129,255,256,257,4095,4096] for first in [0,1,3,4,7,8,n-1,n]);rows.extend((n,rng.randrange(n+1),rng.getrandbits(32),rng.randrange(8),rng.randrange(8)) for n in [rng.randrange(4097) for _ in range(512)])
 records=b''.join(struct.pack('<IIIBBI',*r,r[1]) for r in rows);assert sha(records)==pr['independent_prefix_length_input_sha256'] and len(rows)==pr['rows_per_target']
 # The ordering theorem is independent of values: all first-difference positions for each width/order.
 for width in (4,8):
  for order in ('little','big'):
   for i in range(width+1):
    x=bytes(width);y=bytearray(x)
    if i<width:y[i]=255
    diff=int.from_bytes(x,order)^int.from_bytes(y,order)
    common=width if diff==0 else ((diff&-diff).bit_length()-1)//8 if order=='little' else (width*8-diff.bit_length())//8
    assert common==i
 dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st)
 with tempfile.TemporaryDirectory() as td:
  d=Path(td);(d/'parts.inc').write_bytes(code+b'\n');fixture=R/'tests/fixtures/linux_lz4_scalar_v1/count_target.c';assert sha(fixture.read_bytes())=='f05375817714e09f6f7cdad5e82e8457a7770e6ebf567bb3c301b725fa5481b8';(d/'host.c').write_bytes(fixture.read_bytes())
  def compile(name,s,os):
   b=run(comp,input=s,env={'PATH':''});assert b==run(comp,input=s,env={'PATH':''}) and sha(b)==os;o=d/(name+'.o');o.write_bytes(b);return o
  aold=compile('old',old,base.OBJ);anew=compile('direct',src,O);ap=compile('scalar',provider,m.OBJ);assert run('readelf','-Wr',aold).count(b'R_X86_64_PLT32')==1 and b'R_X86_64_PLT32' not in run('readelf','-Wr',anew)
  miss=subprocess.run(['ld','-shared','--no-undefined',str(aold),'-o',str(d/'missing.so')],capture_output=True);assert miss.returncode!=0
  def link(name,objects,fncount):
   so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);l=ctypes.CDLL(str(so));f=l.native_linux_lz4_count_supplied_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;st.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'};r=st.analyze(so,fncount);return f,so,r
  nprov=len(re.findall(rb'^fn ',provider,re.M));nold=len(re.findall(rb'^fn ',old,re.M));nnew=len(re.findall(rb'^fn ',src,re.M));old_profiles=[link('old-forward',[aold,ap],nold+nprov),link('old-reverse',[ap,aold],nold+nprov)];new_profiles=[link('direct-forward',[anew,ap],nnew+nprov),link('direct-reverse',[ap,anew],nnew+nprov),link('standalone',[anew],nnew)]
  assert [sha(x[1].read_bytes()) for x in old_profiles]==pr['actual_linked_elf_sha256'] and [x[2] for x in old_profiles]==pr['static_stack_profiles'];assert all(x[2]['engineering_hold']==0 and x[2]['engineering_pass']==(1 if i==2 else 5) for i,x in enumerate(new_profiles))
  for n,first,seed,o1,o2 in rows:
   x=bytes((seed+i*53+(i>>2)*17)%256 for i in range(n));y=bytearray(x)
   if first<n:y[first]^=1
   rawx=b'\xa5'*(16+o1)+x+b'\x73'*16;rawy=b'\xa5'*(16+o2)+y+b'\x73'*16;a0=ctypes.create_string_buffer(rawx,len(rawx));b0=ctypes.create_string_buffer(rawy,len(rawy))
   for f,_,_ in old_profiles+new_profiles:
    for profile in range(4):assert f(ctypes.addressof(a0)+16+o1,n,ctypes.addressof(b0)+16+o2,n,n,profile)==first
   assert a0.raw==rawx and b0.raw==rawy
  profiles=[]
  # Original exact x64 ordinary local C fixture; prior actual i386/SPARC records remain pinned, not presented as newly run.
  flags=['-m64','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.','-DTARGET_WIDTH=64',f'-DROWS={len(rows)}']
  for name,opt,neg in [('O0',['-O0'],0),('O2',['-O2'],0),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],0),('wrong_expected',['-O2'],1)]:
   data=bytearray(records)
   if neg:data[14]^=1
   (d/'rows.bin').write_bytes(data);obj=name+'.o';exe='host-'+name;run('cc',*flags,*opt,'-c','host.c','-o',obj,cwd=d);run('cc',*flags,obj,'-o',exe,cwd=d);p0=subprocess.run([str(d/exe)],capture_output=True);assert p0.returncode==(2 if neg else 0);profiles.append({'profile':name,'actual_exit':p0.returncode,'elf_sha256':sha((d/exe).read_bytes()),'object_sha256':sha((d/obj).read_bytes()),'input_sha256':sha(data)})
  p0=ctypes.create_string_buffer(bytes(8),8)
  for f,_,_ in new_profiles:
   for al,bl,n,profile in [(8,8,9,0),(7,8,8,0),(8,7,8,0),(8,8,4097,0),(8,8,8,4)]:assert f(p0,al,p0,bl,n,profile)==BAD
   assert f(None,0,None,0,0,0)==0
  # All 256 equal/mismatch masks for a full anonymous eight-byte group.
  for mask in range(256):
   av=ctypes.create_string_buffer(bytes(8),8);bv=ctypes.create_string_buffer(bytes(1 if mask>>i&1 else 0 for i in range(8)),8);want=next((i for i in range(8) if mask>>i&1),8)
   for profile in range(4):assert new_profiles[2][0](av,8,bv,8,8,profile)==want
  needle=b'g_eq0:bool = compare.eq(g_x0,g_y0)';assert src.count(needle)==1;wrong=run(comp,input=src.replace(needle,b'g_eq0:bool = compare.ne(g_x0,g_y0)'),env={'PATH':''});o=d/'wrong.o';o.write_bytes(wrong);so=d/'wrong.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);l=ctypes.CDLL(str(so));f=l.native_linux_lz4_count_supplied_values_v1;f.argtypes=new_profiles[0][0].argtypes;f.restype=ctypes.c_uint64;a0=ctypes.create_string_buffer(bytes(8),8);b0=ctypes.create_string_buffer(b'\1'+bytes(7),8);assert f(a0,8,b0,8,8,0)==8 and new_profiles[0][0](a0,8,b0,8,8,0)==0
  guard=R/'tests/fixtures/linux_lz4_scalar_v1/count_guard.c';assert sha(guard.read_bytes())=='675cfcc00902cfa0e443bdc4f551330005caf0b5971edce49dfd297389e0f51a';(d/'guard.c').write_bytes(guard.read_bytes());guards=[]
  for _,so,r in new_profiles:
   exe='guard-'+so.stem;run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe,cwd=d);g=json.loads(run(d/exe));assert g==pr['actual_guard_profiles'][0];guards.append(g)
  result={'schema':'ordinary-lz4-count-direct8-values-v1','additional_actual_group_mask_calls':1024,'status':'PASS_LOCAL_ANONYMOUS_PREFIX','prior_receipt_sha256':sha(prior.read_bytes()),'prior_cross_target_profiles_retained':pr['actual_original_target_profiles'],'fresh_exact_original_x64_profiles':profiles,'original_excerpts_sha256':sha(code),'source_sha256':S,'object_sha256':O,'compiler_sha256':m.COMP,'provider_source_object_unchanged':[m.SOURCE,m.OBJ],'original_missing_provider_actual_exit':miss.returncode,'candidate_external_PLT32':0,'candidate_linked_profiles':[{'elf_sha256':sha(x[1].read_bytes()),'static_stack':x[2]} for x in new_profiles],'actual_guard_profiles':guards,'input_transcript_sha256':sha(records),'rows':len(rows),'actual_old_native_calls':len(rows)*8,'actual_candidate_native_calls':len(rows)*12,'actual_fresh_original_C_calls':len(rows)*3,'actual_invalid_refusals':15,'actual_null_empty':3,'compiled_wrong_compare_object_sha256':sha(wrong),'proof_width_order_first_difference_positions':sum((w+1)*2 for w in (4,8)),'scope':'Only already scoped anonymous immutable copied local bytes, ordinary prefix length, original n<=4096/profile cap and refusal order preserved. Mathematical width/endian equivalence and every eight-byte mismatch mask; provider stays separately callable and old source untouched. No compressor/decompressor, raw file, actual pointer state, storage, security, network, device, kernel or production. Prior independent C i386/SPARC evidence retained, fresh run only x64 actual C, no new non-x64 HIA target inference.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':result['status'],'rows':len(rows),'actual_candidate_calls':result['actual_candidate_native_calls'],'fresh_C':result['actual_fresh_original_C_calls'],'guard_profiles':len(guards)}))
if __name__=='__main__':main()
