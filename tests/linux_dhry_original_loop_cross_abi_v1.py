#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original local benchmark loop across i386 and SPARC32/64; target C not HIA."""
import argparse,hashlib,importlib.util,json,os,struct,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_dhry_supplied_scalar_native_v1.py';JOINT=R/'validation/native-linux-dhry-supplied-original-loop-joint-v1-20261224/report.json'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser()
 for name in ('providers-root','sparc-root','qemu-i386','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
 a=ap.parse_args();pr=a.providers_root.resolve();root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14'
 assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
 q={'i386':a.qemu_i386.resolve(),'sparc32':a.qemu_sparc.resolve(),'sparc64':a.qemu_sparc64.resolve()};pins={'i386':'3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443','sparc32':'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387','sparc64':'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'};assert all(sha(q[n].read_bytes())==pins[n] for n in q)
 assert sha(BASE.read_bytes())=='05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f' and sha(JOINT.read_bytes())=='c77374a8677ec046aa47d3940ea35030f333f343d18a96613203cb42064f93f1'
 baseline=json.loads(JOINT.read_bytes());expected=bytearray()
 for n in baseline['runs_per_profile']:
  expected+=struct.pack('<17I',n,5,1,65,66,1,0,2,17,1,0,1,18,5,13,7,1);vals=[0]*2550;vals[8]=7;vals[9]=7;vals[38]=8;vals[50+8*50+7]=n+10;vals[50+8*50+8]=8;vals[50+8*50+9]=8;vals[50+28*50+8]=7;expected+=struct.pack('<2550I',*vals)
  for s in (b'DHRYSTONE PROGRAM, SOME STRING',b'DHRYSTONE PROGRAM, SOME STRING',b"DHRYSTONE PROGRAM, 1'ST STRING",b"DHRYSTONE PROGRAM, 2'ND STRING"):expected+=s.ljust(31,b'\0')
 assert all(p['transcript_sha256']==sha(expected) and p['transcript_bytes']==len(expected) for p in baseline['profiles'])
 sp=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);h,orig1,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b'typedef enum {'):h.index(b'extern int Int_Glob;')]
 prod=b'\n'.join([m.body(orig2,x) for x in (b'static Boolean Func_3(',b'void Proc_6(',b'void Proc_7(',b'void Proc_8(',b'Enumeration Func_1(',b'Boolean Func_2(')]+[m.body(orig1,x) for x in (b'static void Proc_3(',b'static void Proc_1(',b'static void Proc_2(',b'static void Proc_4(',b'static void Proc_5(')])
 init=orig1[orig1.index(b'\tPtr_Glob->Ptr_Comp = Next_Ptr_Glob;'):orig1.index(b'\n\tpr_debug("Dhrystone Benchmark')]
 loop=orig1[orig1.index(b'\tfor (Run_Index = 1; Run_Index <= Number_Of_Runs; ++Run_Index) {'):orig1.index(b'\n\t/**************/\n\t/* Stop timer')]
 st=(pr/'tests/linux_reference/string_locked/lib/string.c').read_bytes();assert sha(st)=='708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497';strings=m.body(st,b'int strcmp(')+b'\n'+m.body(st,b'char *strcpy(')
 assert sha(prod)==baseline['original_helper_bodies_sha256'] and sha(init)==baseline['original_init_sha256'] and sha(loop)==baseline['exact_original_loop_sha256'] and sha(strings)==baseline['original_strcpy_strcmp_sha256']
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);fixture=R/'tests/fixtures/linux_dhry_values_v1/benchmark_cross.c';(d/'host.c').write_bytes(fixture.read_bytes())
  for n,b in [('types.inc',decl),('original_init.inc',init),('original_loop.inc',loop),('original_helpers.inc',prod),('original_string.inc',strings)]:(d/n).write_bytes(b+b'\n')
  env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
  profiles=[]
  for target,width in [('i386',32),('sparc32',32),('sparc64',64)]:
   cc='cc' if target=='i386' else gcc;ee=None if target=='i386' else env
   flags=[f'-m{width}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={width}']+([] if target=='i386' else ['-mcpu='+('v8' if width==32 else 'v9')])
   for name,opt,neg in [('O0',['-O0'],0),('O2',['-O2'],0),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],0),('wrong_expected',['-O2'],1)]:
    obj=f'{target}-{name}.o';exe=f'{target}-{name}'
    run(cc,*flags,*opt,f'-DWRONG_EXPECTED={neg}','-c','host.c','-o',obj,cwd=d,env=ee);run(cc,*flags,obj,'-o',exe,cwd=d,env=ee)
    hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if width==32 else 'ELF64') in hdr
    assert ('Intel 80386' in hdr and 'little endian' in hdr) if target=='i386' else (('Sparc' in hdr or 'SPARC' in hdr) and 'big endian' in hdr)
    p=subprocess.run([str(q[target]),str(d/exe)],capture_output=True);assert p.returncode==(2 if neg else 0),(target,name,p.returncode,p.stderr)
    profiles.append({'target':target,'width':width,'profile':name,'exit':p.returncode,'object_sha256':sha((d/obj).read_bytes()),'elf_sha256':sha((d/exe).read_bytes())})
  out={'schema':'ordinary-dhry-original-loop-cross-ABI-v1','status':'PASS','baseline_joint_receipt_sha256':sha(JOINT.read_bytes()),'original_files':m.PINS,'qemu_pins':pins,'sparc_gcc_sha256':sha(gcc.read_bytes()),'host_fixture_sha256':sha(fixture.read_bytes()),'actual_original_profiles':profiles,'expected_full_LP64_HIA_transcript_sha256':sha(expected),'expected_full_transcript_bytes':len(expected),'original_loop_sha256':sha(loop),'actual_target_positive_profiles':9,'actual_target_negative_controls':3,'iterations_per_profile':sum(baseline['runs_per_profile']),'scope':'Actual original C fixed synthetic benchmark inner loop running on i386, SPARC32 and SPARC64 genuine compiled ELF under pinned QEMU user mode. Full numeric field, every array cell, full fixed strings and symbolic peer relation checked in-target. Independently reconstructed full little-endian expected representation equals prior original/HIA host transcript; targets return explicit success/failure, not a target raw transcript or HIA cross-arch. No actual Linux allocator/time/kernel state.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','positive_profiles':9,'negative_controls':3,'iterations_per_profile':out['iterations_per_profile']}))
if __name__=='__main__':main()
