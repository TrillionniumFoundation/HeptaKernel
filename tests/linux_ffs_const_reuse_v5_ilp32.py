#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare complete anonymous scalar bit-scan profiles against original i386 C."""
import argparse, hashlib, json, subprocess, sys, tempfile
from pathlib import Path
import linux_bit_scan_ilp32_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
Q='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
PINS={
 'old':('linux_bit_scan_v1','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'),
 'new':('linux_ffs_onehot_stages_v3','ce0204948abb04e97f0d1b60a010e866e691002dcb6aa6fd735a6d2c87f9a145','3912e1ade3762949cf4039b4eb778e24ec493e31173b0fd8003cff9eed3871bd'),
 'v4':('linux_ffs_projection_elided_v4','f7c00583fc387ce13d1900d3a77567de21c32a1ced9c1dc57ad0ad31a0d0a0e6','3ca1f8b4ce14a5f32b0286a2efb593ebcfdfb5eb304228385a8424eb7ef4d20b'),
 'v5':('linux_ffs_const_reuse_v5','692a320c60ec2e5eb6b4930e78e3745ce7669ebbcaf54fe46c736b25544372f8','c9d51ec4e815b9682334a738a597cab97ece4143c54e192ac4fc00372e60305b')}
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b))
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','upstream-dir','report'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();c=a.compiler.resolve();q=a.qemu_i386.resolve()
 assert sha(c.read_bytes())==C and sha(q.read_bytes())==Q and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 b=(R/'docs/evidence/native-linux-bit-scan-ilp32-values-v1.json').read_bytes();assert sha(b)=='351362063cb30da1e8ee8acbcd498b8b3d6cee3fe692ee39c712ca204ca819c4';prior=json.loads(b)
 lockraw=(R/'compatibility/native-linux-bit-scan-ilp32-values-v1-source-lock.json').read_bytes();assert ident(lockraw)==prior['source_lock'];lock=json.loads(lockraw)
 old=lock['prior_source_lock'];origin=(R/old['path']).read_bytes();assert ident(origin)=={k:old[k] for k in ('bytes','sha256')}
 for row in json.loads(origin)['files']:
  b=(R/row['local_path']).read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256')} and git(b)==row['git_blob']
 row=lock['original_bitops'];b=(a.upstream_dir/'bitops.h').read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256')} and git(b)==row['git_blob']
 fix=R/'tests/fixtures/linux_bit_scan_ilp32_values_v1';ex=(fix/'ffs64.inc').read_bytes();assert ident(ex)==lock['original_extra_excerpt'] and ex in b
 for path,row in prior['harnesses'].items():
  if path.endswith('_run.py'):continue # prior raw admission not rerun
  assert ident((R/path).read_bytes())==row
 src={tag:(R/'src'/(pin[0]+'.hepta')).read_bytes() for tag,pin in PINS.items()};assert all(sha(b)==PINS[k][1] for k,b in src.items())
 assert git(src['old'])==lock['existing_provider']['git_blob']
 stack.NAMES=set(cmp.NAMES)
 with tempfile.TemporaryDirectory() as t:
  d=Path(t)
  def build(tag,b,pin=None):
   raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and (pin is None or sha(raw)==pin)
   obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so')
   run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
   assert b'There are no relocations' in run('readelf','-Wr',obj) and b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
   st=stack.analyze(so,5);assert st['engineering_pass']==5 and st['engineering_hold']==0
   abi=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==raw
   hdr=run('readelf','-Wh',so);assert b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr
   return so,st,abi.read_bytes(),sha(raw)
  parts={tag:build(tag,b,PINS[tag][2]) for tag,b in src.items()}
  assert parts['old'][2]==parts['new'][2]==parts['v4'][2]==parts['v5'][2]
  # All five exports of all four complete objects are strict before invoking either.
  guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_bit_scan_ilp32_values_v1_stack.c','-o',guard,'-ldl')
  results={}
  for tag,(so,st,abi,oh) in parts.items():
   rows=d/(tag+'-rows.inc');corpus=d/(tag+'.bin');out=d/(tag+'.json')
   run(sys.executable,'-I','-S','-B',cmp.__file__,'--native',so,'--rows',rows,'--output',out,'--corpus',corpus)
   z=json.loads(out.read_bytes());assert z==prior['comparison'];assert ident(rows.read_bytes())==prior['i386_rows_source']
   g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,corpus));assert g==prior['actual_protected_thread']
   results[tag]=dict(object_sha256=oh,static=st,comparison=z,guard=g)
  assert (d/'old-rows.inc').read_bytes()==(d/'new-rows.inc').read_bytes()==(d/'v4-rows.inc').read_bytes()==(d/'v5-rows.inc').read_bytes() and (d/'old.bin').read_bytes()==(d/'new.bin').read_bytes()==(d/'v4.bin').read_bytes()==(d/'v5.bin').read_bytes()
  (d/'rows.inc').write_bytes((d/'old-rows.inc').read_bytes());i386={}
  for n,opt,bad in (('o0','-O0',False),('o2','-O2',False),('wrong','-O2',True)):
   exe=d/(n+'.elf');flags=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror',*(['-DWRONG_EXPECT'] if bad else [])]
   run('gcc',*flags,'-I',d,'-I',fix,'-I',R,fix/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr
   z=subprocess.run([str(q),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
   x=dict(elf=ident(exe.read_bytes()),header=ident(hdr),flags=flags,exit=z.returncode,expected_wrong=bad,calls=0 if bad else prior['comparison']['actual_original_calls_per_successful_i386_build'])
   assert x==prior['real_i386_c'][n];i386[n]=x
  controls={}
  muts=(('wrong-fls64-absent',1,b'absent_result:u64 = const() {"value":0}',b'absent_result:u64 = const() {"value":1}'),('wrong-nonzero-refusal',4,b'absent_result:u64 = const() {"value":18446744073709551594}',b'absent_result:u64 = const() {"value":0}'))
  for tag,raw in src.items():
   for label,mode,left,right in muts:
    i=raw.index(b'fn '+cmp.NAMES[mode].encode()+b'(');j=raw.index(b'\nend\n',i)+5;s=raw[i:j];assert s.count(left)==1
    so,st,ab,oh=build(tag+'-'+label,raw[:i]+s.replace(left,right)+raw[j:]);assert ab==parts[tag][2]
    f=cmp.native(so)
    for m,v in cmp.cases():
     want=cmp.model(m,v);got=f[m](v)
     if got!=want:
      row=dict(mode=m,value=v,expected=want,observed=got);assert all(row[k]==prior['semantic_mutants'][label][k] for k in row)
      assert all(cmp.native(parts[k][0])[m](v)==want for k in parts)
      controls[tag+'-'+label]=dict(witness=row,strict=st,object_sha256=oh);break
    else:raise AssertionError(label)
  z=subprocess.run(['ld','-shared','--no-undefined','-o',str(d/'duplicate.so'),str(d/'old.o'),str(d/'new.o')],capture_output=True);assert z.returncode and b'multiple definition' in z.stderr
  report=dict(status='PASS_ORDINARY_BIT_SCAN_ILP32_CONST_REUSE_V5',compiler_sha256=C,decoder_sha256=DEC,qemu_sha256=Q,pins=PINS,prior_receipt_sha256=sha((R/'docs/evidence/native-linux-bit-scan-ilp32-values-v1.json').read_bytes()),exact_provider_abi_sha256=sha(parts['new'][2]),result=results,original_i386_C=i386,compiled_source_controls=controls,duplicate_alternatives_refused=z.returncode,scope='Only original anonymous scalar integer inputs; x86-64 HIA, i386 original C. All five exports strict before invocation. Historical raw typed controls not rerun. No native 32-bit HIA or actual kernel replacement.',full_linux='HOLD')
  a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
