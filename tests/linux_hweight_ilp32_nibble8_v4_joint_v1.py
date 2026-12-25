#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original anonymous integer hamming-weight ILP32 C corpus; native HIA remains x86-64."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
import linux_hweight_ilp32_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
Q='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
BASE=R/'docs/evidence/native-linux-hweight-ilp32-values-v1.json'
LOCK=R/'compatibility/native-linux-hweight-ilp32-values-v1-source-lock.json'
FIX=R/'tests/fixtures/linux_hweight_ilp32_values_v1'
PINS={
'old':('linux_hweight_values_v1','90ba58f5f3db3217b3b11627905c1312b5e986cd5860d65ab1d9f42bd6942614','9d27b4a270e5405255f41ab41a9b792fa713bc57c14b40a4bcd019b926cec7cc'),
'new':('linux_hweight_nibble8_v4','a2e6d70a951452c4a7458de577bb88b577e30c195527f933984abff7990c1eed','c1955d947a042054b912ffa96cf10ae9a2beec7f4b267cb3bb40915c0e228dbe')}
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b)}
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','qemu-i386','upstream-dir','report'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
 assert sha(compiler.read_bytes())==C and sha(qemu.read_bytes())==Q and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 raw=BASE.read_bytes();assert sha(raw)=='4e5f5996a28fbd74c50aeba99846025fb794f14a95466cfc90409b3ca838e0cd';prior=json.loads(raw)
 lockraw=LOCK.read_bytes();assert ident(lockraw)==prior['source_lock'];lock=json.loads(lockraw);prior_lock=(R/lock['prior_source_lock']['path']).read_bytes();assert ident(prior_lock)=={k:lock['prior_source_lock'][k] for k in ('bytes','sha256')};orig=json.loads(prior_lock)
 up=[]
 for path,row in orig['source_files'].items():
  b=(a.upstream_dir/Path(path).name).read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256')} and git(b)==row['git_blob'];up.append(b)
 for path,row in lock['original_excerpts'].items():
  b=(R/path).read_bytes();assert ident(b)==row==orig['exact_excerpts'][Path(path).name] and any(b in u for u in up)
 extra=lock['extra_bitops'];b=(a.upstream_dir/'bitops.h').read_bytes();assert ident(b)=={k:extra[k] for k in ('bytes','sha256')} and git(b)==extra['git_blob']
 ex=(FIX/'hweight_long.inc').read_bytes();assert ident(ex)==lock['extra_excerpt'] and ex in b
 for path,row in prior['harnesses'].items():
  if path.endswith('_run.py'):continue # historical raw admission not rerun or read
  assert ident((R/path).read_bytes())==row
 sources={k:(R/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(v)==PINS[k][1] for k,v in sources.items());assert ident(sources['old'])==lock['existing_provider']['source'] and git(sources['old'])==lock['existing_provider']['git_blob']
 mid=(R/'src/linux_hweight_sum_product_v2.hepta').read_bytes();assert sha(mid)=='b770fb4fa9a9cc6bf5dcbf8694e3ec30ede3d9dfb69126f1aee9265177512506'
 assert mid.split(b'fn native_linux_hweight16_value_v1(')[1]==sources['new'].split(b'fn native_linux_hweight16_value_v1(')[1]
 lp=(R/'validation/native-linux-hweight-nibble8-v4-20261225/report.json').read_bytes();assert sha(lp)=='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'
 stack.NAMES=set(cmp.NAMES)
 with tempfile.TemporaryDirectory() as t:
  d=Path(t)
  def build(tag,b,pin=None):
   o=run(compiler,input=b,env={'PATH':''});assert o==run(compiler,input=b,env={'PATH':''}) and (pin is None or sha(o)==pin)
   obj=d/(tag+'.o');obj.write_bytes(o);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
   assert b'There are no relocations' in run('readelf','-Wr',obj) and b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
   st=stack.analyze(so,4);assert st['engineering_pass']==4 and st['engineering_hold']==0
   abi=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==o
   hdr=run('readelf','-Wh',so);assert b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr
   return so,st,abi.read_bytes(),sha(o)
  parts={k:build(k,b,PINS[k][2]) for k,b in sources.items()}
  assert parts['old'][2]==parts['new'][2]
  assert sha(parts['new'][2])==json.loads(lp)['exact_abi_sha256']
  # Complete original and candidate static gates above before invocation.
  guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_hweight_values_v1_stack.c','-o',guard,'-ldl')
  results={}
  for tag,(so,st,abi,oh) in parts.items():
   out=d/(tag+'.json');rows=d/(tag+'-rows.inc');corpus=d/(tag+'.bin')
   run(sys.executable,'-I','-S','-B',cmp.__file__,'--native',so,'--rows',rows,'--output',out,'--corpus',corpus)
   z=json.loads(out.read_bytes());assert z==prior['comparison'];assert ident(rows.read_bytes())==prior['i386_rows_source']
   g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,corpus));assert g==prior['actual_protected_thread']
   results[tag]=dict(object_sha256=oh,static=st,comparison=z,guard=g)
  assert (d/'old-rows.inc').read_bytes()==(d/'new-rows.inc').read_bytes() and (d/'old.bin').read_bytes()==(d/'new.bin').read_bytes()
  (d/'rows.inc').write_bytes((d/'old-rows.inc').read_bytes());i386={}
  profiles=(('slow-o2','-O2',[],False),('fast-o2','-O2',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'],False),('slow-o0','-O0',[],False),('fast-o0','-O0',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'],False),('wrong-slow','-O2',[],True))
  for name,opt,extra,bad in profiles:
   exe=d/(name+'.elf');flags=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror',*extra,*(['-DWRONG_EXPECT'] if bad else [])]
   run('gcc',*flags,'-I',d,FIX/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr
   z=subprocess.run([str(qemu),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
   x=dict(elf=ident(exe.read_bytes()),header=ident(hdr),flags=flags,exit=z.returncode,expected_wrong=bad,calls=0 if bad else prior['comparison']['actual_original_calls_per_successful_i386_build'])
   assert x==prior['real_i386_c'][name];i386[name]=x
  muts={'old':[('wrong-64-width',3,b'{"value":18446744073709551615}',b'{"value":4294967295}'),('wrong-64-fold',3,b'int.add.wrap(group16,sh32)',b'int.sub.wrap(group16,sh32)')],
        'new':[('wrong-64-width',3,b'{"value":18446744073709551615}',b'{"value":4294967295}'),('wrong-64-aggregation-analogue',3,b'int.mul.wrap(counts8,byte_sum_factor)',b'int.add.wrap(counts8,byte_sum_factor)'),('wrong-8-table',0,b'{"value":4841987667533046032}',b'{"value":4841987667533046033}'),('wrong-8-nibble',0,b'  nibble:u64 = const() {"value":15}',b'  nibble:u64 = const() {"value":14}')]}
  controls={}
  for tag,ms in muts.items():
   raw=sources[tag]
   for label,mode,left,right in ms:
    i=raw.index(b'fn '+cmp.NAMES[mode].encode()+b'(');j=raw.index(b'\nend\n',i)+5;s=raw[i:j];assert s.count(left)==1
    mso,st,ab,oh=build(tag+'-'+label,raw[:i]+s.replace(left,right)+raw[j:]);assert ab==parts[tag][2];f=cmp.native(mso)
    for m,x in cmp.cases():
     want=cmp.model(m,x);got=f[m](x)
     if got!=want:
      assert m==mode and all(cmp.native(parts[k][0])[m](x)==want for k in parts)
      row=dict(mode=m,value=x,expected=want,observed=got)
      if tag=='old' or label=='wrong-64-width':assert all(row[k]==prior['semantic_mutants'][label][k] for k in row)
      controls[tag+'-'+label]=dict(witness=row,strict_pass=st['engineering_pass'],object_sha256=oh,analogue=label.endswith('analogue'));break
    else:raise AssertionError(label)
  z=subprocess.run(['ld','-shared','--no-undefined','-o',str(d/'duplicate.so'),str(d/'old.o'),str(d/'new.o')],capture_output=True);assert z.returncode and b'multiple definition' in z.stderr
  report=dict(status='PASS_ORDINARY_HWEIGHT_ILP32_NIBBLE8_V4',compiler_sha256=C,decoder_sha256=DEC,qemu_sha256=Q,pins=PINS,prior_receipt_sha256=sha(BASE.read_bytes()),prior_lp64_v4_receipt_sha256=sha(lp),exact_provider_abi_sha256=sha(parts['new'][2]),result=results,original_i386_C=i386,compiled_source_controls=controls,duplicate_alternatives_refused=z.returncode,scope='Only original copied anonymous hamming weight integers. Native HIA is x86-64, true i386 is solely the original C oracle. Full four-export graphs strict before invocation. Original raw typed controls preserved historically, not rerun. 16/32/64 bodies exact prior v2, only v4 8-bit candidate; no actual bitmap, memory, devices, state, kernel or production.',full_linux='HOLD')
  a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
