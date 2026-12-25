#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One anonymous literal matcher packed state alternate; preserve strict stack failure."""
import argparse,ctypes as C,hashlib,json,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';COMMIT='b10cd900c2eb97b5774c324203b48927eb8ec936'
REFS={
'src/linux_glob_v1.hepta':('d86366f44f819a63826f7a3cb39bb771e88b6fa7','2d6e3e37abac47f3dc00a176eced0a94c3baf613fa52778de4b1d0b88c8eced5'),
'tests/linux_glob_native_v1.py':('738a90325581b015c114343b4968d5ff61456a07','a310081782723a739a47a898cb28627a4c2851e91d55df0cbba917d2dddb3b34'),
'tests/linux_glob_kunit_native_v1.py':('4d91a44c8faabf877ad84d595cf807185f946f33','0e2e0ab6985a3023373324ae9920d80301d78d17a6416a975c6db74f99bd43c9'),
'tests/fixtures/linux_glob_kunit_v1/host.c':('6a1463dd081638ccdc6ffd314fd67988e19532b2','be2aa961365afd4a60a80a0f7d2e60379cdfe7803e6d547c0efae234c57e5f13'),
'validation/native-linux-glob-v1-20261224/report.json':('6b11c677f596508a9c3e6395b72fa35a111e30e8','b4858c932cb66450670cf8b3db103ba4b99e037b0a9e1156eb92b65667c5c0cc'),
'validation/native-linux-glob-kunit-v1-20261224/report.json':('fba0a1f5f88e3d0ae1af90d8bab8201088267775','e9387f837342671feed9dbf66eca56893d0a50973e1fac7afc6167ce1d04b276'),
'tests/linux_reference/glob_locked/lib/glob.c':('c80d9dd736b4f928cc6a6646a616eb7d4844673e','cc6839be18d762ce5f23fc30c67a3a441d25ac9cc5618fe6c3c95f548de9f1ff'),
'tests/linux_reference/glob_locked/include/linux/glob.h':('91595e750936e515ba0d829c53b31f89cd2fb943','9b00eeea75caa1fed7b687b6d3383d473bebd361e9e899b869520629e1e7ff9c'),
'tests/linux_reference/glob_kunit_locked/lib/tests/glob_kunit.c':('362b1eda8e5bc49781a20d1dc7d2d65bf2b68248','e2b90056f2429fd41e7d5ef60171970f6e11091c4948a2f8f4446035c5ba9c04'),
'tests/linux_priority_arrays_stack_v1.py':('808ff8b06264988f33cda94d2b91eee198dccc40','5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf')}
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def run(args,**kw):return subprocess.run(list(map(str,args)),capture_output=True,check=True,**kw).stdout
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--reference-root',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();root=a.reference_root.resolve();co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
 for path,(bl,sh) in REFS.items():
  x=(root/path).read_bytes();assert (blob(x),sha(x))==(bl,sh)
 oldreport=json.loads((root/list(REFS)[4]).read_bytes());kreport=json.loads((root/list(REFS)[5]).read_bytes());old=(root/list(REFS)[0]).read_bytes();src=(R/'src/linux_glob_packed_state_stack_alt_v1.hepta').read_bytes()
 sys.path.insert(0,str(root/'tests'));import linux_glob_native_v1 as ref;import linux_priority_arrays_stack_v1 as dec
 dec.NAMES={'native_linux_glob_match_v1','native_linux_glob_match_len_v1'}
 with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
  d=Path(tmp);libs=[];objects=[];stats=[]
  for name,s in [('old',old),('a',src),('b',src)]:
   raw=run([co],input=s,env={'PATH':''});o=d/(name+'.o');o.write_bytes(raw);objects.append(sha(raw));so=d/(name+'.so');run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so]);assert not run(['nm','-u',so]).strip();stats.append(dec.analyze(so,len(re.findall(rb'^fn ',s,re.M))));libs.append(so)
  assert objects[0]==oldreport['build']['object_sha256'] and objects[1]==objects[2] and stats[1]==stats[2]
  refs,creports,csha=ref.cbuild(d);fns=[]
  for so in libs:
   l=C.CDLL(str(so));fs={}
   for op in ref.OPS:
    f=getattr(l,'native_linux_'+op+'_v1');f.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64];f.restype=C.c_uint64;fs[op]=f
   fns.append(fs)
  stream=hashlib.sha256();counts={op:0 for op in ref.OPS}
  for row in ref.corpus():
   want=ref.check(fns[1],refs,*row)
   assert ref.check(fns[2],[],*row)==want
   # old exact native transcript previously verified; fresh original C/
   # two cold candidate arms on the entire unchanged oracle corpus.
   counts[row[0]]+=1;stream.update(struct.pack('<Q',want))
  assert counts==oldreport['valid_rows_by_export'] and stream.hexdigest()==oldreport['result_stream_sha256']
  invalid=early=0
  for fs in fns[1:]:
   dead=ref.Guard(b'',True);g=ref.Guard(b'*\0',True)
   try:assert fs[ref.OPS[1]](g.pointer,2,dead.base,0)==1;early+=1
   finally:dead.close();g.close()
   for p,s,want in ((b'*\0',b'A',1),(b'x',b'y',0)):
    pg=ref.Guard(p,True);sg=ref.Guard(s,True)
    try:assert fs[ref.OPS[0]](pg.pointer,len(p),sg.pointer,len(s))==want;early+=1
    finally:pg.close();sg.close()
   for op,p,s in ((ref.OPS[0],b'a\0',b'a'),(ref.OPS[0],b'*',b'b\0'),(ref.OPS[1],b'[a',b'a'),(ref.OPS[1],b'\\',b'a'),(ref.OPS[1],b'a'*4097,b'')):
    pg=ref.Guard(p,True);sg=ref.Guard(s,True)
    try:assert fs[op](pg.pointer,len(p),sg.pointer,len(s))==ref.INVALID;invalid+=1
    finally:pg.close();sg.close()
  # Same original-class inversion mutant remains independently observable.
  needle=b'fin_wrong:bool = compare.eq(fin_match,fin_inverted)';assert src.count(needle)==1
  mut=src.replace(needle,b'fin_wrong:bool = compare.ne(fin_match,fin_inverted)');mo=d/'wrong.o';mo.write_bytes(run([co],input=mut,env={'PATH':''}));ms=d/'wrong.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',mo,'-o',ms]);mf=C.CDLL(str(ms)).native_linux_glob_match_v1;mf.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64];mf.restype=C.c_uint64
  assert mf(C.create_string_buffer(b'[!a]\0'),5,C.create_string_buffer(b'b\0'),2)==0
  ku=(root/list(REFS)[8]).read_bytes();body=ku[ku.index(b'struct glob_test_case {'):ku.index(b'static struct kunit_case glob_kunit_test_cases[] = {')];assert sha(body)==kreport['original_param_and_test_body_sha256']
  shim=d/'linux';shim.mkdir(exist_ok=True)
  for name,content in {'types.h':'#include <stdbool.h>\n#include <stddef.h>\n','compiler.h':'#define __pure __attribute__((pure))\n#define fallthrough __attribute__((fallthrough))\n','module.h':'#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n','export.h':'#define EXPORT_SYMBOL(x)\n'}.items():(shim/name).write_text(content)
  (shim/'glob.h').write_bytes((root/list(REFS)[7]).read_bytes());(d/'original-full.c').write_bytes((root/list(REFS)[6]).read_bytes());(d/'host.c').write_bytes((root/list(REFS)[3]).read_bytes());(d/'glob_kunit_body.inc').write_bytes(body)
  cobj=d/'original-full.o';run(['gcc','-std=gnu11','-O2','-fsigned-char','-fno-builtin','-I'+str(d),'-Dglob_match=original_glob_match','-Dglob_match_len=original_glob_match_len','-c',d/'original-full.c','-o',cobj])
  profiles=[]
  for name,lib in [('C',None),('old',libs[0]),('a',libs[1]),('b',libs[2])]:
   for opt in ('O0','O2'):
    exe=d/f'kunit-{name}-{opt}';args=['gcc','-std=gnu11','-fno-builtin','-'+opt,'-I'+str(d),'-DHOST_NATIVE='+str(int(lib is not None)),d/'host.c'];args+=(['-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name] if lib else [cobj]);run([*args,'-o',exe]);out=run([exe]);assert out.rstrip().endswith(b'SUMMARY 64 64 64 0') and sha(out)==kreport['profiles'][0]['transcript_sha256'];profiles.append(dict(arm=name,opt=opt,transcript_sha256=sha(out),original_parameters=64,bounded_extension=64,assertions=64))
  guards=[]
  for name,lib in [('old',libs[0]),('a',libs[1]),('b',libs[2])]:
   gx=d/f'guard-{name}';run(['gcc','-std=gnu11','-O2','-pthread',R/'tests/fixtures/linux_glob_packed_state_stack_alt_v1/guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name,'-o',gx]);proc=subprocess.run([gx],capture_output=True,timeout=60)
   g=json.loads(proc.stdout) if proc.returncode==0 else dict(status='HOLD',exit=proc.returncode,stderr_sha256=sha(proc.stderr));guards.append(dict(arm=name,guard=g))
  gate=stats[1]['engineering_pass']==2 and all(g['guard']['status']=='PASS' for g in guards[1:])
  out=dict(status='PASS_SCOPED' if gate else 'HOLD',scope='anonymous supplied literal text values only; no actual filesystem/path/device/access/security policy/system/kernel',reference_commit=COMMIT,reference_files=REFS,original_source_sha256=sha(old),alternate_source_sha256=sha(src),object_sha256=objects,static=stats,full_historical_rows=sum(counts.values()),rows_by_export=counts,transcript_sha256=stream.hexdigest(),candidate_native_comparisons=2*sum(counts.values()),original_C_comparisons=3*sum(counts.values()),original_C_profiles=creports,early_noaccess_controls=early,invalid_refusals=invalid,compiled_wrong_class_inversion=True,kunit_profiles=profiles,guards=guards,actual_kernel_calls=0,production=False)
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'rows':out['full_historical_rows'],'guards':guards}))
if __name__=='__main__':main()
