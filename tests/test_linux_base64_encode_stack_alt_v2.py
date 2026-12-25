#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Existing anonymous copied-byte Base64 encode source stack alternatives; decode unchanged."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';COMMIT='43c2e9b682ad1671721cdc6273f48dd2e32e038a'
REFS={
'src/linux_base64_v1.hepta':('be4fb0e57ec2e1000349b083ec2a6788cba2049e','84d69fcb907a69cccfaf6bc7989b980d9b38213874773462497a2751620013ea'),
'tests/linux_base64_native_v1.py':('0cd6a7d46451f945f3f24c5fde4908f4593c868a','849f6d68f99c3c3b78e497e3e39f04be312a79c44317915ac4f70f56179cd592'),
'tests/linux_base64_kunit_native_v1.py':('bee569d4e953ea848d1e4ba9b0b752508b9a2100','9911680daf45847c254f4b674ca1289d860e67a6b4996f32fc2320458a29da96'),
'tests/fixtures/linux_base64_kunit_v1/host.c':('c78eadbabbfda0a615d8af4b93d6dc20a3090b39','ee2eedc66761ce7b69d91894bdeb81fb2f5563f574c7174d62f9c45a3715e2d2'),
'validation/native-linux-base64-v1-20261224/report.json':('c530840390f2831010c5ecfef7d24e8c5f131175','cad12beda89aba22eb4c0ae3fe99e5bbb8c12a5c3f02449d04ff4250c4f35204'),
'validation/native-linux-base64-kunit-v1-20261224/report.json':('6563019a7ae12de9b91ca4a40043684a803003c7','39ad00a07c78c91f012fcbf9e23b6d0ea8351ff0791e5720e5cb2d2809e16c0a'),
'tests/linux_reference/base64_locked/lib/base64.c':('325c7332b049288421bb8d059bfbe09c6e210492','832166e9b148438a27b56c92fd8c77814b5ac33ae0aefa6f73221df6f3b6f2aa'),
'tests/linux_reference/base64_locked/include/linux/base64.h':('a2c6c9222da36a308c4f91267e9c70a4c48c2e5b','6f30e5758d432e2fc11db2ebf3eedaee9ec23a29414d37038adc6dc94371247b'),
'tests/linux_reference/base64_kunit_locked/lib/tests/base64_kunit.c':('f7252070c3593b4a8f68734e11f0f22f606d3c8a','9f74d6b700a38018c13e21a965a5949c5ccad2d187fb699f61fea208d4e20b0f'),
'tests/linux_priority_arrays_stack_v1.py':('808ff8b06264988f33cda94d2b91eee198dccc40','5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf')}
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def run(args,**kw):return subprocess.run(list(map(str,args)),capture_output=True,check=True,**kw).stdout
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--reference-root',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();root=a.reference_root.resolve();co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
 for path,(bl,sh) in REFS.items():
  x=(root/path).read_bytes();assert (blob(x),sha(x))==(bl,sh)
 old_report=json.loads((root/list(REFS)[4]).read_bytes());kreport=json.loads((root/list(REFS)[5]).read_bytes())
 old=(root/list(REFS)[0]).read_bytes();srcs=[old]+[(R/'src'/f'linux_base64_encode_stack_alt_v{i}.hepta').read_bytes() for i in (1,2)];mark=b'fn native_linux_base64_decode_v1';assert all(s.split(mark)[1]==old.split(mark)[1] for s in srcs)
 sys.path.insert(0,str(root/'tests'));import linux_base64_native_v1 as ref;import linux_priority_arrays_stack_v1 as dec
 dec.NAMES={'native_linux_base64_encode_v1','native_linux_base64_decode_v1'}
 with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
  d=Path(tmp);libs=[];static=[];objpins=[]
  for k,s in zip(('old','first','second'),srcs):
   raw=run([co],input=s,env={'PATH':''});assert raw==run([co],input=s,env={'PATH':''});o=d/(k+'.o');o.write_bytes(raw);objpins.append(sha(raw));so=d/(k+'.so');run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so]);assert not run(['nm','-u',so]).strip()
   static.append(dec.analyze(so,len(re.findall(rb'^fn ',s,re.M))));libs.append(so)
  assert objpins[0]==old_report['build']['object_sha256'] and static[1]['engineering_hold']==2
  assert static[2]['entries']['native_linux_base64_encode_v1']['old_16KiB_engineering_bound_pass'] and static[2]['entries']['native_linux_base64_decode_v1']['old_engineering_formula_bytes']==static[0]['entries']['native_linux_base64_decode_v1']['old_engineering_formula_bytes']
  crefs,creports,csha=ref.cbuild(d)
  fsets=[]
  for path in libs:
   l=C.CDLL(str(path));fns={}
   for op in ref.OPS:
    f=getattr(l,'native_linux_'+op+'_v1');f.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;fns[op]=f
   fsets.append(fns)
  stream=hashlib.sha256();rows=0
  for row in ref.corpus():
   if row[0]!=ref.OPS[0]:continue
   rc,want,written=ref.check(fsets[2],crefs,*row)
   for fs in fsets[:2]:assert ref.check(fs,[],*row)==(rc,want,written)
   rows+=1;stream.update(struct.pack('<QQQ',rc,len(want),written));stream.update(want)
  assert rows==old_report['valid_rows_by_export']['base64_encode']==71228 and stream.hexdigest()==old_report['result_stream_sha256']['base64_encode']
  bad=zero=wide=0
  for fs in fsets:
   f=fs[ref.OPS[0]]
   for data,oldv,pad,var in ((b'abc',b'\x91'*3,1,0),(b'a',b'\x91'*4,1,3),(b'x'*65537,b'\x91',0,0)):
    g=ref.Guard(data,True);dg=ref.WriteGuard(oldv,True)
    try:assert f(dg.pointer,len(oldv),g.pointer,len(data),pad,var)==ref.INVALID;dg.check(oldv);bad+=1
    finally:g.close();dg.close()
   for v in range(3):
    for pad in (0,1):
     assert f(None,0,None,0,pad,v)==0;zero+=1
    for pad in (2,(1<<64)-1):
     x=C.create_string_buffer(b'\xff');y=C.create_string_buffer(4);rc=f(y,4,x,1,pad,v);want=ref.model(ref.OPS[0],b'\xff',b'\0'*4,True,v)[1];assert rc==4 and y.raw==want;wide+=1
  # Exact original 3 ordinary KUnit bodies, not the excluded benchmark.
  ku=(root/list(REFS)[8]).read_bytes();body=ku[ku.index(b'/* ---------- Helpers for encode ---------- */'):ku.index(b'/* ---------- Test registration ---------- */')]
  assert b'ktime_get_ns' not in body and b'kmalloc' not in body and sha(body)==kreport['unchanged_original_body_sha256']
  (d/'base64_kunit_body.inc').write_bytes(body);(d/'host.c').write_bytes((root/list(REFS)[3]).read_bytes())
  # cbuild wrote exact C original under original.c with symbol-renaming macros.
  cobj=d/'original.o';run(['gcc','-std=gnu11','-O2','-fno-builtin','-fsigned-char','-I'+str(d),'-I'+str((root/list(REFS)[7]).parent.parent),'-c',d/'original.c','-o',cobj])
  # The KUnit host expects header local in shim; copy exact header.
  (d/'linux/base64.h').write_bytes((root/list(REFS)[7]).read_bytes())
  profiles=[];canonical=None
  for k,lib in [('original',None),('old',libs[0]),('first',libs[1]),('second',libs[2])]:
   for opt in ('O0','O2'):
    exe=d/f'kunit-{k}-{opt}';args=['gcc','-std=gnu11','-fno-builtin','-'+opt,'-I'+str(d),'-DHOST_NATIVE='+str(int(lib is not None)),d/'host.c']
    args+=(['-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name] if lib else [cobj]);run([*args,'-o',exe]);actual=run([exe]);assert actual.rstrip().endswith(b'SUMMARY 66 26 40 16 110 0')
    assert sha(actual)==kreport['profiles'][0]['transcript_sha256']
    if canonical is None:canonical=actual
    else:assert actual==canonical
    profiles.append(dict(arm=k,opt=opt,transcript_sha256=sha(actual),calls=66,encode_calls=26,decode_calls=40,assertions=110))
  # Candidate negative: special variant symbol must not be silently normalized.
  mut=srcs[2].replace(b'v95:u64 = const() {"value":95}',b'v95:u64 = const() {"value":47}',1);assert mut!=srcs[2]
  mo=d/'wrong.o';mo.write_bytes(run([co],input=mut,env={'PATH':''}));ms=d/'wrong.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',mo,'-o',ms]);ml=C.CDLL(str(ms));mf=ml.native_linux_base64_encode_v1;mf.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64];mf.restype=C.c_uint64
  x=C.create_string_buffer(b'\xff');y=C.create_string_buffer(4);assert mf(y,4,x,1,1,1)==4 and y.raw!=b'_w=='
  guards=[]
  for k,lib in [('first',libs[1]),('second',libs[2])]:
   gx=d/f'guard-{k}';run(['gcc','-std=gnu11','-O2','-pthread',R/'tests/fixtures/linux_base64_encode_stack_alt_v2/guard.c',cobj,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name,'-o',gx]);proc=subprocess.run([gx],capture_output=True,timeout=60)
   g=json.loads(proc.stdout) if proc.returncode==0 else dict(status='HOLD',exit=proc.returncode,stderr_sha256=sha(proc.stderr));guards.append(dict(arm=k,guard=g))
  assert guards[1]['guard']['status']=='PASS'
  out=dict(status='PASS_ENCODE_ONLY',scope='anonymous copied-buffer encode only; unchanged decode source remains HOLD; no actual file/network/security/allocator/kernel',reference_commit=COMMIT,reference_files=REFS,source_sha256=[sha(s) for s in srcs],object_sha256=objpins,decode_suffix_sha256=sha(old.split(mark)[1]),strict_static=static,encode_historical_rows=rows,encode_transcript_sha256=stream.hexdigest(),actual_encode_native_comparisons=3*rows,actual_original_C_comparisons=3*rows,malformed_no_write=bad,zero_no_access=zero,wide_nonzero_padding_controls=wide,original_C_profiles=creports,kunit_profiles=profiles,kunit_original_strict_decode_UB_failure_preserved=kreport['strict_original_C_UBSan'],compiled_negative='wrong_url_63',guards=guards,actual_kernel_calls=0,production=False)
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'rows':rows,'guards':guards}))
if __name__=='__main__':main()
