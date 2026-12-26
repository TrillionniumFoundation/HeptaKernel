#!/usr/bin/env python3
"""Real cross-lane dynamic link: exact #434 copied units values via v15 math pack."""
import ctypes as C,hashlib,json,pathlib,re,shutil,subprocess,sys,tempfile
P=pathlib.Path
caller,owner_receipt,units,mathh,const,pack,cc=map(P,sys.argv[1:8]);cc=cc.resolve();pack=pack.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert [blob(p.read_bytes()) for p in (caller,owner_receipt,units,mathh,const)]==["2b1f6a35d4b1b3e1d426fb13f2dbef45545458b8","f25506469654f33259b71f5e4978edf9188a37b1","c6d78988613a06c6f70961dcb99580a687a79792","1e8fb3efbc8ce9099e11f43db6ff3088f1570e46","565f309b9df8b158b8c5f91ccec25b55e957480d"]
assert sha(caller.read_bytes())=="5c4ab2305fb7dcd2ae11a885c31e881f890c6a6446abc49f605a0b8fe6d19ac4"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
lib=pack/'ordinary_math_v15.so';cat=pack/'catalog.json'
assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
assert sha(cat.read_bytes())=="5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6"
catalog=json.loads(cat.read_text());p=catalog['exports']['native_linux_div64_s64_scalar_v1']
assert [p['hia_arguments'],p['hia_result'],p['effects']]==[['i64','i64'],'i64',['trap']] and p['object_sha256']=="2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f"
s=caller.read_text();imports=re.findall(r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',s,re.M)
assert imports==[('native_linux_div64_s64_scalar_v1','i64,i64','i64','trap')]
names=re.search(r'^exports\((.*?)\)',s,re.M).group(1).split(',');assert len(names)==11
M=2**64-1;MIN=-(2**63);MAX=2**63-1
def check(x):
 if not MIN<=x<=MAX:raise OverflowError
 return x
def roundc(x,d):
 q=check(x+d//2 if x>0 else x-d//2);return q//d if q>=0 else -((-q)//d)
def model(op,t,o):
 try:
  if op==0:v=check(t-273150)
  elif op==1:v=check(t+273150)
  elif op==2:v=check(check(t*1000)-273150)
  elif op==3:v=roundc(check(t+273150),1000)
  elif op==4:v=roundc(check(check(t*100)-273150),1000)
  elif op==5:v=roundc(check(check(t*1000)+273150),100)
  elif op==6:v=check(check(t*100)-o)
  elif op==7:v=check(check(t*100)-273150)
  elif op==8:v=roundc(check(t+273150),100)
  elif op==9:v=check(t-273)
  else:v=check(t+273)
  return 1,v&M
 except OverflowError:return 0,0
def macro(text,n):
 p=re.search(r'^#define '+n+r'(?:\(|\s+)',text,re.M);assert p;ls=[]
 for l in text[p.start():].splitlines():
  ls.append(l)
  if not l.endswith('\\'):break
 return '\n'.join(ls)+'\n'
u=units.read_text();extract=u[u.index('#define ABSOLUTE_ZERO_MILLICELSIUS'):u.index('#endif /* _LINUX_UNITS_H */')]
orig=['milli_kelvin_to_millicelsius','millicelsius_to_milli_kelvin','kelvin_to_millicelsius','millicelsius_to_kelvin','deci_kelvin_to_celsius','celsius_to_deci_kelvin','deci_kelvin_to_millicelsius_with_offset','deci_kelvin_to_millicelsius','millicelsius_to_deci_kelvin','kelvin_to_celsius','celsius_to_kelvin']
base='#include <stdint.h>\n_Static_assert(sizeof(long)==8,"LP64");\n'+macro(mathh.read_text(),'DIV_ROUND_CLOSEST')+macro(const.read_text(),'__KERNEL_DIV_ROUND_CLOSEST')+extract
for i,n in enumerate(orig):base+=f'uint64_t f{i}(long t,long o){{return (uint64_t){n}(t'+(',o' if i==6 else '')+');}\n'
with tempfile.TemporaryDirectory() as td:
 d=P(td);obj=d/'caller.o';obj.write_bytes(subprocess.check_output([str(cc)],input=caller.read_bytes(),env={'PATH':''}))
 assert sha(obj.read_bytes())=="cee3b6eb1e1f9eb3a4dcf175ee96008d0a2d7bd6f9a33f8dbd99198667df4022"
 assert {l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obj)],text=True).splitlines()}=={imports[0][0]}
 rel=subprocess.check_output(['readelf','-Wr',str(obj)],text=True);sites=sum('R_X86_64_PLT32' in l and imports[0][0] in l for l in rel.splitlines());assert sites>0
 def link(folder,provider,ok=True):
  folder.mkdir();so=folder/'units.so'
  if provider:shutil.copyfile(provider,folder/lib.name)
  args=['ld','-shared','-z','noexecstack','--no-undefined','-o',str(so),str(obj)]
  if provider:args+=['-L'+str(folder),'-l:'+lib.name,'-rpath','$ORIGIN']
  r=subprocess.run(args,capture_output=True);assert (r.returncode==0)==ok
  return so
 so=link(d/'exact',lib);assert sha((so.parent/lib.name).read_bytes())==sha(lib.read_bytes())
 link(d/'missing',None,False)
 dy=subprocess.check_output(['readelf','-Wd',str(so)],text=True)
 assert re.findall(r'Shared library: \[(.*?)\]',dy)==[lib.name] and '$ORIGIN' in dy
 assert {l.split()[-1] for l in subprocess.check_output(['nm','-D','--defined-only',str(so)],text=True).splitlines()}==set(names)
 # Separate same-ABI semantic-negative local numerical provider. Never replace
 # or load a changed copy of the attested real pack under its accepted identity.
 badsource='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_div64_s64_scalar_v1)
fn native_linux_div64_s64_scalar_v1(a:i64,b:i64) -> (i64) effects(trap) entry(start)
block start(a:i64,b:i64)
  z:i64 = const() {"value":0}
  ret(z)
end
'''
 bo=d/'bad.o';bo.write_bytes(subprocess.check_output([str(cc)],input=badsource.encode(),env={'PATH':''}));bl=d/'wrong-provider.so';subprocess.check_call(['ld','-shared','-z','noexecstack','--no-undefined','-o',str(bl),str(bo)])
 wrong=link(d/'bad',bl)
 refs=[]
 def f(l,n,args,rt=C.c_uint64):
  x=getattr(l,n);x.argtypes=args;x.restype=rt;return x
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  cp=d/f'c{i}.c';cp.write_text(base);rso=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(rso)]);l=C.CDLL(str(rso));refs.append([f(l,f'f{j}',[C.c_int64,C.c_int64]) for j in range(11)])
 vals=sorted({MIN,MAX,MIN+273150,MAX-273150,MAX-273650,-273650,-273151,-273150,-273149,-272650,-1000,-273,-1,0,1,50,500,273,1000,273150,MIN//1000,MAX//1000})
 rows=[]
 for i in range(11):
  for t in vals:
   for o in ((MIN,MAX,-273150,0,273150) if i==6 else (0,)):
    ok,want=model(i,t,o)
    if ok:assert all(ref[i](t,o)==want for ref in refs)
    rows.append((i,t&M,o&M,ok,want))
 # Separate interpreter so the negative loader cannot bind to an already
 # loaded same-named math provider from the positive process.
 harness=d/'check.py';harness.write_text('''import ctypes as C,json,pathlib,sys
p=pathlib.Path(sys.argv[1]);rows=json.loads(pathlib.Path(sys.argv[2]).read_text());names=json.loads(pathlib.Path(sys.argv[3]).read_text());l=C.CDLL(str(p));fs=[]
for n in names:
 f=getattr(l,n);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;fs.append(f)
for i,t,o,ok,w in rows:
 if (fs[i](t,o,0),fs[i](t,o,1))!=(ok,w):raise SystemExit(1)
raise SystemExit(0)
''')
 rp=d/'rows.json';rp.write_text(json.dumps(rows));np=d/'names.json';np.write_text(json.dumps(names))
 a=subprocess.run([sys.executable,str(harness),str(so),str(rp),str(np)],env={'PATH':''});assert a.returncode==0
 b=subprocess.run([sys.executable,str(harness),str(wrong),str(rp),str(np)],env={'PATH':''});assert b.returncode==1
 print(json.dumps({'caller_commit':'320ee435899133fe3e1cfd8acf24be135a2eff2c','caller_source_blob':blob(caller.read_bytes()),'caller_object_sha256':sha(obj.read_bytes()),'owner_original_receipt_blob':blob(owner_receipt.read_bytes()),'provider_pack_sha256':sha(lib.read_bytes()),'provider_catalog_sha256':sha(cat.read_bytes()),'provider_symbol':imports[0][0],'provider_object_sha256':p['object_sha256'],'actual_caller_plt32_sites':sites,'actual_dt_needed':[lib.name],'caller_dynamic_exports':len(names),'actual_dynamic_link_sha256':sha(so.read_bytes()),'original_C_defined_rows_per_profile':sum(x[3] for x in rows),'original_arithmetic_refusal_rows':sum(not x[3] for x in rows),'ordinary_dynamic_native_calls':2*len(rows),'separate_wrong_same_abi_provider_exit':b.returncode,'missing_provider_rejected':True,'positive_separate_process_exit':a.returncode,'transcript_sha256':sha(json.dumps(rows).encode()),'scope':'Exact #434 copied temperature numerical caller, actual dynamic dependency resolved to exact #442 v15 ordinary userspace pack under controlled isolated library path, original pure C O0/O2/UBSan defined subset and independent domain model. No device, actual sensor, kernel state, kernel ABI or production modification; no provider source duplication.'},indent=2,sort_keys=True))
