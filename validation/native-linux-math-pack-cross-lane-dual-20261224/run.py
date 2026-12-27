#!/usr/bin/env python3
"""Two independently published pure numerical callers in one ordinary loader."""
import hashlib,json,pathlib,re,shutil,subprocess,sys,tempfile
P=pathlib.Path
units,unitreceipt,jiff,jireceipt,pack,cc=map(P,sys.argv[1:7]);cc=cc.resolve();pack=pack.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert [blob(p.read_bytes()) for p in (units,unitreceipt,jiff,jireceipt)]==["2b1f6a35d4b1b3e1d426fb13f2dbef45545458b8","f25506469654f33259b71f5e4978edf9188a37b1","c17fadadaffabe9d81bbfb06a4f310d443f992ef","034eb86bf4ceabd0584fd7cb1f16e410c1d37284"]
assert [sha(p.read_bytes()) for p in (units,jiff)]==["5c4ab2305fb7dcd2ae11a885c31e881f890c6a6446abc49f605a0b8fe6d19ac4","e0847365002a61bfc514f7d48cc3477ef6db902e7599d00e3bffec28609673a2"]
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
lib=pack/'ordinary_math_v15.so';cat=pack/'catalog.json'
assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
assert sha(cat.read_bytes())=="5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6"
catalog=json.loads(cat.read_text());M=2**64-1;U=2**32-1
expected=[('units',units,'native_linux_div64_s64_scalar_v1',['i64','i64'],'i64','cee3b6eb1e1f9eb3a4dcf175ee96008d0a2d7bd6f9a33f8dbd99198667df4022',11),('jiff',jiff,'native_linux_div64_u64_scalar_v1',['u64','u64'],'u64','1b50f33198a063497b4600c504f2b244038ba8bf31b5deb2e319e77449be3f36',4)]
# Previously original-C-verified owner vector cases plus transparent simple
# copied numerical identities. This batch tests actual dynamic composition,
# not another original C corpus or any live HZ/timer configuration.
rows=[]
def add(group,name,args,expected):rows.append({'group':group,'symbol':name,'args':args,'value':expected})
u='native_linux_temp_mc_to_k_direct_v2'
for t,v in [(-273650,-1),(-273150,0),(-273149,0),(-272650,1),(0,273),(273150,546)]:
 add('units',u,[t&M,0,0],1);add('units',u,[t&M,0,1],v&M)
add('units',u,[2**63-1,0,0],0);add('units',u,[2**63-1,0,1],0);add('units',u,[0,0,2],0)
for name,hz,j,v in [('msecs64',300,0,0),('msecs64',300,1,4),('msecs64',300,300,1000),('msecs64',2000,1,1),('msecs64',2000,M,0),('msecs32',2000,U,0),('msecs32',100,1,10),('usecs64',1024,1024,1000000),('usecs64',2000,1,500),('usecs32',2000,1,500),('usecs64',100,1,10000)]:
 sy='native_linux_jiffies_to_'+name+'_copied_value_v1';add('jiff',sy,[hz,j,0],1);add('jiff',sy,[hz,j,1],v)
add('jiff','native_linux_jiffies_to_msecs64_copied_value_v1',[301,1,0],0);add('jiff','native_linux_jiffies_to_msecs64_copied_value_v1',[301,1,1],0);add('jiff','native_linux_jiffies_to_msecs64_copied_value_v1',[300,1,2],0)
# Interleave owner rows; both independently linked DSOs must use the one math
# image in a fresh process. The original header/source proofs are pinned by
# exact prior receipt blobs; no device or clock source is accessed.
a=[x for x in rows if x['group']=='units'];b=[x for x in rows if x['group']=='jiff'];rows=[x for pair in __import__('itertools').zip_longest(a,b) for x in pair if x]
with tempfile.TemporaryDirectory() as td:
 d=P(td);objs={};proof={};allnames=set()
 for name,p,sym,types,ret,hash0,ne in expected:
  text=p.read_text();imports=re.findall(r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',text,re.M)
  assert imports==[(sym,','.join(types),ret,'trap')]
  q=catalog['exports'][sym];assert [q['hia_arguments'],q['hia_result'],q['effects']]==[types,ret,['trap']]
  names=re.search(r'^exports\((.*?)\)',text,re.M).group(1).split(',');assert len(names)==ne and not allnames.intersection(names) and not set(names).intersection(catalog['exports']);allnames.update(names)
  obj=d/(name+'.o');obj.write_bytes(subprocess.check_output([str(cc)],input=p.read_bytes(),env={'PATH':''}));assert sha(obj.read_bytes())==hash0
  assert {l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obj)],text=True).splitlines()}=={sym}
  rel=subprocess.check_output(['readelf','-Wr',str(obj)],text=True);sites=sum('R_X86_64_PLT32' in l and sym in l for l in rel.splitlines());assert sites==4
  objs[name]=obj;proof[name]={'source_blob':blob(p.read_bytes()),'object_sha256':sha(obj.read_bytes()),'import':sym,'provider_object_sha256':q['object_sha256'],'caller_actual_PLT32':sites,'exports':ne}
 def link(folder,provider):
  folder.mkdir();shutil.copyfile(provider,folder/lib.name)
  for name,o in objs.items():
   so=folder/(name+'.so');subprocess.check_call(['ld','-shared','-z','noexecstack','--no-undefined','-o',str(so),str(o),'-L'+str(folder),'-l:'+lib.name,'-rpath','$ORIGIN'])
   dyn=subprocess.check_output(['readelf','-Wd',str(so)],text=True);assert re.findall(r'Shared library: \[(.*?)\]',dyn)==[lib.name] and '$ORIGIN' in dyn
   if provider==lib:proof[name]['linked_sha256']=sha(so.read_bytes());proof[name]['dt_needed']=[lib.name]
 exact=d/'exact';link(exact,lib);assert sha((exact/lib.name).read_bytes())==sha(lib.read_bytes())
 # Separate deliberate semantically wrong same-ABI numeric stub; never
 # replace the real attested library. Each owner negative runs separately.
 badsrc='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_div64_s64_scalar_v1,native_linux_div64_u64_scalar_v1)
fn native_linux_div64_s64_scalar_v1(a:i64,b:i64) -> (i64) effects(trap) entry(start)
block start(a:i64,b:i64)
  z:i64 = const() {"value":0}
  ret(z)
end
fn native_linux_div64_u64_scalar_v1(a:u64,b:u64) -> (u64) effects(trap) entry(start)
block start(a:u64,b:u64)
  z:u64 = const() {"value":0}
  ret(z)
end
'''
 bo=d/'bad.o';bo.write_bytes(subprocess.check_output([str(cc)],input=badsrc.encode(),env={'PATH':''}));bl=d/'bad-provider.so';subprocess.check_call(['ld','-shared','-z','noexecstack','--no-undefined','-o',str(bl),str(bo)])
 bad=d/'bad';link(bad,bl)
 rp=d/'rows.json';rp.write_text(json.dumps(rows));h=d/'harness.py';h.write_text('''import ctypes as C,json,pathlib,sys
folder=pathlib.Path(sys.argv[1]);rows=json.loads(pathlib.Path(sys.argv[2]).read_text());selector=sys.argv[3]
ls={n:C.CDLL(str(folder/(n+'.so'))) for n in ('units','jiff')}
for r in rows:
 if selector!='both' and selector!=r['group']:continue
 f=getattr(ls[r['group']],r['symbol']);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64
 if f(*r['args'])!=r['value']:raise SystemExit(1)
raise SystemExit(0)
''')
 pos=subprocess.run([sys.executable,str(h),str(exact),str(rp),'both'],env={'PATH':'','LD_DEBUG':'libs'},capture_output=True,text=True);assert pos.returncode==0,pos.stderr[-1000:]
 init=[x for x in pos.stderr.splitlines() if 'calling init:' in x and x.strip().endswith(str(exact/lib.name))]
 assert len(init)==1,"single actual provider init"
 neg={}
 for group in ('units','jiff'):
  r=subprocess.run([sys.executable,str(h),str(bad),str(rp),group],env={'PATH':''});assert r.returncode==1;neg[group]=r.returncode
 print(json.dumps({'provider_pack_sha256':sha(lib.read_bytes()),'provider_catalog_sha256':sha(cat.read_bytes()),'caller_units_commit':'320ee435899133fe3e1cfd8acf24be135a2eff2c','caller_jiffies_commit':'5f396054d002b404c8e300c20a64f8dfe2e6d4a5','owner_receipt_blobs':{'units':blob(unitreceipt.read_bytes()),'jiffies':blob(jireceipt.read_bytes())},'actual_callers':proof,'actual_loader_provider_init_count':len(init),'actual_loader_distinct_caller_DSOs':2,'interleaved_native_calls':len(rows),'calls_by_owner':{g:sum(x['group']==g for x in rows) for g in ('units','jiff')},'positive_exit':pos.returncode,'same_abi_wrong_provider_separate_exits':neg,'transcript_sha256':sha(json.dumps(rows,sort_keys=True).encode()),'scope':'Two separately published ordinary copied-temperature and supplied integer unit conversion DSOs concurrently loaded in one userspace process; single exact math provider loader init, real signed/unsigned typed imports and interleaved value/guard checks. Prior original C receipt blobs pinned; this is not a new original C corpus, no actual time, timer, device, sensor, kernel state or production modification.'},indent=2,sort_keys=True))
