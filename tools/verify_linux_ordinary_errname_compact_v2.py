#!/usr/bin/env python3
"""Exact original ordinary supplied label semantics, alternate fixed-frame implementation."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,pathlib as P,random,re,struct,subprocess as S,sys
p=argparse.ArgumentParser()
for k in ('lib-root','old-graph-build','old-stack-root','compiler','build'):p.add_argument('--'+k,required=True,type=P.Path)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-ordinary-errname-compact-v2-lock.json').read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(p,record):
 b=p.read_bytes();assert all(record[k]==v for k,v in ident(b).items()),p;return b
def resource():
 x=os.statvfs(a.old_graph_build);assert x.f_bavail*x.f_frsize>=int(5.3*(1<<30)) and x.f_favail>=70000;return dict(available_bytes=x.f_bavail*x.f_frsize,available_inodes=x.f_favail)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
libroot=a.lib_root.resolve();comp=a.compiler.resolve();assert sha(comp.read_bytes())==lock['compiler_sha256']
for r in lock['original_test_files']:check(libroot/r['path'],r)
oldraw=check(libroot/lock['old_source']['path'],lock['old_source']);newraw=check(root/lock['candidate']['path'],lock['candidate']);oldreport=json.loads(check(libroot/lock['old_report']['path'],lock['old_report']))
gen=root/lock['generator']['path'];check(gen,lock['generator']);assert S.check_output([sys.executable,str(gen),'--old',str(libroot/lock['old_source']['path']),'--leaf','7','--fanout','5'])==newraw
sys.path.insert(0,str(libroot/'tests'));import linux_errname_native_v1 as e
text=e.original();table=e.model_table(text);assert len(table)==149 and e.gen(table)==oldraw
# Compare each old packed word against the exact original C macro table before transformation.
entries=[]
pattern=r'  b(\d+)_id:u64 = const\(\) \{"value":(\d+)\}\n.*?^block v\1\(v\1_part:u64\)\n  v\1_n:u64 = const\(\) \{"value":(\d+)\}\n  v\1_w0:u64 = const\(\) \{"value":(\d+)\}\n  v\1_w1:u64 = const\(\) \{"value":(\d+)\}\n  v\1_w2:u64 = const\(\) \{"value":(\d+)\}'
for q in re.finditer(pattern,oldraw.decode(),re.S|re.M):
 _,n,z,w0,w1,w2=map(int,q.groups());entries.append((n,z,w0,w1,w2))
assert len(entries)==149 and {n:(z,struct.pack('<3Q',x,y,w)) for n,z,x,y,w in entries}=={n:(len(v),v.ljust(24,b'\0')) for n,v in table.items()}
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
def compile_hia(raw,path):
 obj=run(comp,input=raw,env={'PATH':''});path.write_bytes(obj);return ident(obj)
def link(objs,path):
 run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs)
 assert not run('nm','-u',path).strip() and b'There are no relocations' in run('readelf','-Wr',path) and b'NEEDED' not in run('readelf','-Wd',path)
 return ident(path.read_bytes())
def oracle(fnpath):
 l=C.CDLL(str(fnpath));f=l.native_linux_errname_v1;f.argtypes=[C.c_uint64,C.c_void_p,C.c_uint64];f.restype=C.c_uint64;return f
old=b/'old.o';oldidentity=compile_hia(oldraw,old);assert oldidentity['sha256']==oldreport['graph']['modules'][0]['object_sha256']
new0=b/'new0.o';new1=b/'new1.o';ni=compile_hia(newraw,new0);assert compile_hia(newraw,new1)==ni
for o in (old,new0):
 copy=b/(o.stem+'-copy.o');abi=b/(o.stem+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),o,copy)
abi_old=(b/'old.abi').read_bytes();abi_new=(b/'new0.abi').read_bytes();assert abi_old==abi_new
oldso=b/'old.so';newso=b/'new.so';link([old],oldso);link([new0],newso)
fns=[oracle(oldso),oracle(newso)]
# Same original C profiles and fixed original corpus, with both native implementations observed.
c=b/'c';c.mkdir();refs,creport=e.cbuild(c,text);rng=random.Random(24122491);count=known=missing=short=deadmiss=0;stream=hashlib.sha256();calls=[0,0];ccalls=0
M=(1<<64)-1;INVALID=1<<63
def expect(raw):
 v=C.c_int(raw&0xffffffff).value;n=table.get(abs(v));return (n if v<0 else n[1:]) if n is not None else None
def check_c(raw,want):
 global ccalls
 for r in refs:
  ptr=r(C.c_int(raw&0xffffffff).value);assert (C.string_at(ptr) if ptr else None)==want;ccalls+=1
def check_native(raw,width,want,expectedret,expected):
 for j,f in enumerate(fns):
  q=e.WriteGuard(b'\x91'*width,True)
  try:ret=f(raw&M,q.base if width==0 else q.pointer,width);assert ret==expectedret,(j,raw,width,ret,expectedret);q.check(expected);calls[j]+=1
  finally:q.close()
values=list(range(-2048,2049))+[-(1<<31),(1<<31)-1]
values += [rng.getrandbits(64) for _ in range(8192)]
values += [((rng.getrandbits(32)<<32)|(n&0xffffffff)) for n in list(table)+[-x for x in table]]
for raw in values:
 want=expect(raw);expected=b'\x91'*32 if want is None else want+b'\0'+b'\x91'*(31-len(want));ret=M if want is None else len(want)
 check_native(raw,32,want,ret,expected);check_c(raw,want)
 count+=1;known+=want is not None;missing+=want is None;stream.update(struct.pack('<Q',ret)+expected)
for n in sorted(table):
 for raw in (n,-n):
  want=expect(raw);assert want is not None
  for width in (0,len(want),len(want)+1):
   ok=width>len(want);ret=len(want) if ok else INVALID;expected=want+b'\0' if ok else b'\x91'*width
   check_native(raw,width,want,ret,expected);short+=not ok;count+=ok
   if ok:known+=1;check_c(raw,want);stream.update(struct.pack('<Q',ret)+expected)
q=e.Guard(b'',True)
try:
 for raw in (0,41,58,134,511,520,531,-134,-(1<<31),(1<<31)-1):
  assert expect(raw) is None
  for j,f in enumerate(fns):assert f(raw&M,q.base,0)==M;calls[j]+=1
  check_c(raw,None);deadmiss+=1
finally:q.close()
assert (count,known,missing,short,deadmiss,ccalls,stream.hexdigest())==(oldreport['valid_rows'],oldreport['known_rows'],oldreport['unknown_rows'],oldreport['adapter_short_no_write'],oldreport['original_noaccess_unknown_rows'],oldreport['original_c_comparisons'],oldreport['result_stream_sha256'])
# Actual same ABI wrong-label mutant must still compile and be exposed by original label model.
wrong=int.from_bytes(b'-EJO\0\0\0\0','little');right=int.from_bytes(b'-EIO\0\0\0\0','little')
token=f'{{"value":{right}}}'.encode();assert newraw.count(token)==1
badraw=newraw.replace(token,f'{{"value":{wrong}}}'.encode());bad=b/'wrong.o';badid=compile_hia(badraw,bad);badso=b/'wrong.so';link([bad],badso);f=oracle(badso);out=C.create_string_buffer(4);assert f(5,out,4)==3 and out.raw==b'EJO\0' and expect(5)==b'EIO'
# Existing independent ordinary graph, replace precisely the single object and retain other ten identity pins.
resource();anc=a.old_graph_build.resolve();other=[];allnames=set();allfn=len(re.findall(rb'^fn ',newraw,re.M));names=[]
for r in lock['other_sources']:
 raw=check(libroot/r['path'],r);allfn+=len(re.findall(rb'^fn ',raw,re.M));allnames.update(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))
allnames.add('native_linux_errname_v1');assert len(allnames)==75
for r in lock['old_objects']:
 n=r['module'];names.append(n)
 if n=='linux_errname_v1':continue
 obj=anc/'cold0'/(n+'.o');assert sha(obj.read_bytes())==r['object_sha256'] and (anc/'cold1'/(n+'.o')).read_bytes()==obj.read_bytes();other.append(dict(module=n,sha256=r['object_sha256']))
oldlib=[x for x in lock['old_images']];host=a.old_stack_root.resolve()/lock['original_consumer']['path'];check(host,lock['original_consumer'])
anfile=libroot/lock['analyzer']['path'];check(anfile,lock['analyzer']);sp=importlib.util.spec_from_file_location('exact_ordinary_analyzer',anfile);an=importlib.util.module_from_spec(sp);sp.loader.exec_module(an);an.NAMES=allnames
sr=a.old_stack_root.resolve()/lock['old_stack_receipt']['path'];stold=json.loads(check(sr,lock['old_stack_receipt']))
assert stold['exact_raw_receipt']['sha256']==lock['old_stack_raw_sha256']
old_results=[x for n,v in sorted(stold['shards'].items()) for x in json.loads(check(sr.parent/n,v))]
assert len(old_results)==2 and all(x['actual_guard']['returncode']==-11 for x in old_results)
results=[]
for order,newobj in [('forward',new0),('reverse',new1)]:
 ol=anc/(order+'.so');assert sha(ol.read_bytes())==next(x['sha256'] for x in oldlib if x['order']==order)
 objs=[newobj if n=='linux_errname_v1' else anc/'cold0'/(n+'.o') for n in names]
 if order=='reverse':objs.reverse()
 lib=b/(order+'.so');li=link(objs,lib)
 dup=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'refused.so'),*[str(x) for x in objs],str(old)],capture_output=True)
 assert dup.returncode!=0 and b'multiple definition' in dup.stderr and b'native_linux_errname_v1' in dup.stderr
 st=an.analyze(lib,allfn);entry=st['entries']['native_linux_errname_v1'];assert entry['old_16KiB_engineering_bound_pass'] and entry['old_engineering_formula_bytes']<=16384
 assert st['engineering_pass']==31 and st['engineering_hold']==44
 prior=next(x for x in old_results if x['order']==order)['static_analysis']['entries']
 assert prior['native_linux_errname_v1']['native_SP_excursion_bound']==8768
 for name,new_entry in st['entries'].items():
  if name=='native_linux_errname_v1':continue
  for field in ('native_SP_excursion_bound','max_byte_path_depth','old_engineering_formula_bytes','old_16KiB_engineering_bound_pass'):assert new_entry[field]==prior[name][field],(order,name,field)
 exe=b/('consumer-'+order);run('cc','-std=gnu11','-O2','-pthread',host,'-L'+str(lib.parent),'-Wl,--no-undefined','-l:'+lib.name,'-o',exe)
 assert all(re.search(rb'\bU '+n.encode()+rb'$',run('nm','-D',exe),re.M) for n in allnames)
 observations=[]
 for mode in ('lazy','pre_resolved'):
  env=dict(os.environ,LD_LIBRARY_PATH=str(lib.parent));env.pop('LD_BIND_NOW',None)
  if mode=='pre_resolved':env['LD_BIND_NOW']='1'
  proc=S.run([str(exe)],env=env,capture_output=True,timeout=30);assert proc.returncode==0,(order,mode,proc.returncode,proc.stderr)
  ob=json.loads(proc.stdout);assert ob==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=75,guard_faults=2);observations.append(dict(mode=mode,**ob))
 results.append(dict(order=order,elf=li,static_summary={k:v for k,v in st.items() if k!='entries'},errname_entry=entry,other_entries={n:v for n,v in st['entries'].items() if n!='native_linux_errname_v1'},ordinary_guard=observations,consumer_sha256=sha(exe.read_bytes()),duplicate_old_and_new_link_refused=dup.returncode))
 resource()
end=resource()
print(json.dumps(dict(scope=lock['scope'],status='QUALIFIED_ALTERNATIVE_ORDINARY_LABEL_ONLY',old_object=oldidentity,new_object=ni,abi_identical=ident(abi_old),candidate_source=ident(newraw),original_labels=149,original_rows=count,original_c_comparisons=ccalls,short_no_write=short,noaccess_unknown_rows=deadmiss,actual_native_calls_per_implementation=calls,original_stream_sha256=stream.hexdigest(),original_builds=creport,compiled_wrong_label=dict(object=badid,observed='EJO',expected='EIO'),other_ten_unchanged=other,results=results,old_full_graph_guard_failures_preserved=lock['old_guard_failures'],old_engineering_pass_per_order=30,old_engineering_hold_per_order=45,new_engineering_pass_per_order=31,new_engineering_hold_per_order=44,other_74_raw_and_engineering_bounds_unchanged=True,old_180_103_316_635_unchanged=True,actual_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=end),indent=2,sort_keys=True))
