#!/usr/bin/env python3
"""Small real ordinary compiler-helper combination, no actual toolchain replacement."""
import argparse,hashlib,importlib.util,json,os,pathlib as P,re,struct,subprocess as S
p=argparse.ArgumentParser()
for k in ('stage','compiler','analyzer','build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-libgcc-ordinary-joint-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def resource():
 s=os.statvfs(a.stage);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());comp=a.compiler.resolve();assert ident(comp.read_bytes())['sha256']==lock['compiler_sha256'];cold=[b/'cold0',b/'cold1']
for d in cold:d.mkdir()
def rec(o):
 l=next(x for x in run('readelf','-WS',o).decode().splitlines() if re.search(r'\] +\.hia.abi +PROGBITS',x));_,off,sz=map(lambda x:int(x,16),l.split('PROGBITS',1)[1].split()[:3]);raw=o.read_bytes()[off:off+sz];assert raw[:8]==b'HIALVW01';v,n,st=struct.unpack_from('<QQQ',raw,8);assert v==1 and st==320 and len(raw)==32+n*320;out=[]
 for i in range(n):
  at=32+i*320;k,l,ar,ret,eff=struct.unpack_from('<5Q',raw,at);pars=list(struct.unpack_from('<'+'Q'*ar,raw,at+40));nm=raw[at+168:at+168+l].decode();out.append(dict(kind=k,name=nm,params=pars,result=ret,effects=eff))
 return out
rows=[];allfn=0;exports={};imports=[];plts=[]
for m in lock['sources']:
 raw=check((a.stage/m['stage']).read_bytes(),m['source']);allfn+=len(re.findall(rb'^fn ',raw,re.M));ns=set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))
 obs=[]
 for d in cold:
  o=d/(m['module']+'.o');o.write_bytes(run(comp,input=raw,env={'PATH':''}));i=ident(o.read_bytes());assert i['sha256']==m['object_sha256'];obs.append(i)
 assert obs[0]==obs[1];o=cold[0]/(m['module']+'.o');r=rec(o);assert ns=={v['name'] for v in r if v['kind']==2}
 for v in r:
  if v['kind']==2:assert v['name'] not in exports;exports[v['name']]=(m['module'],v)
  else:assert v['kind']==1;imports.append((m['module'],v))
 rel=re.findall(rb'R_X86_64_PLT32\s+[^\n]*?(native_linux_\w+)',run('readelf','-Wr',o));plts.extend((m['module'],x.decode()) for x in rel);rows.append(dict(module=m['module'],object=obs[0],abi=r,actual_plt32=[x.decode() for x in rel]))
 resource()
assert len(exports)==17 and len(imports)==4 and len(plts)==5
for caller,x in imports:
 provider,y=exports[x['name']];assert caller!=provider and {k:v for k,v in x.items() if k!='kind'}=={k:v for k,v in y.items() if k!='kind'} and any(m==caller and n==x['name'] for m,n in plts)
assert {x[0] for x in plts}=={'linux_libgcc_clz_ctz_values_v1'}
host=root/lock['consumer']['path'];check(host.read_bytes(),lock['consumer']);anfile=a.analyzer.resolve();check(anfile.read_bytes(),lock['analyzer']);sp=importlib.util.spec_from_file_location('exact_ordinary_analyzer',anfile);an=importlib.util.module_from_spec(sp);sp.loader.exec_module(an);an.NAMES=set(exports)
results=[]
for i,order in enumerate(('forward','reverse')):
 objs=[cold[i]/(x['module']+'.o') for x in lock['sources']]
 if i:objs.reverse()
 lib=b/(order+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,*objs);assert not run('nm','-u',lib).strip() and b'There are no relocations' in run('readelf','-Wr',lib) and b'NEEDED' not in run('readelf','-Wd',lib)
 assert {l.split()[2] for l in run('nm','-D','--defined-only',lib).decode().splitlines() if len(l.split())==3 and l.split()[1]=='T'}==set(exports)
 miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'refused.so'),*[str(x) for x in objs if x.name!='linux_bit_scan_v1.o']],capture_output=True);assert miss.returncode!=0 and b'native_linux_fls32_v1' in miss.stderr
 st=an.analyze(lib,allfn);assert st['engineering_pass']==17 and st['engineering_hold']==0
 exe=b/('consumer-'+order);run('cc','-std=gnu11','-O2','-pthread',host,'-L'+str(b),'-Wl,--no-undefined','-l:'+lib.name,'-o',exe);dyn=run('nm','-D',exe);assert all(re.search(rb'\bU '+n.encode()+rb'$',dyn,re.M) for n in exports)
 proc=S.run([str(exe)],env=dict(os.environ,LD_LIBRARY_PATH=str(b)),capture_output=True,timeout=30);assert proc.returncode==0,(proc.returncode,proc.stderr);g=json.loads(proc.stdout);assert g==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=139,guard_faults=2)
 results.append(dict(order=order,elf=ident(lib.read_bytes()),static=st,ordinary_guard=g,consumer=ident(exe.read_bytes()),missing_provider_rejected=miss.returncode))
 resource()
print(json.dumps(dict(scope=lock['scope'],status='EXACT_ORDINARY_5_OBJECT_17_EXPORT_JOINT_PASS',objects=5,unique_exports=17,two_cold_compiles=10,typed_imports=4,actual_plt32=5,actual_abi_records=sum(len(r['abi']) for r in rows),machine_objects=rows,results=results,actual_original_corpus_replayed=0,prior_original_evidence_preserved=True,actual_toolchain_replacements=0,actual_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=resource()),indent=2,sort_keys=True))
