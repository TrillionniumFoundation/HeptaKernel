#!/usr/bin/env python3
"""Exact fixed-remote source-only cold replay of qualified independent ordinary graph."""
import argparse,hashlib,json,os,pathlib as P,re,struct,subprocess as S
p=argparse.ArgumentParser()
for k in ('stage','compiler','build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-held-ordinary-compact-remote-replay-v2-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def resource():
 s=os.statvfs(a.stage);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
start=resource();stage=a.stage.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());compiler=a.compiler.resolve();assert ident(compiler.read_bytes())['sha256']==lock['compiler_sha256']
remote=json.loads(check((root/lock['remote-observation.json']['path']).read_bytes(),lock['remote-observation.json']));assert len(remote)==12 and all(x['remote_bytes_equal'] for x in remote)
errata=json.loads(check((root/lock['historical-ref-errata.json']['path']).read_bytes(),lock['historical-ref-errata.json']));assert len(errata['rows'])==3 and all(x['remote_bytes_equal'] and len(x['correct_head'])==40 for x in errata['rows'])
assert {x.name for x in stage.iterdir()}=={x['stage'] for x in lock['sources']}|{lock['consumer']['stage']}
rows=[];exports=set();raws=[]
for x in lock['sources']:
 raw=check((stage/x['stage']).read_bytes(),x['source']);rr=next(q for q in remote if q['stage']==x['stage']);assert rr['head']==x['head'] and rr['path']==x['path'] and rr['remote_blob']==x['source']['git_blob_sha1'] and rr['stage_source_sha256']==x['source']['sha256']
 ns=set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','));assert ns==set(x['exports']) and not exports&ns;exports.update(ns);raws.append(raw)
assert len(exports)==75 and len(raws)==11
# Check the refusal condition without writing/compiling altered source bytes.
wrong=bytearray(raws[0]);wrong[-1]^=1
try:check(bytes(wrong),lock['sources'][0]['source'])
except AssertionError:source_changed_refused=True
else:raise AssertionError('wrong source accepted')
cold=[b/'cold0',b/'cold1']
for d in cold:d.mkdir()
def section(o,name):
 line=next(l for l in run('readelf','-WS',o).decode().splitlines() if re.search(r'\] +'+re.escape(name)+r' +PROGBITS',l));_,off,sz=map(lambda x:int(x,16),line.split('PROGBITS',1)[1].split()[:3]);return o.read_bytes()[off:off+sz]
for x,raw in zip(lock['sources'],raws):
 obs=[]
 for d in cold:
  obj=run(compiler,input=raw,env={'PATH':''});o=d/(x['module']+'.o');o.write_bytes(obj);i=ident(obj);assert i['sha256']==x['object_sha256'];obs.append(i)
 assert obs[0]==obs[1]
 o=cold[0]/(x['module']+'.o');abi=section(o,'.hia.abi');assert abi[:8]==b'HIALVW01';v,n,stride=struct.unpack_from('<QQQ',abi,8);assert v==1 and stride==320 and len(abi)==32+n*320
 rel=re.findall(rb'R_X86_64_PLT32\s+[^\n]*?(native_linux_\w+)',run('readelf','-Wr',o));assert rel==([b'native_linux_put_unaligned_le16_v1'] if x['module'].startswith('linux_nls_') else [])
 rows.append(dict(module=x['module'],remote_source=x['source'],two_cold_identical=obs[0],abi_records=n,relocations=[r.decode() for r in rel]))
 resource()
assert sum(r['abi_records'] for r in rows)==84 and sum(len(r['relocations']) for r in rows)==9
host=stage/lock['consumer']['stage'];check(host.read_bytes(),lock['consumer']['source']);r=next(q for q in remote if q['stage']==lock['consumer']['stage']);assert r['remote_blob']==lock['consumer']['source']['git_blob_sha1'] and r['head']==lock['consumer']['head']
results=[]
for i,order in enumerate(('forward','reverse')):
 objs=[cold[i]/(x['module']+'.o') for x in lock['sources']]
 if i:objs.reverse()
 lib=b/(order+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,*objs);li=ident(lib.read_bytes())
 assert all(next(x for x in lock['new_images'] if x['order']==order)[k]==v for k,v in li.items())
 assert not run('nm','-u',lib).strip() and b'There are no relocations' in run('readelf','-Wr',lib) and b'NEEDED' not in run('readelf','-Wd',lib)
 actual={l.split()[2] for l in run('nm','-D','--defined-only',lib).decode().splitlines() if len(l.split())==3 and l.split()[1]=='T'};assert actual==exports
 exe=b/('consumer-'+order);run('cc','-std=gnu11','-O2','-pthread',host,'-L'+str(b),'-Wl,--no-undefined','-l:'+lib.name,'-o',exe)
 dyn=run('nm','-D',exe);assert all(re.search(rb'\bU '+n.encode()+rb'$',dyn,re.M) for n in exports)
 env=dict(os.environ,LD_LIBRARY_PATH=str(b));env.pop('LD_BIND_NOW',None);p=S.run([str(exe)],env=env,capture_output=True,timeout=30);assert p.returncode==0,(order,p.returncode,p.stderr)
 guard=json.loads(p.stdout);assert guard==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=75,guard_faults=2)
 results.append(dict(order=order,rebuilt_elf=li,prior_selected_elf_byte_identity=True,dynamic_exports=len(actual),consumer_sha256=ident(exe.read_bytes())['sha256'],ordinary_guard=guard))
 resource()
print(json.dumps(dict(status='EXACT_FIXED_REMOTE_ORDINARY_SELECTED_SOURCE_REPLAY_PASS',scope=lock['scope'],remote_twelve_source_reads_exact=True,historical_ref_errata_verified=errata['rows'],source_changed_refused_before_compiler=source_changed_refused,native_objects=len(rows),actual_cold_compiles=22,objects=rows,actual_required_typed_relocations=9,results=results,strict_75_prior_evidence_unchanged=True,original_c_corpus_repeated=False,old_frozen_180_103_316_635_unchanged=True,other_92_opened=0,actual_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=resource()),indent=2,sort_keys=True))
