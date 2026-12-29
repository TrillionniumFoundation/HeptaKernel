#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only-to-kernel static analysis of the exact original three-object math graph.
No alternative graph and no ELF invocation. Anonymous supplied numerical formula only.
"""
import argparse,hashlib,importlib.util,json,os,re,subprocess
from pathlib import Path
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def run(args,**kw):return subprocess.run(list(map(str,args)),check=True,capture_output=True,timeout=120,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for k in ('root','lock','compiler','resource-root','build'):p.add_argument('--'+k,required=True,type=Path)
 a=p.parse_args();r=a.root.resolve();b=a.build.resolve();co=a.compiler.resolve();fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000;assert sha(co.read_bytes())==PIN
 b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
 lock=json.loads(a.lock.read_bytes());assert lock['fixed_head']=='28e054fdd50ca2b1ed521cb9eb9525f3e5ea4bf4'
 for e in lock['files']:
  x=(r/e['path']).read_bytes();assert (sha(x),blob(x))==(e['sha256'],e['blob'])
 dp=r/'tests/linux_sched_supplied_xxh64_stack_decoder_v1.py';assert sha(dp.read_bytes())=='0277c9bba4fffc7257069921211fd0513e80c0ef6567e6ac4a52a672f7ca7499'
 spec=importlib.util.spec_from_file_location('approved_decoder',dp);dec=importlib.util.module_from_spec(spec);spec.loader.exec_module(dec)
 rc=json.loads((r/'validation/native-linux-sched-pelt-segments-scalar-v1-20261224/receipt.json').read_bytes());names=['linux_sched_pelt_segments_scalar_v1','linux_sched_pelt_decay_scalar_v1','linux_sched_pelt_segments_v1'];sp=[(r/'src'/(x+'.hepta')).read_bytes() for x in names];assert [sha(x) for x in sp]==[rc['source_sha256'],rc['provider_identities']['decay']['source'],rc['base_source_sha256']]
 pairs=[]
 for i,s in enumerate(sp):
  pp=[]
  for j in (0,1):
   o=b/f'{i}-{j}.o';o.write_bytes(run(['env','-i','PATH=',co],input=s))
   got=run(['nm','-u',o]).decode().split();assert got==(['U','native_linux_sched_pelt_decay_scalar_v1'] if i==0 else [])
   assert run(['readelf','-Wr',o]).decode().count('R_X86_64_PLT32')==(2 if i==0 else 0);pp.append(o)
  assert pp[0].read_bytes()==pp[1].read_bytes();pairs.append(pp)
 assert [sha(x[0].read_bytes()) for x in pairs]==[rc['native_object_sha256'],rc['provider_identities']['decay']['object'],rc['base_object_sha256']]
 ns=set();ct=0
 for s in sp:ns.update(re.search(rb'^exports\((.*)\)$',s,re.M)[1].decode().split(','));ct+=len(re.findall(rb'^fn ',s,re.M))
 records=[]
 for k in (0,1):
  so=b/f'old-{k}.so';oo=[x[k] for x in pairs]
  run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(oo if k==0 else oo[::-1])]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so])
  if k==0:assert sha(so.read_bytes())==rc['linked_shared_sha256']
  try:st=dec.analyze(so,ct,ns);gate=all(e['old_16KiB_engineering_bound_pass'] for e in st['entries'].values());rec=dict(strict_pass=gate,static=st,library_sha256=sha(so.read_bytes()))
  except AssertionError as e:rec=dict(strict_pass=False,decoder_refusal=str(e),library_sha256=sha(so.read_bytes()))
  records.append(rec)
 result=dict(status='PASS' if all(x['strict_pass'] for x in records) else 'HOLD',records=records,source_sha256=[sha(x) for x in sp],objects_sha256=[sha(x[0].read_bytes()) for x in pairs],candidate_graph_built=False,actual_invocations=0)
 (b/'static.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result['status'])
if __name__=='__main__':main()
