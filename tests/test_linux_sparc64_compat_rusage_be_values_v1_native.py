#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Direct raw BE copied numeric projection against actual original C and canonical chain."""
import argparse,ctypes as C,json,hashlib as H,pathlib as P,sys,random,struct,os,subprocess as S
import test_linux_sparc64_compat_rusage_be_reuse_v1_native as baseline
import test_linux_abi_values_linked_v1_native as core
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sparc64_compat_rusage_be_values_v1 import author
LOCK=ROOT/'compatibility/linux-sparc64-compat-rusage-be-values-v1-source-lock.json'
iv=lambda p:core.ident(p.read_bytes())
NAME='native_linux_sparc64_compat_rusage_be_values_v1';ERR=(1<<64)-22
def native(d,compiler,src):
 d.mkdir();o=d/'direct.o';core.compile_obj(compiler,src,o);so=d/'provider.so';core.link([o],so);core.check_roster(so,[NAME]);assert not core.run(['nm','-u',so]).strip()
 lib=C.CDLL(str(so));f=getattr(lib,NAME);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
 return f,iv(o),iv(so),lib
def invoke(f,raw,il=144,ol=72,n=13):
 i=C.create_string_buffer(b'q'*n+raw+b'c'*16);o=C.create_string_buffer(b'\xa7'*(n+92));before=bytes(o);prior=bytes(i)
 rc=f(C.addressof(i)+n,il,C.addressof(o)+n,ol);v=bytes(o)
 assert bytes(i)==prior and v[:n]==before[:n] and v[n+72:]==before[n+72:]
 if rc:assert v==before
 return rc,v[n:n+72]
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','sparc-compat-header','build','compiler','sparc-root','qemu-sparc64','endian-source'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);compiler=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';endian=a.endian_source.resolve();l=json.loads(LOCK.read_text())
 assert all(iv(ROOT/p)==i for p,i in l['inputs'].items());b=json.loads((ROOT/l['base_lock']).read_text());prior=json.loads((ROOT/l['baseline_receipt']).read_text())
 assert all(iv(a.linux_root/p)==i for p,i in b['source'].items()) and iv(a.sparc_compat_header)==b['sparc_compat_header'] and iv(gcc)==b['sparc_gcc'] and iv(qemu)==b['qemu'] and iv(endian)==b['endian_provider']['source']
 core.tool(compiler,b['compiler_sha256']);src=(ROOT/l['new_source']).read_bytes();assert src==author((ROOT/l['old_source']).read_text()).encode()
 pairs=[native(d/('cold_'+n),compiler,src) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3]
 chains=[baseline.link(d/('chain_'+n),compiler,b,endian) for n in ('a','b')];assert chains[0][1]==chains[1][1]==prior['provider']
 rng=random.Random(0x72144);edges=[0,1,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,2**64-1]
 rows=[struct.pack('>18Q',*([v]*18)) for v in edges]+[struct.pack('>18Q',*[v if n==k else 0 for n in range(18)]) for k in range(18) for v in edges]+[rng.randbytes(144) for _ in range(256)]
 sha=H.sha256();guards=0
 for i,raw in enumerate(rows):
  want=baseline.model(raw);sha.update(raw+want)
  for pair,chain in zip(pairs,chains):assert invoke(pair[0],raw,n=13+i%8)==baseline.compose(chain[0],raw)==(0,want)
 assert sha.hexdigest()==prior['transcript_sha256']
 for f,*_ in pairs:
  for il,ol in ((0,72),(143,72),(145,72),(144,0),(144,71),(144,73)):
   assert invoke(f,rows[1],il,ol)[0]==ERR;guards+=1
 refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];c=baseline.original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label;p.write_text(baseline.cprog(c,rows,neg));core.run([gcc,'-'+opt,*flags,'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env);hdr=core.run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 assert refs==prior['originals']
 muts={}
 for name,x,y in [('wrong_LE_half','base:u64 = const() {"value":4}','base:u64 = const() {"value":0}'),('skip_last_byte','cap:u64 = const() {"value":72}','cap:u64 = const() {"value":71}'),('wrong_field_stride','eight:u64 = const() {"value":8}','eight:u64 = const() {"value":7}')]:
  mut=src.replace(x.encode(),y.encode(),1);assert mut!=src;f,o,*_=native(d/name,compiler,mut)
  raw=bytes(range(144));assert invoke(f,raw)!=(0,baseline.model(raw));muts[name]=o
 r={'status':'PASS','new_hia_exports':1,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'prior_chain_provider':chains[0][1],'canonical_chain_receipt':iv(ROOT/l['baseline_receipt']),'cases_per_provider':len(rows),'guards':guards,'mutants':muts,'originals':refs,'transcript_sha256':sha.hexdigest(),'scope':'pure already copied supplied 144->72 numeric BE fields only; no actual usage, task, identities, system operations or user memory','physical_sparc64':'HOLD; actual SPARC64 BE C QEMU-user, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'mutants':len(muts)}))
if __name__=='__main__':main()
