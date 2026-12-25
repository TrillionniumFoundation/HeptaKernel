#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original complete anonymous parity/rank corpus, all four timing positions."""
import argparse,hashlib,importlib.util,json,re,struct,subprocess,tempfile
from pathlib import Path
from linux_parity8_table_projection_v3 import ROOT,COMP,DEC,OLD,OO,NEW,NO,PR,PO,sha,run,load
def main():
 p=argparse.ArgumentParser()
 for k in ('prior-root','compiler','analyzer','output'):p.add_argument('--'+k,type=Path,required=True)
 p.add_argument('--flip',type=int,choices=(0,1,2,3),required=True);a=p.parse_args();r=a.prior_root.resolve()
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 cmp=load('compare',r/'tests/linux_scalar_parity_fns_values_v1_compare.py');dec=load('strict',a.analyzer)
 hist=json.loads((r/'docs/evidence/native-linux-scalar-parity-fns-values-v1.json').read_bytes())
 pb=(r/'src/linux_bit_scan_v1.hepta').read_bytes();assert sha(pb)==PR
 src=[('old',(r/'src/linux_scalar_parity_fns_values_v1.hepta').read_bytes(),OLD,OO),
      ('xor_fold',(ROOT/'src/linux_parity8_fold_v2.hepta').read_bytes(),'27ec96dab83c8abf55f0f15ce522b165f5d6a4ca9fc91528d727ab7cd4d5e235','d4b87c33fadd4297b914ab68d7607bcea28bff49e7c950fff9fcc15447ad9631'),
      ('projection',(ROOT/'src/linux_parity8_table_projection_v3.hepta').read_bytes(),NEW,NO)]
 dec.NAMES=set(cmp.NAMES)|set(re.search(rb'^exports\(([^)]*)\)',pb,re.M).group(1).decode().split(','));assert len(dec.NAMES)==7
 with tempfile.TemporaryDirectory() as t:
  d=Path(t);sos=[];st={}
  for k,b,source,objsha in src:
   assert sha(b)==source;fn=sum(len(re.findall(rb'^fn ',x,re.M)) for x in (b,pb))
   oo=[]
   for i,(z,pin) in enumerate(((pb,PO),(b,objsha))):
    raw=run(a.compiler.resolve(),input=z,env={'PATH':''});assert sha(raw)==pin and raw==run(a.compiler.resolve(),input=z,env={'PATH':''});o=d/(k+str(i)+'.o');o.write_bytes(raw);oo.append(o)
   rel=run('readelf','-Wr',oo[1]);assert rel.count(b'R_X86_64_PLT32')==1 and rel.count(b'native_linux_ffs64_nonzero_v1')==1 and b'There are no relocations' in run('readelf','-Wr',oo[0])
   so=d/(k+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*oo);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   z=dec.analyze(so,fn);assert z['engineering_pass']==7 and z['engineering_hold']==0;st[k]=z;sos.append(so)
  # All complete seven-export graphs strict before any target.
  path=r/'tests/fixtures/linux_scalar_parity_fns_values_v1/oracle.c';assert sha(path.read_bytes())==hist['harnesses']['tests/fixtures/linux_scalar_parity_fns_values_v1/oracle.c']['sha256']
  oracle=d/'c.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',path,'-o',oracle)
  raw=b''.join(struct.pack('<4Q',m,w,n,cmp.model(m,w,n)) for m,w,n in cmp.cases());assert sha(raw)==hist['comparison']['corpus_sha256'];corpus=d/'corpus.bin';corpus.write_bytes(raw)
  exe=d/'bench';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-Wno-misleading-indentation',ROOT/'tests/fixtures/linux_parity8_table_projection_v3/original_corpus_bench.c','-o',exe,'-ldl')
  lines=run(exe,*sos,oracle,corpus,a.flip).decode().splitlines();out={}
  for line in lines:
   m,k,c,n,s=line.split();out.setdefault(m,{})[k]=dict(calls=int(c),ns=int(n),sum=int(s))
  assert len(out)==2 and all(len(v)==4 for v in out.values())
  a.output.write_text(json.dumps(dict(status='PASS_ORIGINAL_CORPUS_COST',flip=a.flip,corpus_sha256=hist['comparison']['corpus_sha256'],preflight_calls=126656*4,strict=st,measurements=out,scope='Only original anonymous scalar parity/rank values. Same unchanged rank source across all HIA arms. No actual kernel, network, memory or state.'),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
