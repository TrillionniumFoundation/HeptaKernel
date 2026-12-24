#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied timeval structures, no actual timer or clock operations."""
import argparse,hashlib as H,json,os,pathlib as P,random,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_itimerval_values_v1_native as old
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sparc64_itimerval_be_values_v1 import author,SELECTED,symbol
LOCK=ROOT/'compatibility/linux-sparc64-itimerval-be-values-v1-source-lock.json';ERR=(1<<64)-22
iv=lambda p:core.ident(p.read_bytes())
def model(p,bytes_):
 _,aw,bw,kind,_=p;values=raw.words(bytes_,aw*2,'big')
 values=[v-(1<<(8*w)) if v&(1<<(8*w-1)) else v for v,w in zip(values,aw*2)]
 if kind=='get':
  if any(v<0 or (i%2 and v>=1000000) for i,v in enumerate(values)):return ERR,None
  result=[v*1000 if i%2 else v for i,v in enumerate(values)]
 else:result=[(abs(v)//1000)*(-1 if v<0 else 1) if i%2 else v for i,v in enumerate(values)]
 return 0,raw.pack(result,bw*2,'big')
def cprog(c,rows,negative):
 lines=[]
 for i,(mode,p,b) in enumerate(rows):
  rc,v=model(p,b);want=bytearray(v or b'\xa7'*sum(p[2])*2)
  if negative and i==0:assert not rc;want[0]^=1
  lines.append('{%d,%d,%d,{%s},{%s}},'%(mode,-22 if rc else 0,len(want),','.join(map(str,b)),','.join(map(str,want))))
 return c+'''
_Static_assert(sizeof(long)==8 && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"true SPARC64 BE");
struct row{unsigned mode;int rc;unsigned olen;unsigned char input[32],expected[32];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[56];for(unsigned j=0;j<56;j++)out[j]=0xa7;if(original(r->mode,r->input,out+12)!=r->rc)return 1;for(unsigned j=0;j<56;j++)if(out[j]!=(r->rc||j<12||j>=12+r->olen?0xa7:r->expected[j-12]))return 2;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 q=argparse.ArgumentParser()
 for s in ('linux-root','build','compiler','sparc-root','qemu-sparc64'):q.add_argument('--'+s,type=P.Path,required=True)
 a=q.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);c=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';l=json.loads(LOCK.read_text())
 assert all(iv(ROOT/p)==i for p,i in l['inputs'].items()) and all(iv(a.linux_root/p)==i for p,i in l['source'].items()) and iv(gcc)==l['sparc_gcc'] and iv(qemu)==l['qemu'];core.tool(c,l['compiler_sha256'])
 src=(ROOT/'src/linux_sparc64_itimerval_be_values_v1.hepta').read_bytes();assert src==author().encode();oldsrc=(ROOT/'src/linux_itimerval_values_v1.hepta').read_bytes();assert oldsrc==old.author().encode()
 ns=[symbol(p) for _,p in SELECTED];on=['native_linux_itimerval_'+p[0]+'_v1' for _,p in SELECTED]
 pairs=[raw.native(d/('cold_'+n),c,src,ns) for n in ('a','b')];priors=[raw.native(d/('prior_'+n),c,oldsrc,on,l['prior_object']) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3] and priors[0][1:3]==priors[1][1:3]
 rng=random.Random(0xbe1000);edges=(-2**63,-2**31,-1000001,-1001,-1000,-999,-1,0,1,999,1000,1001,999999,1000000,2**31-1,2**31,2**63-1);rows=[];cases={};guards=0;sha=H.sha256()
 for mode,p in SELECTED:
  _,aw,bw,kind,_=p;aw=aw*2;bw=bw*2;alen=sum(aw);blen=sum(bw);sym=symbol(p);osym='native_linux_itimerval_'+p[0]+'_v1'
  corpus=[raw.pack([0]*4,aw,'big')]+[raw.pack([v if i==k else 1 for i in range(4)],aw,'big') for k in range(4) for v in edges]
  corpus += [raw.pack([rng.getrandbits(29),rng.randrange(1000000),rng.getrandbits(29),rng.randrange(1000000)],aw,'big') for _ in range(96)]+[rng.randbytes(alen) for _ in range(128)]
  admitted=refused=0
  for k,b in enumerate(corpus):
   rc,want=model(p,b);le=raw.pack(raw.words(b,aw,'big'),aw,'little');sha.update(b+rc.to_bytes(8,'little')+(want or b''))
   if rc:refused+=1
   else:admitted+=1
   for pair,prev in zip(pairs,priors):
    oldrc,oldout=raw.invoke(prev[0][osym],le,blen);assert oldrc==rc
    if not rc:assert raw.pack(raw.words(oldout,bw,'little'),bw,'big')==want
    got=raw.invoke(pair[0][sym],b,blen,off=13+k%8);assert got==(rc,want if want is not None else b'\xa7'*blen)
   rows.append((mode,p,b))
  for fs,*_ in pairs:
   for il,ol in ((0,blen),(alen-1,blen),(alen+1,blen),(alen,0),(alen,blen-1),(alen,blen+1)):
    assert raw.invoke(fs[sym],corpus[0],blen,il,ol)[0]==ERR;guards+=1
  cases[sym]={'admitted':admitted,'refused_original':refused}
 refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];code=old.original_code(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label;p.write_text(cprog(code,rows,neg));core.run([gcc,'-'+opt,*flags,'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env);hdr=core.run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 # Actual mutations independently exercise wrong BE transport and false range.
 muts={}
 specs=[('wrong_read_endian','shift:u64 = int.mul.wrap(be_index,bits)','shift:u64 = int.mul.wrap(bn,bits)',0,raw.pack([3,4,5,6],(8,8)*2,'big')),('wrong_usec_gate','uc:u64 = const() {"value":1000000}','uc:u64 = const() {"value":1000001}',0,raw.pack([1,1,1,1000000],(8,8)*2,'big')),('wrong_divisor','pd:u64 = const() {"value":1000}','pd:u64 = const() {"value":999}',1,raw.pack([1,999,1,999],(8,8)*2,'big'))]
 for n,x,y,k,b in specs:
  assert x.encode() in src;mut=src.replace(x.encode(),y.encode(),1);fs,o,*_=raw.native(d/n,c,mut,ns);p=SELECTED[k][1];rc,v=model(p,b);assert raw.invoke(fs[symbol(p)],b,sum(p[2])*2)!=(rc,v if v is not None else b'\xa7'*(sum(p[2])*2));muts[n]=o
 r={'status':'PASS','new_hia_exports':4,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'prior_object':priors[0][1],'prior_provider':priors[0][2],'cases_per_provider':len(rows),'per_export':cases,'guards':guards,'mutants':muts,'originals':refs,'transcript_sha256':sha.hexdigest(),'scope':'supplied copied numeric timeval/itimerval layout and arithmetic only; no clock, timer, system API or actual user memory','physical_sparc64':'HOLD; original SPARC64 BE C under QEMU-user, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'mutants':len(muts)}))
if __name__=='__main__':main()
