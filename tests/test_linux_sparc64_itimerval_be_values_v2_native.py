#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original SPARC64 legacy timeval header, supplied copied numeric fields only."""
import argparse,hashlib as H,json,os,pathlib as P,random,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_itimerval_values_v1_native as old
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sparc64_itimerval_be_values_v2 import author,SELECTED,symbol
LOCK=ROOT/'compatibility/linux-sparc64-itimerval-be-values-v2-source-lock.json';iv=lambda p:core.ident(p.read_bytes());ERR=(1<<64)-22
def signed(v,w):return v-(1<<(8*w)) if v&(1<<(8*w-1)) else v
def valget(b):
 return [int.from_bytes(b[0:8],'big',signed=True),int.from_bytes(b[8:12],'big',signed=True),int.from_bytes(b[16:24],'big',signed=True),int.from_bytes(b[24:28],'big',signed=True)]
def packwire(values,pad=b'\0'*8):
 return raw.pack(values[:2],(8,4),'big')+pad[:4]+raw.pack(values[2:],(8,4),'big')+pad[4:]
def normalize(p,b):
 if p[0]=='get_lp64':return raw.pack(valget(b),(8,8,8,8),'little')
 return raw.pack(raw.words(b,p[1]*2,'big'),p[1]*2,'little')
def model(p,b):
 _,aw,bw,kind,_=p
 vals=valget(b) if p[0]=='get_lp64' else [signed(v,w) for v,w in zip(raw.words(b,aw*2,'big'),aw*2)]
 if kind=='get':
  if any(v<0 or (i%2 and v>=1000000) for i,v in enumerate(vals)):return ERR,None
  result=[v*1000 if i%2 else v for i,v in enumerate(vals)]
 else:result=[(abs(v)//1000)*(-1 if v<0 else 1) if i%2 else v for i,v in enumerate(vals)]
 out=packwire(result) if p[0]=='put_lp64' else raw.pack(result,bw*2,'big')
 return 0,out
def original(linux):
 c=old.original_code(linux)
 assert c.count('typedef long __kernel_long_t;')==1;c=c.replace('typedef long __kernel_long_t;','#include <asm/posix_types.h>')
 a=c.index('struct __kernel_old_timeval {');b=c.index('\n};',a)+3;c=c[:a]+c[b:]
 return c+'''
_Static_assert(__BYTE_ORDER__==__ORDER_BIG_ENDIAN__ && sizeof(long)==8 && __BITS_PER_LONG==64,"SPARC64 ABI");
_Static_assert(sizeof(struct __kernel_old_timeval)==16 && sizeof(((struct __kernel_old_timeval*)0)->tv_sec)==8 && sizeof(((struct __kernel_old_timeval*)0)->tv_usec)==4,"actual SPARC64 timeval");
_Static_assert(__builtin_offsetof(struct __kernel_old_timeval,tv_usec)==8 && __builtin_offsetof(struct __kernel_old_itimerval,it_value.tv_usec)==24,"native usec offsets");
_Static_assert(sizeof(struct old_timeval32)==8 && sizeof(((struct old_timeval32*)0)->tv_usec)==4 && sizeof(struct old_itimerval32)==16,"compat independent from override");
'''
def cprog(code,rows,negative):
 lines=[]
 for i,(mode,p,b) in enumerate(rows):
  rc,v=model(p,b);want=bytearray(v or b'\xa7'*sum(p[2])*2)
  if negative and i==0:assert not rc;want[0]^=1
  lines.append('{%d,%d,%d,{%s},{%s}},'%(mode,-22 if rc else 0,len(want),','.join(map(str,b)),','.join(map(str,want))))
 return code+'''
struct row{unsigned mode;int rc;unsigned olen;unsigned char input[32],expected[32];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[56];for(unsigned j=0;j<56;j++)out[j]=0xa7;if(original(r->mode,r->input,out+12)!=r->rc)return 1;for(unsigned j=0;j<56;j++)if(out[j]!=(r->rc||j<12||j>=12+r->olen?0xa7:r->expected[j-12]))return 2;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 q=argparse.ArgumentParser()
 for s in ('linux-root','uapi-root','build','compiler','sparc-root','qemu-sparc64'):q.add_argument('--'+s,type=P.Path,required=True)
 a=q.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);c=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';l=json.loads(LOCK.read_text());b=json.loads((ROOT/l['base_lock']).read_text())
 assert all(iv(ROOT/p)==i for p,i in l['inputs'].items()) and all(iv(a.uapi_root/p)==i for p,i in l['uapi_source'].items()) and all(iv(a.linux_root/p)==i for p,i in b['source'].items()) and iv(qemu)==b['qemu'] and iv(gcc)==b['sparc_gcc'];core.tool(c,b['compiler_sha256'])
 src=(ROOT/'src/linux_sparc64_itimerval_be_values_v2.hepta').read_bytes();assert src==author().encode();oldsrc=(ROOT/'src/linux_itimerval_values_v1.hepta').read_bytes();oldbe=(ROOT/'src/linux_sparc64_itimerval_be_values_v1.hepta').read_bytes()
 ns=[symbol(p) for _,p in SELECTED];on=['native_linux_itimerval_'+p[0]+'_v1' for _,p in SELECTED];wrongnames=['native_linux_itimerval_sparc64_be_'+p[0]+'_v1' for _,p in SELECTED]
 pairs=[raw.native(d/('cold_'+n),c,src,ns) for n in ('a','b')];priors=[raw.native(d/('prior_'+n),c,oldsrc,on,b['prior_object']) for n in ('a','b')];wrong=raw.native(d/'quarantined_v1',c,oldbe,wrongnames,l['old_generic_fixture_object']);assert pairs[0][1:3]==pairs[1][1:3] and priors[0][1:3]==priors[1][1:3]
 rng=random.Random(0x64432);edges=(-2**63,-2**31,-1000001,-1001,-1000,-999,-1,0,1,999,1000,1001,999999,1000000,2**31-1,2**31,2**63-1);rows=[];cases={};guards=0;sha=H.sha256();padpairs=[]
 for k,(mode,p) in enumerate(SELECTED):
  _,aw,bw,kind,_=p;aw=aw*2;bw=bw*2;alen=sum(aw);blen=sum(bw);name=ns[k]
  def make(vals):return packwire(vals,rng.randbytes(8)) if p[0]=='get_lp64' else raw.pack(vals,aw,'big')
  corpus=[make([0]*4)]+[make([v if i==j else 1 for i in range(4)]) for j in range(4) for v in edges]+[make([rng.getrandbits(29),rng.randrange(1000000),rng.getrandbits(29),rng.randrange(1000000)]) for _ in range(96)]+[rng.randbytes(alen) for _ in range(128)]
  if p[0]=='get_lp64':
   for _ in range(64):
    x=make([1,rng.randrange(1000000),2,rng.randrange(1000000)]);y=bytearray(x);y[12:16]=bytes(v^255 for v in x[12:16]);y[28:32]=bytes(v^255 for v in x[28:32]);padpairs.append((x,bytes(y)));corpus.extend((x,bytes(y)))
  dif=admit=refuse=0
  for i,x in enumerate(corpus):
   rc,out=model(p,x);sha.update(x+rc.to_bytes(8,'little')+(out or b''))
   if rc:refuse+=1
   else:admit+=1
   le=normalize(p,x)
   for pair,prior in zip(pairs,priors):
    oldrc,oldout=raw.invoke(prior[0][on[k]],le,blen);assert oldrc==rc
    if not rc:
     vals=raw.words(oldout,bw,'little');want=packwire(vals) if p[0]=='put_lp64' else raw.pack(vals,bw,'big');assert want==out
    assert raw.invoke(pair[0][name],x,blen,off=13+i%8)==(rc,out if out is not None else b'\xa7'*blen)
   dif+=int(raw.invoke(wrong[0][wrongnames[k]],x,blen)!=(rc,out if out is not None else b'\xa7'*blen))
   rows.append((mode,p,x))
  if 'compat32' in p[0]:assert dif==0
  else:assert dif>0
  for fs,*_ in pairs:
   for il,ol in ((0,blen),(alen-1,blen),(alen+1,blen),(alen,0),(alen,blen-1),(alen,blen+1)):
    assert raw.invoke(fs[name],corpus[0],blen,il,ol)[0]==ERR;guards+=1
  cases[name]={'admitted':admit,'original_refused':refuse,'quarantined_v1_vs_target_difference':dif}
 for x,y in padpairs:
  assert model(SELECTED[0][1],x)==model(SELECTED[0][1],y)
  for fs,*_ in pairs:assert raw.invoke(fs[ns[0]],x,32)==raw.invoke(fs[ns[0]],y,32)
 refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str((a.uapi_root/'arch/sparc/include/uapi').resolve()),'-I'+str((a.uapi_root/'include/uapi').resolve())];code=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label;p.write_text(cprog(code,rows,neg));core.run([gcc,'-'+opt,*flags,'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env);hdr=core.run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 result={'status':'PASS','replacement_exports':4,'target_qualification_restored':2,'compat_existing_requalified':2,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'prior_exact_LE_object':priors[0][1],'quarantined_v1_object':wrong[1],'cases_per_provider':len(rows),'per_export':cases,'guards':guards,'native_padding_pairs':len(padpairs),'original_actual_target_refs':refs,'transcript_sha256':sha.hexdigest(),'scope':'supplied decoded timeval pair values only, no actual clock/timer/API/user memory','physical_sparc64':'HOLD; actual original SPARC64 BE C under QEMU-user with target posix header, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'profiles':cases,'padding_pairs':len(padpairs)}))
if __name__=='__main__':main()
