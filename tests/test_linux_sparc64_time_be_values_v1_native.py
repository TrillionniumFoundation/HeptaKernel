#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SPARC64 raw BE copied time structures only; no clock operations."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_time_abi_values_v1_native as old
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sparc64_time_be_values_v1 import author,SELECTED,symbol
LOCK=ROOT/'compatibility/linux-sparc64-time-be-values-v1-source-lock.json'
iv=lambda p:core.ident(p.read_bytes())
ERR=(1<<64)-22
def native(d,c,src,names,expected=None):
 d.mkdir();o=d/'project.o';core.compile_obj(c,src,o)
 if expected:assert iv(o)==expected
 so=d/'provider.so';core.link([o],so);assert not core.run(['nm','-u',so]).strip()
 if not expected:core.check_roster(so,sorted(names))
 lib=C.CDLL(str(so));fs={}
 for n in names:
  f=getattr(lib,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs[n]=f
 return fs,iv(o),iv(so),lib
def invoke(f,raw,n,il=None,ol=None,off=15):
 il=len(raw) if il is None else il;ol=n if ol is None else ol
 i=C.create_string_buffer(b'\x61'*off+raw+b'\x37'*16);o=C.create_string_buffer(b'\xa7'*(off+n+16));before=bytes(o);prior=bytes(i)
 rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);v=bytes(o)
 assert bytes(i)==prior and v[:off]==before[:off] and v[off+n:]==before[off+n:]
 if rc:assert v==before
 return rc,v[off:off+n]
def words(raw,widths,e):
 vals=[];off=0
 for w in widths:vals.append(int.from_bytes(raw[off:off+w],e));off+=w
 assert off==len(raw);return vals
def pack(vals,widths,e):return b''.join((v&((1<<(8*w))-1)).to_bytes(w,e) for v,w in zip(vals,widths))
def model(p,raw):
 _,aw,bw,trans,n,*_=p;vals=words(raw,aw*n,'big');result=[]
 for k,(x,w,t) in enumerate(zip(vals,aw*n,trans*n)):
  if t=='low32':x&=0xffffffff
  if t=='sign32' and x&0x80000000:x-=2**32
  result.append(x)
 return pack(result,bw*n,'big')
def cprog(c,rows,negative):
 lines=[]
 for k,(mode,p,raw) in enumerate(rows):
  out=bytearray(model(p,raw))
  if negative and k==0:out[0]^=1
  lines.append('{%d,%d,%d,{%s},{%s}},'%(mode,len(raw),len(out),','.join(map(str,raw)),','.join(map(str,out))))
 return c+'''
_Static_assert(sizeof(long)==8 && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"true SPARC64 BE");
struct row{unsigned mode,ilen,olen;unsigned char input[32],expected[32];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[56];for(unsigned j=0;j<56;j++)out[j]=0xa7;if(original(r->mode,r->input,out+12))return 1;for(unsigned j=0;j<56;j++)if(out[j]!=(j<12||j>=12+r->olen?0xa7:r->expected[j-12]))return 2;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 q=argparse.ArgumentParser()
 for s in ('linux-root','sparc-compat-header','build','compiler','sparc-root','qemu-sparc64'):q.add_argument('--'+s,type=P.Path,required=True)
 a=q.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);c=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';l=json.loads(LOCK.read_text())
 assert all(iv(ROOT/p)==i for p,i in l['inputs'].items()) and all(iv(a.linux_root/p)==i for p,i in l['source'].items()) and iv(a.sparc_compat_header)==l['sparc_compat_header'] and iv(qemu)==l['qemu'] and iv(gcc)==l['sparc_gcc'];core.tool(c,l['compiler_sha256'])
 assert 'COMPAT_USE_64BIT_TIME' not in a.sparc_compat_header.read_text()
 src=(ROOT/'src/linux_sparc64_time_be_values_v1.hepta').read_bytes();assert src==author().encode();oldsrc=(ROOT/'src/linux_time_abi_values_v1.hepta').read_bytes()
 ns=[symbol(p) for _,p in SELECTED];on=['native_linux_time_abi_'+p[0]+'_v1' for _,p in SELECTED];pairs=[native(d/('cold_'+n),c,src,ns) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3]
 priors=[native(d/('prior_'+n),c,oldsrc,on,l['prior_object']) for n in ('a','b')];assert priors[0][1:3]==priors[1][1:3]
 for fs,*_ in pairs:assert len(fs)==6
 rng=random.Random(0xbe64);edges=(0,1,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,2**64-1);rows=[];cases={};guards=0;sha=H.sha256()
 for mode,p in SELECTED:
  _,aw,bw,t,n,*_=p;aw=aw*n;bw=bw*n;alen=sum(aw);blen=sum(bw);name=symbol(p);oldname='native_linux_time_abi_'+p[0]+'_v1'
  corpus=[pack([v if i==k else 0 for i in range(len(aw))],aw,'big') for k in range(len(aw)) for v in edges]+[rng.randbytes(alen) for _ in range(128)]
  for k,raw in enumerate(corpus):
   want=model(p,raw);le=pack(words(raw,aw,'big'),aw,'little');sha.update(raw+want)
   for pair,prior in zip(pairs,priors):
    rc,prior_out=invoke(prior[0][oldname],le,blen);assert rc==0 and pack(words(prior_out,bw,'little'),bw,'big')==want
    assert invoke(pair[0][name],raw,blen,off=13+k%8)==(0,want)
   rows.append((mode,p,raw))
  for fs,*_ in pairs:
   for il,ol in ((0,blen),(alen-1,blen),(alen+1,blen),(alen,0),(alen,blen-1),(alen,blen+1)):
    assert invoke(fs[name],corpus[0],blen,il,ol)[0]==ERR;guards+=1
  cases[name]=len(corpus)
 cpp=old.original_code(a.linux_root);refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start']
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label;p.write_text(cprog(cpp,rows,neg));core.run([gcc,'-'+opt,*flags,'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env);hdr=core.run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 specs=[('wrong_mask_byte','_ = buffer.store(po,op8,z)','_ = buffer.store(po,op8,byte0)',0),('wrong_sign_fill','fullbyte0:u64 = const() {"value":255}','fullbyte0:u64 = const() {"value":254}',1),('wrong_narrow_half','ip0:usize = const() {"value":4}','ip0:usize = const() {"value":0}',2)]
 muts={}
 for name,x,y,k in specs:
  # Mutate only the selected function; same constants recur in independent functions.
  _,p=SELECTED[k];sym=symbol(p);a0=src.index(('fn '+sym+'(').encode());a1=src.index(b'\nend\n',a0);part=src[a0:a1];assert x.encode() in part;mut=src[:a0]+part.replace(x.encode(),y.encode(),1)+src[a1:];fs,o,*_=native(d/name,c,mut,ns)
  raw=bytes([0x81])+bytes(range(1,sum(p[1])));assert invoke(fs[sym],raw,sum(p[2]))!=(0,model(p,raw));muts[name]=o
 r={'status':'PASS','new_hia_exports':6,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'prior_object':priors[0][1],'prior_provider':priors[0][2],'cases_per_provider':len(rows),'per_export':cases,'guards':guards,'mutants':muts,'transcript_sha256':sha.hexdigest(),'originals':refs,'physical_sparc64':'HOLD; actual SPARC64 BE C QEMU-user, HIA x64','scope':'supplied copied time structure values only, no actual clock, timers, APIs or user-memory access'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'mutants':len(muts)}))
if __name__=='__main__':main()
