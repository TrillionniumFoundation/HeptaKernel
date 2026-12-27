#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SPARC32 real 16-byte internal stride copied values; canonical padding policy."""
import argparse,hashlib as H,json,os,pathlib as P,random,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_time_abi_values_v1_native as old
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sparc32_time_be_values_v1 import author,SELECTED,symbol,strides
LOCK=ROOT/'compatibility/linux-sparc32-time-be-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes());ERR=(1<<64)-22
def unpack(p,b):
 _,aw,_,_,n,*_=p;ai,_=strides(p);vals=[]
 for r in range(n):vals.extend(raw.words(b[ai*r:ai*r+sum(aw)],aw,'big'))
 return vals
def pack_input(p,values,padding):
 _,aw,_,_,n,*_=p;ai,_=strides(p);return b''.join(raw.pack(values[2*r:2*r+2],aw,'big')+padding[r][:ai-sum(aw)] for r in range(n))
def pack_output(p,values):
 _,_,bw,_,n,*_=p;_,bo=strides(p)
 return b''.join(raw.pack(values[2*r:2*r+2],bw,'big')+bytes(bo-sum(bw)) for r in range(n))
def model(p,b):
 _,aw,bw,trans,n,*_=p;vals=unpack(p,b)
 out=[x-(1<<32) if t=='sign32' and x&(1<<31) else x for x,t in zip(vals,trans*n)]
 return pack_output(p,out)
def original(linux):
 c=old.original_code(linux);a=c.index('union value {');c=c[:a]
 c=c.replace('sizeof(struct timespec64)==(__SIZEOF_LONG__==8?16:12)','sizeof(struct timespec64)==16').replace('sizeof(struct itimerspec64)==(__SIZEOF_LONG__==8?32:24)','sizeof(struct itimerspec64)==32')
 # Use actual arch UAPI scalar types rather than assumed typedefs.
 c=c.replace('typedef signed long long __kernel_time64_t;','#include <asm/posix_types.h>')
 c+='''
_Static_assert(sizeof(long)==4 && sizeof(void*)==4 && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__ && __BITS_PER_LONG==32,"actual SPARC32");
_Static_assert(__alignof__(struct timespec64)==8 && sizeof(((struct timespec64*)0)->tv_nsec)==4 && __builtin_offsetof(struct timespec64,tv_nsec)==8,"actual 16-byte padded stride");
union value {struct timespec64 t;struct itimerspec64 it;struct __kernel_timespec k;struct __kernel_itimerspec ik;struct old_timespec32 o;struct old_itimerspec32 io;};
int original(unsigned int mode,const void*raw,void*out){union value src,dst;int rc;for(unsigned j=0;j<sizeof(dst);j++)((unsigned char*)&dst)[j]=0x5a;
 use_compat=0;old_x32=0;switch(mode){
'''
 for mode,p in SELECTED:
  name,aw,bw,trans,n,*_=p;ai,bo=strides(p);get=name.startswith('get');oldfmt='old' in name;pair=n==2
  native='it' if pair else 't';wire=('io' if oldfmt else 'ik') if pair else ('o' if oldfmt else 'k')
  fn=('get' if get else 'put')+('_old_itimerspec32' if oldfmt and pair else '_itimerspec64' if pair else '_old_timespec32' if oldfmt else '_timespec64')
  inp=wire if get else native;outp=native if get else wire
  args=f'&dst.{native}, &src.{wire}' if get else f'&src.{native}, &dst.{wire}'
  c+=f'case {mode}: copied_value(&src,raw,{ai*n});rc={fn}({args});if(!rc)copied_value(out,&dst,{bo*n});return rc;\n'
 return c+'default:__builtin_trap();}}\n'
def cprog(c,rows,negative):
 lines=[]
 for i,(mode,p,b) in enumerate(rows):
  out=bytearray(model(p,b));get=p[0].startswith('get')
  if negative and i==0:out[0]^=1
  lines.append('{%d,%d,%d,{%s},{%s}},'%(mode,len(out),int(get),','.join(map(str,b)),','.join(map(str,out))))
 return c+'''
struct row{unsigned mode,n,padded;unsigned char input[32],expected[32];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[56];for(unsigned j=0;j<56;j++)out[j]=0xa7;if(original(r->mode,r->input,out+12))return 1;for(unsigned j=0;j<56;j++){if(j>=12 && j<12+r->n && r->padded && (j-12)%16>=12){
#ifdef OBSERVE_PADDING
if(out[j]!=0x5a)return 4;
#endif
continue;}if(out[j]!=(j<12||j>=12+r->n?0xa7:r->expected[j-12]))return 2;}}return 0;}
void _start(void){int result=evaluate();register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','uapi-root','sparc-compat-header','build','compiler','sparc-root','qemu-sparc32'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);c=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc32.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';l=json.loads(LOCK.read_text())
 assert all(iv(ROOT/p)==i for p,i in l['inputs'].items()) and all(iv(a.uapi_root/p)==i for p,i in l['uapi_source'].items()) and all(iv(a.linux_root/p)==i for p,i in l['source'].items()) and iv(a.sparc_compat_header)==l['sparc_compat_header'] and iv(gcc)==l['sparc_gcc'] and iv(qemu)==l['qemu'];core.tool(c,l['compiler_sha256'])
 assert 'COMPAT_USE_64BIT_TIME' not in a.sparc_compat_header.read_text()
 src=(ROOT/'src/linux_sparc32_time_be_values_v1.hepta').read_bytes();assert src==author().encode();oldsrc=(ROOT/'src/linux_time_abi_values_v1.hepta').read_bytes()
 ns=[symbol(p) for _,p in SELECTED];on=['native_linux_time_abi_'+p[0]+'_v1' for _,p in SELECTED];pairs=[raw.native(d/('cold_'+n),c,src,ns) for n in ('a','b')];priors=[raw.native(d/('prior_'+n),c,oldsrc,on,l['prior_object']) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3] and priors[0][1:3]==priors[1][1:3]
 rng=random.Random(0xbe3216);edges=(0,1,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,2**64-1);rows=[];cases={};guards=0;sha=H.sha256();padding_pairs=0
 for k,(mode,p) in enumerate(SELECTED):
  _,aw,bw,t,n,*_=p;ai,bo=strides(p);alen=ai*n;blen=bo*n;name=ns[k]
  values=[[v if i==j else 0 for i in range(2*n)] for j in range(2*n) for v in edges]+[[rng.getrandbits(8*w) for w in aw*n] for _ in range(96)]
  corpus=[pack_input(p,x,[bytes(4)]*n) for x in values]
  if not p[0].startswith('get'):
   for x in values[:32]:
    b=pack_input(p,x,[bytes(4)]*n);z=pack_input(p,x,[b'\xff'*4]*n);assert model(p,b)==model(p,z);corpus.extend((b,z));padding_pairs+=1
  for i,b in enumerate(corpus):
   want=model(p,b);le=raw.pack(unpack(p,b),aw*n,'little');sha.update(b+want)
   for pair,prior in zip(pairs,priors):
    rc,v=raw.invoke(prior[0][on[k]],le,sum(bw)*n);assert rc==0 and pack_output(p,raw.words(v,bw*n,'little'))==want
    assert raw.invoke(pair[0][name],b,blen,off=13+i%8)==(0,want)
   rows.append((mode,p,b))
  for fs,*_ in pairs:
   for il,ol in ((0,blen),(alen-1,blen),(alen+1,blen),(alen,0),(alen,blen-1),(alen,blen+1)):
    assert raw.invoke(fs[name],corpus[0],blen,il,ol)[0]==ERR;guards+=1
  cases[name]=len(corpus)
 code=original(a.linux_root);refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m32','-mcpu=v8','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str((a.uapi_root/'arch/sparc/include/uapi').resolve()),'-I'+str((a.uapi_root/'include/uapi').resolve())]
 for opt,neg,pad in [('O0',False,False),('O2',False,False),('O2',True,False),('O0',False,True),('O2',False,True)]:
  label=opt+('_negative' if neg else '_padding_observation' if pad else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label;p.write_text(cprog(code,rows,neg));core.run([gcc,'-'+opt,*flags,*( ['-DOBSERVE_PADDING'] if pad else []),'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env)
  hdr=core.run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode
  if pad:assert rc in (0,4),'unexpected padding observation'
  else:assert rc==(2 if neg else 0)
  refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 muts={}
 specs=[('wrong_canonical_pad','get64_ilp32','z:u8 = const() {"value":0}','z:u8 = const() {"value":1}'),('wrong_pair_stride','put_pair64_ilp32','ip16:usize = const() {"value":20}','ip16:usize = const() {"value":12}'),('wrong_sign_fill','get_old32_ilp32','fullbyte0:u64 = const() {"value":255}','fullbyte0:u64 = const() {"value":254}')]
 # For put_pair64 the second record's first output byte comes from input16;
 # choose the actual source declaration in that function, do not alter unrelated.
 specs[1]=('wrong_pair_stride','put_pair64_ilp32','ip16:usize = const() {"value":16}','ip16:usize = const() {"value":12}')
 for label,profile,x,y in specs:
  _,p=next((i,p) for i,p in SELECTED if p[0]==profile);sym=symbol(p);a0=src.index(('fn '+sym+'(').encode());b0=src.index(b'\nend\n',a0);part=src[a0:b0];assert x.encode() in part;mut=src[:a0]+part.replace(x.encode(),y.encode(),1)+src[b0:]
  fs,o,*_=raw.native(d/label,c,mut,ns);ai,bo=strides(p);b=bytes([0x81])+bytes(range(1,ai*p[4]))
  assert raw.invoke(fs[sym],b,bo*p[4])!=(0,model(p,b));muts[label]=o
 r={'status':'PASS','new_hia_exports':8,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'prior_compact_i386_object':priors[0][1],'cases_per_provider':len(rows),'per_export':cases,'guards':guards,'input_padding_pairs':padding_pairs,'mutants':muts,'originals':refs,'transcript_sha256':sha.hexdigest(),'canonical_padding_policy':'HIA get output padding zero; original C compares only named fields. Actual separate observation rc0 means sentinel remains, rc4 differs, not a target-general promise. Put ignores input padding.','scope':'supplied copied time structure values only; no actual clock, timer, APIs or user memory','physical_sparc32':'HOLD; actual SPARC32 BE original C under QEMU-user, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'padding_pairs':padding_pairs,'padding_observations':{k:v['rc'] for k,v in refs.items() if 'padding' in k}}))
if __name__=='__main__':main()
