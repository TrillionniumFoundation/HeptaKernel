#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous supplied finite bit-set predicates only; never a security decision."""
import argparse,ctypes as C,json,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_supplied_memweight_v1_native import cbase,extract,LOCK,PROVIDER,N as MW,IMPORTS as MW_IMP
from test_linux_sched_supplied_bitmap_pair_weight_v1_native import rows,val
from test_linux_sched_supplied_bitmap_pair_weight_v2_native import N as PAIR,IMP as PAIR_IMP
from test_linux_sched_supplied_bitmap_weight_v1_native import N as SINGLE,IMP as SINGLE_IMP
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_bitmap_predicates_v1'
IMP={'native_linux_sched_supplied_bitmap_pair_weight_v2':1,'native_linux_sched_supplied_bitmap_weight_v1':1}
def cases():return rows()+[(n,m,n*17+5) for n in range(258) for m in (5,6,7,8)]
def value(n,i,m,s,side):
    if m<5:return val(i,m,s,side)
    if m==5:
        a=(i*73+s)&255
        return a^(255^((1<<(n%8))-1)) if side and n%8 and i==(n+7)//8-1 else a
    if m==6:return 0x55 if side==0 else 255
    if m==7:return 0 if side==0 else 255
    return 255 if side==0 else 0
def ccode(root,rs):
    bm=(root/'lib/bitmap.c').read_text()
    return cbase(root)+'''
typedef _Bool bool;
#define true 1
#define false 0
'''+''.join(extract(bm,'bool __bitmap_'+name+'(','\n}')+'\n' for name in ('equal','intersects','subset'))+'''
struct row {unsigned n,m,s;};
static const struct row rows[]={'''+','.join('{%d,%d,%d}'%r for r in rs)+'''};
static unsigned result[sizeof(rows)/sizeof(rows[0])];
static union {unsigned long words[1050];unsigned char bytes[4200];} left,right;
static unsigned char val(unsigned n,unsigned i,unsigned m,unsigned s,unsigned side){
 switch(m){
 case 0:return side==0?255:0;
 case 1:return 255;
 case 2:return 0;
 case 3:return (i+side)%2?0x55:0xaa;
 case 4:return (i*(side==0?73:131)+(i>>3)*(side==0?17:29)+s*(side==0?1:3)+side*11)&255;
 case 5:{unsigned a=(i*73+s)&255;return side && n%8 && i==(n+7)/8-1?a^(255^((1U<<(n%8))-1)):a;}
 case 6:return side==0?0x55:255;
 case 7:return side==0?0:255;
 default:return side==0?255:0;
 }
}
static unsigned evaluate(unsigned n){
 return (unsigned)__bitmap_equal(left.words,right.words,n) |
 ((unsigned)__bitmap_intersects(left.words,right.words,n)<<1) |
 ((unsigned)__bitmap_subset(left.words,right.words,n)<<2);
}
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];unsigned n=(r.n+7)/8;unsigned padded=(n+sizeof(long)-1)/sizeof(long)*sizeof(long);
  for(unsigned i=0;i<padded;i++){left.bytes[i]=i<n?val(r.n,i,r.m,r.s,0):0xff;right.bytes[i]=i<n?val(r.n,i,r.m,r.s,1):0x5a;}
  result[j]=evaluate(r.n);
  for(unsigned i=n;i<padded;i++){left.bytes[i]=0;right.bytes[i]=0xff;}
  if(result[j]!=evaluate(r.n))__builtin_trap();
 }
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned int n){
 int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;
}
__attribute__((noreturn)) void _start(void){
 compute();const unsigned char *p=(const unsigned char*)result;unsigned int n=sizeof(result);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();
}
#else
extern unsigned long fwrite(const void *,unsigned long,unsigned long,void *);
extern void *stdout;
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def model(a,b,n):
    mask=(1<<n)-1;aa=int.from_bytes(a,'little')&mask;bb=int.from_bytes(b,'little')&mask
    return int(aa==bb)|(int(bool(aa&bb))<<1)|(int(not (aa&~bb))<<2)
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64];f.restype=C.c_uint64;return f
def call(f,a,b,n,skew):
    offa=8+skew;offb=15-skew
    x=C.create_string_buffer(b'\xf1'*offa+a+b'\xa9'*16);y=C.create_string_buffer(b'\x83'*offb+b+b'\x37'*16);old=(bytes(x),bytes(y))
    out=f(C.addressof(x)+offa,len(a),C.addressof(y)+offb,len(b),n);assert (bytes(x),bytes(y))==old;return out
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_text());root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for name,d in lock['paths'].items():
        x=(root/name).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    pins=[(PAIR,PAIR_IMP,'native-linux-sched-supplied-bitmap-pair-weight-v2-20261224','e5b7f4e2ed4480afb886ff9d61be3c28d153d845548ce6ee1fba75f97b74f8c9'),(SINGLE,SINGLE_IMP,'native-linux-sched-supplied-bitmap-weight-v1-20261224','8d32226c1e43c805bfb22de14d289ccb2635f0a4579f6b0bf7de99f1bc496c3a'),(MW,MW_IMP,'native-linux-sched-supplied-memweight-v1-20261224','b9dcc862044d26e4820a1c5b68683970e5fbf49bd9f08d26a2372a304aa4ea86')]
    source=(ROOT/'src'/(N+'.hepta')).read_bytes();raw=[(source,'caller',IMP)];expected_objects=[]
    for n,imp,folder,digest in pins:
        receipt=(ROOT/'validation'/folder/'receipt.json').read_bytes();assert sha(receipt)==digest;r=json.loads(receipt)
        s=(ROOT/'src'/(n+'.hepta')).read_bytes();assert sha(s)==r['source_sha256'];raw.append((s,n,imp));expected_objects.append(r.get('native_object_sha256',r.get('object_sha256')))
    raw.append(((root/PROVIDER).read_bytes(),'hweight',{}));expected_objects.append(lock['provider_object_sha256'])
    pairs=[[compile_hia(co,x,b,tag+'-'+k,imp) for k in ('a','b')] for x,tag,imp in raw]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(t[0].read_bytes()) for t in pairs[1:]]==expected_objects
    fs=[native(linked([t[0] for t in pairs],b,'a')),native(linked([t[1] for t in pairs[::-1]],b,'b'))]
    rr=cases();want=[];classes={};ignored=0
    for j,(n,m,s) in enumerate(rr):
        l=(n+7)//8;a0=bytes(value(n,i,m,s,0) for i in range(l));b0=bytes(value(n,i,m,s,1) for i in range(l));v=model(a0,b0,n);want.append(v);classes[v]=classes.get(v,0)+1
        assert all(call(f,a0,b0,n,j%8)==v for f in fs)
        if m==5 and n%8:
            assert a0!=b0 and v&1;ignored+=1
    transcript=struct.pack('<'+'I'*len(want),*want);cp=b/'original.c';cp.write_text(ccode(root,rr));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad=0
    for f in fs:
        assert f(None,0,None,0,0)==5
        for al,bl,n in ((0,0,1),(1,0,1),(0,1,1),(2,1,1),(1,2,1),(0,0,32769),(0,0,MAX),(1,1,0)):
            assert f(None,al,None,bl,n)==MAX;bad+=1
    for missing in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True)
        assert neg.returncode and list(IMP)[missing-1].encode() in neg.stderr
    muts=[]
    for name,ms,a0,b0,n in [('equal-ignores-subset',source.replace(b'equal:bool = bool.and(subset,count_equal)',b'equal:bool = bool.or(subset,count_equal)'),b'\xff',b'\0',8),('subset-inverted',source.replace(b'subset:bool = compare.eq(difference,zero)',b'subset:bool = compare.ne(difference,zero)'),b'\0',b'\xff',8)]:
        assert ms!=source;mo=compile_hia(co,ms,b,name,IMP);f=native(linked([mo,*[t[0] for t in pairs[1:]]],b,name));assert call(f,a0,b0,n,0)!=model(a0,b0,n);muts.append(name)
    rec=dict(status='PASS',scope='anonymous finite supplied numeric bit-set equal/intersects/subset mathematical predicates only; not used for any security/authorization or actual bitmap state',comparison_rows=len(rr),native_calls=2*len(rr),original_C_function_calls_including_padding_variants=6*len(rr)*len(profiles),logical_output_classes=classes,ignored_tail_difference_rows=ignored,profiles=profiles,typed_direct_relocations=2,transitive_pair_relocations=4,transitive_single_relocations=2,transitive_memweight_relocations=2,invalid_null_no_access_calls=bad,null_empty_calls=2,compiled_mutants=muts,missing_provider_refusals=2,source_sha256=sha(source),native_object_sha256=sha(pairs[0][0].read_bytes()),ordered_provider_object_sha256=expected_objects,transcript_sha256=sha(transcript),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
