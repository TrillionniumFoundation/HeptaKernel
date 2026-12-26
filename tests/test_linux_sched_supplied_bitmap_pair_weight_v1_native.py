#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent anonymous supplied numerical pair population, no real bitmap state."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_supplied_memweight_v1_native import cbase,extract,LOCK,PROVIDER
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1]
N='linux_sched_supplied_bitmap_pair_weight_v1'
IMPORTS={'native_linux_hweight8_value_v1':2}
def rows():
    rr=[(n,n%5,n*19+1) for n in range(1025)]
    rr += [(n,m,s) for n in (0,1,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,512,513,1023,1024,1025,4095,4096,4097,32760,32761,32767,32768) for m in range(5) for s in (0,1,255)]
    rng=random.Random(0x811234)
    rr += [(rng.randrange(32769),rng.randrange(5),rng.randrange(65536)) for _ in range(1024)]
    return rr
def val(i,m,s,side):
    if m==0:return 255 if side==0 else 0
    if m==1:return 255
    if m==2:return 0
    if m==3:return (0x55 if (i+side)%2 else 0xaa)
    return (i*(73 if side==0 else 131)+(i>>3)*(17 if side==0 else 29)+s*(1 if side==0 else 3)+side*11)&255
def refcode(root,rs):
    bm=(root/'lib/bitmap.c').read_text()
    f=cbase(root)+'\n'+extract(bm,'unsigned int __bitmap_weight_and(','\n}')+'\n'+extract(bm,'unsigned int __bitmap_weight_andnot(','\n}')+'\n'
    return f+'''
struct row {unsigned n,m,s;};
static const struct row rows[]={'''+','.join('{%d,%d,%d}'%r for r in rs)+'''};
static unsigned result[2*sizeof(rows)/sizeof(rows[0])];
static union { unsigned long words[1050]; unsigned char bytes[4200]; } left,right;
static unsigned char val(unsigned i,unsigned m,unsigned s,unsigned side){
 switch(m){case 0:return side==0?255:0;case 1:return 255;case 2:return 0;case 3:return (i+side)%2?0x55:0xaa;default:return (i*(side==0?73:131)+(i>>3)*(side==0?17:29)+s*(side==0?1:3)+side*11)&255;}
}
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];unsigned n=(r.n+7)/8;unsigned padded=(n+sizeof(long)-1)/sizeof(long)*sizeof(long);
  for(unsigned i=0;i<padded;i++){left.bytes[i]=i<n?val(i,r.m,r.s,0):0xff;right.bytes[i]=i<n?val(i,r.m,r.s,1):0x5a;}
  result[2*j]=__bitmap_weight_and(left.words,right.words,r.n);
  result[2*j+1]=__bitmap_weight_andnot(left.words,right.words,r.n);
  for(unsigned i=n;i<padded;i++){left.bytes[i]=0x00;right.bytes[i]=0xff;}
  if(result[2*j]!=__bitmap_weight_and(left.words,right.words,r.n)||result[2*j+1]!=__bitmap_weight_andnot(left.words,right.words,r.n))__builtin_trap();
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
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64];f.restype=C.c_uint64;return f
def call(f,a,b,n,skew=0):
    i=C.create_string_buffer(b'\x8b'*(8+skew)+a+b'\xfa'*16);j=C.create_string_buffer(b'\x99'*(15-skew)+b+b'\xef'*16)
    old=(bytes(i),bytes(j));v=f(C.addressof(i)+8+skew,len(a),C.addressof(j)+15-skew,len(b),n);assert (bytes(i),bytes(j))==old;return v
def models(a,b,n):
    mask=(1<<n)-1;aa=int.from_bytes(a,'little')&mask;bb=int.from_bytes(b,'little')&mask
    return (aa&bb).bit_count(),(aa&~bb).bit_count()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);args=p.parse_args()
    root=args.source_bundle.resolve();b=args.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    lock=json.loads(LOCK.read_text());co=args.compiler.resolve();q=args.qemu_i386.resolve();assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();h=(root/PROVIDER).read_bytes()
    pairs=[[compile_hia(co,x,b,name+'-'+k,i) for k in ('a','b')] for name,x,i in [('caller',s,IMPORTS),('hweight',h,{})]]
    assert all(a.read_bytes()==b.read_bytes() for a,b in pairs) and sha(pairs[1][0].read_bytes())==lock['provider_object_sha256']
    fs=[native(linked([pairs[0][0],pairs[1][0]],b,'a')),native(linked([pairs[1][1],pairs[0][1]],b,'b'))]
    rs=rows();cp=b/'original.c';cp.write_text(refcode(root,rs));expected=[];tails=0;partition=0
    for k,(n,m,seed) in enumerate(rs):
        ln=(n+7)//8;a=bytes(val(i,m,seed,0) for i in range(ln));bb=bytes(val(i,m,seed,1) for i in range(ln))
        w0,w1=models(a,bb,n);expected += [w0,w1];packed=w0|(w1<<32)
        assert w0+w1==(int.from_bytes(a,'little')&((1<<n)-1)).bit_count();partition+=1
        assert all(call(f,a,bb,n,k%8)==packed for f in fs)
        if n%8:tails+=1
    transcript=struct.pack('<'+'I'*len(expected),*expected);profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error']),('fast','O2',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER=1'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([q,elf] if w==32 else [elf]);assert raw==transcript
            profiles[f'{w}-{label}']={'rows':len(rs),'original_function_calls_including_padding_variant':4*len(rs),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(raw)}
    bad=0
    for f in fs:
        assert f(None,0,None,0,0)==0
        for al,bl,n in ((0,0,1),(1,0,1),(0,1,1),(2,1,1),(1,2,1),(0,0,32769),(0,0,MAX),(1,1,0)):
            assert f(None,al,None,bl,n)==MAX;bad+=1
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True)
    assert neg.returncode and b'native_linux_hweight8_value_v1' in neg.stderr
    muts=[]
    for name,ms,a,bb,n in [('ignore-tail',s.replace(b'low:u64 = int.sub.wrap(up,one)',b'low:u64 = const() {"value":255}'),b'\xff',b'\xff',1),('wrong-andnot',s.replace(b'left:u64 = bit.and(cx,ny)',b'left:u64 = bit.and(cx,cy)'),b'\xff',b'\0',8)]:
        assert ms!=s;mo=compile_hia(co,ms,b,name,IMPORTS);f=native(linked([mo,pairs[1][0]],b,name));v=models(a,bb,n);assert call(f,a,bb,n)!=(v[0]|(v[1]<<32));muts.append(name)
    rec=dict(status='PASS',scope='anonymous supplied two-readbuf numeric pair population only, never actual bitmap or kernel state',comparison_rows=len(rs),native_calls=2*len(rs),original_C_pair_calls=4*len(rs)*len(profiles),partial_tail_cases=tails,independent_partition_identity_cases=partition,original_padding_variant=True,profiles=profiles,typed_relocations=2,invalid_no_access_calls=bad,null_zero_calls=2,compiled_mutants=muts,missing_provider_refused=True,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256=sha(pairs[1][0].read_bytes()),provider_source_sha256=sha(h),transcript_sha256=sha(transcript),deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
