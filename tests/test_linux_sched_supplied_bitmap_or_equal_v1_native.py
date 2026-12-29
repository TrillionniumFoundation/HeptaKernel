#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous mathematical three-view OR equality; no real bitmap/authorization."""
import argparse,ctypes as C,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_supplied_memweight_v1_native import cbase,extract,LOCK
from test_linux_sched_supplied_crc64_values_v1_native import LOCK as UA_LOCK,UA
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_bitmap_or_equal_v1'
IMP={'native_linux_get_unaligned_le64_v1':1}
SEVEN=b'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_ordinary_seven_probe)
fn native_ordinary_seven_probe(a:readbuf,b:readbuf,c:readbuf,n:u64) -> (u64) effects(trap) entry(start)
block start(a:readbuf,b:readbuf,c:readbuf,n:u64)
  ret(n)
end
'''
def cases():
    rr=[(n,n%8,n*13+1) for n in range(1025)]
    rr += [(n,m,s) for n in (0,1,2,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,1023,1024,1025,4095,4096,4097,32760,32761,32767,32768) for m in range(8) for s in (0,1,255)]
    rr += [(n,m,37+n) for n in range(258) for m in range(8)]
    rng=random.Random(0x4249);rr += [(rng.randrange(32769),rng.randrange(8),rng.randrange(65536)) for _ in range(1024)]
    return rr
def bits(n,i,m,s,side):
    aa=(i*73+(i>>3)*17+s)&255;bb=(i*131+(i>>3)*29+s*3+11)&255
    if side==0:return aa
    if side==1:return bb
    out=aa|bb
    if m==1 and n%8 and i==(n+7)//8-1:return out^(255^((1<<(n%8))-1))
    if m in (2,3,4) and n:
        k=0 if m==2 else n//2 if m==3 else n-1
        if i==k//8:return out^(1<<(k%8))
    if m==5:return aa^bb
    if m==6:return 0
    if m==7:return 255
    return out
def ccode(root,rows):
    bm=(root/'lib/bitmap.c').read_text()
    return cbase(root)+'''
typedef _Bool bool;
#define true 1
#define false 0
'''+extract(bm,'bool __bitmap_or_equal(','\n}')+'''
struct row{unsigned n,m,s;};
static const struct row rows[]={'''+','.join('{%d,%d,%d}'%r for r in rows)+'''};
static unsigned result[sizeof(rows)/sizeof(rows[0])];
static union {unsigned long words[1050];unsigned char bytes[4200];} a,b,c;
static unsigned char value(unsigned n,unsigned i,unsigned m,unsigned s,unsigned side){
 unsigned aa=(i*73+(i>>3)*17+s)&255,bb=(i*131+(i>>3)*29+s*3+11)&255;
 if(side==0)return aa;
 if(side==1)return bb;
 unsigned out=aa|bb;
 if(m==1 && n%8 && i==(n+7)/8-1)return out^(255^((1U<<(n%8))-1));
 if(m>=2 && m<=4 && n){unsigned k=m==2?0:m==3?n/2:n-1;if(i==k/8)return out^(1U<<(k%8));}
 if(m==5)return aa^bb;
 if(m==6)return 0;
 if(m==7)return 255;
 return out;
}
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];unsigned n=(r.n+7)/8;unsigned padded=(n+sizeof(long)-1)/sizeof(long)*sizeof(long);
  for(unsigned i=0;i<padded;i++){a.bytes[i]=i<n?value(r.n,i,r.m,r.s,0):0xff;b.bytes[i]=i<n?value(r.n,i,r.m,r.s,1):0x5a;c.bytes[i]=i<n?value(r.n,i,r.m,r.s,2):0;}
  result[j]=__bitmap_or_equal(a.words,b.words,c.words,r.n);
  for(unsigned i=n;i<padded;i++){a.bytes[i]=0;b.bytes[i]=0xff;c.bytes[i]=0x5a;}
  if(result[j]!=__bitmap_or_equal(a.words,b.words,c.words,r.n))__builtin_trap();
 }
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned n){
 int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;
}
__attribute__((noreturn)) void _start(void){
 compute();const unsigned char *p=(const unsigned char*)result;unsigned n=sizeof(result);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();
}
#else
extern unsigned long fwrite(const void *,unsigned long,unsigned long,void *);
extern void *stdout;
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def model(a,b,c,n):
    x=int.from_bytes(a,'little');y=int.from_bytes(b,'little');z=int.from_bytes(c,'little');mask=(1<<n)-1
    return int(((x|y)^z)&mask==0)
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,a,b,c,n,skew):
    a=struct.pack('<Q',n)+a;off=(8+skew,15-skew,9+(skew^3));data=(a,b,c);bufs=[C.create_string_buffer(b'\x57'*o+d+b'\x81'*16) for d,o in zip(data,off)]
    old=[bytes(x) for x in bufs];args=[]
    for x,d,o in zip(bufs,data,off):args.extend((C.addressof(x)+o,len(d)))
    v=f(*args);assert old==[bytes(x) for x in bufs];return v
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--unaligned-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_text());ul=json.loads(UA_LOCK.read_text());root=a.source_bundle.resolve();ur=a.unaligned_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve()
    assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for name,d in lock['paths'].items():
        x=(root/name).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    ua=(ur/UA).read_bytes();assert (sha(ua),blob(ua))==(ul['paths'][UA]['sha256'],ul['paths'][UA]['blob'])
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();raw=[(s,'caller',IMP),(ua,'unaligned',{})]
    pairs=[[compile_hia(co,x,b,tag+'-'+k,im) for k in ('a','b')] for x,tag,im in raw]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and sha(pairs[1][0].read_bytes())==ul['providers'][UA]['object_sha256']
    probe=subprocess.run(['env','-i','PATH=',str(co)],input=SEVEN,capture_output=True);assert probe.returncode!=0 and not probe.stdout
    fs=[native(linked([pairs[0][0],pairs[1][0]],b,'a')),native(linked([pairs[1][1],pairs[0][1]],b,'b'))]
    rr=cases();want=[];ignored=0;classes={0:0,1:0}
    for j,(n,m,seed) in enumerate(rr):
        l=(n+7)//8;d=[bytes(bits(n,i,m,seed,k) for i in range(l)) for k in range(3)];v=model(*d,n);want.append(v);classes[v]+=1
        assert all(call(f,*d,n,j%8)==v for f in fs)
        if m==1 and n%8:
            assert v==1 and bytes(x|y for x,y in zip(d[0],d[1]))!=d[2];ignored+=1
    transcript=struct.pack('<'+'I'*len(want),*want);cp=b/'original.c';cp.write_text(ccode(root,rr));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad_header=bad_shape=0
    for f in fs:
        for l in range(8):assert f(None,l,None,0,None,0)==MAX;bad_header+=1
        for n,al,bl,cl in ((0,9,0,0),(0,8,1,0),(0,8,0,1),(1,8,1,1),(1,9,0,1),(1,9,1,0),(32769,8,0,0),(MAX,8,0,0)):
            h=C.create_string_buffer(struct.pack('<Q',n)+b'\x17');old=bytes(h);assert f(C.addressof(h),al,None,bl,None,cl)==MAX and bytes(h)==old;bad_shape+=1
        h=C.create_string_buffer(struct.pack('<Q',0));assert f(C.addressof(h),8,None,0,None,0)==1
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True);assert neg.returncode and b'native_linux_get_unaligned_le64_v1' in neg.stderr
    muts=[]
    for name,ms,a0,b0,c0,n in [('xor-not-or',s.replace(b'ored:u64 = bit.or(left,right)',b'ored:u64 = bit.xor(left,right)'),b'\xff',b'\xff',b'\xff',8),('ignore-tail-mask',s.replace(b'masked:u64 = bit.and(md,keep)',b'masked:u64 = bit.or(md,keep)'),b'\0',b'\0',b'\x80',1)]:
        assert ms!=s;mo=compile_hia(co,ms,b,name,IMP);f=native(linked([mo,pairs[1][0]],b,name));assert call(f,a0,b0,c0,n,0)!=model(a0,b0,c0,n);muts.append(name)
    rec=dict(status='PASS',scope='anonymous mathematical OR equality of three supplied read-only finite bit sets only, never authorization or actual bitmap/state',comparison_rows=len(rr),native_calls=2*len(rr),original_C_calls_including_padding_variant=2*len(rr)*len(profiles),logical_classes=classes,ignored_tail_difference_rows=ignored,profiles=profiles,typed_relocations=1,seven_machine_arg_probe_exit=probe.returncode,seven_machine_arg_probe_object_bytes=len(probe.stdout),invalid_short_header_no_access_calls=bad_header,invalid_post_header_no_payload_calls=bad_shape,null_B_C_empty_calls=2,compiled_mutants=muts,missing_provider_refused=True,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),unaligned_provider_object_sha256=sha(pairs[1][0].read_bytes()),transcript_sha256=sha(transcript),deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
