#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous supplied ordinary word OR/XOR and logical population values only."""
import argparse,ctypes as C,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_supplied_memweight_v1_native import cbase,extract,LOCK,PROVIDER
from test_linux_sched_supplied_adler32_v1_native import PROVIDER_LOCK,UA
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_bitmap_weighted_binary_v1'
IMP={'native_linux_get_unaligned_le64_v1':4,'native_linux_get_unaligned_le32_v1':2,'native_linux_put_unaligned_le64_v1':1,'native_linux_put_unaligned_le32_v1':1,'native_linux_hweight32_value_v1':1,'native_linux_hweight64_value_v1':1}
def extent(n,m):
    w=32 if m<2 else 64
    return ((n+w-1)//w)*(w//8)
def cases():
    rr=[(n,m,n%5,n*19+1) for n in range(513) for m in range(4)]
    rr += [(n,m,p,s) for n in (0,1,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,512,513,4095,4096,4097,32760,32761,32767,32768) for m in range(4) for p,s in enumerate((0,1,255,65535,37))]
    rng=random.Random(0x57424954);rr += [(rng.randrange(32769),rng.randrange(4),rng.randrange(5),rng.randrange(65536)) for _ in range(1024)]
    return rr
def val(i,p,s,side):
    if p==0:return 0
    if p==1:return 255
    if p==2:return 0x55 if (i+side)%2 else 0xaa
    if p==3:return 255 if side==0 else 0
    return (i*(73 if side==0 else 131)+(i>>3)*(17 if side==0 else 29)+s*(1 if side==0 else 3)+side*11)&255
def model(a,b,n,m):
    x=int.from_bytes(a,'little');y=int.from_bytes(b,'little');z=x^y if m&1 else x|y
    return (z&((1<<n)-1)).bit_count(),z.to_bytes(len(a),'little')
def ccode(root,rr):
    bm=(root/'lib/bitmap.c').read_text();l32=sum(4+extent(n,m) for n,m,p,s in rr if m<2);l64=sum(4+extent(n,m) for n,m,p,s in rr if m>=2)
    return cbase(root)+'\n'+''.join(extract(bm,'unsigned int __bitmap_weighted_'+n+'(','\n}')+'\n' for n in ('or','xor'))+'''
struct row {unsigned n,m,p,s;};
static const struct row rows[]={'''+','.join('{%d,%d,%d,%d}'%r for r in rr)+'''};
#if __SIZEOF_LONG__==4
static unsigned char result['''+str(l32)+'''];
#else
static unsigned char result['''+str(l64)+'''];
#endif
static union{unsigned long words[1050];unsigned char bytes[4200];} left,right,dst;
static unsigned char val(unsigned i,unsigned p,unsigned s,unsigned side){
 switch(p){case 0:return 0;case 1:return 255;case 2:return (i+side)%2?0x55:0xaa;case 3:return side==0?255:0;default:return (i*(side==0?73:131)+(i>>3)*(side==0?17:29)+s*(side==0?1:3)+side*11)&255;}
}
static void compute(void){
 unsigned off=0;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];if((r.m<2)!=(__SIZEOF_LONG__==4))continue;
  unsigned bytes=(r.n+BITS_PER_LONG-1)/BITS_PER_LONG*sizeof(long);
  for(unsigned i=0;i<bytes+8;i++){left.bytes[i]=i<bytes?val(i,r.p,r.s,0):0xfa;right.bytes[i]=i<bytes?val(i,r.p,r.s,1):0x17;dst.bytes[i]=0x73;}
  unsigned count=r.m&1?__bitmap_weighted_xor(dst.words,left.words,right.words,r.n):__bitmap_weighted_or(dst.words,left.words,right.words,r.n);
  for(unsigned i=0;i<4;i++)result[off++]=(count>>(8*i))&255;
  for(unsigned i=0;i<bytes;i++)result[off++]=dst.bytes[i];
  for(unsigned i=0;i<bytes+8;i++)if(left.bytes[i]!=(i<bytes?val(i,r.p,r.s,0):0xfa)||right.bytes[i]!=(i<bytes?val(i,r.p,r.s,1):0x17))__builtin_trap();
  for(unsigned i=bytes;i<bytes+8;i++)if(dst.bytes[i]!=0x73)__builtin_trap();
 }
 if(off!=sizeof(result))__builtin_trap();
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned n){int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;}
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
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,a,b,n,m,skew):
    a=struct.pack('<2Q',n,m)+a;off=(8+skew,15-skew,9+(skew^3));l=len(b)
    x=C.create_string_buffer(b'\xa1'*off[0]+a+b'\x81'*16);y=C.create_string_buffer(b'\x83'*off[1]+b+b'\xf5'*16);z=C.create_string_buffer(b'\x71'*(off[2]+l+16));old=(bytes(x),bytes(y),bytes(z))
    w=f(C.addressof(x)+off[0],len(a),C.addressof(y)+off[1],l,C.addressof(z)+off[2],l);now=(bytes(x),bytes(y),bytes(z));assert now[:2]==old[:2] and now[2][:off[2]]==old[2][:off[2]] and now[2][off[2]+l:]==old[2][off[2]+l:]
    return w,now[2][off[2]:off[2]+l]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--unaligned-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();ur=a.unaligned_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());ul=json.loads(PROVIDER_LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    ua=(ur/UA).read_bytes();assert (sha(ua),blob(ua))==(ul['paths'][UA]['sha256'],ul['paths'][UA]['blob'])
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();h=(root/PROVIDER).read_bytes()
    pairs=[[compile_hia(co,x,b,tag+'-'+k,imp) for k in ('a','b')] for x,tag,imp in [(s,'caller',IMP),(h,'hweight',{}),(ua,'unaligned',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(t[0].read_bytes()) for t in pairs[1:]]==[lock['provider_object_sha256'],ul['providers'][UA]['object_sha256']]
    fs=[native(linked([t[0] for t in pairs],b,'a')),native(linked([t[1] for t in pairs[::-1]],b,'b'))]
    rr=cases();expected={32:bytearray(),64:bytearray()};counts={32:0,64:0};padding_high=0;partial=0;classes={}
    for j,(n,m,p0,seed) in enumerate(rr):
        size=extent(n,m);a0=bytes(val(i,p0,seed,0) for i in range(size));b0=bytes(val(i,p0,seed,1) for i in range(size))
        v,d=model(a0,b0,n,m);w=32 if m<2 else 64;expected[w]+=struct.pack('<I',v)+d;counts[w]+=1;classes[m]=classes.get(m,0)+1
        assert all(call(f,a0,b0,n,m,j%8)==(v,d) for f in fs)
        partial+=bool(n%w);padding_high+=int.from_bytes(d,'little').bit_count()>v
    cp=b/'original.c';cp.write_text(ccode(root,rr));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error']),('fast','O2',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER=1'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==expected[w];profiles[f'{w}-{label}']={'rows':counts[w],'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    short=bad=empty=0
    for f in fs:
        out=C.create_string_buffer(b'\x71'*32);old=bytes(out)
        for al in (0,1,7,8,15):
            assert f(None,al,None,0,C.addressof(out)+8,0)==MAX and bytes(out)==old;short+=1
        for n,m,al,bl,ol in ((32769,0,16,0,0),(MAX,0,16,0,0),(0,4,16,0,0),(1,0,16,4,4),(1,0,20,0,4),(1,0,20,4,0),(1,2,20,4,4)):
            hdr=C.create_string_buffer(struct.pack('<2Q',n,m)+b'\x17'*8)
            assert f(C.addressof(hdr),al,None,bl,C.addressof(out)+8,ol)==MAX and bytes(out)==old;bad+=1
        for m in range(4):
            hdr=C.create_string_buffer(struct.pack('<2Q',0,m));assert f(C.addressof(hdr),16,None,0,None,0)==0;empty+=1
    for missing in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True);assert neg.returncode and (b'native_linux_hweight32_value_v1' if missing==1 else b'native_linux_get_unaligned_le64_v1') in neg.stderr
    muts=[]
    for tag,ms,a0,b0,n,m in [('wrong-xor',s.replace(b'xorval:u64 = bit.xor(cv1,cv2)',b'xorval:u64 = bit.or(cv1,cv2)'),b'\xff'*4,b'\xff'*4,32,1),('unmasked-count',s.replace(b'masked:u64 = bit.and(tv,low_t)',b'masked:u64 = bit.or(tv,low_t)'),b'\xff'*8,b'\0'*8,1,2),('wrong-output',s.replace(b'call(so3,si3,sv3)',b'call(so3,si3,si3)'),b'\xff'*4,b'\0'*4,1,0)]:
        assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0],pairs[2][0]],b,tag));assert call(f,a0,b0,n,m,0)!=model(a0,b0,n,m);muts.append(tag)
    rec=dict(status='PASS',scope='ordinary anonymous numeric 32/64-bit word OR/XOR plus logical population, no actual bitmap/resource/permission/system use',comparison_rows=len(rr),native_calls=2*len(rr),original_C_calls=4*len(rr),mode_rows=classes,partial_word_rows=partial,nonzero_high_output_padding_excluded_from_count_rows=padding_high,profiles=profiles,width_transcript_sha256={w:sha(bytes(d)) for w,d in expected.items()},typed_relocations=10,invalid_short_header_calls=short,invalid_post_header_no_payload_write_calls=bad,null_empty_calls=empty,compiled_mutants=muts,missing_provider_refusals=2,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),hweight_object_sha256=sha(pairs[1][0].read_bytes()),unaligned_object_sha256=sha(pairs[2][0].read_bytes()),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
