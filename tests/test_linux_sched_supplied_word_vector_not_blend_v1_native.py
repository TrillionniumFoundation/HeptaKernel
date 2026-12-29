#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original full-word complement and bitwise blend of anonymous numbers only."""
import argparse,ctypes as C,json,random,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_word_vector_shift_v1_native import width,extent,macro,extract,B,H,O,BITS,CONST,UA
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_word_vector_not_blend_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-word-vector-not-blend-v1-lock.json'
IMP={'native_linux_get_unaligned_le32_v1':1,'native_linux_get_unaligned_le64_v1':1,'native_linux_put_unaligned_le32_v1':1,'native_linux_put_unaligned_le64_v1':1}
def value(i,p,s,side):
    if p<4:return ((0,255,0),(255,0,255),(255,0,0),(0,255,255))[p][side]
    if p==4:return 0x55 if (i+side)&1 else 0xaa
    return (i*(73+side*29)+(i>>3)*(17+side*11)+s*(side+1)+side*19)&255
def data(n,m,p,s):
    size=extent(n,m);return b''.join(bytes(value(i,p,s,side) for i in range(size)) for side in range(3 if m&2 else 1))
def model(d,n,m):
    size=extent(n,m);top=(1<<(8*size))-1
    assert len(d)==size*(3 if m&2 else 1)
    a=int.from_bytes(d[:size],'little')
    if m&2:
        b=int.from_bytes(d[size:2*size],'little');c=int.from_bytes(d[2*size:],'little');v=(a&(top^c))|(b&c)
    else:v=top^a
    return v.to_bytes(size,'little')
def cases():
    rr={(n,m,(n+m)%6,n*19+1) for n in range(513) for m in range(4)}
    for n in (0,1,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,512,513,4095,4096,4097,32760,32761,32767,32768):
        for m in range(4):
            for p in range(6):rr.add((n,m,p,(n*17+p*29)&65535))
    rng=random.Random(0x4e4f5442)
    for i in range(800):rr.add((rng.randrange(4097 if i<720 else 32769),rng.randrange(4),rng.randrange(6),rng.randrange(65536)))
    return sorted(rr)
def ccode(d,rr,w):
    sel=[r for r in rr if width(r[1])==w];nbytes=sum(extent(n,m) for n,m,p,s in sel)
    pre=b'typedef __SIZE_TYPE__ size_t;\n#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n'+macro(d[BITS],'BITS_PER_BYTE')+macro(d[BITS],'BITS_PER_TYPE(')+macro(d[CONST],'__KERNEL_DIV_ROUND_UP(')+macro(d[O],'BITS_TO_LONGS(')
    pre+=extract(d[B],b'void __bitmap_complement(')+extract(d[B],b'void __bitmap_replace(')
    return pre.decode()+'''
struct row{unsigned n,m,p,s;};
static const struct row rows[]={'''+','.join('{%d,%d,%d,%d}'%r for r in sel)+'''};
static unsigned char result['''+str(nbytes)+'''];
static union{unsigned long words[1050];unsigned char bytes[4200];} a,b,c,out;
static unsigned char value(unsigned i,unsigned p,unsigned s,unsigned side){
 static const unsigned char v[4][3]={{0,255,0},{255,0,255},{255,0,0},{0,255,255}};
 if(p<4)return v[p][side];if(p==4)return (i+side)&1?0x55:0xaa;
 return (i*(73+side*29)+(i>>3)*(17+side*11)+s*(side+1)+side*19)&255;
}
static void compute(void){
 unsigned off=0;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];unsigned n=BITS_TO_LONGS(r.n)*sizeof(long);
  for(unsigned i=0;i<n+8;i++){a.bytes[i]=i<n?value(i,r.p,r.s,0):0xa1;b.bytes[i]=i<n?value(i,r.p,r.s,1):0xa2;c.bytes[i]=i<n?value(i,r.p,r.s,2):0xa3;out.bytes[i]=0x73;}
  if(r.m&2)__bitmap_replace(out.words,a.words,b.words,c.words,r.n);else __bitmap_complement(out.words,a.words,r.n);
  for(unsigned i=0;i<n;i++)result[off++]=out.bytes[i];
  for(unsigned i=0;i<n+8;i++)if(a.bytes[i]!=(i<n?value(i,r.p,r.s,0):0xa1)||b.bytes[i]!=(i<n?value(i,r.p,r.s,1):0xa2)||c.bytes[i]!=(i<n?value(i,r.p,r.s,2):0xa3))__builtin_trap();
  for(unsigned i=n;i<n+8;i++)if(out.bytes[i]!=0x73)__builtin_trap();
 }
 if(off!=sizeof(result))__builtin_trap();
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned n){int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;}
__attribute__((noreturn)) void _start(void){compute();const unsigned char *p=(const unsigned char*)result;unsigned n=sizeof(result);while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}__asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();}
#else
extern unsigned long fwrite(const void *,unsigned long,unsigned long,void *);
extern void *stdout;
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,d,n,m,skew=0,il=None,ol=None,outsize=None):
    size=extent(n,m) if outsize is None else outsize
    a=8+skew;b=16-skew;src=C.create_string_buffer(b'\xa9'*a+d+b'\xa9'*16);out=C.create_string_buffer(b'\x83'*(b+size+16));old=(bytes(src),bytes(out))
    rc=f(C.addressof(src)+a,len(d) if il is None else il,n,m,C.addressof(out)+b,size if ol is None else ol);now=(bytes(src),bytes(out))
    assert now[0]==old[0] and now[1][:b]==old[1][:b] and now[1][b+size:]==old[1][b+size:]
    if rc==ERR:assert now==old;return rc,None
    assert rc==0;return rc,now[1][b:b+size]
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    d={}
    for n,v in lock['paths'].items():
        x=(root/n).read_bytes();assert(len(x),sha(x),blob(x))==(v['bytes'],v['sha256'],v['blob']);d[n]=x
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();pairs=[[compile_hia(co,x,b,k+'-'+v,imp) for v in ('a','b')] for x,k,imp in ((s,'caller',IMP),(d[UA],'ua',{}))]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and sha(pairs[1][0].read_bytes())==lock['provider']['object_sha256']
    fs=[native(linked([p[0] for p in pairs],b,'a')),native(linked([p[1] for p in pairs[::-1]],b,'b'))]
    rr=cases();expected={32:bytearray(),64:bytearray()};counts={32:0,64:0};groups={};empty=partial=padding=zero=full=mixed=0
    for j,(n,m,p0,seed) in enumerate(rr):
        x=data(n,m,p0,seed);v=model(x,n,m);w=width(m);size=extent(n,m)
        expected[w]+=v;counts[w]+=1;key=f'{w}-{"blend" if m&2 else "not"}';groups[key]=groups.get(key,0)+1
        assert all(call(f,x,n,m,j%8)==(0,v) for f in fs)
        empty+=n==0;partial+=bool(n%w);padding+=bool(int.from_bytes(v,'little')>>n)
        if m&2 and size:
            mask=x[2*size:]
            if not any(mask):assert v==x[:size];zero+=1
            elif all(z==255 for z in mask):assert v==x[size:2*size];full+=1
            else:mixed+=1
    profiles={}
    for w in (32,64):
        cp=b/f'original-{w}.c';cp.write_text(ccode(d,rr,w));target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            orig=run([q,elf] if w==32 else [elf]);assert orig==expected[w];profiles[f'{w}-{label}']={'rows':counts[w],'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(orig)}
    bad=shape=none=0
    for f in fs:
        for m in range(4):
            assert f(None,0,0,m,None,0)==0;none+=1
            for n in (32769,MAX):assert call(f,b'',n,m,outsize=0)==(ERR,None);bad+=1
            for n in (1,width(m),32768):
                x=data(n,m,5,7);il0=len(x);ol0=extent(n,m)
                for il,ol in ((0,ol0),(il0-1,ol0),(il0+1,ol0),(MAX,ol0),(il0,0),(il0,ol0-1),(il0,ol0+1),(il0,MAX)):
                    assert f(None,il,n,m,None,ol)==ERR;shape+=1;assert call(f,x,n,m,il=il,ol=ol)==(ERR,None);shape+=1
        for m in (4,5,MAX):assert call(f,b'',0,m,outsize=0)==(ERR,None);bad+=1
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True);assert neg.returncode and b'native_linux_get_unaligned_le32_v1' in neg.stderr
    muts=[]
    for tag,old,new,n,m,p0 in [
      ('wrong-complement',b'bit.xor(iv,it)',b'bit.and(iv,it)',33,0,0),
      ('wrong-inverse-mask',b'bit.xor(maskv,mt)',b'bit.and(maskv,mt)',33,2,2),
      ('wrong-new-offset',b'idxnew:u64 = int.add.wrap(mp,ml)',b'idxnew:u64 = int.add.wrap(mp,mp)',32,2,3),
      ('wrong-mask-offset',b'idxmask:u64 = int.add.wrap(idxnew,ml)',b'idxmask:u64 = int.add.wrap(mp,ml)',64,3,1)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0]],b,tag));x=data(n,m,p0,1);assert call(f,x,n,m)!=(0,model(x,n,m));muts.append(tag)
    rec=dict(status='PASS',scope='original full-word NOT and bitwise blending anonymous disjoint numerical arrays, blend mask is only a mathematical value, not permissions/resources/actual bitmap, no system state',comparison_rows=len(rr),native_calls=2*len(rr),original_C_rows=3*len(rr),groups=groups,empty_rows=empty,partial_word_rows=partial,nonzero_written_padding_rows=padding,blend_zero_mask_rows=zero,blend_full_mask_rows=full,blend_mixed_mask_rows=mixed,profiles=profiles,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=4,invalid_n_or_mode_no_write_calls=bad,invalid_shape_no_write_calls=shape,empty_null_input_output_calls=none,compiled_mutants=muts,missing_provider_refusals=1,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
