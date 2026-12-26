#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original anonymous bounded numerical word-vector logical shifts only."""
import argparse,ctypes as C,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_word_vector_shift_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-word-vector-shift-v1-lock.json'
B='lib/bitmap.c';H='include/linux/bitmap.h';O='include/linux/bitops.h';BITS='include/linux/bits.h';CONST='include/uapi/linux/const.h';UA='src/linux_unaligned_fixed_v1.hepta'
IMP={'native_linux_get_unaligned_le32_v1':1,'native_linux_get_unaligned_le64_v1':1,'native_linux_put_unaligned_le32_v1':1,'native_linux_put_unaligned_le64_v1':1}
def width(m):return 64 if m&1 else 32
def extent(n,m):
    w=width(m);return ((n+w-1)//w)*(w//8)
def valid(n,s,m):
    w=width(m);return 0<=n<=32768 and 0<=s<=0xffffffff and s//w<=(n+w-1)//w
def profile_only(n,s,m):return bool(m&2) and s//width(m)==(n+width(m)-1)//width(m)
def by(i,p,seed):return (0,255,0x55 if i%2 else 0xaa,(i*73+(i>>3)*17+seed)&255,seed&255)[p]
def model(data,n,s,m):
    assert valid(n,s,m) and len(data)==extent(n,m)
    v=int.from_bytes(data,'little')
    if m&2:v=(v<<s)&((1<<(len(data)*8))-1)
    else:v=(v&((1<<n)-1))>>s
    return v.to_bytes(len(data),'little')
def cases():
    rs=set();rng=random.Random(0x5348494654)
    for m in range(4):
        w=width(m)
        for n in range(257):
            lim=(n+w-1)//w;full=lim*w
            ss={0,1,w-1,w,w+1,max(0,n-1),n,n+1,max(0,full-1),full,full+w-1}
            for j,s in enumerate(sorted(ss)):
                if valid(n,s,m):rs.add((n,s,m,(n+j)%5,(n*17+s*13)&65535))
        for n in (0,1,w-1,w,w+1,2*w+1,127,128,129,511,512,513,4095,4096,4097,32760,32767,32768):
            lim=(n+w-1)//w;full=lim*w
            for s in (0,1,w-1,w,w+1,max(0,n-1),n,n+1,max(0,full-1),full,full+w-1):
                if valid(n,s,m):
                    for p in (0,1,3):rs.add((n,s,m,p,(n+s+13)&65535))
        for n in (1,w-1,w,w+1,2*w+1):
            for r in range(w):
                for s in (r,((n+w-1)//w)*w+r):
                    if valid(n,s,m):rs.add((n,s,m,3,(n+s*97)&65535))
        for j in range(250):
            n=rng.randrange(4097 if j<230 else 32769);lim=(n+w-1)//w;s=rng.randrange((lim+1)*w)
            rs.add((n,s,m,rng.randrange(5),rng.randrange(65536)))
    return sorted(rs)
def macro(data,name):
    ll=[l for l in data.splitlines(keepends=True) if l.startswith(('#define '+name).encode())]
    assert len(ll)==1;return ll[0]
def extract(data,marker):
    a=data.index(marker);z=data.index(b'\n}',a)+2;return data[a:z]+b'\n'
def ccode(data,rr,w):
    selected=[r for r in rr if width(r[2])==w];nbytes=sum(extent(n,m) for n,s,m,p,k in selected)
    pre=b'typedef __SIZE_TYPE__ size_t;\n#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n'
    pre+=macro(data[BITS],'BITS_PER_BYTE')+macro(data[BITS],'BITS_PER_TYPE(')+macro(data[CONST],'__KERNEL_DIV_ROUND_UP(')+macro(data[O],'BITS_TO_LONGS(')+macro(data[H],'BITMAP_LAST_WORD_MASK(')
    # Original invokes memset on caller-owned local reference output; glue
    # implements only ordinary C byte fill, not kernel memory operations.
    pre+=b'static void *local_memset(void *p,int c,size_t n){unsigned char *a=p;for(size_t i=0;i<n;i++)a[i]=(unsigned char)c;return p;}\n#define memset local_memset\n'
    pre+=extract(data[B],b'void __bitmap_shift_right(')+extract(data[B],b'void __bitmap_shift_left(')
    return pre.decode()+'''
struct row {unsigned n,s,m,p,seed;};
static const struct row rows[]={'''+','.join('{%d,%d,%d,%d,%d}'%r for r in selected)+'''};
static unsigned char result['''+str(nbytes)+'''];
static union{unsigned long words[1050];unsigned char bytes[4200];} src,dst;
static unsigned char value(unsigned i,unsigned p,unsigned seed){switch(p){case 0:return 0;case 1:return 255;case 2:return i%2?0x55:0xaa;case 3:return (i*73+(i>>3)*17+seed)&255;default:return seed&255;}}
static void compute(void){
 unsigned out=0;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];unsigned lim=BITS_TO_LONGS(r.n),off=r.s/BITS_PER_LONG,bytes=lim*sizeof(long);
  if(off>lim)__builtin_trap();
  if((r.m&2)&&off==lim){volatile unsigned k0=lim-off-1;int k=(int)k0;if(k!=-1)__builtin_trap();}
  for(unsigned i=0;i<bytes+8;i++){src.bytes[i]=i<bytes?value(i,r.p,r.seed):0xa9;dst.bytes[i]=0x83;}
  if(r.m&2)__bitmap_shift_left(dst.words,src.words,r.s,r.n);else __bitmap_shift_right(dst.words,src.words,r.s,r.n);
  for(unsigned i=0;i<bytes;i++)result[out++]=dst.bytes[i];
  for(unsigned i=0;i<bytes+8;i++)if(src.bytes[i]!=(i<bytes?value(i,r.p,r.seed):0xa9))__builtin_trap();
  for(unsigned i=bytes;i<bytes+8;i++)if(dst.bytes[i]!=0x83)__builtin_trap();
 }
 if(out!=sizeof(result))__builtin_trap();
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
def call(f,data,n,s,m,skew=0,il=None,ol=None,config=None):
    size=len(data);a=8+skew;b=16-skew
    src=C.create_string_buffer(b'\xa9'*a+data+b'\xa9'*16);out=C.create_string_buffer(b'\x83'*(b+size+16));old=(bytes(src),bytes(out))
    rc=f(C.addressof(src)+a,size if il is None else il,n,(s<<2)|m if config is None else config,C.addressof(out)+b,size if ol is None else ol);now=(bytes(src),bytes(out))
    assert now[0]==old[0] and now[1][:b]==old[1][:b] and now[1][b+size:]==old[1][b+size:]
    if rc==ERR:assert now==old;return rc,None
    assert rc==0;return rc,now[1][b:b+size]
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    data={}
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert(len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob']);data[n]=x
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();pairs=[[compile_hia(co,x,b,k+'-'+v,imp) for v in ('a','b')] for x,k,imp in ((s,'caller',IMP),(data[UA],'ua',{}))]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and sha(pairs[1][0].read_bytes())==lock['provider']['object_sha256']
    fs=[native(linked([p[0] for p in pairs],b,'a')),native(linked([p[1] for p in pairs[::-1]],b,'b'))]
    rr=cases();expected={32:bytearray(),64:bytearray()};groups={};profile=portable=0;pad=rightpad=0;offlim=empty=0;remainders={m:set() for m in range(4)};counts={32:0,64:0}
    for j,(n,ss,m,p0,k) in enumerate(rr):
        assert valid(n,ss,m);w=width(m);size=extent(n,m);v=bytes(by(i,p0,k) for i in range(size));d=model(v,n,ss,m);expected[w]+=d;counts[w]+=1
        assert all(call(f,v,n,ss,m,j%8)==(0,d) for f in fs)
        profile+=profile_only(n,ss,m);portable+=not profile_only(n,ss,m);offlim+=ss//w==(n+w-1)//w;empty+=n==0
        remainders[m].add(ss%w);key=f'{w}-{"left" if m&2 else "right"}';groups[key]=groups.get(key,0)+1
        high=bool(int.from_bytes(d,'little')>>n)
        if m&2:pad+=high
        else:assert not high;rightpad+=bool(n%w and int.from_bytes(v,'little')>>n)
    assert all(len(v)==width(m) for m,v in remainders.items())
    profiles={}
    for w in (32,64):
        cp=b/f'original-{w}.c';cp.write_text(ccode(data,rr,w))
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            orig=run([q,elf] if w==32 else [elf]);assert orig==expected[w];profiles[f'{w}-{label}']={'rows':counts[w],'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(orig)}
    bad=shape=zero_read=0
    for f in fs:
        for m in range(4):
            w=width(m)
            for n in (0,1,w,w+1,32768):
                size=extent(n,m);lim=(n+w-1)//w;v=b'\xff'*size
                for ss in ((lim+1)*w,(lim+2)*w,0xffffffff):assert call(f,v,n,ss,m)==(ERR,None);bad+=1
                for ss in (lim*w,lim*w+w-1):
                    out=C.create_string_buffer(b'\x83'*(size+16));assert f(None,size,n,(ss<<2)|m,C.addressof(out)+8,size)==0
                    assert out.raw[:8]==b'\x83'*8 and out.raw[8:8+size]==b'\0'*size and out.raw[8+size:8+size+8]==b'\x83'*8;zero_read+=1
            for n in (32769,MAX):assert call(f,b'',n,0,m)==(ERR,None);bad+=1
            assert call(f,b'',0,0,m,config=1<<34)==(ERR,None);bad+=1
            v=b'\xff'*(w//8)
            for il,ol in ((0,len(v)),(len(v)-1,len(v)),(len(v)+1,len(v)),(MAX,len(v)),(len(v),0),(len(v),len(v)-1),(len(v),len(v)+1),(len(v),MAX)):
                assert f(None,il,w,0 if m==0 else m,None,ol)==ERR;shape+=1
                assert call(f,v,w,0,m,il=il,ol=ol)==(ERR,None);shape+=1
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True);assert missing.returncode and b'native_linux_get_unaligned_le32_v1' in missing.stderr
    muts=[]
    for tag,old,new,n,ss,m,v in [
      ('right-last-mask',b'select(islast,masked_low,raw_low)',b'select(islast,raw_low,raw_low)',33,0,0,b'\xff'*8),
      ('left-carry-direction',b'int.shr.checked(raw_ll,shift_ll)',b'int.shl.checked(raw_ll,shift_ll)',64,1,2,bytes.fromhex('0000008000000000')),
      ('off-bound',b'compare.le(off,lim)',b'compare.lt(off,lim)',32,32,0,b'\xff'*4),
      ('left-padding',b'bit.and(shifted_lu,lut)',b'bit.and(shifted_lu,lum)',33,0,2,b'\xff'*8)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0]],b,tag));assert call(f,v,n,ss,m)!=(0,model(v,n,ss,m));muts.append(tag)
    rec=dict(status='PASS',scope='original left/right logical shift arithmetic of anonymous disjoint copied numeric words only, no real bitmap, memory/resources/permissions or kernel state',comparison_rows=len(rr),portable_C_defined_rows=portable,implementation_defined_left_off_eq_lim_actual_GCC_rows=profile,original_dangerous_off_gt_lim_not_executed=True,off_eq_lim_rows=offlim,empty_rows=empty,left_nonzero_written_padding_rows=pad,right_input_padding_masked_rows=rightpad,all_shift_remainders={str(m):len(v) for m,v in remainders.items()},native_calls=2*len(rr),original_C_rows=3*len(rr),original_C_portable_defined_rows=3*portable,original_C_profile_defined_rows=3*profile,groups=groups,original_profiles=profiles,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=4,invalid_off_count_or_config_no_write_calls=bad,invalid_shape_no_write_calls=shape,valid_off_eq_lim_null_input_no_read_calls=zero_read,compiled_mutants=muts,missing_provider_refusals=1,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
