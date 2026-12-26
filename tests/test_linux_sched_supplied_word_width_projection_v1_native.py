#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original cross-width word sequence numerical projection, no real bitmap."""
import argparse,ctypes as C,json,random,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_word_vector_shift_v1_native import macro,extract,B,H,O,BITS,CONST,UA
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_word_width_projection_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-word-width-projection-v1-lock.json'
MATH='include/linux/math.h';COMP='include/linux/compiler.h';OVER='include/linux/overflow.h';BUG='include/linux/build_bug.h'
IMP={'native_linux_get_unaligned_le32_v1':2,'native_linux_get_unaligned_le64_v1':1,'native_linux_put_unaligned_le32_v1':1,'native_linux_put_unaligned_le64_v1':1}
def sizes(n,m):
    a=((n+31)//32)*4;b=((n+63)//64)*8
    return (a,b) if m in (0,3) else (b,a)
def value(i,p,s):return (0,255,0x55 if i%2 else 0xaa,(i*73+(i>>3)*17+s)&255,s&255)[p]
def data(n,m,p,s):return bytes(value(i,p,s) for i in range(sizes(n,m)[0]))
def model(x,n,m):
    a,b=sizes(n,m);assert len(x)==a
    return (int.from_bytes(x,'little')&((1<<n)-1)).to_bytes(b,'little')
def cases():
    rr={(n,m,(n+m)%5,n*17+1) for n in range(513) for m in range(4)}
    for n in (0,1,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,512,513,4095,4096,4097,32760,32761,32767,32768):
        for m in range(4):
            for p in range(5):rr.add((n,m,p,(n*17+p*29)&65535))
    rng=random.Random(0x41525257)
    for i in range(800):rr.add((rng.randrange(4097 if i<720 else 32769),rng.randrange(4),rng.randrange(5),rng.randrange(65536)))
    return sorted(rr)
def block_macro(data,name):
    rows=data.splitlines(keepends=True);i=next(j for j,l in enumerate(rows) if l.startswith(('#define '+name).encode()));out=rows[i]
    while rows[i].rstrip().endswith(b'\\'):
        i+=1;out+=rows[i]
    return out
def ccode(d,rr,w):
    sel=[r for r in rr if (r[1]<2)==(w==64)];nbytes=sum(sizes(n,m)[1] for n,m,p,s in sel)
    pre=b'typedef unsigned int u32;typedef unsigned long long u64;\n#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n#define UINT_MAX 4294967295U\n#define false 0\n#define __force\n'
    pre+=macro(d[BITS],'BITS_PER_BYTE')+macro(d[BITS],'BITS_PER_TYPE(')+macro(d[CONST],'__KERNEL_DIV_ROUND_UP(')+macro(d[O],'BITS_TO_LONGS(')+macro(d[H],'BITMAP_LAST_WORD_MASK(')+macro(d[MATH],'DIV_ROUND_UP ')
    # Exact original C GENMASK dependency chain, ordinary compiler-only glue.
    pre+=block_macro(d[COMP],'__is_constexpr(')+macro(d[COMP],'const_true(')+macro(d[COMP],'is_signed_type(')
    bug=[l for l in d[COMP].splitlines(keepends=True) if l.startswith(b'#define __BUILD_BUG_ON_ZERO_MSG') and b'_Static_assert' in l];assert len(bug)==1;pre+=bug[0]+block_macro(d[BUG],'BUILD_BUG_ON_ZERO(')
    pre+=macro(d[OVER],'__type_half_max(')+macro(d[OVER],'__type_max(')+macro(d[OVER],'type_max(')
    pre+=macro(d[BITS],'GENMASK_INPUT_CHECK(')+block_macro(d[BITS],'GENMASK_TYPE(')+block_macro(d[BITS],'GENMASK_ULL(')
    pre+=b'#if __SIZEOF_LONG__==8\n'+extract(d[B],b'void bitmap_from_arr32(')+extract(d[B],b'void bitmap_to_arr32(')+b'#else\n'+extract(d[B],b'void bitmap_from_arr64(')+extract(d[B],b'void bitmap_to_arr64(')+b'#endif\n'
    return pre.decode()+'''
struct row{unsigned n,m,p,s;};
static const struct row rows[]={'''+','.join('{%d,%d,%d,%d}'%r for r in sel)+'''};
static unsigned char result['''+str(nbytes)+'''];
static union {unsigned long words[1050];u32 half[1050];u64 wide[525];unsigned char bytes[4200];} src,out;
static unsigned char value(unsigned i,unsigned p,unsigned s){switch(p){case 0:return 0;case 1:return 255;case 2:return i%2?0x55:0xaa;case 3:return (i*73+(i>>3)*17+s)&255;default:return s&255;}}
static void compute(void){
 unsigned off=0;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
   struct row r=rows[j];unsigned n32=DIV_ROUND_UP(r.n,32)*4,n64=DIV_ROUND_UP(r.n,64)*8;
   unsigned is_widen=r.m==0||r.m==3,in=is_widen?n32:n64,ou=is_widen?n64:n32;
   for(unsigned i=0;i<in+8;i++)src.bytes[i]=i<in?value(i,r.p,r.s):0xa9;
   for(unsigned i=0;i<ou+8;i++)out.bytes[i]=0x83;
#if __SIZEOF_LONG__==8
   if(r.m==0)bitmap_from_arr32(out.words,src.half,r.n);else bitmap_to_arr32(out.half,src.words,r.n);
#else
   if(r.m==2)bitmap_from_arr64(out.words,src.wide,r.n);else bitmap_to_arr64(out.wide,src.words,r.n);
#endif
   for(unsigned i=0;i<ou;i++)result[off++]=out.bytes[i];
   for(unsigned i=0;i<in+8;i++)if(src.bytes[i]!=(i<in?value(i,r.p,r.s):0xa9))__builtin_trap();
   for(unsigned i=ou;i<ou+8;i++)if(out.bytes[i]!=0x83)__builtin_trap();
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
    size=sizes(n,m)[1] if outsize is None else outsize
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
    rr=cases();expected={32:bytearray(),64:bytearray()};counts={32:0,64:0};groups={};empty=changed=padding=roundtrip=0
    for j,(n,m,p0,seed) in enumerate(rr):
        x=data(n,m,p0,seed);v=model(x,n,m);w=64 if m<2 else 32;expected[w]+=v;counts[w]+=1;groups[str(m)]=groups.get(str(m),0)+1
        assert all(call(f,x,n,m,j%8)==(0,v) for f in fs)
        assert not(int.from_bytes(v,'little')>>n);padding+=bool(int.from_bytes(x,'little')>>n);empty+=n==0;changed+=len(x)!=len(v)
        # Explicit separate host-level reverse call; not a typed call graph.
        reverse=m^1;want=(int.from_bytes(x,'little')&((1<<n)-1)).to_bytes(len(x),'little')
        for f in fs:assert call(f,v,n,reverse,j%8)==(0,want);roundtrip+=1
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
            for n in (1,32,33,32768):
                x=data(n,m,3,7);il0,ol0=sizes(n,m)
                for il,ol in ((0,ol0),(il0-1,ol0),(il0+1,ol0),(MAX,ol0),(il0,0),(il0,ol0-1),(il0,ol0+1),(il0,MAX)):
                    assert f(None,il,n,m,None,ol)==ERR;shape+=1;assert call(f,x,n,m,il=il,ol=ol)==(ERR,None);shape+=1
        for m in (4,5,MAX):assert call(f,b'',0,m,outsize=0)==(ERR,None);bad+=1
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True);assert missing.returncode and list(IMP)[0].encode() in missing.stderr
    muts=[]
    for tag,old,new,n,m in [
      ('widen-high',b'int.shl.checked(highraw,shift_h)',b'int.shr.checked(highraw,shift_h)',64,0),
      ('narrow-parity',b'select(odd,shift_n,zero_n)',b'select(odd,zero_n,shift_n)',64,1),
      ('widen-tail',b'select(last,masked,wsv)',b'select(last,wsv,wsv)',33,0),
      ('narrow-tail',b'select(last_n,masked_n,lower)',b'select(last_n,lower,lower)',33,2)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0]],b,tag));x=data(n,m,1 if tag!='narrow-parity' else 3,1);assert call(f,x,n,m)!=(0,model(x,n,m));muts.append(tag)
    rec=dict(status='PASS',scope='original from/to-arr32/64 cross-width anonymous numerical word values only, no actual bitmap/permissions/resources/memory/system state; true i386 and LP64 x86 array C, no big endian machine claim',comparison_rows=len(rr),native_calls=2*len(rr),host_reverse_native_calls=roundtrip,host_reverse_not_internal_typed_chain=True,original_C_rows=3*len(rr),groups=groups,empty_rows=empty,extent_changed_rows=changed,nonzero_input_padding_cleared_rows=padding,profiles=profiles,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=5,invalid_n_or_mode_no_write_calls=bad,invalid_shape_no_write_calls=shape,empty_null_input_output_calls=none,compiled_mutants=muts,missing_provider_refusals=1,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
