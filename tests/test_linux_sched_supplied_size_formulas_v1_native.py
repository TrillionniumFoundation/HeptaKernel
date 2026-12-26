#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned public integer-only macro values; never call any codec or allocator."""
import argparse,ctypes as C,json,random,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_size_formulas_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-size-formulas-v1-lock.json'
LZO='include/linux/lzo.h';ZSTD='include/linux/zstd_lib.h'
def macro(data,name):
    lines=[s for s in data.splitlines(keepends=True) if s.startswith(('#define '+name).encode())]
    assert len(lines)==1
    return lines[0]
def model(x,m):
    w=64 if m&1 else 32;top=(1<<w)-1
    if m<2:
        y=x+x//16+69;return y&top,1 if y<=top else 2
    limit=(0xff00ff00ff00ff00 if w==64 else 0xff00ff00)
    if x>=limit:return 0,0
    y=x+x//256+max(0,131072-x)//2048
    assert y<=top
    return y,1
def threshold(w):
    q,r=divmod((1<<w)-1-69,17);return 16*q+min(15,r)
def rows(w):
    top=(1<<w)-1;lim=0xff00ff00ff00ff00 if w==64 else 0xff00ff00
    centers=(0,1,15,16,255,256,2048,131072,threshold(w),lim,top,1<<(w-1))
    rng=random.Random(w+0x4c5a4f)
    xx={x+d for x in centers for d in range(-260,261) if 0<=x+d<=top}
    xx.update(range(0,131072,2048))
    xx.update(rng.randrange(top+1) for _ in range(3000))
    return [(x,m) for x in sorted(xx) for m in ((0,2) if w==32 else (1,3))]
def ccode(macros,rr):
    return 'typedef __SIZE_TYPE__ size_t;\n_Static_assert(sizeof(size_t)==__SIZEOF_SIZE_T__,"size_t width");\n'+macros.decode()+'''
struct row { unsigned long long x; unsigned mode; };
static const struct row rows[]={'''+','.join('{%dULL,%d}'%r for r in rr)+'''};
static unsigned long long result[sizeof(rows)/sizeof(rows[0])];
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
   size_t x=(size_t)rows[j].x;
   result[j]=rows[j].mode<2 ? lzo1x_worst_compress(x):ZSTD_COMPRESSBOUND(x);
 }
}
#if __SIZEOF_SIZE_T__==4
static int write_out(const void *p,unsigned n){int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;}
__attribute__((noreturn)) void _start(void){
 compute(); const unsigned char *p=(const unsigned char*)result;unsigned n=sizeof(result);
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
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_uint64,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,x,m,skew=0,length=16):
    off=8+skew;y=C.create_string_buffer(b'\xa9'*(off+16+16));old=bytes(y);rc=f(x,m,C.addressof(y)+off,length);now=bytes(y)
    if rc==ERR:assert now==old;return rc,None
    assert rc==0 and now[:off]==old[:off] and now[off+16:]==old[off+16:]
    return rc,struct.unpack_from('<2Q',now,off)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    data={}
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob']);data[n]=x
    macros=macro(data[LZO],'lzo1x_worst_compress(')+macro(data[ZSTD],'ZSTD_MAX_INPUT_SIZE ')+macro(data[ZSTD],'ZSTD_COMPRESSBOUND(')
    assert sha(macros)==lock['extracted_macros_sha256']
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();oo=[compile_hia(co,s,b,'candidate-'+k,{}) for k in ('a','b')];assert oo[0].read_bytes()==oo[1].read_bytes()
    fs=[native(linked([x],b,k)) for x,k in zip(oo,('a','b'))]
    profiles={};cases={};digest={};groups={};witnesses={}
    for w in (32,64):
        rr=rows(w);want=[model(*r) for r in rr];transcript=struct.pack('<'+'Q'*len(rr),*(v for v,f in want));full=struct.pack('<'+'Q'*(2*len(rr)),*(x for pair in want for x in pair));digest[str(w)]=sha(full);cases[str(w)]=len(rr)
        groups[str(w)]={f'{m}-{f}':sum(1 for (_,n),(_,g) in zip(rr,want) if n==m and g==f) for m in ((0,2) if w==32 else (1,3)) for f in (0,1,2)}
        for i,((x,m),v) in enumerate(zip(rr,want)):assert all(call(f,x,m,i%8)==(0,v) for f in fs)
        mode=0 if w==32 else 1;top=(1<<w)-1;t=threshold(w);z=0xff00ff00ff00ff00 if w==64 else 0xff00ff00
        assert t+t//16+69<=top<(t+1)+(t+1)//16+69
        assert model(t,mode)[1]==1 and model(t+1,mode)==(0,2)
        assert model(z,mode+2)==(0,0) and model(z-1,mode+2)==(top-2,1)
        # For x<131072 maximum mathematical value is bounded by 131071+511+64;
        # otherwise monotonic x+floor(x/256) reaches its maximum at z-1.
        assert 131071+511+64<=top and (z-1)+(z-1)//256<=top
        witnesses[str(w)]={'lzo_last_nonwrap':t,'lzo_next_raw_wrap':model(t+1,mode)[0],'zstd_first_zero':z,'zstd_last_raw':model(z-1,mode+2)[0]}
        cp=b/f'original-{w}.c';cp.write_text(ccode(macros,rr))
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            orig=run([q,elf] if w==32 else [elf]);assert orig==transcript;profiles[f'{w}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(orig)}
    invalid=shapes=0
    for f in fs:
        for x in (1<<32,MAX):
            for m in (0,2):assert call(f,x,m)==(ERR,None);invalid+=1
        for m in (4,5,MAX):assert call(f,0,m)==(ERR,None);invalid+=1
        for l in (0,1,15,17,MAX):assert f(0,0,None,l)==ERR;shapes+=1;assert call(f,0,0,length=l)==(ERR,None);shapes+=1
    mutants=[]
    for tag,old,new,x,m in [
      ('lzo-margin',b'{"value":69}',b'{"value":68}',0,0),
      ('lzo-wrap-flag',b'{"value":4042322095}',b'{"value":4042322094}',4042322095,0),
      ('zstd-limit',b'{"value":4278255360}',b'{"value":4278255361}',4278255360,2),
      ('zstd-margin-threshold',b'{"value":131072}',b'{"value":131073}',1,3)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,{});f=native(linked([mo],b,tag));assert call(f,x,m)!=(0,model(x,m));mutants.append(tag)
    rec=dict(status='PASS',scope='original public LZO and ZSTD macro anonymous integer formula values only, never actual allocation, bound usage, codec, file, network, device, or live state; ZSTD function not executed or migrated',comparison_rows=sum(cases.values()),rows_by_width=cases,native_calls=2*sum(cases.values()),original_C_macro_calls=3*sum(cases.values()),groups=groups,original_unsigned_wrap_and_threshold_witnesses=witnesses,arbitrary_width_proof='LZO x=16q+r, raw=17q+r+69; ZSTD small region <=131646 and large monotonic ending max-2. For A,B>=131072 with A+B<limit, floor(A/256)+floor(B/256)<=floor((A+B)/256); numerical only.',original_profiles=profiles,full_model_transcript_sha256=digest,source_sha256=sha(s),native_object_sha256=sha(oo[0].read_bytes()),invalid_mode_or_width_no_write_calls=invalid,invalid_shape_no_write_calls=shapes,compiled_mutants=mutants,typed_relocations=0,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__': main()
