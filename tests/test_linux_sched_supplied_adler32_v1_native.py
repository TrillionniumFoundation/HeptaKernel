#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous supplied Adler32 numerical checksum only, no compression state."""
import argparse,ctypes as C,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_fixp_degree_v1_native import LOCK as PROVIDER_LOCK,DIV,UA,ex
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_adler32_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-adler32-v1-lock.json'
IMP={'native_linux_div_u64_remainder_scalar_v1':2,'native_linux_put_unaligned_le32_v1':1}
BASE=65521;NMAX=5552;M32=(1<<32)-1
def model(d,seed,mode):
    if mode:return 1
    if not d:return seed&M32
    s1=seed&65535;s2=(seed>>16)&65535;n=len(d)
    return (((s2+n*s1+sum((n-i)*x for i,x in enumerate(d)))%BASE)<<16)|((s1+sum(d))%BASE)
def cases():
    seeds=(0,1,M32,MAX,0xffff0000,0x0000ffff,0xfff0fff1,0x0123456789012345)
    rows=[(n,n%64,n%5,seeds[n%len(seeds)],0) for n in range(1025)]
    rows += [(n,o,m,seed,0) for n in (0,1,15,16,17,31,32,33,127,128,129,5551,5552,5553,11103,11104,11105,16383,16384) for o in (0,1,7,63) for m,seed in enumerate(seeds) if m<5]
    rows += [(n,o,1,seed,0) for n in (0,1,5551,5552,5553,11104,11105,16384) for o in (0,17) for seed in seeds]
    rows += [(n,0,0,seed,1) for n in (0,1,16384,16385,M32-1,M32) for seed in seeds]
    rows.append((9,3,5,1,0))
    rng=random.Random(0x41444c52)
    for _ in range(1024):
        kind=rng.randrange(3);n=rng.randrange(128 if kind==0 else 4097 if kind==1 else 16385)
        rows.append((n,rng.randrange(64),rng.randrange(5),rng.getrandbits(64),0))
    return rows
def data(n,m,s):
    if m==0:return bytes(n)
    if m==1:return b'\xff'*n
    if m==2:return bytes(i&255 for i in range(n))
    if m==3:return bytes(0x55 if i%2 else 0xaa for i in range(n))
    if m==5:return b'Wikipedia'[:n]
    return bytes((i*73+(i>>3)*17+(s&255))&255 for i in range(n))
def ccode(root,rs):
    z=(root/'include/linux/zutil.h').read_text();c=(root/'include/linux/zconf.h').read_text()
    src='\n'.join(c.splitlines()[i] for i in range(len(c.splitlines())) if c.splitlines()[i].startswith(('typedef unsigned char  Byte;','typedef unsigned int   uInt;','typedef unsigned long  uLong;')))+'\n#define NULL ((void*)0)\n'
    src+=ex(z,'#define BASE','DO8(buf,8);')+'\n'+ex(z,'static inline uLong zlib_adler32(','\n}')+'\n'
    return src+'''
struct row{uInt n,off,pattern;unsigned long long seed;unsigned mode;};
static const struct row rows[]={'''+','.join('{%dU,%d,%d,%dULL,%d}'%r for r in rs)+'''};
static unsigned result[sizeof(rows)/sizeof(rows[0])];
static Byte data_buf[16464];
static Byte value(unsigned i,unsigned m,unsigned long long s){
 switch(m){case 0:return 0;case 1:return 255;case 2:return i&255;case 3:return i%2?0x55:0xaa;case 5:return "Wikipedia"[i];default:return (i*73+(i>>3)*17+(s&255))&255;}
}
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];Byte *p=data_buf+r.off;
  if(!r.mode)for(unsigned i=0;i<r.n;i++)p[i]=value(i,r.pattern,r.seed);
  result[j]=(unsigned)zlib_adler32((uLong)r.seed,r.mode?NULL:p,r.n);
  if(!r.mode){for(unsigned i=r.n;i<r.n+8;i++)p[i]^=255;if(result[j]!=(unsigned)zlib_adler32((uLong)r.seed,p,r.n))__builtin_trap();}
  else if(result[j]!=1)__builtin_trap();
 }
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
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,d,seed,mode,n,skew=0):
    off=8+skew;x=C.create_string_buffer(b'\xa7'*off+d+b'\xf5'*16);y=C.create_string_buffer(b'\x83'*32);old=(bytes(x),bytes(y))
    rc=f(None if mode else C.addressof(x)+off,n,seed,mode,C.addressof(y)+8,4);out=bytes(y)
    assert rc==0 and bytes(x)==old[0] and out[:8]==old[1][:8] and out[12:]==old[1][12:]
    return struct.unpack_from('<I',out,8)[0]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--provider-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();pr=a.provider_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());pl=json.loads(PROVIDER_LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    div=(pr/DIV).read_bytes();ua=(pr/UA).read_bytes();assert all((sha(x),blob(x))==(pl['paths'][n]['sha256'],pl['paths'][n]['blob']) for x,n in ((div,DIV),(ua,UA)))
    s=(ROOT/'src'/(N+'.hepta')).read_bytes()
    pairs=[[compile_hia(co,x,b,tag+'-'+k,imp) for k in ('a','b')] for x,tag,imp in [(s,'caller',IMP),(div,'div',{}),(ua,'unaligned',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(t[0].read_bytes()) for t in pairs[1:]]==[pl['providers'][DIV]['object_sha256'],pl['providers'][UA]['object_sha256']]
    fs=[native(linked([t[0] for t in pairs],b,'a')),native(linked([t[1] for t in pairs[::-1]],b,'b'))]
    rr=cases();expected=[];null_rows=empty_rows=noncanonical_empty=high_seed=split=0;chunks=0
    for j,(n,o,m,seed,mode) in enumerate(rr):
        d=b'' if mode else data(n,m,seed);v=model(d,seed,mode);expected.append(v)
        assert all(call(f,d,seed,mode,n,o)==v for f in fs)
        null_rows+=bool(mode);empty_rows+=not mode and not n;noncanonical_empty+=not mode and not n and ((seed&65535)>=BASE or ((seed>>16)&65535)>=BASE);high_seed+=seed>M32;chunks+=0 if mode or n==0 else (n+NMAX-1)//NMAX
        if not mode and j%17==0:
            k=n//2
            for f in fs:assert call(f,d[k:],call(f,d[:k],seed,0,k,o),0,n-k,o)==v;split+=1
    for f in fs:
        assert call(f,b'Wikipedia',1,0,9,3)==0x11e60398
        for seed in (0,M32,MAX):
            y=C.create_string_buffer(4);assert f(None,0,seed,0,C.addressof(y),4)==0 and struct.unpack('<I',y.raw[:4])[0]==seed&M32
    transcript=struct.pack('<'+'I'*len(expected),*expected);cp=b/'original.c';cp.write_text(ccode(root,rr));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad=0
    for f in fs:
        y=C.create_string_buffer(b'\x91'*24);old=bytes(y)
        for n,m,ol in ((16385,0,4),(MAX,0,4),(M32+1,1,4),(MAX,1,4),(0,2,4),(0,MAX,4),(0,0,3),(0,1,5)):
            assert f(None,n,MAX,m,C.addressof(y)+8,ol)==ERR and bytes(y)==old;bad+=1
    for missing in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True);assert neg.returncode and list(IMP)[missing-1].encode() in neg.stderr
    muts=[]
    for tag,ms,d,seed,mode,n in [('wrong-base',s.replace(b'base:u32 = const() {"value":65521}',b'base:u32 = const() {"value":65519}'),b'\xff'*5552,M32,0,5552),('wrong-sum2',s.replace(b'sum2:u64 = int.add.wrap(bb,sum1)',b'sum2:u64 = int.add.wrap(bb,byte0)'),b'Wikipedia',1,0,9),('wrong-null',s.replace(b'one_i:u64 = const() {"value":1}',b'one_i:u64 = const() {"value":0}'),b'',0,1,16384)]:
        assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0],pairs[2][0]],b,tag));assert call(f,d,seed,mode,n)!=model(d,seed,mode);muts.append(tag)
    worst=lambda n,seed:255*n*(n+1)//2+(n+1)*seed
    assert worst(NMAX,65535)<=M32<worst(NMAX+1,65535)
    rec=dict(status='PASS',scope='anonymous supplied one-shot Adler32 noncryptographic numerical checksum only; no compression state/file/network/security',comparison_rows=len(rr),native_calls=2*len(rr),original_C_calls_including_nonnull_padding_variants=6*(2*len(rr)-null_rows),null_mode_rows=null_rows,nonnull_empty_rows=empty_rows,noncanonical_nonnull_empty_rows=noncanonical_empty,wide_seed_rows=high_seed,accepted_nonnull_null_pointer_empty_checks=6,split_equivalence_checks=split,derived_chunks=chunks,derived_NMAX_bound_arbitrary_u16=worst(NMAX,65535),derived_NMAX_plus_one_bound_arbitrary_u16=worst(NMAX+1,65535),derived_NMAX_canonical_bound=worst(NMAX,BASE-1),profiles=profiles,typed_relocations=3,invalid_no_write_calls=bad,compiled_mutants=muts,missing_provider_refusals=2,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),providers={DIV:sha(pairs[1][0].read_bytes()),UA:sha(pairs[2][0].read_bytes())},transcript_sha256=sha(transcript),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
