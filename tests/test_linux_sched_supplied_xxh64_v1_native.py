#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One-shot noncryptographic hash mathematics on anonymous supplied data only."""
import argparse,ctypes as C,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_xxh64_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-xxh64-v1-lock.json'
ROT='src/linux_rotate_v1.hepta';UA='src/linux_unaligned_fixed_v1.hepta'
IMP={'native_linux_rol64_v1':8,'native_linux_get_unaligned_le64_v1':5,'native_linux_get_unaligned_le32_v1':1,'native_linux_put_unaligned_le64_v1':1}
P=(11400714785074694791,14029467366897019727,1609587929392839161,9650029242287828579,2870177450012600261)
def ex(s,a,b):
    i=s.index(a);return s[i:s.index(b,i)+len(b)]
def line(s,a):return ex(s,a,'\n')
def original(root):
    src=(root/'lib/xxhash.c').read_text();types=(root/'include/linux/compiler_types.h').read_text();vdso=(root/'include/vdso/unaligned.h').read_text();ua=(root/'include/linux/unaligned.h').read_text();generic=(root/'include/linux/byteorder/generic.h').read_text();le=(root/'include/uapi/linux/byteorder/little_endian.h').read_text()
    out='''
typedef __SIZE_TYPE__ size_t;
typedef unsigned char uint8_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef uint32_t u32; typedef uint64_t u64; typedef u32 __u32; typedef u64 __u64; typedef u32 __le32; typedef u64 __le64;
#define __force
#define __always_unused __attribute__((unused))
#define NULL ((void*)0)
_Static_assert(__BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"original little-endian profile");
'''
    out+=ex(types,'#define __scalar_type_to_expr_cases(type)','default: (x)))')+'\n'
    out+=ex(vdso,'#define __get_unaligned_t(type, ptr)','\n})')+'\n'
    for w in (32,64):
        out+=line(generic,f'#define le{w}_to_cpu ')+line(le,f'#define __le{w}_to_cpu(x)')+ex(ua,f'static inline u{w} get_unaligned_le{w}(','\n}')+'\n'
    out+=line(src,'#define xxh_rotl64')
    out+=ex(src,'static const uint64_t PRIME64_1','static const uint64_t PRIME64_5')+src[src.index('static const uint64_t PRIME64_5')+len('static const uint64_t PRIME64_5'):src.index(';',src.index('static const uint64_t PRIME64_5'))+1]+'\n'
    for name in ('static uint64_t xxh64_round(','static uint64_t xxh64_merge_round(','uint64_t xxh64('):out+=ex(src,name,'\n}')+'\n'
    return out
def cases():
    seeds=(0,1,MAX,0x0123456789abcdef,0x8000000000000000)
    rr=[(n,n%8,n%5,seeds[n%5]) for n in range(4097)]
    rr += [(n,o,m,s) for n in (0,1,3,4,5,7,8,9,15,16,17,23,24,25,31,32,33,39,40,41,63,64,65,95,96,97,127,128,129,255,256,257,4095,4096) for o in range(8) for m,s in enumerate(seeds)]
    rr += [(1,0,5,0),(3,3,5,0),(0,0,5,0)]
    rng=random.Random(0x48483634)
    rr += [(rng.randrange(4097),rng.randrange(8),rng.randrange(5),rng.getrandbits(64)) for _ in range(1024)]
    return rr
def data(n,m,seed):
    if m==0:return bytes(n)
    if m==1:return b'\xff'*n
    if m==2:return bytes(i&255 for i in range(n))
    if m==3:return bytes(0xaa if i%2==0 else 0x55 for i in range(n))
    if m==5:return b'abc'[:n]
    return bytes((i*73+(i>>3)*17+(seed&255))&255 for i in range(n))
def model(buf,seed):
    p1,p2,p3,p4,p5=P
    def rot(x,k):return ((x<<k)|(x>>(64-k)))&MAX
    def rnd(a,v):return rot((a+v*p2)&MAX,31)*p1&MAX
    def merge(a,v):return ((a^rnd(0,v))*p1+p4)&MAX
    chunks=[int.from_bytes(buf[i:i+8],'little') for i in range(0,len(buf)//8*8,8)]
    groups=len(buf)//32;pos=groups*32
    if groups:
        lanes=[(seed+p1+p2)&MAX,(seed+p2)&MAX,seed,(seed-p1)&MAX]
        for j in range(4):
            for v in chunks[j:groups*4:4]:lanes[j]=rnd(lanes[j],v)
        h=sum(rot(v,k) for v,k in zip(lanes,(1,7,12,18)))&MAX
        for v in lanes:h=merge(h,v)
    else:h=(seed+p5)&MAX
    h=(h+len(buf))&MAX
    for v in chunks[groups*4:]:
        h=(rot(h^rnd(0,v),27)*p1+p4)&MAX;pos+=8
    if len(buf)-pos>=4:
        v=int.from_bytes(buf[pos:pos+4],'little')
        h=(rot(h^((v*p1)&MAX),23)*p2+p3)&MAX;pos+=4
    for v in buf[pos:]:h=rot(h^((v*p5)&MAX),11)*p1&MAX
    h=(h^(h>>33))*p2&MAX;h=(h^(h>>29))*p3&MAX;return h^(h>>32)
def ccode(root,rr):
    return original(root)+'''
struct row {unsigned n,off,mode;uint64_t seed;};
static const struct row rows[]={'''+','.join('{%d,%d,%d,%dULL}'%r for r in rr)+'''};
static uint64_t result[sizeof(rows)/sizeof(rows[0])];
static unsigned char supplied[4140];
static unsigned char data_byte(unsigned i,unsigned m,uint64_t seed){
    switch(m){case 0:return 0;case 1:return 255;case 2:return i&255;case 3:return i%2?0x55:0xaa;case 5:return "abc"[i];default:return (i*73+(i>>3)*17+(seed&255))&255;}
}
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];unsigned char *p=supplied+r.off;
  for(unsigned i=0;i<r.n;i++)p[i]=data_byte(i,r.mode,r.seed);
  result[j]=xxh64(p,r.n,r.seed);
  for(unsigned i=r.n;i<r.n+8;i++)p[i]^=0xff;
  if(result[j]!=xxh64(p,r.n,r.seed))__builtin_trap();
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
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,buf,seed,skew):
    x=C.create_string_buffer(b'\xf1'*(8+skew)+buf+b'\xe5'*16);y=C.create_string_buffer(b'\x91'*(16-skew+24));off=8-skew;old=(bytes(x),bytes(y))
    rc=f(C.addressof(x)+8+skew,len(buf),seed,C.addressof(y)+off,8);after=bytes(y)
    assert rc==0 and bytes(x)==old[0] and after[:off]==old[1][:off] and after[off+8:]==old[1][off+8:]
    return int.from_bytes(after[off:off+8],'little')
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_text());root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    co=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for name,d in lock['paths'].items():
        x=(root/name).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();rotate=(root/ROT).read_bytes();unalign=(root/UA).read_bytes()
    raw=[(s,'caller',IMP),(rotate,'rotate',{}),(unalign,'unaligned',{})]
    pairs=[[compile_hia(co,x,b,tag+'-'+k,im) for k in ('a','b')] for x,tag,im in raw]
    assert all(a.read_bytes()==b.read_bytes() for a,b in pairs)
    assert sha(pairs[1][0].read_bytes())==lock['providers'][ROT]['object_sha256'] and sha(pairs[2][0].read_bytes())==lock['providers'][UA]['object_sha256']
    fs=[native(linked([pairs[0][0],pairs[1][0],pairs[2][0]],b,'a')),native(linked([pairs[2][1],pairs[1][1],pairs[0][1]],b,'b'))]
    rr=cases();want=[];branches={'groups':0,'tail8':0,'tail4':0,'tail1':0}
    for n,o,m,seed in rr:
        d=data(n,m,seed);v=model(d,seed);want.append(v)
        assert all(call(f,d,seed,o)==v for f in fs)
        branches['groups']+=bool(n//32);branches['tail8']+=bool((n%32)//8);branches['tail4']+=bool(n%8>=4);branches['tail1']+=bool(n%4)
    known=[(b'',0,0xef46db3751d8e999),(b'a',0,0xd24ec4f1a98c6e5b),(b'abc',0,0x44bc2cf5ad770999)]
    for d,seed,v in known:assert model(d,seed)==v and all(call(f,d,seed,3)==v for f in fs)
    expected=struct.pack('<'+'Q'*len(want),*want);cp=b/'original.c';cp.write_text(ccode(root,rr));profiles={}
    for width in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{width}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            output=run([q,elf] if width==32 else [elf]);assert output==expected
            profiles[f'{width}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(output)}
    bad=0
    for f in fs:
        y=C.create_string_buffer(b'\x57'*32);before=bytes(y)
        for il,ol in ((4097,8),(MAX,8),(0,0),(0,7),(0,9),(1,7),(1,9),(4097,7)):
            assert f(None,il,0,C.addressof(y)+8,ol)==ERR and bytes(y)==before;bad+=1
        assert f(None,0,0,C.addressof(y)+8,8)==0 and struct.unpack_from('<Q',bytes(y),8)[0]==known[0][2]
    for missing in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True)
        assert neg.returncode and (b'native_linux_rol64_v1' if missing==1 else b'native_linux_get_unaligned_le64_v1') in neg.stderr
    muts=[]
    for name,ms,d in [('merge-prime',s.replace(b'p4:u64 = const() {"value":9650029242287828579}',b'p4:u64 = const() {"value":9650029242287828580}',1),bytes(range(32))),('tail4-rotate',s.replace(b'r23:u64 = const() {"value":23}',b'r23:u64 = const() {"value":22}'),b'abcd'),('avalanche-shift',s.replace(b'r33:u64 = const() {"value":33}',b'r33:u64 = const() {"value":34}'),b'abc')]:
        assert ms!=s;mo=compile_hia(co,ms,b,name,IMP);f=native(linked([mo,pairs[1][0],pairs[2][0]],b,name));assert call(f,d,0,3)!=model(d,0);muts.append(name)
    rec=dict(status='PASS',scope='noncryptographic ordinary anonymous supplied byte one-shot hash mathematics with explicit seed only',comparison_rows=len(rr),native_calls=2*len(rr),known_vector_native_checks=6,original_C_calls_including_padding_variant=12*len(rr),branches=branches,all_lengths_0_4096=True,profiles=profiles,typed_relocations=sum(IMP.values()),invalid_no_write_calls=bad,null_empty_calls=2,missing_provider_refusals=2,compiled_mutants=muts,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),providers={ROT:sha(pairs[1][0].read_bytes()),UA:sha(pairs[2][0].read_bytes())},transcript_sha256=sha(expected),deployment=False,live_kernel_calls=0,streaming_state_implemented=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
