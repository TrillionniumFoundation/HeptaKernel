#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""CRC64 BE/NVME generic arithmetic on anonymous supplied byte values only."""
import argparse,ctypes as C,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1]
N='linux_sched_supplied_crc64_values_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-crc64-values-v1-lock.json'
BE='src/linux_crc64_be_byte_value_v1.hepta';UA='src/linux_unaligned_fixed_v1.hepta'
IMP={'native_linux_crc64_be_byte_value_v1':1,'native_linux_put_unaligned_le64_v1':1}
POLY=0x42f0e1eba9ea3693;R_POLY=0x9a6c9329ac4bc9b5
def ex(s,a,b):
    i=s.index(a);return s[i:s.index(b,i)+len(b)]
def reverse(x,n):return int(f'{x:0{n}b}'[::-1],2)
def rem(v,p):
    for j in range(71,63,-1):
        if v>>j&1:v^=((1<<64)|p)<<(j-64)
    return v
B_TABLE=[rem(i<<64,POLY) for i in range(256)]
R_TABLE=[reverse(rem(reverse(i,8)<<64,reverse(R_POLY,64)),64) for i in range(256)]
def model(d,seed,reflected=False,public=False):
    v=seed^(MAX if reflected and public else 0)
    if reflected:
        for x in d:v=(v>>8)^R_TABLE[(v^x)&255]
    else:
        for x in d:v=((v<<8)&MAX)^B_TABLE[(v>>56)^x]
    return v^(MAX if reflected and public else 0)
def cases():
    seeds=(0,1,MAX,0x8000000000000000,0x0102030405060708)
    rows=[(n,n%64,n%5,seeds[n%5]) for n in range(1025)]
    rows += [(n,o,m,s) for n in (0,1,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,512,513,1023,1024,1025,3071,3072,3073,4095,4096,4097,8191,8192,8193,16383,16384) for o in (0,1,7,31,63) for m,s in enumerate(seeds)]
    rows += [(9,3,5,0)]
    # Independent deterministic supplied tuples; not the original kernel RNG.
    rng=random.Random(42)
    for i in range(1000):
        s=rng.randrange(4);seed=0 if s==0 else MAX if s==1 else rng.getrandbits(64)
        mode=rng.randrange(3);n=rng.randrange(128 if mode==0 else 3072 if mode==1 else 16385)
        rows.append((n,rng.randrange(64),rng.randrange(5),seed))
    return rows
def data(n,m,s):
    if m==0:return bytes(n)
    if m==1:return b'\xff'*n
    if m==2:return bytes(i&255 for i in range(n))
    if m==3:return bytes(0x55 if i%2 else 0xaa for i in range(n))
    if m==5:return b'123456789'[:n]
    return bytes((i*73+(i>>3)*17+(s&255))&255 for i in range(n))
def ccode(root,table,rows):
    src=(root/'lib/crc/crc64-main.c').read_text();k=(root/'lib/crc/tests/crc_kunit.c').read_text()
    out='''
typedef __SIZE_TYPE__ size_t; typedef unsigned long long u64; typedef unsigned char u8; typedef _Bool bool;
#define true 1
#define false 0
#define __maybe_unused
#define ____cacheline_aligned
'''+ '\n'.join(l for l in table.splitlines() if not l.startswith('#include'))+'\n'
    for f in ('crc64_be_generic','crc64_nvme_generic'):
        out+=ex(src,'static inline u64 __maybe_unused\n'+f,'\n}')+'\n'
    out+='#define crc64_be_arch crc64_be_generic\n#define crc64_nvme_arch crc64_nvme_generic\n'
    for f in ('crc64_be','crc64_nvme'):out+=ex(src,'u64 '+f+'(','\n}')+'\n'
    out+=ex(k,'struct crc_variant {','\n};')+'\n'+ex(k,'static u64 crc_mask(','\n}')+'\n'+ex(k,'static u64 crc_ref(','\n}')+'\n'
    for f in ('crc64_be','crc64_nvme'):
        out+=ex(k,'static u64 '+f+'_wrapper(','\n}')+'\n'+ex(k,'static const struct crc_variant crc_variant_'+f+' = {','\n};')+'\n'
    snippet=ex(k,'expected_crc = crc_ref(v, init_crc, &test_buffer[offset], len);','len, offset);')
    return out+'''
struct kunit{int marker;};
#define KUNIT_EXPECT_EQ_MSG(test,a,b,...) do { (void)(test); if((a)!=(b))__builtin_trap(); }while(0)
struct row{unsigned n,off,mode;u64 seed;};
static const struct row rows[]={'''+','.join('{%d,%d,%d,%dULL}'%r for r in rows)+'''};
static u64 result[3*sizeof(rows)/sizeof(rows[0])];
static u8 test_buffer[16464];
static u8 byte_at(unsigned i,unsigned m,u64 seed){
 switch(m){case 0:return 0;case 1:return 255;case 2:return i&255;case 3:return i%2?0x55:0xaa;case 5:return "123456789"[i];default:return (i*73+(i>>3)*17+(seed&255))&255;}
}
static u64 sequential_value(const struct crc_variant *v,u64 init_crc,size_t len,size_t offset){
 struct kunit local={0};struct kunit *test=&local;u64 expected_crc,actual_crc;
 '''+snippet+'''
 return actual_crc;
}
static void compute(void){
 for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
  struct row r=rows[i];u8 *p=test_buffer+r.off;
  for(unsigned j=0;j<r.n;j++)p[j]=byte_at(j,r.mode,r.seed);
  result[3*i]=sequential_value(&crc_variant_crc64_be,r.seed,r.n,r.off);
  result[3*i+1]=sequential_value(&crc_variant_crc64_nvme,r.seed,r.n,r.off);
  result[3*i+2]=crc64_nvme(r.seed,p,r.n);
  if(result[3*i+2]!=~crc_ref(&crc_variant_crc64_nvme,~r.seed,p,r.n))__builtin_trap();
  for(unsigned j=r.n;j<r.n+8;j++)p[j]^=0xff;
  if(result[3*i]!=crc64_be(r.seed,p,r.n)||result[3*i+2]!=crc64_nvme(r.seed,p,r.n))__builtin_trap();
 }
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned n){
 int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;
}
__attribute__((noreturn)) void _start(void){
 compute();const u8 *p=(const u8*)result;unsigned n=sizeof(result);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();
}
#else
extern unsigned long fwrite(const void *,unsigned long,unsigned long,void *);
extern void *stdout;
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def native(lib,suffix):
    f=getattr(lib,'native_linux_sched_supplied_crc64_'+suffix+'_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,d,s,skew):
    x=C.create_string_buffer(b'\x57'*(8+skew)+d+b'\xa1'*16);y=C.create_string_buffer(b'\x91'*32);old=(bytes(x),bytes(y))
    status=f(C.addressof(x)+8+skew,len(d),s,C.addressof(y)+8,8);now=bytes(y)
    assert status==0 and bytes(x)==old[0] and now[:8]==old[1][:8] and now[16:]==old[1][16:]
    return int.from_bytes(now[8:16],'little')
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_text());root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for name,d in lock['paths'].items():
        x=(root/name).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    generated=[];gs=root/'lib/crc/gen_crc64table.c'
    for opt in ('O0','O2'):
        elf=b/('gen-'+opt);run(['gcc','-'+opt,gs,'-o',elf]);generated.append(run([elf]))
    assert generated[0]==generated[1];table=generated[0].decode();(b/'crc64table.h').write_text(table)
    values=[int(x,16) for x in re.findall(r'0x([0-9a-fA-F]{16})ULL',table)]
    assert values==B_TABLE+R_TABLE
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();be=(root/BE).read_bytes();ua=(root/UA).read_bytes()
    raw=[(s,'caller',IMP),(be,'be',{}),(ua,'unaligned',{})]
    pairs=[[compile_hia(co,x,b,tag+'-'+k,im) for k in ('a','b')] for x,tag,im in raw]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(x[0].read_bytes()) for x in pairs[1:]]==[lock['providers'][BE]['object_sha256'],lock['providers'][UA]['object_sha256']]
    libs=[linked([t[0] for t in pairs],b,'a'),linked([t[1] for t in pairs[::-1]],b,'b')];fs=[(native(l,'be'),native(l,'nvme')) for l in libs]
    rs=cases();expected=[];split=0;data_bytes=0
    for j,(n,o,m,seed) in enumerate(rs):
        d=data(n,m,seed);data_bytes+=len(d);x=model(d,seed);y=model(d,seed,True);z=model(d,seed,True,True);expected += [x,y,z]
        for f,g in fs:
            assert call(f,d,seed,o)==x and call(g,d,seed,o)==z and (call(g,d,seed^MAX,o)^MAX)==y
            if j%23==0:
                k=n//2
                assert call(f,d[k:],call(f,d[:k],seed,o),o)==x
                assert call(g,d[k:],call(g,d[:k],seed,o),o)==z
                split+=2
    for f,g in fs:
        assert call(f,b'123456789',0,3)==0x6c40df5f0b497347 and call(g,b'123456789',0,3)==0xae8b14860a799888
    transcript=struct.pack('<'+'Q'*len(expected),*expected);cp=b/'original.c';cp.write_text(ccode(root,table,rs));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rs),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad=0
    for pair in fs:
        for f in pair:
            y=C.create_string_buffer(b'\x57'*32);before=bytes(y)
            for il,ol in ((16385,8),(MAX,8),(0,0),(0,7),(0,9),(1,7),(1,9),(16385,7)):
                assert f(None,il,MAX,C.addressof(y)+8,ol)==ERR and bytes(y)==before;bad+=1
            assert f(None,0,MAX,C.addressof(y)+8,8)==0 and struct.unpack_from('<Q',bytes(y),8)[0]==MAX
    for missing in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True);assert neg.returncode and list(IMP)[missing-1].encode() in neg.stderr
    muts=[]
    for name,ms in [('reflected-poly',s.replace(b'poly:u64 = const() {"value":11127430586519243189}',b'poly:u64 = const() {"value":11127430586519243188}')),('missing-complement',s.replace(b'answer:u64 = select(fmt,reversed,crc)',b'answer:u64 = select(fmt,crc,reversed)'))]:
        assert ms!=s;mo=compile_hia(co,ms,b,name,IMP);g=native(linked([mo,pairs[1][0],pairs[2][0]],b,name),'nvme');assert call(g,b'123456789',0,3)!=0xae8b14860a799888;muts.append(name)
    rec=dict(status='PASS',scope='ordinary anonymous supplied generic CRC64 BE and NVME checksum arithmetic only; no actual device/network/security/kernel use',comparison_rows=len(rs),explicit_data_bytes=data_bytes,actual_native_core_calls=6*len(rs),native_split_equivalence_checks=split,additional_native_split_calls=2*split,known_vector_checks=4,actual_sequential_KUnit_value_assertions=2*len(rs)*len(profiles),actual_extra_public_and_padding_function_calls=3*len(rs)*len(profiles),profiles=profiles,table_generator_profiles=2,original_generated_table_sha256=sha(generated[0]),independent_GF2_table_entries=512,typed_relocations=2,invalid_no_write_calls=bad,null_empty_calls=4,compiled_mutants=muts,missing_provider_refusals=2,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),providers={BE:sha(pairs[1][0].read_bytes()),UA:sha(pairs[2][0].read_bytes())},transcript_sha256=sha(transcript),actual_KUnit_suite_runs=0,IRQ_or_timing_executed=False,real_device_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
