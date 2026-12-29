#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied integer-degree fixed-point table mathematics only."""
import argparse,ctypes as C,importlib.util,json,random,resource,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_fixp_degree_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-fixp-degree-v1-lock.json'
DIV='src/linux_div_u64_scalar_v1.hepta';UA='src/linux_unaligned_fixed_v1.hepta';H='include/linux/fixp-arith.h'
IMP={'native_linux_div_u64_remainder_scalar_v1':1,'native_linux_put_unaligned_le32_v1':1}
LO=-(1<<31);HI=(1<<31)-1
def ex(s,a,b):
    i=s.index(a);return s[i:s.index(b,i)+len(b)]
def original(src):
    s=src.decode()
    return '''
typedef int s32;typedef _Bool bool;
#define true 1
#define false 0
_Static_assert(sizeof(int)==4,"C int width");
'''+ex(s,'static const s32 sin_table[] = {','\n};')+'\n'+ex(s,'static inline s32 __fixp_sin32(','\n}')+'\n'+ex(s,'static inline s32 fixp_sin32(','\n}')+'\n'+''.join(ex(s,f'#define {name}','\n') for name in ('fixp_cos32(v)','fixp_sin16(v)','fixp_cos16(v)'))
def model(tab,deg,m):
    d=(deg+(90 if m&1 else 0))%360
    q,r=divmod(d,90);idx=r if q in (0,2) else 90-r
    v=tab[idx] if q<2 else -tab[idx]
    return v>>16 if m&2 else v
def rows():
    ds=list(range(-720,721))+list(range(LO,LO+720))+list(range(HI-719,HI+1))
    ds += [LO,LO+1,HI-90,HI-89,HI-1,HI]
    rng=random.Random(0x46495850);ds += [rng.randrange(LO,HI+1) for _ in range(2048)]
    rr=[(d,m) for d in ds for m in range(4) if not (m&1 and d>HI-90)]
    return rr
def ccode(src,rr):
    return original(src)+'''
struct row{int deg;unsigned mode;};
static const struct row rows[]={'''+','.join('{%d,%d}'%r for r in rr)+'''};
static unsigned result[sizeof(rows)/sizeof(rows[0])];
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];s32 v;
  switch(r.mode){case 0:v=fixp_sin32(r.deg);break;case 1:v=fixp_cos32(r.deg);break;case 2:v=fixp_sin16(r.deg);break;default:v=fixp_cos16(r.deg);break;}
  result[j]=(unsigned)v;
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
def negcode(src):
    return original(src)+'''
static volatile int angle=TEST_DEGREE;
static volatile s32 sink;
static void compute(void){sink=fixp_cos32(angle);}
#if __SIZEOF_LONG__==4
__attribute__((noreturn)) void _start(void){compute();__asm__ volatile("int $0x80"::"a"(1),"b"(0):"memory");__builtin_unreachable();}
#else
int main(void){compute();return 0;}
#endif
'''
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_int64,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,d,m,skew=0):
    o=8+skew;y=C.create_string_buffer(b'\xa9'*(o+4+16));old=bytes(y);rc=f(d,m,C.addressof(y)+o,4);now=bytes(y)
    if rc==ERR:assert now==old;return rc,None
    assert rc==0 and now[:o]==old[:o] and now[o+4:]==old[o+4:]
    return 0,struct.unpack_from('<i',now,o)[0]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    src=(root/H).read_bytes();spec=importlib.util.spec_from_file_location('author',ROOT/'tools/author_linux_sched_supplied_fixp_degree_v1.py');author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author);tab=author.values(src)
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();assert s==author.generate(src);div=(root/DIV).read_bytes();ua=(root/UA).read_bytes()
    pairs=[[compile_hia(co,x,b,tag+'-'+k,imp) for k in ('a','b')] for x,tag,imp in [(s,'caller',IMP),(div,'division',{}),(ua,'unaligned',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(t[0].read_bytes()) for t in pairs[1:]]==[lock['providers'][DIV]['object_sha256'],lock['providers'][UA]['object_sha256']]
    fs=[native(linked([t[0] for t in pairs],b,'a')),native(linked([t[1] for t in pairs[::-1]],b,'b'))]
    rr=rows();expected=[];residues=set();cross={m:0 for m in range(4)}
    for i,(deg,m) in enumerate(rr):
        v=model(tab,deg,m);expected.append(v&0xffffffff);residues.add((deg+(90 if m&1 else 0))%360);cross[m]+=1
        assert all(call(f,deg,m,i%8)==(0,v) for f in fs)
    assert residues==set(range(360));assert model(tab,-90,2)==-32768 and model(tab,90,2)==32767
    transcript=struct.pack('<'+'I'*len(expected),*expected);cp=b/'original.c';cp.write_text(ccode(src,rr));badcp=b/'invalid.c';badcp.write_text(negcode(src));profiles={};ub={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
        for d in (HI-89,HI):
            elf=b/f'cos-overflow-{w}-{d}.elf';run(['gcc',*target,'-O1','-fsanitize=undefined','-fsanitize-undefined-trap-on-error',f'-DTEST_DEGREE={d}',badcp,'-o',elf])
            proc=subprocess.run([str(q),str(elf)] if w==32 else [str(elf)],capture_output=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)),timeout=30)
            assert proc.returncode!=0 and not proc.stdout;ub[f'{w}-{d}']={'exit':proc.returncode,'elf_sha256':sha(elf.read_bytes())}
    invalid_cos=bad_domain=bad_shape=0
    for f in fs:
        for d in range(HI-89,HI+1):
            for m in (1,3):assert call(f,d,m)==(ERR,None);invalid_cos+=1
        for d in (LO-1,HI+1,-(1<<63),(1<<63)-1):
            for m in range(4):assert call(f,d,m)==(ERR,None);bad_domain+=1
        for m in (4,MAX):assert call(f,0,m)==(ERR,None);bad_domain+=1
        for ol in (0,1,3,5,MAX):assert f(0,0,None,ol)==ERR;bad_shape+=1
    for missing in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True);assert neg.returncode and list(IMP)[missing-1].encode() in neg.stderr
    muts=[]
    for tag,ms,d,m in [('negative-modulo',s.replace(b'normalized:u64 = select(negative_nonzero,reflected,rem)',b'normalized:u64 = select(negative_nonzero,rem,reflected)'),-1,0),('cos-shift',s.replace(b'n90:i64 = const() {"value":90}',b'n90:i64 = const() {"value":89}'),0,1),('table-30',s.replace(b'v30:u64 = const() {"value":1073741823}',b'v30:u64 = const() {"value":1073741824}'),30,0)]:
        assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0],pairs[2][0]],b,tag));assert call(f,d,m)!=(0,model(tab,d,m));muts.append(tag)
    rec=dict(status='PASS',scope='ordinary explicitly supplied integer-degree fixed-point mathematical sine/cosine table projections only; no actual signal/navigation/control/device or system state',comparison_rows=len(rr),native_calls=2*len(rr),original_C_calls=6*len(rr),mode_counts=cross,all_normalized_residues=len(residues),exact_original_table_entries=len(tab),table_sha256=sha(struct.pack('<'+'I'*len(tab),*tab)),profiles=profiles,invalid_cos_overflow_no_write_calls=invalid_cos,invalid_outside_i32_or_mode_no_write_calls=bad_domain,invalid_null_shape_calls=bad_shape,actual_original_UBSan_cos_overflow_traps=ub,negative_sin16_extreme=-32768,typed_relocations=2,compiled_mutants=muts,missing_provider_refusals=2,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),providers={DIV:sha(pairs[1][0].read_bytes()),UA:sha(pairs[2][0].read_bytes())},transcript_sha256=sha(transcript),deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
