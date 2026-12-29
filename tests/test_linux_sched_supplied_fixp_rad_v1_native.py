#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous supplied integer-period interpolation, explicit original domain."""
import argparse,ctypes as C,importlib.util,json,random,resource,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_fixp_degree_v1_native import ROOT,H,DIV,UA,LOCK as DEG_LOCK,N as DEG,IMP as DEG_IMP,original as degree_c,model as degree_model,LO,HI,ex
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_supplied_fixp_rad_v1';LOCK=ROOT/'compatibility/native-linux-sched-supplied-fixp-rad-v1-lock.json'
SDIV='src/linux_math64_div_scalar_v1.hepta'
IMP={'native_linux_get_unaligned_le64_v1':3,'native_linux_div_u64_scalar_v1':3,'native_linux_sched_supplied_fixp_degree_v1':2,'native_linux_get_unaligned_le32_v1':2,'native_linux_div_s64_scalar_v1':1,'native_linux_put_unaligned_le32_v1':1}
M32=(1<<32)-1
def math_model(tab,r,tp,mode):
    adjusted=((r+tp//4)&M32) if mode else r
    product0=adjusted*360;deg=(product0&M32)//tp;back=deg*tp//360;tmp=adjusted-back;dx=tp//360
    v1=degree_model(tab,deg,0);v2=degree_model(tab,deg+1,0);dy=v2-v1;mul=tmp*dy
    assert 0<=tmp<=M32 and 0<dx<=728 and -(1<<63)<=mul<(1<<63)
    quotient=(abs(mul)//dx)*(-1 if mul<0 else 1);wide=v1+quotient
    narrowed=((wide+(1<<31))&M32)-(1<<31)
    return wide,narrowed,v1,v2,product0>M32,bool(mode and r+tp//4>M32)
def cases():
    rr=[]
    for tp in (360,361,719,720,721):
        rr += [(r,tp,m) for r in range(tp) for m in (0,1)]
    for tp in range(360,1025):rr += [(r,tp,m) for r in (0,tp-1,tp) for m in (0,1)]
    for tp in (360,361,719,720,721,1023,1024,3599,3600,180000,262143,262144):
        rr += [(r,tp,m) for r in (0,1,tp-1,tp,tp+1,tp//4,2*tp,M32,M32-tp//4,M32-tp//4+1,11930463,11930464,11930465,11930466) for m in (0,1)]
    rng=random.Random(0x465250)
    for _ in range(2048):
        tp=rng.randrange(360,262145);r=rng.getrandbits(32) if rng.randrange(2) else rng.randrange(3*tp)
        rr.append((r,tp,rng.randrange(2)))
    return rr
def original(degsrc,root):
    math=(root/'include/linux/math64.h').read_text();div=(root/'lib/math/div64.c').read_text();mathh=(root/'include/linux/math.h').read_text()
    b=degree_c(degsrc)+'''
typedef unsigned int u32;typedef long long s64;typedef unsigned long long u64;
typedef unsigned int uint32_t;typedef unsigned long long uint64_t;typedef long long int64_t;
#define BUG_ON(x) do{if(x)__builtin_trap();}while(0)
#if __SIZEOF_LONG__==8
'''
    b+=ex(math,'static inline s64 div_s64_rem(','\n}')+'\n#else\n'
    b+=ex(div,'uint32_t __attribute__((weak)) __div64_32(','\n}')+'\n'
    # Bind the original generic runtime division slow path on freestanding i386.
    b+='#define do_div(n,base) __div64_32(&(n),(base))\n'
    i=math.index('static inline u64 div_u64_rem(',math.index('static inline u64 div_u64_rem(')+1)
    b+=ex(math[i:],'static inline u64 div_u64_rem(','\n}')+'\n'
    b+=ex(mathh,'#define abs(x)','((void)0)))))))')+'\n'+ex(mathh,'#define __abs_choose_expr(x, type, other)','\n\n')+'\n'
    b+=ex(div,'s64 div_s64_rem(','\n}')+'\n#endif\n'
    b+=ex(math,'static inline s64 div_s64(','\n}')+'\n'
    src=degsrc.decode();body=ex(src,'static inline s32 fixp_sin32_rad(','\n}')
    b+=body+'\n'+body.replace('static inline s32 fixp_sin32_rad(','static inline s64 fixp_sin32_rad_wide(',1)+'\n'
    b+=ex(src,'#define fixp_cos32_rad(rad, twopi)','fixp_sin32_rad(rad + twopi / 4, twopi)')+'\n'
    return b
def ccode(src,root,rr):
    return original(src,root)+'''
struct row{u32 r,tp,mode;};
static const struct row rows[]={'''+','.join('{%dU,%dU,%dU}'%r for r in rr)+'''};
static u64 result[4*sizeof(rows)/sizeof(rows[0])];
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];u32 adjusted=r.mode?r.r+r.tp/4:r.r;
  s64 wide=fixp_sin32_rad_wide(adjusted,r.tp);
  s32 val=r.mode?fixp_cos32_rad(r.r,r.tp):fixp_sin32_rad(r.r,r.tp);
  int degrees=(adjusted*360)/r.tp;
  degrees=(degrees%360+360)%360;
  s32 v1=__fixp_sin32(degrees),v2=fixp_sin32(degrees+1);
  result[4*j]=(u64)wide;result[4*j+1]=(u64)(s64)val;result[4*j+2]=(u64)(s64)v1;result[4*j+3]=(u64)(s64)v2;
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
def badcode(src,root):
    return original(src,root)+'''
static volatile u32 angle=123,tp=TEST_TWOPI;
static volatile s32 sink;
static void compute(void){sink=fixp_sin32_rad(angle,tp);}
#if __SIZEOF_LONG__==4
__attribute__((noreturn)) void _start(void){compute();__asm__ volatile("int $0x80"::"a"(1),"b"(0):"memory");__builtin_unreachable();}
#else
int main(void){compute();return 0;}
#endif
'''
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,r,tp,mode,skew=0,invalid_input=False):
    d=struct.pack('<3Q',r,tp,mode);o=(8+skew,15-skew,9+(skew^3))
    x=C.create_string_buffer(b'\xa7'*o[0]+d+b'\x1b'*16);y=C.create_string_buffer(b'\x83'*(o[1]+8+16));z=C.create_string_buffer(b'\xf5'*(o[2]+4+16));old=(bytes(x),bytes(y),bytes(z))
    status=f(C.addressof(x)+o[0],24,C.addressof(y)+o[1],8,C.addressof(z)+o[2],4);now=(bytes(x),bytes(y),bytes(z));assert now[0]==old[0]
    for a,b,k,l in zip(old[1:],now[1:],o[1:],(8,4)):assert a[:k]==b[:k] and a[k+l:]==b[k+l:]
    if status==ERR:
        assert now[2]==old[2]
        if invalid_input:assert now[1]==old[1];return ERR,None,None
        return ERR,struct.unpack_from('<2i',now[1],o[1]),None
    assert not invalid_input and status==0
    return 0,struct.unpack_from('<2i',now[1],o[1]),struct.unpack_from('<i',now[2],o[2])[0]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--degree-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();dr=a.degree_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());dl=json.loads(DEG_LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for folder,lk in ((root,lock),(dr,dl)):
        for n,d in lk['paths'].items():
            x=(folder/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    prior=(ROOT/'validation/native-linux-sched-supplied-fixp-degree-v1-20261224/receipt.json').read_bytes();assert sha(prior)=='489c442abb47a6b0ec71533e5df906dc914cb77c529a43a922d203a62bd9d207';pr=json.loads(prior)
    degsrc=(dr/H).read_bytes();spec=importlib.util.spec_from_file_location('author',ROOT/'tools/author_linux_sched_supplied_fixp_degree_v1.py');author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author);tab=author.values(degsrc)
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();degree=(ROOT/'src'/(DEG+'.hepta')).read_bytes();assert degree==author.generate(degsrc) and sha(degree)==pr['source_sha256']
    div=(dr/DIV).read_bytes();ua=(dr/UA).read_bytes();sdiv=(root/SDIV).read_bytes()
    raw=[(s,'caller',IMP),(degree,'degree',DEG_IMP),(div,'div',{}),(sdiv,'signeddiv',{}),(ua,'unaligned',{})]
    pairs=[[compile_hia(co,x,b,tag+'-'+k,im) for k in ('a','b')] for x,tag,im in raw]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs)
    assert [sha(x[0].read_bytes()) for x in pairs[1:]]==[pr['native_object_sha256'],dl['providers'][DIV]['object_sha256'],lock['provider']['object_sha256'],dl['providers'][UA]['object_sha256']]
    fs=[native(linked([t[0] for t in pairs],b,'a')),native(linked([t[1] for t in pairs[::-1]],b,'b'))]
    rr=cases();expected=[];strict=wide_out=prod_wrap=cos_wrap=0
    for i,(r,tp,m) in enumerate(rr):
        wide,narrow,v1,v2,pwrap,cwrap=math_model(tab,r,tp,m);expected.extend(x&MAX for x in (wide,narrow,v1,v2));prod_wrap+=pwrap;cos_wrap+=cwrap
        fit=LO<=wide<=HI;strict+=fit;wide_out+=not fit
        expected_call=(0,(v1,v2),narrow) if fit else (ERR,(v1,v2),None)
        assert all(call(f,r,tp,m,i%8)==expected_call for f in fs)
    transcript=struct.pack('<'+'Q'*len(expected),*expected);cp=b/'original.c';cp.write_text(ccode(degsrc,root,rr));badcp=b/'invalid.c';badcp.write_text(badcode(degsrc,root));profiles={};ub={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
        for tp in (0,1,359,262145):
            elf=b/f'invalid-{w}-{tp}.elf';run(['gcc',*target,'-O1','-fno-strict-aliasing','-fsanitize=undefined','-fsanitize-undefined-trap-on-error',f'-DTEST_TWOPI={tp}',badcp,'-o',elf])
            proc=subprocess.run([str(q),str(elf)] if w==32 else [str(elf)],capture_output=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)),timeout=30)
            assert proc.returncode!=0 and not proc.stdout;ub[f'{w}-{tp}']={'exit':proc.returncode,'elf_sha256':sha(elf.read_bytes())}
    bad_shape=bad_domain=0
    for f in fs:
        y=C.create_string_buffer(b'\x83'*24);z=C.create_string_buffer(b'\xf5'*24);old=(bytes(y),bytes(z))
        for il,sl,ol in ((0,8,4),(23,8,4),(25,8,4),(24,7,4),(24,9,4),(24,8,3),(24,8,5),(MAX,8,4)):
            assert f(None,il,C.addressof(y)+8,sl,C.addressof(z)+8,ol)==ERR and (bytes(y),bytes(z))==old;bad_shape+=1
        for r,tp,m in ((M32+1,360,0),(MAX,360,0),(0,0,0),(0,1,1),(0,359,0),(0,262145,0),(0,MAX,0),(0,360,2),(0,360,MAX)):
            assert call(f,r,tp,m,invalid_input=True)==(ERR,None,None);bad_domain+=1
    missing_names={1:b'native_linux_sched_supplied_fixp_degree_v1',2:b'native_linux_div_u64_scalar_v1',3:b'native_linux_div_s64_scalar_v1',4:b'native_linux_get_unaligned_le64_v1'}
    for missing,name in missing_names.items():
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True);assert neg.returncode and name in neg.stderr
    muts=[]
    for tag,ms,r,tp,m in [('u32-product-wrap-removed',s.replace(b'prod32:u64 = bit.and(prod,mask)',b'prod32:u64 = int.add.wrap(prod,zero)'),11930465,360,0),('wrong-dx',s.replace(b'dx:u64 = call(at,d360)',b'dx:u64 = call(at,twopi32)'),10,1024,0),('wrong-cos-quarter',s.replace(b'two:u64 = const() {"value":2}',b'two:u64 = const() {"value":1}',1),0,720,1)]:
        assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,*[t[0] for t in pairs[1:]]],b,tag))
        wide,narrow,v1,v2,_,_=math_model(tab,r,tp,m);assert call(f,r,tp,m)!=((0,(v1,v2),narrow) if LO<=wide<=HI else (ERR,(v1,v2),None));muts.append(tag)
    rec=dict(status='PASS',scope='anonymous supplied integer-period fixed-point mathematical interpolation only; strict final signed-i32 conversion domain, no real signal/navigation/control/device',parameter_valid_rows=len(rr),strict_result_rows=strict,implementation_defined_final_conversion_rows=wide_out,native_strict_success_calls=2*strict,native_final_conversion_result_no_write_calls=2*wide_out,native_intermediate_degree_provider_calls=4*len(rr),original_C_function_calls=6*len(rr),derived_preconversion_body_calls=6*len(rr),u32_angle_times360_wrap_rows=prod_wrap,u32_cos_offset_wrap_rows=cos_wrap,profiles=profiles,actual_original_invalid_param_traps=ub,invalid_shape_no_access_calls=bad_shape,invalid_parameter_scratch_and_result_no_write_calls=bad_domain,final_conversion_scratch_intermediates_explicit=True,compiled_mutants=muts,missing_provider_refusals=4,typed_direct_relocations=12,transitive_degree_relocations=2,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256=[sha(t[0].read_bytes()) for t in pairs[1:]],degree_receipt_sha256=sha(prior),transcript_sha256=sha(transcript),deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
