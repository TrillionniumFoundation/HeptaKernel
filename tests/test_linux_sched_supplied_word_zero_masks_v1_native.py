#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original generic word-at-a-time anonymous numeric values only; no scanning."""
import argparse,ctypes as C,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_word_zero_masks_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-word-zero-masks-v1-lock.json'
H='include/asm-generic/word-at-a-time.h';W='include/linux/wordpart.h';UA='src/linux_unaligned_fixed_v1.hepta'
IMP={'native_linux_put_unaligned_le64_v1':5}
def model(x,m):
    width=8 if m&1 else 4;be=bool(m&2);words=list(x.to_bytes(width,'little'))
    zeros=[i for i,a in enumerate(words) if a==0];raw=0;data=0;prep=0;borrow=carry=0
    for i,v in enumerate(words):
        if be:
            y=v+(255 if i==0 else 254)+carry;carry=y//256
            r=(y&255)&(~(v|127))&128
            raw|=r<<(8*i);data|=(v|127)<<(8*i)
            prep|=(128 if v==0 else 0)<<(8*i)
        else:
            y=v-1-borrow;borrow=int(y<0)
            raw|=((y&255)&(~v)&128)<<(8*i)
    if not be:data=prep=raw
    assert bool(raw)==bool(zeros)
    if not zeros:return raw,data,prep,0,MAX
    idx=(width-1-max(zeros)) if be else min(zeros)
    created=prep if be else (1<<(8*idx))-1
    return raw,data,prep,created,idx
def cases(w):
    n=w//8;top=(1<<w)-1;rng=random.Random(0x574f5244+w)
    xx={0,top}
    for fill in (0,1,0x55,0xff):
        for i in range(n):
            for v in range(256):
                a=bytearray([fill]*n);a[i]=v;xx.add(int.from_bytes(a,'little'))
    for i in range(n-1):
        for v in range(256):
            for u in (0,1,0x7f,0x80,0xff):
                for z0,z1 in ((v,u),(u,v)):
                    a=bytearray([0x55]*n);a[i:i+2]=bytes((z0,z1));xx.add(int.from_bytes(a,'little'))
    for p in range(1<<n):
        for fill in (1,0x7f,0x80,0xff):
            xx.add(int.from_bytes(bytes(0 if p>>i&1 else fill for i in range(n)),'little'))
    xx.update(rng.randrange(top+1) for _ in range(3000));return sorted(xx)
def ccode(h,w,rr):
    repeat=next(l for l in w.splitlines(keepends=True) if l.startswith(b'#define REPEAT_BYTE(x)'))
    hb=b''.join(l for l in h.splitlines(keepends=True) if not l.startswith(b'#include '))
    return (repeat+hb).decode()+'''
_Static_assert(sizeof(unsigned long)==__SIZEOF_LONG__,"long width");
static const unsigned long long input[]={'''+','.join(str(x)+'ULL' for x in rr)+'''};
static unsigned long long result[5*sizeof(input)/sizeof(input[0])];
static void compute(void){
 const struct word_at_a_time c=WORD_AT_A_TIME_CONSTANTS;
 for(unsigned j=0;j<sizeof(input)/sizeof(input[0]);j++){
    unsigned long x=(unsigned long)input[j],data;
    unsigned long raw=has_zero(x,&data,&c),prep=(unsigned long)prep_zero_mask(x,data,&c);
    result[5*j]=raw;result[5*j+1]=data;result[5*j+2]=prep;
    if(raw){unsigned long created=create_zero_mask(prep);result[5*j+3]=created;result[5*j+4]=find_zero(created);}
    else{result[5*j+3]=0;result[5*j+4]=~0ULL;}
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
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_uint64,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,x,m,skew=0,length=40):
    off=8+skew;y=C.create_string_buffer(b'\xa9'*(off+40+16));old=bytes(y);rc=f(x,m,C.addressof(y)+off,length);now=bytes(y)
    if rc==ERR:assert now==old;return rc,None
    assert rc==0 and now[:off]==old[:off] and now[off+40:]==old[off+40:]
    return rc,struct.unpack_from('<5Q',now,off)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    data={}
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob']);data[n]=x
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();ua=data[UA]
    pairs=[[compile_hia(co,x,b,k+'-'+v,imp) for v in ('a','b')] for x,k,imp in ((s,'caller',IMP),(ua,'ua',{}))]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and sha(pairs[1][0].read_bytes())==lock['provider']['object_sha256']
    fs=[native(linked([p[0] for p in pairs],b,'a')),native(linked([p[1] for p in pairs[::-1]],b,'b'))]
    groups={};profiles={};count=0
    for width in (32,64):
        rr=cases(width)
        for be in (False,True):
            mode=(1 if width==64 else 0)+(2 if be else 0);expected=[model(x,mode) for x in rr];count+=len(rr)
            observed_indices={r[-1] for r in expected};assert observed_indices==set(range(width//8))|{MAX}
            carry=0;none=0
            for i,(x,v) in enumerate(zip(rr,expected)):
                if v[-1]==MAX:none+=1
                true_mask=sum((0x80 if c==0 else 0)<<(8*j) for j,c in enumerate(x.to_bytes(width//8,'little')))
                carry+=bool(v[0]&~true_mask)
                assert (v[2]==true_mask) if be else (v[2]==v[0])
                assert all(call(f,x,mode,i%8)==(0,v) for f in fs)
            transcript=struct.pack('<'+'Q'*(5*len(rr)),*(v for row in expected for v in row))
            key=f'{"BE" if be else "LE"}-{width}';groups[key]={'rows':len(rr),'raw_false_high_rows':carry,'no_zero_rows':none,'first_byte_all_positions':True,'transcript_sha256':sha(transcript)}
            cp=b/f'original-{key}.c';cp.write_text(ccode(data[H],data[W],rr))
            target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin','-DCONFIG_64BIT']
            if be:target.append('-D__BIG_ENDIAN')
            for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
                elf=b/f'original-{key}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
                orig=run([q,elf] if width==32 else [elf]);assert orig==transcript,(key,label);profiles[f'{key}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(orig)}
    bad=shape=0
    for f in fs:
        for x in (1<<32,MAX):
            for m in (0,2):assert call(f,x,m)==(ERR,None);bad+=1
        for m in (4,5,MAX):assert call(f,0,m)==(ERR,None);bad+=1
        for l in (0,1,39,41,MAX):assert f(0,0,None,l)==ERR;shape+=1;assert call(f,0,0,length=l)==(ERR,None);shape+=1
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True);assert missing.returncode and b'native_linux_put_unaligned_le64_v1' in missing.stderr
    mutants=[]
    for tag,old,new,x,m in [
      ('little-borrow',b'{"value":16843009}',b'{"value":16843008}',0x55550100,0),
      ('little-find64',b'{"value":56}',b'{"value":55}',0x1111111111110011,1),
      ('big-lowbits',b'{"value":2139062143}',b'{"value":2139062142}',0x55555501,2),
      ('big-offset64',b'q4:u64 = const() {"value":4}',b'q4:u64 = const() {"value":3}',0xffffffff00ffffff,3)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0]],b,tag));assert call(f,x,m)!=(0,model(x,m));mutants.append(tag)
    rec=dict(status='PASS',scope='generic word-at-a-time anonymous unsigned 32/64 integer mask values only, no text scanning, actual pointers, actual memory/system state, security filter or device; BE C preprocessor formula executed on true i386/LP64, not an actual big-endian machine',comparison_rows=count,native_calls=2*count,original_C_rows=3*count,groups=groups,original_profiles=profiles,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=5,invalid_mode_or_width_no_write_calls=bad,invalid_shape_no_write_calls=shape,missing_provider_refusals=1,compiled_mutants=mutants,create_find_not_called_on_no_zero=True,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
