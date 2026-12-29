#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two actual typed mathematical routes from a single anonymous integer word."""
import argparse,ctypes as C,json,random,struct,subprocess,re
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_supplied_word_zero_masks_v1_native import model as word_model,IMP as WORD_IMP
from test_linux_sched_supplied_zero_bytemask_v1_native import model as zero_model,IMP as ZERO_IMP
from test_linux_sched_supplied_word_byte_count_mask_v1_native import model as count_model,IMP as COUNT_IMP
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_word_mask_chain_v1'
H='include/asm-generic/word-at-a-time.h';F='include/asm-generic/bitops/__fls.h';W='include/linux/wordpart.h'
WORD='src/linux_sched_supplied_word_zero_masks_v1.hepta';ZERO='src/linux_sched_supplied_zero_bytemask_v1.hepta';COUNT='src/linux_sched_supplied_word_byte_count_mask_v1.hepta'
SCAN='src/linux_bit_scan_v1.hepta';UA='src/linux_unaligned_fixed_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-word-mask-chain-v1-lock.json'
HOST=ROOT/'tests/fixtures/linux_sched_supplied_word_mask_chain_v1/guard.c'
IMP={'native_linux_sched_supplied_word_zero_masks_v1':1,'native_linux_sched_supplied_zero_bytemask_v1':1,'native_linux_sched_supplied_word_byte_count_mask_v1':1,'native_linux_get_unaligned_le64_v1':2}
def model(x,m):
    word=word_model(x,m)
    if not word[0]:return 1,word,None
    a=zero_model(word[3],m);b=count_model(word[4],m);assert a==b
    return 0,word,a
def cases(w):
    n=w//8;xs={0,(1<<w)-1};rng=random.Random(0x43484149+w)
    for p in range(1<<n):
        for fill in (1,0x55,0xff):
            xs.add(int.from_bytes(bytes(0 if p>>i&1 else fill for i in range(n)),'little'))
    for j in range(n-1):
        for a in (0,1,0x7f,0x80,0xff):
            for v in range(256):
                z=bytearray([0x55]*n);z[j]=a;z[j+1]=v;xs.add(int.from_bytes(z,'little'))
    xs.update(rng.getrandbits(w) for _ in range(1024))
    return sorted(xs)
def ccode(h,f,w,rr):
    fbody=b''.join(l for l in f.splitlines(keepends=True) if not l.startswith(b'#include '))
    hbody=b''.join(l for l in h.splitlines(keepends=True) if not l.startswith(b'#include '))
    pre=b'#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n#define __always_inline inline __attribute__((always_inline))\n#define __attribute_const__ __attribute__((const))\n'
    return (pre+fbody+w+hbody).decode()+'''
static const unsigned long long input[]={'''+','.join(str(x)+'ULL' for x in rr)+'''};
static unsigned long long result[7*sizeof(input)/sizeof(input[0])];
static void compute(void){
 const struct word_at_a_time c=WORD_AT_A_TIME_CONSTANTS;
 for(unsigned j=0;j<sizeof(input)/sizeof(input[0]);j++){
  unsigned long x=(unsigned long)input[j],data,raw=has_zero(x,&data,&c),prep=(unsigned long)prep_zero_mask(x,data,&c);
  result[7*j]=raw;result[7*j+1]=data;result[7*j+2]=prep;
  if(raw){unsigned long create=create_zero_mask(prep),idx=find_zero(create);result[7*j+3]=create;result[7*j+4]=idx;result[7*j+5]=zero_bytemask(create);result[7*j+6]=aligned_byte_mask(idx);}
  else{result[7*j+3]=0;result[7*j+4]=~0ULL;result[7*j+5]=0;result[7*j+6]=0;}
 }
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
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_uint64,C.c_uint64,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,x,m,skew=0,sl=40,ol=8):
    a=8+skew;b=16-skew;s=C.create_string_buffer(b'\xa9'*(a+40+16));o=C.create_string_buffer(b'\x83'*(b+8+16));old=(bytes(s),bytes(o))
    rc=f(x,m,C.addressof(s)+a,sl,C.addressof(o)+b,ol);now=(bytes(s),bytes(o))
    assert now[0][:a]==old[0][:a] and now[0][a+40:]==old[0][a+40:] and now[1][:b]==old[1][:b] and now[1][b+8:]==old[1][b+8:]
    if rc==ERR:assert now==old;return rc,None,None
    raw=struct.unpack_from('<5Q',now[0],a)
    if rc==1:assert now[1]==old[1];return rc,raw,None
    assert rc==0;return rc,raw,struct.unpack_from('<Q',now[1],b)[0]
def guard_rows(b):
    rows=[]
    for mode in range(4):
        width=64 if mode&1 else 32;n=width//8
        for x in [0,(1<<width)-1]+[int.from_bytes(bytes(0 if j==i else (1 if j==i+1 else 0x55) for j in range(n)),'little') for i in range(n)]:
            r,w,v=model(x,mode);rows.append((x,mode,r,*w,0 if v is None else v));rows.append((x,mode|4,r,*w,0 if v is None else v))
    p=b/'rows.h';p.write_text('static const struct row rows[]={'+','.join('{'+','.join(str(x)+'ULL' for x in r)+'}' for r in rows)+'};\n');return rows,p
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    data={}
    for n,d in lock['paths'].items():
        x=((ROOT if n in (WORD,ZERO,COUNT) else root)/n).read_bytes();assert(len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob']);data[n]=x
    s=(ROOT/'src'/(N+'.hepta')).read_bytes()
    pairs=[];allraw=[s]
    for x,k,imp,pn in [(s,'chain',IMP,None),(data[WORD],'word',WORD_IMP,WORD),(data[ZERO],'zero',ZERO_IMP,ZERO),(data[COUNT],'count',COUNT_IMP,COUNT),(data[SCAN],'scan',{},SCAN),(data[UA],'ua',{},UA)]:
        row=[compile_hia(co,x,b,k+'-'+z,imp) for z in ('a','b')];assert row[0].read_bytes()==row[1].read_bytes()
        if pn:assert sha(row[0].read_bytes())==lock['providers'][pn]['object_sha256'];allraw.append(x)
        pairs.append(row)
    fs=[native(linked([r[0] for r in pairs],b,'a')),native(linked([r[1] for r in pairs[::-1]],b,'b'))]
    profiles={};groups={};ct=absent=0
    for width in (32,64):
        rr=cases(width)
        for be in (False,True):
            mode=(1 if width==64 else 0)+(2 if be else 0);wants=[model(x,mode) for x in rr];ct+=len(rr);absent+=sum(v[0]==1 for v in wants)
            for j,(x,v) in enumerate(zip(rr,wants)):
                for f in fs:
                    for route in (0,4):assert call(f,x,mode|route,j%8)==v
            expected=struct.pack('<'+'Q'*7*len(rr),*(z for rc,w,v in wants for z in (*w,0 if v is None else v,0 if v is None else v)))
            key=f'{"BE" if be else "LE"}-{width}';groups[key]={'rows':len(rr),'absent_rows':sum(v[0]==1 for v in wants),'transcript_sha256':sha(expected)}
            cp=b/f'original-{key}.c';cp.write_text(ccode(data[H],data[F],data[W],rr))
            target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin','-DCONFIG_64BIT']
            target.append('-D__BIG_ENDIAN' if be else '-D__LITTLE_ENDIAN')
            for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
                elf=b/f'original-{key}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
                orig=run([q,elf] if width==32 else [elf]);assert orig==expected;profiles[f'{key}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(orig)}
    bad=shape=0
    for f in fs:
        for m in (0,2,4,6):
            for x in (1<<32,MAX):assert call(f,x,m)==(ERR,None,None);bad+=1
        for m in (8,9,MAX):assert call(f,0,m)==(ERR,None,None);bad+=1
        for sl,ol in ((0,8),(39,8),(41,8),(MAX,8),(40,0),(40,7),(40,9),(40,MAX)):
            assert f(0,0,None,sl,None,ol)==ERR;shape+=1;assert call(f,0,0,sl=sl,ol=ol)==(ERR,None,None);shape+=1
    for miss,sym in [(1,'native_linux_sched_supplied_word_zero_masks_v1'),(2,'native_linux_sched_supplied_zero_bytemask_v1'),(3,'native_linux_sched_supplied_word_byte_count_mask_v1'),(4,'native_linux_fls64_nonzero_v1'),(5,'native_linux_get_unaligned_le64_v1')]:
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{miss}.so'),*[str(r[0]) for j,r in enumerate(pairs) if j!=miss]],capture_output=True);assert neg.returncode and sym.encode() in neg.stderr
    muts=[]
    for tag,old,new,x,m in [('wrong-macro-offset',b'o24:usize = const() {"value":24}',b'o24:usize = const() {"value":32}',0x11220033,0),('wrong-count-offset',b'o32:usize = const() {"value":32}',b'o32:usize = const() {"value":24}',0x11220033,4),('wrong-absent',b'status:u64 = const() {"value":1}',b'status:u64 = const() {"value":0}',0xffffffff,0)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,*[r[0] for r in pairs[1:]]],b,tag))
        try: observed=call(f,x,m)
        except AssertionError: observed=None
        assert observed!=model(x,m&3);muts.append(tag)
    # Real guard and unchanged strict decoder on the two exact linked graphs.
    rows,gheader=guard_rows(b);names,nfunc=names_count(allraw);guards=[]
    for label in ('a','b'):
        so=b/(label+'.so')
        try:static=analyze(so,nfunc,names)
        except AssertionError as e:static={'status':'HOLD','reason':str(e)}
        exe=b/('guard-'+label);run(['gcc','-O2','-pthread','-Wall','-Wextra','-I'+str(b),HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
        proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
        if proc.returncode:actual={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr':proc.stderr.decode(errors='replace')}
        else:actual=json.loads(proc.stdout);assert actual=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(rows),'stack_guard_faults':2}
        guards.append(dict(link=label,static=static,actual=actual,library_sha256=sha(so.read_bytes()),consumer_sha256=sha(exe.read_bytes())))
    statpass=all(g['static'].get('entries',{}).get('native_'+N,{}).get('old_16KiB_engineering_bound_pass',False) for g in guards)
    actualpass=all(g['actual']['status']=='PASS' for g in guards)
    rec=dict(status='PASS' if statpass and actualpass else 'HOLD',numerical_differential_pass=True,scope='two actual typed mathematical paths of one anonymous supplied integer, no actual text/memory scan, pointer, state, hardware or security',comparison_rows=ct,original_C_composed_rows=3*ct,actual_native_chain_calls=4*ct,absent_rows=absent,absent_native_no_result_write_calls=4*absent,groups=groups,profiles=profiles,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_objects={n:sha(r[0].read_bytes()) for n,r in zip((WORD,ZERO,COUNT,SCAN,UA),pairs[1:])},typed_direct_relocations=5,typed_transitive_relocations=sum(map(sum,[WORD_IMP.values(),ZERO_IMP.values(),COUNT_IMP.values()])),invalid_mode_or_width_no_write_calls=bad,invalid_shape_no_write_calls=shape,missing_provider_refusals=5,compiled_mutants=muts,guard_source_sha256=sha(HOST.read_bytes()),guard_rows_sha256=sha(gheader.read_bytes()),actual_host_guard_pass=actualpass,strict_static_gate_pass=statpass,guards=guards,provider_rows_not_claimed_new_unique=True,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
