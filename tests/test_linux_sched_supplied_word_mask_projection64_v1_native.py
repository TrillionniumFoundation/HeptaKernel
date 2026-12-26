#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original x86 64-bit three scalar mask projections, never kernel memory."""
import argparse,ctypes as C,json,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_word_mask_projection64_v1'
H='arch/x86/include/asm/word-at-a-time.h';F='include/asm-generic/bitops/__ffs.h'
SCAN='src/linux_bit_scan_v1.hepta';UA='src/linux_unaligned_fixed_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-word-mask-projection64-v1-lock.json'
IMP={'native_linux_ffs64_nonzero_v1':1,'native_linux_put_unaligned_le64_v1':3}
HIGH=0x8080808080808080
def mask(p):return sum(128<<(8*i) for i in range(8) if p>>i&1)
def model(x):
    assert x and x&HIGH==x
    idx=next(i for i in range(8) if x>>(8*i)&128)
    return x,(1<<(8*idx))-1,idx
def extract(h):
    a=h.index(b'#ifdef CONFIG_64BIT\n')+len(b'#ifdef CONFIG_64BIT\n');z=h.index(b'\n#else',a)
    x=h[a:z];assert b'load_unaligned_zeropad' not in x and b'asm' not in x
    return x
def ccode(h,f,rr):
    body=b''.join(l for l in f.splitlines(keepends=True) if not l.startswith(b'#include '))
    pre=b'#define BITS_PER_LONG 64\n#define __always_inline inline __attribute__((always_inline))\n#define __attribute_const__ __attribute__((const))\n'
    return (pre+body+extract(h)).decode()+'''
_Static_assert(sizeof(unsigned long)==8,"LP64 scalar formula only");
static const unsigned long input[]={'''+','.join(str(x)+'UL' for x in rr)+'''};
static unsigned long result[3*sizeof(input)/sizeof(input[0])];
int main(void){
 for(unsigned j=0;j<sizeof(input)/sizeof(input[0]);j++){
   unsigned long x=input[j],created=create_zero_mask(x);
   result[3*j]=created;result[3*j+1]=zero_bytemask(created);result[3*j+2]=find_zero(created);
 }
 extern unsigned long fwrite(const void*,unsigned long,unsigned long,void*);extern void *stdout;
 return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);
}
'''
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,x,skew=0,length=24):
    off=8+skew;y=C.create_string_buffer(b'\xa9'*(off+24+16));old=bytes(y);rc=f(x,C.addressof(y)+off,length);now=bytes(y)
    if rc==ERR:assert now==old;return rc,None
    assert rc==0 and now[:off]==old[:off] and now[off+24:]==old[off+24:]
    return rc,struct.unpack_from('<3Q',now,off)
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN
    data={}
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert(len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob']);data[n]=x
    assert sha(extract(data[H]))==lock['scalar_section_sha256']
    s=(ROOT/'src'/(N+'.hepta')).read_bytes()
    pairs=[[compile_hia(co,x,b,k+'-'+v,imp) for v in ('a','b')] for x,k,imp in ((s,'caller',IMP),(data[SCAN],'scan',{}),(data[UA],'ua',{}))]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(p[0].read_bytes()) for p in pairs[1:]]==[lock['providers'][n]['object_sha256'] for n in (SCAN,UA)]
    fs=[native(linked([p[0] for p in pairs],b,'a')),native(linked([p[1] for p in pairs[::-1]],b,'b'))]
    rr=[mask(p) for p in range(1,256)];want=[model(x) for x in rr];assert len(set(rr))==255 and {v[-1] for v in want}==set(range(8))
    for i,(x,v) in enumerate(zip(rr,want)):assert all(call(f,x,i%8)==(0,v) for f in fs)
    transcript=struct.pack('<'+'Q'*(3*len(want)),*(x for v in want for x in v))
    cp=b/'original.c';cp.write_text(ccode(data[H],data[F],rr));profiles={}
    for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
        elf=b/f'original-{label}.elf';run(['gcc','-m64','-fno-builtin','-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr
        orig=run([elf]);assert orig==transcript;profiles[label]={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(orig)}
    invalid=shape=0
    for f in fs:
        for x in [0,MAX]+[z for i in range(64) if not (1<<i)&HIGH for z in (1<<i,HIGH|(1<<i))]:
            assert call(f,x)==(ERR,None);invalid+=1
        for l in (0,1,23,25,MAX):assert f(128,None,l)==ERR;shape+=1;assert call(f,128,length=l)==(ERR,None);shape+=1
    for miss in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{miss}.so'),*[str(p[0]) for j,p in enumerate(pairs) if j!=miss]],capture_output=True);assert neg.returncode and list(IMP)[miss-1].encode() in neg.stderr
    mutants=[]
    for tag,old,new,x in [
      ('wrong-created',b'call(co,q0,cm)',b'call(co,q0,bytemask)',128),
      ('wrong-byte-shift',b'seven:u64 = const() {"value":7}',b'seven:u64 = const() {"value":6}',128<<8),
      ('wrong-index-shift',b'three:u64 = const() {"value":3}',b'three:u64 = const() {"value":2}',128<<8)]:
        ms=s.replace(old,new);assert ms!=s;mo=compile_hia(co,ms,b,tag,IMP);f=native(linked([mo,pairs[1][0],pairs[2][0]],b,tag));assert call(f,x)!=(0,model(x));mutants.append(tag)
    wrong=b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_ffs64_nonzero_v1)\nfn native_linux_ffs64_nonzero_v1(x:u64) -> (u64) effects(trap) entry(start)\nblock start(x:u64)\n z:u64 = const() {"value":0}\n ret(z)\nend\n'
    wo=compile_hia(co,wrong,b,'wrong-scan',{});wf=native(linked([pairs[0][0],wo,pairs[2][0]],b,'wrong-scan'));assert call(wf,128<<8)!=(0,model(128<<8))
    rec=dict(status='PASS',scope='three x86 CONFIG_64BIT scalar projection formulas anonymous explicit nonzero high-bit mask, generic mathematical FFS reference, no actual x86 memory helper/CPU/register/control or text scanning/system state',comparison_rows=len(rr),exhaustive_selected_mask_domain=True,native_calls=2*len(rr),original_C_projection_triplet_rows=3*len(rr),native_ffs_defined_domain_calls=2*len(rr),profiles=profiles,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),provider_object_sha256={n:sha(p[0].read_bytes()) for n,p in zip((SCAN,UA),pairs[1:])},typed_relocations=4,invalid_mask_no_write_calls=invalid,invalid_shape_no_write_calls=shape,missing_provider_refusals=2,compiled_mutants=mutants,compiled_wrong_ffs_provider_rejected_semantically=True,original_memory_helper_not_compiled=True,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
