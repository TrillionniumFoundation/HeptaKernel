#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure integer original box-number mapping, never used as a memory offset."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-supplied-packing-box-numeric-proof-v1-lock.json'
def closed(len0,box,q):
    k,r=divmod(len0,4);g,j=divmod(box,4)
    if q&4:
        if q&2:return box
        return 4*g+(r if g==k else 4)-j-1
    if q&2:return len0-4*(g+1)+j
    return len0-box-1
def count_model(limit):
    total=limit*(limit+1)//2*8;counts=[0]*32
    for n in range(1,limit+1):
        r=n%4
        if r:
            for q in (2,3):counts[q*4+r]+=min(r,4-r)
    return total,sum(counts),counts
def code(body,defs):
    return r'''
typedef __SIZE_TYPE__ size_t;typedef unsigned char u8;typedef unsigned long long u64;
#define BIT(n) (1UL<<(n))
#define min(a,b) ((a)<(b)?(a):(b))
'''+defs+'\n'+body+r'''
__attribute__((noinline)) size_t original_value(size_t box,size_t len,u8 q) {
    return calculate_box_addr(box,len,q);
}
static long long closed_value(size_t n,size_t b,u8 q) {
    long long nn=(long long)n,bb=(long long)b,g=bb/4,j=bb%4;
    if(q&QUIRK_LSW32_IS_FIRST) {
        if(q&QUIRK_LITTLE_ENDIAN)return bb;
        long long r=nn%4,k=nn/4;
        return 4*g+(g==k?r:4)-j-1;
    }
    if(q&QUIRK_LITTLE_ENDIAN)return nn-4*(g+1)+j;
    return nn-bb-1;
}
#ifndef LIMIT
#define LIMIT 4096
#endif
/* Counts only. The scalar result is never dereferenced or used to
 * address any memory location. */
static u64 result[36];
static void compute(void) {
    size_t n,b;u8 q;
    result[0]=sizeof(size_t)*8;result[1]=LIMIT;
    for(n=1;n<=LIMIT;n++)for(b=0;b<n;b++)for(q=0;q<8;q++){
        size_t value=original_value(b,n,q),expect=(size_t)closed_value(n,b,q);
        result[2]++;if(value!=expect)result[3]++;
        if(value>=n)result[4+q*4+n%4]++;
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
#include <stdio.h>
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());assert not lock['deployment'] and sha(a.compiler.read_bytes())==lock['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==lock['qemu_i386_sha256']
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for lane in ('linux','prior'):
        for path,id in lock[lane]['paths'].items():
            d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    original=(root/'lib/packing.c').read_text();start=original.index('static size_t calculate_box_addr(');end=original.index('\n}',start)+2;body=original[start:end]
    header=(root/'include/linux/packing.h').read_text();defs='\n'.join(line for line in header.splitlines() if line.startswith('#define QUIRK_LSW32_IS_FIRST') or line.startswith('#define QUIRK_LITTLE_ENDIAN'))
    assert 'BIT(2)' in defs and 'BIT(1)' in defs and len(defs.splitlines())==2
    prior=(root/'src/linux_packing_u64_values_v1.hepta').read_bytes();r=json.loads((root/'validation/native-linux-packing-u64-values-v1-20261224/report.json').read_text());assert r['source_sha256']==sha(prior) and r['original_mapping_only_witness']['original_unsafe_pack_not_executed'] and r['out_of_view_original_mapping_candidate_no_write_rows']==191
    # Only the exact existing arithmetic helper, as a disposable test
    # arithmetic export. Never build or load the original buffer functions.
    st=prior.index(b'fn box_addr(');en=prior.index(b'\nend\n',st)+5;exact=prior[st:en]
    source=b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(box_addr)\n'+exact
    assert b'buffer.' not in source and b'mutbuf' not in source and b'readbuf' not in source
    objs=[objbuild(a.compiler.resolve(),source,b,'test-only-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and not run(['nm','-u',objs[0]]).strip()
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[]
    for l in libs:
        f=l.box_addr;f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;fs.append(f)
    cp=b/'original-scalar.c';cp.write_text(code(body,defs));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64']
        for label,opt,limit,flags in [('O0','O0',128,[]),('O2','O2',4096,[]),('UB','O1',4096,['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            out=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,f'-DLIMIT={limit}',*flags,cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),out] if w==32 else [out]);v=struct.unpack('<36Q',raw);total,wrap,counts=count_model(limit);assert v==(w,limit,total,0,*counts)
            profiles[f'{w}-{label}']=dict(elf_sha256=sha(out.read_bytes()),output_sha256=sha(raw),scalar_rows=total,limit=limit,zero_differences=True,wrapped_numeric_results=wrap,word_width=w)
    so=b/'original-lp64.so';run(['gcc','-m64','-shared','-fPIC','-O2',cp,'-o',so]);cf=C.CDLL(str(so)).original_value;cf.argtypes=[C.c_size_t,C.c_size_t,C.c_uint8];cf.restype=C.c_size_t
    # All partial last groups and their neighbors, first group, and
    # seeded ordinary interior indices. Only arithmetic return values.
    digest=hashlib.sha256();cases=wrap=width_diff=0;rng=random.Random(0xb0cc)
    for n in range(1,4097):
        boxes=set(range(n)) if n<=128 else {0,n-1,n//2,rng.randrange(n),*range(max(0,n-8),n)}
        for box in sorted(boxes):
            for q in range(8):
                expect=closed(n,box,q);a64=expect&MAX;a32=expect&0xffffffff
                assert cf(box,n,q)==a64 and all(f(box,n,q)==a64 for f in fs)
                assert (a64>=n)==(expect<0)==(a32>=n)
                wrap+=expect<0;width_diff+=a32!=a64;cases+=1;digest.update(struct.pack('<IIBQQ',n,box,q,a32,a64))
    total,fullwrap,counts=count_model(4096);assert total==67125248 and fullwrap==8192 and wrap==width_diff
    result=dict(status='PASS',scope='integer-only original scalar box-number mapping and exact existing helper arithmetic, no pack/unpack call or memory offset access',whole_original_verified=True,
      full_integer_domain_rows_per_profile=total,full_integer_domain_wrap_count_per_profile=fullwrap,full_integer_domain_in_range_count_per_profile=total-fullwrap,by_quirk_remainder_wrap_counts=counts,actual_original_c_profiles=profiles,
      sampled_original_lp64_and_hia_arithmetic_rows=cases,sampled_wrap_count=wrap,sampled_width_different_values=width_diff,prior_mapping_witness_preserved=True,prior_guarded_no_write_rows=191,
      existing_arithmetic_helper_excerpt_sha256=sha(exact),disposable_scalar_source_sha256=sha(source),disposable_native_object_sha256=sha(objs[0].read_bytes()),native_cold_objects_identical=True,linked_shared_cold_identical=True,
      original_c_scalar_excerpt_sha256=sha(body.encode()),real_original_scalar_profiles=True,prior_full_source_sha256=sha(prior),prior_report_sha256=sha((root/'validation/native-linux-packing-u64-values-v1-20261224/report.json').read_bytes()),compiler_sha256=PIN,qemu_i386_sha256=lock['qemu_i386_sha256'],source_lock_sha256=sha(LOCK.read_bytes()),transcript_sha256=digest.hexdigest(),
      actual_memory_offset_dereferences=0,actual_pack_unpack_calls=0,new_production_exports=0,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
