#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous supplied bit-length population via existing ordinary byte weight."""
import argparse,ctypes as C,json,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_supplied_memweight_v1_native import cbase,LOCK,PROVIDER,N as MW,IMPORTS as MW_IMP
from test_linux_sched_supplied_bitmap_pair_weight_v1_native import rows,val,call
from test_linux_sched_supplied_bitmap_pair_weight_v2_native import N as PAIR,IMP as PAIR_IMP,native as pair_native
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_bitmap_weight_v1'
IMP={'native_linux_sched_supplied_memweight_v1':1,'native_linux_hweight8_value_v1':1}
def ccode(root,rs):
    return cbase(root)+'''
struct row{unsigned n,m,s;};
static const struct row rows[]={'''+','.join('{%d,%d,%d}'%r for r in rs)+'''};
static unsigned result[sizeof(rows)/sizeof(rows[0])];
static union {unsigned long words[1050];unsigned char bytes[4200];} local;
static unsigned char val(unsigned i,unsigned m,unsigned s){
 switch(m){case 0:case 1:return 255;case 2:return 0;case 3:return i%2?0x55:0xaa;default:return (i*73+(i>>3)*17+s)&255;}
}
static void compute(void){
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];unsigned n=(r.n+7)/8;unsigned padded=(n+sizeof(long)-1)/sizeof(long)*sizeof(long);
  for(unsigned i=0;i<padded;i++)local.bytes[i]=i<n?val(i,r.m,r.s):0xff;
  result[j]=__bitmap_weight(local.words,r.n);
  if(result[j]!=bitmap_weight(local.words,r.n))__builtin_trap();
  for(unsigned i=n;i<padded;i++)local.bytes[i]=0x5a;
  if(result[j]!=__bitmap_weight(local.words,r.n)||result[j]!=bitmap_weight(local.words,r.n))__builtin_trap();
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
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64];f.restype=C.c_uint64;return f
def single(f,d,n,skew):
    off=8+skew;buf=C.create_string_buffer(b'\xa7'*off+d+b'\xf5'*16);old=bytes(buf)
    w=f(C.addressof(buf)+off,len(d),n);assert bytes(buf)==old;return w
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_text());root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    co=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    mw_receipt=(ROOT/'validation/native-linux-sched-supplied-memweight-v1-20261224/receipt.json').read_bytes();pair_receipt=(ROOT/'validation/native-linux-sched-supplied-bitmap-pair-weight-v2-20261224/receipt.json').read_bytes()
    assert sha(mw_receipt)=='b9dcc862044d26e4820a1c5b68683970e5fbf49bd9f08d26a2372a304aa4ea86' and sha(pair_receipt)=='e5b7f4e2ed4480afb886ff9d61be3c28d153d845548ce6ee1fba75f97b74f8c9'
    mr=json.loads(mw_receipt);pr=json.loads(pair_receipt)
    s=(ROOT/'src'/(N+'.hepta')).read_bytes();m=(ROOT/'src'/(MW+'.hepta')).read_bytes();pv=(ROOT/'src'/(PAIR+'.hepta')).read_bytes();h=(root/PROVIDER).read_bytes()
    assert sha(m)==mr['source_sha256'] and sha(pv)==pr['source_sha256']
    pairs=[[compile_hia(co,x,b,tag+'-'+k,imp) for k in ('a','b')] for x,tag,imp in [(s,'caller',IMP),(m,'memweight',MW_IMP),(pv,'pair',PAIR_IMP),(h,'hweight',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs)
    assert [sha(x[0].read_bytes()) for x in pairs[1:]]==[mr['object_sha256'],pr['native_object_sha256'],lock['provider_object_sha256']]
    libs=[linked([x[0] for x in pairs],b,'a'),linked([x[1] for x in pairs[::-1]],b,'b')];fs=[native(l) for l in libs];ps=[pair_native(l,PAIR) for l in libs]
    rr=rows()+[(n,n%5,n*43+1) for n in range(4097)];want=[];partial=0
    for j,(n,mode,seed) in enumerate(rr):
        ln=(n+7)//8;da=bytes(val(i,mode,seed,0) for i in range(ln));db=bytes(val(i,mode,seed,1) for i in range(ln))
        expected=(int.from_bytes(da,'little')&((1<<n)-1)).bit_count();want.append(expected);partial+=bool(n%8)
        for f,g in zip(fs,ps):
            assert single(f,da,n,j%8)==expected
            packed=call(g,da,db,n,j%8);assert (packed&0xffffffff)+(packed>>32)==expected
    transcript=struct.pack('<'+'I'*len(want),*want);cp=b/'original.c';cp.write_text(ccode(root,rr));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([q,elf] if w==32 else [elf]);assert raw==transcript
            profiles[f'{w}-{label}']={'rows':len(rr),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(raw)}
    bad=0
    for f in fs:
        assert f(None,0,0)==0
        for ln,n in ((0,1),(1,0),(2,1),(0,32769),(0,MAX),(4097,32768)):
            assert f(None,ln,n)==MAX;bad+=1
    for missing in (1,3):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True)
        assert neg.returncode and (b'native_linux_sched_supplied_memweight_v1' if missing==1 else b'native_linux_hweight8_value_v1') in neg.stderr
    muts=[]
    for name,ms in [('skip-tail-subtract',s.replace(b'result:u64 = int.sub.wrap(ta,count_high)',b'result:u64 = int.add.wrap(ta,count_high)'),),('wrong-tail-bit',s.replace(b'rem:u64 = bit.and(cn,modulo)',b'rem:u64 = const() {"value":7}'))]:
        assert ms!=s;mo=compile_hia(co,ms,b,name,IMP);f=native(linked([mo,pairs[1][0],pairs[3][0]],b,name));assert single(f,b'\xff',1,0)!=1;muts.append(name)
    rec=dict(status='PASS',scope='ordinary anonymous single supplied readbuf bit-length population only',comparison_rows=len(rr),new_native_calls=2*len(rr),independent_pair_native_partition_checks=2*len(rr),original_C_calls_including_padding_variants=4*len(rr)*len(profiles),partial_tail_rows=partial,profiles=profiles,typed_relocations=2,transitive_memweight_relocations=2,invalid_no_access_calls=bad,null_zero_calls=2,compiled_mutants=muts,missing_provider_refusals=2,source_sha256=sha(s),native_object_sha256=sha(pairs[0][0].read_bytes()),memweight_object_sha256=sha(pairs[1][0].read_bytes()),pair_object_sha256=sha(pairs[2][0].read_bytes()),hweight_object_sha256=sha(pairs[3][0].read_bytes()),transcript_sha256=sha(transcript),deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
