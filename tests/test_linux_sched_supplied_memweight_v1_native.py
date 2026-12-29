#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary caller-supplied byte-population only, never actual kernel memory."""
import argparse,ctypes as C,hashlib,json,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1]
N='linux_sched_supplied_memweight_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-memweight-v1-lock.json'
PROVIDER='src/linux_hweight_values_v1.hepta'
IMPORTS={'native_linux_hweight8_value_v1':1,'native_linux_hweight64_value_v1':1}
def extract(s,a,b):
    i=s.index(a);return s[i:s.index(b,i)+len(b)]
def cbase(root):
    def read(p):return (root/p).read_text()
    def clean(s):return '\n'.join(l for l in s.splitlines() if not l.startswith(('#include','EXPORT_SYMBOL')))
    bitmap=read('include/linux/bitmap.h')
    libbitmap=read('lib/bitmap.c')
    return '''
typedef __SIZE_TYPE__ size_t;
typedef unsigned long long __u64;
#define __always_inline inline __attribute__((always_inline))
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define INT_MAX 2147483647
#define BUG_ON(x) do { if(x) __builtin_trap(); } while(0)
'''+clean(read('lib/hweight.c'))+'\n'+clean(read('include/asm-generic/bitops/arch_hweight.h'))+'\n'+read('include/asm-generic/bitops/const_hweight.h')+'\n'+extract(read('include/linux/bitops.h'),'static __always_inline unsigned long hweight_long','\n}')+'\n'+extract(read('include/asm-generic/bitsperlong.h'),'#define small_const_nbits','\n\n')+extract(bitmap,'#define BITMAP_LAST_WORD_MASK','\n\n')+extract(libbitmap,'#define BITMAP_WEIGHT','\n})')+'\n'+extract(libbitmap,'unsigned int __bitmap_weight(','\n}')+'\n'+extract(bitmap,'static __always_inline\nunsigned int bitmap_weight(','\n}')+'\n'+clean(read('lib/memweight.c'))+'\n'
def rows():
    a=[(n,n%8,3,n*17+11) for n in range(4097)]
    a += [(n,o,m,(n*97+o*13)&255) for n in (0,1,2,3,4,5,7,8,9,15,16,17,63,64,65,127,128,129,255,256,257,4095,4096) for o in range(8) for m in range(4)]
    a += [(1,o,4,v) for o in range(8) for v in range(256)]
    return a
def byte(n,i,m,s):
    return (0,255,0x55 if i%2 else 0xaa,(i*73+(i>>3)*17+s)&255,s&255)[m]
def ccode(root,rs):
    return cbase(root)+'''
struct row {unsigned n,off,mode,seed;};
static const struct row rows[]={'''+','.join('{%d,%d,%d,%d}'%x for x in rs)+'''};
static unsigned result[sizeof(rows)/sizeof(rows[0])];
static union { unsigned long words[1040]; unsigned char bytes[4160]; } local;
static unsigned char value(unsigned i,unsigned m,unsigned s){
    switch(m){case 0:return 0;case 1:return 255;case 2:return i%2?0x55:0xaa;case 3:return (i*73+(i>>3)*17+s)&255;default:return s&255;}
}
static void compute(void){
    for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
        struct row r=rows[j];unsigned char *p=local.bytes+r.off;
        if((unsigned long)p%sizeof(long)!=r.off%sizeof(long))__builtin_trap();
        for(unsigned i=0;i<r.n;i++)p[i]=value(i,r.mode,r.seed);
        result[j]=memweight(p,r.n);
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
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,data,off,n=None):
    raw=b'\x91'*(8+off)+data+b'\xf5'*16;buf=C.create_string_buffer(raw);old=bytes(buf)
    w=f(C.addressof(buf)+8+off,len(data) if n is None else n);assert bytes(buf)==old;return w
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--qemu-i386',required=True,type=Path);p.add_argument('--source-bundle',required=True,type=Path);p.add_argument('--build',required=True,type=Path);a=p.parse_args()
    lock=json.loads(LOCK.read_text());co=a.compiler.resolve();q=a.qemu_i386.resolve();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    assert sha(co.read_bytes())==PIN==lock['compiler_sha256'] and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for path,d in lock['paths'].items():
        x=(root/path).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    source=(ROOT/'src'/(N+'.hepta')).read_bytes();provider=(root/PROVIDER).read_bytes()
    pairs=[[compile_hia(co,x,b,name+'-'+k,imp) for k in ('a','b')] for name,x,imp in [('caller',source,IMPORTS),('provider',provider,{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and sha(pairs[1][0].read_bytes())==lock['provider_object_sha256']
    libs=[linked([pairs[0][0],pairs[1][0]],b,'a'),linked([pairs[1][1],pairs[0][1]],b,'b')];fs=list(map(native,libs))
    rs=rows();cp=b/'original.c';cp.write_text(ccode(root,rs));profiles={};want=[];digest=hashlib.sha256();classes={32:[0,0,0],64:[0,0,0]}
    for n,o,m,s in rs:
        data=bytes(byte(n,i,m,s) for i in range(n));v=sum(x.bit_count() for x in data);want.append(v)
        assert all(call(f,data,o)==v for f in fs)
        digest.update(struct.pack('<I',v))
        for bits,counts in classes.items():
            w=bits//8;prefix=min(n,(-o)%w);middle=(n-prefix)//w*w;tail=n-prefix-middle
            for j,k in enumerate((prefix,middle,tail)):counts[j]+=bool(k)
    expected=struct.pack('<'+'I'*len(want),*want)
    for width in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{width}-{label}.elf';run(['gcc',*target,'-'+opt,'-fno-strict-aliasing',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([q,elf] if width==32 else [elf]);assert raw==expected
            profiles[f'{width}-{label}']={'output_sha256':sha(raw),'elf_sha256':sha(elf.read_bytes()),'cases':len(rs)}
    refusals=0
    for f in fs:
        for n in (4097,65536,MAX):
            assert f(None,n)==MAX;refusals+=1
        assert f(None,0)==0
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True)
    assert neg.returncode and all(k.encode() in neg.stderr for k in IMPORTS)
    variants=[('skip-tail',source.replace(b'total:u64 = int.add.wrap(ba,count)',b'total:u64 = int.add.wrap(ba,ba)'),b'\xff',8),('omit-high-byte',source.replace(b'a7:u64 = int.add.wrap(a6,w7)',b'a7:u64 = int.add.wrap(a6,a6)'),b'\0'*7+b'\xff',8)]
    detected=[]
    for name,ms,data,v in variants:
        assert ms!=source
        # A call may still remain even if the result is intentionally ignored.
        mo=compile_hia(co,ms,b,name,IMPORTS);mf=native(linked([mo,pairs[1][0]],b,name))
        assert call(mf,data,0)!=v;detected.append(name)
    report={'status':'PASS','scope':'anonymous caller-supplied bounded readbuf bit population only; no actual kernel memory, pointer state or runtime','comparison_rows':len(rs),'native_calls':2*len(rs),'original_c_calls':6*len(rs),'alignment_nonempty_prefix_middle_tail':classes,'source_sha256':sha(source),'object_sha256':sha(pairs[0][0].read_bytes()),'provider_object_sha256':sha(pairs[1][0].read_bytes()),'provider_source_sha256':sha(provider),'typed_relocations':2,'profiles':profiles,'compiled_mutants_detected':detected,'missing_provider_refused':True,'invalid_no_access_calls':refusals,'null_zero_calls':2,'all_lengths_0_4096':True,'transcript_sha256':digest.hexdigest(),'deployment':False,'live_kernel_calls':0}
    (b/'receipt.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
