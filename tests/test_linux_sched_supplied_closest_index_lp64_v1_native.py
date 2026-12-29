#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied copied sorted numeric arrays, original LP64 util macro semantics."""
import argparse,ctypes as C,hashlib,itertools,json,random,re,resource,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-sched-supplied-closest-index-lp64-v1-source-lock.json';SRC=ROOT/'src/linux_sched_supplied_closest_index_lp64_v1.hepta'
NAME='native_linux_sched_supplied_closest_index_lp64_v1';I32_MIN=-(1<<31);I32_MAX=(1<<31)-1;U32=(1<<32)-1
def extract(h,t):
    def macro(n):
        p=h.index('#define '+n+'(');return h[p:h.index('\n})',p)+3]
    macros=macro('find_closest')+'\n'+macro('find_closest_descending')+'\n'
    begin=t.index('#define FIND_CLOSEST_RANGE_CHECK');end=t.index('static struct kunit_case')
    return macros,t[begin:end]
def public_rows(body):
    rows=[]
    for desc,fn in enumerate(('test_find_closest','test_find_closest_descending')):
        p=body.index('static void '+fn+'(');s=body[p:body.index('\n}',p)+2]
        arrays={}
        for k,n,values in re.findall(r'static\s+(?:const\s+)?(int|u32|unsigned int)\s+(\w+)\[\]\s*=\s*\{([^}]+)\}',s):
            arr=tuple(map(int,re.findall(r'-?\d+',values)));arrays[n]=(arr,desc+(2 if k!='int' else 0))
        assert len(arrays)==12
        pattern=r'FIND_CLOSEST(?:_DESC)?_RANGE_CHECK\(\s*(-?\d+),\s*(-?\d+),\s*(\w+),\s*(\d+)\)'
        for lo,hi,name,y in re.findall(pattern,s):
            arr,mode=arrays[name];rows.extend((mode,arr,x,int(y)) for x in range(int(lo),int(hi)+1))
    return rows
def domain(a,x,mode):
    if not (1<=len(a)<=256 and mode in (0,1,2,3) and I32_MIN<=x<=I32_MAX):return False
    if mode&2:
        if not all(0<=v<=U32 for v in a):return False
    else:
        if not all(I32_MIN<=v<=I32_MAX for v in a):return False
    canonical=a[::-1] if mode&1 else a
    return all(l<=r and ((mode&2) or I32_MIN<=l+r<=I32_MAX) for l,r in zip(canonical,canonical[1:]))
def model(a,x,mode):
    if not domain(a,x,mode):return ERR
    canonical=a[::-1] if mode&1 else a;j=len(a)-1
    for i,(l,r) in enumerate(zip(canonical,canonical[1:])):
        z=l+r
        mid=(z&U32)//2 if mode&2 else (z//2 if z>=0 else -((-z)//2))
        if x<=mid:
            j=i+int(r-x<x-l);break
    return len(a)-1-j if mode&1 else j
def code(macros,test):
    return r'''
typedef unsigned int u32;
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
struct kunit { int marker; };
static unsigned int checks,failures;
#define KUNIT_ASSERT_EQ(t,a,b) do{ (void)(t);++checks;if((a)!=(b))++failures; }while(0)
'''+macros+test+r'''
unsigned long oracle(const u32 *raw,unsigned long n,int x,unsigned int mode){
    int sa[256];u32 ua[256];unsigned long i;
    for(i=0;i<n;i++){sa[i]=(int)raw[i];ua[i]=raw[i];}
    switch(mode){
    case 0:return find_closest(x,sa,n);
    case 1:return find_closest_descending(x,sa,n);
    case 2:return find_closest(x,ua,n);
    default:return find_closest_descending(x,ua,n);
    }
}
static unsigned int result[3];
static void compute(void){struct kunit test={0};
#ifdef UB_TEST
    volatile int a[2]={2147483647,2147483647};
    volatile int q=0;volatile unsigned long n=2;
    result[0]=find_closest(q,a,n);
#else
    test_find_closest(&test);test_find_closest_descending(&test);
    result[0]=checks;result[1]=failures;result[2]=sizeof(long)*8;
#endif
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
def get(lib):
    f=getattr(lib,NAME);f.argtypes=[C.c_void_p,C.c_size_t,C.c_int64,C.c_uint64];f.restype=C.c_uint64;return f
def native(f,arr,x,mode,skew=0,shape=None):
    raw=struct.pack('<'+'I'*len(arr),*(a&U32 for a in arr))
    data=b'\xa5'*skew+raw+b'\xc3'*8;buf=C.create_string_buffer(data,len(data))
    rc=f(C.addressof(buf)+skew,len(raw) if shape is None else shape,x,mode)
    assert buf.raw==data
    return rc
def cref(f,arr,x,mode):
    a=(C.c_uint32*len(arr))(*(v&U32 for v in arr));return f(a,len(arr),x,mode)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());assert not lock['deployment'] and sha(a.compiler.read_bytes())==lock['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==lock['qemu_i386_sha256'];root=a.original.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for path,id in lock['paths'].items():
        d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    macros,test=extract((root/'include/linux/util_macros.h').read_text(),(root/'lib/tests/util_macros_kunit.c').read_text());public=public_rows(test)
    assert len(public)==5204 and all(model(arr,x,mode)==want for mode,arr,x,want in public)
    cp=b/'oracle.c';cp.write_text(code(macros,test));original=[];profiles={};ubs={}
    for width in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            exe=b/f'public-{width}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',exe]);hdr=run(['readelf','-Wh',exe]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),exe] if width==32 else [exe]);assert struct.unpack('<3I',raw)==(len(public),0,width)
            profiles[f'{width}-{label}']=dict(elf_sha256=sha(exe.read_bytes()),stdout_sha256=sha(raw),assertions=len(public),failed=0,word_width=width)
            if width==64:
                so=b/f'orig-{label}.so';run(['gcc','-m64','-shared','-fPIC','-fno-builtin','-'+opt,*flags,cp,'-o',so]);f=C.CDLL(str(so)).oracle;f.argtypes=[C.POINTER(C.c_uint32),C.c_ulong,C.c_int32,C.c_uint32];f.restype=C.c_ulong;original.append(f)
        exe=b/f'ub-{width}.elf';run(['gcc',*target,'-O1','-DUB_TEST','-fsanitize=undefined','-fsanitize-undefined-trap-on-error',cp,'-o',exe])
        proc=subprocess.run([str(a.qemu_i386.resolve()),str(exe)] if width==32 else [str(exe)],capture_output=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)),timeout=10);assert proc.returncode!=0 and not proc.stdout
        ubs[str(width)]=dict(exit=proc.returncode,elf_sha256=sha(exe.read_bytes()))
    source=SRC.read_bytes();objs=[objbuild(a.compiler.resolve(),source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes();assert not run(['nm','-u',objs[0]]).strip()
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[get(lib) for lib in libs]
    rng=random.Random(0xc105e57);rows=list(public);directed=[
        (0,(0,2),1),(1,(2,0),1),(0,(-3,-2,-1,0),-2),(2,(0x80000000,U32),I32_MAX),(3,(U32,0x80000000),I32_MAX),
        (0,(I32_MIN,),I32_MAX),(0,(I32_MAX,),I32_MIN),(2,(U32,),I32_MIN),(0,(I32_MIN,0,I32_MAX),0),
        (0,(-2,-2,0,2,2),-2),(1,(2,2,0,-2,-2),2)]
    rows.extend((m,arr,x,model(arr,x,m)) for m,arr,x in directed)
    # Every length in the ABI, directed data families including unsigned
    # adjacent sum wrap. No C is called on an invalid signed sum.
    for n in range(1,257):
        for m in (0,2):
            arr=tuple(sorted(rng.randrange(-1000000000,1000000000) if m==0 else rng.randrange(1<<32) for _ in range(n)))
            for x in (I32_MIN,I32_MAX,0,rng.randrange(I32_MIN,I32_MAX+1)):
                for mode,ar in ((m,arr),(m+1,arr[::-1])):rows.append((mode,ar,x,model(ar,x,mode)))
    # Complete bounded ascending multisets plus reverse variants and
    # signed/unsigned queries across all branch/tie locations.
    for n in range(1,6):
        for m,universe in ((0,range(-3,4)),(2,range(5))):
            for arr in itertools.combinations_with_replacement(universe,n):
                for x in range(-5,7):
                    for mode,ar in ((m,arr),(m+1,arr[::-1])):rows.append((mode,ar,x,model(ar,x,mode)))
    seen_lengths=set();digest=hashlib.sha256();wrapped=nonnearest=0
    for j,(m,arr,x,want) in enumerate(rows):
        assert want!=ERR and domain(arr,x,m)
        assert all(cref(f,arr,x,m)==want for f in original) and all(native(f,arr,x,m,j%8)==want for f in fs)
        seen_lengths.add(len(arr));wrapped+=bool(m&2 and any(l+r>U32 for l,r in zip(arr,arr[1:])))
        nonnearest+=abs(arr[want]-x)>min(abs(v-x) for v in arr)
        digest.update(struct.pack('<BHiQ',m,len(arr),x,want)+struct.pack('<'+'I'*len(arr),*(v&U32 for v in arr)))
    assert len(seen_lengths)==256 and wrapped and nonnearest
    guards=[(0,(),0,None),(4,(1,),0,None),(0,(1,),I32_MAX+1,None),(0,(1,),I32_MIN-1,None),
       (0,(2,1),0,None),(1,(1,2),0,None),(2,(2,1),0,None),(3,(1,2),0,None),
       (0,(I32_MAX,I32_MAX),0,None),(0,(I32_MIN,I32_MIN),0,None),(0,tuple(range(257)),0,None),
       (0,(1,),0,1),(0,(1,),0,3),(0,(1,),0,5)]
    for m,arr,x,shape in guards:assert all(native(f,arr,x,m,shape=shape)==ERR for f in fs)
    muts={
        'tie':(b'higher:bool = compare.lt(dr,dl)',b'higher:bool = compare.le(dr,dl)',(0,(0,2),1)),
        'sort_guard':(b'sorted:bool = compare.le(pp,current)',b'sorted:bool = compare.ge(pp,current)',(0,(0,1),1)),
        'direction':(b'index:u64 = select(fd,back,fj)',b'index:u64 = select(fd,fj,back)',(1,(5,1),1))}
    for n,(old,new,(m,arr,x)) in muts.items():
        assert source.count(old)==1;obj=objbuild(a.compiler.resolve(),source.replace(old,new),b,'mut-'+n);f=get(linked([obj],b,'mut-'+n))
        assert native(f,arr,x,m)!=model(arr,x,m)
    report=dict(status='PASS',scope='ordinary bounded copied read-only sorted i32/u32 array scan following exact original LP64 util macros; all public numeric arrays completely HIA-scanned, no driver or actual state',
        comparison_cases=len(rows),complete_public_native_cases=len(public),public_original_profiles=profiles,original_signed_sum_ub_traps=ubs,all_lengths_1_through_256=len(seen_lengths)==256,rows_with_unsigned_adjacent_sum_wrap=wrapped,original_non_nearest_arithmetic_rows=nonnearest,
        explicit_adapter_guard_cases=len(guards),compiled_mutants=list(muts),signed_sum_domain='all adjacent i32 sums representable, conservative before original invocation',query_domain='sign-extended i32',native_cold_objects_identical=True,linked_shared_cold_identical=True,
        source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),source_lock_sha256=sha(LOCK.read_bytes()),original_macros_sha256=sha(macros.encode()),original_public_body_sha256=sha(test.encode()),generated_original_wrapper_sha256=sha(cp.read_bytes()),compiler_sha256=PIN,qemu_i386_sha256=lock['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),
        full_upstream_verified=True,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
