#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied-array true original ILP32/LP64 profile comparison."""
import argparse,ctypes as C,hashlib,json,random,resource,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_supplied_closest_index_lp64_v1_native import ROOT,LOCK as ORIGINAL_LOCK,SRC as OLD_SRC,extract,public_rows,domain,model,native,get,code,I32_MIN,I32_MAX,U32
LOCK=ROOT/'compatibility/native-linux-sched-supplied-closest-index-profiles-v2-lock.json';SRC=ROOT/'src/linux_sched_supplied_closest_index_profiles_v2.hepta';OLD_RECEIPT=ROOT/'validation/native-linux-sched-supplied-closest-index-lp64-v1-20261224/receipt.json'
def signed32(v):
    v&=U32;return v-(1<<32) if v>>31 else v
def ilp_model(a,x,mode):
    if not domain(a,x,mode):return ERR
    canonical=a[::-1] if mode&1 else a;j=len(a)-1
    for i,(l,r) in enumerate(zip(canonical,canonical[1:])):
        z=l+r
        mid=(z&U32)//2 if mode&2 else (z//2 if z>=0 else -((-z)//2))
        if x<=mid:
            dl=x-l;dr=r-x
            if mode&2:dl,dr=signed32(dl),signed32(dr)
            elif not (I32_MIN<=dl<=I32_MAX and I32_MIN<=dr<=I32_MAX):return ERR
            j=i+int(dr<dl);break
    return len(a)-1-j if mode&1 else j
def getfn(lib,name):
    f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_int64,C.c_uint64];f.restype=C.c_uint64;return f
def make_c(macros,test,rows):
    base=code(macros,test).split('static unsigned int result[3];',1)[0];table={};flat=[];entries=[]
    for m,arr,x,il,lp in rows:
        if arr not in table:table[arr]=len(flat);flat.extend(arr)
        entries.append('{%d,%d,%d,%d,%d}'%(table[arr],len(arr),x,m,int(il!=ERR)))
    arrays='\nstatic const u32 data[]={'+','.join('0x%08xU'%(v&U32) for v in flat)+'};\n'
    table='static const struct row { u32 off,n; int x; u32 mode,valid32; } rows[]={'+','.join(entries)+'};\n'
    return base+arrays+table+r'''
#define N (sizeof(rows)/sizeof(rows[0]))
static u32 result[N+1];
static void compute(void){
#ifdef UB_DIFF
    static const u32 arr[]={0,1};
    volatile int x=(-2147483647-1);
    result[0]=oracle(arr,2,x,0);
#else
    unsigned int i;
    for(i=0;i<N;i++){
        const struct row *r=&rows[i];
        if(sizeof(long)==4 && !r->valid32)result[i]=0xffffffffU;
        else result[i]=oracle(data+r->off,r->n,r->x,r->mode);
    }
    result[N]=sizeof(long)*8;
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
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());prior=lock['prior_lp64'];ol=json.loads(ORIGINAL_LOCK.read_bytes());assert sha(ORIGINAL_LOCK.read_bytes())==prior['original_source_lock_sha256']
    assert sha(OLD_SRC.read_bytes())==prior['source_sha256'] and blob(OLD_SRC.read_bytes())==prior['source_blob'];assert sha(OLD_RECEIPT.read_bytes())==prior['receipt_sha256'] and blob(OLD_RECEIPT.read_bytes())==prior['receipt_blob'];assert json.loads(OLD_RECEIPT.read_text())['native_object_sha256']==prior['object_sha256']
    assert sha(a.compiler.read_bytes())==ol['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==ol['qemu_i386_sha256'];root=a.original.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for path,id in ol['paths'].items():
        d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    macros,test=extract((root/'include/linux/util_macros.h').read_text(),(root/'lib/tests/util_macros_kunit.c').read_text())
    public=public_rows(test);rows=[]
    for m,arr,x,want in public:assert model(arr,x,m)==ilp_model(arr,x,m)==want;rows.append((m,arr,x,want,want))
    directed=[(2,(0,U32),0),(3,(U32,0),0),(0,(0,1),I32_MIN),(1,(1,0),I32_MIN),(0,(I32_MIN,0,I32_MAX),I32_MAX),(0,(I32_MIN,0,I32_MAX),I32_MIN),(0,(I32_MAX,),I32_MIN)]
    candidates=list(directed);rng=random.Random(0x13264)
    for n in range(1,257):
        m=0 if n%2 else 2;arr=tuple(sorted(rng.randrange(-1000000000,1000000000) if m==0 else rng.randrange(1<<32) for _ in range(n)))
        for x in (I32_MIN,I32_MAX,0,rng.randrange(I32_MIN,I32_MAX+1)):
            candidates.extend(((m,arr,x),(m+1,arr[::-1],x)))
    for _ in range(256):
        m=rng.choice((0,2));arr=tuple(sorted(rng.randrange(-1000000000,1000000000) if m==0 else rng.randrange(1<<32) for _ in range(rng.randrange(1,9))))
        for x in (I32_MIN,rng.randrange(I32_MIN,I32_MAX+1)):candidates.extend(((m,arr,x),(m+1,arr[::-1],x)))
    for m,arr,x in candidates:
        assert domain(arr,x,m);lp=model(arr,x,m);il=ilp_model(arr,x,m);assert lp!=ERR;rows.append((m,arr,x,il,lp))
    cp=b/'original-profiles.c';cp.write_text(make_c(macros,test,rows));outputs={};prof={};ub={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            out=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),out] if w==32 else [out]);vals=struct.unpack('<'+'I'*(len(rows)+1),raw);assert vals[-1]==w
            if w in outputs:assert outputs[w]==vals
            else:outputs[w]=vals
            prof[f'{w}-{label}']=dict(elf_sha256=sha(out.read_bytes()),output_sha256=sha(raw),original_valid_rows=len(rows) if w==64 else sum(r[3]!=ERR for r in rows),excluded_ilp32_signed_difference_overflow_rows=0 if w==64 else sum(r[3]==ERR for r in rows))
        ubexe=b/f'ub-diff-{w}.elf';run(['gcc',*target,'-O1','-DUB_DIFF','-fsanitize=undefined','-fsanitize-undefined-trap-on-error',cp,'-o',ubexe])
        z=subprocess.run([str(a.qemu_i386.resolve()),str(ubexe)] if w==32 else [str(ubexe)],capture_output=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)),timeout=10)
        assert (z.returncode!=0 and not z.stdout) if w==32 else (z.returncode==0 and struct.unpack_from('<I',z.stdout)[0]==0)
        ub[str(w)]=dict(exit=z.returncode,stdout_bytes=len(z.stdout),elf_sha256=sha(ubexe.read_bytes()))
    source=SRC.read_bytes();objs=[objbuild(a.compiler.resolve(),source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and not run(['nm','-u',objs[0]]).strip()
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();lpfs=[getfn(l,'native_linux_sched_supplied_closest_index_lp64_v2') for l in libs];ilfs=[getfn(l,'native_linux_sched_supplied_closest_index_ilp32_v1') for l in libs]
    oldobj=objbuild(a.compiler.resolve(),OLD_SRC.read_bytes(),b,'prior-lp64');assert sha(oldobj.read_bytes())==prior['object_sha256'];old=get(linked([oldobj],b,'prior-lp64'))
    diff=invalid=valid=0;lengths=set();digest=hashlib.sha256()
    for i,(m,arr,x,il,lp) in enumerate(rows):
        assert outputs[64][i]==lp and all(native(f,arr,x,m,i%8)==lp for f in lpfs+[old]);lengths.add(len(arr))
        if il==ERR:assert outputs[32][i]==U32 and all(native(f,arr,x,m,i%8)==ERR for f in ilfs);invalid+=1
        else:assert outputs[32][i]==il and all(native(f,arr,x,m,i%8)==il for f in ilfs);valid+=1;diff+=il!=lp
        digest.update(struct.pack('<BHiQQ',m,len(arr),x,il,lp)+struct.pack('<'+'I'*len(arr),*(v&U32 for v in arr)))
    assert len(lengths)==256 and invalid and diff and valid+invalid==len(rows)
    guards=[(0,(),0,None),(4,(0,),0,None),(0,(1,),I32_MAX+1,None),(0,(1,),I32_MIN-1,None),(0,(2,1),0,None),(1,(1,2),0,None),(2,(2,1),0,None),
        (0,(I32_MAX,I32_MAX),0,None),(0,(I32_MIN,I32_MIN),0,None),(0,tuple(range(257)),0,None),(0,(1,),0,3)]
    for m,arr,x,shape in guards:assert all(native(f,arr,x,m,shape=shape)==ERR for f in lpfs+ilfs)
    muts={'unsigned_wide':(b'jump distances(ul,ud,uj,un,dl_w,dr_w)',b'jump distances(ul,ud,uj,un,udl,udr)',(2,(0,U32),0)),
       'signed_diff_guard':(b'branch valid_s distances(sl3,sd3,sj3,sn3,sdl,sdr) invalid()',b'branch valid_s invalid() distances(sl3,sd3,sj3,sn3,sdl,sdr)',(0,(0,1),I32_MIN)),
       'profile_width':(b'narrow:bool = const() {"value":true}',b'narrow:bool = const() {"value":false}',(2,(0,U32),0))}
    for label,(oldb,newb,(m,arr,x)) in muts.items():
        assert source.count(oldb)==1;mo=objbuild(a.compiler.resolve(),source.replace(oldb,newb),b,'mut-'+label);f=getfn(linked([mo],b,'mut-'+label),'native_linux_sched_supplied_closest_index_ilp32_v1')
        assert native(f,arr,x,m)!=ilp_model(arr,x,m)
    report=dict(status='PASS',scope='common ordinary bounded copied sorted integer array scan, explicit true original LP64/ILP32 C widths; ILP32 unsigned distance narrowing and evaluated signed difference guard',comparison_cases=len(rows),complete_public_arrays=len(public),
      original_lp64_cases=len(rows),original_ilp32_defined_cases=valid,ilp32_signed_difference_ub_refusals=invalid,lp64_ilp32_defined_value_differences=diff,all_lengths_1_through_256=len(lengths)==256,original_profile_references=prof,original_signed_diff_trap_control=ub,adapter_common_guards=len(guards),compiled_mutants=list(muts),
      source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),prior_lp64_object_sha256=sha(oldobj.read_bytes()),prior_lp64_complete_compared_rows=len(rows),common_native_cold_objects_identical=True,linked_shared_cold_identical=True,
      original_source_lock_sha256=sha(ORIGINAL_LOCK.read_bytes()),profile_lock_sha256=sha(LOCK.read_bytes()),original_wrapper_sha256=sha(cp.read_bytes()),compiler_sha256=PIN,qemu_i386_sha256=ol['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),
      physical_i386_hia='HOLD; actual original C ELF32 QEMU and x86-64 HIA explicit ILP32 wire',full_upstream_verified=True,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
