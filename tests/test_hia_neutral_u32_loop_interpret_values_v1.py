#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent pure ordinary HIA semantic value path; no object/code output."""
import argparse,ctypes as C,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
R=Path(__file__).resolve().parents[1];N='hia_neutral_u32_loop_interpret_values_v1';F='native_'+N;BAD=1<<63;MASK=(1<<32)-1
QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
REFS={'tests/hia_neutral_i386_loop_object_v1.py':'8a3757a08f4a7d2cc6b662b520e6070a5a10e067f5f263f148ceb20e65963867','tests/fixtures/hia_neutral_i386_loop_object_v1/model.h':'cc03af91d5702e4acffcb1597ebc6118691022b7fb94b12a9754a9bea30b9829','validation/hia-neutral-i386-loop-object-v1-20261224/receipt.json':'82ba45a7b91f9977933c38db66ad387b87141363c698e7b907a0e1d42edbcc33'}
REF_COMMIT="aa5eb4340d99065407f47fa6413a1183fd5e8f76"
REF_BLOBS=dict(zip(REFS,("97f2ae53591201c2eb9bf84e7df48006823cf226","224c2a95fa8bfa78b1715c1c52327d90d574ad74","cbffb01f4dd8ce41ff8f8d8ba1860e7805a505e3")))
def cases():
    rng=random.Random(20261224);full=[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(8)]
    programs=[[],full]+[[(t,v)] for t in range(5) for v in [0,1,17,0xffffffff,0x80000000]]+[[(a,0x12345678),(b,0x87654321)] for a in range(5) for b in range(5)]
    programs += [[(rng.randrange(5),rng.getrandbits(32)) for _ in range(n)] for n in range(2,9) for _ in range(3)]
    fixed=[0,1,0xffffffff,0x80000000,0x7fffffff,0xdeadbeef,0x01020304,0x5555aaaa]+list(range(256));x=0x98134ab;pairs=[]
    for k in range(19):
        n=MASK if k==18 else k
        block=list(fixed)
        for _ in range(256):
            x^=(x<<13)&MASK;x^=x>>17;x^=(x<<5)&MASK;block.append(x)
        pairs.extend((v,n) for v in block)
    assert len(programs)==73 and len(pairs)==9880
    return programs,pairs
def model(p,x,n):
    if n>16:return 1<<32
    for _ in range(n):
        for t,v in p:
            x=(x+v if t==0 else x^v if t==1 else x&v if t==2 else x|v if t==3 else x-v)&MASK
    return x
def ref_c(programs,seeds):
    pp=',\n'.join('{'+','.join('{%d,%dU}'%(t,v) for t,v in p)+'}' if p else '{{0,0U}}' for p in programs)
    return '''#include "model.h"
static const unsigned lengths[]={'''+','.join(map(str,map(len,programs)))+'''};
static const struct rec corpus[73][8]={'''+pp+'''};
static const u32 initial[]={'''+','.join(str(x)+'U' for x,n in seeds)+'''};
static const u32 iterations[]={'''+','.join(str(n)+'U' for x,n in seeds)+'''};
static u64 results[73*9880];
static void compute(void){
 for(unsigned p=0;p<73;p++){
  count=lengths[p];for(unsigned i=0;i<count;i++)records[i]=corpus[p][i];
  for(unsigned j=0;j<9880;j++)results[p*9880+j]=evaluate(initial[j],iterations[j]);
 }
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned int n){
 int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;
}
__attribute__((noreturn)) void _start(void){
 compute();const unsigned char *p=(const unsigned char*)results;unsigned int n=sizeof(results);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();
}
#else
extern unsigned long fwrite(const void *,unsigned long,unsigned long,void *);
extern void *stdout;
int main(void){compute();return fwrite(results,1,sizeof(results),stdout)!=sizeof(results);}
#endif
'''
def function(lib):
    f=getattr(lib,F);f.argtypes=[C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint32,C.c_uint32];f.restype=C.c_uint64;return f
def main():
    ap=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','reference-root','build'):ap.add_argument('--'+n,required=True,type=Path)
    a=ap.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());root=a.reference_root.resolve();co=a.compiler.resolve();q=a.qemu_i386.resolve()
    assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==QEMU
    for path,pin in REFS.items():assert sha((root/path).read_bytes())==pin and blob((root/path).read_bytes())==REF_BLOBS[path]
    ref=json.loads((root/list(REFS)[-1]).read_bytes());programs,seeds=cases()
    assert [x['program'] for x in ref['actual_i386_target_objects']]==[[list(p) for p in prog] for prog in programs]
    assert ref['actual_i386_target_values_per_run']==len(seeds)
    source=(R/'src'/(N+'.hepta')).read_bytes()
    objs=[compile_hia(co,source,b,k,{}) for k in ('cold-a','cold-b')];assert objs[0].read_bytes()==objs[1].read_bytes()
    libs=[linked([o],b,k) for o,k in zip(objs,('a','b'))];fs=[function(l) for l in libs];want=[]
    status1=0
    for pi,p in enumerate(programs):
        raw=b''.join(struct.pack('<BI',t,v) for t,v in p);off=8+pi%8;buf=C.create_string_buffer(b'\x81'*off+raw+b'\xa5'*16);before=bytes(buf);ptr=C.addressof(buf)+off if raw else None
        for x,n in seeds:
            v=model(p,x,n);want.append(v);assert all(f(len(p),ptr,len(raw),x,n)==v for f in fs)
            if n>16:status1+=1
        assert bytes(buf)==before
    transcript=struct.pack('<'+'Q'*len(want),*want)
    (b/'model.h').write_bytes((root/list(REFS)[1]).read_bytes());(b/'program.h').write_text('static unsigned count;struct rec {unsigned char tag;unsigned int value;};static struct rec records[8];\n')
    c=b/'reference.c';c.write_text(ref_c(programs,seeds));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'reference-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,c,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'elf_sha256':sha(elf.read_bytes()),'transcript_sha256':sha(out),'rows':len(want)}
    malformed=preflight_before_count=0
    for f in fs:
        for count,extent in ((9,45),(2**64-1,0),(8,39),(0,1),(8,41),(1,0),(1,4),(1,6),(0,2**64-1)):
            for n in (0,17):
                assert f(count,None,extent,0xffffffff,n)==BAD;malformed+=1
                if n>16:preflight_before_count+=1
        raw=b''.join(struct.pack('<BI',t,v) for t,v in programs[1])
        for i in range(8):
            for tag in (5,255):
                d=bytearray(raw);d[i*5]=tag;inp=C.create_string_buffer(bytes(d),40);before=bytes(inp)
                for n in (0,1,17):
                    assert f(8,inp,40,0xffffffff,n)==BAD and bytes(inp)==before;malformed+=1
                    if n>16:preflight_before_count+=1
    mutations=[]
    for name,src,p,x,n in [('wrong-cap',source.replace(b'limit:u32 = const() {"value":16}',b'limit:u32 = const() {"value":15}'),[(0,17)],0,16),('wrong-status-pair',source.replace(b'status:u64 = const() {"value":4294967296}',b'status:u64 = const() {"value":1}'),[(0,17)],0,17),('add-to-sub',source.replace(b'add:u32 = int.add.wrap(x,v)',b'add:u32 = int.sub.wrap(x,v)'),[(0,17)],0,16),('skip-tag-validation',source.replace(b'four:u8 = const() {"value":4}',b'four:u8 = const() {"value":255}',1),None,0,17)]:
        assert src!=source;mf=function(linked([compile_hia(co,src,b,name,{})],b,name))
        if p is None:
            raw=struct.pack('<BI',255,17);inp=C.create_string_buffer(raw);assert mf(1,inp,len(raw),x,n)!=BAD
        else:
            raw=b''.join(struct.pack('<BI',t,v) for t,v in p);inp=C.create_string_buffer(raw);assert mf(len(p),inp,len(raw),x,n)!=model(p,x,n)
        mutations.append(name)
    guards=[];stacks=[];nfn=len(re.findall(rb'^fn ',source,re.M))
    for i,lib0 in enumerate(libs):
        lib=Path(lib0._name);assert b'There are no relocations' in run(['readelf','-Wr',lib])
        st=analyze(lib,nfn,{F});stacks.append(st)
        gx=b/f'guard-{i}';run(['gcc','-std=gnu11','-O2','-pthread',R/'tests/fixtures'/N/'guard.c','-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name,'-o',gx])
        assert re.search(rb'\bU '+F.encode()+rb'$',run(['nm','-D',gx]),re.M)
        p=subprocess.run([gx],capture_output=True,timeout=30);assert p.returncode==0,(p.returncode,p.stdout,p.stderr)
        g=json.loads(p.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':26,'guard_faults':5};guards.append(g)
    assert stacks[0]==stacks[1] and stacks[0]['engineering_pass']==1
    out=dict(status='PASS',scope='supplied anonymous u32 bounded-loop value interpreter only; no target code generation, kernel, system state or production',compiler_sha256=PIN,qemu_i386_sha256=QEMU,root_reference_commit=REF_COMMIT,root_reference_files=REFS,root_reference_blobs=REF_BLOBS,source_sha256=sha(source),object_sha256=sha(objs[0].read_bytes()),programs=len(programs),values_per_program=len(seeds),out_of_range_status1_rows=status1,malformed_precedes_status1=preflight_before_count,program_value_rows=len(want),native_comparisons=2*len(want),C_comparisons=6*len(want),C_profiles=profiles,transcript_sha256=sha(transcript),actual_host_guard_profiles=guards,static=stacks,malformed_refusals=malformed,compiled_mutants=mutations,root_target_runs_previously_reported=len(ref['actual_i386_target_runs']),new_target_code_generation=0,new_linux_original_rows=0,typed_relocations=0,live_kernel_calls=0,production=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({k:out[k] for k in ('status','program_value_rows','native_comparisons','C_comparisons','malformed_refusals','actual_host_guard_profiles')}))
if __name__=='__main__':main()
