#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent pure ordinary HIA semantic value path; no object/code output."""
import argparse,ctypes as C,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
R=Path(__file__).resolve().parents[1];N='hia_neutral_u32_chain_interpret_values_v1';F='native_'+N;BAD=1<<63;MASK=(1<<32)-1
QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
REFS={'tests/hia_neutral_i386_chain_object_v1.py':'8e1f48686157e6a3b9bc5fcafff7c06c5796de032746df957d7e3716767fec8e','tests/fixtures/hia_neutral_i386_chain_object_v1/model.h':'356f3872ffab625e089d90dc81b1c8eed7b35d28c602ebb048de9d68dc06b74a','validation/hia-neutral-i386-chain-object-v1-20261224/receipt.json':'21a5ccfbec4485283af4a67b15c9cbd4a4509bd6d06aebadf775facc08a1e43b'}
REF_COMMIT="9f4303667e5115603296989c0c378c57b48fb89d"
REF_BLOBS=dict(zip(REFS,("e00c856a66f3844144f3ce4f8e08a0e28d30d81a","1095ca346101b41cf52c4c4765da2d54253e8ff5","3d868ae2c3c6a918d568de95b0957a276b64d3e8")))
def cases():
    rng=random.Random(20261224);imms=[0,1,17,0xffffffff,0x80000000,0x01020304]
    full=[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(16)]
    programs=[[],full]+[[(t,v)] for t in range(5) for v in imms]+[[(a,0x12345678),(b,0x87654321)] for a in range(5) for b in range(5)]
    programs += [[(rng.randrange(5),rng.getrandbits(32)) for _ in range(n)] for n in range(2,17) for _ in range(3)]
    seeds=[0,1,0xffffffff,0x80000000,0x7fffffff,0xdeadbeef,0x01020304,0x5555aaaa]+list(range(256));x=0x98134ab
    for _ in range(1024):
        x^=(x<<13)&MASK;x^=x>>17;x^=(x<<5)&MASK;seeds.append(x)
    assert len(programs)==102 and len(seeds)==1288
    return programs,seeds
def model(p,x):
    for t,v in p:
        x=(x+v if t==0 else x^v if t==1 else x&v if t==2 else x|v if t==3 else x-v)&MASK
    return x
def ref_c(programs,seeds):
    pp=',\n'.join('{'+','.join('{%d,%dU}'%(t,v) for t,v in p)+'}' if p else '{{0,0U}}' for p in programs)
    return '''#include "model.h"
static const unsigned lengths[]={'''+','.join(map(str,map(len,programs)))+'''};
static const struct rec corpus[102][16]={'''+pp+'''};
static const u32 seeds[]={'''+','.join(str(x)+'U' for x in seeds)+'''};
static u32 results[102*1288];
static void compute(void){
 for(unsigned p=0;p<102;p++){
  count=lengths[p];for(unsigned i=0;i<count;i++)records[i]=corpus[p][i];
  for(unsigned j=0;j<1288;j++)results[p*1288+j]=evaluate(seeds[j]);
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
    f=getattr(lib,F);f.argtypes=[C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint32];f.restype=C.c_uint64;return f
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
    for pi,p in enumerate(programs):
        raw=b''.join(struct.pack('<BI',t,v) for t,v in p);off=8+pi%8;buf=C.create_string_buffer(b'\x81'*off+raw+b'\xa5'*16);before=bytes(buf);ptr=C.addressof(buf)+off if raw else None
        for x in seeds:
            v=model(p,x);want.append(v);assert all(f(len(p),ptr,len(raw),x)==v for f in fs)
        assert bytes(buf)==before
    transcript=struct.pack('<'+'I'*len(want),*want)
    (b/'model.h').write_bytes((root/list(REFS)[1]).read_bytes());(b/'program.h').write_text('static unsigned count;struct rec {unsigned char tag;unsigned int value;};static struct rec records[16];\n')
    c=b/'reference.c';c.write_text(ref_c(programs,seeds));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'reference-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,c,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'elf_sha256':sha(elf.read_bytes()),'transcript_sha256':sha(out),'rows':len(want)}
    malformed=0
    for f in fs:
        for n,extent in [(17,85),(2**64-1,0),(16,79),(0,1),(16,81),(1,0),(1,4),(1,6),(0,2**64-1)]:
            assert f(n,None,extent,0xffffffff)==BAD;malformed+=1
        raw=b''.join(struct.pack('<BI',t,v) for t,v in programs[1])
        for i in range(16):
            for tag in (5,255):
                d=bytearray(raw);d[i*5]=tag;inp=C.create_string_buffer(bytes(d),80);before=bytes(inp)
                assert f(16,inp,80,0xffffffff)==BAD and bytes(inp)==before;malformed+=1
    mutations=[]
    for name,src,p,x in [('add-to-sub',source.replace(b'add:u32 = int.add.wrap(x,v)',b'add:u32 = int.sub.wrap(x,v)'),[(0,17)],0),('endian',source.replace(b'int.shl.checked(byte32,shift)',b'int.shr.checked(byte32,shift)'),[(1,0x01020304)],0),('xor-to-or',source.replace(b'xo:u32 = bit.xor(x,v)',b'xo:u32 = bit.or(x,v)'),[(1,17)],17)]:
        assert src!=source;mf=function(linked([compile_hia(co,src,b,name,{})],b,name));raw=b''.join(struct.pack('<BI',t,v) for t,v in p);inp=C.create_string_buffer(raw);assert mf(len(p),inp,len(raw),x)!=model(p,x);mutations.append(name)
    guards=[];stacks=[];nfn=len(re.findall(rb'^fn ',source,re.M))
    for i,lib0 in enumerate(libs):
        lib=Path(lib0._name);assert b'There are no relocations' in run(['readelf','-Wr',lib])
        st=analyze(lib,nfn,{F});stacks.append(st)
        gx=b/f'guard-{i}';run(['gcc','-std=gnu11','-O2','-pthread',R/'tests/fixtures'/N/'guard.c','-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name,'-o',gx])
        assert re.search(rb'\bU '+F.encode()+rb'$',run(['nm','-D',gx]),re.M)
        p=subprocess.run([gx],capture_output=True,timeout=30);assert p.returncode==0,(p.returncode,p.stdout,p.stderr)
        g=json.loads(p.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':16,'guard_faults':5};guards.append(g)
    assert stacks[0]==stacks[1] and stacks[0]['engineering_pass']==1
    out=dict(status='PASS',scope='supplied anonymous u32 value interpreter only; no target code generation, kernel, system state or production',compiler_sha256=PIN,qemu_i386_sha256=QEMU,root_reference_commit=REF_COMMIT,root_reference_files=REFS,root_reference_blobs=REF_BLOBS,source_sha256=sha(source),object_sha256=sha(objs[0].read_bytes()),programs=len(programs),values_per_program=len(seeds),unique_program_value_pairs=len(want),native_comparisons=2*len(want),C_comparisons=6*len(want),C_profiles=profiles,transcript_sha256=sha(transcript),actual_host_guard_profiles=guards,static=stacks,malformed_refusals=malformed,compiled_mutants=mutations,root_target_runs_previously_reported=len(ref['actual_i386_target_runs']),new_target_code_generation=0,new_linux_original_rows=0,typed_relocations=0,live_kernel_calls=0,production=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({k:out[k] for k in ('status','unique_program_value_pairs','native_comparisons','C_comparisons','malformed_refusals','actual_host_guard_profiles')}))
if __name__=='__main__':main()
