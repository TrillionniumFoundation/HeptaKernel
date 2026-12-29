#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent pure ordinary HIA semantic value path; no object/code output."""
import argparse,ctypes as C,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
R=Path(__file__).resolve().parents[1];N='hia_neutral_u32_branch_interpret_values_v1';F='native_'+N;BAD=1<<63;MASK=(1<<32)-1
QEMU='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
REFS={'tests/hia_neutral_i386_branch_object_v1.py':'1505700561b4548d66f6cfab9ed48dfacbbca284eb57fd811068a4f96c874203','tests/fixtures/hia_neutral_i386_branch_object_v1/model.h':'e0f62f618809676e7c04b7d43bed0ed2c29c61b0a3be03608854c7a4cf43cbe8','validation/hia-neutral-i386-branch-object-v1-20261224/receipt.json':'b55a3b8af979e145c2ee2e5803a86edf7ef96ae4b816e1a8d0431c3d81bcdc87'}
REF_COMMIT="898b0873e89a4b1ee13e408749ecf045160145d0"
REF_BLOBS=dict(zip(REFS,("230ceb1f5c50cda8feae6832fbab3bc3a8f6cdb6","d4d0c77a4161da37ac5a52709036219c07029ba2","bfbea8f97f238f84bdef5a5d66b24b1d34b8e6e7")))
def cases():
    rng=random.Random(20261224);full=[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(16)]
    programs=[(0,[],[]),(0x12345678,full[:8],full[8:]),(42,[(0,17)],[(1,0xffffffff)])]
    for t in [0,1,0xffffffff,0x80000000,0x7fffffff]:programs.append((t,[(4,7)],[(3,0x100)]))
    for l in range(9):
        for r in range(9):
            programs.append((rng.getrandbits(32),[(rng.randrange(5),rng.getrandbits(32)) for _ in range(l)],[(rng.randrange(5),rng.getrandbits(32)) for _ in range(r)]))
    seeds=[0,1,0xffffffff,0x80000000,0x7fffffff,0xdeadbeef,0x01020304,0x5555aaaa]+list(range(256));x=0x98134ab
    for _ in range(1024):
        x^=(x<<13)&MASK;x^=x>>17;x^=(x<<5)&MASK;seeds.append(x)
    assert len(programs)==89 and len(seeds)==1288
    return programs,seeds
def inputs(t,seeds):return seeds[:8]+[(t-1)&MASK,t,(t+1)&MASK]+seeds[8:]
def encode(t,l,r):return struct.pack('<BBI',len(l),len(r),t)+b''.join(struct.pack('<BI',a,b) for a,b in l+r)
def model(p,x):
    threshold,left,right=p
    for t,v in (left if x<threshold else right):
        x=(x+v if t==0 else x^v if t==1 else x&v if t==2 else x|v if t==3 else x-v)&MASK
    return x
def ref_c(programs,seeds):
    pp=',\n'.join('{'+','.join('{%d,%dU}'%(t,v) for t,v in l+r)+'}' if l or r else '{{0,0U}}' for _,l,r in programs)
    return '''#include "model.h"
static const unsigned lefts[]={'''+','.join(str(len(l)) for _,l,r in programs)+'''};
static const unsigned rights[]={'''+','.join(str(len(r)) for _,l,r in programs)+'''};
static const u32 thresholds[]={'''+','.join(str(t)+'U' for t,l,r in programs)+'''};
static const struct rec corpus[89][16]={'''+pp+'''};
static const u32 seeds[]={'''+','.join(str(x)+'U' for x in seeds)+'''};
static u32 results[89*1291];
static void compute(void){
 for(unsigned p=0;p<89;p++){
  threshold=thresholds[p];left_count=lefts[p];right_count=rights[p];for(unsigned i=0;i<left_count+right_count;i++)records[i]=corpus[p][i];
  unsigned k=0;for(unsigned j=0;j<8;j++)results[p*1291+k++]=evaluate(seeds[j]);
  results[p*1291+k++]=evaluate(threshold-1U);results[p*1291+k++]=evaluate(threshold);results[p*1291+k++]=evaluate(threshold+1U);
  for(unsigned j=8;j<1288;j++)results[p*1291+k++]=evaluate(seeds[j]);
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
    f=getattr(lib,F);f.argtypes=[C.c_void_p,C.c_uint64,C.c_uint32];f.restype=C.c_uint64;return f
def main():
    ap=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','reference-root','build'):ap.add_argument('--'+n,required=True,type=Path)
    a=ap.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());root=a.reference_root.resolve();co=a.compiler.resolve();q=a.qemu_i386.resolve()
    assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==QEMU
    for path,pin in REFS.items():assert sha((root/path).read_bytes())==pin and blob((root/path).read_bytes())==REF_BLOBS[path]
    ref=json.loads((root/list(REFS)[-1]).read_bytes());programs,seeds=cases()
    assert [(x['threshold'],x['left'],x['right']) for x in ref['actual_i386_target_objects']]==[(t,[list(x) for x in l],[list(x) for x in r]) for t,l,r in programs]
    assert ref['actual_i386_target_values_per_run']==len(seeds)+3
    source=(R/'src'/(N+'.hepta')).read_bytes()
    objs=[compile_hia(co,source,b,k,{}) for k in ('cold-a','cold-b')];assert objs[0].read_bytes()==objs[1].read_bytes()
    libs=[linked([o],b,k) for o,k in zip(objs,('a','b'))];fs=[function(l) for l in libs];want=[]
    left_rows=right_rows=0
    for pi,p in enumerate(programs):
        raw=encode(*p);off=8+pi%8;buf=C.create_string_buffer(b'\x81'*off+raw+b'\xa5'*16);before=bytes(buf);ptr=C.addressof(buf)+off
        for x in inputs(p[0],seeds):
            v=model(p,x);want.append(v);assert all(f(ptr,len(raw),x)==v for f in fs)
            if x<p[0]:left_rows+=1
            else:right_rows+=1
        assert bytes(buf)==before
    transcript=struct.pack('<'+'I'*len(want),*want)
    (b/'model.h').write_bytes((root/list(REFS)[1]).read_bytes());(b/'program.h').write_text('static unsigned threshold,left_count,right_count;struct rec {unsigned char tag;unsigned int value;};static struct rec records[16];\n')
    c=b/'reference.c';c.write_text(ref_c(programs,seeds));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'reference-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,c,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'elf_sha256':sha(elf.read_bytes()),'transcript_sha256':sha(out),'rows':len(want)}
    malformed=unselected_refusals=0
    for f in fs:
        for extent in (0,1,5,87,2**64-1):
            assert f(None,extent,0xffffffff)==BAD;malformed+=1
        raw=encode(*programs[1]);threshold=programs[1][0]
        for extent in (6,7,80,85):
            inp=C.create_string_buffer(raw);assert f(inp,extent,threshold)==BAD;malformed+=1
        for i in range(16):
            for tag in (5,255):
                d=bytearray(raw);d[6+i*5]=tag;inp=C.create_string_buffer(bytes(d),86);before=bytes(inp)
                for x in (0,threshold):
                    assert f(inp,86,x)==BAD and bytes(inp)==before;malformed+=1
                    if (i>=8 and x<threshold) or (i<8 and x>=threshold):unselected_refusals+=1
        for idx in (0,1):
            for count in (9,255):
                d=bytearray(raw);d[idx]=count;inp=C.create_string_buffer(bytes(d),86)
                assert f(inp,86,0)==BAD;malformed+=1
    mutations=[]
    for name,src,p,x in [('unsigned-branch-inverted',source.replace(b'compare.lt(dx,threshold)',b'compare.ge(dx,threshold)'),programs[2],0),('wrong-selected-offset',source.replace(b'select(is_left,ds,dm)',b'select(is_left,dm,ds)'),programs[2],42),('add-to-sub',source.replace(b'add:u32 = int.add.wrap(x,v)',b'add:u32 = int.sub.wrap(x,v)'),programs[2],0),('skip-unselected-tag-validation',source.replace(b'four:u8 = const() {"value":4}',b'four:u8 = const() {"value":255}',1),None,0)]:
        assert src!=source;mf=function(linked([compile_hia(co,src,b,name,{})],b,name))
        if p is None:
            z=bytearray(encode(*programs[1]));z[81]=5;inp=C.create_string_buffer(bytes(z));assert mf(inp,len(z),0)!=BAD
        else:
            raw=encode(*p);inp=C.create_string_buffer(raw);assert mf(inp,len(raw),x)!=model(p,x)
        mutations.append(name)
    guards=[];stacks=[];nfn=len(re.findall(rb'^fn ',source,re.M))
    for i,lib0 in enumerate(libs):
        lib=Path(lib0._name);assert b'There are no relocations' in run(['readelf','-Wr',lib])
        st=analyze(lib,nfn,{F});stacks.append(st)
        gx=b/f'guard-{i}';run(['gcc','-std=gnu11','-O2','-pthread',R/'tests/fixtures'/N/'guard.c','-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name,'-o',gx])
        assert re.search(rb'\bU '+F.encode()+rb'$',run(['nm','-D',gx]),re.M)
        p=subprocess.run([gx],capture_output=True,timeout=30);assert p.returncode==0,(p.returncode,p.stdout,p.stderr)
        g=json.loads(p.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':22,'guard_faults':5};guards.append(g)
    assert stacks[0]==stacks[1] and stacks[0]['engineering_pass']==1
    out=dict(status='PASS',scope='supplied anonymous u32 conditional value interpreter only; no target code generation, kernel, system state or production',compiler_sha256=PIN,qemu_i386_sha256=QEMU,root_reference_commit=REF_COMMIT,root_reference_files=REFS,root_reference_blobs=REF_BLOBS,source_sha256=sha(source),object_sha256=sha(objs[0].read_bytes()),programs=len(programs),values_per_program=len(seeds)+3,left_rows=left_rows,right_rows=right_rows,unselected_tag_refusals=unselected_refusals,program_value_rows=len(want),native_comparisons=2*len(want),C_comparisons=6*len(want),C_profiles=profiles,transcript_sha256=sha(transcript),actual_host_guard_profiles=guards,static=stacks,malformed_refusals=malformed,compiled_mutants=mutations,root_target_runs_previously_reported=len(ref['actual_i386_target_runs']),new_target_code_generation=0,new_linux_original_rows=0,typed_relocations=0,live_kernel_calls=0,production=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({k:out[k] for k in ('status','program_value_rows','native_comparisons','C_comparisons','malformed_refusals','actual_host_guard_profiles')}))
if __name__=='__main__':main()
