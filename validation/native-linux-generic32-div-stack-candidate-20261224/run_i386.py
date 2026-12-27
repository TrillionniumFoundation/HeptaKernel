#!/usr/bin/env python3
"""True ordinary i386 C value replay of the exact original generic branch."""
import ctypes as C,hashlib,itertools,json,pathlib,random,subprocess,sys,tempfile
P=pathlib.Path
original,math_h,root,src,cc,qemu,libgcc=map(P,sys.argv[1:8])
def sha(b):return hashlib.sha256(b).hexdigest()
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
base=subprocess.check_output([sys.executable,str(P(__file__).resolve().parent.parent/"native-linux-generic32-division-20261224"/"run.py"),str(original),str(math_h),str(root),str(src),str(cc),"--emit-c"],text=True)
M=2**64-1
def signed(x,w):return x-(1<<w) if x>>(w-1) else x
def trunc(x,y):return (abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1)
rng=random.Random(0x32464);rows=[];strict=0;wrap=0;digest=hashlib.sha256()
for w in (32,64):
    dm=(1<<w)-1
    nedge=[0,1,2,3,2**32-1,2**32,2**32+1,2**63-1,2**63,2**63+1,M-1,M]
    dedge=[0,1,2,3,(1<<(w-1))-1,1<<(w-1),(1<<(w-1))+1,dm-1,dm,2**32-1,2**32,2**32+1]
    pairs=list(itertools.product(nedge,dedge))+[(rng.getrandbits(64),rng.getrandbits(w)) for _ in range(3072)]
    for x,y in pairs:
        d=y&dm
        if not d:continue
        n_s=signed(x,64);d_s=signed(d,w);q=trunc(n_s,d_s);r=n_s-q*d_s
        ok=n_s!=-2**63 and d_s!=-(1<<(w-1))
        v=(w,x,d,x//d,x%d,q&M,r&M,int(ok));rows.append(v);digest.update((str(v)+"\n").encode());strict+=ok;wrap+=not ok
table='''\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true ILP32 i386 C");
struct sample {u32 w;u64 n,d,uq,ur,sq,sr;u32 strict;};
static const struct sample inputs[]={
'''+''.join('{'+','.join(str(x)+('ULL' if i not in (0,7) else 'U') for i,x in enumerate(v))+'},\n' for v in rows)+'};\n'
# Standard local test-process exit. No real device/privileged operation.
runner='''
static int test_all(void) {
 for(u32 i=0;i<sizeof(inputs)/sizeof(inputs[0]);++i) {
    const struct sample *p=&inputs[i];
    if(p->w==32) {
       if(q32(p->n,(u32)p->d)!=p->uq) return 1;
       if(r32(p->n,(u32)p->d)!=p->ur) return 2;
       if(!STRICT || p->strict) {
          if((u64)qs32((s64)p->n,(s32)p->d)!=p->sq)return 3;
          if((u64)rs32((s64)p->n,(s32)p->d)!=p->sr)return 4;
       }
    } else {
       if(q64(p->n,p->d)!=p->uq || qr64(p->n,p->d)!=p->uq)return 5;
       if(r64(p->n,p->d)!=p->ur)return 6;
       if(!STRICT || p->strict) {
          if((u64)qs64((s64)p->n,(s64)p->d)!=p->sq || (u64)qrs64((s64)p->n,(s64)p->d)!=p->sq)return 7;
          if((u64)rs64((s64)p->n,(s64)p->d)!=p->sr)return 8;
       }
    }
 }
 return 0;
}
__attribute__((noreturn)) void _start(void) {
 int result=test_all();
 __asm__ volatile("int $0x80"::"a"(1),"b"(result):"memory");
 __builtin_unreachable();
}
'''
with tempfile.TemporaryDirectory() as td:
 d=P(td);profiles=[]
 for name,flags,strict_flag in [("O0_wrap",["-O0","-fwrapv"],0),("O2_wrap",["-O2","-fwrapv"],0),("O2_defined",["-O2"],1)]:
    c=d/(name+".c");c.write_text("#define STRICT "+str(strict_flag)+"\n"+base+table+runner);exe=d/name
    r=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(c),str(libgcc.resolve()),"-o",str(exe)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-2000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    assert "INTERP" not in subprocess.check_output(["readelf","-Wl",str(exe)],text=True)
    result=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert result.returncode==0,result
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"actual_qemu_exit":result.returncode,"unsigned_rows":len(rows),"signed_rows":strict if strict_flag else len(rows)})
 # Negative original ordinary target run: wrong expected record must fail target.
 wrong_table=table.replace(str(rows[0][3])+"ULL",str(rows[0][3]+1)+"ULL",1) if False else table.replace("0U,","0U,",1)
 # Modify the actual comparison, not the original algorithm; proves non-vacuous target execution.
 bad=d/"bad.c";bad.write_text("#define STRICT 0\n"+base+table+runner.replace("q32(p->n,(u32)p->d)!=p->uq","q32(p->n,(u32)p->d)!=p->uq+1ULL",1));exe=d/"bad"
 subprocess.check_call(["gcc","-m32","-O2","-fwrapv","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",str(bad),str(libgcc.resolve()),"-o",str(exe)])
 result=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert result.returncode==1,result
 # Call the actual x86-64 HIA scalar providers on the same exact expected table.
 obs=[]
 for i,p in enumerate([root/"src/linux_div_u64_scalar_v1.hepta",root/"src/linux_math64_div_scalar_v1.hepta",src]):
    obj=d/f"native{i}.o"
    obj.write_bytes(subprocess.check_output([str(cc.resolve())],input=p.read_bytes(),env={"PATH":""}));obs.append(obj)
 assert [sha(o.read_bytes()) for o in obs]==["a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b","2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f","426fee6f8faf0227177c11b1ab72eb121aeb790499c9638d7702225a2ceb2e18"]
 so=d/"hia.so";subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,obs)]);lib=C.CDLL(str(so))
 def fn(n,args,ret):
    f=getattr(lib,n);f.argtypes=args;f.restype=ret;return f
 for w,n,den,uq,ur,sq,sr,strict_ok in rows:
    t=C.c_uint32 if w==32 else C.c_uint64;st=C.c_int32 if w==32 else C.c_int64
    un="native_linux_div_u64" if w==32 else "native_linux_div64_u64"
    sn="native_linux_generic32_div_s64" if w==32 else "native_linux_generic32_div64_s64"
    assert fn(un+"_scalar_v1",[C.c_uint64,t],C.c_uint64)(n,den)==uq
    assert fn(un+"_remainder_scalar_v1",[C.c_uint64,t],t)(n,den)==ur
    assert fn(sn+"_v1",[C.c_int64,st],C.c_int64)(signed(n,64),signed(den,w))&M==sq
    assert fn(sn+"_rem_v1",[C.c_int64,st],st)(signed(n,64),signed(den,w))&M==sr
    assert fn(sn+"_strict_ok_v1",[C.c_int64,st],C.c_bool)(signed(n,64),signed(den,w))==bool(strict_ok)
 print(json.dumps({"target":"i386-linux genuine ELF32 Intel 80386 ordinary freestanding C","qemu_sha256":sha(qemu.read_bytes()),"i386_libgcc_sha256":sha(libgcc.read_bytes()),"rows":len(rows),"strict_signed_rows":strict,"wrap_only_signed_rows":wrap,"independent_numeric_expected_table_sha256":digest.hexdigest(),"profiles":profiles,"negative_target_exit":result.returncode,"same_corpus_actual_hia_rows":len(rows),"actual_hia_link_sha256":sha(so.read_bytes()),"scope":"exact original generic BITS_PER_LONG=32 fixed-width C branch with local numeric shim. Real i386 C ABI and actual QEMU execution; HIA candidate remains x86-64 value projection, no i386 native HIA/backend or real kernel integration claim."},indent=2,sort_keys=True))
