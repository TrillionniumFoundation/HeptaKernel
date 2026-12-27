#!/usr/bin/env python3
"""Original pure binary_gcd numeric branch without static-key dispatcher."""
import ctypes as C,hashlib,itertools,json,math,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
original,root,src,fls,cc,qemu=map(P,sys.argv[1:7]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(original.read_bytes())=="62efca6787aef244b769b82a28b36aa304db2104"
assert blob(fls.read_bytes())=="f64c03a973f19778d7dfe33166de4872fdf054fc"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
text=original.read_text();body=re.search(r"static unsigned long binary_gcd\([^\n]+\)\n\{.*?\n\}",text,re.S).group(0)
base='''#include <stdint.h>
#define __ffs(x) __builtin_ctzl(x)
#define swap(a,b) do{unsigned long t=(a);(a)=(b);(b)=t;}while(0)
'''+body+'''
unsigned long ordinary_gcd(unsigned long a,unsigned long b){return !a||!b ? a|b : binary_gcd(a,b);}
'''
M=2**64-1;U=2**32-1
edge=[0,1,2,3,4,7,15,255,256,U,U+1,2**63-1,2**63,2**63+1,M-1,M]
rng=random.Random(0xb1a9cd)
rows=list(itertools.product(edge,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(32000)]
rows += [(1<<i,1<<j) for i in range(64) for j in range(64)]
paths=[root/"src/linux_gcd_v1.hepta",fls,src]
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0"],["-O2"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    so=d/f"c{i}.so";subprocess.check_call(["gcc","-std=gnu11","-shared","-fPIC",*flags,str(c),"-o",str(so)]);f=C.CDLL(str(so)).ordinary_gcd;f.argtypes=[C.c_ulong]*2;f.restype=C.c_ulong;refs.append(f)
 def compile(b,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=b,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),"hia"+str(i)) for i,p in enumerate(paths)]
 assert sha(objs[0].read_bytes())=="037e53739648472347de6ec5b9fc0fec9de863c8794d45c3bc9cc6ae49db0565"
 assert sha(objs[1].read_bytes())=="940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a"
 rel=subprocess.check_output(["readelf","-Wr",str(objs[2])],text=True);assert sum("R_X86_64_PLT32" in l and "native_linux_ffs64_nonzero_v1" in l for l in rel.splitlines())==3
 def link(label,oo,ok=True):
    so=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing",[objs[0],objs[2]],False);libs=[link("forward",objs),link("reverse",objs[::-1])]
 def f(l,n):
    z=getattr(l,n);z.argtypes=[C.c_uint64]*2;z.restype=C.c_uint64;return z
 names=["native_linux_binary_gcd32_value_v1","native_linux_binary_gcd64_value_v1","native_linux_gcd32_v1","native_linux_gcd64_v1"]
 groups=[[f(l,n) for n in names] for l in libs]
 digest=hashlib.sha256();zero=0
 for a,b in rows:
    e32=math.gcd(a&U,b&U);e64=math.gcd(a,b)
    for g in groups:assert [v(a,b) for v in g]==[e32,e64,e32,e64]
    assert all(v(a,b)==e64 for v in refs);zero+=not a or not b;digest.update(struct.pack("<4Q",a,b,e32,e64))
 # Actual i386 original isolated arithmetic binary path, no static_branch_*.
 tr=[(a&U,b&U,math.gcd(a&U,b&U)) for a,b in rows[::5]]+[(a,b,math.gcd(a,b)) for a,b in itertools.product([0,1,2,7,U,U-1,2**31],repeat=2)]
 target=base+'''\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
struct row {unsigned long a,b,g;};
static const struct row rows[]={
'''+''.join('{'+','.join(str(v)+'UL' for v in r)+'},\n' for r in tr)+'''};
static int all(void){for(unsigned long i=0;i<sizeof(rows)/sizeof(rows[0]);++i)if(ordinary_gcd(rows[i].a,rows[i].b)!=rows[i].g)return 1;return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 profiles=[]
 for name,flags in [("O0",["-O0"]),("O2",["-O2"]),("bad",["-O2"])]:
    p=d/(name+".c");p.write_text(target if name!="bad" else target.replace("!=rows[i].g","!=rows[i].g+1UL",1));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(p),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-1000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    r=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert r.returncode==(1 if name=="bad" else 0)
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":r.returncode})
 for a,b,e in tr:assert all(g[0](a,b)==g[2](a,b)==e for g in groups)
 controls=[]
 # Bounded numeric semantic controls, no intentionally nonterminating mutation.
 s=src.read_text();m=compile(s.replace("scaled:u64 = int.shl.checked(fa,r_shift)","scaled:u64 = int.add.wrap(fa,r_shift)",1).encode(),"badscale");l=link("badscale",[objs[0],objs[1],m]);actual=f(l,names[1])(12,12);assert actual!=12;controls.append({"caller_wrong_scale":actual,"expected":12})
 t=fls.read_text();m=re.search(r"(fn native_linux_ffs64_nonzero_v1\([^\n]+\n).*?\nend",t,re.S);assert m
 mut=m.group(1)+'block start(value:u64)\n  r:u64 = const() {"value":1}\n  ret(r)\nend'
 po=compile((t[:m.start()]+mut+t[m.end():]).encode(),"badffs")
 l=link("badffs",[objs[0],po,objs[2]]);actual=f(l,names[1])(3,9);assert actual!=3;assert f(l,names[1])(0,9)==9;controls.append({"same_abi_wrong_ffs":actual,"expected":3,"zero_guard_bypass":True})
 print(json.dumps({"original_blob":blob(original.read_bytes()),"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"actual_plt32":{"native_linux_ffs64_nonzero_v1":3},"rows":len(rows),"zero_wrapper_rows":zero,"i386_same_table_rows":len(tr),"i386_profiles":profiles,"qemu_sha256":sha(qemu.read_bytes()),"compiled_mutants":controls,"missing_provider_rejection":True,"transcript_sha256":digest.hexdigest(),"scope":"original static binary_gcd pure arithmetic body only, nonzero internal domain, ordinary zero wrapper. Host original O0/O2/strict UBSan, true i386 original isolated C body, existing fallback and new FFS-based HIA actual value parity. No static key, JIT, kernel dispatch, permission or native i386 HIA claim."},indent=2,sort_keys=True))
