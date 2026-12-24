#!/usr/bin/env python3
"""Original BITS_PER_ITER=16 internal pure wide product numerical projection."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
div,header,root,src,cc,qemu=map(P,sys.argv[1:7]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(div.read_bytes())=="0b10ded09a9bc1a571e4c699c788c06d3f88000d"
assert blob(header.read_bytes())=="99189410d4bb73dd8ecaf63f998b87ca47d31506"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
ht=header.read_text();dt=div.read_text()
helpers="\n".join(re.search(r"static inline u64 "+name+r"\([^\n]*\)\n\{.*?\n\}",ht,re.S).group(0) for name in ("mul_u32_u32","add_u64_u32"))
body=re.search(r"static inline u32 mul_u64_long_add_u64\([^\n]*\)\n\{.*?\n\}",dt,re.S).group(0)
macro=next(x for x in dt.splitlines() if x.startswith("#define mul_add("))
base="#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n"+helpers+"\n"+macro+"\n"+body+'''
u64 ref_low(u64 a,u32 b,u64 c){u64 lo;mul_u64_long_add_u64(&lo,a,b,c);return lo;}
u32 ref_high(u64 a,u32 b,u64 c){u64 lo;return mul_u64_long_add_u64(&lo,a,b,c);}
'''
M=2**64-1;U=2**32-1
edge=[0,1,2,3,65535,65536,65537,U,U+1,2**63-1,2**63,2**64-2,M]
bedge=[0,1,2,3,65535,65536,65537,131071,131072,U-1,U]
rng=random.Random(1616)
rows=list(itertools.product(edge,bedge,edge))+[(rng.getrandbits(64),rng.getrandbits(32),rng.getrandbits(64)) for _ in range(22000)]
exp=[(a,b,c,(a*b+c)&M,(a*b+c)>>64) for a,b,c in rows]
assert all(h<=U for a,b,c,l,h in exp)
digest=hashlib.sha256(b"".join(struct.pack("<QIQQL",*v) for v in exp)).hexdigest()
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0"],["-O2"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    so=d/f"c{i}.so";subprocess.check_call(["gcc","-std=gnu11","-shared","-fPIC",*flags,str(c),"-o",str(so)]);refs.append(C.CDLL(str(so)))
 paths=[root/"src/linux_wide_product_scalar_v1.hepta",src]
 def compile(b,l):
    o=d/(l+".o");o.write_bytes(subprocess.check_output([str(cc)],input=b,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),"n"+str(i)) for i,p in enumerate(paths)]
 assert sha(objs[0].read_bytes())=="ad4cf63b8d9a345449651b9f1c1d15796bd653480d2cf8c9bd27d23105c30f33"
 rel=subprocess.check_output(["readelf","-Wr",str(objs[1])],text=True)
 counts={n:sum("R_X86_64_PLT32" in l and re.search(r"\b"+n+r"\b",l)!=None for l in rel.splitlines()) for n in ["native_linux_wide_product_low_v1","native_linux_wide_product_high_v1"]};assert list(counts.values())==[1,1]
 def link(name,oo,ok=True):
    so=d/(name+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing",[objs[1]],False);libs=[link("forward",objs),link("reverse",objs[::-1])]
 def f(l,n,ret):
    z=getattr(l,n);z.argtypes=[C.c_uint64,C.c_uint32,C.c_uint64];z.restype=ret;return z
 rg=[[f(l,"ref_low",C.c_uint64),f(l,"ref_high",C.c_uint32)] for l in refs]
 names=["native_linux_mul_u64_long_add_u64_lo16_value_v1","native_linux_mul_u64_long_add_u64_hi16_value_v1"]
 hg=[[f(l,names[0],C.c_uint64),f(l,names[1],C.c_uint32)] for l in libs]
 for a,b,c,low,high in exp:
    assert all([v(a,b,c) for v in g]==[low,high] for g in rg+hg)
 tr=exp[::3]
 target=base+'''\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
struct row {u64 a;u32 b;u64 c,low;u32 high;};
static const struct row rows[]={
'''+''.join("{"+",".join(str(v)+("U" if i in (1,4) else "ULL") for i,v in enumerate(r))+"},\n" for r in tr)+'''};
static int all(void){for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row*p=&rows[i];u64 low;u32 high=mul_u64_long_add_u64(&low,p->a,p->b,p->c);if(low!=p->low||high!=p->high)return 1;}return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 profiles=[]
 for name,flags in [("O0",["-O0"]),("O2",["-O2"]),("bad",["-O2"])]:
    p=d/(name+".c");p.write_text(target if name!="bad" else target.replace("low!=p->low","low!=p->low+1ULL",1));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(p),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-1200:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    r=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert r.returncode==(1 if name=="bad" else 0)
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":r.returncode})
 # Same-ABI wrong product provider and caller swap semantics separately.
 ptxt=paths[0].read_text();m=re.search(r"(fn native_linux_wide_product_low_v1\([^\n]+\n).*?\nend",ptxt,re.S);assert m
 body=m.group(1)+'block start(a:u64,b:u64,c:u64)\n  r:u64 = const() {"value":0}\n  ret(r)\nend'
 mp=compile((ptxt[:m.start()]+body+ptxt[m.end():]).encode(),"mut");l=link("bad_provider",[mp,objs[1]]);assert f(l,names[0],C.c_uint64)(6,7,8)==0 and (6*7+8)!=0
 print(json.dumps({"original_blob":{"div64.c":blob(div.read_bytes()),"math64.h":blob(header.read_bytes())},"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"actual_plt32":counts,"rows":len(rows),"true_i386_same_corpus_rows":len(tr),"i386_profiles":profiles,"qemu_sha256":sha(qemu.read_bytes()),"missing_provider_rejection":True,"same_abi_compiled_wrong_provider_detected":True,"transcript_sha256":digest,"scope":"original 16-digit helper fixed u32 multiplier, exact standalone numeric value with local result pointer C shim, actual i386 C, HIA typed low/high values only; no original kernel pointer ABI, caller dispatch, target HIA backend or production substitution"},indent=2,sort_keys=True))
