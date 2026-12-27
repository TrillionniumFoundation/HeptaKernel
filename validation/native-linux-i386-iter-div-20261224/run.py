#!/usr/bin/env python3
"""True i386 original bounded repeated-subtraction numeric iterator."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
div,header,root,cc,qemu=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(div.read_bytes())=="0b10ded09a9bc1a571e4c699c788c06d3f88000d"
assert blob(header.read_bytes())=="22ae212f8b28fe0323d3e5b707c09d516a282b83"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
U32=2**32-1;U64=2**64-1
wrapper=re.search(r"u32 iter_div_u64_rem\([^\n]*\)\n\{.*?\n\}",div.read_text(),re.S).group(0)
orig=re.search(r"static __always_inline u32\n__iter_div_u64_rem\([^\n]*\)\n\{.*?\n\}",header.read_text(),re.S).group(0)
base="#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n#define __always_inline inline __attribute__((always_inline))\n"+orig+"\n"+wrapper
ds={1,2,3,5,7,U32,U32-1}
for k in range(32):ds.update(x for x in ((1<<k)-1,1<<k,(1<<k)+1) if 1<=x<=U32)
rows=[(q*d+r,d) for q,d in itertools.product((0,1,2,3,7,15,16,31,32,255,256,1023,1024,4096),sorted(ds)) for r in sorted({0,d//2,d-1})]
rng=random.Random(0x17E2)
for _ in range(2000):
 d=rng.randrange(1,U32+1);q=rng.randrange(0,2048);rows.append((q*d+rng.randrange(d),d))
exp=[(n,d,n//d,n%d) for n,d in rows];assert all(q<=4096 for n,d,q,r in exp)
table="struct row {u64 n;u32 d,q;u64 r;};\nstatic const struct row rows[]={\n"+"".join("{"+",".join([str(n)+"ULL",str(d)+"U",str(q)+"U",str(r)+"ULL"])+"},\n" for n,d,q,r in exp)+"};\n"
source=base+'''\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
'''+table+'''
static int all(void){for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row*p=&rows[i];u64 r;u32 q=iter_div_u64_rem(p->n,p->d,&r);if(q!=p->q||r!=p->r)return 1;}return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
with tempfile.TemporaryDirectory() as td:
 d=P(td);profiles=[]
 for name,flags in [("O0",["-O0"]),("O2",["-O2"]),("bad",["-O2"])]:
    p=d/(name+".c");p.write_text(source if name!="bad" else source.replace("q!=p->q","q!=p->q+1U",1));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(p),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-1200:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    r=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert r.returncode==(1 if name=="bad" else 0)
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":r.returncode})
 paths=[root/"src/linux_div_u64_scalar_v1.hepta",root/"src/linux_iter_div_u64_values_v1.hepta"]
 objs=[]
 for i,p in enumerate(paths):
    o=d/f"hia{i}.o";o.write_bytes(subprocess.check_output([str(cc)],input=p.read_bytes(),env={"PATH":""}));objs.append(o)
 so=d/"hia.so";subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,objs)])
 f=C.CDLL(str(so)).native_linux_iter_div_u64_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
 def check(k,n,d,q,r):
    p=struct.pack("<3Q",k,n,d);inp=C.create_string_buffer(p);out=C.create_string_buffer(b"x"*24)
    status=f(inp,len(p),C.addressof(out)+4,16);assert status==0 and out.raw==b"xxxx"+struct.pack("<2Q",q,r)+b"xxxx\0" and inp.raw==p+b"\0"
 for n,dv,q,r in exp:check(0,n,dv,q,r);check(1,n,dv,q,r)
 full=[(U64,1),(U64,2),(2**32,1),(2**32+1,1),(U64,U32),(U64,U32-1)]
 full += [(rng.getrandbits(64),rng.randrange(1,U32+1)) for _ in range(4000)]
 for n,dv in full:check(1,n,dv,n//dv&U32,n%dv)
 inp=C.create_string_buffer(struct.pack("<3Q",1,7,0));out=C.create_string_buffer(b"x"*24)
 assert f(inp,24,C.addressof(out)+4,16)==2**64-22 and out.raw==b"x"*24+b"\0"
 print(json.dumps({"target":"true i386 ELF32 original exact bounded __iter_div_u64_rem and wrapper","original_blob":{"div64.c":blob(div.read_bytes()),"vdso_math64.h":blob(header.read_bytes())},"source_hia_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"qemu_sha256":sha(qemu.read_bytes()),"actual_i386_profiles":profiles,"same_corpus_hia_bounded_rows":len(exp),"original_max_quotient_iteration":max(q for n,dv,q,r in exp),"optimized_only_full_width_rows":len(full),"optimized_only_wrap_rows":sum(n//dv>U32 for n,dv in full),"expected_table_sha256":sha(b"".join(struct.pack("<QIII",n,dv,q,r) for n,dv,q,r in exp)),"scope":"original exact loop C on true i386 only bounded quotient ≤4096, no billions of original steps or zero divisor nontermination; optimized large arithmetic only, no-write zero rejection; x86-64 HIA numeric projection, no target HIA backend or kernel replacement"},indent=2,sort_keys=True))
