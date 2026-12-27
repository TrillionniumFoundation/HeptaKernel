#!/usr/bin/env python3
"""Actual original overflows_type and castable_to_type numeric constant/variable modes."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,ch,cth,root,src,cc,qemu=map(P,sys.argv[1:8]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="a8cb6319b4fb7cffea42067464e4de817f8c3761"
assert blob(ch.read_bytes())=="cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
assert blob(cth.read_bytes())=="c5921f13900791fe4e4a5967dad70d252e6b1492"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool"];M=2**64-1
def lim(k):
 if k==8:return 0,1
 w=8<<(k&3)
 return (-(1<<(w-1)),(1<<(w-1))-1) if k>=4 else (0,(1<<w)-1)
def macro(text,n):
 out=[]
 for l in text[re.search(r"^#define "+re.escape(n)+r"\(",text,re.M).start():].splitlines():
    out.append(l)
    if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
macros="".join(macro(ch.read_text(),n) for n in ["is_signed_type","is_unsigned_type","__is_constexpr"])+macro(cth.read_text(),"__same_type")+"".join(macro(h.read_text(),n) for n in ["__type_half_max","__type_max","type_max","__type_min","type_min","__overflows_type_constexpr","__overflows_type","check_add_overflow","overflows_type","castable_to_type"])
base="#include <stdint.h>\n#include <stdbool.h>\n#define __force\nstatic inline bool __must_check_overflow(bool b){return b;}\n"+macros
literals=[];names=[];vsrc=[]
for a,b in itertools.product(range(9),repeat=2):
 ta,tb=T[a],T[b];ca=f"cast_{a}_{b}";names.append(ca)
 base+=f"bool {ca}(uint64_t x){{volatile {ta} input_value=({ta})x;_Static_assert(!__is_constexpr(input_value),\"variable\");return castable_to_type(input_value,{tb});}}\n"
 if b!=8:
    base+=f"bool ov_{a}_{b}(uint64_t x){{volatile {ta} input_value=({ta})x;return overflows_type(input_value,{tb});}}\n"
 lo,hi=lim(a);dl,dh=lim(b)
 vals={lo,hi}
 for n in (0,1,-1,dl,dh):
    vals.update(x for x in (n-1,n,n+1) if lo<=x<=hi)
 for v in sorted(vals):
    bit=v&M;over=int(v<dl or v>dh);literals.append((a,b,bit,over))
base+="bool collision_probe(uint8_t x){volatile uint8_t v=x;return overflows_type(v,int8_t);}\n"
base+="void literal_proofs(void){\n"
for a,b,bit,over in literals:
 ta,tb=T[a],T[b];literal=f"(({ta})UINT64_C({bit}))"
 base+=f'_Static_assert(__is_constexpr({literal}),"literal");\n_Static_assert(castable_to_type({literal},{tb})=={1-over},"literal castable");\n'
 if b!=8:base+=f'_Static_assert(overflows_type({literal},{tb})=={over},"literal overflow");\n'
base+="}\n"
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0","-fwrapv"],["-O2","-fwrapv"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    so=d/f"c{i}.so";r=subprocess.run(["gcc","-std=gnu11","-shared","-fPIC",*flags,str(c),"-o",str(so)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-2000:];refs.append(C.CDLL(str(so)))
 provider=root/"validation/native-linux-type-fit-stack-candidate-20261224/candidate.hepta"
 assert blob(provider.read_bytes())=="256c8ee983fe77bacd8a899aceb2fd87d7d84eb9"
 def compile(b,l):
    o=d/(l+".o");o.write_bytes(subprocess.check_output([str(cc)],input=b,env={"PATH":""}));return o
 po=compile(provider.read_bytes(),"fit");co=compile(src.read_bytes(),"cast")
 assert sha(po.read_bytes())=="dcfcb7bdc53866fc54282bf5811d99d91705196630eadd2961b670c251c07761"
 def link(l,oo,ok=True):
    so=d/(l+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing",[co],False);libs=[link("forward",[co,po]),link("reverse",[po,co])]
 def f(l,n,k,ret=C.c_uint64):
    z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=ret;return z
 ns=["native_linux_overflows_type_projection_v1","native_linux_castable_type_projection_v1"]
 fs=[[f(l,n,4) for n in ns] for l in libs]
 assert all(f(l,"collision_probe",1,C.c_bool)(255)==False for l in refs)
 rows=0;digest=hashlib.sha256();rng=random.Random(901);target_rows=[]
 for a,b in itertools.product(range(9),repeat=2):
    lo,hi=lim(a);dl,dh=lim(b)
    vals=[lo,hi,max(lo,min(hi,0)),max(lo,min(hi,1))]+[rng.randint(lo,hi) for _ in range(1200)]
    cf=[f(l,f"cast_{a}_{b}",1,C.c_bool) for l in refs]
    ov=[f(l,f"ov_{a}_{b}",1,C.c_bool) for l in refs] if b!=8 else []
    for i,v in enumerate(vals):
      bits=v&M;overflow=int(v<dl or v>dh);identity=int(a==b)
      assert all(fn(bits)==identity for fn in cf)
      if ov:assert all(fn(bits)==overflow for fn in ov),(a,b,v,overflow,[fn(bits) for fn in ov])
      for OF,CAST in fs:
        assert CAST(0,a,b,bits)==identity
        assert CAST(1,a,b,bits)==1-overflow
        assert OF(0,a,b,bits)==OF(1,a,b,bits)==(3 if b==8 else overflow)
      rows+=1;digest.update(f"{a},{b},{v},{overflow},{identity}\n".encode())
      if i%100==0:target_rows.append((a*9+b,bits,identity,overflow))
 for a,b,bits,overflow in literals:
    for OF,CAST in fs:
      assert CAST(1,a,b,bits)==1-overflow and OF(1,a,b,bits)==(3 if b==8 else overflow)
 # Actual outer overflows_type boolean destination parser rejects both modes, unlike castable.
 neg=[]
 for literal in (False,True):
    p=d/"bad.c";p.write_text(base+("int bad(void){return overflows_type(1,_Bool);}" if literal else "int bad(int x){return overflows_type(x,_Bool);}"))
    r=subprocess.run(["gcc","-std=gnu11","-O2","-c",str(p),"-o",str(d/"bad.o")],capture_output=True,text=True);assert r.returncode!=0 and "boolean" in r.stderr.lower(),r.stderr[-1000:]
    neg.append({"literal":literal,"compile_rejected":True})
 for OF,CAST in fs:
    assert CAST(2,0,0,0)==2 and OF(0,9,0,0)==2
    assert CAST(1,0,0,256)==2 and OF(1,0,0,256)==2
    assert CAST(0,0,0,2**64-1)==1 # type identity does not inspect value
 # Mutating the same-ABI range provider should change only literal semantics, not variable identity.
 t=provider.read_text();m=compile(t.replace("compare.gt(pv,phi)","compare.ge(pv,phi)",1).encode(),"badfit");l=link("badprovider",[co,m])
 assert f(l,ns[1],4)(1,0,0,255)==0 and f(l,ns[1],4)(0,0,0,255)==1
 # Actual i386 original C variable calls and literal static proof checks, no runtime pointer access.
 target=base+"\n_Static_assert(sizeof(long)==4 && sizeof(void*)==4,\"true i386\");\n"
 target+="typedef _Bool(*fn)(uint64_t);\nstatic fn casts[]={"+",".join(names)+"};\n"
 target+="_Bool unsupported_bool(uint64_t x){return 0;}\nstatic fn ovs[]={"+",".join(f"ov_{a}_{b}" if b!=8 else "unsupported_bool" for a,b in itertools.product(range(9),repeat=2))+"};\n"
 target+="struct row {uint32_t idx;uint64_t x;uint32_t c,o;};static const struct row rows[]={\n"+''.join('{'+','.join(str(v)+('ULL' if i==1 else 'U') for i,v in enumerate(r))+'},\n' for r in target_rows)+'};\n'
 target+='''
static int all(void){for(uint32_t i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row*p=&rows[i];if(casts[p->idx](p->x)!=p->c)return 1;if(p->idx%9!=8&&ovs[p->idx](p->x)!=p->o)return 2;}return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 profiles=[]
 for name,flags in [("O2",["-O2","-fwrapv"]),("bad",["-O2","-fwrapv"])]:
    p=d/(name+".c");p.write_text(target if name!="bad" else target.replace("!=p->c","!=p->c+1U",1));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(p),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-2000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    rr=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert rr.returncode==(1 if name=="bad" else 0)
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":rr.returncode,"rows":len(target_rows)})
 print(json.dumps({"original_blobs":{"overflow.h":blob(h.read_bytes()),"compiler.h":blob(ch.read_bytes()),"compiler_types.h":blob(cth.read_bytes())},"source_blob":{"provider":blob(provider.read_bytes()),"caller":blob(src.read_bytes())},"object_sha256":{"provider":sha(po.read_bytes()),"caller":sha(co.read_bytes())},"actual_plt32":{"native_linux_type_overflows_value_v1":2},"rows":rows,"constant_literal_profiles":len(literals),"outer_bool_compile_rejections":neg,"original_identifier_capture_observation":{"source_name":"v","input":255,"destination":"int8_t","actual_original":False,"ordinary_value_projection":True,"scope":"lexical capture due original __overflows_type local v; explicit value candidate does not represent source identifier behavior"},"compiled_same_abi_wrong_range_provider_detected":True,"variable_identity_bypass_preserved":True,"missing_provider_rejection":True,"transcript_sha256":digest.hexdigest(),"actual_i386_profiles":profiles,"same_corpus_hia_i386_rows":len(target_rows),"qemu_sha256":sha(qemu.read_bytes()),"scope":"explicit constant/variable numerical projection across 9 integer/bool types. Original actual constant static assertions and variable outer macros; castable variable type identity not value fit. Outer overflows_type bool dest compile rejects even literal; individual internal constexpr branch qualified separately. HIA does not infer compile-time expressions or execute pointer/typechecking, no kernel actual ABI."},indent=2,sort_keys=True))
