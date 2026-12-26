#!/usr/bin/env python3
"""Original log2.h pure integer projections linked to exact qualified FLS."""
import ctypes as C,hashlib,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,provider,src,cc=map(P,sys.argv[1:5]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="e17ceb32e0c97a02aa47de9d0142d9ea5b63bba6"
assert blob(provider.read_bytes())=="f64c03a973f19778d7dfe33166de4872fdf054fc"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
M=2**64-1
def model(n):
    floor=n.bit_length()-1;ceil=(n-1).bit_length() if n>1 else 0
    return [floor,max(0,floor),int(n!=0 and n&(n-1)==0),1<<ceil if 1<=n<=1<<63 else 0,1<<floor if n else 0,ceil,max(1,floor+1)]
base="""#include "log2.h"
int l32(uint32_t n){return __ilog2_u32(n);}
int l64(uint64_t n){return __ilog2_u64(n);}
int macro_l32(uint32_t n){volatile uint32_t v=n;return ilog2(v);}
int macro_l64(uint64_t n){volatile uint64_t v=n;return ilog2(v);}
int const_dynamic(uint64_t n){volatile uint64_t v=n;return const_ilog2(v);}
bool power(uint64_t n){return is_power_of_2(n);}
uint64_t up(uint64_t n){volatile uint64_t v=n;return roundup_pow_of_two(v);}
uint64_t down(uint64_t n){volatile uint64_t v=n;return rounddown_pow_of_two(v);}
int order(uint64_t n){volatile uint64_t v=n;return order_base_2(v);}
int bits(uint64_t n){volatile uint64_t v=n;return bits_per(v);}
uint32_t factor(uint32_t n){return max_pow_of_two_factor(n);}
"""
values=sorted({0,1,2,M}|{x for i in range(64) for x in range((1<<i)-2,(1<<i)+3) if 0<=x<=M})
literal_count=0
for n in values:
    m=model(n);lit=f"UINT64_C({n})"
    for name,exp in [("ilog2",m[1]),("const_ilog2",m[1]),("order_base_2",m[5]),("bits_per",m[6])]+([("roundup_pow_of_two",m[3])] if m[3] else [])+([("rounddown_pow_of_two",m[4])] if m[4] else []):
       base+=f'_Static_assert({name}({lit})==UINT64_C({exp}),"literal");\n';literal_count+=1
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/"linux").mkdir();(d/"log2.h").write_bytes(h.read_bytes())
 (d/"linux/types.h").write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n#define __attribute_const__ __attribute__((const))\n_Static_assert(sizeof(unsigned long)==8,\"LP64\");\n")
 (d/"linux/bitops.h").write_text("static inline int fls(u32 n){return n?32-__builtin_clz(n):0;}\nstatic inline int fls64(u64 n){return n?64-__builtin_clzll(n):0;}\n#define fls_long fls64\n")
 c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0"],["-O2"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    so=d/f"c{i}.so";subprocess.check_call(["gcc","-std=gnu11","-shared","-fPIC","-I",str(d),*flags,str(c),"-o",str(so)]);refs.append(C.CDLL(str(so)))
 def compile(s,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=s,env={"PATH":""}));return o
 po=compile(provider.read_bytes(),"fls");co=compile(src.read_bytes(),"log2")
 assert sha(po.read_bytes())=="940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a"
 reloc=subprocess.check_output(["readelf","-Wr",str(co)],text=True);syms=["native_linux_fls32_v1","native_linux_fls64_v1"]
 counts={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in reloc.splitlines()) for n in syms};assert list(counts.values())==[1,1]
 def link(label,objs,ok=True):
    out=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(out),*map(str,objs)],capture_output=True)
    assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(out))
 link("missing",[co],False);libs=[link("forward",[co,po]),link("reverse",[po,co])]
 def f(l,n,atype,restype):
    x=getattr(l,n);x.argtypes=[atype];x.restype=restype;return x
 names=["native_linux_ilog2_u64_fallback_v1","native_linux_ilog2_literal_value_v1","native_linux_is_power_of_2_v1","native_linux_roundup_pow2_value_v1","native_linux_rounddown_pow2_value_v1","native_linux_order_base_2_v1","native_linux_bits_per_v1"]
 rest=[C.c_int32,C.c_int32,C.c_bool,C.c_uint64,C.c_uint64,C.c_int32,C.c_int32]
 hs=[[f(l,n,C.c_uint64,t) for n,t in zip(names,rest)] for l in libs]
 rs=[[f(l,n,C.c_uint64,t) for n,t in zip(["l64","macro_l64","power","up","down","order","bits"],rest)] for l in refs]
 # macro dynamic and direct zero both -1 on qualified generic fallback
 const_dyn=[f(l,"const_dynamic",C.c_uint64,C.c_int32) for l in refs]
 refs32=[[f(l,n,C.c_uint32,C.c_int32 if n!="factor" else C.c_uint32) for n in ("l32","macro_l32","factor")] for l in refs]
 h32=[[f(l,"native_linux_ilog2_u32_fallback_v1",C.c_uint32,C.c_int32),f(l,"native_linux_max_pow2_factor_u32_v1",C.c_uint32,C.c_uint32)] for l in libs]
 rng=random.Random(20261224);rows=values+[rng.getrandbits(64) for _ in range(66000)]+[rng.randrange(1<<63) for _ in range(16000)]
 refused_up=0;refused_down=0;digest=hashlib.sha256()
 for n in rows:
    m=model(n);assert all([fn(n) for fn in group]==m for group in hs),(n,m)
    for group in rs:
        assert group[0](n)==m[0] and group[1](n)==m[0]
        assert group[2](n)==m[2] and group[5](n)==m[5] and group[6](n)==m[6]
        if m[3]:assert group[3](n)==m[3]
        if m[4]:assert group[4](n)==m[4]
    assert all(f(n)==-1 for f in const_dyn)
    v=n&0xffffffff; exp=[v.bit_length()-1,v&-v]
    assert all([fn(v) for fn in group]==exp for group in h32)
    assert all([group[0](v),group[1](v),group[2](v)]==[exp[0],exp[0],exp[1]] for group in refs32)
    refused_up+=not m[3];refused_down+=not m[4]
    digest.update(f"{n},{m},{exp}\n".encode())
 ub=[]
 for name,n in [("up",0),("up",(1<<63)+1),("down",0)]:
    r=subprocess.run([sys.executable,"-c","import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint64;print(f(int(sys.argv[3])))",str(d/"c2.so"),name,str(n)],capture_output=True,text=True)
    assert r.returncode!=0 and "runtime error" in r.stderr;ub.append({"symbol":name,"n":n,"diagnostic":r.stderr.split("runtime error:",1)[1].strip()})
 controls=[]
 # same ABI wrong FLS32/FLS64 compiled provider plus wrong rounding guard
 for k,name,n,expected in [(0,"native_linux_fls32_v1",8,3),(1,"native_linux_fls64_v1",16,4)]:
    text=provider.read_text();m=re.search(r"(fn "+name+r"\([^\n]+\n).*?\nend",text,re.S);assert m
    wrong=m.group(1)+'block start(value:u64)\n  r:u64 = const() {"value":1}\n  ret(r)\nend'
    mutant=compile((text[:m.start()]+wrong+text[m.end():]).encode(),"mut"+str(k))
    l=link("bad"+str(k),[co,mutant]);actual=f(l,names[0] if k else "native_linux_ilog2_u32_fallback_v1",C.c_uint64 if k else C.c_uint32,C.c_int32)(n)
    assert actual!=expected;controls.append({"provider":name,"expected":expected,"actual":actual})
 text=src.read_text().replace("compare.gt(n,top)","compare.ge(n,top)",1);mut=compile(text.encode(),"badguard")
 l=link("badguardlib",[mut,po]);actual=f(l,names[3],C.c_uint64,C.c_uint64)(1<<63);assert actual==0;controls.append({"guard":"exclusive upper bound","expected":1<<63,"actual":actual})
 print(json.dumps({"source_blob":blob(src.read_bytes()),"source_sha256":sha(src.read_bytes()),"object_sha256":sha(co.read_bytes()),"original_blob":blob(h.read_bytes()),"provider_commit":"9f21a045f7edf197d29d37674004d01aa7546d84","provider_blob":blob(provider.read_bytes()),"provider_source_sha256":sha(provider.read_bytes()),"provider_object_sha256":sha(po.read_bytes()),"actual_plt32":counts,"rows":len(rows),"literal_compile_time_static_asserts":literal_count,"up_refusal_rows":refused_up,"down_refusal_rows":refused_down,"strict_original_ub_controls":ub,"compiled_mutants":controls,"missing_provider_link_rejected":True,"transcript_sha256":digest.hexdigest(),"scope":"generic original LP64 ordinary numeric functions; original C depends on independently modeled numeric FLS; 32-bit ilog2 and factor actual u32; fallback zero -1 vs literal zero 0; dynamic const_ilog2 -1; roundup/down zero returns refusal sentinel 0 rather than executing documented UB; original max_pow_of_two_factor(1)=1 despite comment; no architecture override, addresses, allocation or production kernel substitution"},indent=2,sort_keys=True))
