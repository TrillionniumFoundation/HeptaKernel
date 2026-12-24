#!/usr/bin/env python3
"""Original numeric LCM with pure Euclidean GCD dependency; no static-key code."""
import ctypes as C, hashlib, json, math, pathlib, random, re, subprocess, sys, tempfile
P=pathlib.Path
root,original,cc,new=map(P,sys.argv[1:5])
cc=cc.resolve()
def sha(b): return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
orig=original.read_bytes()
assert blob(orig)=="6e0b2e7367007db3a7a1edaa148f2b08bedcc1c6"
paths=[root/"src/linux_lcm_v1.hepta",root/"src/linux_gcd_v1.hepta",root/"src/linux_math64_div_scalar_v1.hepta",new]
ss=[p.read_bytes() for p in paths]
def run(*args,**kw):return subprocess.check_output(args,**kw)
with tempfile.TemporaryDirectory() as tmp:
 d=P(tmp)
 for name,body in {"compiler.h":"","gcd.h":"unsigned long gcd(unsigned long,unsigned long);\n","export.h":"#define EXPORT_SYMBOL_GPL(x)\n","lcm.h":""}.items():
    (d/"linux").mkdir(exist_ok=True); (d/"linux"/name).write_text(body)
 # Compile the exact LCM bytes, using a transparent independent pure GCD implementation.
 (d/"lcm.c").write_bytes(orig)
 (d/"gcd.c").write_text("unsigned long gcd(unsigned long a,unsigned long b){while(b){unsigned long r=a%b;a=b;b=r;}return a;}\n")
 c_profiles=[]
 for flags in [["-O0"],["-O2"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]:
    so=d/("c"+str(len(c_profiles))+".so")
    subprocess.check_call(["gcc","-shared","-fPIC","-Bsymbolic","-I",str(d),*flags,str(d/"lcm.c"),str(d/"gcd.c"),"-o",str(so)])
    c_profiles.append(C.CDLL(str(so)))
 objs=[]
 for i,s in enumerate(ss):
    ob=d/f"{i}.o"; ob.write_bytes(run(str(cc),input=s,env={"PATH":""})); objs.append(ob)
 rel=run("readelf","-Wr",str(objs[3]),text=True)
 syms=["native_linux_gcd32_v1","native_linux_gcd64_v1","native_linux_div64_u64_scalar_v1"]
 counts={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in rel.splitlines()) for n in syms}
 assert list(counts.values())==[1,1,2]
 def link(name,objs,ok=True):
    out=d/(name+".so")
    r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(out),*map(str,objs)],capture_output=True)
    assert (r.returncode==0)==ok
    if ok: return C.CDLL(str(out))
 link("missing_gcd",[objs[2],objs[3]],False)
 link("missing_div",[objs[1],objs[3]],False)
 old=link("old",[objs[0]])
 linked=[link("new",objs[1:]),link("reverse",objs[1:][::-1])]
 def f(lib,n):
    v=getattr(lib,n); v.argtypes=[C.c_uint64,C.c_uint64];v.restype=C.c_uint64;return v
 originals=[[f(lib,n) for n in ("lcm","lcm_not_zero")] for lib in c_profiles]
 seed=random.Random(0xc04126)
 count=0; overflow=0; transcript=hashlib.sha256(); high_truncation=0
 for width in (32,64):
    mask=(1<<width)-1
    names=["lcm","lcm_not_zero"]
    oldf=[f(old,f"native_linux_{n}{width}_v1") for n in names]
    newf=[[f(lib,f"native_linux_{n}{width}_linked_v1") for n in names] for lib in linked]
    edge=[0,1,2,3,7,15,mask,mask-1,mask//2,mask//2+1,1<<31,1<<32,1<<63,2**64-1]
    rows=[(x,y) for x in edge for y in edge]+[(seed.getrandbits(64),seed.getrandbits(64)) for _ in range(14000)]
    rows += [(1<<i,1<<j) for i in range(64) for j in range(64)]
    for a,b in rows:
      x,y=a&mask,b&mask
      raw=math.lcm(x,y); wrapped=raw&mask
      exp=[wrapped,wrapped or y or x]
      overflow+=raw>mask; high_truncation+=(a!=x or b!=y)
      assert [v(a,b) for v in oldf]==exp,(width,a,b,exp,"old")
      for funcs in newf: assert [v(a,b) for v in funcs]==exp,(width,a,b,exp,"linked")
      # Original LP64 low bits agree for lcm, but lcm_not_zero's fallback differs
      # at 32-bit if a 64-bit result wraps to zero.  Claim original only at LP64.
      for funcs in originals:
        r=[v(x,y) for v in funcs]
        assert r[0]&mask==exp[0]
        if width==64: assert r==exp
      transcript.update(f"{width},{a},{b},{exp[0]},{exp[1]}\n".encode())
      count+=1
 # semantic wrong providers: same exported ABI, independently compiled HIA bodies
 controls=[]
 for idx,symbol,args,expected in [(1,"native_linux_gcd32_v1",(12,18),36),(1,"native_linux_gcd64_v1",(12,18),36),(2,"native_linux_div64_u64_scalar_v1",(12,18),36)]:
    s=ss[idx].decode()
    pattern=r"(fn "+symbol+r"\([^\n]+\n).*?\nend"
    m=re.search(pattern,s,re.S); assert m
    argnames=re.findall(r"(\w+):\w+",m.group(1))
    candidate=m.group(1)+"block start("+",".join(a+":u64" for a in argnames)+")\n  wrong:u64 = const() {\"value\":1}\n  ret(wrong)\nend"
    mutated=s[:m.start()]+candidate+s[m.end():]
    ob=d/(symbol+".o"); ob.write_bytes(run(str(cc),input=mutated.encode(),env={"PATH":""}))
    oo=list(objs[1:]);oo[idx-1]=ob
    lib=link("mut"+str(len(controls)),oo); fn="native_linux_lcm32_linked_v1" if "32" in symbol else "native_linux_lcm64_linked_v1"
    actual=f(lib,fn)(*args); assert actual!=expected
    controls.append({"provider":symbol,"expected":expected,"actual":actual,"compiled":True})
 print(json.dumps({"original_blob":blob(orig),"source_sha256":{p.name:sha(s) for p,s in zip(paths,ss)},"source_blob":{p.name:blob(s) for p,s in zip(paths,ss)},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"plt32":counts,"rows":count,"arithmetic_wrap_rows":overflow,"32bit_high_input_truncation_rows":high_truncation,"transcript_sha256":transcript.hexdigest(),"compiled_mutants":controls,"missing_provider_rejections":2,"original_profile":"LP64 exact LCM with independent userland GCD; 32-bit width projection vs old HIA and Python, LP64 original LCM low bits only, not real ILP32 ABI","kernel_production":False,"old_and_new_source_bytes":[len(ss[0]),len(ss[3])]},indent=2,sort_keys=True))
