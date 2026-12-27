#!/usr/bin/env python3
"""Original narrow abs/abs_diff C integer promotion and char profile parity."""
import ctypes as C,hashlib,json,pathlib,random,subprocess,sys,tempfile
P=pathlib.Path
h,p,cc=map(P,sys.argv[1:4]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
s=h.read_text()
def macro(n):
 out=[]
 for l in s[s.index("#define "+n+"("):].splitlines():
    out.append(l)
    if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
types=["signed char","unsigned char","short","unsigned short","int","unsigned int","char","char"]
base="#include <stdint.h>\n#include <limits.h>\n_Static_assert(sizeof(int)==4 && sizeof(short)==2 && CHAR_BIT==8,\"target\");\n"+"".join(macro(n) for n in ("abs","__abs_choose_expr","abs_diff"))
for i,t in enumerate(types):
  base+=f"uint64_t a{i}(uint64_t x){{{t} a=({t})x;return (uint64_t)abs(a);}}\nuint64_t d{i}(uint64_t x,uint64_t y){{{t} a=({t})x,b=({t})y;return (uint64_t)abs_diff(a,b);}}\n"
  at="char" if i>=6 else "int"
  dt="unsigned int" if i==5 else "int"
  base+=f"void atype{i}(void){{_Static_assert(__builtin_types_compatible_p(typeof(abs(({t})0)),{at}),\"abs return type\");}}\n"
  # abs_diff is a statement expression, so typeof must be in a function.
  base+=f"void typ{i}(void){{_Static_assert(__builtin_types_compatible_p(typeof(abs_diff(({t})0,({t})0)),{dt}),\"diff return type\");}}\n"
M=2**64-1
def signed(bits,w):return bits-(1<<w) if bits>>(w-1) else bits
def model(k,x,y):
  w=(8,8,16,16,32,32,8,8)[k]; mask=(1<<w)-1
  x=x&mask;y=y&mask
  ax=abs(signed(x,w));strict_a=not(w==32 and ax==1<<31)
  if k==6:ax=signed(ax&mask,w)
  if w==32:ax=signed(ax&mask,w)
  if k%2==0:dx=abs(signed(x,w)-signed(y,w))
  else:dx=abs(x-y)
  strict_d=not(k==4 and dx>=1<<31)
  if k==4:dx=signed(dx&mask,w)
  return ax&M,dx&M,strict_a,strict_d
with tempfile.TemporaryDirectory() as td:
 d=P(td);path=d/"ref.c";path.write_text(base);profiles={}; strict_paths={}
 for char in ("signed","unsigned"):
    group=[]
    for i,flags in enumerate([["-O0","-fwrapv"],["-O2","-fwrapv"],["-O2","-fwrapv","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
       so=d/(char+str(i)+".so")
       subprocess.check_call(["gcc","-std=gnu11","-shared","-fPIC","-f"+char+"-char",*flags,str(path),"-o",str(so)])
       group.append(C.CDLL(str(so)))
       if i==3:strict_paths[char]=so
    profiles[char]=group
 def native(src,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=src,env={"PATH":""}));so=d/(label+".so")
    subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),str(o)])
    return C.CDLL(str(so)),sha(o.read_bytes())
 def f(l,n,num,ret=C.c_uint64):
    v=getattr(l,n);v.argtypes=[C.c_uint64]*num;v.restype=ret;return v
 lib,object_sha=native(p.read_bytes(),"hia")
 names=["native_linux_narrow_abs_scalar_v1","native_linux_narrow_abs_diff_scalar_v1","native_linux_narrow_abs_strict_ok_v1","native_linux_narrow_abs_diff_strict_ok_v1"]
 funcs=[f(lib,n,nargs,ret) for n,nargs,ret in zip(names,[2,3,2,3],[C.c_uint64,C.c_uint64,C.c_bool,C.c_bool])]
 rng=random.Random(1192);rows=0;absub=0;diffub=0;digest=hashlib.sha256()
 for k in range(8):
    w=(8,8,16,16,32,32,8,8)[k];mask=(1<<w)-1;edges=[0,1,2,(1<<(w-1))-1,1<<(w-1),(1<<(w-1))+1,mask-1,mask]
    pairs=[(x,y) for x in edges for y in edges]
    if w==8:pairs+= [(x,y) for x in range(256) for y in range(256)]
    else:pairs += [(rng.getrandbits(w),rng.getrandbits(w)) for _ in range(16000)]
    pairs += [(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(256)]
    groups=[profiles["signed"]] if k==6 else [profiles["unsigned"]] if k==7 else list(profiles.values())
    for x,y in pairs:
      aa,dd,sa,sd=model(k,x,y)
      assert funcs[0](k,x)==aa and funcs[1](k,x,y)==dd,(k,x,y,aa,dd)
      assert funcs[2](k,x)==sa and funcs[3](k,x,y)==sd
      for group in groups:
        for l in group[:3]:
            assert f(l,"a"+str(k),1)(x)==aa and f(l,"d"+str(k),2)(x,y)==dd
        if sa:assert f(group[3],"a"+str(k),1)(x)==aa
        if sd:assert f(group[3],"d"+str(k),2)(x,y)==dd
      absub+=not sa;diffub+=not sd;rows+=1;digest.update(f"{k},{x},{y},{aa},{dd},{sa},{sd}\n".encode())
 ub=[]
 for n,args in [("a4",[2**31]),("a5",[2**31]),("d4",[2**31-1,2**31])]:
   r=subprocess.run([sys.executable,"-c","import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.restype=ctypes.c_uint64;print(f(*(ctypes.c_uint64(int(x)) for x in sys.argv[3:])))",str(strict_paths["signed"]),n,*map(str,args)],capture_output=True,text=True)
   assert r.returncode!=0 and "runtime error" in r.stderr
   ub.append({"symbol":n,"diagnostic":r.stderr.split("runtime error:",1)[1].strip()})
 controls=[]
 for a,b,fn,args,exp in [
  ('compare.eq(fk,six)','compare.eq(fk,seven)',0,[6,128],M-127),
  ('compare.gt(xx,yy)','compare.lt(xx,yy)',1,[0,127,128],255),
  ('compare.eq(low,signbit)','compare.ne(low,signbit)',2,[4,1],True),
 ]:
    ss=p.read_text();assert a in ss;mut,_=native(ss.replace(a,b,1).encode(),"m"+str(fn))
    r=f(mut,names[fn],len(args),C.c_bool if fn>=2 else C.c_uint64)(*args); assert r!=exp
    controls.append({"symbol":names[fn],"expected":exp,"actual":r})
 print(json.dumps({"original_header_blob":blob(h.read_bytes()),"source_blob":blob(p.read_bytes()),"object_sha256":object_sha,"rows":rows,"strict_abs_ub_rows":absub,"strict_diff_ub_rows":diffub,"original_ubsan_controls":ub,"compiled_mutants":controls,"transcript_sha256":digest.hexdigest(),"profiles":"GCC signed-char and unsigned-char; O0/O2 kernel -fwrapv, kernel UBSan, strict UBSan defined subset; actual original macros and return-type static assertions","scope":"numeric only: 0 s8,1 u8,2 s16,3 u16,4 s32,5 u32,6 signed plain char,7 unsigned plain char; arbitrary input low-width truncation; kind 0..7 precondition; strict flags separate"},indent=2,sort_keys=True))
