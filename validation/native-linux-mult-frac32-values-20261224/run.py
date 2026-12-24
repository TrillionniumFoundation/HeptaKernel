#!/usr/bin/env python3
"""32-bit mult_frac exact original intermediate values and actual i386 C."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
h,root,src,cc,qemu=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
s=h.read_text();lines=[]
for line in s[s.index("#define mult_frac("):].splitlines():
 lines.append(line)
 if not line.endswith("\\"):break
base="#include <stdint.h>\n"+"\n".join(lines)+'''
uint32_t uf(uint32_t x,uint32_t n,uint32_t d){return mult_frac(x,n,d);}
int32_t sf(int32_t x,int32_t n,int32_t d){return mult_frac(x,n,d);}
'''
M=2**32-1;MIN=-2**31;MAX=2**31-1
def signed(x):return x-2**32 if x>>31 else x
def norm(x):return signed(x&M)
def trunc(x,y):return (abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1)
def model(x,n,d):
 if not d:return None,None,False,False
 q,r=divmod(x,d);u=((q*n&M)+(r*n&M)//d)&M
 sx,sn,sd=map(signed,(x,n,d));valid=not(sx==MIN and sd==-1)
 if not valid:return u,None,False,False
 q=trunc(sx,sd);r=sx-q*sd;qp=q*sn;rp=r*sn
 wq=norm(qp);wr=norm(rp);div=trunc(wr,sd);raw=wq+div;v=norm(raw)
 strict=(qp==wq and rp==wr and raw==v)
 return u,v,valid,strict
paths=[root/"src/linux_div_u64_scalar_v1.hepta",root/"src/linux_math64_div_scalar_v1.hepta",src]
edge=[0,1,2,3,7,127,128,255,65535,65536,2**31-1,2**31,2**31+1,M-1,M]
rng=random.Random(41232);rows=list(itertools.product(edge,repeat=3))+[(rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(32)) for _ in range(45000)]
rows += [(x,n,d) for x in edge for n in range(11) for d in range(1,11)]
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0","-fwrapv"],["-O2","-fwrapv"],["-O2","-fwrapv","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    so=d/f"c{i}.so";subprocess.check_call(["gcc","-std=gnu11","-shared","-fPIC",*flags,str(c),"-o",str(so)]);refs.append(C.CDLL(str(so)))
 def compile(b,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=b,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),"n"+str(i)) for i,p in enumerate(paths)]
 assert sha(objs[0].read_bytes())=="a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b"
 assert sha(objs[1].read_bytes())=="2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f"
 rel=subprocess.check_output(["readelf","-Wr",str(objs[2])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(["nm","-u",str(objs[2])],text=True).splitlines()]
 counts={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in rel.splitlines()) for n in imports};assert len(counts)==4
 def link(label,oo,ok=True):
    so=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing_u",objs[1:],False);link("missing_s",[objs[0],objs[2]],False);libs=[link("forward",objs),link("reverse",objs[::-1])]
 def f(l,n,t,ret):
    a=getattr(l,n);a.argtypes=[t]*3;a.restype=ret;return a
 ns=["native_linux_mult_frac_u32_scalar_v1","native_linux_mult_frac_i32_wrap_scalar_v1","native_linux_mult_frac_i32_domain_ok_v1","native_linux_mult_frac_i32_strict_ok_v1"]
 fs=[[f(l,ns[0],C.c_uint32,C.c_uint32),f(l,ns[1],C.c_int32,C.c_int32),f(l,ns[2],C.c_int32,C.c_bool),f(l,ns[3],C.c_int32,C.c_bool)] for l in libs]
 rs=[[f(l,"uf",C.c_uint32,C.c_uint32),f(l,"sf",C.c_int32,C.c_int32)] for l in refs]
 vrows=0;strictrows=0;zero=0;sdivbad=0;uwrap=0;swrap=0;digest=hashlib.sha256();target_rows=[]
 for i,row in enumerate(rows):
    x,n,dv=row;u,v,valid,strict=model(*row);srow=tuple(map(signed,row))
    for g in fs:
      assert g[2](*srow)==valid and g[3](*srow)==strict
      if u is not None:assert g[0](*row)==u
      if valid:assert g[1](*srow)==v
    if u is None:zero+=1;continue
    assert all(g[0](*row)==u for g in rs)
    uwrap+=u!=(x*n//dv)&M
    if valid:
       assert all(g[1](*srow)==v for g in rs[:3]);vrows+=1
       if strict:assert rs[3][1](*srow)==v;strictrows+=1
       swrap+=not strict
    else:sdivbad+=1
    digest.update(struct.pack("<6I",*row,u,0 if v is None else v&M,int(valid)+2*int(strict)))
    if i%7==0 or row in [(2**31,M,M),(2**31-1,2,1),(2**31-1,2,2)]:target_rows.append((*row,u,0 if v is None else v&M,int(valid),int(strict)))
 controls=[]
 for name,args in [("sf",(MIN,1,-1)),("sf",(MAX,2,1)),("sf",(MAX,MAX,MAX-1)),("uf",(7,2,0))]:
    types="c_int32" if name=="sf" else "c_uint32"
    rr=subprocess.run([sys.executable,"-c",f"import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.argtypes=[ctypes.{types}]*3;f.restype=ctypes.{types};print(f(*(int(x) for x in sys.argv[3:])))",str(d/"c3.so"),name,*map(str,args)],capture_output=True,text=True)
    assert rr.returncode!=0 and "runtime error" in rr.stderr,(name,args,rr)
    controls.append({"symbol":name,"diagnostic":rr.stderr.split("runtime error:",1)[1].strip()})
 text=src.read_text();assert "int.mul.wrap(q,n)" in text
 mut=compile(text.replace("int.mul.wrap(q,n)","int.add.wrap(q,n)",1).encode(),"mut");l=link("bad",[objs[0],objs[1],mut]);assert f(l,ns[0],C.c_uint32,C.c_uint32)(6,7,2)!=21
 table='\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"real i386");\nstruct row {uint32_t x,n,d,u,s,valid,strict;};\nstatic const struct row rows[]={\n'+''.join('{'+','.join(str(v)+'U' for v in r)+'},\n' for r in target_rows)+'};\n'
 runner='''
static int all(void){for(uint32_t i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row*p=&rows[i];
 if(uf(p->x,p->n,p->d)!=p->u)return 1;
 if(p->valid && (!STRICT || p->strict) && (uint32_t)sf(p->x,p->n,p->d)!=p->s)return 2;
 }return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 target=[]
 for name,flags,st in [("O0_wrap",["-O0","-fwrapv"],0),("O2_wrap",["-O2","-fwrapv"],0),("O2_defined",["-O2"],1),("bad",["-O2","-fwrapv"],0)]:
    p=d/(name+".c");p.write_text("#define STRICT "+str(st)+"\n"+base+table+(runner if name!="bad" else runner.replace("!=p->u","!=p->u+1U",1)));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(p),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-2000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    res=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert res.returncode==(1 if name=="bad" else 0),res
    target.append({"profile":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":res.returncode,"unsigned_rows":len(target_rows),"signed_rows":sum(r[6] if st else r[5] for r in target_rows)})
 print(json.dumps({"original_blob":blob(h.read_bytes()),"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"typed_plt32":counts,"rows":len(rows),"zero_divisor_guard_rows":zero,"signed_domain_refused_rows":sdivbad,"signed_wrap_defined_rows":vrows,"signed_strict_defined_rows":strictrows,"signed_wrap_only_rows":swrap,"unsigned_actual_vs_ideal_split_round_divergences":uwrap,"strict_ubsan_failures":controls,"compiled_mutant_detected":True,"missing_provider_rejections":2,"transcript_sha256":digest.hexdigest(),"true_i386_c":{"profiles":target,"qemu_sha256":sha(qemu.read_bytes()),"same_corpus_hia_rows":len(target_rows)},"scope":"ordinary uniform signed/unsigned 32bit original mult_frac arithmetic; signed domain rejects divide zero and INT_MIN/-1, strict flags independently reject intermediate products or addition overflow. Actual i386 C value evidence and x86-64 HIA linked value projection only."},indent=2,sort_keys=True))
