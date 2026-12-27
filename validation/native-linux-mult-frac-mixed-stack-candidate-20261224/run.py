#!/usr/bin/env python3
"""Original heterogeneous mult_frac usual integer promotions and staged UB flags."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,root,src,cc,qemu,libgcc=map(P,sys.argv[1:7]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1
def norm(k,x):
 w=8<<(k&3);v=x&((1<<w)-1)
 return v-(1<<w) if k>=4 and v>>(w-1) else v
def common(a,b):
 if 3 in (a,b):return 3
 if 7 in (a,b):return 7
 if 2 in (a,b):return 2
 return 6
def trunc(a,b):return (abs(a)//abs(b))*(-1 if (a<0)!=(b<0) else 1)
def divbad(k,a,b):return b==0 or (k>=4 and a==-(1<<((8<<(k&3))-1)) and b==-1)
def model(kx,kn,kd,x,n,d):
 x,n,d=norm(kx,x),norm(kn,n),norm(kd,d)
 dk=common(kx,kd);a,b=norm(dk,x),norm(dk,d)
 if divbad(dk,a,b):return 8,0,1
 qr=trunc(a,b);rr=a-qr*b
 q,r=norm(kx,qr),norm(kx,rr)
 changed=2 if q!=qr or r!=rr else 0
 mk=common(kx,kn);n=norm(mk,n)
 rawq,rawr=norm(mk,q)*n,norm(mk,r)*n
 qp,rp=norm(mk,rawq),norm(mk,rawr)
 ov=4 if mk>=4 and (qp!=rawq or rp!=rawr) else 0
 fk=common(mk,kd);a,b,dd=norm(fk,qp),norm(fk,rp),norm(fk,d)
 if divbad(fk,b,dd):return changed|ov|8,0,2
 raw=a+trunc(b,dd);v=norm(fk,raw)
 if fk>=4 and v!=raw:ov=4
 return changed|ov,v&M,0
# Exact original macro body only.
lines=[]
for l in h.read_text()[h.read_text().index("#define mult_frac("):].splitlines():
 lines.append(l)
 if not l.endswith("\\"):break
base='#include <stdint.h>\n#include <stdbool.h>\n'+"\n".join(lines)+"\n"
names=[]
for a,b,c in itertools.product(range(8),repeat=3):
 ta,tb,tc=T[a],T[b],T[c];ret=T[common(common(a,b),c)];name=f"m_{a}_{b}_{c}";names.append(name)
 base+=f"uint64_t {name}(uint64_t x,uint64_t n,uint64_t d){{{ta} a=({ta})x;{tb} b=({tb})n;{tc} c=({tc})d;_Static_assert(__builtin_types_compatible_p(typeof(mult_frac(a,b,c)),{ret}),\"usual arithmetic result type\");return (uint64_t)mult_frac(a,b,c);}}\n"
paths=[root/"src/linux_math64_div_scalar_v1.hepta",root/"src/linux_integer_overflow_scalar_v1.hepta",root/"src/linux_wide_product_scalar_v1.hepta",root/"src/linux_integer_promotion_scalar_v1.hepta",src]
oldpaths=paths[:-1]+[root/"src/linux_mult_frac_mixed_scalar_v1.hepta"]
paths[3]=root/"validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta"
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0","-fwrapv"],["-O2","-fwrapv"],["-O2","-fwrapv","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    so=d/f"c{i}.so";r=subprocess.run(["gcc","-std=gnu11","-shared","-fPIC",*flags,str(c),"-o",str(so)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-1500:];refs.append(C.CDLL(str(so)))
 def compile(b,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=b,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),"n"+str(i)) for i,p in enumerate(paths)]
 assert sha(objs[3].read_bytes())=="7c659d818ea188a1ccca8e0d91d5c4c6e8d1deacec549b2afe13dc156a4ced0f"
 rel=subprocess.check_output(["readelf","-Wr",str(objs[4])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(["nm","-u",str(objs[4])],text=True).splitlines()]
 counts={n:sum("R_X86_64_PLT32" in l and re.search(r"\b"+n+r"\b",l)!=None for l in rel.splitlines()) for n in imports};assert len(counts)==9 and all(v>0 for v in counts.values())
 def link(label,oo,ok=True):
    so=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 for i in range(4):link("missing"+str(i),objs[:i]+objs[i+1:],False)
 oldobs=[compile(p.read_bytes(),"old"+str(i)) for i,p in enumerate(oldpaths)]
 libs=[link("forward",objs),link("reverse",objs[::-1]),link("old",oldobs)]
 def f(l,n,k):
    z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 ns=["native_linux_mult_frac_mixed_flags_v1","native_linux_mult_frac_mixed_kernel_value_v1"]
 funcs=[[f(l,n,6) for n in ns] for l in libs]
 rng=random.Random(51231);rows=0;strictrows=0;kernelrows=0;narrowchanged=0;changed_signed=0;arith_ub=0;divfirst=0;divsecond=0;digest=hashlib.sha256();target_rows=[]
 for idx,(a,b,c) in enumerate(itertools.product(range(8),repeat=3)):
    def edges(k):
      w=8<<(k&3);m=(1<<w)-1
      return [0,1,2,3,7,(1<<(w-1))-1,1<<(w-1),(1<<(w-1))+1,m-1,m,M,2**63]
    es=[edges(k) for k in (a,b,c)]
    # Strided boundary grid avoids massive 512×12³ run while covering each type and extreme.
    samples=[(es[0][i],es[1][(i+j)%12],es[2][(i+2*j)%12]) for i in range(12) for j in range(6)]
    samples += [(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(192)]
    if (a,b,c)==(2,7,6):samples.append((2**31,(-2**32)&M,M))
    orig=[f(l,names[idx],3) for l in refs]
    for i,(x,n,dv) in enumerate(samples):
       flags,value,stage=model(a,b,c,x,n,dv)
       assert all([fn(a,b,c,x,n,dv) for fn in fs]==[flags,value] for fs in funcs),(a,b,c,x,n,dv,flags,value)
       if not(flags&8):
          assert all(fn(x,n,dv)==value for fn in orig[:3]),(a,b,c,x,n,dv,flags,value)
          kernelrows+=1
          if not(flags&4):assert orig[3](x,n,dv)==value;strictrows+=1
          if i%40==0:target_rows.append((idx,x,n,dv,value,int(not(flags&4))))
       narrowchanged+=bool(flags&2);changed_signed+=bool(flags&2 and a>=4);arith_ub+=bool(flags&4);divfirst+=stage==1;divsecond+=stage==2;rows+=1
       digest.update(f"{a},{b},{c},{x},{n},{dv},{flags},{value},{stage}\n".encode())
 for k in [8,M]:assert all([fn(k,0,0,1,1,1) for fn in fs]==[1,0] for fs in funcs)
 controls=[]
 for name,args in [("m_7_7_7",(2**63,1,M)),("m_6_6_6",(2**31-1,2,1)),("m_2_7_6",(2**31,(-2**32)&M,M)),("m_0_0_0",(7,2,0))]:
    rr=subprocess.run([sys.executable,"-c","import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.argtypes=[ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;print(f(*(int(x) for x in sys.argv[3:])))",str(d/"c3.so"),name,*map(str,args)],capture_output=True,text=True)
    assert rr.returncode!=0 and "runtime error" in rr.stderr,(name,args,rr)
    controls.append({"symbol":name,"diagnostic":rr.stderr.split("runtime error:",1)[1].strip()})
 mut=[]
 for i,(find,repl,fn_idx,args) in enumerate([
    ("compare.ne(sa,sb)","compare.eq(sa,sb)",0,(0,0,0,3,2,1)),
    ("bad:bool = compare.ne(ca,cb)","bad:bool = compare.eq(ca,cb)",0,(6,6,6,5,3,2)),
    ('total:u64 = int.add.wrap(ta,div)','total:u64 = int.sub.wrap(ta,div)',1,(0,0,0,5,3,2)),
    ('over:bool = compare.lt(q,mag_a)','over:bool = compare.le(q,mag_a)',0,(7,7,7,1,2**63-1,1)),
    ('flip:bool = compare.le(hi,signs)','flip:bool = compare.lt(signs,hi)',0,(7,7,7,5,3,2)),
    ('branch allowed arithmetic(cx,cn,cd,nn,dd,dk,dx,d1) refused()','branch allowed refused() arithmetic(cx,cn,cd,nn,dd,dk,dx,d1)',1,(7,7,7,5,3,2))]):
    text=src.read_text();assert find in text;mod=compile(text.replace(find,repl).encode(),"mut"+str(i))
    l=link("bad"+str(i),objs[:4]+[mod]);v=f(l,ns[fn_idx],6)(*args);e=model(*args)[fn_idx];assert v!=e,(find,v,e)
    mut.append({"expected":e,"actual":v})
 # Real i386 reference: target sample contains all type combinations, all cases first/second div defined.
 target=base+"\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,\"true i386\");\n"
 target+="typedef uint64_t(*fn)(uint64_t,uint64_t,uint64_t);static fn dispatch[]={"+",".join(names)+"};\n"
 target+="struct row {uint32_t idx;uint64_t x,n,d,result;uint32_t strict;};static const struct row rows[]={\n"+''.join('{'+','.join(str(v)+('U' if i in (0,5) else 'ULL') for i,v in enumerate(r))+'},\n' for r in target_rows)+'};\n'
 target+='''
static int all(void){for(uint32_t i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row*p=&rows[i];if((!STRICT||p->strict)&&dispatch[p->idx](p->x,p->n,p->d)!=p->result)return 1;}return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 tprof=[]
 for name,flags,strict in [("O2_wrap",["-O2","-fwrapv"],0),("O2_defined",["-O2"],1),("bad",["-O2","-fwrapv"],0)]:
    p=d/(name+".c");p.write_text("#define STRICT "+str(strict)+"\n"+(target if name!="bad" else target.replace("!=p->result","!=p->result+1ULL",1)));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(p),str(libgcc.resolve()),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-1500:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    rr=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=60);assert rr.returncode==(1 if name=="bad" else 0),rr
    tprof.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":rr.returncode,"rows":sum(r[5] for r in target_rows) if strict else len(target_rows)})
 print(json.dumps({"original_blob":blob(h.read_bytes()),"source_blob":{str(p.relative_to(root)):blob(p.read_bytes()) for p in paths},"object_sha256":{str(p.relative_to(root)):sha(o.read_bytes()) for p,o in zip(paths,objs)},"type_combinations":512,"actual_typed_plt32":counts,"rows":rows,"kernel_defined_rows":kernelrows,"strict_defined_rows_including_gcc_implementation_defined_narrowing":strictrows,"quotient_or_remainder_assignment_changes_value_rows":narrowchanged,"signed_destination_implementation_defined_assignment_rows":changed_signed,"signed_intermediate_overflow_rows":arith_ub,"first_division_undefined_rows":divfirst,"second_division_undefined_rows":divsecond,"invalid_type_controls":2,"strict_original_ubsan_failures":controls,"compiled_mutants":mut,"missing_provider_rejections":4,"transcript_sha256":digest.hexdigest(),"real_i386_target":{"qemu_sha256":sha(qemu.read_bytes()),"libgcc_sha256":sha(libgcc.read_bytes()),"same_corpus_hia_rows":len(target_rows),"represented_type_combinations":len({r[0] for r in target_rows}),"profiles":tprof},"scope":"exact original mult_frac integer promotions across 512 input type combinations. q/r assigned to typeof(x), signed narrowing implementation defined in GCC profile; bit1 value-changing assignment, bit2 intermediate signed overflow, bit3 division undefined/refusal, bit0 invalid type. C strict subset allows implementation-defined GCC assignments but no C UB; actual i386 C and x86-64 HIA value projection only."},indent=2,sort_keys=True))
