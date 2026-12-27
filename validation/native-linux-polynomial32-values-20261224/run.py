#!/usr/bin/env python3
"""Original 32-bit long polynomial value projection, strict arithmetic and actual i386 C."""
import ctypes as C,hashlib,itertools,json,math,pathlib,random,re,struct,subprocess,sys,tempfile
from fractions import Fraction
P=pathlib.Path
original,header,math_h,root,src,mf,cc,qemu=map(P,sys.argv[1:9]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(original.read_bytes())=="f26677cfeefffc5950f60379fa9d982a0c771793"
assert blob(math_h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
MIN=-2**31;MAX=2**31-1;ERR=2**64-22;ERANGE=2**64-34
class UB(Exception):pass
def bounded(n):
 if not MIN<=n<=MAX:raise UB
 return n
def div(a,b):
 if b==0:raise UB
 return bounded((abs(a)//abs(b))*(-1 if (a<0)!=(b<0) else 1))
def model(data,total,terms):
 if not 1<=len(terms)<=64 or any(not 0<=t[0]<=64 for t in terms) or any(t[0]==0 for t in terms[:-1]) or terms[-1][0]!=0:return ERR,None
 try:
    ret=0
    for degree,c,d,l in terms:
       for _ in range(degree):
          q=div(c,d);r=c-q*d
          c=bounded(bounded(q*data)+div(bounded(r*data),d))
       ret=bounded(ret+div(c,l))
    return 0,div(ret,total or 1)
 except UB:return ERANGE,None
def ideal(data,total,terms):return int(sum(Fraction(c,l)*Fraction(data,d)**deg if deg else Fraction(c,l) for deg,c,d,l in terms)/(total or 1))
s=math_h.read_text();lines=[]
for line in s[s.index("#define mult_frac("):].splitlines():
 lines.append(line)
 if not line.endswith("\\"):break
macro="\n".join(lines)+"\n"
ot=original.read_text();body=ot[ot.index("long polynomial_calc("):ot.index("\nEXPORT_SYMBOL_GPL(polynomial_calc)")]
ht=header.read_text()
base="#include <stdint.h>\n"+macro
edge=[MIN,MIN+1,-10000,-7,-3,-1,0,1,2,3,7,10000,MAX-1,MAX]
small=[]
for x,total in itertools.product(range(-5,6),range(-2,3)):
 for deg,c,d,l in itertools.product((1,2,3),(-5,-2,0,2,5),(-3,-1,1,2,3),(-2,-1,1,3)):
    small.append((x,total,((deg,c,d,l),(0,1,0,1))))
rng=random.Random(73912);randoms=[]
for _ in range(20000):
 n=rng.randrange(1,6)
 terms=tuple((rng.randrange(1,7) if i<n-1 else 0,rng.choice(edge) if rng.randrange(3)==0 else rng.randrange(-100,101),rng.choice(edge) if rng.randrange(3)==0 else rng.randrange(-100,101),rng.choice(edge) if rng.randrange(3)==0 else rng.randrange(-100,101)) for i in range(n))
 randoms.append((rng.choice(edge) if rng.randrange(3)==0 else rng.randrange(-100,101),rng.choice(edge),terms))
special=[(MIN,1,((1,2,1,1),(0,0,0,1))),(1,1,((1,MIN,-1,1),(0,0,0,1))),(1,1,((0,MIN,0,-1),)),(1,1,((1,0,0,1),(0,0,0,1))),(1,1,((0,1,0,0),)),(1,1,((1,MAX,1,1),(0,1,0,1))),(1,-1,((0,MIN,0,1),)),(1,1,tuple([(64,1,1,1)]*63+[(0,0,0,1)])),(3,1,((2,1,2,1),(0,0,0,1)))]
rows=small+randoms+special
paths=[root/"src/linux_div_u64_scalar_v1.hepta",root/"src/linux_math64_div_scalar_v1.hepta",mf,src]
with tempfile.TemporaryDirectory() as td:
 d=P(td); c=d/"ref.c";c.write_text(base+re.sub(r"\blong\b","int32_t",ht)+re.sub(r"\blong\b","int32_t",body));refs=[]
 for i,flags in enumerate([["-O0"],["-O2"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    so=d/f"c{i}.so";subprocess.check_call(["gcc","-std=gnu11","-shared","-fPIC","-fno-strict-aliasing",*flags,str(c),"-o",str(so)]);f=C.CDLL(str(so)).polynomial_calc;f.argtypes=[C.c_void_p,C.c_int32];f.restype=C.c_int32;refs.append(f)
 def compile(b,l):
    o=d/(l+".o");o.write_bytes(subprocess.check_output([str(cc)],input=b,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),"n"+str(i)) for i,p in enumerate(paths)]
 assert sha(objs[2].read_bytes())=="26e2a6f7847b7249c9fcf9f0a653f58e205b22f98d1940af5637e07268ad2fff"
 rel=subprocess.check_output(["readelf","-Wr",str(objs[-1])],text=True)
 names=[l.split()[-1] for l in subprocess.check_output(["nm","-u",str(objs[-1])],text=True).splitlines()];counts={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in rel.splitlines()) for n in names};assert len(counts)==3 and all(x==1 for x in counts.values())
 def link(label,oo,ok=True):
    so=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:
      f=C.CDLL(str(so)).native_linux_polynomial_calc32_linked_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
 link("missing_mf",objs[:2]+objs[-1:],False);link("missing_s",[objs[0],objs[2],objs[3]],False);libs=[link("forward",objs),link("reverse",objs[::-1])]
 def payload(row):
    x,total,terms=row;return struct.pack("<2i",x,total)+b"".join(struct.pack("<I3i",*t) for t in terms)
 def call(f,row,il=None,ol=4,skew=0):
    p=payload(row);orig=b"L"*16+p+b"R"*32;i=C.create_string_buffer(orig);sent=b"S"*40;o=C.create_string_buffer(sent);pos=8+skew
    st=f(C.addressof(i)+16,len(p) if il is None else il,C.addressof(o)+pos,ol)
    assert i.raw==orig+b"\0"
    if st:assert o.raw==sent+b"\0";return st,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+4:]==sent[pos+4:]+b"\0";return st,struct.unpack_from("<i",o.raw,pos)[0]
 strictrows=0;ubrows=0;rounddiff=0;digest=hashlib.sha256();target_rows=[]
 for i,row in enumerate(rows):
    status,exp=model(*row)
    assert all(call(f,row,skew=i%8)==(status,exp) for f in libs),(row,status,exp)
    if status==0:
       p=C.create_string_buffer(payload(row)[4:]);assert all(f(p,row[0])==exp for f in refs),(row,exp)
       strictrows+=1
       if i<len(small):rounddiff+=ideal(*row)!=exp
       if i%13==0 or row in special:target_rows.append((*row,exp))
    else:ubrows+=1
    digest.update(payload(row)+struct.pack("<Q",status)+struct.pack("<i",0 if exp is None else exp))
 malformed=[(1,1,()),(1,1,((65,1,1,1),(0,1,0,1))),(1,1,((1,1,1,1),)),(1,1,((0,1,0,1),(0,1,0,1))),(1,1,tuple([(1,1,1,1)]*64+[(0,0,0,1)]))]
 rejects=0
 for f in libs:
    for row in malformed:assert call(f,row)==(ERR,None);rejects+=1
    row=(3,1,((1,2,3,4),(0,1,0,1)))
    for il in [0,1,8,23,24,39,41,1033]:
      for ol in [0,1,3,5,8]:assert call(f,row,il=il,ol=ol)==(ERR,None);rejects+=1
 # Actual isolated original C strict UB controls; the numeric descriptor is local to reference.
 controls=[]
 for row in special[:7]:
    assert model(*row)==(ERANGE,None)
    rr=subprocess.run([sys.executable,"-c","import ctypes,sys; f=ctypes.CDLL(sys.argv[1]).polynomial_calc;f.argtypes=[ctypes.c_void_p,ctypes.c_int32];f.restype=ctypes.c_int32;b=ctypes.create_string_buffer(bytes.fromhex(sys.argv[2]));print(f(b,int(sys.argv[3])))",str(d/"c2.so"),payload(row)[4:].hex(),str(row[0])],capture_output=True,text=True)
    assert rr.returncode!=0 and "runtime error" in rr.stderr;controls.append(rr.stderr.split("runtime error:",1)[1].strip())
 # Caller and provider mutants; actual semantic tripwires, old qualified provider remains frozen.
 sm=src.read_text();mut=compile(sm.replace("sum:i32 = int.add.wrap(ns,nv)","sum:i32 = int.sub.wrap(ns,nv)",1).encode(),"mut")
 f=link("bad",objs[:3]+[mut]);assert call(f,(3,1,((2,1,2,1),(0,0,0,1))))!=(0,1)
 mp=mf.read_text();p=mp.replace("out:i32 = int.add.wrap(qp,div)","out:i32 = int.sub.wrap(qp,div)",1);assert p!=mp
 m=compile(p.encode(),"provider_mut");bad=link("bad_provider",objs[:2]+[m,objs[-1]])
 assert call(bad,(3,1,((1,1,2,1),(0,0,0,1))))!=(0,1)
 # True i386 original body and header with actual long32 descriptor, all strict-defined fixtures.
 table=[]
 for x,total,terms,exp in target_rows:
    table.append('{'+str(x)+','+str(exp)+',{'+str(total)+',{'+','.join('{'+','.join(map(str,t))+'}' for t in terms)+'}}},')
 target=base+ht+body+'''\n_Static_assert(sizeof(long)==4 && sizeof(void*)==4,"true i386");
struct desc {long total;struct polynomial_term terms[64];};
struct row {long x,result;struct desc p;};
static const struct row rows[]={
'''+ '\n'.join(table)+'''};
static int all(void){for(unsigned int i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row *p=&rows[i];if(polynomial_calc((const struct polynomial*)&p->p,p->x)!=p->result)return 1;}return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 profiles=[]
 for name,flags in [("O0",["-O0"]),("O2",["-O2"]),("bad",["-O2"])]:
    p=d/(name+".c");p.write_text(target if name!="bad" else target.replace("!=p->result","!=p->result+1",1));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-strict-aliasing","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(p),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-2000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    rr=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert rr.returncode==(1 if name=="bad" else 0),rr
    profiles.append({"name":name,"qemu_exit":rr.returncode,"actual_elf_sha256":sha(exe.read_bytes()),"rows":len(target_rows)})
 print(json.dumps({"source_original_blob":{p.name:blob(p.read_bytes()) for p in (original,header,math_h)},"source_hia_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"typed_plt32":counts,"rows":len(rows),"strict_defined_rows":strictrows,"original_undefined_no_write_rows_per_link":ubrows,"malformed_no_write_calls":rejects,"original_vs_ideal_rounding_differences_small":rounddiff,"strict_origin_ubsan_failures":controls,"compiled_caller_and_provider_mutants_detected":2,"missing_provider_rejections":2,"transcript_sha256":digest.hexdigest(),"true_i386_original_c":{"qemu_sha256":sha(qemu.read_bytes()),"same_corpus_hia_rows":len(target_rows),"profiles":profiles},"scope":"ordinary pure polynomial numeric projection, max64 terms/degrees, exact little-endian copied descriptor and no-write strict UB/shape refusal. Host mechanical long32 C projection plus real i386 exact original body/header target, both kernel-style -fno-strict-aliasing for copied flexible descriptor fixture. No actual kernel or PVT/temperature/device use. HIA x86-64 only."},indent=2,sort_keys=True))
