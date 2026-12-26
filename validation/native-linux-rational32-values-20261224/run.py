#!/usr/bin/env python3
"""Actual original 32-bit-owner rational C behavior and independent packed HIA value."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
original,src,cc,qemu=map(P,sys.argv[1:5]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(original.read_bytes())=="d2c34e629ee1d246548dd84f276852e237e10a1b"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
M=2**32-1
text=original.read_text();body=text[text.index('void rational_best_approximation('):text.index('\nEXPORT_SYMBOL(rational_best_approximation)')]
base='#include <stdint.h>\n#define ULONG_MAX UINT32_MAX\n#define min(a,b) ((a)<(b)?(a):(b))\n'
def model(n,d,mn,md):
 older=(0,1);newer=(1,0)
 while d:
    a,r=divmod(n,d);cur=tuple((x+a*y)&M for x,y in zip(older,newer))
    if cur[0]>mn or cur[1]>md:
       cap=[((bound-prev)&M)//step for bound,prev,step in zip((mn,md),older,newer) if step]
       t=min(cap,default=M);double=(2*t)&M
       if newer[1]==0 or double>a or (double==a and (older[1]*d&M)>(newer[1]*r&M)):return tuple((x+t*y)&M for x,y in zip(older,newer))
       break
    older,newer=newer,cur;n,d=d,r
 return newer
def optimum(row,result):
 n,d,maxn,maxd=row;p,q=result
 assert 0<q<=maxd and p<=maxn
 error=abs(p*d-n*q)
 for den in range(1,maxd+1):
    floor=n*den//d
    for num in (min(maxn,floor),min(maxn,floor+1)):assert error*den<=abs(num*d-n*den)*q
small=list(itertools.product(range(17),range(1,17),range(11),range(1,11)))
corners=(0,1,2,3,7,31,255,65535,2**16,2**31-1,2**31,2**31+1,M-1,M)
boundary=list(itertools.product(corners,repeat=4))
rng=random.Random(0xA771032)
random_rows=[tuple(rng.getrandbits(32) for _ in range(4)) for _ in range(18000)]
narrow=[(rng.getrandbits(32),rng.getrandbits(32),rng.randrange(1<<16),rng.randrange(1<<16)) for _ in range(5000)]
fib=[1,1]
while fib[-1]+fib[-2]<=M:fib.append(fib[-1]+fib[-2])
long=[(n,d,mn,md) for n,d in zip(fib[1:],fib) for mn,md in ((1,1),(M,M),(1<<16,1<<16),(n//2,d//2),(n,d))]
special=[(1,M,1,1<<31),(1,2,0,2),(1,0,0,0),(0,0,M,M),(31415,10000,255,31)]
corpus=small+boundary+random_rows+narrow+long+special
assert model(*special[0])==(0,1) and model(*special[1])==(1,2)
with tempfile.TemporaryDirectory() as td:
 d=P(td);refs=[]
 # Host forced32 value projection mechanically changes the original unsigned long type,
 # preserving source expression/order, then true i386 exact original body independently runs below.
 c=d/"reference.c";c.write_text(base+re.sub(r"\bunsigned long\b","uint32_t",body))
 for i,flags in enumerate([["-O0"],["-O2"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    out=d/f"c{i}.so";subprocess.check_call(["gcc","-std=gnu11","-shared","-fPIC",*flags,str(c),"-o",str(out)])
    f=C.CDLL(str(out)).rational_best_approximation;f.argtypes=[C.c_uint32]*4+[C.POINTER(C.c_uint32)]*2;f.restype=None;refs.append(f)
 def native(s,label):
    obj=d/(label+".o");obj.write_bytes(subprocess.check_output([str(cc)],input=s,env={"PATH":""}));so=d/(label+".so")
    subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),str(obj)])
    f=C.CDLL(str(so)).native_linux_rational_best_approximation32_packed_v1;f.argtypes=[C.c_uint32]*4;f.restype=C.c_uint64;return f,sha(obj.read_bytes())
 fn,obj_sha=native(src.read_bytes(),"hia")
 transcript=hashlib.sha256();mathrows=0;anomalies=0
 for i,row in enumerate(corpus):
    exp=model(*row)
    packed=fn(*row);assert (packed&M,packed>>32)==exp
    for f in refs:
       n=C.c_uint32();q=C.c_uint32();f(*row,C.byref(n),C.byref(q));assert (n.value,q.value)==exp,(row,exp)
    if i<len(small):
       if row[2]==0 and exp[0]!=0:anomalies+=1
       else:optimum(row,exp);mathrows+=1
    transcript.update(struct.pack("<6I",*row,*exp))
 controls=[]
 for i,(before,after) in enumerate([("compare.lt(right,left)","compare.le(right,left)"),("int.mul.wrap(mt,two)","int.add.wrap(mt,two)"),("int.add.wrap(sn0,snprod)","int.sub.wrap(sn0,snprod)"),("compare.lt(quotient_n,kt)","compare.gt(quotient_n,kt)")]):
    s=src.read_text();assert s.count(before)==1;bad,_=native(s.replace(before,after).encode(),"m"+str(i));witness=next(row for row in small if bad(*row)!=(model(*row)[0]|model(*row)[1]<<32));controls.append({"source_change":before,"witness":witness})
 # Real i386 exact original C body. Include all special and Euclidean cases plus deterministic
 # sampled small/boundary/random rows; no libc or libgcc helper is required for unsigned long division.
 irows=list(special)+long+small[::11]+boundary[::19]+random_rows[::7]+narrow[::5]
 rows_sha=hashlib.sha256();table=[]
 for row in irows:
    exp=model(*row);assert fn(*row)==(exp[0]|exp[1]<<32)
    rows_sha.update(struct.pack("<6I",*row,*exp));table.append('{'+','.join(str(v)+'UL' for v in (*row,*exp))+'},')
 target=base+body+'''\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386 ILP32");
struct row {unsigned long n,d,mn,md,p,q;};
static const struct row rows[]={
'''+ '\n'.join(table)+'''};
static int test_all(void){
 for(unsigned long i=0;i<sizeof(rows)/sizeof(rows[0]);++i){
  unsigned long p,q;rational_best_approximation(rows[i].n,rows[i].d,rows[i].mn,rows[i].md,&p,&q);
  if(p!=rows[i].p || q!=rows[i].q)return 1;
 }
 return 0;
}
__attribute__((noreturn)) void _start(void){
 int r=test_all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();
}
'''
 profiles=[]
 for label,flags in [("O0",["-O0"]),("O2",["-O2"]),("bad",["-O2"])]:
    p=d/(label+".c");p.write_text(target if label!="bad" else target.replace("p!=rows[i].p","p!=rows[i].p+1UL",1))
    exe=d/label;r=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(p),"-o",str(exe)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-2000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    result=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert result.returncode==(1 if label=="bad" else 0)
    profiles.append({"name":label,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":result.returncode,"rows":len(irows)})
 print(json.dumps({"original_blob":blob(original.read_bytes()),"source_blob":blob(src.read_bytes()),"object_sha256":obj_sha,"host_forced32_profiles":["GCC O0","GCC O2","GCC strict UBSan"],"rows":len(corpus),"independent_small_denominator_optimum_rows":mathrows,"original_zero_max_numerator_anomaly_rows":anomalies,"wrap_witness":{"input":special[0],"actual":[0,1],"strictly_closer_admissible":[1,1<<31]},"transcript_sha256":transcript.hexdigest(),"compiled_mutants":controls,"true_i386_original_c":{"qemu_sha256":sha(qemu.read_bytes()),"same_corpus_actual_hia_rows":len(irows),"table_sha256":rows_sha.hexdigest(),"profiles":profiles},"scope":"original numerical rational_best_approximation unsigned long 32. Host forced-width projection mechanically replaces unsigned long with uint32_t; actual i386 exact original source body independently linked and executed through QEMU, with local scalar min shim, no device access or actual kernel callers. HIA x86-64 computes exact u32 values packed into u64, not an i386 HIA backend."},indent=2,sort_keys=True))
