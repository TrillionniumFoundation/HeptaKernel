#!/usr/bin/env python3
"""Original compatible copied integer min/max/clamp plus candidate compact value path."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile,struct
P=pathlib.Path
header,compiler_h,root,src,cc,qemu=map(P,sys.argv[1:7]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(header.read_bytes())=="a0158db54a04117d2ce8a72f22dafc4df8299c3a"
assert blob(compiler_h.read_bytes())=="cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
candidate,normsrc,prior=map(P,sys.argv[7:10]);assert blob(prior.read_bytes())=="b5fa0093d93c5701752f2b480e1372b1c8b1425d";historical=json.loads(prior.read_bytes())
assert blob(normsrc.read_bytes())=="7e72929ecf99fe01eac6e222a7ab623d22465333"

T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool"];M=2**64-1
def tc(k):return 3 if k in (0,1,8) else 1 if k<4 else 2
def norm(k,v):
 if k==8:return int(bool(v))
 w=8<<(k&3);v&=(1<<w)-1
 return v-(1<<w) if k>=4 and v>>(w-1) else v
def common(a,b):
 if 3 in (a,b):return 3
 if 7 in (a,b):return 7
 if 2 in (a,b):return 2
 return 6
def less(a,b,x,y):
 k=common(a,b);return norm(k,x)<norm(k,y)
def choose(a,b,x,y,max_):
 k=common(a,b);take=less(b,a,y,x) if max_ else less(a,b,x,y)
 return norm(k,x if take else y)
def model(mode,a,b,c,x,y,z):
 if not(0<=mode<=5 and 0<=a<=8 and 0<=b<=8):return 1,0
 pair=mode in (0,1,5)
 if not pair and not 0<=c<=8:return 1,0
 if tc(a)&tc(b)&(3 if pair else tc(c))==0:return 2,0
 x,y=norm(a,x),norm(b,y)
 if pair:
    if mode==5:r=norm(common(a,b),y if x==0 else x if y==0 else choose(a,b,x,y,False))
    else:r=choose(a,b,x,y,mode==1)
 else:
    z=norm(c,z)
    if mode in (2,3):
      ik=common(b,c);inner=choose(b,c,y,z,mode==3);r=choose(a,ik,x,inner,mode==3)
    else:
      selected=z if not less(a,c,x,z) else y if not less(b,a,y,x) else x
      r=norm(common(common(a,b),c),selected)
 return 0,r&M
h=compiler_h.read_text()
def macro(n):
 out=[]
 for l in h[h.index("#define "+n+"("):].splitlines():
    out.append(l)
    if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
base='#include <stdint.h>\n#include <stdbool.h>\n#include "minmax.h"\n'
for i,t in enumerate(T):base+=f"uint64_t mask_{i}(uint64_t x){{{t} a=({t})x;return __sign_use(a);}}\n"
pairs=[];triples=[]
for a,b in itertools.product(range(9),repeat=2):
 if tc(a)&tc(b)==0:continue
 na=f"p_{a}_{b}";pairs.append((a,b,na))
 base+=f"uint64_t {na}(uint64_t mode,uint64_t x,uint64_t y,uint64_t z){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;switch(mode){{case 0:return (uint64_t)min(a,b);case 1:return (uint64_t)max(a,b);default:return (uint64_t)min_not_zero(a,b);}}}}\n"
for a,b,c in itertools.product(range(9),repeat=3):
 if tc(a)&tc(b)&tc(c)==0:continue
 na=f"t_{a}_{b}_{c}";triples.append((a,b,c,na))
 base+=f"uint64_t {na}(uint64_t mode,uint64_t x,uint64_t y,uint64_t z){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;{T[c]} c=({T[c]})z;switch(mode){{case 2:return (uint64_t)min3(a,b,c);case 3:return (uint64_t)max3(a,b,c);default:return (uint64_t)clamp(a,b,c);}}}}\n"
paths=[root/"src/linux_integer_overflow_scalar_v1.hepta",root/"src/linux_wide_product_scalar_v1.hepta",root/"src/linux_integer_promotion_scalar_v1.hepta",src]
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/"linux").mkdir();(d/"minmax.h").write_bytes(header.read_bytes())
 (d/"linux/compiler.h").write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
 (d/"linux/types.h").write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n")
 (d/"linux/const.h").write_text("")
 (d/"linux/build_bug.h").write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
 c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0"],["-O2"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    so=d/f"c{i}.so";r=subprocess.run(["gcc","-std=gnu2x","-shared","-fPIC","-I",str(d),*flags,str(c),"-o",str(so)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-1500:];refs.append(C.CDLL(str(so)))
 def f(l,n,k):
    z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 for k in range(9):
    for l in refs:
      z=f(l,f"mask_{k}",1)
      for x in (0,1,127,128,255,2**31,M):assert z(x)==tc(k),(k,x,z(x),tc(k))
 def compile(b,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=b,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),"n"+str(i)) for i,p in enumerate(paths)]
 assert sha(objs[2].read_bytes())=="1df3c2cbbca662e92cb3aa5420867708ab61b64630d27f9421447ee8d52b1fa7"
 rel=subprocess.check_output(["readelf","-Wr",str(objs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(["nm","-u",str(objs[-1])],text=True).splitlines()]
 counts={n:sum("R_X86_64_PLT32" in l and re.search(r"\b"+n+r"\b",l)!=None for l in rel.splitlines()) for n in imports};assert len(counts)==2 and all(v>0 for v in counts.values())
 def link(label,oo,ok=True):
    so=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 for i in range(3):link("missing"+str(i),objs[:i]+objs[i+1:],False)
 libs=[link("forward",objs),link("reverse",objs[::-1])]
 assert {p.name:blob(p.read_bytes()) for p in paths}==historical["source_blob"]
 assert {p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)}==historical["object_sha256"]
 can=compile(candidate.read_bytes(),"candidate");can2=compile(candidate.read_bytes(),"candidate-cold");assert can.read_bytes()==can2.read_bytes() and sha(can.read_bytes())=="385e16d0750770c34b29b8bab518c67e7fcf0575d7a8491d57c51c677205c518"
 normobj=compile(normsrc.read_bytes(),"new-normalize");assert sha(normobj.read_bytes())=="7c659d818ea188a1ccca8e0d91d5c4c6e8d1deacec549b2afe13dc156a4ced0f"
 nobs=objs[:2]+[normobj,can]
 for i in range(3):link("newmissing"+str(i),nobs[:i]+nobs[i+1:],False)
 libs.extend([link("newforward",nobs),link("newreverse",nobs[::-1])])
 assert src.read_bytes().split(b"fn native_linux_minmax_mixed_value_v1",1)[0]==candidate.read_bytes().split(b"fn native_linux_minmax_mixed_value_v1",1)[0]

 fs=[[f(l,"native_linux_minmax_mixed_flags_v1",4),f(l,"native_linux_minmax_mixed_value_v1",5)] for l in libs]
 # All packed type codes, including malformed individual kinds, and pair
 # modes where the third nibble is deliberately ignored.
 packed_checks=0
 for mode in range(7):
  for code in range(4096):
   a=code&15;b=(code>>4)&15;c=(code>>8)&15
   rawvals=(M,2**63,1)
   want=model(mode,a,b,c,*rawvals)[1]
   assert all(V(mode,code,*rawvals)==want for F,V in fs),(mode,code,want)
   packed_checks+=1
 # Independently check finite common signedness and normalization identity
 # over all compatible declared kinds and promoted inner results at extremes.
 kind_proofs=0
 for a,b in itertools.product(range(9),repeat=2):
  pred=3 not in (a,b) and (7 in (a,b) or 2 not in (a,b));assert pred==(common(a,b)>=4)
  if not tc(a)&tc(b):continue
  for v in (0,1,127,128,255,65535,2**31-1,2**31,2**63-1,2**63,M):
   for k in (a,b):assert norm(common(a,b),norm(k,v))&M==norm(k,v)&M
  kind_proofs+=1
 for a,b,c in itertools.product(range(9),repeat=3):
  if not tc(a)&tc(b)&tc(c):continue
  ik=common(b,c);fk=common(a,ik)
  for v in (0,1,127,128,255,65535,2**31-1,2**31,2**63-1,2**63,M):
   for k in (b,c):assert norm(fk,norm(ik,norm(k,v)))&M==norm(ik,norm(k,v))&M
   assert norm(fk,norm(a,v))&M==norm(a,v)&M
  kind_proofs+=1
 raw=candidate.read_text();newcontrols=[]
 for i,(find,repl,args,where) in enumerate([
  ('bu:u64 = const() {"value":65264}','bu:u64 = const() {"value":65535}',(0,2|(3<<4),5,3,0),"valid"),
  ('signed:bool = bool.and(no3,either)','signed:bool = bool.or(no3,either)',(0,3|(3<<4),2**63,1,0),"choose"),
  ('branch signed signedroute(high,shift) unsignedroute(high,shift)','branch signed unsignedroute(high,shift) signedroute(high,shift)',(0,4|(4<<4),255,1,0),"norm"),
  ('branch pair admit(xy,valid_mode) admit(xyz,valid_mode)','branch pair admit(xyz,valid_mode) admit(xyz,valid_mode)',(0,15<<8,1,2,0),"valid"),
  ('branch iszero done(z) done(one)','branch iszero done(one) done(z)',(1,8,2,0,0),"norm"),
  ('lt:bool = compare.lt(si,sj)','lt:bool = compare.lt(sj,si)',(0,4|(4<<4),1,2,0),"choose"),
 ]):
  marker={"valid":"fn minmix_value_valid(","choose":"fn minmix_choose(","norm":"fn minmix_normalize("}[where];pre,rest=raw.split(marker,1);end=rest.find("\nend\n");assert end!=-1;body,tail=rest[:end],rest[end:]
  assert body.count(find)==1,(i,find);code=args[1];want=model(args[0],code&15,(code>>4)&15,(code>>8)&15,*args[2:])[1]
  mod=compile((pre+marker+body.replace(find,repl,1)+tail).encode(),"newmut"+str(i));got=f(link("newmutlib"+str(i),nobs[:3]+[mod]),"native_linux_minmax_mixed_value_v1",5)(*args);assert got!=want,(i,got,want)
  newcontrols.append(dict(expected=want,actual=got))
 newrel=subprocess.check_output(["readelf","-Wr",str(can)],text=True);newimports=[l.split()[-1] for l in subprocess.check_output(["nm","-u",str(can)],text=True).splitlines()];newplt={n:sum("R_X86_64_PLT32" in l and re.search(r"\b"+n+r"\b",l)!=None for l in newrel.splitlines()) for n in newimports};assert len(newplt)==2 and all(newplt.values())

 rng=random.Random(932);digest=hashlib.sha256();rows=0;flags_rows=0;inverted=0;target_rows=[];corpus=[]
 pmap={(a,b):n for a,b,n in pairs};tmap={(a,b,c):n for a,b,c,n in triples};names=[]
 for a,b in itertools.product(range(9),repeat=2):
    for c in [0,8,15]:
      code=a|(b<<4)|(c<<8)
      for mode in [0,1,5]:
        expected=0 if (a,b) in pmap else 2
        for F,V in fs:assert F(mode,a,b,c)==expected
        if expected:assert all(V(mode,code,1,2,3)==0 for F,V in fs)
        flags_rows+=1
 for a,b,c in itertools.product(range(9),repeat=3):
    for mode in [2,3,4]:
       expected=0 if (a,b,c) in tmap else 2
       for F,V in fs:assert F(mode,a,b,c)==expected
       if expected:assert all(V(mode,a|(b<<4)|(c<<8),1,2,3)==0 for F,V in fs)
       flags_rows+=1
 for a,b,c,name,modes in [(a,b,0,n,(0,1,5)) for a,b,n in pairs]+[(a,b,c,n,(2,3,4)) for a,b,c,n in triples]:
    idx=len(names);names.append(name);code=a|(b<<4)|(c<<8)
    edge=[0,1,2,127,128,255,256,65535,2**31-1,2**31,2**63,M]
    sample=[(x,edge[(i+j)%12],edge[(i+2*j)%12]) for i,x in enumerate(edge) for j in range(3)]
    sample += [(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(48)]
    orig=[f(l,name,4) for l in refs]
    for i,(x,y,z) in enumerate(sample):
       for mode in modes:
          flag,exp=model(mode,a,b,c,x,y,z);assert flag==0
          assert all(F(mode,a,b,c)==0 and V(mode,code,x,y,z)==exp for F,V in fs),(name,mode,x,y,z,exp)
          assert all(v(mode,x,y,z)==exp for v in orig),(name,mode,x,y,z,exp)
          inverted+=mode==4 and less(c,b,norm(c,z),norm(b,y));rows+=1
          digest.update(f"{mode},{a},{b},{c},{x},{y},{z},{exp}\n".encode());corpus.append(struct.pack("<9Q",mode,a,b,c,x,y,z,flag,exp))
          if i%28==0:target_rows.append((idx,mode,x,y,z,exp))
 neg=[]
 for code in ["int bad(int a,unsigned int b){return min(a,b);}","int bad(int a,unsigned long b,int c){return clamp(a,b,c);}", "int bad(int a){return clamp(a,9,2);}"]:
    p=d/"bad.c";p.write_text('#include "minmax.h"\n'+code)
    r=subprocess.run(["gcc","-std=gnu2x","-O2","-I",str(d),"-c",str(p),"-o",str(d/"bad.o")],capture_output=True,text=True)
    assert r.returncode!=0 and ("signedness error" in r.stderr or "greater than high limit" in r.stderr),r.stderr
    neg.append(code)
 for F,V in fs:
    assert F(6,0,0,0)==1 and F(0,9,0,0)==1 and F(3,0,0,9)==1
    assert V(0,4096,1,2,3)==0
 controls=[]
 for i,(find,repl,name,args,e) in enumerate([
    ('three:u64 = const() {"value":3}\n  ret(three)','three:u64 = const() {"value":1}\n  ret(three)',"native_linux_minmax_mixed_flags_v1",(0,0,4,0),0),
    ("branch lesshi clamp_lo(hk1,hk2,ha,hb,final_kind) finish(final_kind,hc)","branch lesshi finish(final_kind,hc) clamp_lo(hk1,hk2,ha,hb,final_kind)","native_linux_minmax_mixed_value_v1",(4,0,20,3,7),7)]):
      text=src.read_text();assert find in text;mod=compile(text.replace(find,repl,1).encode(),"mut"+str(i));l=link("bad"+str(i),objs[:3]+[mod]);actual=f(l,name,len(args))(*args);assert actual!=e
      controls.append({"symbol":name,"expected":e,"actual":actual})
 # Actual i386 C selected rows spanning every admitted declared-type tuple.
 target=base+"\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,\"true i386\");\n"
 target+="typedef uint64_t(*fn)(uint64_t,uint64_t,uint64_t,uint64_t);static fn dispatch[]={"+",".join(names)+"};\n"
 target+="struct row {uint32_t idx,mode;uint64_t x,y,z,value;};static const struct row rows[]={\n"+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(r))+'},\n' for r in target_rows)+'};\n'
 target+='''
static int all(void){for(uint32_t i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row*p=&rows[i];if(dispatch[p->idx](p->mode,p->x,p->y,p->z)!=p->value)return 1;}return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 prof=[]
 for name,flags in [("O2",["-O2"]),("bad",["-O2"])]:
    p=d/(name+".c");p.write_text(target if name!="bad" else target.replace("!=p->value","!=p->value+1ULL",1));exe=d/name
    rr=subprocess.run(["gcc","-m32","-std=gnu2x","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start","-I",str(d),*flags,str(p),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-1500:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    rr=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert rr.returncode==(1 if name=="bad" else 0)
    prof.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":rr.returncode,"rows":len(target_rows)})
 report={"original_blob":blob(header.read_bytes()),"compiler_header_blob":blob(compiler_h.read_bytes()),"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"actual_typed_plt32":counts,"compatible_pair_type_tuples":len(pairs),"compatible_triple_type_tuples":len(triples),"rows":rows,"type_status_checks":flags_rows,"inverted_dynamic_clamp_rows":inverted,"compiletime_gate_shim_negative_controls":neg,"compiled_mutants":controls,"missing_provider_rejections":3,"transcript_sha256":digest.hexdigest(),"actual_i386":{"qemu_sha256":sha(qemu.read_bytes()),"same_corpus_hia_rows":len(target_rows),"represented_admitted_type_tuples":len({r[0] for r in target_rows}),"profiles":prof},"scope":"original MINMAX macros with declared variable integer types only, unsigned small/Bools compatible with either class, signed variable class separate, ordinary C usual promotions and dynamic reversed clamp precedence. Type masks observed from actual original __sign_use with compiler gate shim, not full static-constant nonneg/typechecking or array/pointer semantics; packed type code 12bit, no actual addresses. Real i386 C and x86-64 HIA value only." }
 for k in ("compatible_pair_type_tuples","compatible_triple_type_tuples","rows","type_status_checks","inverted_dynamic_clamp_rows","transcript_sha256"):assert report[k]==historical[k],k
 assert report["actual_i386"]["same_corpus_hia_rows"]==historical["actual_i386"]["same_corpus_hia_rows"]
 report.update(candidate_source_blob=blob(candidate.read_bytes()),candidate_source_sha256=sha(candidate.read_bytes()),candidate_object_sha256=sha(can.read_bytes()),candidate_cold_identical=True,flags_source_prefix_exact=True,packed_code_checks=packed_checks,compatible_kind_invariant_checks=kind_proofs,new_actual_import_PLT32=newplt,new_compiled_mutants=newcontrols,new_missing_provider_rejections=3,candidate_native_rows=2*rows,candidate_native_orders=2,old_native_orders=2,normalize_object_sha256=sha(normobj.read_bytes()),scope="Original supplied compatible ordinary numeric tuple values only, exact original flags source retained; independent compact value type check, normalization and selection. Original C true i386 only, no actual kernel or live state.")
 if len(sys.argv)==11:
  cp=P(sys.argv[10]);assert not cp.exists();data=b"".join(corpus);assert len(data)==rows*72;cp.write_bytes(data);report["caller_corpus"]=dict(bytes=len(data),sha256=sha(data))
 print(json.dumps(report,indent=2,sort_keys=True))
