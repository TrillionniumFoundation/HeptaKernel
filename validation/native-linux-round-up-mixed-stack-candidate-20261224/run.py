#!/usr/bin/env python3
"""Original mixed __KERNEL_DIV_ROUND_UP and independent value stack candidate."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile,struct
P=pathlib.Path
h,src,root,promotion,cc=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="565f309b9df8b158b8c5f91ccec25b55e957480d"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
candidate,normsrc,prior=map(P,sys.argv[6:9]);assert blob(prior.read_bytes())=="cacc06e0a6faaf358c6baad83b6529fcacfa5627";historical=json.loads(prior.read_bytes())
assert blob(normsrc.read_bytes())=="7e72929ecf99fe01eac6e222a7ab623d22465333"

T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1
def norm(k,v):
 w=8<<(k&3);v=v&((1<<w)-1)
 return v-(1<<w) if k>=4 and v>>(w-1) else v
def trunc(x,y):return (abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1)
def common(a,b):
 if 3 in (a,b):return 3
 if 7 in (a,b):return 7
 if 2 in (a,b):return 2
 return 6
def model(a,b,x,y):
 x,y=norm(a,x),norm(b,y);k=common(a,b)
 outside=int(x<0 or y<0)*2
 if y==0:return outside|8,0
 xx,dd=map(lambda q:norm(k,q),(x,y))
 total=xx+dd;nsum=norm(k,total)
 raw=nsum-1;num=norm(k,raw)
 ov=4 if k>=4 and (total!=nsum or raw!=num) else 0
 w=8<<(k&3);bad=8 if k>=4 and num==-(1<<(w-1)) and dd==-1 else 0
 return outside|ov|bad,0 if bad else trunc(num,dd)&M

base="#include <stdint.h>\n#include <stdbool.h>\n"+h.read_text()
for a,b in itertools.product(range(8),repeat=2):
    ta,tb=T[a],T[b];out=T[common(a,b)]
    base+=f"uint64_t r_{a}_{b}(uint64_t x,uint64_t y){{{ta} a=({ta})x;{tb} b=({tb})y;_Static_assert(__builtin_types_compatible_p(typeof(__KERNEL_DIV_ROUND_UP(a,b)),{out}),\"usual conversions\");return (uint64_t)__KERNEL_DIV_ROUND_UP(a,b);}}\n"
paths=[root/"src/linux_math64_div_scalar_v1.hepta",root/"src/linux_integer_overflow_scalar_v1.hepta",root/"src/linux_wide_product_scalar_v1.hepta",promotion,src]
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0","-fwrapv"],["-O2","-fwrapv"],["-O2","-fwrapv","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    out=d/f"c{i}.so";r=subprocess.run(["gcc","-std=gnu11","-shared","-fPIC",*flags,str(c),"-o",str(out)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-1000:];refs.append(C.CDLL(str(out)))
 def compile(s,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=s,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),str(i)) for i,p in enumerate(paths)]
 assert sha(objs[0].read_bytes())=="2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f"
 assert sha(objs[2].read_bytes())=="ad4cf63b8d9a345449651b9f1c1d15796bd653480d2cf8c9bd27d23105c30f33"
 names=["native_linux_div64_u64_scalar_v1","native_linux_div64_s64_scalar_v1","native_linux_integer_normalize_v1","native_linux_integer_common_kind_v1","native_linux_integer_negative_v1","native_linux_integer_addsub_wrap_v1","native_linux_integer_addsub_signed_overflow_v1","native_linux_integer_division_min_overflow_v1","native_linux_bool_to_u64_v1"]
 rel=subprocess.check_output(["readelf","-Wr",str(objs[4])],text=True)
 counts={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in rel.splitlines()) for n in names};assert list(counts.values())==[1,1,12,2,2,4,2,1,3]
 assert sha(objs[3].read_bytes())=="1df3c2cbbca662e92cb3aa5420867708ab61b64630d27f9421447ee8d52b1fa7"
 def link(label,oo,ok=True):
    o=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(o),*map(str,oo)],capture_output=True)
    assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(o))
 for i in range(4):link("missing"+str(i),objs[:i]+objs[i+1:],False)
 libs=[link("forward",objs),link("reverse",objs[::-1])]
 assert {p.name:blob(p.read_bytes()) for p in paths}==historical["source_blob"]
 assert {p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)}==historical["object_sha256"]
 can=compile(candidate.read_bytes(),"candidate");can2=compile(candidate.read_bytes(),"candidate-cold");assert can.read_bytes()==can2.read_bytes() and sha(can.read_bytes())=="2fbc5bb686e55f778e6fbcaa2ce68ab43b2bbd1b3709d46a4f64cdefc840372f"
 normobj=compile(normsrc.read_bytes(),"norm-new");assert sha(normobj.read_bytes())=="7c659d818ea188a1ccca8e0d91d5c4c6e8d1deacec549b2afe13dc156a4ced0f"
 nobs=objs[:3]+[normobj,can]
 for j in range(4):link("new-missing"+str(j),nobs[:j]+nobs[j+1:],False)
 libs.extend([link("new-forward",nobs),link("new-reverse",nobs[::-1])])
 oldpre=src.read_bytes().split(b"fn native_linux_round_up_mixed_kernel_value_v1",1)[0];cpre=candidate.read_bytes().split(b"fn native_linux_round_up_mixed_kernel_value_v1",1)[0];assert oldpre==cpre

 def fn(l,n,args):
    f=getattr(l,n);f.argtypes=[C.c_uint64]*args;f.restype=C.c_uint64;return f
 ns=["native_linux_round_up_mixed_flags_v1","native_linux_round_up_mixed_kernel_value_v1"]
 funcs=[[fn(l,n,4) for n in ns] for l in libs]
 raw=candidate.read_text()
 marker="fn native_linux_round_up_mixed_kernel_value_v1";before,after=raw.split(marker,1)
 newcontrols=[]
 for i,(find,repl,args) in enumerate([
  ('sum:u64 = int.add.wrap(nx,nd)','sum:u64 = int.sub.wrap(nx,nd)',(7,7,6,3)),
  ('dec:u64 = int.sub.wrap(sum,one)','dec:u64 = int.add.wrap(sum,one)',(7,7,6,3)),
  ('num:u64 = call(common,dec) {"function":"native_linux_integer_normalize_v1"}','num:u64 = bit.or(dec,dec)',(6,6,2**31-1,2)),
  ('branch dz refuse() prepare(nxk,ndk,xx,dd)','branch dz prepare(nxk,ndk,xx,dd) refuse()',(7,7,6,3)),
  ('branch signed signeddiv(qn,qd) unsigneddiv(qn,qd)','branch signed unsigneddiv(qn,qd) signeddiv(qn,qd)',(7,7,M-4,2)),
 ]):
  assert after.count(find)==1,(i,find);want=model(*args)[1]
  mu=compile((before+marker+after.replace(find,repl,1)).encode(),"newmut"+str(i));f=fn(link("newmutlib"+str(i),nobs[:4]+[mu]),ns[1],4);got=f(*args);assert got!=want,(i,got,want)
  newcontrols.append(dict(expected=want,actual=got))
 newrel=subprocess.check_output(["readelf","-Wr",str(can)],text=True);newplt={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in newrel.splitlines()) for n in names};assert all(newplt.values())

 rng=random.Random(43123);rows=0;vrows=0;strictrows=0;docrows=0;overflows=0;baddiv=0;mathrows=0;mathdiff=0;digest=hashlib.sha256();corpus=[]
 for a,b in itertools.product(range(8),repeat=2):
    def edges(k):
        w=8<<(k&3);m=(1<<w)-1
        return [0,1,2,3,7,15,1<<(w-1),(1<<(w-1))-1,(1<<(w-1))+1,m,m-1,2**64-1,2**63]
    pairs=list(itertools.product(edges(a),edges(b)))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1400)]
    orig=[fn(l,f"r_{a}_{b}",2) for l in refs]
    for x,y in pairs:
       flags,exp=model(a,b,x,y)
       for fs in funcs:assert [f(a,b,x,y) for f in fs]==[flags,exp],(a,b,x,y,flags,exp)
       if not(flags&8):
         assert all(f(x,y)==exp for f in orig[:3]),(a,b,x,y,flags,exp)
         vrows+=1
         if not(flags&4):assert orig[3](x,y)==exp;strictrows+=1
       docrows+=bool(flags&2);overflows+=bool(flags&4);baddiv+=bool(flags&8);rows+=1
       nx,ny=norm(a,x),norm(b,y)
       if nx>=0 and ny>0 and not(flags&8):
         mathrows+=1;mathdiff+=exp!=((nx+ny-1)//ny)
       digest.update(f"{a},{b},{x},{y},{flags},{exp}\n".encode());corpus.append(struct.pack("<6Q",a,b,x,y,flags,exp))
 for a,b,x,y in [(8,0,0,1),(0,8,0,1),(M,0,0,1),(0,M,0,1)]:
    assert all([f(a,b,x,y) for f in fs]==[1,0] for fs in funcs)
 ub=[]
 for name,x,y in [("r_7_7",2**63-1,2),("r_6_6",2**31-1,2),("r_7_7",2**63+1,M),("r_6_6",2**31+1,2**32-1),("r_0_0",1,0)]:
    r=subprocess.run([sys.executable,"-c","import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.argtypes=[ctypes.c_uint64]*2;f.restype=ctypes.c_uint64;print(f(int(sys.argv[3]),int(sys.argv[4])))",str(d/"c3.so"),name,str(x),str(y)],capture_output=True,text=True)
    assert r.returncode!=0 and "runtime error" in r.stderr,(name,x,y,r)
    ub.append({"symbol":name,"diagnostic":r.stderr.split("runtime error:",1)[1].strip()})
 controls=[]
 for i,(find,repl,args,expected,fn_index) in enumerate([
      ('minus:bool = const() {"value":false}','minus:bool = const() {"value":true}',(7,7,6,3),2,1),
      ("ov:bool = bool.or(ov1,ov2)","ov:bool = bool.and(ov1,ov2)",(6,6,2**31-1,2),4,0),
      ("outside:bool = bool.or(xn,dn)","outside:bool = bool.and(xn,dn)",(4,4,255,1),2,0)]):
    text=src.read_text();assert find in text
    mut=compile(text.replace(find,repl).encode(),"m"+str(i))
    l=link("mut"+str(i),objs[:4]+[mut]);actual=fn(l,ns[fn_index],4)(*args)
    assert actual!=expected,(find,actual,expected)
    controls.append({"operation":ns[fn_index],"expected":expected,"actual":actual})
 report={"original_blob":blob(h.read_bytes()),"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"source_sha256":{p.name:sha(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"actual_cross_import_plt32":counts,"rows":rows,"kernel_defined_rows":vrows,"strict_defined_rows":strictrows,"mathematical_nonnegative_ceil_domain_outside_rows":docrows,"mathematical_ceil_domain_rows":mathrows,"actual_c_vs_ideal_ceil_disagreements":mathdiff,"strict_intermediate_overflow_rows":overflows,"division_undefined_rows":baddiv,"invalid_kind_controls":4,"strict_origin_ubsan_controls":ub,"compiled_mutants":controls,"missing_provider_rejections":4,"transcript_sha256":digest.hexdigest(),"scope":"actual original UAPI __KERNEL_DIV_ROUND_UP 64 combinations of u/s8/16/32/64, usual C arithmetic conversions checked by real static assertions; bit1 outside nonnegative mathematical ceiling domain (not an original documented restriction), preserve separately observed C machine behavior; bit2 either ordered intermediate signed wrap only kernel profile; bit3 invalid division refuses value 0; bit0 invalid type. No real address or allocation." }
 for k in ("rows","kernel_defined_rows","strict_defined_rows","mathematical_nonnegative_ceil_domain_outside_rows","mathematical_ceil_domain_rows","actual_c_vs_ideal_ceil_disagreements","strict_intermediate_overflow_rows","division_undefined_rows","transcript_sha256"):assert report[k]==historical[k],k
 report.update(candidate_source_blob=blob(candidate.read_bytes()),candidate_source_sha256=sha(candidate.read_bytes()),candidate_object_sha256=sha(can.read_bytes()),candidate_cold_identical=True,flags_source_prefix_exact=True,new_actual_import_PLT32=newplt,new_compiled_mutants=newcontrols,new_missing_provider_rejections=4,candidate_native_rows=2*rows,candidate_native_orders=2,old_native_orders=2,normalize_object_sha256=sha(normobj.read_bytes()),scope="Original supplied mixed integer numerical values only, exact original flags source retained and candidate independent value path; no real address, allocation or kernel state.")
 if len(sys.argv)==10:
  cp=P(sys.argv[9]);assert not cp.exists();data=b"".join(corpus);assert len(data)==rows*48;cp.write_bytes(data);report["caller_corpus"]=dict(bytes=len(data),sha256=sha(data))
 print(json.dumps(report,indent=2,sort_keys=True))
