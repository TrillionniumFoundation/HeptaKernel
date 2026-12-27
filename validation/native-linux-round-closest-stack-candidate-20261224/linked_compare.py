#!/usr/bin/env python3
"""Exact old mixed rounding transcript replay through extracted typed arithmetic provider."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
root,old,new,provider,cc=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert blob(old.read_bytes())=="9495ca33d11ebe8dd644922fdcc4da188a60b9d6"
paths=[root/"src/linux_math64_div_scalar_v1.hepta",root/"src/linux_integer_overflow_scalar_v1.hepta",root/"src/linux_wide_product_scalar_v1.hepta",old,new,provider]
with tempfile.TemporaryDirectory() as td:
 d=P(td)
 def compile(s,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=s,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),str(i)) for i,p in enumerate(paths)]
 assert sha(objs[3].read_bytes())=="87a9089e50be5b737e421c33f9dd60742f8e8841b03f09cf37e587bf318938ba"
 def rel(o):
    t=subprocess.check_output(["readelf","-Wr",str(o)],text=True)
    imports=[x.split()[-1] for x in subprocess.check_output(["nm","-u",str(o)],text=True).splitlines()]
    r={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in t.splitlines()) for n in imports}
    assert all(r.values());return r
 rc=rel(objs[4]);rp=rel(objs[5]);assert sum(rc.values())==27 and sum(rp.values())==2
 def link(label,oo,ok=True):
    so=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True)
    assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing",objs[:5],False)
 libs=[link("forward",objs),link("reverse",objs[::-1])]
 def f(l,n,num):
    a=getattr(l,n);a.argtypes=[C.c_uint64]*num;a.restype=C.c_uint64;return a
 oldnames=["native_linux_round_closest_mixed_flags_v1","native_linux_round_closest_mixed_kernel_value_v1"]
 newnames=[n.replace("_v1","_linked_v1") for n in oldnames]
 fs=[([f(l,n,4) for n in oldnames],[f(l,n,4) for n in newnames]) for l in libs]
 rng=random.Random(43123);rows=0;digest=hashlib.sha256()
 for a,b in itertools.product(range(8),repeat=2):
    def edges(k):
        w=8<<(k&3);m=(1<<w)-1
        return [0,1,2,3,7,15,1<<(w-1),(1<<(w-1))-1,(1<<(w-1))+1,m,m-1,2**64-1,2**63]
    pairs=list(itertools.product(edges(a),edges(b)))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1400)]
    for x,y in pairs:
       flags,exp=[f(a,b,x,y) for f in fs[0][0]]
       for oldfs,newfs in fs:
          assert [f(a,b,x,y) for f in oldfs]==[flags,exp]
          assert [f(a,b,x,y) for f in newfs]==[flags,exp]
       digest.update(f"{a},{b},{x},{y},{flags},{exp}\n".encode());rows+=1
 assert digest.hexdigest()=="baf940e1b30a632cc3ccbe5be81c51769d0b997e570fc5073dbab11e97c2085f"
 controls=[]
 for i,(find,repl,args,idx,expected) in enumerate([
      ('compare.eq(a,three)','compare.ne(a,three)',(6,6,2**31-1,2),0,4),
      ('compare.ne(sr,sn)','compare.eq(sr,sn)',(6,6,2**31-1,2),0,4),
      ('branch signed signedroute(high,shift) unsignedroute(high,shift)','branch signed unsignedroute(high,shift) signedroute(high,shift)',(4,4,128,1),1,2**64-128)]):
    text=provider.read_text();assert find in text;mut=compile(text.replace(find,repl,1).encode(),"mut"+str(i))
    lib=link("bad"+str(i),objs[:5]+[mut])
    r=f(lib,newnames[idx],4)(*args);assert r!=expected,(find,r,expected)
    assert f(lib,oldnames[idx],4)(*args)==expected
    controls.append({"provider_change":find,"expected":expected,"actual":r,"old_unchanged":True})
 print(json.dumps({"rows":rows,"old_original_c_linked_receipt_commit":"2eb12bf44eea393e64e5646906df77a485ec4b5e","old_transcript_sha256":digest.hexdigest(),"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"caller_actual_plt32":rc,"provider_actual_plt32":rp,"missing_provider_rejections":1,"compiled_semantic_provider_mutants":controls,"scope":"same 100416-row transcript already verified with exact original C O0/O2/wrap/strict profiles; real old and new HIA positive and reverse combined link; no new original C coverage claim; old unchanged; ordinary numeric helpers only"},indent=2,sort_keys=True))
