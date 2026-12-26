#!/usr/bin/env python3
"""Frozen original C-qualified minmax transcript against actual linked normalization."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
root,old,new,provider,cc=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert blob(old.read_bytes())=="e51bcb2bcbba97d54d3ad79da79623e1bb283ca9"
assert blob(provider.read_bytes())=="42791f74d9e50f2cf0bf297f69ed9577273f2a2a"
paths=[root/"src/linux_integer_overflow_scalar_v1.hepta",root/"src/linux_wide_product_scalar_v1.hepta",old,new,provider]
M=2**64-1
with tempfile.TemporaryDirectory() as td:
 d=P(td)
 def compile(s,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=s,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),str(i)) for i,p in enumerate(paths)]
 assert sha(objs[2].read_bytes())=="b68137be3889cf39b492a6fe9e60c845dfcecefa3211b132ed341dbf5b4f33dc"
 assert sha(objs[4].read_bytes())=="1df3c2cbbca662e92cb3aa5420867708ab61b64630d27f9421447ee8d52b1fa7"
 t=subprocess.check_output(["readelf","-Wr",str(objs[3])],text=True)
 assert sum("R_X86_64_PLT32" in line and "native_linux_integer_normalize_v1" in line for line in t.splitlines())==1
 def link(name,oo,ok=True):
    so=d/(name+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing",objs[:4],False);libs=[link("forward",objs),link("reverse",objs[::-1])]
 oldnames=["native_linux_min_t_value_v1","native_linux_max_t_value_v1","native_linux_min3_value_v1","native_linux_max3_value_v1","native_linux_min_not_zero_value_v1","native_linux_clamp_t_value_v1"]
 newnames=[n.replace("_v1","_linked_v1") for n in oldnames]
 def f(l,n,k):
    a=getattr(l,n);a.argtypes=[C.c_uint64]*k;a.restype=C.c_uint64;return a
 def funcs(lib,names):return [f(lib,n,4 if i in [2,3,5] else 3) for i,n in enumerate(names)]
 def eval(fs,k,a,b,c):return [f(k,a,b,c) if i in [2,3,5] else f(k,a,b) for i,f in enumerate(fs)]
 groups=[(funcs(l,oldnames),funcs(l,newnames)) for l in libs]
 rng=random.Random(7612);digest=hashlib.sha256();count=0
 for k in range(9):
    w=8<<(k&3);mask=(1<<w)-1
    edges=[0,1,2,127,128,255,256,mask,mask-1,1<<(w-1),(1<<(w-1))-1,2**63,M]
    triples=list(itertools.product(edges,repeat=3))+[(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(12000)]
    for a,b,c in triples:
        exp=eval(groups[0][0],k,a,b,c)
        for oo,nn in groups:assert eval(oo,k,a,b,c)==eval(nn,k,a,b,c)==exp
        digest.update(f"{k},{a},{b},{c},{exp}\n".encode());count+=1
 assert digest.hexdigest()=="213ce91c3e07b7bc49cac4827c134d5039ff41f043796360c1258c14f59c7657"
 text=provider.read_text();assert "compare.le(signbit,sl)" in text
 mut=compile(text.replace("compare.le(signbit,sl)","compare.lt(signbit,sl)",1).encode(),"mut")
 l=link("bad",objs[:4]+[mut]);o=funcs(l,oldnames);n=funcs(l,newnames)
 assert o[0](4,128,0)==M-127 and n[0](4,128,0)==0
 assert o[0](8,1,2)==n[0](8,1,2)==1 # separate bool normalization unaffected
 print(json.dumps({"rows":count,"old_original_c_qualification":"a0b3c4c0d02436e9d86c6307c20e7ab5cd4cbeae","old_transcript_sha256":digest.hexdigest(),"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"caller_actual_plt32":{"native_linux_integer_normalize_v1":1},"old_and_linked_caller_bytes":[len(old.read_bytes()),len(new.read_bytes())],"missing_provider_rejection":True,"same_abi_compiled_wrong_provider_detected":True,"bool_bypass_preserved":True,"scope":"ordinary 9-type minmax original C-qualified exact historical transcript; real old/new normal and reverse order; no new C coverage or production substitution"},indent=2,sort_keys=True))
