#!/usr/bin/env python3
"""Actual common neutral no-wrap corpus across i386 and SPARC64 target objects."""
import argparse,ctypes,hashlib,json,os,random,struct,subprocess
from pathlib import Path
R=Path(__file__).resolve().parents[1];FIX=R/"tests/fixtures/ordinary_cross_arch_chain_v1/consumer.c"
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
I_SRC="924a7e6ec3ab2b2b0f2e253288b844b34cabaaddc7bc49a5238b9c321a8c0264";I_OBJ="c509766b76ee2091e9547fd3635f82e426f83bf30bfe0b0a6c891bb245498c4a"
S_SRC="b0823fae6f898525178fc3314d437cb37cddb447956937468f7e4c736c8526a0";S_OBJ="b8cb965155743e03fd44bf349011a1d4abd0d04ef8240caeb2acdb624da6d145"
I_RECEIPT="21a5ccfbec4485283af4a67b15c9cbd4a4509bd6d06aebadf775facc08a1e43b";S_RECEIPT="19a80be32b11269245a1001a5f32a3779f09c6dd06f72f7cf2351e6ad20464cf"
I_START="c077da0e2360e1f842dbbee071147300368b80edc34fd5376aab185969054420";S_START="eb4ff2c7c852b7163cd4428c15922a033b0a3c00376020afa762b31845bff27d"
IQEMU="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443";SQEMU="d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a"
SGCC="e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee"
MASK=(1<<32)-1;COMMON_MAX=MASK-8*4095
OPS=("ADD","XOR","AND","OR");SPARC_TAG=(0,3,1,2);I_OPCODE=(5,53,37,13)
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def cstr(b,n):return b[n:b.index(0,n)].decode("ascii")
def inspect(p,program,arch):
 b=p.read_bytes()
 if arch=="i386":
  assert b[:7]==b"\x7fELF\x01\x01\x01" and len(b)==508
  e=struct.unpack_from("<HHIIIIIHHHHHH",b,16);assert e==(1,3,1,0,0,268,0,52,0,0,40,6,4)
  secs=[struct.unpack_from("<IIIIIIIIII",b,e[5]+i*40) for i in range(e[11])];word=32;machine=3;endian="little"
  code=bytes.fromhex("8b442404")+b"".join(bytes([I_OPCODE[t]])+struct.pack("<I",v) for t,v in program)+b"\x90"*(80-5*len(program))+b"\xc3"
  expected_name="native_hia_neutral_i386_chain_v1";symbolbytes=85
 else:
  assert b[:7]==b"\x7fELF\x02\x02\x01" and len(b)==616
  e=struct.unpack_from(">HHIQQQIHHHHHH",b,16);assert e[0:2]==(1,43) and e[6]==2 and e[7]==64 and e[10]==64
  secs=[struct.unpack_from(">IIQQQQIIQQ",b,e[5]+i*64) for i in range(e[11])];word=64;machine=43;endian="big"
  code=b"".join(struct.pack(">I",x) for x in [0x90022000|(SPARC_TAG[t]<<19)|v for t,v in program]+[0x81c3e008,0x01000000])
  expected_name="__ordinary_sparc_chain";symbolbytes=len(code)
 def body(s):return b[s[4]:s[4]+s[5]]
 names=[cstr(body(secs[e[12]]),s[0]) for s in secs];idx=names.index(".text");tx=secs[idx]
 assert tx[2]==6 and body(tx)==code and not any(s[1] in (4,9) for s in secs)
 sy=secs[names.index(".symtab")];strings=body(secs[sy[6]]);found=[]
 for off in range(0,sy[5],sy[9]):
  if word==32:n,val,size,info,other,ndx=struct.unpack_from("<IIIBBH",body(sy),off)
  else:n,info,other,ndx,val,size=struct.unpack_from(">IBBHQQ",body(sy),off)
  if cstr(strings,n)==expected_name:found.append((val,size,info,other,ndx))
 assert found==[(0,symbolbytes,0x12,0,idx)]
 return {"object":ident(p),"elf_class":word,"machine":machine,"byte_order":endian,"symbol":expected_name,"symbol_size":symbolbytes,
    "text_alignment":tx[8],"code_sha256":sha(code),"header_bytes":e[7],"symbol_entry_bytes":sy[9]}
def evaluate(x,program):
 peak=x
 for t,v in program:
  x=[x+v,x^v,x&v,x|v][t];assert 0<=x<=MASK;peak=max(peak,x)
 return x,peak
def model(program,values):
 out=bytearray();peak=0
 for x in values:
  e,p=evaluate(x,program);peak=max(peak,p);out+=struct.pack("<III",x,e,e)
 return bytes(out),peak
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","i386-source","i386-receipt","i386-start","qemu-i386","sparc-source","sparc-receipt","sparc-start","sparc-root","qemu-sparc64","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);i386=a.i386_source.resolve();sparc=a.sparc_source.resolve();comp=a.compiler.resolve();iq=a.qemu_i386.resolve();sq=a.qemu_sparc64.resolve();root=a.sparc_root.resolve();sgcc=root/"usr/bin/sparc64-linux-gnu-gcc-14"
 for p,expected in [(comp,COMP),(i386,I_SRC),(sparc,S_SRC),(a.i386_receipt,I_RECEIPT),(a.sparc_receipt,S_RECEIPT),(a.i386_start,I_START),(a.sparc_start,S_START),(iq,IQEMU),(sq,SQEMU),(sgcc,SGCC)]:assert ident(p)["sha256"]==expected
 remote_pins={}
 for label,path,commit,remote_path,blob in [
  ("i386_source",i386,"9f4303667e5115603296989c0c378c57b48fb89d","src/hia_neutral_i386_chain_object_compact_v1.hepta","500403453e183c1072beedc63781d847ff352bd8"),
  ("i386_receipt",a.i386_receipt,"9f4303667e5115603296989c0c378c57b48fb89d","validation/hia-neutral-i386-chain-object-v1-20261224/receipt.json","3d868ae2c3c6a918d568de95b0957a276b64d3e8"),
  ("sparc_source",sparc,"8b9c7587077dd0e7e7f79c6e7ef00de062aa9dc3","src/hia_neutral_sparc64_chain_object_v1.hepta","2bca97172ad88864bf759bea961b2cc6a0cc0e94"),
  ("sparc_receipt",a.sparc_receipt,"8b9c7587077dd0e7e7f79c6e7ef00de062aa9dc3","validation/hia-neutral-sparc64-chain-object-v1-20261224/receipt.json","a2cd53acea33b49128a90b7d88fd262d6a117f11")]:
  raw=path.read_bytes();assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()==blob
  remote_pins[label]={"commit":commit,"path":remote_path,"blob":blob,"sha256":sha(raw)}
 ip=json.loads(a.i386_receipt.read_text());sp=json.loads(a.sparc_receipt.read_text())
 assert ip["status"]=="PASS_COMPACT_ONLY_OLD_STRICT_HOLD" and ip["source_object_pins"]["hia_neutral_i386_chain_object_compact_v1"][:2]==[I_SRC,I_OBJ]
 assert sp["status"]=="PASS_BOUNDED_NEUTRAL_SPARC64_SCALAR_IMMEDIATE_CHAIN_ONLY" and sp["host_machine_object_sha256"]==S_OBJ
 env=dict(os.environ,PATH=str(root/"usr/bin")+":/usr/bin:/bin",LD_LIBRARY_PATH=str(root/"usr/lib/x86_64-linux-gnu"))
 hosts={}
 for arch,src,objsha,name in [("i386",i386,I_OBJ,"native_hia_neutral_i386_chain_object_compact_v1"),("sparc64",sparc,S_OBJ,"native_hia_neutral_sparc64_chain_object_v1")]:
  fs=[];ds=[]
  for cold in (0,1):
   o=d/f"{arch}_host{cold}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==objsha
   so=d/f"{arch}_host{cold}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
   assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so);ds.append(ident(so))
   lib=ctypes.CDLL(str(so));fn=getattr(lib,name)
   fn.argtypes=([ctypes.c_uint64] if arch=="i386" else [])+[ctypes.c_void_p,ctypes.c_uint64]*2;fn.restype=ctypes.c_uint64;fs.append((lib,fn))
  assert ds[0]==ds[1];hosts[arch]=(fs,ds)
 rng=random.Random(20261224)
 templates=[(0,4095),(1,1),(2,4095),(3,17),(0,0),(1,4095),(2,0),(3,2048)]
 programs=[templates[:n] for n in range(9)]+[[(0,0)],[(1,0)],[(2,4095)],[(3,4095)]]
 assert len(programs)==len(set(tuple(x) for x in programs))==13
 values=sorted(set([0,1,2,7,15,31,255,256,4094,4095,4096,0x7fffffff,0x80000000,COMMON_MAX-1,COMMON_MAX]+[rng.randrange(COMMON_MAX+1) for _ in range(64)]))
 assert all(0<=v<=COMMON_MAX for v in values)
 flags=["-ffreestanding","-fno-pic","-fno-pie","-fno-stack-protector","-fno-asynchronous-unwind-tables","-fno-builtin"]
 istart=d/"i_start.o";run("cc","-m32","-c",a.i386_start.resolve(),"-o",istart)
 sstart=d/"s_start.o";run(sgcc,"-m64","-mcpu=v9","-O2",*flags,"-c",a.sparc_start.resolve(),"-o",sstart,env=env)
 reports=[];total=0;alltranscript=hashlib.sha256();distinct=set()
 for i,program in enumerate(programs):
  expected,peak=model(program,values);alltranscript.update(expected);targets={};meta={}
  for arch,size in (("i386",508),("sparc64",616)):
   data=b"".join(struct.pack("<BI",t,v) for t,v in program) if arch=="i386" else bytes([len(program)]+[q for t,v in program for q in (SPARC_TAG[t],v&255,v>>8)])
   results=[]
   for _,fn in hosts[arch][0]:
    inp=ctypes.create_string_buffer(b"\x73"*16+data+b"\x8c"*16,len(data)+32);out=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*size+b"\x9d"*16,size+32)
    args=([len(program)] if arch=="i386" else [])+[ctypes.addressof(inp)+16,len(data),ctypes.addressof(out)+16,size]
    assert fn(*args)==size and inp.raw==b"\x73"*16+data+b"\x8c"*16 and out.raw[:16]==b"\xc1"*16 and out.raw[-16:]==b"\x9d"*16
    results.append(out.raw[16:-16])
   assert results[0]==results[1]
   target=d/f"{arch}_target{i}.o";target.write_bytes(results[0]);targets[arch]=target;meta[arch]=inspect(target,program,arch)
   distinct.add((arch,meta[arch]["object"]["sha256"]))
  records=",".join("{"+str(t)+","+str(v)+"U}" for t,v in program) or "{0,0U}"
  (d/"program.h").write_text(f"#define PROGRAM_COUNT {len(program)}\n#define VALUE_COUNT {len(values)}\nstatic const struct {{unsigned op,imm;}} records[]={{"+records+"};\nstatic const unsigned int values[]={"+",".join(str(v)+"U" for v in values)+"};\n")
  runs=[]
  for opt in ("O0","O2"):
   for arch in ("i386","sparc64"):
    co=d/f"caller_{arch}_{i}_{opt}.o";exe=d/f"run_{arch}_{i}_{opt}"
    if arch=="i386":
     run("cc","-m32","-"+opt,*flags,"-I"+str(d),"-c",FIX,"-o",co)
     run("ld","-m","elf_i386","-z","noexecstack","-e","_start","-o",exe,istart,co,targets[arch]);q=iq
    else:
     run(sgcc,"-m64","-mcpu=v9","-"+opt,*flags,"-DTARGET_SPARC","-I"+str(d),"-c",FIX,"-o",co,env=env)
     run(sgcc,"-m64","-mcpu=v9","-nostdlib","-static","-no-pie","-Wl,-e,_start",sstart,co,targets[arch],"-o",exe,env=env);q=sq
    child=subprocess.run([str(q),str(exe)],capture_output=True)
    assert child.returncode==0 and not child.stderr and child.stdout==expected,(arch,i,opt,child.returncode,sha(child.stdout),sha(expected))
    runs.append({"arch":arch,"optimization":opt,"target_values":len(values),"target_oracle_values":len(values),"actual_transcript_bytes":len(child.stdout),"actual_stdout_sha256":sha(child.stdout),"exit":0,"elf":ident(exe)});total+=len(values)
  reports.append({"program":i,"operations":[{"op":OPS[t],"immediate":v} for t,v in program],"observed_no_wrap_peak":peak,"targets":meta,"actual_runs":runs,"shared_transcript_sha256":sha(expected)})
 assert len(distinct)==26;owned=sum(p.stat().st_size for p in d.iterdir() if p.is_file());assert owned<8*1024*1024
 print(json.dumps({"schema":"ordinary-i386-sparc64-common-neutral-chain-v1","status":"PASS_SHARED_BOUNDED_UNSIGNED_NO_WRAP_CORPUS_ONLY",
  "scope":"Neutral copied scalar programs 0..8, positive immediate 0..4095, input and every intermediate <= uint32 max. Independent actual host HIA emitters, i386 and SPARC64 QEMU user-mode C oracle/target and canonical stdout transcript; no ABI or generic backend equivalence, no real kernel, original functions, physical target or actual compiler replacement.",
  "compiler_sha256":COMP,"i386_source_sha256":I_SRC,"i386_host_machine_sha256":I_OBJ,"i386_receipt_sha256":I_RECEIPT,
  "sparc_source_sha256":S_SRC,"sparc_host_machine_sha256":S_OBJ,"sparc_receipt_sha256":S_RECEIPT,
  "i386_compact_only_prior_stack_pass":True,"i386_old_strict_hold_retained":True,"sparc_prior_stack_pass_retained":True,
  "cold_host_dsos":{k:v[1] for k,v in hosts.items()},"qemu_i386_sha256":IQEMU,"qemu_sparc64_sha256":SQEMU,
  "i386_semantic_tag_mapping":dict(zip(OPS,range(4))),"sparc_semantic_tag_mapping":dict(zip(OPS,SPARC_TAG)),
  "allowed_immediate":[0,4095],"common_input_max":COMMON_MAX,"observed_max_intermediate":max(x["observed_no_wrap_peak"] for x in reports),"remote_exact_source_and_receipt_pins":remote_pins,"values":values,"programs":reports,
  "canonical_transcript":"little-endian u32 input, actual target u32 result, independently run C oracle u32 result per row",
  "common_transcript_sha256":alltranscript.hexdigest(),"actual_target_runs":len(reports)*4,"actual_target_values_compared":total,"actual_c_oracle_values_executed":total,
  "actual_host_emits":len(reports)*4,"distinct_target_objects":len(distinct),"owned_stage_bytes":owned,
  "fixture_sha256":ident(FIX)["sha256"],"actual_original_linux_replacements":0,"actual_toolchain_replacements":0,"physical_targets":"HOLD","general_backend_equivalence":"HOLD"},indent=2,sort_keys=True))
if __name__=="__main__":main()
