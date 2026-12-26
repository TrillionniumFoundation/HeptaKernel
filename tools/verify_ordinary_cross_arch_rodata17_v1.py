#!/usr/bin/env python3
"""Common neutral 17-byte data-stream witness across fixed prior i386/SPARC64/AArch64 prototypes."""
import argparse,ctypes,hashlib,json,os,struct,subprocess
from pathlib import Path
R=Path(__file__).resolve().parents[1]
FIX=R/"tests/fixtures/ordinary_cross_arch_rodata17_v1/consumer.c"
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
PINS={
 "i386":{"commit":"e569635c27923c9c22d93007fd275e88e57e3c89","source":"src/hia_neutral_rodata_elf32_short_single_v1.hepta","source_blob":"539abd7731bb675cfa5fa5de5695d41b26036e64","source_sha":"3e9c1e19b9f125a5e0fb9021b2adc521c9c191e5de93e6db2aa07abbfeb20753","object_sha":"454f1f10b51738afe7c804f1681c0529338c6cc798523b9d4feaa764efb3f260","receipt":"validation/hia-neutral-rodata-elf32-short-v1-20261224/receipt.json","receipt_blob":"468c7af707a20261a9d7be7ad729792038f072ee","receipt_sha":"5eec7783e6a11c40566f50f0f84de8453c3591b2f2d56e4c2b9ff50d89ee5874","fn":"native_hia_neutral_rodata_elf32_short_single_v1","size":432,"symbol":"__ordinary_small_a","class":32,"machine":3,"endian":"little"},
 "sparc64":{"commit":"997a7a4b44c0463d9803b401531702c481168fed","source":"src/hia_neutral_sparc64_rodata17_single_v1.hepta","source_blob":"59b4a13c27bb42617ebb50b494e9ddefe3d806a3","source_sha":"daade64187a4a279514a9dab4e0695bc7f01ddfb4180a383cfc10808efeb6f25","object_sha":"50b4bd8de04be17c8d148676d5dd115a7aa4db164b8edf9fd48f5a660755b3ab","receipt":"validation/hia-neutral-sparc64-rodata17-v1-20261224/receipt.json","receipt_blob":"2e387e0eeef9c8ffcd6159c9b2a8f31f4fcddb27","receipt_sha":"ec24727f096113c38ee4794c4f851912fceda00b69a6b7ac409f7650bef50d64","fn":"native_hia_neutral_sparc64_rodata17_single_v1","size":600,"symbol":"__ordinary_sparc_data","class":64,"machine":43,"endian":"big"},
 "aarch64":{"commit":"e1ceb1cf2739334961c37d670e8f5060c49d17cb","source":"tests/fixtures/hia_a64_neutral_rodata_align32_v1/emitter.core.hepta","source_blob":"5eed5eae239c71a65f5c137368627bbe04653672","source_sha":"c6be0a12f76cb8e629d4c9091f447e246564e6b38a772c5f590c68ec52e47094","object_sha":"f74bdd79ffcc4539958f9a35897785502f80c501fb415620f63a50ec2a955c93","receipt":"compatibility/hepta-aarch64-neutral-rodata-align32-v1-local-receipt.json","receipt_blob":"4d59c6488af8e942ae9427cd1c9187fb0832df92","receipt_sha":"f56b3cd98456423257942c21ac3d1ad23a00100279afef6024395479c66d1328","size":824,"symbol":"__ordinary_rodata","class":64,"machine":183,"endian":"little"}}
TOOLS={"i386_qemu":"3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443","sparc64_qemu":"d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a","aarch64_qemu":"f83b47d5c827157eab6656d502b1cabaaeff9459bc8536f64ab5c11f4e51522a","sparc_gcc":"e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee","sparc_ld":"5ba06377a01822f589ed2965479dc08316823cdd951e910e47717b8dbe22d586","a64_gcc":"fb743ca27a77466c91da66047eec879a615993feaabd860aaf3750e7b222b131","a64_ld":"bdb57a3334f460af5921b65de134f128642325a2087ff716dafd0adbfcc0778a"}
START={"i386":"ce039a8fa027d32eb7d6d6fb6d11613f304f5cf81008d3ddefa0cc48e20c7de1","sparc64":"eb4ff2c7c852b7163cd4428c15922a033b0a3c00376020afa762b31845bff27d"}
PATTERNS=[bytes(17),bytes([255])*17,bytes(range(17)),bytes([15,117,80,29,135,15,209,245,41,169,134,100,96,223,59,219,44])]
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def check(p,h):assert ident(p)["sha256"]==h,(p,h)
def run(*a,**kw):
 q=subprocess.run([str(x) for x in a],capture_output=True,timeout=30,**kw)
 if q.returncode:raise RuntimeError((a,q.returncode,q.stderr.decode(errors="replace")))
 return q.stdout
def inspect(raw,expected,p):
 assert len(raw)==p["size"]
 e="<" if p["endian"]=="little" else ">"
 word=p["class"];assert raw[:7]==b"\x7fELF"+bytes([1 if word==32 else 2,1 if e=="<" else 2,1])
 h=struct.unpack_from(e+("HHIIIIIHHHHHH" if word==32 else "HHIQQQIHHHHHH"),raw,16)
 assert h[:2]==(1,p["machine"]) and h[5]+h[10]*h[11]<=len(raw)
 secs=[struct.unpack_from(e+("IIIIIIIIII" if word==32 else "IIQQQQIIQQ"),raw,h[5]+i*h[10]) for i in range(h[11])]
 def body(s):assert s[4]+s[5]<=len(raw);return raw[s[4]:s[4]+s[5]]
 def cs(b,o):return b[o:b.index(0,o)].decode()
 names=[cs(body(secs[h[12]]),s[0]) for s in secs];assert names==["",".rodata",".symtab",".strtab",".shstrtab",".note.GNU-stack"]
 ro=secs[1];assert ro[1:3]==(1,2) and ro[5]==17 and ro[8]==32 and body(ro)==expected
 assert all(not(s[2]&4) and s[1] not in (4,9) for s in secs)
 sy=secs[2];strings=body(secs[sy[6]]);found=[]
 for off in range(0,sy[5],sy[9]):
  if word==32:n,val,size,info,other,idx=struct.unpack_from(e+"IIIBBH",body(sy),off)
  else:n,info,other,idx,val,size=struct.unpack_from(e+"IBBHQQ",body(sy),off)
  if cs(strings,n)==p["symbol"]:found.append((val,size,info,other,idx))
 assert found==[(0,17,0x11,0,1)]
 return {"object_sha256":sha(raw),"object_bytes":len(raw),"class":word,"machine":h[1],"endian":p["endian"],"flags":h[6],"symbol":p["symbol"],"symbol_size":17,"symbol_binding":"GLOBAL","symbol_type":"OBJECT","rodata_alignment":32,"rodata_file_offset":ro[4],"data_sha256":sha(body(ro))}
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","i386-tree","sparc-tree","a64-tree","i386-start","sparc-start","i386-qemu","sparc64-qemu","aarch64-qemu","sparc-root","a64-root","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);check(a.compiler,COMP)
 roots={"i386":a.i386_tree,"sparc64":a.sparc_tree,"aarch64":a.a64_tree}
 q={"i386":a.i386_qemu,"sparc64":a.sparc64_qemu,"aarch64":a.aarch64_qemu}
 sg=a.sparc_root/"usr/bin/sparc64-linux-gnu-gcc-14"; sl=a.sparc_root/"usr/bin/sparc64-linux-gnu-ld";ag=a.a64_root/"usr/bin/aarch64-linux-gnu-gcc";al=a.a64_root/"usr/bin/aarch64-linux-gnu-ld"
 for u,p in list((k+"_qemu",v) for k,v in q.items())+[("sparc_gcc",sg),("sparc_ld",sl),("a64_gcc",ag),("a64_ld",al)]:check(p,TOOLS[u])
 for k,p in (("i386",a.i386_start),("sparc64",a.sparc_start)):check(p,START[k])
 receipts={}
 for arch,p in PINS.items():
  rec=roots[arch]/p["receipt"];check(rec,p["receipt_sha"]);assert blob(rec.read_bytes())==p["receipt_blob"];receipts[arch]=json.loads(rec.read_text())
  if arch!="aarch64":
   src=roots[arch]/p["source"];check(src,p["source_sha"]);assert blob(src.read_bytes())==p["source_blob"]
  else:assert receipts[arch]["source"]["sha256"]==p["source_sha"] and receipts[arch]["source"]["git_blob_sha1"]==p["source_blob"]
 prior=receipts["aarch64"]["actual_two_cold_results"];assert prior["emitter_object"]["sha256"]==PINS["aarch64"]["object_sha"]
 assert all([x["input_sha256"] for x in receipts[k]["profiles"][0]["profiles"]][:3]==[sha(x) for x in PATTERNS[:3]] for k in ("i386","sparc64"))
 envs={k:dict(os.environ,PATH=str(root/"usr/bin")+":/usr/bin:/bin",LD_LIBRARY_PATH=str(root/"usr/lib/x86_64-linux-gnu")) for k,root in (("sparc64",a.sparc_root),("aarch64",a.a64_root))}
 hosts={};dsos={}
 for k in ("i386","sparc64"):
  p=PINS[k];fs=[];ds=[]
  for cold in (0,1):
   o=d/f"{k}_host{cold}.o";o.write_bytes(run(a.compiler,input=(roots[k]/p["source"]).read_bytes(),env={"PATH":""}));check(o,p["object_sha"])
   so=d/f"{k}_host{cold}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o);assert not run("nm","-u",so).strip()
   lib=ctypes.CDLL(str(so));fn=getattr(lib,p["fn"]);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;fn.restype=ctypes.c_uint64;fs.append((lib,fn));ds.append(ident(so))
  assert ds[0]==ds[1];hosts[k]=fs;dsos[k]=ds
 # Existing exact target A64 driver, not a fresh general producer/toolchain build.
 ar=[];adr=[]
 for cold in ("cold_a","cold_b"):
  for opt in ("O0","O2"):
   dr=roots["aarch64"]/"run"/cold/("driver_"+opt);check(dr,prior["drivers"][opt]["driver"]["binary"]["sha256"])
   raw=run(q["aarch64"],dr,env={"PATH":"/usr/bin:/bin"});assert len(raw)==824*4
   os4=[raw[i*824:(i+1)*824] for i in range(4)]
   for i,o in enumerate(os4):
    p=prior["drivers"][opt]["captured_data_objects"][i];assert sha(o)==p["bytes"]["sha256"] and sha(PATTERNS[i])==p["data_sha256"]
    old=roots["aarch64"]/"run"/cold/f"neutral_{i}.o";assert old.read_bytes()==o
   if ar:assert ar==os4
   else:ar=os4
   adr.append({"cold":cold,"optimization":opt,"driver_sha256":ident(dr)["sha256"],"actual_emits":4,"stdout_sha256":sha(raw)})
 flags=["-ffreestanding","-fno-builtin","-fno-pic","-fno-pie","-fno-stack-protector","-fno-asynchronous-unwind-tables"]
 istart=d/"i_start.o";run("cc","-m32","-c",a.i386_start,"-o",istart)
 sstart=d/"s_start.o";run(sg,"-m64","-mcpu=v9","-O2",*flags,"-c",a.sparc_start,"-o",sstart,env=envs["sparc64"])
 reports=[];neg=[];allout=hashlib.sha256()
 for i,data in enumerate(PATTERNS):
  targets={};meta={}
  for k,p in PINS.items():
   if k=="aarch64":raw=ar[i]
   else:
    emits=[]
    for _,fn in hosts[k]:
     inp=ctypes.create_string_buffer(b"\x73"*16+data+b"\x8c"*16,49);out=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*p["size"]+b"\x9d"*16,p["size"]+32)
     assert fn(ctypes.addressof(inp)+16,17,ctypes.addressof(out)+16,p["size"])==p["size"]
     assert inp.raw==b"\x73"*16+data+b"\x8c"*16 and out.raw[:16]==b"\xc1"*16 and out.raw[-16:]==b"\x9d"*16
     emits.append(out.raw[16:-16])
    assert emits[0]==emits[1];raw=emits[0]
    if i<3:assert sha(raw)==receipts[k]["profiles"][0]["profiles"][i]["actual_hia_elf32" if k=="i386" else "actual_hia_elf64_be"]["object"]["sha256"]
   t=d/f"{k}_{i}_data.o";t.write_bytes(raw);targets[k]=t;meta[k]=inspect(raw,data,p)
  (d/"pattern.h").write_text("static const unsigned char expected[17]={"+",".join(map(str,data))+"};\n")
  runs=[]
  for opt in ("O0","O2"):
   for k in PINS:
    for wrong in ([False,True] if opt=="O2" else [False]):
     label=f"{k}_{i}_{opt}"+("_wrong" if wrong else "");co=d/(label+".o");exe=d/label;extra=["-DWRONG_EXPECT"] if wrong else []
     if k=="i386":
      run("cc","-m32","-"+opt,*flags,*extra,"-I"+str(d),"-c",FIX,"-o",co);run("ld","-m","elf_i386","-z","noexecstack","-e","_start","-o",exe,istart,co,targets[k])
     elif k=="sparc64":
      run(sg,"-m64","-mcpu=v9","-"+opt,*flags,*extra,"-DTARGET_SPARC","-I"+str(d),"-c",FIX,"-o",co,env=envs[k]);run(sg,"-m64","-mcpu=v9","-nostdlib","-static","-no-pie","-Wl,-z,noexecstack","-Wl,-e,_start",sstart,co,targets[k],"-o",exe,env=envs[k])
     else:
      run(ag,"-"+opt,*flags,*extra,"-DTARGET_A64","-I"+str(d),"-c",FIX,"-o",co,env=envs[k]);run(al,"-static","-e","_start","-o",exe,co,targets[k],env=envs[k])
     child=subprocess.run([str(q[k]),str(exe)],capture_output=True,timeout=20,env={"PATH":"/usr/bin:/bin"})
     if wrong:
      assert child.returncode==2 and not child.stderr and not child.stdout;neg.append({"pattern":i,"arch":k,"expected_final_byte_flipped":True,"exit":2,"stdout_empty":True})
     else:
      assert child.returncode==0 and not child.stderr and child.stdout==data,(label,child.returncode,child.stdout,child.stderr)
      runs.append({"arch":k,"optimization":opt,"bytes":len(child.stdout),"stdout_sha256":sha(child.stdout),"actual_alignment_checked_in_C":32,"elf":ident(exe),"exit":0})
  allout.update(data);reports.append({"pattern":i,"expected_hex":data.hex(),"input_sha256":sha(data),"target_objects":meta,"actual_runs":runs})
 assert len(neg)==12 and sum(len(x["actual_runs"]) for x in reports)==24
 owned=sum(p.stat().st_size for p in d.iterdir() if p.is_file());assert owned<2*1024*1024
 print(json.dumps({"schema":"ordinary-cross-arch-rodata17-v1","status":"PASS_FIXED_COMMON_17BYTE_NEUTRAL_DATA_DOMAIN_ONLY","scope":"Existing bounded anonymous data prototypes only. i386 and SPARC64 x64 host HIA writer, AArch64 prior actual QEMU HIA driver replay (not rebuilt), same four prior A64 byte patterns; first three also exact historical i386/SPARC64 objects, fourth a new legal shared value. Same independent ordinary C reader compares actual linked data and returns exactly 17 raw bytes; distinct target ELF/ABI, not equivalent. No actual Linux symbols/content, real kernel, physical target, or general backend/adoption.","pins":PINS,"tool_sha256":TOOLS,"compiler_sha256":COMP,"start_sha256":START,"cold_host_dsos":dsos,"a64_driver_replays":adr,"patterns":reports,"common_transcript_sha256":allout.hexdigest(),"actual_positive_runs":24,"actual_byte_values_compared":408,"actual_host_hia_emits":16,"actual_a64_hia_emits":16,"actual_wrong_final_value_controls":neg,"prior_stack_gates_unchanged":True,"owned_stage_bytes":owned,"reader_sha256":ident(FIX)["sha256"],"actual_original_linux_replacements":0,"actual_toolchain_replacements":0,"general_backend_equivalence":"HOLD"},indent=2,sort_keys=True))
if __name__=="__main__":main()
