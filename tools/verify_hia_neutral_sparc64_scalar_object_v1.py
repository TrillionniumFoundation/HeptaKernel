#!/usr/bin/env python3
"""Fixed host HIA byte-format proof for two neutral SPARC64 scalar leaf functions."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/hia_neutral_sparc64_scalar_object_v1"
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
SRC="ab9d11b99cffc22d6b2c15d22c0929301172205de6415626282ec3a8469a0052"
OBJ="58226c7355f1dbc366d26fff85e27dfd447f9e7005daf4100eda93384ef55b7e"
TARGET="f45ba352ce320bc7a59f11d0fed9ab3c28099286d17bff54a4b1e1de547027f4"
QEMU="d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a"
TOOLS={"sparc64-linux-gnu-gcc-14":"e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee",
       "sparc64-linux-gnu-as":"0c9fc2b38c034b59660baa81aa496cc198553b0f9c2c56ed33b5e5aea26f2a88",
       "sparc64-linux-gnu-ld":"5ba06377a01822f589ed2965479dc08316823cdd951e910e47717b8dbe22d586",
       "sparc64-linux-gnu-objdump":"58fa4d070bcecfe154d0479aa37c1329e454caef8f245f3188378c58ee0ccec1"}
CODE=bytes.fromhex("81c3e0089002000981c3e008901a0009")
NAMES=("__ordinary_sparc_add","__ordinary_sparc_xor")
SIZE=632;BAD=1<<63
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def cstr(b,n):return b[n:b.index(0,n)].decode("ascii")
def inspect(p,expected=CODE,neutral=True):
 b=p.read_bytes();assert b[:7]==b"\x7fELF\x02\x02\x01"
 h=struct.unpack_from(">HHIQQQIHHHHHH",b,16)
 assert h[0:2]==(1,43) and h[6]==2 and h[7]==64 and h[9]==0 and h[10]==64
 secs=[struct.unpack_from(">IIQQQQIIQQ",b,h[5]+i*64) for i in range(h[11])]
 def body(s):assert s[4]+s[5]<=len(b);return b[s[4]:s[4]+s[5]]
 names=[cstr(body(secs[h[12]]),s[0]) for s in secs];idx=names.index(".text");tx=secs[idx]
 assert tx[1]==1 and tx[2]==6 and tx[5]==16 and tx[8]>=4 and body(tx)==expected
 sy=next(s for s in secs if s[1]==2);assert sy[9]==24;strings=body(secs[sy[6]]);symbols=[]
 for off in range(0,sy[5],24):
  name,info,other,ndx,value,size=struct.unpack_from(">IBBHQQ",body(sy),off);n=cstr(strings,name)
  if n in NAMES:
   assert info==0x12 and other==0 and ndx==idx and size==8
   symbols.append({"name":n,"offset":value,"size":size,"type":"FUNC","binding":"GLOBAL","code_bytes":body(tx)[value:value+size].hex()})
 symbols.sort(key=lambda x:x["offset"]);assert [(x["name"],x["offset"]) for x in symbols]==[(NAMES[0],0),(NAMES[1],8)]
 if neutral:
  assert len(b)==SIZE and tx[4]==64 and tx[8]==4 and names==["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack"]
  assert sy[5]==72 and not any(s[1] in (4,9) for s in secs) and secs[-1][2]==0
 return {"object":ident(p),"elf_class":64,"byte_order":"big","machine":43,"e_flags":2,"type":"ET_REL",
   "elf_header_bytes":64,"section_header_bytes":64,"symbol_entry_bytes":24,"text_flags":6,
   "text_alignment":tx[8],"text_bytes_sha256":sha(body(tx)),"symbols":symbols,"sections":names}
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","stack-decoder","sparc-root","qemu-sparc64","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();comp=a.compiler.resolve();b=root/"usr/bin"
 assert ident(qemu)["sha256"]==QEMU and ident(comp)["sha256"]==COMP and ident(a.stack_decoder)["sha256"]==DEC
 toolmeta={}
 for n,expected in TOOLS.items():
  p=b/n;toolmeta[n]=ident(p);assert toolmeta[n]["sha256"]==expected
 gcc=b/"sparc64-linux-gnu-gcc-14";env=dict(os.environ,PATH=str(b)+":/usr/bin:/bin",LD_LIBRARY_PATH=str(root/"usr/lib/x86_64-linux-gnu"))
 decoder_spec=importlib.util.spec_from_file_location("stack",a.stack_decoder);decoder=importlib.util.module_from_spec(decoder_spec);decoder_spec.loader.exec_module(decoder)
 name="native_hia_neutral_sparc64_scalar_object_v1";decoder.NAMES={name}
 src=R/"src/hia_neutral_sparc64_scalar_object_v1.hepta";assert ident(src)["sha256"]==SRC
 assert run(sys.executable,R/"tools/author_hia_neutral_sparc64_scalar_object_v1.py","--check").decode().strip()==f"{SIZE} {SRC}"
 stacks=[];guards=[];dsos=[];outputs=[];invalid=0
 for j in range(2):
  o=d/f"host{j}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==OBJ
  so=d/f"host{j}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  stacks.append(decoder.analyze(so,4));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0;dsos.append(ident(so))
  lib=ctypes.CDLL(str(so));fn=getattr(lib,name);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64
  out=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*SIZE+b"\x9d"*16,SIZE+32)
  assert fn(ctypes.addressof(out)+16,SIZE)==SIZE and out.raw[:16]==b"\xc1"*16 and out.raw[-16:]==b"\x9d"*16
  outputs.append(out.raw[16:-16])
  for n in (0,SIZE-1,SIZE+1):
   out=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE);assert fn(out,n)==BAD and out.raw==b"\xa5"*SIZE;invalid+=1
  guard=d/f"guard{j}";run("cc","-std=gnu11","-O2","-pthread",F/"guard.c","-L"+str(d),"-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:"+so.name,"-o",guard)
  g=json.loads(run(guard));assert g=={"status":"PASS","stack_bytes":16384,"caller_reserve_bytes":4096,"actual_calls":6,"guard_faults":5};guards.append(g)
 assert outputs[0]==outputs[1] and dsos[0]==dsos[1] and stacks[0]==stacks[1] and sha(outputs[0])==TARGET
 target=d/"neutral_target.o";target.write_bytes(outputs[0]);tm=inspect(target)
 assert b"There are no relocations" in run("readelf","-Wr",target) and not run("nm","-u",target).strip()
 flags=["-m64","-mcpu=v9","-ffreestanding","-fno-pic","-fno-pie","-fno-stack-protector","-fno-asynchronous-unwind-tables","-fno-builtin"]
 ref=d/"oracle.o";run(gcc,"-O2",*flags,"-c",F/"oracle.c","-o",ref,env=env);rm=inspect(ref,neutral=False)
 assert [x["code_bytes"] for x in tm["symbols"]]==[x["code_bytes"] for x in rm["symbols"]]
 dis=run(b/"sparc64-linux-gnu-objdump","-dr",target,env=env).decode()
 assert dis.count("retl")==2 and "add  %o0, %o1, %o0" in dis and "xor  %o0, %o1, %o0" in dis
 # Independent Python wide integer model produces only neutral scalar cases.
 mask=(1<<64)-1;bound=[0,1,2,7,15,31,255,256,0xffffffff,0x100000000,0x7fffffffffffffff,0x8000000000000000,mask-2,mask-1,mask]
 rng=random.Random(20261224);cases=[(x,y) for x in bound for y in bound]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1024)]
 lines=["_Static_assert(sizeof(unsigned long)==8,\"SPARC64 LP64\");",
  "extern unsigned long __ordinary_sparc_add(unsigned long,unsigned long),__ordinary_sparc_xor(unsigned long,unsigned long);",
  "static const struct {unsigned long a,b,add,xorv;} rows[]={"]
 for x,y in cases:lines.append("{"+",".join(f"0x{v:016x}UL" for v in (x,y,(x+y)&mask,x^y))+"},")
 lines += ["};","int ordinary_consume(void){unsigned fail=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){",
  "fail += __ordinary_sparc_add(rows[i].a,rows[i].b)!=rows[i].add;",
  "fail += __ordinary_sparc_xor(rows[i].a,rows[i].b)!=rows[i].xorv;}return fail?2:0;}"]
 c=d/"caller.c";c.write_text("\n".join(lines)+"\n")
 start=d/"start.o";run(gcc,"-O2",*flags,"-c",F/"start.c","-o",start,env=env)
 runs=[];wrong=[]
 def execute(caller,provider,exe,expected_exit):
  run(gcc,"-m64","-mcpu=v9","-nostdlib","-static","-no-pie","-Wl,-e,_start",start,caller,provider,"-o",exe,env=env)
  h=run("readelf","-Wh",exe);assert b"ELF64" in h and b"Sparc v9" in h and b"big endian" in h
  r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==expected_exit and not r.stdout and not r.stderr
  return ident(exe)
 for opt in ("O0","O2"):
  caller=d/f"caller_{opt}.o";run(gcc,"-"+opt,*flags,"-c",c,"-o",caller,env=env)
  for arm,provider in [("HIA_EMITTED_FIXED",target),("C_ORACLE",ref)]:
   x=d/f"run_{opt}_{arm}";meta=execute(caller,provider,x,0)
   runs.append({"optimization":opt,"arm":arm,"actual_rows":len(cases),"actual_scalar_values":2*len(cases),"exit":0,"target_elf":meta})
  if opt=="O2":
   for idx,change in [(0,CODE[12:16]),(1,CODE[4:8])]:
    # Both substitutions remain ordinary scalar leaf operations, never foreign machine instructions.
    mutated=bytearray(outputs[0]);mutated[64+idx*8+4:64+idx*8+8]=change
    code=bytes(mutated[64:80]);p=d/f"wrong_{idx}.o";p.write_bytes(mutated);inspect(p,code);x=d/f"wrong_{idx}"
    wrong.append({"changed_ordinary_function":NAMES[idx],"exit":2,"target_elf":execute(caller,p,x,2)})
 # Wrong metadata is never executed.
 malformed=[];shoff=struct.unpack_from(">Q",outputs[0],40)[0]
 for label,off,val,fmt in [("machine",18,62,">H"),("symbol_size",80+24+16,7,">Q"),("text_nonexecutable",shoff+64+8,2,">Q")]:
  bad=bytearray(outputs[0]);struct.pack_into(fmt,bad,off,val);p=d/f"bad_{label}.o";p.write_bytes(bad)
  try:inspect(p)
  except (AssertionError,ValueError,IndexError,struct.error):malformed.append(label)
  else:raise RuntimeError("invalid metadata accepted")
 reject=d/"wrong_host_arch.o";r=subprocess.run(["ld","-m","elf_x86_64","-r","-o",str(reject),str(target)],capture_output=True);assert r.returncode and not reject.exists()
 owned=sum(p.stat().st_size for p in d.iterdir() if p.is_file())
 assert owned<=2*1024*1024
 print(json.dumps({"schema":"hia-neutral-sparc64-fixed-scalar-object-v1","status":"PASS_FIXED_NEUTRAL_SPARC64_ADD_XOR_OBJECT_BYTES_ONLY",
   "scope":"Host x86-64 qualified HIA writes one fixed neutral SPARC64 BE ET_REL with two pure unsigned scalar ADD/XOR leaf byte sequences matching C oracle. Actual SPARC64 user-mode QEMU C caller uses independently generated Python expected values. No arbitrary instruction generator, actual general SPARC HIA backend, physical target claim, kernel or original Linux symbols.",
   "compiler_sha256":COMP,"emitter_source_sha256":SRC,"host_emitter_object_sha256":OBJ,"host_cold_machine_objects_identical":True,
   "host_emitter_dso":dsos,"strict_static":stacks[0],"stack_decoder_sha256":DEC,"actual_valid_host_emits":2,
   "actual_invalid_length_no_write":invalid,"actual_guard_profiles":guards,"actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
   "actual_neutral_sparc64_object":tm,"actual_foreign_c_oracle_object":rm,"same_actual_code_bytes_as_C_oracle":True,
   "target_code_is_fixed_ordinary_oracle_bytes":True,"actual_target_disassembly":"two retl; delay slots integer add and xor respectively",
   "target_cross_tools":toolmeta,"qemu_sparc64_sha256":QEMU,"expected_scalar_cases":len(cases),"consumer_source_sha256":ident(c)["sha256"],
   "actual_consumer_runs":runs,"actual_scalar_values_compared":sum(r["actual_scalar_values"] for r in runs),
   "actual_wrong_ordinary_operation_rejections":wrong,"actual_invalid_metadata_refusals":malformed,"wrong_x64_target_link_actual_exit":r.returncode,
   "owned_stage_bytes":owned,"existing_tool_copies":0,"actual_original_linux_replacements":0,"actual_toolchain_replacements":0,
   "general_sparc_hia_backend":"HOLD","physical_sparc64":"HOLD"},indent=2,sort_keys=True))
if __name__=="__main__":main()
