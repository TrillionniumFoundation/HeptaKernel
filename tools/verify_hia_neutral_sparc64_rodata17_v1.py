#!/usr/bin/env python3
"""Fixed neutral SPARC64 big-endian 17-byte data-only object; host HIA emitter."""
import os,argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
QEMU="d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a"
START="eb4ff2c7c852b7163cd4428c15922a033b0a3c00376020afa762b31845bff27d"
NAMES=("__ordinary_sparc_data",)
PINS={"single":(17,17,600,"daade64187a4a279514a9dab4e0695bc7f01ddfb4180a383cfc10808efeb6f25","50b4bd8de04be17c8d148676d5dd115a7aa4db164b8edf9fd48f5a660755b3ab")}
TOOLS={"sparc64-linux-gnu-gcc-14":"e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee","sparc64-linux-gnu-as":"0c9fc2b38c034b59660baa81aa496cc198553b0f9c2c56ed33b5e5aea26f2a88","sparc64-linux-gnu-ld":"5ba06377a01822f589ed2965479dc08316823cdd951e910e47717b8dbe22d586"}
BAD=1<<63
FLAGS=["-ffreestanding","-fno-pic","-fno-pie","-fno-stack-protector","-fno-asynchronous-unwind-tables"]
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def cstr(b,n):return b[n:b.index(0,n)].decode("ascii")
def inspect(p,expected,profile,neutral=True):
 used,span,size,*_=PINS[profile];count=1 if profile=="single" else 2;raw=p.read_bytes();assert len(expected)==used
 assert raw[:7]==b"\x7fELF\x02\x02\x01"
 h=struct.unpack_from(">HHIQQQIHHHHHH",raw,16);assert h[0:2]==(1,43) and h[6]==2 and h[7]==64 and h[10]==64
 secs=[struct.unpack_from(">IIQQQQIIQQ",raw,h[5]+i*64) for i in range(h[11])]
 def body(s):assert s[4]+s[5]<=len(raw);return raw[s[4]:s[4]+s[5]]
 names=[cstr(body(secs[h[12]]),s[0]) for s in secs]
 idx=names.index(".rodata");ro=secs[idx]
 assert ro[1]==1 and ro[2]==2 and ro[5]==span and ro[8]==32
 want=expected if count==1 else expected[:17]+bytes(3)+expected[17:]
 assert body(ro)==want
 sy=next(s for s in secs if s[1]==2);assert sy[9]==24;strings=body(secs[sy[6]]);rows=[]
 for i in range(0,sy[5],24):
  n,info,other,ndx,value,nbytes=struct.unpack_from(">IBBHQQ",body(sy),i);name=cstr(strings,n)
  if name in NAMES:
   assert info==0x11 and other==0 and ndx==idx and nbytes==17
   rows.append({"name":name,"offset":value,"size":nbytes,"type":"OBJECT","binding":"GLOBAL"})
 rows.sort(key=lambda x:x["offset"])
 assert [(x["name"],x["offset"]) for x in rows]==list(zip(NAMES[:count],[0] if count==1 else [0,20]))
 if neutral:
  assert len(raw)==size and names==["",".rodata",".symtab",".strtab",".shstrtab",".note.GNU-stack"] and ro[4]==64
  assert all(not(s[2]&4) and s[1] not in (4,9) for s in secs) and sy[5]==(count+1)*24 and h[5]+6*64==size
 return {"object":ident(p),"elf_class":64,"machine":43,"byte_order":"big","e_flags":h[6],"elf_header_bytes":64,"section_header_bytes":64,
   "symbol_entry_bytes":24,"section_alignment":32,"rodata_flags":2,"rodata_size":span,"rodata_file_offset":ro[4],
   "padding_between_symbols":0 if count==1 else 3,"symbols":rows,"data_sha256":sha(expected),"rodata_bytes_sha256":sha(want),"sections":names}
def provider_asm(data,profile):
 sc=[".section .rodata,\"a\",@progbits",".balign 32"]
 for i in range(1 if profile=="single" else 2):
  if i:sc.append(".zero 3")
  n=NAMES[i];sc += [".globl "+n,".type "+n+",@object",n+":",".byte "+",".join(map(str,data[17*i:17*i+17])),".size "+n+", .-"+n]
 sc.append('.section .note.GNU-stack,"",@progbits');return "\n".join(sc)+"\n"
def consumer_source(data,profile):
 text=[];count=1 if profile=="single" else 2
 for i in range(count):
  text.append("extern const unsigned char "+NAMES[i]+"[17];")
  text.append("static const unsigned char exp"+str(i)+"[17]={"+",".join(map(str,data[17*i:17*i+17]))+"};")
 text.append("int ordinary_consume(void){unsigned errors=0;")
 for i in range(count):
  text.append("const volatile unsigned char *p"+str(i)+"="+NAMES[i]+"; for(unsigned j=0;j<17;j++)errors+=p"+str(i)+"[j]!=exp"+str(i)+"[j];")
 text.append("return errors?2:0;}");return "\n".join(text)+"\n"
def main():
 ap=argparse.ArgumentParser()
 for n in ("compiler","stack-decoder","qemu-sparc64","sparc-root","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();qemu=a.qemu_sparc64.resolve();start=R/"tests/fixtures/hia_neutral_sparc64_rodata17_v1/start.c"
 root=a.sparc_root.resolve();bin=root/"usr/bin";gcc=bin/"sparc64-linux-gnu-gcc-14"
 for n,h in TOOLS.items():assert ident(bin/n)["sha256"]==h
 env=dict(os.environ,PATH=str(bin)+":/usr/bin:/bin",LD_LIBRARY_PATH=str(root/"usr/lib/x86_64-linux-gnu"))
 assert ident(comp)["sha256"]==COMP and ident(qemu)["sha256"]==QEMU and ident(start)["sha256"]==START
 assert ident(a.stack_decoder)["sha256"]==DEC
 spe=importlib.util.spec_from_file_location("stack",a.stack_decoder);decoder=importlib.util.module_from_spec(spe);spe.loader.exec_module(decoder)
 authored=run(sys.executable,R/"tools/author_hia_neutral_sparc64_rodata17_v1.py","--check").decode().splitlines()
 assert len(authored)==1
 report=[];startobj=d/"start.o";run(gcc,"-m64","-mcpu=v9",*FLAGS,"-c",start,"-o",startobj,env=env)
 for profile,(used,span,size,sourcehash,objhash) in PINS.items():
  count=1 if profile=="single" else 2;name="native_hia_neutral_sparc64_rodata17_"+profile+"_v1";decoder.NAMES={name}
  src=R/"src"/("hia_neutral_sparc64_rodata17_"+profile+"_v1.hepta");assert ident(src)["sha256"]==sourcehash
  functions=[];stacks=[];guards=[];dsos=[]
  for cold in range(2):
   o=d/f"{profile}{cold}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==objhash
   so=d/f"{profile}{cold}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
   assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
   stacks.append(decoder.analyze(so,4));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0
   lib=ctypes.CDLL(str(so));fn=getattr(lib,name);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;fn.restype=ctypes.c_uint64;functions.append((lib,fn));dsos.append(ident(so))
   gp=R/"tests/fixtures/hia_neutral_sparc64_rodata17_v1"/"guard.c";exe=d/f"guard_{profile}_{cold}"
   run("cc","-std=gnu11","-O2","-pthread",gp,"-L"+str(d),"-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:"+so.name,"-o",exe)
   g=json.loads(run(exe));assert g=={"status":"PASS","stack_bytes":16384,"caller_reserve_bytes":4096,"actual_calls":6,"guard_faults":8};guards.append(g)
  assert dsos[0]==dsos[1] and stacks[0]==stacks[1]
  rng=random.Random(20261224+used);patterns=[bytes(used),bytes([255])*used,bytes(range(used)),rng.randbytes(used)]
  rows=[];wrong=[];malformed=0;invalid=0;wrong_target=[]
  for ix,data in enumerate(patterns):
   outputs=[]
   for _,fn in functions:
    i=ctypes.create_string_buffer(b"\x73"*16+data+b"\x8c"*16,used+32);o=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*size+b"\x9d"*16,size+32)
    assert fn(ctypes.addressof(i)+16,used,ctypes.addressof(o)+16,size)==size
    assert i.raw==b"\x73"*16+data+b"\x8c"*16 and o.raw[:16]==b"\xc1"*16 and o.raw[-16:]==b"\x9d"*16
    outputs.append(o.raw[16:-16])
   assert outputs[0]==outputs[1]
   target=d/f"{profile}_{ix}_hia.o";target.write_bytes(outputs[0]);m=inspect(target,data,profile)
   assert b"There are no relocations" in run("readelf","-Wr",target) and not run("nm","-u",target).strip()
   apath=d/f"{profile}_{ix}_ref.S";apath.write_text(provider_asm(data,profile));ref=d/f"{profile}_{ix}_ref.o";run(gcc,"-m64","-mcpu=v9","-c",apath,"-o",ref,env=env);rm=inspect(ref,data,profile,False)
   c=d/f"{profile}_{ix}_consumer.c";c.write_text(consumer_source(data,profile));runs=[]
   for opt in ("O0","O2"):
    caller=d/f"{profile}_{ix}_{opt}.o";run(gcc,"-m64","-mcpu=v9","-"+opt,*FLAGS,"-c",c,"-o",caller,env=env)
    for arm,provider in [("HIA_DATA",target),("ASM_DATA",ref)]:
     exe=d/f"{profile}_{ix}_{opt}_{arm}";run(gcc,"-m64","-mcpu=v9","-nostdlib","-static","-no-pie","-Wl,-z,noexecstack","-Wl,-e,_start","-o",exe,startobj,caller,provider,env=env)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     runs.append({"arm":arm,"optimization":opt,"actual_bytes_compared":used,"exit":0,"consumer_elf":ident(exe)})
    if opt=="O2":
     for symbol_index in range(count):
      wrong_raw=bytearray(outputs[0]);offset=64+symbol_index*20+16;wrong_raw[offset]^=1
      changed_data=bytearray(data);changed_data[symbol_index*17+16]^=1;wo=d/f"{profile}_{ix}_wrong_{symbol_index}.o";wo.write_bytes(wrong_raw);inspect(wo,bytes(changed_data),profile)
      exe=d/f"{profile}_{ix}_wrong_{symbol_index}";run(gcc,"-m64","-mcpu=v9","-nostdlib","-static","-no-pie","-Wl,-z,noexecstack","-Wl,-e,_start","-o",exe,startobj,caller,wo,env=env)
      r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==2
      wrong.append({"pattern":ix,"symbol":NAMES[symbol_index],"mutated_symbol_final_byte":16,"actual_exit":2})
   # Incorrect same-byte shape metadata and wrong padding, never linked for execution.
   h=struct.unpack_from(">HHIQQQIHHHHHH",outputs[0],16);shoff=h[5];symoff=struct.unpack_from(">IIQQQQIIQQ",outputs[0],shoff+128)[4]
   mutations=[("symbol_size",symoff+24+16,16,">Q"),("section_alignment",shoff+64+48,16,">Q")]
   for label,off,val,fmt in mutations:
    b=bytearray(outputs[0]);struct.pack_into(fmt,b,off,val);p=d/f"{profile}_{ix}_{label}.o";p.write_bytes(b)
    try:inspect(p,data,profile)
    except (AssertionError,ValueError,IndexError,struct.error):malformed+=1
    else:raise RuntimeError("invalid structural mutation admitted: "+label)
   rpath=d/f"{profile}_{ix}_bad_x64.o";r=subprocess.run(["ld","-m","elf_x86_64","-r","-o",str(rpath),str(target)],capture_output=True)
   assert r.returncode and not rpath.exists();wrong_target.append({"pattern":ix,"exit":r.returncode,"no_output":True})
   rows.append({"pattern":ix,"input_sha256":sha(data),"actual_hia_elf64_be":m,"independent_asm_ref":rm,"two_cold_output_exact":True,"qemu_sparc64_consumers":runs})
  for _,fn in functions:
   i=ctypes.create_string_buffer(used);o=ctypes.create_string_buffer(b"\xa5"*size,size)
   for il,ol in [(used-1,size),(used+1,size),(used,size-1),(used,size+1),(0,size),(used,0)]:
    assert fn(i,il,o,ol)==BAD and o.raw==b"\xa5"*size;invalid+=1
  report.append({"profile":profile,"source_sha256":sourcehash,"machine_object_sha256":objhash,"host_elf64_prototype_dsos":dsos,
    "neutral_payload_bytes":used,"neutral_rodata_span":span,"neutral_output_object_bytes":size,"strict_static":stacks[0],
    "actual_guard_profiles":guards,"actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
    "valid_host_hia_calls":8,"actual_invalid_lengths_no_write":invalid,"actual_structural_metadata_refusals":malformed,
    "actual_wrong_final_byte_refusals":wrong,"actual_wrong_x64_target_link_refusals":wrong_target,"profiles":rows,
    "actual_sparc64_successful_consumers":16,"actual_sparc64_bytes_compared":16*used,"guard_source_sha256":ident(gp)["sha256"]})
 print(json.dumps({"schema":"hia-neutral-rodata-elf64-be-short-v1","status":"PASS_NEUTRAL_SINGLE_FIXED_ELF64_BE_SHORT_DATA_BYTES_ONLY",
  "scope":"One host x86-64 HIA neutral data byte-emitter prototype. Single 17-byte anonymous GLOBAL OBJECT, section align32. Actual sparc64 user-mode numeric C consumers against HIA data and independent assembler reference. No original Linux name/content, actual compiler grammar/prelink/kernel adoption, or sparc64-native HIA execution.",
  "compiler_sha256":COMP,"target_tool_sha256":TOOLS,"qemu_sparc64_sha256":QEMU,"stack_decoder_sha256":DEC,"start_sha256":START,"profiles":report,
  "actual_original_data_replacements":0,"actual_linux_replacements":0,"actual_compiler_replacements":0,"actual_sparc64_hia_machine_code_executions":0},indent=2,sort_keys=True))
if __name__=="__main__":main()
