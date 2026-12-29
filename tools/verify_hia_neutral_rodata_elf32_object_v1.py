#!/usr/bin/env python3
"""Host x86-64 HIA executable produces a neutral i386 data-only ELF32 byte object."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SOURCE="1da94215f95d6755d33c2b057e82b594583e5d53464c1a2c46e67137ca5eef1a"
OBJ="86b68cc742f79c5ddef48ea50330e58039dd5ac4a89e8ce23855be930f13adc2"
DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
CROSS="ed07754e2489b60eb6b5c36d5e4c632545709102b7a674213a0580068b21511d"
QEMU="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
SIZE=664;BAD=1<<63;SYM="native_hia_neutral_rodata_elf32_object_v1"
FIXTURE_SHA={"start32.S":"ce039a8fa027d32eb7d6d6fb6d11613f304f5cf81008d3ddefa0cc48e20c7de1","consumer.c.in":"8966db96e0b4d50cdaf4f034a08f14e870f79c5b303e6a6afbcbc98f64171fb6","provider.c.in":"4bc5d8149598c2dcbfddd0cf7c11d2864bba2756dd33be86a51b8825894b12e8"}
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(*args,**kw):
 r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if r.returncode:raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
 return r.stdout
def imported(path,name,expected):
 assert sha(path.read_bytes())==expected
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def inspect(path,data,cross):
 meta=cross.inspect(path,data,32);raw=path.read_bytes()
 assert len(raw)==SIZE and meta["sections"]==["",".rodata",".symtab",".strtab",".shstrtab",".note.GNU-stack"]
 h=struct.unpack_from("<HHIIIIIHHHHHH",raw,16);assert h[5]==424 and h[11]==6 and h[12]==4
 secs=[struct.unpack_from("<IIIIIIIIII",raw,h[5]+40*i) for i in range(6)]
 assert secs[1][4:6]==(64,256) and secs[2][4:6]==(320,32) and secs[2][8:10]==(4,16)
 assert secs[3][4:6]==(352,19) and secs[4][4:6]==(371,51) and secs[5][4:6]==(422,0)
 assert all(not(s[2]&4) and s[1] not in (4,9) for s in secs) and secs[5][2]==0
 assert all(s[4]+s[5]<=424 for s in secs)
 meta["section_header_offset"]=h[5];meta["data_offset"]=64
 return meta
def main():
 ap=argparse.ArgumentParser()
 for name in ["compiler","stack-decoder","cross-verifier","cross-fixtures","qemu-i386","build"]:ap.add_argument("--"+name,type=Path,required=True)
 a=ap.parse_args();compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True)
 assert sha(compiler.read_bytes())==COMP and sha(qemu.read_bytes())==QEMU
 cross=imported(a.cross_verifier.resolve(),"cross",CROSS)
 decoder=imported(a.stack_decoder.resolve(),"stack",DEC);decoder.NAMES={SYM}
 fixtures=a.cross_fixtures.resolve()
 for p,expected in FIXTURE_SHA.items():assert sha((fixtures/p).read_bytes())==expected
 src=R/"src/hia_neutral_rodata_elf32_object_v1.hepta";assert sha(src.read_bytes())==SOURCE
 assert run(sys.executable,R/"tools/author_hia_neutral_rodata_elf32_object_v1.py","--check").decode().strip()==SOURCE
 funcs=[];stacks=[];guards=[];dsos=[]
 for j in [0,1]:
  o=d/f"emitter{j}.o";o.write_bytes(run(compiler,input=src.read_bytes(),env={"PATH":""}));assert sha(o.read_bytes())==OBJ
  so=d/f"emitter{j}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  h=run("readelf","-h",o);assert b"ELF64" in h and b"X86-64" in h
  stacks.append(decoder.analyze(so,4));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0
  l=ctypes.CDLL(str(so));f=getattr(l,SYM);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;f.restype=ctypes.c_uint64
  funcs.append((l,f));dsos.append(ident(so))
  guard=R/"tests/fixtures/hia_neutral_rodata_elf32_object_v1/guard.c";exe=d/f"guard{j}"
  run("cc","-std=gnu11","-O2","-pthread",guard,"-L"+str(d),"-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:"+so.name,"-o",exe)
  g=json.loads(run(exe));assert g=={"status":"PASS","stack_bytes":16384,"caller_reserve_bytes":4096,"actual_calls":6,"guard_faults":8};guards.append(g)
 assert stacks[0]==stacks[1] and dsos[0]==dsos[1]
 rng=random.Random(20261224);patterns=[bytes(256),bytes([255])*256,bytes(range(256)),rng.randbytes(256)]
 assert [sha(x) for x in patterns]==cross.ROOT_PATTERNS
 start=d/"start32.o";run("cc","-m32","-c",fixtures/"start32.S","-o",start)
 flags=["-ffreestanding","-fno-pic","-fno-pie","-fno-stack-protector","-fno-asynchronous-unwind-tables"]
 profiles=[];malformed=0;mutated=[];wrong_cross=[]
 for idx,data in enumerate(patterns):
  outputs=[]
  for _,f in funcs:
   i=ctypes.create_string_buffer(b"\x73"*16+data+b"\x8c"*16,288)
   o=ctypes.create_string_buffer(b"\xc1"*16+b"\xa5"*SIZE+b"\x9d"*16,SIZE+32)
   assert f(ctypes.addressof(i)+16,256,ctypes.addressof(o)+16,SIZE)==SIZE
   assert i.raw==b"\x73"*16+data+b"\x8c"*16 and o.raw[:16]==b"\xc1"*16 and o.raw[-16:]==b"\x9d"*16
   outputs.append(o.raw[16:-16])
  assert outputs[0]==outputs[1]
  target=d/f"hia_data_{idx}.o";target.write_bytes(outputs[0]);meta=inspect(target,data,cross)
  assert b"There are no relocations" in run("readelf","-Wr",target) and not run("nm","-u",target).strip()
  assert b"OBJECT  GLOBAL" in run("readelf","-Ws",target)
  cp=d/f"ref_{idx}.c";cross.write_template(cp,(fixtures/"provider.c.in").read_text(),data)
  co=d/f"ref_{idx}.o";run("cc","-m32","-O2",*flags,"-c",cp,"-o",co);refmeta=cross.inspect(co,data,32)
  cs=d/f"consumer_{idx}.c";cross.write_template(cs,(fixtures/"consumer.c.in").read_text(),data)
  consumer_profiles=[]
  for opt in ["O0","O2"]:
   consumer=d/f"consumer_{idx}_{opt}.o";run("cc","-m32","-"+opt,*flags,"-c",cs,"-o",consumer)
   for arm,provider in [("HIA_DATA",target),("C_DATA",co)]:
    xe=d/f"linked_{idx}_{opt}_{arm}";run("ld","-m","elf_i386","-z","noexecstack","-e","_start","-o",xe,start,consumer,provider)
    r=subprocess.run([str(qemu),str(xe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
    consumer_profiles.append({"optimization":opt,"arm":arm,"actual_bytes_compared":256,"exit":0,"consumer":ident(consumer),"linked_elf":ident(xe)})
   if opt=="O2":
    wrong=bytearray(outputs[0]);wrong[64+137]^=1;actual=bytearray(data);actual[137]^=1
    wo=d/f"wrong_{idx}.o";wo.write_bytes(wrong);inspect(wo,bytes(actual),cross)
    xe=d/f"wrong_{idx}_linked";run("ld","-m","elf_i386","-z","noexecstack","-e","_start","-o",xe,start,consumer,wo)
    r=subprocess.run([str(qemu),str(xe)],capture_output=True);assert r.returncode==2
    mutated.append({"pattern":idx,"changed_payload_byte":137,"actual_exit":2})
  for name,offset,value,fmt in [("size",344,255,"<I"),("symbol_binding",348,1,"<B"),("section_flags",472,6,"<I"),("machine",18,62,"<H")]:
   bad=bytearray(outputs[0]);struct.pack_into(fmt,bad,offset,value);bp=d/f"malformed_{idx}_{name}.o";bp.write_bytes(bad)
   try:inspect(bp,data,cross)
   except (AssertionError,ValueError,IndexError,struct.error):malformed+=1
   else:raise RuntimeError(("malformed object unexpectedly accepted",name))
  rej=d/f"rejected_x64_{idx}.o";r=subprocess.run(["ld","-m","elf_x86_64","-r","-o",str(rej),str(target)],capture_output=True)
  assert r.returncode!=0 and not rej.exists() and b"incompatible" in r.stderr
  wrong_cross.append({"pattern":idx,"wrong_target":64,"actual_exit":r.returncode,"output_absent":True})
  profiles.append({"pattern":idx,"input_sha256":sha(data),"actual_hia_emitted_elf32":meta,"cold_output_identical":True,"foreign_c_reference":refmeta,"qemu_i386_consumers":consumer_profiles})
 invalid=0
 for _,f in funcs:
  i=ctypes.create_string_buffer(256);o=ctypes.create_string_buffer(b"\xa5"*SIZE,SIZE)
  for il,ol in [(255,SIZE),(257,SIZE),(256,SIZE-1),(256,SIZE+1),(0,SIZE),(256,0)]:
   assert f(i,il,o,ol)==BAD and o.raw==b"\xa5"*SIZE;invalid+=1
 assert malformed==16 and invalid==12
 print(json.dumps({"schema":"hia-neutral-rodata-elf32-object-v1","status":"PASS_NEUTRAL_HOST_HIA_ELF32_DATA_BYTES_EMISSION_ONLY",
  "scope":"Ordinary qualified x86-64 HIA executable writes fixed neutral immutable ELF32 i386 ET_REL bytes. Actual i386 user-mode QEMU C consumer reads data. No i386 HIA native execution claim or compiler grammar/prelink/kernel/original symbol adoption.",
  "compiler_sha256":COMP,"emitter_machine":"ELF64 x86-64","source_sha256":SOURCE,"object_sha256":OBJ,"two_cold_machine_objects_exact":True,
  "emitter_dso":dsos,"strict_static":stacks[0],"stack_decoder_sha256":DEC,
  "actual_guard_profiles":guards,"actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
  "actual_hia_emitter_calls":len(patterns)*len(funcs),"profiles":profiles,"actual_i386_hia_data_consumer_runs":8,
  "actual_i386_c_reference_consumer_runs":8,"actual_i386_bytes_compared":4096,
  "actual_malformed_object_structural_refusals":malformed,"actual_invalid_lengths_no_write":invalid,
  "actual_mutated_data_qemu_refusals":mutated,"actual_wrong_x64_target_link_refusals":wrong_cross,
  "guard_source_sha256":sha(guard.read_bytes()),"cross_verifier_sha256":CROSS,"prior_cross_fixture_sha256":FIXTURE_SHA,"qemu_i386_sha256":QEMU,
  "actual_i386_hia_machine_code_executions":0,"actual_original_symbol_replacements":0,"actual_compiler_replacements":0,"actual_linux_replacements":0},indent=2,sort_keys=True))
if __name__=="__main__":main()
