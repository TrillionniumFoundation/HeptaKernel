#!/usr/bin/env python3
"""Separate neutral 17-byte i386 data-only ELF prototypes; host HIA emitters."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
QEMU="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
START="ce039a8fa027d32eb7d6d6fb6d11613f304f5cf81008d3ddefa0cc48e20c7de1"
NAMES=("__ordinary_small_a","__ordinary_small_b")
PINS={"single":(17,17,432,"3e9c1e19b9f125a5e0fb9021b2adc521c9c191e5de93e6db2aa07abbfeb20753","454f1f10b51738afe7c804f1681c0529338c6cc798523b9d4feaa764efb3f260"),
 "pair":(34,37,488,"4a6774f8189992df3a0b205b2575f70bc7b6fb6f078e8cded1333c9cf0abf6ac","e5b1ef925c354a28d83e6b120abd86be8674abf7105d3d22783f78c937936c2d")}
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
 assert raw[:7]==b"\x7fELF\x01\x01\x01"
 h=struct.unpack_from("<HHIIIIIHHHHHH",raw,16);assert h[0:2]==(1,3) and h[7]==52 and h[10]==40
 secs=[struct.unpack_from("<IIIIIIIIII",raw,h[5]+i*40) for i in range(h[11])]
 def body(s):assert s[4]+s[5]<=len(raw);return raw[s[4]:s[4]+s[5]]
 names=[cstr(body(secs[h[12]]),s[0]) for s in secs]
 idx=names.index(".rodata");ro=secs[idx]
 assert ro[1]==1 and ro[2]==2 and ro[5]==span and ro[8]==32
 want=expected if count==1 else expected[:17]+bytes(3)+expected[17:]
 assert body(ro)==want
 sy=next(s for s in secs if s[1]==2);assert sy[9]==16;strings=body(secs[sy[6]]);rows=[]
 for i in range(0,sy[5],16):
  n,value,nbytes,info,other,ndx=struct.unpack_from("<IIIBBH",body(sy),i);name=cstr(strings,n)
  if name in NAMES:
   assert info==0x11 and other==0 and ndx==idx and nbytes==17
   rows.append({"name":name,"offset":value,"size":nbytes,"type":"OBJECT","binding":"GLOBAL"})
 rows.sort(key=lambda x:x["offset"])
 assert [(x["name"],x["offset"]) for x in rows]==list(zip(NAMES[:count],[0] if count==1 else [0,20]))
 if neutral:
  assert len(raw)==size and names==["",".rodata",".symtab",".strtab",".shstrtab",".note.GNU-stack"] and ro[4]==64
  assert all(not(s[2]&4) and s[1] not in (4,9) for s in secs) and sy[5]==(count+1)*16 and h[5]+6*40==size
 return {"object":ident(p),"elf_class":32,"machine":3,"elf_header_bytes":52,"section_header_bytes":40,
   "symbol_entry_bytes":16,"section_alignment":32,"rodata_flags":2,"rodata_size":span,"rodata_file_offset":ro[4],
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
 for n in ("compiler","stack-decoder","qemu-i386","start32","build"):ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();start=a.start32.resolve()
 assert ident(comp)["sha256"]==COMP and ident(qemu)["sha256"]==QEMU and ident(start)["sha256"]==START
 assert ident(a.stack_decoder)["sha256"]==DEC
 spe=importlib.util.spec_from_file_location("stack",a.stack_decoder);decoder=importlib.util.module_from_spec(spe);spe.loader.exec_module(decoder)
 authored=run(sys.executable,R/"tools/author_hia_neutral_rodata_elf32_short_v1.py","--check").decode().splitlines()
 assert len(authored)==2
 report=[];startobj=d/"start32.o";run("cc","-m32","-c",start,"-o",startobj)
 for profile,(used,span,size,sourcehash,objhash) in PINS.items():
  count=1 if profile=="single" else 2;name="native_hia_neutral_rodata_elf32_short_"+profile+"_v1";decoder.NAMES={name}
  src=R/"src"/("hia_neutral_rodata_elf32_short_"+profile+"_v1.hepta");assert ident(src)["sha256"]==sourcehash
  functions=[];stacks=[];guards=[];dsos=[]
  for cold in range(2):
   o=d/f"{profile}{cold}.o";o.write_bytes(run(comp,input=src.read_bytes(),env={"PATH":""}));assert ident(o)["sha256"]==objhash
   so=d/f"{profile}{cold}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
   assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
   stacks.append(decoder.analyze(so,4));assert stacks[-1]["engineering_pass"]==1 and stacks[-1]["engineering_hold"]==0
   lib=ctypes.CDLL(str(so));fn=getattr(lib,name);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;fn.restype=ctypes.c_uint64;functions.append((lib,fn));dsos.append(ident(so))
   gp=R/"tests/fixtures/hia_neutral_rodata_elf32_short_v1"/("guard_"+profile+".c");exe=d/f"guard_{profile}_{cold}"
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
   apath=d/f"{profile}_{ix}_ref.S";apath.write_text(provider_asm(data,profile));ref=d/f"{profile}_{ix}_ref.o";run("cc","-m32","-c",apath,"-o",ref);rm=inspect(ref,data,profile,False)
   c=d/f"{profile}_{ix}_consumer.c";c.write_text(consumer_source(data,profile));runs=[]
   for opt in ("O0","O2"):
    caller=d/f"{profile}_{ix}_{opt}.o";run("cc","-m32","-"+opt,*FLAGS,"-c",c,"-o",caller)
    for arm,provider in [("HIA_DATA",target),("ASM_DATA",ref)]:
     exe=d/f"{profile}_{ix}_{opt}_{arm}";run("ld","-m","elf_i386","-z","noexecstack","-e","_start","-o",exe,startobj,caller,provider)
     r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
     runs.append({"arm":arm,"optimization":opt,"actual_bytes_compared":used,"exit":0,"consumer_elf":ident(exe)})
    if opt=="O2":
     for symbol_index in range(count):
      wrong_raw=bytearray(outputs[0]);offset=64+symbol_index*20+16;wrong_raw[offset]^=1
      changed_data=bytearray(data);changed_data[symbol_index*17+16]^=1;wo=d/f"{profile}_{ix}_wrong_{symbol_index}.o";wo.write_bytes(wrong_raw);inspect(wo,bytes(changed_data),profile)
      exe=d/f"{profile}_{ix}_wrong_{symbol_index}";run("ld","-m","elf_i386","-z","noexecstack","-e","_start","-o",exe,startobj,caller,wo)
      r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==2
      wrong.append({"pattern":ix,"symbol":NAMES[symbol_index],"mutated_symbol_final_byte":16,"actual_exit":2})
   # Incorrect same-byte shape metadata and wrong padding, never linked for execution.
   h=struct.unpack_from("<HHIIIIIHHHHHH",outputs[0],16);shoff=h[5];symoff=struct.unpack_from("<IIIIIIIIII",outputs[0],shoff+80)[4]
   mutations=[("symbol_size",symoff+16+8,16,"<I"),("section_alignment",shoff+40+32,16,"<I")]
   if count==2:mutations += [("second_symbol_offset",symoff+32+4,19,"<I"),("nonzero_padding",64+17,1,"<B")]
   for label,off,val,fmt in mutations:
    b=bytearray(outputs[0]);struct.pack_into(fmt,b,off,val);p=d/f"{profile}_{ix}_{label}.o";p.write_bytes(b)
    try:inspect(p,data,profile)
    except (AssertionError,ValueError,IndexError,struct.error):malformed+=1
    else:raise RuntimeError("invalid structural mutation admitted: "+label)
   rpath=d/f"{profile}_{ix}_bad_x64.o";r=subprocess.run(["ld","-m","elf_x86_64","-r","-o",str(rpath),str(target)],capture_output=True)
   assert r.returncode and not rpath.exists() and b"incompatible" in r.stderr;wrong_target.append({"pattern":ix,"exit":r.returncode,"no_output":True})
   rows.append({"pattern":ix,"input_sha256":sha(data),"actual_hia_elf32":m,"independent_asm_ref":rm,"two_cold_output_exact":True,"qemu_i386_consumers":runs})
  for _,fn in functions:
   i=ctypes.create_string_buffer(used);o=ctypes.create_string_buffer(b"\xa5"*size,size)
   for il,ol in [(used-1,size),(used+1,size),(used,size-1),(used,size+1),(0,size),(used,0)]:
    assert fn(i,il,o,ol)==BAD and o.raw==b"\xa5"*size;invalid+=1
  report.append({"profile":profile,"source_sha256":sourcehash,"machine_object_sha256":objhash,"host_elf64_prototype_dsos":dsos,
    "neutral_payload_bytes":used,"neutral_rodata_span":span,"neutral_output_object_bytes":size,"strict_static":stacks[0],
    "actual_guard_profiles":guards,"actual_guard_calls":sum(x["actual_calls"] for x in guards),"actual_guard_faults":sum(x["guard_faults"] for x in guards),
    "valid_host_hia_calls":8,"actual_invalid_lengths_no_write":invalid,"actual_structural_metadata_refusals":malformed,
    "actual_wrong_final_byte_refusals":wrong,"actual_wrong_x64_target_link_refusals":wrong_target,"profiles":rows,
    "actual_i386_successful_consumers":16,"actual_i386_bytes_compared":16*used,"guard_source_sha256":ident(gp)["sha256"]})
 print(json.dumps({"schema":"hia-neutral-rodata-elf32-short-v1","status":"PASS_NEUTRAL_SINGLE_AND_PAIR_FIXED_ELF32_SHORT_DATA_BYTES_ONLY",
  "scope":"Two separate host x86-64 HIA neutral data byte-emitter prototypes. Single 17-byte anonymous GLOBAL OBJECT or two 17-byte anonymous GLOBAL OBJECTs with three zero padding bytes, section align32. Actual i386 user-mode numeric C consumers against HIA data and independent assembler reference. No original Linux name/content, actual compiler grammar/prelink/kernel adoption, or i386-native HIA execution.",
  "compiler_sha256":COMP,"qemu_i386_sha256":QEMU,"stack_decoder_sha256":DEC,"start32_sha256":START,"profiles":report,
  "actual_original_data_replacements":0,"actual_linux_replacements":0,"actual_compiler_replacements":0,"actual_i386_hia_machine_code_executions":0},indent=2,sort_keys=True))
if __name__=="__main__":main()
