#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and bind the complete privileged HPET object and independent guest images."""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, re, shutil, stat, struct, subprocess, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit("Assertions must remain enabled")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_x86_hpet_counter_v1 as author
import bootstrap_hia_kernel as compiler_lock
import check_disk_init_boot_stack as stack
from virtio_blk_legacy_support import elf, section_bytes_at
SCHEMA="heptakernel.x86-hpet-counter-build.v1"
SEEDS={"zero":0,"high64":0x12345678fffffff0}
SOURCE_NAMES=[
 "tools/author_x86_hpet_counter_v1.py","src/x86_hpet_counter_v1.hepta",
 "compatibility/x86-hpet-counter-v1-abi.json",
 "tools/bootstrap_hia_kernel.py","compatibility/hia-kernel-toolchain-lock.json",
 "tools/check_disk_init_boot_stack.py","tests/virtio_blk_legacy_support.py",
 "tests/fixtures/x86_hpet_counter_v1.S","tests/fixtures/x86_hpet_counter_v1.ld",
 "tools/build_x86_hpet_counter_v1.py"]
EXPECTED_SYMBOLS={"pml4":0x200000,"pdpt":0x201000,"pd0":0x202000,"pd3":0x203000,
 "pt_hpet":0x204000,"state_page":0x210000,"output_page":0x211000,"history":0x212000,
 "observer":0x214000,"boot_stack":0x220000,"boot_top":0x230000,"__kernel_end":0x230000}
def sha(raw): return hashlib.sha256(raw).hexdigest()
def write_json(path,value): path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def identity(path):
 p=Path(path).absolute()
 assert not p.is_symlink() and p.resolve()==p and p.is_file(),str(p)
 raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(p.stat().st_mode))
def check_identity(row):
 assert identity(row["path"])==row,row["path"]
def source_inputs():
 raw=author.generate().encode()
 abi=(json.dumps(author.contract(),sort_keys=True,indent=2)+"\n").encode()
 assert (ROOT/"src/x86_hpet_counter_v1.hepta").read_bytes()==raw
 assert (ROOT/"compatibility/x86-hpet-counter-v1-abi.json").read_bytes()==abi
 assert re.findall(r"^fn (f[0-9]+)\(",raw.decode(),re.M)==["f"+str(i) for i in range(11)]
 assert raw.startswith((author.PROFILE+"\nexports(f0,f1)\n").encode())
 assert b"\nimport " not in raw
 return [identity(ROOT/name) for name in SOURCE_NAMES]
def command(output,stem,argv,*,data=None,env=None):
 started=time.monotonic_ns()
 result=subprocess.run([str(x) for x in argv],input=data,env=env,capture_output=True,timeout=180)
 (output/(stem+".stdout")).write_bytes(result.stdout)
 (output/(stem+".stderr")).write_bytes(result.stderr)
 row=dict(argv=[str(x) for x in argv],environment=env,returncode=result.returncode,
  input_sha256=sha(data) if data is not None else None,
  elapsed_ns=time.monotonic_ns()-started,
  stdout=identity(output/(stem+".stdout")),stderr=identity(output/(stem+".stderr")))
 write_json(output/(stem+".command.json"),row)
 assert result.returncode==0,(stem,result.returncode,result.stderr.decode(errors="replace"))
 assert not result.stderr,(stem,result.stderr.decode(errors="replace"))
 return result.stdout
def parse_decoding(raw,base,rendering):
 cursor=base; result={}
 for line in rendering.splitlines():
  match=re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$",line)
  if not match: continue
  address=int(match[1],16);octets=bytes.fromhex(match[2])
  assert address==cursor and 0<len(octets)<=15
  assert raw[address-base:address-base+len(octets)]==octets
  words=match[3].split("#",1)[0].strip().split(None,1)
  assert words
  result[address]=stack.Instruction(address,octets,words[0],words[1] if len(words)==2 else "")
  cursor+=len(octets)
 assert cursor==base+len(raw)
 return result
def object_binding(raw):
 value=elf(raw);sections=value["sections"];symbols=value["symbols"]
 assert (value["bits"],value["kind"],value["machine"],value["entry"])==(64,1,62,0)
 assert set(sections)=={"",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text"}
 assert set(symbols)=={"f0","f1"}
 assert not sections[".rela.text"]["data"] and not value["segments"]
 text=sections[".text"];assert text["flags"]==6 and text["alignment"]==16
 exports=[]
 for name,args in [("f0",4),("f1",5)]:
  s=symbols[name]
  assert s["info"]==18 and s["other"]==0 and s["section"]==text["index"]
  assert 0<s["size"] and s["value"]+s["size"]<=len(text["data"])
  exports.append(dict(symbol=name,parameters_u64=args,result_bits=64,
   offset=s["value"],size=s["size"],wrapper_sha256=sha(text["data"][s["value"]:s["value"]+s["size"]])))
 return value,dict(whole_object_sha256=sha(raw),whole_object_bytes=len(raw),
  complete_text_sha256=sha(text["data"]),complete_text_bytes=len(text["data"]),
  exports=exports,imports=[],relocations=0,typed_metadata_section=False,
  source_profile=author.PROFILE,complete_declared_functions=11)
def image_binding(directory,native,recorded=False):
 raw64=(directory/"image64.elf").read_bytes();raw32=(directory/"image.elf").read_bytes()
 a,b=elf(raw64),elf(raw32)
 assert (a["bits"],a["kind"],b["bits"],b["kind"])==(64,2,32,2)
 symbols={name:r["value"] for name,r in a["symbols"].items()}
 assert all(symbols[k]==v for k,v in EXPECTED_SYMBOLS.items())
 assert set(b["symbols"])==set(a["symbols"])
 for name,row in a["symbols"].items():
  other=b["symbols"][name]
  assert all(row[k]==other[k] for k in ("name","info","other","section","size"))
  if row["section"]==65521 and name in ("OWNER","COUNTER_SEED"):
   wanted={"OWNER":0x485045540001,"COUNTER_SEED":SEEDS[directory.name]}[name]
   assert row["value"]==wanted and other["value"]==wanted&0xffffffff
  else:assert row["value"]==other["value"]
 assert a["entry"]==b["entry"]==symbols["_start"]
 text=native["sections"][".text"]["data"];base=symbols["__native_start"]
 assert symbols["__native_end"]-base==len(text)
 assert a["sections"][".native"]["data"]==b["sections"][".native"]["data"]==text
 for name in ("f0","f1"):
  source=native["symbols"][name]
  assert a["symbols"][name]["value"]==base+source["value"]
  assert a["symbols"][name]["size"]==b["symbols"][name]["size"]==source["size"]
 alloc=[]
 for name,section in a["sections"].items():
  if not section["flags"]&2: continue
  other=b["sections"][name]
  assert all(section[k]==other[k] for k in ("type","flags","address","size","alignment","data"))
  alloc.append({k:section[k] for k in ("name","type","flags","address","size","alignment")})
 loads=[s for s in a["segments"] if s["type"]==1]
 otherloads=[s for s in b["segments"] if s["type"]==1]
 assert len(loads)==len(otherloads)==2
 for x,y in zip(loads,otherloads):
  assert all(x[k]==y[k] for k in ("flags","address","physical","file_bytes","memory_bytes"))
  assert x["physical"]==x["address"]
  assert raw64[x["offset"]:x["offset"]+x["file_bytes"]]==raw32[y["offset"]:y["offset"]+y["file_bytes"]]
 assert loads[0]["flags"]==5 and loads[0]["physical"]==0x100000
 assert loads[0]["physical"]+loads[0]["memory_bytes"]<0x1f0000
 assert loads[1]["flags"]==6 and loads[1]["physical"]==0x200000
 assert loads[1]["memory_bytes"]==0x30000 and loads[1]["file_bytes"]==0
 assert all(s["type"] not in (4,9) or not s["size"] for s in a["sections"].values())
 assert a["sections"][".multiboot"]["offset"]<8192
 header=a["sections"][".multiboot"]["data"]
 assert len(header)==12 and sum(struct.unpack("<3I",header))&0xffffffff==0
 native_decoded=parse_decoding(text,base,(directory/"native-decode.stdout").read_text())
 analysis=stack.Analyzer(native_decoded,[(base,base+len(text))],symbols,None,65536)
 roots={name:analysis.function(symbols[name]) for name in ("f0","f1")}
 maximum=max(row["bytes"]+8 for row in roots.values())
 assert maximum*3+4096<=65536-512,maximum
 assert len(analysis.functions)==13
 assert not analysis.handoff_sites
 # Inspect the complete fixture's reachable 64-bit code, excluding its GDT data.
 fixture_start=symbols["long64"];fixture_end=symbols["observe_timers_end"]
 fixture=section_bytes_at(a,fixture_start,fixture_end-fixture_start)
 decoded=parse_decoding(fixture,fixture_start,(directory/"fixture-decode.stdout").read_text())
 calls=[];stack_changes=[]
 for address,ins in decoded.items():
  if ins.operation=="call":
   target=stack.direct_target(ins)
   assert target in (symbols["f0"],symbols["f1"],symbols["observe_counter"],symbols["observe_timers"])
   calls.append(dict(site=address,target=target))
  destination=ins.operands.split(",",1)[0]
  if destination in stack.SP_NAMES and ins.operation not in stack.READ_ONLY:
   assert ins.operation=="mov" and destination=="rsp" and ins.operands=="rsp,0x230000"
   stack_changes.append(address)
  if ins.operation in ("push","pop","pushf","leave"):
   assert (ins.operation,ins.operands,ins.raw) in (("pushf","",b"\x9c"),("pop","rax",b"\x58"))
 assert len(stack_changes)==1
 assert len([r for r in calls if r["target"]==symbols["f0"]])==1
 assert len([r for r in calls if r["target"]==symbols["f1"]])==1
 assert symbols["init_return"]==symbols["init_call"]+5
 assert symbols["sample_return"]==symbols["sample_call"]+5
 proof=dict(schema="heptakernel.x86-hpet-counter-stack.v1",
  method="unchanged full native Analyzer plus complete fixed fixture instruction inspection",
  roots=roots,functions=sorted(analysis.functions.values(),key=lambda x:x["start"]),
  native_reachable_functions=len(analysis.functions),
  terminal_checked_trap_sites=sorted(analysis.trap_sites),
  complete_native_decoded_instructions=len(native_decoded),
  fixture_calls=calls,fixture_stack_initializations=stack_changes,
  worst_export_call_bytes=maximum,stack_bytes=65536,bottom_guard_bytes=512,
  required_bytes=maximum*3+4096,capacity_multiple=3,additional_reserve_bytes=4096,
  asynchronous_nmi_or_interrupt_stack_proof=False)
 return dict(symbols=symbols,segments=loads,allocated_sections=alloc,
  object_complete_in_both_images=True,stack=proof,
  image64=identity(directory/"image64.elf"),image=identity(directory/"image.elf"))
def decode_file(output,stem,raw,base,objdump):
 path=output/(stem+"-input.bin");path.write_bytes(raw)
 rendering=command(output,stem,[objdump,"-D","-z","-w","-b","binary","-m","i386:x86-64",
  "-M","intel","--insn-width=16","--adjust-vma="+str(base),path])
 parse_decoding(raw,base,rendering.decode())
def verify(report_path):
 report_path=Path(report_path).resolve();built=json.loads(report_path.read_bytes())
 assert built["schema"]==SCHEMA and built["status"]=="BUILT"
 assert built["source_inputs"]==source_inputs()
 for row in built["tool_identities"].values(): check_identity(row)
 assert compiler_lock.validate_compiler(Path(built["toolchain"]))==built["compiler_qualification"]
 for row in built["artifacts"]: check_identity(row)
 directory=report_path.parent
 native,binding=object_binding((directory/"native.o").read_bytes())
 assert binding==built["native_object"]
 assert (directory/"native.o").read_bytes()==(directory/"native-repeat.o").read_bytes()
 for name in SEEDS:
  assert image_binding(directory/name,native,True)==built["images"][name]
 assert built["native_subject_calls"]==built["guest_executions"]==0
 return built
def build(toolchain,output):
 output=Path(output).absolute();assert output.resolve()==output and not output.exists()
 output.mkdir(parents=True)
 before=source_inputs()
 toolchain=Path(toolchain).resolve()
 qualification=compiler_lock.validate_compiler(toolchain)
 compiler=toolchain/"compiler-rebuilt-2"
 tools={name:Path(shutil.which(name)).resolve() for name in ("as","ld","objcopy","objdump")}
 tool_ids={name:identity(path) for name,path in tools.items()}
 tool_ids["compiler"]=identity(compiler)
 source=(ROOT/"src/x86_hpet_counter_v1.hepta").read_bytes()
 (output/"source.hepta").write_bytes(source)
 for stem,name in [("compile-1","native.o"),("compile-2","native-repeat.o")]:
  result=command(output,stem,[compiler],data=source,env={"PATH":""})
  assert result.startswith(b"\x7fELF")
  (output/name).write_bytes(result)
 assert (output/"native.o").read_bytes()==(output/"native-repeat.o").read_bytes()
 native,binding=object_binding((output/"native.o").read_bytes())
 images={}
 for name,seed in SEEDS.items():
  case=output/name;case.mkdir()
  command(case,"assemble",[tools["as"],"--64","--defsym","COUNTER_SEED="+hex(seed),
   "-o",case/"fixture.o",ROOT/"tests/fixtures/x86_hpet_counter_v1.S"])
  command(case,"link",[tools["ld"],"-m","elf_x86_64","--build-id=none",
   "-T",ROOT/"tests/fixtures/x86_hpet_counter_v1.ld","-o",case/"image64.elf",
   case/"fixture.o",output/"native.o"])
  command(case,"convert",[tools["objcopy"],"-O","elf32-i386",case/"image64.elf",case/"image.elf"])
  parsed=elf((case/"image64.elf").read_bytes());symbols=parsed["symbols"]
  base=symbols["__native_start"]["value"]
  decode_file(case,"native-decode",native["sections"][".text"]["data"],base,tools["objdump"])
  start=symbols["long64"]["value"];end=symbols["observe_timers_end"]["value"]
  decode_file(case,"fixture-decode",section_bytes_at(parsed,start,end-start),start,tools["objdump"])
  images[name]=image_binding(case,native)
 assert source_inputs()==before
 assert {name:identity(path) for name,path in tools.items()}=={k:v for k,v in tool_ids.items() if k!="compiler"}
 assert identity(compiler)==tool_ids["compiler"]
 artifacts=[identity(p) for p in sorted(output.rglob("*")) if p.is_file()]
 report=dict(schema=SCHEMA,status="BUILT",source_inputs=before,toolchain=str(toolchain),
  compiler_qualification=qualification,tool_identities=tool_ids,native_object=binding,images=images,
  artifacts=artifacts,compiler_invocations=2,native_subject_calls=0,guest_executions=0,
  production_runtime_integrated=False,cpu_accounting_connected=False,full_linux_acceptance="HOLD")
 write_json(output/"report.json",report)
 assert verify(output/"report.json")==report
 return report
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--toolchain",type=Path)
 parser.add_argument("--output",type=Path)
 parser.add_argument("--verify-report",type=Path)
 args=parser.parse_args()
 if args.verify_report:
  assert args.toolchain is None and args.output is None
  report=verify(args.verify_report);status="BUILD_BINDINGS_READ_BACK"
 else:
  assert args.toolchain is not None and args.output is not None
  report=build(args.toolchain,args.output);status=report["status"]
 print(json.dumps(dict(status=status,complete_objects=1,complete_text_bytes=report["native_object"]["complete_text_bytes"],
  exports=["f0","f1"],images=len(report["images"]),
  worst_stack_bytes=max(i["stack"]["worst_export_call_bytes"] for i in report["images"].values()),
  native_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
