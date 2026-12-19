#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently read a completed compiler pair and parse ELF bytes; execute no produced image."""
import collections
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import sys

BASE=Path("/tmp/heptakernel-8180-kernel-compile-01")
OUT=BASE/"compiler-build-01"
LIMIT=8*1024*1024
def need(value,message):
    if not value: raise ValueError(message)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def pairs(items):
    result={}
    for key,value in items:
        need(key not in result,"duplicate JSON key")
        result[key]=value
    return result
def bad_constant(value):
    raise ValueError("nonfinite JSON: "+value)
def parse(raw):
    return json.loads(raw.decode("ascii"),object_pairs_hook=pairs,parse_constant=bad_constant)
saved={}
def read(path,cap=LIMIT):
    path=Path(path)
    need(path.is_absolute(),"absolute path")
    cursor=Path(path.anchor)
    for part in path.parts[1:]:
        cursor/=part
        need(not cursor.is_symlink(),"symlink")
    a=path.stat()
    need(stat.S_ISREG(a.st_mode) and a.st_size<=cap,"bounded regular data")
    with path.open("rb") as stream: raw=stream.read(cap+1)
    b=path.stat()
    need(len(raw)==a.st_size<=cap and
         all(getattr(a,k)==getattr(b,k) for k in
             ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"stable whole data")
    saved[str(path)]=(raw,format(stat.S_IMODE(a.st_mode),"04o"))
    return raw
def pinned(path,expected):
    raw=read(path,expected["bytes"])
    need(identity(raw)==expected,"whole identity "+str(path))
    return raw
REPORT={"bytes":4363,"sha256":"85c88ac72d38d33cfdd7f52d3ac8d214994ad3a113a555a2e0ed3848c4094917","git_blob":"3f9f2baba431bafe33462daa944a4ab7399954fa"}
EXECUTION={"bytes":9897,"sha256":"36ad0c8fae541698af0e149b75045aa73858dfd4d2713841a45ecd341a33e777","git_blob":"99bbcd0a74d4435cb5aeeea6f143a5099862cb2b"}
SPEC={"bytes":711,"sha256":"1d8435f5ac9c130d154738f129e73362234f2419d72b6bbd75eaa499077d48b2","git_blob":"729611f94fe9e015210f99949eed0ff493baa7f2"}
OBSERVER={"bytes":16788,"sha256":"90d4c184f56373aab19145e6c71bf640bd9f06a9ada34e3eab002aef5cbc3550","git_blob":"627578352368a4fd7f0323ce3b5db314c467f3b7"}
OUTPUT={"bytes":844026,"sha256":"970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4","git_blob":"a7b833c667f7c2ccfc7a7a5f603df5d2144bdf62"}
report_raw=pinned(OUT/"report.json",REPORT)
report=parse(report_raw)
spec_raw=pinned(BASE/"compiler-build-spec.json",SPEC)
spec=parse(spec_raw)
execution_raw=pinned(BASE/"compiler-build-original-execution.json",EXECUTION)
execution=parse(execution_raw)
need(set(x.name for x in OUT.iterdir())=={"observer.py","spec.json","compiler","input.hepta",
    "report.json","output-1","output-2","stderr-1","stderr-2"},"exact original pair files; no failure marker")
need(report["schema"]=="heptakernel.new-fixed-compiler-pair-result.v1" and
     report["status"]=="PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW" and
     report["kind"]=="compiler_exec" and report["first_failure"] is None,"complete report success shape")
need(report["successful_original_outer_terminal_required"] is True and
     report["complete_inputs_outputs_postchecked"] is True and
     report["identical_outputs"] is True and
     report["actual_compiler_calls"]==report["planned_compiler_calls"]==2,"paired original observation")
need(spec==report["spec"] and report["spec_identity"]==SPEC and
     spec["kind"]=="compiler_exec" and spec["expected_exports"]==[],"whole source spec joins")
need(pinned(OUT/"spec.json",SPEC)==spec_raw,"copied exact spec")
observer=pinned(BASE/"observe-new-compiler-pair.py",OBSERVER)
need(pinned(OUT/"observer.py",OBSERVER)==observer and report["observer"]==OBSERVER,"observer exact copies")
for key,name in [("compiler","compiler"),("source","input.hepta")]:
    expected={k:spec[key][k] for k in ("bytes","sha256","git_blob")}
    original=pinned(spec[key]["path"],expected)
    need(pinned(OUT/name,expected)==original,"copied whole fixed input "+key)
need(spec["compiler"]["git_blob"]=="56a78bd57f33313b8ecbec3a87cf10794940956f" and
     spec["source"]["git_blob"]=="0c525556710436dc2dfe460872f3979defa50867","fixed original compiler and new source")
outputs=[pinned(OUT/("output-"+str(n)),OUTPUT) for n in (1,2)]
need(outputs[0]==outputs[1] and report["output"]==OUTPUT,"all paired output bytes")
need(len(report["commands"])==2,"two commands")
for n,row in enumerate(report["commands"],1):
    error=read(OUT/("stderr-"+str(n)),1048576)
    need(row["ordinal"]==n and row["attempted"] is True and row["returncode"]==0
         and row["argv"]==[str(OUT/"compiler")] and row["cwd"]==str(OUT)
         and row["environment"]=={"PATH":""},"bounded direct original command")
    need(error==b"" and row["stderr"]==identity(error) and row["stdout"]==OUTPUT
         and row["stdin"]=={k:spec["source"][k] for k in ("bytes","sha256","git_blob")},"complete command streams")
need(execution["schema"]=="heptakernel.fixed-compiler-pair-original-execution.v1"
     and execution["kind"]=="compiler_exec"
     and execution["initial_terminal"]["chunk_id"]=="c23580"
     and execution["initial_terminal"]["session_id"]==85614
     and execution["terminal"]["chunk_id"]=="0de023"
     and execution["terminal"]["exit_code"]==0
     and execution["completed_without_replay"] is True
     and execution["actual_compiler_calls"]==2,"original outer execution")
need(execution["launch"]["observer"]==OBSERVER
     and execution["launch"]["preflight"]["observer"]==OBSERVER
     and execution["launch"]["preflight"]["spec"]==SPEC,"original preflight pins")
argv=execution["launch"]["argv"]
need(argv[1:4]==["-I","-S","-B"] and argv[4:]==[
    str(BASE/"observe-new-compiler-pair.py"),"--spec",str(BASE/"compiler-build-spec.json"),
    "--output",str(OUT)],"original isolated observer argv")
stdout=pinned(BASE/"compiler-build-01.stdout",execution["original_stdout_identity"])
stderr=pinned(BASE/"compiler-build-01.stderr",execution["original_stderr_identity"])
need(stderr==b"","original outer stderr empty")
need(parse(stdout)=={"compiler_calls":2,"kernel_object_executions":0,
    "kind":"compiler_exec","output":OUTPUT,"status":report["status"]},"complete original outer stdout")
first=execution["first_whole_text_readback"]
need(first["exit_code"]==0,"original first readback exit")
first_rows=[json.loads(line,object_pairs_hook=pairs,parse_constant=bad_constant)
            for line in first["output"].splitlines()]
need([x["path"] for x in first_rows]==["compiler-build-01/report.json",
    "compiler-build-01.stdout","compiler-build-01.stderr"],"exact first readback records")
for row,raw in zip(first_rows,[report_raw,stdout,stderr]):
    need(row["bytes"]==len(raw) and row["text"].encode("ascii")==raw,"original first read bytes preserved")
for key in ("kernel_object_executions","native_units","guest_boots"):
    need(report[key]==execution[key]==0,"no target execution recorded")
need(report["old_workflows_invoked"]==0,"no old workflow recorded")

image=outputs[0]
need(len(image)>=176,"complete ELF header tables")
header=struct.unpack_from("<16sHHIQQQIHHHHHH",image,0)
ident,etype,machine,version,entry,phoff,shoff,flags,ehsize,phsize,phnum,shsize,shnum,shstr=header
need(ident==b"\x7fELF\x02\x01\x01"+b"\0"*9 and
     (etype,machine,version,phoff,shoff,flags,ehsize,phsize,phnum,shsize,shnum,shstr)==
     (2,62,1,64,0,0,64,56,2,0,0,0),"exact static ELF64 x86-64 executable structure")
ph=[struct.unpack_from("<IIQQQQQQ",image,phoff+i*phsize) for i in range(phnum)]
need(ph[0]==(1,5,0,4194304,4194304,len(image),len(image),4096),"single full-file RX LOAD")
need(ph[1]==(0x6474e551,6,0,0,0,0,0,16),"non-executable GNU stack")
need(entry==4194480 and entry-ph[0][3]==phoff+phnum*phsize and entry<ph[0][3]+len(image),"file-backed entry after tables")
segments=[]
for ptype,pflags,offset,va,pa,filesz,memsz,align in ph:
    need(0<=offset<=len(image) and filesz<=len(image)-offset and memsz>=filesz,"bounded full segment")
    segments.append({"type":ptype,"flags":pflags,"offset":offset,
        "virtual_address":va,"physical_address":pa,"file_bytes":filesz,
        "memory_bytes":memsz,"alignment":align})
expected_elf={"kind":"ELF64_X86_64_EXECUTABLE_COMPILER_DATA","entry":entry,
    "segments":segments,"image_entered_by_this_inspector":False,"source_to_machine_semantic_proof":False}
need(report["ELF"]==expected_elf,"independent ELF fields equal original report")
receipt_raw=read(BASE/"source-construction-01/source-construction-receipt.json",13564)
need(identity(receipt_raw)["git_blob"]=="f2ad09eef5195f566cc898394b669348a2cfc5a8","preceding construction receipt")
receipt=parse(receipt_raw)
need(receipt["outputs"]["kernel-compiler-link-input.hepta"]==
     {k:spec["source"][k] for k in ("bytes","sha256","git_blob")},"construction output to compiler input")
candidate=pinned(BASE/"source-construction-01/candidate.hepta",receipt["outputs"]["candidate.hepta"])
input_raw=saved[spec["source"]["path"]][0]
need(candidate.split(b"\n",1)[0]==b"hia-asm.v1 hepta.hia.program.v8 selfhost"
     and input_raw.split(b"\n",1)[0]==b"hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec"
     and candidate.split(b"\n",1)[1]==input_raw.split(b"\n",1)[1],"construction whole unchanged suffix")
next_raw=read(BASE/"kernel-object-spec.json",663)
need(identity(next_raw)["git_blob"]=="dd527e8dfebd4a31047016076e5cbf0b9f3a2cde","separate next-phase spec")
next_spec=parse(next_raw)
need(set(next_spec)=={"schema","kind","compiler","source","expected_exports"} and
     next_spec["schema"]==spec["schema"] and next_spec["kind"]=="kernel_object" and
     next_spec["expected_exports"]==["f0","f1"],"separate next-phase exact contract")
need(next_spec["compiler"]=={"path":str(OUT/"output-1"),**OUTPUT},"next phase uses observed new output")
next_source=pinned(next_spec["source"]["path"],{k:next_spec["source"][k] for k in ("bytes","sha256","git_blob")})
need(identity(next_source)=={"bytes":7333,"sha256":"dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e","git_blob":"e84c5d490e0d556a386af425a5f10414087d9bba"} and
     next_source.startswith(b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n"),"fixed future kernel source as data")
method=read(Path(__file__).absolute(),65536)
records={path:{"identity":identity(raw),"mode":mode} for path,(raw,mode) in saved.items()}
for path,(raw,mode) in list(saved.items()):
    need(read(path,len(raw))==raw and saved[path][1]==mode,"all complete data post-read unchanged")
result={
 "schema":"heptakernel.new-kernel-compiler-pair-independent-data-readback.v1",
 "status":"PASS_ORIGINAL_COMPILER_PAIR_AND_COMPLETE_ELF_DATA",
 "method":identity(method),"original_report":REPORT,"original_execution":EXECUTION,
 "original_terminal":{"initial":"c23580","session_id":85614,"completion":"0de023","exit_code":0},
 "original_compiler_calls":2,"all_original_compiler_returncodes":[0,0],
 "all_original_stderr_bytes":0,"original_outer_stdout":identity(stdout),
 "original_outer_stderr":identity(stderr),"original_spec":SPEC,"observer":OBSERVER,
 "whole_outputs_identical":True,"whole_output":OUTPUT,"ELF":expected_elf,
 "entry_file_offset":entry-ph[0][3],"whole_file_covered_by_only_RX_LOAD":True,
 "dynamic_segments":0,"interpreter_segments":0,"GNU_stack_executable":False,
 "original_first_whole_readback_matches_saved_report_and_outer_streams":True,
 "construction_receipt":identity(receipt_raw),"historical_candidate":identity(candidate),
 "derived_compiler_input":{k:spec["source"][k] for k in ("bytes","sha256","git_blob")},
 "construction_source_suffix_unchanged":True,
 "separate_next_phase_spec":identity(next_raw),
 "separate_next_phase_source":identity(next_source),
 "separate_next_phase_spec_kind":"kernel_object",
 "separate_next_phase_compiler_is_exact_new_output":True,
 "separate_next_phase_executed_by_this_reader":False,
 "all_inputs_whole_reread_equal":True,"retained_input_files":records,
 "original_kernel_object_executions":0,"original_native_units":0,"original_guest_boots":0,
 "compiler_invocations_by_reader":0,"constructor_invocations_by_reader":0,
 "old_project_methods_or_imports_by_reader":0,"produced_image_loads_or_executions_by_reader":0,
 "kernel_object_executions_by_reader":0,"guest_boots_by_reader":0,
 "source_to_machine_semantic_proof":False,
 "historical_archive_retrieved_by_reader":False,
 "historical_hash_comparison_requires_separate_exact_log_payload_binding":True
}
print(json.dumps(result,sort_keys=True,indent=2))
