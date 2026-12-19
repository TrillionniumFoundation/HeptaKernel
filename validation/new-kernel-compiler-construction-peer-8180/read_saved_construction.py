#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read preserved constructor data and a future compiler spec; execute no project code."""
import collections
import hashlib
import json
from pathlib import Path
import re
import stat
import sys

BASE=Path("/tmp/heptakernel-8180-kernel-compile-01")
OUT=BASE/"source-construction-01"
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
RECEIPT={"bytes":13564,"sha256":"d421786abc14e97c054c2cce3f8e2fc3bda001762dd90f286c7c73d1cb9b4ca9","git_blob":"f2ad09eef5195f566cc898394b669348a2cfc5a8"}
SPEC={"bytes":711,"sha256":"1d8435f5ac9c130d154738f129e73362234f2419d72b6bbd75eaa499077d48b2","git_blob":"729611f94fe9e015210f99949eed0ff493baa7f2"}
receipt_raw=pinned(OUT/"source-construction-receipt.json",RECEIPT)
receipt=parse(receipt_raw)
need(receipt["schema"]=="heptakernel.kernel-compiler-data-source-construction.v1" and
     receipt["status"]=="EXACT_HISTORICAL_SOURCE_RECONSTRUCTED_NEW_HEADER_DERIVED","receipt status")
names={"candidate.hepta","kernel-compiler-link-input.hepta","construction-document.json",
       "kernel-authoring-template.txt","kernel-authoring-numeric.txt"}
need(set(receipt["outputs"])==names and
     set(x.name for x in OUT.iterdir())==names|{"source-construction-receipt.json"},"exact retained outputs")
outputs={name:pinned(OUT/name,receipt["outputs"][name]) for name in sorted(names)}
candidate=outputs["candidate.hepta"]
derived=outputs["kernel-compiler-link-input.hepta"]
need(len(candidate)==570742 and identity(candidate)["sha256"]==
     "42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715","historical whole source")
need(len(derived)==570753 and identity(derived)["sha256"]==
     "b6dff397065cd77b8bcf7c517e4a10355ccc4fa63931cca1c4d13b8bbcb5201f","derived whole source")
old_header=b"hia-asm.v1 hepta.hia.program.v8 selfhost\n"
new_header=b"hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec\n"
need(candidate.startswith(old_header) and derived.startswith(new_header),"exact headers")
body=candidate[len(old_header):]
need(body==derived[len(new_header):] and identity(body)==receipt["body_identity"],"whole unchanged suffix")
need(receipt["original_header"]==old_header.decode() and
     receipt["derived_header"]==new_header.decode() and receipt["first_line_only_change"] is True,"header receipt")
doc=parse(outputs["construction-document.json"])
need(set(doc)=={"schema","module","functions"} and
     doc["schema"]=="hepta.hia.program.v8" and doc["module"]=="selfhost","construction document")
functions=doc["functions"]
need([f["name"] for f in functions]==["f"+str(n) for n in range(133)],"ordered functions")
blocks=[b for f in functions for b in f["blocks"]]
ops=[op for block in blocks for op in block["ops"]]
shape={"functions":len(functions),"blocks":len(blocks),"ops":len(ops)}
need(shape==receipt["shape"]=={"functions":133,"blocks":1847,"ops":9560},"complete shape")
effects=sorted({effect for f in functions for effect in f["effects"]})
need(effects==["read","trap","write"],"ordinary read/write/trap effects only")
need(all(len(f["blocks"])<=256 for f in functions),"per-function block capacity")
f0=functions[0]
need([p["type"] for p in f0["params"]]==["readbuf","mutbuf","mutbuf"]
     and f0["returns"]==["u32"] and f0["entry"]=="b0","compiler entry signature")
raw_lines=candidate.decode("ascii").splitlines()
blank_lines=sum(line=="" for line in raw_lines)
lines=[line for line in raw_lines if line!=""]
fn_lines=[line for line in lines if line.startswith("fn ")]
block_lines=[line for line in lines if line.startswith("block ")]
op_lines=[line for line in lines if line.startswith("  ") and " = " in line]
term_lines=[line for line in lines if line.startswith("  ") and " = " not in line]
need(len(fn_lines)==133 and len(block_lines)==1847 and len(op_lines)==9560
     and len(term_lines)==1847 and lines.count("end")==133,"whole textual shape")
need(len(lines)==1+133+1847+9560+1847+133,"no unclassified source lines")
def params(items):
    return ",".join(p["name"]+":"+p["type"] for p in items)
expected_functions=[
    "fn "+f["name"]+"("+params(f["params"])+") -> ("+
    ",".join(f["returns"])+") effects("+",".join(f["effects"])+") entry("+f["entry"]+")"
    for f in functions]
need(fn_lines==expected_functions,"all source signatures/effect declarations")
need(block_lines==["block "+b["id"]+"("+params(b["params"])+")" for b in blocks],"all source block declarations")
source_operations=collections.Counter()
for line in op_lines:
    match=re.match(r"^  .+ = ([a-zA-Z0-9_.]+)\(",line)
    need(match is not None,"instruction spelling")
    source_operations[match.group(1)]+=1
document_operations=collections.Counter(op["op"] for op in ops)
need(source_operations==document_operations,"whole instruction spelling/counts")
need(not any(re.match(r"^(?:kernel|cpu|privilege|atomic|mmio|x86)\.",name)
             for name in document_operations),"no actual privileged opcode")
need(not any(line.startswith(("exports","imports","export ","import ")) for line in lines),"no exports or imports")

spec_raw=pinned(BASE/"compiler-build-spec.json",SPEC)
spec=parse(spec_raw)
need(set(spec)=={"schema","kind","compiler","source","expected_exports"} and
     spec["schema"]=="heptakernel.new-fixed-compiler-pair.v1" and
     spec["kind"]=="compiler_exec" and spec["expected_exports"]==[],"fixed compiler_exec spec")
for key in ("compiler","source"):
    need(set(spec[key])=={"path","bytes","sha256","git_blob"},"spec input keys")
    expected={k:spec[key][k] for k in ("bytes","sha256","git_blob")}
    value=pinned(spec[key]["path"],expected)
    if key=="source":
        need(value==derived and spec[key]["path"]==str(OUT/"kernel-compiler-link-input.hepta"),"derived input joins spec")
    else:
        need(expected=={"bytes":810457,"sha256":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4","git_blob":"56a78bd57f33313b8ecbec3a87cf10794940956f"},"fixed ordinary compiler")
        need(value[:7]==b"\x7fELF\x02\x01\x01","compiler is ELF data")
execution_raw=read(BASE/"source-construction-original-execution.json",2459)
need(identity(execution_raw)["git_blob"]=="2a09b853f3cd388c5ddf08e819c21b38137f3253","original terminal record")
execution=parse(execution_raw)
need(execution["schema"]=="heptakernel.new-data-constructor-original-execution.v1" and
     execution["initial"]["chunk_id"]=="ff537d" and
     execution["completion"]["chunk_id"]=="df849d" and
     execution["completion"]["exit_code"]==0 and execution["attempts"]==1,"original successful constructor terminal")
need(execution["preflight"]["source"]==receipt["constructor_source"],"original constructor identity")
constructor_path=execution["argv"][4]
need(constructor_path.endswith("/reconstruct_ready_kernel_compiler_source.py"),"constructor exact recorded path")
pinned(constructor_path,receipt["constructor_source"])
observer=read(BASE/"observe-new-compiler-pair.py",16788)
need(identity(observer)["git_blob"]=="627578352368a4fd7f0323ce3b5db314c467f3b7","reviewed observer source")
stdout=read(BASE/"source-construction-01.stdout",65536)
stderr=read(BASE/"source-construction-01.stderr",65536)
need(stderr==b"","complete original stderr empty")
summary=parse(stdout)
need(summary=={"historical_source":identity(candidate),"new_compiler_input":identity(derived),
               "receipt":RECEIPT,"status":receipt["status"]},"complete original stdout joins receipt")
need(receipt["data_constructor_runs"]==1 and receipt["compiler_executable_invocations"]==0
     and receipt["native_subject_calls"]==0 and receipt["guest_boots"]==0
     and receipt["new_compiler_build_observed"] is False
     and receipt["original_compiler_image_recovered"] is False,"original execution scope")
method_raw=read(Path(__file__).absolute(),65536)
initial={path:{"identity":identity(raw),"mode":mode} for path,(raw,mode) in saved.items()}
for path,(raw,mode) in list(saved.items()):
    need(read(path,len(raw))==raw and saved[path][1]==mode,"whole data reread unchanged")
report={
 "schema":"heptakernel.new-kernel-compiler-construction-independent-data-readback.v1",
 "status":"PASS_COMPLETE_CONSTRUCTION_AND_COMPILER_SPEC_DATA_BINDING",
 "method":identity(method_raw),"original_execution_record":identity(execution_raw),
 "original_terminal":{"initial":"ff537d","completion":"df849d","exit_code":0,"attempts":1},
 "original_receipt":RECEIPT,"original_stdout":identity(stdout),"original_stderr":identity(stderr),
 "outputs":{name:identity(raw) for name,raw in outputs.items()},
 "original_header":old_header.decode(),"derived_header":new_header.decode(),
 "whole_suffix":identity(body),"first_line_only_change":True,
 "shape":shape,"textual_shape_equal":True,"blank_source_lines":blank_lines,
 "all_function_signatures_effects_and_block_declarations_join_document":True,
 "maximum_blocks_in_one_function":max(len(f["blocks"]) for f in functions),
 "effect_union":effects,"alloc_effects":False,"exports":False,"imports":False,
 "instruction_counts":dict(sorted(document_operations.items())),
 "privileged_instruction_prefix_present":False,
 "compiler_profile_capacity_source":"834634b9b6b07982aac32a084620ca3c4ba36b6b",
 "compiler_profile_capacity":{"input_bytes":1048576,"output_bytes":1048576,
     "required_workspace_bytes":2097152,"functions":192,"blocks":2048,
     "instructions":10000,"relocation_fixups":16000,"per_function_blocks":256},
 "capacity_scope":"Observed source byte/function/block/instruction and per-function block counts fit. Fixup count, complete Core-node count and generated output size remain for the actual compiler to validate.",
 "fixed_spec":SPEC,"spec_kind":spec["kind"],"fixed_compiler":spec["compiler"],
 "fixed_source":spec["source"],"expected_exports":spec["expected_exports"],
 "observer":identity(observer),
 "all_inputs_whole_reread_equal":True,"retained_data_inputs":initial,
 "original_22_constructor_input_payloads_reread_by_this_check":False,
 "constructor_invocations_by_this_check":0,"compiler_invocations_by_this_check":0,
 "old_methods_or_project_imports_by_this_check":0,"native_subjects_by_this_check":0,
 "kernel_objects_executed_by_this_check":0,"guest_boots_by_this_check":0,
 "construction_document_verified_as_program":False,
 "original_compiler_image_recovered":False,
 "new_compiler_build_observed_by_this_check":False,
 "source_to_machine_semantic_proof":False
}
print(json.dumps(report,sort_keys=True,indent=2))
