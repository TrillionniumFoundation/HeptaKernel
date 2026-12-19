#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read eleven saved compilation pairs as data; never invoke a saved producer or target."""
from pathlib import Path
import hashlib
import json
import os
import stat
import struct
import sys

TASK_ROOT=Path("/tmp/heptakernel-8180-ready-selector-closure-01")
SOURCE_ROOT=Path("/tmp/heptakernel-8180-ready-caller-closure-k-01/generated-01")
PEER_ROOT=Path("/tmp/heptakernel-8180-ready-module-pairs-peer-c-01")
MAX_FILE=1<<20
TERMINALS={
 "ready_exchange":"afb8bb","running_block":"9a6247","idle_select":"0b8a7c",
 "dispatch_policy":"886605","reserved_policy":"836c15","dispatch_compose":"acc01c",
 "dispatch_failstop":"aa2e90","terminal_dispatch":"3f9e10","frame_content":"98b834",
 "restore_select":"0f965e","stack_bounded_dispatch":"a452ff"}
PINS={
 "executions":{"bytes":44129,"git_blob":"be0a804779fd5e6b2602c3936cc0fe0abae2b788","sha256":"7442dda95d370389b24093fd1db9092ddede329f2e5e387c0cc51a6abe07e2ea"},
 "manifest":{"bytes":41538,"git_blob":"7110c634c7d34ce389e731fdea0461cea589a0fa","sha256":"f92d4311020da8f94e8e87279360278767e2064e5ec875f956cc3a5fe0ee9c91"},
 "observer":{"bytes":16211,"git_blob":"1d7643b0031e3201acf72a01cdaa7f955f489da5","sha256":"209ae05aecf376430ef49b8224c553df314cccf0e5415381f06f525cfd867fd9"},
 "compiler":{"bytes":844026,"git_blob":"a7b833c667f7c2ccfc7a7a5f603df5d2144bdf62","sha256":"970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4"},
 "source_peer":{"bytes":1922,"git_blob":"c01e938699d71fececf06cfa980375a98b917888","sha256":"46a753eec4dc144dd6487e6f5edc7bdd5e5102bc7e3b26809f5fb2ac4d436716"},
 "root_table":{"bytes":15760,"git_blob":"2c6df044eeff121e9a2d17b6a998067d3d6f737c","sha256":"56cb90c547dfbc2f7fe6ac73f1cafd5981a75617fcca193fca6bbc26f804ba64"}}
CACHE={}
INPUT_ROWS={}
def require(ok,message):
    if not ok:raise ValueError(message)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
      "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()}
def whole_identity(row):
    return {k:row[k] for k in ("bytes","sha256","git_blob")}
def read_regular(path):
    path=Path(path)
    require(path.is_absolute(),"absolute input path")
    cursor=Path(path.anchor)
    for part in path.parts[1:]:
        cursor/=part
        st=cursor.lstat()
        require(not stat.S_ISLNK(st.st_mode),"input symlink")
        if cursor!=path:require(stat.S_ISDIR(st.st_mode),"input ancestor directory")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=MAX_FILE,"regular bounded complete input")
        chunks=[];left=a.st_size+1
        while left:
            piece=os.read(fd,min(left,65536))
            if not piece:break
            chunks.append(piece);left-=len(piece)
        raw=b"".join(chunks);b=os.fstat(fd);c=path.lstat()
        fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode")
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k)==getattr(c,k) for k in fields),"whole stable file")
        return raw,stat.S_IMODE(a.st_mode)
    finally:os.close(fd)
def read(path,pin=None):
    path=str(Path(path))
    raw,mode=read_regular(path)
    if pin is not None:require(identity(raw)==whole_identity(pin),"whole fixed identity: "+path)
    if path in CACHE:require(CACHE[path]==raw,"whole repeated input equality: "+path)
    else:CACHE[path]=raw;INPUT_ROWS[path]={"path":path,"mode":format(mode,"04o"),**identity(raw)}
    return raw
def unique(pairs):
    o={}
    for k,v in pairs:
        require(k not in o,"duplicate JSON key");o[k]=v
    return o
def nonfinite(value):
    raise ValueError("nonfinite JSON "+value)
def parse_json(raw):
    return json.loads(raw.decode("ascii"),object_pairs_hook=unique,parse_constant=nonfinite)
def extent(raw,offset,size):
    require(type(offset) is int and type(size) is int and 0<=offset<=len(raw) and 0<=size<=len(raw)-offset,"bounded data interval")
    return raw[offset:offset+size]
def align8(n):return (n+7)&~7

def inspect_fixed_object(raw,expected_exports):
    require(64+7*64<=len(raw)<=MAX_FILE,"bounded ELF object")
    ident=b"\x7fELF\x02\x01\x01"+b"\0"*9
    eh=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    require(eh[0]==ident and eh[1:6]==(1,62,1,0,0),"ELF identity/ET_REL/x86_64/no entry or PHDR")
    shoff=eh[6]
    require(eh[7:]==(0,64,0,0,64,7,4),"exact ELF header tail")
    require(shoff+7*64==len(raw),"full terminal section table")
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+64*i) for i in range(7)]
    ntext=sections[1][5]
    require(0<ntext<=MAX_FILE-64,"complete positive text")
    text=extent(raw,64,ntext)
    strtab=b"\0"+b"".join(n.encode("ascii")+b"\0" for n in expected_exports)
    shstrings=b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
    symoff=align8(64+ntext);symlen=(2+len(expected_exports))*24
    stroff=symoff+symlen;shstroff=stroff+len(strtab)
    noteoff=shstroff+len(shstrings);relaoff=align8(noteoff)
    names=["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text"]
    nameoff={n:(0 if not n else shstrings.index(n.encode()+b"\0")) for n in names}
    expected_rows=[
      (0,0,0,0,0,0,0,0,0,0),
      (nameoff[".text"],1,6,0,64,ntext,0,0,16,0),
      (nameoff[".symtab"],2,0,0,symoff,symlen,3,2,8,24),
      (nameoff[".strtab"],3,0,0,stroff,len(strtab),0,0,1,0),
      (nameoff[".shstrtab"],3,0,0,shstroff,len(shstrings),0,0,1,0),
      (nameoff[".note.GNU-stack"],1,0,0,noteoff,0,0,0,1,0),
      (nameoff[".rela.text"],4,0,0,relaoff,0,2,1,8,24)]
    require(sections==expected_rows and shoff==relaoff,"all seven complete section descriptors/layout")
    require(extent(raw,stroff,len(strtab))==strtab and extent(raw,shstroff,len(shstrings))==shstrings,"complete symbol/section strings")
    symraw=extent(raw,symoff,symlen)
    symbols=[struct.unpack_from("<IBBHQQ",symraw,24*i) for i in range(2+len(expected_exports))]
    require(symbols[:2]==[(0,0,0,0,0,0),(0,3,0,1,0,0)],"null and local text-section symbols")
    exports=[];symbol_rows=[];reconstructed_symbols=symraw[:48]
    for name,sym in zip(expected_exports,symbols[2:]):
        no,info,other,section,value,size=sym
        expected_name=strtab.index(name.encode()+b"\0")
        require((no,info,other,section)==(expected_name,0x12,0,1),"exact global function symbol; no undefined/weak/extra symbols")
        require(0<size<=ntext and value<=ntext-size,"whole export range in text")
        exports.append({"name":name,"offset":value,"bytes":size})
        symbol_rows.append({"name":name,"name_offset":no,"info":info,"other":other,"section_index":section,"value":value,"size":size})
        reconstructed_symbols+=struct.pack("<IBBHQQ",expected_name,0x12,0,1,value,size)
    spans=sorted((x["offset"],x["offset"]+x["bytes"]) for x in exports)
    require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"disjoint exact global export spans")
    expected_header=(ident,1,62,1,0,0,relaoff,0,64,0,0,64,7,4)
    rebuilt=struct.pack("<16sHHIQQQIHHHHHH",*expected_header)+text
    rebuilt+=b"\0"*(symoff-len(rebuilt))+reconstructed_symbols+strtab+shstrings
    rebuilt+=b"\0"*(relaoff-len(rebuilt))
    rebuilt+=b"".join(struct.pack("<IIQQQQIIQQ",*r) for r in expected_rows)
    require(rebuilt==raw,"entire ELF reconstructed: all nontext bytes and padding accounted")
    described=[]
    for index,(name,row) in enumerate(zip(names,expected_rows)):
        described.append({"index":index,"name":name,"type":row[1],"flags":row[2],
          "offset":row[4],"bytes":row[5],"alignment":row[8],"entry_bytes":row[9],
          "identity":identity(extent(raw,row[4],row[5]))})
    projection={"kind":"ELF64_X86_64_RELOCATABLE_KERNEL_COMPONENT_DATA",
      "sections":described,"text":identity(text),"exports":exports,
      "undefined_symbols":[],"relocation_records":0,
      "object_loaded_or_entered":False,"source_to_machine_semantic_proof":False}
    return {"object":identity(raw),"text":identity(text),"exports":exports,
      "section_count":7,"symbol_count":len(symbols),"symbols":symbol_rows,
      "whole_section_headers":[list(x) for x in expected_rows],
      "all_nontext_bytes_accounted_for":True,"zero_padding_bytes":symoff-64-ntext+relaoff-noteoff,
      "non_executable_stack_marker":True,"stack_runtime_permissions_observed":False,
      "program_headers":0,"undefined_symbols":0,"relocation_records":0,
      "private_helpers_exported":False,"report_projection":projection}

def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,"isolated data reader")
    method_raw=read(Path(__file__).absolute())
    execution_raw=read(TASK_ROOT/"original-executions.json",PINS["executions"])
    execution=parse_json(execution_raw)
    manifest_raw=read(SOURCE_ROOT/"candidate-manifest.json",PINS["manifest"])
    manifest=parse_json(manifest_raw)
    root_table_raw=read(TASK_ROOT/"actual-output-identities.json",PINS["root_table"])
    root_table=parse_json(root_table_raw)
    observer_raw=read(TASK_ROOT/"observe-kernel-module-pair.py",PINS["observer"])
    original_compiler=Path("/tmp/heptakernel-8180-kernel-compile-01/compiler-build-01/output-1")
    compiler_raw=read(original_compiler,PINS["compiler"])
    require(execution["schema"]=="heptakernel.eleven-kernel-module-pairs-original-executions.v1","execution schema")
    require(execution["observer"]==PINS["observer"] and execution["manifest"]==PINS["manifest"]
      and execution["source_peer"]==PINS["source_peer"],"original source/observer/peer bindings")
    require(execution["expected_compiler_calls"]==22 and execution["original_cases_replayed"] is False
      and all(execution[x]==0 for x in ("target_object_executions","native_units","guest_boots")),"original execution scope")
    require([r["name"] for r in execution["modules"]]==list(TERMINALS),"exact ordered original terminal inventory")
    require(manifest["module_count"]==11 and manifest["total_source_bytes"]==557492,"whole source manifest inventory")
    module_rows={r["path"]:r for r in manifest["modules"]}
    require(len(module_rows)==11,"unique manifest paths")
    require(root_table["schema"]=="heptakernel.eleven-module-actual-output-identities.v1"
      and root_table["status"]=="ALL_ORIGINAL_PAIRS_EXIT_ZERO_FULL_OUTPUTS_EQUAL","root saved table scope")
    table_rows={r["name"]:r for r in root_table["modules"]}
    require(set(table_rows)==set(TERMINALS),"root table exact module inventory")
    pt=execution["preflight_terminal"]
    require(pt["chunk_id"]=="bd8248" and type(pt["exit_code"]) is int and pt["exit_code"]==0,"original preflight terminal")
    preflight=parse_json(pt["output"].encode("ascii"))
    require(preflight["status"]=="ALL_ELEVEN_FIXED_SPECS_WHOLE_INPUTS_AND_FRESH_OUTPUTS_PASS"
      and preflight["module_count"]==11 and preflight["compiler_calls"]==0
      and preflight["observer"]==PINS["observer"] and preflight["target_object_executions"]==0,"saved preflight whole data")
    pre_rows={r["source"]["path"]:r for r in preflight["modules"]}
    require(len(pre_rows)==11,"preflight full source inventory")
    results=[];output_pairs=0;object_sum=0;text_sum=0;source_sum=0
    expected_files={"observer.py","spec.json","compiler","input.hepta","report.json",
                    "output-1","output-2","stderr-1","stderr-2"}
    directories=[]
    for case in execution["modules"]:
        name=case["name"];module_path="src/x86_native_"+name+".hepta"
        require(case["module_path"]==module_path and module_path in module_rows,"fixed module path")
        mrow=module_rows[module_path]
        directory=TASK_ROOT/"module-pairs-01"/name
        require(directory.is_dir() and not directory.is_symlink()
          and {p.name for p in directory.iterdir()}==expected_files,"exact successful saved scene with no failure markers")
        directories.append(directory)
        spec_path=TASK_ROOT/"specs"/(name+".json")
        spec_raw=read(spec_path)
        spec=parse_json(spec_raw)
        require(set(spec)=={"schema","kind","compiler","source","expected_exports"}
          and spec["schema"]=="heptakernel.ready-selector-kernel-module-pair.v1"
          and spec["kind"]=="kernel_object","exact fixed module specification")
        require(spec["compiler"]=={"path":str(original_compiler),**PINS["compiler"]},"exact fixed compiler specification")
        source_path=SOURCE_ROOT/module_path
        require(spec["source"]=={"path":str(source_path),**whole_identity(mrow)}
          and spec["expected_exports"]==mrow["exports"],"source identity and complete exports")
        source_raw=read(source_path,mrow)
        require(source_raw.splitlines()[0]==b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf"
          and source_raw.splitlines()[1].decode("ascii")=="exports("+",".join(mrow["exports"])+")","full source profile/export declaration")
        require(read(directory/"observer.py")==observer_raw and read(directory/"spec.json")==spec_raw
          and read(directory/"compiler")==compiler_raw and read(directory/"input.hepta")==source_raw,"whole original/copy inputs identical")
        launch=case["launch"]
        expected_argv=["/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3",
          "-I","-S","-B",str(TASK_ROOT/"observe-kernel-module-pair.py"),
          "--spec",str(spec_path),"--output",str(directory)]
        stdout_path=TASK_ROOT/("module-pairs-01-"+name+".stdout")
        stderr_path=TASK_ROOT/("module-pairs-01-"+name+".stderr")
        expected_cmd="set -o noclobber\n"+" ".join("'"+a+"'" for a in expected_argv)+" > '"+str(stdout_path)+"' 2> '"+str(stderr_path)+"'"
        require(launch["argv"]==expected_argv and launch["cmd"]==expected_cmd,"whole original launch recipe as data")
        require(launch["spec"]==spec and launch["whole_spec"]==identity(spec_raw)
          and launch["source_manifest"]==PINS["manifest"] and launch["source_peer"]==PINS["source_peer"]
          and launch["observer"]==PINS["observer"] and launch["original_preflight_terminal"]=="bd8248"
          and launch["new_target_executions"]==0,"launch inputs/receipts")
        term=case["terminal"]
        require(term["chunk_id"]==TERMINALS[name] and type(term["exit_code"]) is int and term["exit_code"]==0
          and term["output"]=="" and term["original_token_count"]==0
          and case["initial_terminal"]==term,"exact original completed outer terminal")
        saved_preflight=pre_rows[str(source_path)]
        require(saved_preflight["source"]==spec["source"] and saved_preflight["spec"]==identity(spec_raw)
          and saved_preflight["exports"]==spec["expected_exports"] and saved_preflight["output_fresh"] is True,"original preflight join")
        report_raw=read(directory/"report.json")
        report=parse_json(report_raw)
        outputs=[read(directory/("output-"+str(i))) for i in (1,2)]
        errors=[read(directory/("stderr-"+str(i))) for i in (1,2)]
        outer_out=read(stdout_path);outer_err=read(stderr_path)
        require(outputs[0]==outputs[1] and errors==[b"",b""] and outer_err==b"","whole paired output and all three stderr files")
        require(report["schema"]=="heptakernel.ready-selector-kernel-module-pair-result.v1"
          and report["status"]=="PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW"
          and report["kind"]=="kernel_object","original successful report scope")
        require(report["planned_compiler_calls"]==report["actual_compiler_calls"]==2
          and report["wall_seconds_per_call"]==90 and report["cpu_seconds_per_call"]==60
          and report["maximum_output_bytes"]==MAX_FILE,"fixed original compilation limits")
        require(report["first_failure"] is None and report["identical_outputs"] is True
          and report["complete_inputs_outputs_postchecked"] is True
          and report["successful_original_outer_terminal_required"] is True
          and all(report[k]==0 for k in ("kernel_object_executions","old_workflows_invoked","native_units","guest_boots")),"original receipt success and nonexecution boundary")
        require(report["spec"]==spec and report["spec_identity"]==identity(spec_raw)
          and report["observer"]==PINS["observer"],"whole original report input bindings")
        require(len(report["commands"])==2,"exact two original compiler commands")
        for ordinal,command in enumerate(report["commands"],1):
            expected_command={"argv":[str(directory/"compiler")],"attempted":True,
              "cwd":str(directory),"environment":{"PATH":""},"ordinal":ordinal,"returncode":0,
              "stdin":identity(source_raw),"stdout":identity(outputs[ordinal-1]),"stderr":identity(b"")}
            require(command==expected_command,"complete original command/stdin/stdout/stderr receipt")
        elf=inspect_fixed_object(outputs[0],spec["expected_exports"])
        require(report["ELF"]==elf["report_projection"] and report["output"]==identity(outputs[0]),"independent full ELF/whole object versus original receipt")
        expected_stdout=(json.dumps({"compiler_calls":2,"kernel_object_executions":0,
          "kind":"kernel_object","output":identity(outputs[0]),
          "status":"PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW"},sort_keys=True)+"\n").encode("ascii")
        require(outer_out==expected_stdout,"entire outer stdout single final summary")
        table=table_rows[name]
        require(table=={"name":name,"module_path":module_path,"source":spec["source"],
          "output":identity(outputs[0]),"text":elf["text"],"exports":elf["exports"],
          "report":identity(report_raw),"original_terminal":term,
          "compiler_calls":2,"target_executions":0},"saved root table versus full independent raw reads")
        del elf["report_projection"]
        results.append({"name":name,"module_path":module_path,"source":spec["source"],
          "spec":identity(spec_raw),"report":identity(report_raw),"original_terminal":term,
          "initial_terminal_equals_final":True,"compiler":PINS["compiler"],
          "observer":PINS["observer"],"paired_outputs":[identity(x) for x in outputs],
          "inner_stderr":[identity(x) for x in errors],
          "outer_stdout":identity(outer_out),"outer_stderr":identity(outer_err),
          "independent_ELF":elf,"original_compiler_calls":2,
          "new_compiler_calls_by_reviewer":0,"target_executions_by_reviewer":0,
          "complete_success_scene_files":sorted(expected_files)})
        output_pairs+=1;object_sum+=len(outputs[0]);text_sum+=elf["text"]["bytes"];source_sum+=len(source_raw)
    require(output_pairs==11 and object_sum==482744 and text_sum==475550 and source_sum==557492,"independent complete aggregate byte counts")
    require(root_table["module_count"]==11 and root_table["compiler_calls"]==22
      and root_table["one_set_object_bytes"]==object_sum and root_table["one_set_text_bytes"]==text_sum
      and root_table["source_bytes"]==source_sum and root_table["whole_original_readback_terminal"]=="c011c9"
      and all(root_table[k]==0 for k in ("target_executions","native_units","guest_boots")),"root table full aggregate cross-check")
    for path,raw in CACHE.items():
        after,mode=read_regular(path)
        require(after==raw and INPUT_ROWS[path]["mode"]==format(mode,"04o"),"whole post-read input/object/report/method equality")
    for directory in directories:
        require({p.name for p in directory.iterdir()}==expected_files,"whole scene post-read inventory")
    readback_rows=[INPUT_ROWS[p] for p in sorted(INPUT_ROWS)]
    result={
      "schema":"heptakernel.eleven-kernel-module-pairs-independent-readback.v1",
      "status":"ALL_ELEVEN_ORIGINAL_COMPILATION_PAIRS_AND_COMPLETE_ELF_BYTES_VERIFIED",
      "method":identity(method_raw),
      "original_executions":identity(execution_raw),
      "source_manifest":identity(manifest_raw),
      "prior_source_peer_reference":PINS["source_peer"],
      "root_output_table":identity(root_table_raw),
      "module_count":len(results),"original_compiler_calls_recorded":22,
      "one_set_object_bytes":object_sum,"both_sets_object_bytes":object_sum*2,
      "one_set_text_bytes":text_sum,"source_bytes":source_sum,
      "whole_input_file_count":len(readback_rows),
      "whole_input_file_bytes":sum(x["bytes"] for x in readback_rows),
      "all_whole_inputs_and_modes_postread_unchanged":True,
      "all_success_scene_inventories_postread_unchanged":True,
      "all_nontext_ELF_bytes_reconstructed":True,
      "all_text_bytes_hashed_and_equal_in_each_pair":True,
      "all_public_exports_exact":True,
      "all_objects_ET_REL_x86_64_with_empty_GNU_stack_marker":True,
      "all_objects_without_undefined_symbols_or_relocation_records":True,
      "new_saved_producer_calls_by_reviewer":0,"new_compiler_calls_by_reviewer":0,
      "new_target_object_executions_by_reviewer":0,
      "new_native_units_by_reviewer":0,"new_guest_boots_by_reviewer":0,
      "runtime_permissions_observed":False,"source_to_machine_semantic_proof":False,
      "old_test_methods_or_workflows_invoked":False,
      "limits":[
        "The original terminal/report joins and whole saved bytes were checked; this reader did not rerun their producer.",
        "Complete text is hashed and equal between each pair; instructions are not decoded and source-to-machine equivalence is not proved.",
        "The empty non-executable .note.GNU-stack is an object-file marker, not an observation of loaded stack permissions.",
        "Compilation evidence does not establish atomic scheduling behavior, runtime ABI behavior, complete kernel execution, a default boot, or downstream legacy test execution.",
        "The historical source peer identity is bound as a fixed upstream reference; this method reads the actual candidate sources and their fixed manifest."
      ],
      "modules":results,"complete_readback_inventory":readback_rows}
    result_raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode("ascii")
    require(len(result_raw)<=MAX_FILE,"bounded complete independent result")
    result_path=PEER_ROOT/"data-result.json"
    fd=os.open(result_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(result_raw)
        while view:
            written=os.write(fd,view);require(written>0,"complete result write");view=view[written:]
        os.fsync(fd)
    finally:os.close(fd)
    saved,mode=read_regular(result_path)
    require(saved==result_raw and mode==0o600,"whole new independent result readback")
    print(json.dumps({"status":result["status"],"result":identity(result_raw),
      "module_count":11,"original_compiler_calls_recorded":22,
      "whole_input_file_count":len(readback_rows),"one_set_object_bytes":object_sum,
      "one_set_text_bytes":text_sum,"new_compiler_calls_by_reviewer":0,
      "new_target_executions_by_reviewer":0},sort_keys=True))
if __name__=="__main__":
    main()
