#!/usr/bin/env python3
"""Pure saved-byte regression. Never call prove, Analyzer, guest or objdump."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
import traceback
import types

ROOT = Path("/tmp/heptakernel-8180-caller-stack")
OUT = ROOT / "saved-decoder-regression-01"
CORE = ROOT / "source/review_vm_account_external_stack_saved.py.in"
FROZEN = ROOT / "frozen-originals"
SAVED = Path("/tmp/heptakernel-8180-new99-inspector-recovery/original/run/inspection")
EXPECTED_CORE = {"bytes":26208,"git_blob":"2fcf7e62e9e602e24684c2c0c8a3de3f9ce79878"}
EXPECTED_SAVED = {
    "inputs/analysis.elf": {"bytes":2613680,"sha256":"6042c1608fcd28adf42540fe6beea867c477bf0b4206d549d66ec54b0fdc9b35","git_blob":"b8540fb25aa8c9e55f21b937f87ad071447a2e28"},
    "objdump.stdout": {"bytes":34976213,"sha256":"f049554372886d20f7df91d60bedfe3e2e9bec1ce9adc038eb9bde2216bf7055","git_blob":"ce00a0e2d9c06b02ce4f17b5fe9741a4ec887220"},
    "objdump.stderr": {"bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"},
    "inputs/objdump": {"bytes":396336,"sha256":"96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f","git_blob":"adf9d6cfa9d6d590a505ed5f842327a0b0a90209"},
    "report.json": {"bytes":3476,"sha256":"04e340ff12b4d7dea7612e23036f062fd310ea22491b777bd0c588b57be760f","git_blob":"949b9be6611d1dd1e3aa18da959f62d8c4f5ed1b"},
}
REPORT = {
    "schema":"heptakernel.saved-decoder-source-loader-data-regression.v1",
    "status":"RUNNING",
    "scope":{
        "actual_saved_input":"original new99 ET_DYN image and full original objdump output",
        "actual_boot101_admission":None,
        "three_original_stack_proofs":None,
        "new_prove_calls":0,"new_Analyzer_calls":0,"new_objdump_calls":0,
        "new_native_or_guest_calls":0,
        "synthetic_negative_controls_are_not_guest_or_proof_qualification":True,
        "source_loader_executes_only_original_selected_definitions_and_explicit_constants":True,
        "core_not_monkeypatched":True,
    },
    "cases":[],
    "forbidden_attempts":[],
}
START = time.time()

def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def need(ok, message):
    if not ok:
        raise AssertionError(message)

def stable(path):
    path = Path(path)
    before = path.stat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "regular immutable input")
    raw = path.read_bytes()
    after = path.stat()
    fields = lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    need(fields(before)==fields(after) and len(raw)==before.st_size, "stable complete input")
    return raw

def dump(name, value):
    raw=(json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode()
    path=OUT/name
    with path.open("xb") as handle:
        handle.write(raw); handle.flush(); os.fsync(handle.fileno())
    return ident(raw)

def event(kind, data):
    row={"elapsed_seconds":time.time()-START,"kind":kind,"data":data}
    with (OUT/"journal.jsonl").open("ab") as handle:
        handle.write((json.dumps(row,sort_keys=True)+"\n").encode())
        handle.flush(); os.fsync(handle.fileno())

def block_process_or_network(event_name,args):
    if event_name in {"subprocess.Popen","os.system","os.exec","os.posix_spawn","pty.spawn",
                      "socket.connect","socket.connect_ex","ctypes.dlopen"}:
        REPORT["forbidden_attempts"].append({"audit_event":event_name})
        raise RuntimeError("forbidden execution or network operation: "+event_name)

def block_proofs(frame, event_name, arg):
    if event_name=="call":
        code=frame.f_code
        original=code.co_filename.startswith(str(FROZEN)+"/")
        denied=(original and code.co_name in {"prove","qualify","function","main"}) or (
            code.co_filename==str(CORE) and code.co_name in {"review_external_stacks","verify_observation"})
        if denied:
            REPORT["forbidden_attempts"].append({"python_function":code.co_name,
                                                "source":code.co_filename})
            raise RuntimeError("forbidden proof/qualification call: "+code.co_name)
    return block_proofs

def negative(name, function, expected_message, metadata):
    started=time.monotonic()
    result={"name":name,"kind":"negative","scope":metadata,
            "expected_exception":"ValueError","expected_message":expected_message}
    try:
        function()
    except ValueError as error:
        result.update(status="PASS",observed_type=type(error).__name__,observed_message=str(error))
        if expected_message not in str(error):
            result["status"]="FAIL"
            result["detail"]="unexpected rejection layer"
    except Exception as error:
        result.update(status="FAIL",observed_type=type(error).__name__,observed_message=str(error),
                      detail="unexpected exception type")
    else:
        result.update(status="FAIL",detail="invalid data unexpectedly accepted")
    result["elapsed_seconds"]=time.monotonic()-started
    REPORT["cases"].append(result)
    event("case",result)

def positive(name, details):
    result={"name":name,"kind":"positive","status":"PASS",**details}
    REPORT["cases"].append(result)
    event("case",result)

def source_function_text(raw,name):
    tree=ast.parse(raw)
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name==name]
    need(len(nodes)==1,"one original definition: "+name)
    node=nodes[0]; lines=raw.splitlines(keepends=True)
    first=min([node.lineno]+[n.lineno for n in getattr(node,"decorator_list",[])])
    return b"".join(lines[first-1:node.end_lineno])

def execute():
    core_raw=stable(CORE)
    core_id=ident(core_raw)
    need(all(core_id[k]==v for k,v in EXPECTED_CORE.items()),"frozen core identity")
    REPORT["core"]={"path":str(CORE),**core_id}
    need(b"ACTUAL_BINDING = None" in core_raw,"source-only core remains unbound")
    module=types.ModuleType("_saved_decoder_data_regression_target")
    module.__file__=str(CORE)
    sys.modules[module.__name__]=module
    exec(compile(core_raw,str(CORE),"exec",dont_inherit=True),module.__dict__)
    need(module.ACTUAL_BINDING is None,"do not bind future actual qualification")
    resolved,raws=module.fixed_inputs(FROZEN)
    need(resolved==FROZEN.resolve() and len(raws)==31,"full frozen original input closure")
    inventory=[{"path":path,**ident(raws[path])} for path in sorted(raws)]
    REPORT["fixed_sources"]={"count":len(inventory),"bytes":sum(r["bytes"] for r in inventory),
                             "inventory":inventory}
    dump("fixed-source-inventory.json",REPORT["fixed_sources"])
    positive("all_31_fixed_sources",{"count":31,"bytes":REPORT["fixed_sources"]["bytes"]})
    saved={name:stable(SAVED/name) for name in EXPECTED_SAVED}
    for name,expected in EXPECTED_SAVED.items():
        need(ident(saved[name])==expected,"whole saved identity: "+name)
    REPORT["saved_inputs"]=[{"path":str(SAVED/name),**ident(raw)} for name,raw in saved.items()]
    dump("original-input-identities.json",REPORT["saved_inputs"])
    tool=SAVED/"inputs/objdump"
    boot,fault,exit_,ordinary,selection=module.load_original_modules(resolved,raws,tool)
    need(not any(row.get("original_imports_selected",0) for row in selection.values()
                 if isinstance(row,dict)),"original imports not executed")
    need(not selection["recorded_decoder_path_queries"],"no decoder path resolution required")
    for loaded in (boot,fault,exit_,ordinary):
        need("subprocess" not in vars(loaded) and "tempfile" not in vars(loaded),
             "no process-capable original import in selected namespace")
    policies={}
    path_receipts={}
    for label,loaded,source,policy_path in (
        ("boot",boot,module.BOOT_PATH,"compatibility/disk-init-boot-stack-abi.json"),
        ("fault",fault,module.FAULT_PATH,"compatibility/disk-init-fault-stack-abi.json"),
        ("syscall",exit_,module.EXIT_PATH,"compatibility/disk-init-syscall-exit-stack-abi.json"),
    ):
        policy=loaded.load_policy()
        need(policy==json.loads(raws[policy_path]),"complete original policy equality: "+label)
        policies[label]={"policy_path":policy_path,"policy":policy,"identity":ident(raws[policy_path]),
                         "original_load_policy_definition":ident(source_function_text(raws[source],"load_policy"))}
        paths=loaded.source_paths()
        need(type(paths) is set and all(type(p) is type(FROZEN) for p in paths),"original source_paths returns paths")
        rels=sorted(str(p.relative_to(resolved)) for p in paths)
        need(all(p in raws for p in rels),"source_paths fully included in frozen input closure")
        for p in rels:
            need(stable(resolved/p)==raws[p],"source_paths actual bytes unchanged: "+p)
        path_receipts[label]={"count":len(rels),
            "rows":[{"path":p,**ident(raws[p])} for p in rels],
            "original_source_paths_definition":ident(source_function_text(raws[source],"source_paths"))}
        positive("original_"+label+"_load_policy_and_source_paths",
                 {"source_paths":len(rels),"policy_schema":policy["schema"]})
    loader_receipt={"selected_modules":selection,"policies":policies,"source_paths":path_receipts,
                    "proof_functions_called":False,"Analyzer_constructed":False,
                    "ordinary_return_helper_loaded_not_called":True}
    dump("original-module-loader-receipt.json",loader_receipt)
    REPORT["loader_receipt"]=ident(stable(OUT/"original-module-loader-receipt.json"))
    parsed=boot.elf(saved["inputs/analysis.elf"])
    need(parsed["bits"]==64 and parsed["kind"]==3 and parsed["machine"]==62,
         "actual saved image is new99 ET_DYN, not future boot101")
    text=parsed["sections"][".text"]
    raw=text["data"]; base=text["address"]; end=base+len(raw)
    need(base==8192 and len(raw)==2529793 and ident(raw)["sha256"]==
         "f5864fbb6be627c549c187deec0b7deac34e9dfabbab12e9ef2dd725a145d2bf",
         "entire independently frozen text")
    stdout=saved["objdump.stdout"]
    need(saved["objdump.stderr"]==b"","original stderr empty")
    # Independent column-based indexing of this actual tab-delimited GNU output.
    lines=stdout.splitlines(keepends=True)
    refs=[]; cursor=base
    for index,line in enumerate(lines):
        if re.match(rb"^[ \t]*[0-9a-f]+:",line):
            fields=line.rstrip(b"\r\n").split(b"\t")
            need(len(fields)>=3,"actual tab-delimited address/raw/rendering columns")
            address=int(fields[0].strip()[:-1],16)
            octets=bytes.fromhex(fields[1].decode("ascii"))
            rendered=b"\t".join(fields[2:]).split(b"#",1)[0].strip().decode("utf-8")
            words=rendered.split(None,1)
            need(address==cursor and 1<=len(octets)<=15 and words,"independent complete instruction row")
            need(raw[cursor-base:cursor-base+len(octets)]==octets,"independent instruction raw equality")
            refs.append((index,address,octets,words[0],words[1] if len(words)==2 else ""))
            cursor+=len(octets)
    need(cursor==end and len(refs)==393952,"full actual independent line/byte count")
    decoder=module.SavedDecoder(stdout,raw,base,tool,boot.Instruction)
    need(len(decoder.instructions)==len(refs),"full core instruction count")
    for index,address,octets,operation,operands in refs:
        insn=decoder.instructions[address]
        need((insn.address,insn.raw,insn.operation,insn.operands,insn.following)==
             (address,octets,operation,operands,address+len(octets)),
             "each complete core instruction equals independent original columns")
    need(b"".join(insn.raw for insn in decoder.instructions.values())==raw,
         "core reconstructs every original text byte")
    REPORT["complete_actual_parser"]={"ELF_kind":3,"text":ident(raw),"base":base,"end":end,
        "instructions":len(refs),"stdout":ident(stdout),"all_raw_operations_operands_equal":True,
        "independent_reference":"address/raw/rendering TAB columns; whole text compared",
        "full_original_proof_or_boot101_qualification":False}
    positive("complete_actual_393952_instruction_parser",REPORT["complete_actual_parser"])
    for label,position in (("whole",0),("middle_complete_suffix",len(refs)//2),
                           ("last_128_complete_suffix",len(refs)-128),("last_instruction",len(refs)-1)):
        address=refs[position][1]
        answer=decoder(raw[address-base:],address,tool)
        need(len(answer)==len(refs)-position and next(iter(answer))==address and
             b"".join(i.raw for i in answer.values())==raw[address-base:],"exact tail result")
        positive("actual_request_"+label,{"base":address,"bytes":end-address,
                                         "instructions":len(answer)})
    window_refs=refs[37:61]
    wb=window_refs[0][1]; we=window_refs[-1][1]+len(window_refs[-1][2])
    wr=raw[wb-base:we-base]
    wl=[lines[r[0]] for r in window_refs]; ws=b"".join(wl)
    window=module.SavedDecoder(ws,wr,wb,tool,boot.Instruction)
    window_result=window(wr,wb,tool)
    need(len(window_result)==24 and b"".join(i.raw for i in window_result.values())==wr,
         "exact authored small window from saved original instructions")
    positive("authored_24_instruction_window_of_saved_bytes",
             {"scope":"data-window positive only, not whole artifact or proof admission",
              "base":wb,"end":we,"stdout":ident(ws),"text":ident(wr),"instructions":24})
    make=lambda stream,data=wr,start=wb,which=tool: module.SavedDecoder(stream,data,start,which,boot.Instruction)
    first,last=refs[0][0],refs[-1][0]
    negative("whole_missing_first_instruction",
             lambda:module.SavedDecoder(b"".join(lines[:first]+lines[first+1:]),raw,base,tool,boot.Instruction),
             "skipped, duplicated or oversized",{"mutation":"remove first original instruction line","whole_original":True})
    negative("whole_missing_last_instruction",
             lambda:module.SavedDecoder(b"".join(lines[:last]+lines[last+1:]),raw,base,tool,boot.Instruction),
             "did not cover the complete suffix",{"mutation":"remove last original instruction line","whole_original":True})
    negative("whole_duplicate_first_instruction",
             lambda:module.SavedDecoder(b"".join(lines[:first+1]+[lines[first]]+lines[first+1:]),raw,base,tool,boot.Instruction),
             "skipped, duplicated or oversized",{"mutation":"duplicate first original instruction line","whole_original":True})
    def rendered_line(address,octets,rendering):
        return ("    "+format(address,"x")+":\t"+octets.hex(" ")+" \t"+rendering+"\n").encode()
    negative("instruction_address_shifted",
             lambda:make(rendered_line(wb+1,window_refs[0][2],"nop")+b"".join(wl[1:])),
             "skipped, duplicated or oversized",{"scope":"saved 24-instruction window","address_delta":1})
    mutated=bytes([window_refs[0][2][0]^1])+window_refs[0][2][1:]
    negative("rendered_instruction_octet_changed",
             lambda:make(rendered_line(wb,mutated,"nop")+b"".join(wl[1:])),
             "bytes differ from immutable suffix",{"scope":"saved window","xor_first_byte":1})
    negative("immutable_suffix_octet_changed",
             lambda:make(ws,bytes([wr[0]^1])+wr[1:]),
             "bytes differ from immutable suffix",{"scope":"saved window","xor_suffix_first_byte":1})
    negative("wrong_base",lambda:make(ws,wr,wb+1),
             "skipped, duplicated or oversized",{"scope":"saved window","base_delta":1})
    negative("truncated_binary_suffix",lambda:make(ws,wr[:-1]),
             "bytes differ from immutable suffix",{"scope":"saved window","removed_bytes":1})
    negative("truncated_stdout_final_instruction",
             lambda:make(b"".join(wl[:-1])),
             "did not cover the complete suffix",{"scope":"saved window","removed_lines":1})
    negative("unparsed_hex_address_line",
             lambda:make(("    "+format(wb,"x")+":\tzz \tnop\n").encode()+b"".join(wl[1:])),
             "unparsed instruction byte line",{"scope":"saved window","invalid_octet":"zz"})
    negative("empty_rendering",lambda:make(rendered_line(wb,window_refs[0][2],"")+b"".join(wl[1:])),
             "empty decoded instruction",{"scope":"saved window","rendering":""})
    negative("comment_only_rendering",lambda:make(rendered_line(wb,window_refs[0][2],"# comment only")+b"".join(wl[1:])),
             "empty decoded instruction",{"scope":"saved window","rendering":"comment only"})
    negative("sixteen_byte_instruction",lambda:make(rendered_line(wb,wr[:16],"nop")),
             "skipped, duplicated or oversized",{"scope":"saved window","synthetic_instruction_bytes":16})
    wrong_tool=OUT/"wrong-tool.data"
    wrong_tool.write_bytes(b"not the original decoder\n")
    negative("wrong_tool_identity",lambda:make(ws,wr,wb,wrong_tool),
             "saved original decoder identity",{"tool":str(wrong_tool),"identity":ident(stable(wrong_tool))})
    same_tool=OUT/"same-original-tool-different-path.data"
    same_tool.write_bytes(saved["inputs/objdump"])
    negative("same_tool_bytes_different_requested_path",lambda:decoder(raw,base,same_tool),
             "requested a different decoder",{"alternate_path":str(same_tool),"same_whole_bytes":True})
    inner=next(r[1]+1 for r in refs if len(r[2])>1)
    negative("request_inside_instruction",lambda:decoder(raw[inner-base:],inner,tool),
             "whole exact original requested suffix",{"base":inner,"at_original_instruction_boundary":False})
    negative("request_is_not_complete_tail",lambda:decoder(raw[:-1],base,tool),
             "whole exact original requested suffix",{"base":base,"removed_tail_bytes":1})
    negative("request_empty_tail_at_end",lambda:decoder(b"",end,tool),
             "bounded saved suffix request",{"base":end})
    negative("request_before_original_base",lambda:decoder(raw,base-1,tool),
             "bounded saved suffix request",{"base":base-1})
    negative("request_mutated_tail_bytes",lambda:decoder(bytes([raw[0]^1])+raw[1:],base,tool),
             "whole exact original requested suffix",{"xor_first_byte":1})
    changed=module.SavedDecoder(ws,wr,wb,same_tool,boot.Instruction)
    same_tool.write_bytes(b"changed after original constructor\n")
    negative("tool_changed_after_constructor",lambda:changed(wr,wb,same_tool),
             "saved decoder bytes changed",{"scope":"only authored copy mutated; original untouched"})
    REPORT["actual_decoder_requests"]=decoder.requests
    REPORT["authored_window_request"]=window.requests
    for name,initial in saved.items():
        need(stable(SAVED/name)==initial,"whole actual saved input unchanged after all tests: "+name)
    after_root,after_raws=module.fixed_inputs(FROZEN)
    need(after_root==resolved and after_raws==raws and stable(CORE)==core_raw,
         "all31 original sources and core remain byte-identical")
    need(not REPORT["forbidden_attempts"],"no forbidden operations attempted")
    need(not selection["recorded_decoder_path_queries"],"no original decoder resolution was invoked")
    REPORT["after_readback"]={"core_unchanged":True,"all31_sources_unchanged":True,
                              "all5_complete_saved_inputs_unchanged":True}
    REPORT["cases_total"]=len(REPORT["cases"])
    REPORT["positive_cases"]=sum(x["kind"]=="positive" for x in REPORT["cases"])
    REPORT["negative_cases"]=sum(x["kind"]=="negative" for x in REPORT["cases"])
    need(all(x["status"]=="PASS" for x in REPORT["cases"]),"one or more regression controls failed")
    REPORT["status"]="SAVED_DECODER_AND_SOURCE_LOADER_DATA_REGRESSION_PASS"

if __name__=="__main__":
    need(OUT.is_dir() and not (OUT/"journal.jsonl").exists() and not (OUT/"report.json").exists(),
         "fresh task-only output directory and one recorded invocation")
    sys.addaudithook(block_process_or_network)
    sys.setprofile(block_proofs)
    event("start",{"argv":sys.argv,"python":sys.executable,"version":sys.version,
                   "core_path":str(CORE),"source_root":str(FROZEN),"saved_root":str(SAVED)})
    code=0
    try:
        execute()
    except BaseException as error:
        code=1
        REPORT["status"]="SAVED_DECODER_OR_SOURCE_LOADER_DATA_REGRESSION_FAILED"
        REPORT["failure"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
        event("failure",REPORT["failure"])
    finally:
        sys.setprofile(None)
        REPORT["elapsed_seconds"]=time.time()-START
        REPORT["regression_method"]=ident(Path(__file__).read_bytes())
        dump("report.json",REPORT)
        print(json.dumps({"status":REPORT["status"],"report":str(OUT/"report.json"),
                          "cases":len(REPORT["cases"]),"elapsed_seconds":REPORT["elapsed_seconds"],
                          "failure":REPORT.get("failure")},sort_keys=True),flush=True)
    raise SystemExit(code)

