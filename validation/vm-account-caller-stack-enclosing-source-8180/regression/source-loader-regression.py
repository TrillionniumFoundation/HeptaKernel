#!/usr/bin/env python3
"""Bounded source-loader regression only. No original context/proof/observer call."""
from pathlib import Path
import ast
import hashlib
import json
import os
import sys
import time
import traceback

WORK=Path("/tmp/heptakernel-8180-caller-enclosing-source-01/loader-regression-01")
CANDIDATE=Path("/tmp/heptakernel-8180-caller-enclosing-source-01/candidate-budgeted.py.in")
ORIGINALS=Path("/tmp/heptakernel-8180-caller-stack/frozen-originals")
CORE=Path("/tmp/heptakernel-8180-caller-stack/source/review_vm_account_external_stack_saved_assertions.py.in")
CONTEXT=Path("/tmp/heptakernel-8180-caller-context-source-01/tools/build_disk_init_vm_account_caller_context.py.in")
BOOT_ROOT=Path("/tmp/heptakernel-8180-boot-account-source-01")
TOOL=Path("/tmp/heptakernel-8180-new99-inspector-recovery/original/run/inspection/inputs/objdump")
CANDIDATE_ID={"bytes":28846,"sha256":"2859b5cc740d9a8acced353e4038fcb76549862f7677eb2b2175dcbec6a28a65","git_blob":"7de1581dddb084cae90b9d66889e33b5a64acbdb"}
DENY_CALLS={"build_checker_context","admit_saved_files","repeat_original_byte_bindings",
            "original_checker_shapes","boot_decode_inputs","review_external_stacks",
            "prove","function","observe_saved_suffix","bind_ordinary_return"}
started=time.monotonic()
events={"forbidden_source_calls":[],"forbidden_process_or_network_events":[],
        "allowed_source_function_calls":{}}
source_files=set()
observations=[]
inputs={}

def need(value,message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def write(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with path.open("xb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())

def write_json(path,value):
    write(path,(json.dumps(value,sort_keys=True,indent=2)+"\n").encode())

def source_literal(raw,key):
    tree=ast.parse(raw)
    nodes=[n for n in tree.body if isinstance(n,ast.Assign) and
           len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id==key]
    need(len(nodes)==1,"one source literal: "+key)
    return ast.literal_eval(nodes[0].value)

def audit(event,args):
    forbidden=(event.startswith("subprocess.") or event in
       {"os.system","os.exec","os.posix_spawn","pty.spawn","ctypes.dlopen"} or
       event.startswith("socket."))
    if forbidden:
        events["forbidden_process_or_network_events"].append(event)
        raise RuntimeError("forbidden process/network action in pure loader regression: "+event)

def profile(frame,event,arg):
    if event=="call" and frame.f_code.co_filename in source_files:
        name=frame.f_code.co_name
        if name in DENY_CALLS:
            events["forbidden_source_calls"].append(
                {"path":frame.f_code.co_filename,"function":name})
            raise RuntimeError("forbidden original analysis/context/observer call: "+name)
        counts=events["allowed_source_function_calls"]
        key=frame.f_code.co_filename+"::"+name
        counts[key]=counts.get(key,0)+1
    return profile

def reject(label,call,contains):
    try:
        call()
    except (ValueError,KeyError,FileNotFoundError) as error:
        need(contains in str(error),"negative control rejected for expected reason: "+label)
        observations.append({"name":label,"expected":"reject","actual":"reject",
            "type":type(error).__name__,"message":str(error)})
    else:
        raise ValueError("negative control accepted: "+label)

def run():
    need(not WORK.exists(),"fresh regression directory")
    WORK.mkdir(mode=0o700)
    candidate=CANDIDATE.read_bytes()
    need(identity(candidate)==CANDIDATE_ID,"fixed entire enclosing source")
    ast.parse(candidate,filename=str(CANDIDATE))
    core=CORE.read_bytes()
    original_pins=source_literal(core,"FIXED_SOURCES")
    need(len(original_pins)==31,"whole original31 sources")
    extra_names=("CORE","CONTEXT","NATIVE","RUNTIME","OUTPUT_CONTRACT")
    extras=[source_literal(candidate,name) for name in extra_names]
    locations={extras[0]["path"]:CORE,extras[1]["path"]:CONTEXT}
    for pin in extras[2:]:
        locations[pin["path"]]=BOOT_ROOT/pin["path"]
    pins=original_pins+extras
    need(len({p["path"] for p in pins})==36,"complete36 distinct source roles")
    root=WORK/"fixed-sources"
    before={}
    for pin in pins:
        origin=locations.get(pin["path"],ORIGINALS/pin["path"])
        raw=origin.read_bytes()
        want={k:pin[k] for k in ("bytes","sha256","git_blob")}
        need(identity(raw)==want,"original fixed input identity: "+pin["path"])
        target=root/pin["path"]
        write(target,raw)
        os.chmod(target,0o600)
        inputs[str(origin)]=want
        before[pin["path"]]=want
    inputs[str(CANDIDATE)]=CANDIDATE_ID
    tool=TOOL.read_bytes()
    tool_id=source_literal(candidate,"TOOL_ID")
    need(identity(tool)==tool_id,"entire original objdump snapshot read as inert bytes")
    inputs[str(TOOL)]=tool_id
    source_files.update(str(root/p["path"]) for p in pins)
    source_files.add(str(CANDIDATE))
    sys.addaudithook(audit)
    sys.setprofile(profile)
    namespace={"__name__":"_enclosing_loader_regression_only",
               "__file__":str(CANDIDATE),"__package__":None}
    exec(compile(candidate,str(CANDIDATE),"exec",dont_inherit=True),namespace)
    need(namespace["ACTUAL_BINDING"] is None,"original enclosing actual gate remains None")
    loaded=namespace["load_sources"](root,TOOL)
    receipt=loaded["receipt"]
    need(receipt["status"]=="FROZEN_SOURCE_NAMESPACES_LOADED_NO_CONTEXT_OR_PROOF",
         "source-loader-only status")
    need(receipt["source_count"]==36 and receipt["source_bytes"]==789090,
         "complete source count and bytes")
    need({k:{field:v[field] for field in ("bytes","sha256","git_blob")}
          for k,v in receipt["sources"].items()}==before,"all source identities in actual receipt")
    need(set(loaded["helpers"])=={"elf","boot","fault","exit","native","runtime","output_contract"},
         "six namespaces and full producer contract")
    policies={}
    for name,count in (("boot",4),("fault",13),("exit",29)):
        ns=loaded["helpers"][name]["namespace"]
        policy=ns["load_policy"]()
        paths=ns["source_paths"]()
        need(len(paths)==count,"original full source_paths count: "+name)
        need(all(str(p.relative_to(root)) in before for p in paths),"all policy source paths covered")
        policies[name]={"source_paths":[str(p.relative_to(root)) for p in paths],
                        "policy_type":type(policy).__name__,"source_path_count":len(paths)}
    b=loaded["helpers"]["boot"]["namespace"]
    f=loaded["helpers"]["fault"]["namespace"]
    e=loaded["helpers"]["exit"]["namespace"]
    need(f["prove"].__globals__["boot_stack"] is e["prove"].__globals__["stack"],
         "fault and exit share original boot module")
    need(f["prove"].__globals__["boot_stack"].prove is b["prove"],
         "all three reference original boot proof function")
    need(b["decode"] is b["prove"].__globals__["decode"],
         "pre-binding missing decoder is the same original function")
    n=loaded["helpers"]["native"]["namespace"]
    r=loaded["helpers"]["runtime"]["namespace"]
    need(r["CALLS"]==dict(r["ORIGINAL_DATA"]["original_calls"],
                          **r["ORIGINAL_DATA"]["additional_call"]),"full CALLS.update preserved")
    need(r["native"].disk.block.section_bytes_at is r["section_bytes_at"],
         "native.disk created after the actual section_bytes_at definition")
    for role,ns in (("native",n),("runtime",r)):
        raw=loaded["items"][namespace[role.upper()]["path"]]["raw"]
        definitions=[node.name for node in ast.parse(raw).body
                     if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))]
        need(all(ns[name].__globals__ is ns for name in definitions),
             "whole-module original definition dictionary: "+role)
    for role in ("core","context","native","runtime"):
        row=receipt[role]
        need(row["source_bytes_rewritten"] is False and
             row["selected_or_reordered_top_level_nodes"] is False,"full source order: "+role)
    observations.append({"name":"whole36-source-loader","expected":"accept","actual":"accept",
         "sources":36,"source_bytes":789090,"namespaces":6})
    observations.append({"name":"original-policy-source-closures","expected":"accept","actual":"accept",
         "counts":{"boot":4,"fault":13,"exit":29}})
    observations.append({"name":"whole-native-runtime-top-level-order","expected":"accept","actual":"accept"})
    reject("unbound-actual-gate",lambda:namespace["actual_binding"](),"actual image/context binding")
    reject("unbound-full-observation-gate",lambda:namespace["actual_binding"](True),
           "actual image/context binding")
    reject("unbound-prepare-before-any-input",lambda:namespace["prepare_observer_inputs"](
        "/nonexistent/source","/nonexistent/run","/nonexistent/tool",{}),
        "actual image/context binding")
    reject("unbound-analysis-before-any-input",lambda:namespace["analyze_saved"](
        "/nonexistent/source","/nonexistent/run","/nonexistent/tool",
        "/nonexistent/observation","/nonexistent/output",{}),"actual image/context binding")
    reject("non-standard-library-import-before-exec",
           lambda:namespace["full_source_module"](b"import subprocess\n",WORK/"not-executed.py","native"),
           "fixed standard-library imports")
    reject("parent-traversal",lambda:namespace["relative_name"]("../escape"),"canonical relative path")
    wrongroot=WORK/"tampered-source"
    wrong=bytearray(core);wrong[-1]^=1
    write(wrongroot/extras[0]["path"],bytes(wrong))
    reject("whole-source-byte-mutation",lambda:namespace["pin_file"](wrongroot,extras[0]),
           "whole fixed source")
    for path,want in inputs.items():
        need(identity(Path(path).read_bytes())==want,"original input unchanged: "+path)
    for name,want in before.items():
        need(identity((root/name).read_bytes())==want,"materialized source unchanged: "+name)
    need(not events["forbidden_source_calls"] and not events["forbidden_process_or_network_events"],
         "no prohibited action attempted")
    sys.setprofile(None)
    write_json(WORK/"source-loading-receipt.json",receipt)
    write_json(WORK/"materialization.json",{
        "schema":"heptakernel.vm-account-caller-loader-regression-source-materialization.v1",
        "source_count":36,"source_bytes":789090,"source_root":str(root),
        "sources":before,"original_paths":inputs,"complete_readback_before_and_after":True})
    result={
        "schema":"heptakernel.vm-account-caller-source-loader-data-regression.v1",
        "status":"SOURCE_LOADER_REGRESSION_PASS",
        "candidate":CANDIDATE_ID,"tests":observations,
        "accepted_tests":sum(x["actual"]=="accept" for x in observations),
        "rejected_negative_controls":sum(x["actual"]=="reject" for x in observations),
        "source_count":36,"source_bytes":789090,"six_namespace_roles":
            ["elf","boot","fault","exit","native","runtime"],
        "original_policy_source_closures":policies,
        "actual_gate":None,"actual_boot101":None,"actual_observer":None,
        "context_builds":0,"original_prove_calls":0,"Analyzer_calls":0,
        "objdump_invocations":0,"native_guest_or_compiler_entries":0,
        "input_bytes_unchanged":True,"execution_observations":events,
        "elapsed_seconds":time.monotonic()-started,
        "scope":"Whole fixed-source loading and pre-entry rejection only; no actual image/context or proof qualification.",
        "source_loading_receipt":identity((WORK/"source-loading-receipt.json").read_bytes()),
        "materialization":identity((WORK/"materialization.json").read_bytes())}
    write_json(WORK/"report.json",result)
    print(json.dumps({"status":result["status"],"source_count":36,"source_bytes":789090,
        "positive_tests":result["accepted_tests"],"negative_controls":result["rejected_negative_controls"],
        "report":identity((WORK/"report.json").read_bytes())},sort_keys=True))

try:
    run()
except BaseException as error:
    sys.setprofile(None)
    if WORK.exists():
        write_json(WORK/"failure.json",{
            "schema":"heptakernel.vm-account-caller-source-loader-data-regression-failure.v1",
            "status":"FAIL","type":type(error).__name__,"message":str(error),
            "traceback":traceback.format_exc(),"observations":observations,
            "execution_observations":events,"elapsed_seconds":time.monotonic()-started,
            "inputs_preserved":True,"no_success_promotion":True})
    raise
