#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SOURCE_ONLY enclosing loader for complete saved boot101 caller evidence.

The six namespaces come only from fixed whole source bytes. The ELF32 terminal
and pinned paging helpers preserve top-level data/definition order, including
CALLS.update and the post-definition native.disk assignment. This file starts
no subprocess, compiler, native entry, guest or objdump. The separate observer
owns its one original objdump process. Only ROOT may freeze actual input pins
and invoke the unchanged original stack analysis after the four payloads exist.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved caller loading and original byte assertions require assertions")

ACTUAL_BINDING = {'schema': 'heptakernel.vm-account-caller-analysis-actual-inputs.v1', 'context_source': {'path': 'tools/build_disk_init_vm_account_caller_context_bound.py.in', 'bytes': 50695, 'sha256': 'adb4bf9b88e901f36bb89e5a2e58a607f0241ef5ce170be934cec21fad46087b', 'git_blob': 'e58c70555cc49b46f03056a708c6f4431f71da10'}, 'context_binding': {'schema': 'heptakernel.vm-account-boot101-caller-context-actual-inputs.v1', 'files': {'parent_report': {'bytes': 341393, 'sha256': '44c45ed0353c9d57b44c424ce60e4aa852355c0345d8d0c294a5a09b0c295126', 'git_blob': '2fe4681b87b2749418a30317de43c8cdb03d8f3d'}, 'whole_link_binding': {'bytes': 199381, 'sha256': '0dfb6bbde91709b5d23cfceb2b60327fcf792192a27a6397fabe09c85e2a4f11', 'git_blob': '78eb3169b490212dabb6a874fbd29df63c2378c4'}, 'runtime_bindings': {'bytes': 108023, 'sha256': '838d3b48fa407e988fa5049b62beb2587cb6eefa2446d8bf9c083d5028a6379b', 'git_blob': 'b8ce6777e2190a8a133c1dc4b018d85160ed4aac'}, 'object_admission': {'bytes': 173761, 'sha256': 'ec53e2fe41d49915ebfd041cc92e95f83d90366aa22384181b96570a35388a1a', 'git_blob': 'f43f0658a4411f504f8e0328029a22abb6b1f20f'}, 'ELF64': {'bytes': 2910880, 'sha256': '815d3fed3527ac031437c5b3df120a5d5c00670a65b75fe8462b9c5fe5829b3f', 'git_blob': '30413b97d09f5d18ca7a86bc55f5f3b8bbbd3ace'}, 'ELF32': {'bytes': 2905668, 'sha256': '6e26e75307d304adfb1fa1ccc77b311d82573c32cf9d82828d5aeb4efcb5d95f', 'git_blob': '750b24c8416ca2116d97efe2a7638fe3a70af9a4'}, 'assembly': {'bytes': 164624, 'sha256': 'f0334ad2a07331ca5c47bf0589d3471ccf12f2e36f2974f526af79d04ce528e3', 'git_blob': '29658ecf631401e90487b731f48a8ed80841b5bb'}}}, 'observer': {'source': {'path': 'tools/observe_disk_init_vm_account_boot_suffix_symbols_bound.py.in', 'bytes': 44985, 'sha256': '9ace4c50b8ed79d340174a2627b12a14607ab8754a074b2b411f19f5231c9e2b', 'git_blob': '9a787e09c1479facd8a1ae54c2ead1bd22c96054'}, 'payloads': {'report': {'bytes': 86052, 'sha256': '3d305f1c44891d3a26bf85287230255acf6b67f4861c0baef46a48c445422e20', 'git_blob': '83a17669226a48a863b0fa4692e948b48499f34c', 'mode': 384}, 'stdout': {'bytes': 36419364, 'sha256': '811e8a9e89834d45e07d793205666e74519c9383415ead11d0fc56a0b8465852', 'git_blob': '3550034dd08cd2c7a9090c42a08bf295d1742ec0', 'mode': 384}, 'stderr': {'bytes': 0, 'sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'git_blob': 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391', 'mode': 384}, 'suffix': {'bytes': 2687938, 'sha256': 'dee675f863e7b007f2892de1c832bf803f1cbfcca0cff40ac1e233829d866ab5', 'git_blob': '91e5cac0dd6b6d38bb934e4a0f3aa20e01cf58d6', 'mode': 384}}}}
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_ALL_BYTES = 128 * 1024 * 1024
ANALYSIS_TIMEOUT_SECONDS = 600
SYSTEM_TOOL_PATH = "/usr/bin/x86_64-linux-gnu-objdump"
CORE = {
    "path":"tools/review_vm_account_external_stack_saved.py.in",
    "bytes":26328,
    "sha256":"8c5f4405dba1d8a3a6d47028929d26632085813a15914bed387b937de6a024e8",
    "git_blob":"6d996fdacb015ceda2867cac9093d6db8f472d68"}
CONTEXT = {
    "path": "tools/build_disk_init_vm_account_caller_context_elf32_symbols.py.in",
    "bytes": 49224,
    "sha256": "b14e785bbde7c9fbe1b3b0b9c1d8327b73bed0bbce1b3ad289b8da4376544389",
    "git_blob": "f1fa5a987a7c8e2ef4a067acaa8faca889d90aec"
}
NATIVE = {
    "path": "tools/check_disk_init_vm_account_boot_objects_terminal_elf32.py.in",
    "bytes": 36769,
    "sha256": "681a90133aaf1ed11515a5db488146c90a2ebf12eda360a0079cb2ff735ce44e",
    "git_blob": "30ec7f3bdeb947bdd6b79f585a17cf241b2c88d5"
}
RUNTIME = {
    "path": "tools/check_disk_init_vm_account_boot_bindings_pinned_paging.py.in",
    "bytes": 124915,
    "sha256": "6f5d751d0fd48623fd091c8804065f1aae3115ebeb9f259a4f69d3f54912ee6b",
    "git_blob": "b347cd852b272bbd3873d92eabc8d8f9897a9fd9"
}
OUTPUT_CONTRACT = {
    "path": "validation/vm-account-boot101-elf32-closure-8180/output-contract.json",
    "bytes": 73934,
    "sha256": "91795241b9fcee7312392430443cb1f701cf8af59ef9dfa0b3d7171d7dddd3f7",
    "git_blob": "46d32b87840d635841ad9cee9d6cff31a626d7d3"
}
EXTRA_FIXED = (CORE, CONTEXT, NATIVE, RUNTIME, OUTPUT_CONTRACT)
BOUND_CONTEXT_PATH = "tools/build_disk_init_vm_account_caller_context_bound.py.in"
TOOL_ID = {
    "bytes":396336,
    "sha256":"96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f",
    "git_blob":"adf9d6cfa9d6d590a505ed5f842327a0b0a90209"}
OBSERVATION_FILES = {
    "report":"report.json", "stdout":"objdump.stdout",
    "stderr":"objdump.stderr", "suffix":"suffix.bin"}
IMPORTS = {
    "core":{"ast","dataclasses","hashlib","json","pathlib","re","stat","struct","sys","types"},
    "context":{"__future__","hashlib","json","pathlib","stat","struct","sys"},
    "native":{"pathlib","hashlib","struct","re","sys"},
    "runtime":{"__future__","hashlib","json","re","struct","sys","pathlib","types"},
}

def need(value, detail):
    if not value:
        raise ValueError(detail)

def identity(raw):
    need(type(raw) is bytes, "complete immutable byte string")
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()}

def exact_identity(row):
    need(type(row) is dict, "identity object")
    value={key:row[key] for key in ("bytes","sha256","git_blob")}
    need(type(value["bytes"]) is int and 0<=value["bytes"]<=MAX_FILE_BYTES,
         "bounded identity bytes")
    for key,length in (("sha256",64),("git_blob",40)):
        need(type(value[key]) is str and len(value[key])==length
             and all(c in "0123456789abcdef" for c in value[key]),"canonical digest "+key)
    return value

def exact_json(raw):
    def pairs(items):
        out={}
        for key,value in items:
            need(key not in out,"duplicate JSON key")
            out[key]=value
        return out
    def invalid(value):
        raise ValueError("nonfinite JSON "+value)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)

def relative_name(name):
    need(type(name) is str and name and name.isascii() and name.isprintable()
         and "\\" not in name,"plain relative path")
    value=PurePosixPath(name)
    need(not value.is_absolute() and value.as_posix()==name
         and all(p not in ("",".","..") for p in value.parts),"canonical relative path")
    return name

def directory(path):
    value=Path(path)
    need(value.is_absolute() and value.resolve(strict=True)==value
         and value.is_dir() and not value.is_symlink(),"canonical absolute directory")
    return value

def saved_file(path):
    value=Path(path)
    need(value.is_absolute() and value.resolve(strict=True)==value
         and not value.is_symlink(),"canonical absolute saved file")
    before=value.lstat()
    need(stat.S_ISREG(before.st_mode) and 0<=before.st_size<=MAX_FILE_BYTES,
         "bounded regular saved file")
    raw=value.read_bytes()
    after=value.lstat()
    fields=("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns")
    need(all(getattr(before,k)==getattr(after,k) for k in fields)
         and len(raw)==before.st_size,"whole stable saved file")
    return {"raw":raw,"path":str(value),"mode":stat.S_IMODE(after.st_mode)}

def pin_file(source_root, pin):
    path=source_root/relative_name(pin["path"])
    item=saved_file(path)
    need(identity(item["raw"])==exact_identity(pin),"whole fixed source "+pin["path"])
    return item

def plain_saved(item):
    return {"raw":item["raw"],"path":item["path"]}

def full_source_module(raw, path, role):
    """Compile the whole admitted source in its original order, without edits."""
    need(role in IMPORTS,"explicit frozen loader role")
    tree=ast.parse(raw,filename=str(path))
    imports=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            need(all(alias.name in IMPORTS[role] for alias in node.names),
                 "only the fixed standard-library imports")
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node,ast.ImportFrom):
            need(node.level==0 and node.module in IMPORTS[role]
                 and all(alias.name!="*" for alias in node.names),"explicit standard-library from import")
            imports.append(node.module)
    namespace={"__name__":"_hepta_saved_caller_"+role,
               "__file__":str(path),"__package__":None}
    exec(compile(raw,str(path),"exec",dont_inherit=True),namespace)
    ordered=[]
    text=raw.decode("utf-8")
    for ordinal,node in enumerate(tree.body):
        segment=ast.get_source_segment(text,node)
        ordered.append({"ordinal":ordinal,"kind":type(node).__name__,
            "name":getattr(node,"name",None),"line":node.lineno,"end_line":node.end_lineno,
            "source_segment":identity(segment.encode())})
    return namespace,{"whole_source":identity(raw),"role":role,"imports":imports,
        "original_top_level_order":ordered,"source_bytes_rewritten":False,
        "selected_or_reordered_top_level_nodes":False}

def load_sources(source_root, tool_snapshot):
    """Pure loader entry usable without a future image or proof qualification."""
    source_root=directory(source_root)
    items={}
    for pin in EXTRA_FIXED:
        items[pin["path"]]=pin_file(source_root,pin)
    core,core_receipt=full_source_module(items[CORE["path"]]["raw"],source_root/CORE["path"],"core")
    _,original_raws=core["fixed_inputs"](source_root)
    for name,raw in original_raws.items():
        item=saved_file(source_root/name)
        need(item["raw"]==raw,"original fixed input stable during loading")
        items[name]=item
    need(len(items)==36,"31 original source roles plus five complete fixed inputs")
    tool=saved_file(tool_snapshot)
    need(identity(tool["raw"])==TOOL_ID==core["TOOL_ID"],"whole original tool snapshot")
    boot,fault,exit_,ordinary,selection=core["load_original_modules"](
        source_root,original_raws,Path(tool["path"]))
    native,native_receipt=full_source_module(items[NATIVE["path"]]["raw"],
        source_root/NATIVE["path"],"native")
    runtime,runtime_receipt=full_source_module(items[RUNTIME["path"]]["raw"],
        source_root/RUNTIME["path"],"runtime")
    context_template,context_receipt=full_source_module(items[CONTEXT["path"]]["raw"],
        source_root/CONTEXT["path"],"context")
    need(core["ACTUAL_BINDING"] is None and context_template["ACTUAL_BINDING"] is None,
         "fixed original templates are not replaced by a bound alias")
    need(runtime["CALLS"]==dict(runtime["ORIGINAL_DATA"]["original_calls"],
                               **runtime["ORIGINAL_DATA"]["additional_call"]),
         "original CALLS.update took effect in original order")
    need(runtime["native"].disk.block.section_bytes_at is runtime["section_bytes_at"],
         "original native.disk assignment keeps the actual original helper")
    helpers={
        "elf":{"source":original_raws[core["ELF_PATH"]],"namespace":{"elf":boot.elf}},
        "boot":{"source":original_raws[core["BOOT_PATH"]],"namespace":vars(boot)},
        "fault":{"source":original_raws[core["FAULT_PATH"]],"namespace":vars(fault)},
        "exit":{"source":original_raws[core["EXIT_PATH"]],"namespace":vars(exit_)},
        "native":{"source":items[NATIVE["path"]]["raw"],"namespace":native},
        "runtime":{"source":items[RUNTIME["path"]]["raw"],"namespace":runtime},
        "output_contract":items[OUTPUT_CONTRACT["path"]]["raw"],
    }
    contract,namespaces=context_template["load_helper_contract"](helpers)
    need(contract["schema"]=="heptakernel.vm-account-boot101-output-contract.v1"
         and set(namespaces)=={"elf","boot","fault","exit","native","runtime"},
         "six exact original namespaces and complete producer contract")
    for label,namespace in (("boot",boot),("fault",fault),("exit",exit_)):
        namespace.load_policy()
        paths=namespace.source_paths()
        need(all(str(path.relative_to(source_root)) in original_raws for path in paths),
             "complete original source_paths closure "+label)
    receipt={"schema":"heptakernel.vm-account-caller-source-loader.v1",
        "status":"FROZEN_SOURCE_NAMESPACES_LOADED_NO_CONTEXT_OR_PROOF",
        "sources":{name:{**identity(item["raw"]),"mode":item["mode"]}
                   for name,item in sorted(items.items())},
        "source_count":36,"source_bytes":sum(len(item["raw"]) for item in items.values()),
        "core":core_receipt,"context":context_receipt,"native":native_receipt,
        "runtime":runtime_receipt,"original_stack_selection":selection,
        "runtime_original_top_level_data_side_effects_preserved":True,
        "original_prove_calls":0,"Analyzer_calls":0,"new_processes":0,
        "actual_boot101":None,"actual_observation":None}
    return {"root":source_root,"items":items,"tool":tool,"core":core,
        "context_template":context_template,"helpers":helpers,"receipt":receipt}

def actual_binding(require_observation=False):
    binding=ACTUAL_BINDING
    need(type(binding) is dict and set(binding)==
         {"schema","context_source","context_binding","observer"},
         "actual image/context binding has not been frozen")
    need(binding["schema"]=="heptakernel.vm-account-caller-analysis-actual-inputs.v1",
         "actual enclosing binding schema")
    context_pin=binding["context_source"]
    need(set(context_pin)=={"path","bytes","sha256","git_blob"}
         and context_pin["path"]==BOUND_CONTEXT_PATH,"separate actual context alias")
    exact_identity(context_pin)
    inner=binding["context_binding"]
    need(type(inner) is dict and set(inner)=={"schema","files"}
         and inner["schema"]=="heptakernel.vm-account-boot101-caller-context-actual-inputs.v1"
         and type(inner["files"]) is dict and set(inner["files"])==
         {"parent_report","whole_link_binding","runtime_bindings","object_admission",
          "ELF64","ELF32","assembly"},"same exact seven original build roles")
    for row in inner["files"].values():
        need(set(row)=={"bytes","sha256","git_blob"},"three-key actual original role")
        exact_identity(row)
    observer=binding["observer"]
    need(type(observer) is dict and set(observer)=={"source","payloads"},
         "fixed observer source and pending or actual payloads")
    need(type(observer["source"]) is dict
         and set(observer["source"])=={"path","bytes","sha256","git_blob"},
         "observer complete frozen source pin")
    relative_name(observer["source"]["path"]);exact_identity(observer["source"])
    if observer["payloads"] is not None or require_observation:
        need(type(observer["payloads"]) is dict
             and set(observer["payloads"])==set(OBSERVATION_FILES),"four actual complete observer payloads")
        for name,row in observer["payloads"].items():
            need(type(row) is dict and set(row)=={"bytes","sha256","git_blob","mode"}
                 and type(row["mode"]) is int and row["mode"]==0o600,
                 "actual original observation bytes and mode "+name)
            exact_identity(row)
    return binding

def load_bound_context(source_root, loaded, binding):
    item=pin_file(source_root,binding["context_source"])
    raw=item["raw"];text=raw.decode("utf-8")
    tree=ast.parse(raw)
    nodes=[node for node in tree.body if isinstance(node,ast.Assign)
           and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)
           and node.targets[0].id=="ACTUAL_BINDING"]
    need(len(nodes)==1,"one actual context assignment")
    literal=ast.get_source_segment(text,nodes[0].value)
    value=ast.literal_eval(nodes[0].value)
    need(value==binding["context_binding"],"bound context carries the exact same seven identities")
    before=loaded["items"][CONTEXT["path"]]["raw"].decode("utf-8")
    marker="ACTUAL_BINDING = None"
    need(before.count(marker)==1 and before.replace(marker,"ACTUAL_BINDING = "+literal)==text,
         "whole unchanged context source with one exact literal substitution")
    namespace,receipt=full_source_module(raw,Path(item["path"]),"context")
    need(namespace["ACTUAL_BINDING"]==binding["context_binding"],"loaded actual context literal")
    loaded["bound_context_item"]=item
    loaded["bound_context_receipt"]=receipt
    return {"source":raw,"namespace":namespace}

def load_original_run(saved_root):
    root=directory(saved_root)
    saved={}
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(),"no symlink anywhere in original saved run")
        if path.is_dir():
            continue
        name=relative_name(path.relative_to(root).as_posix())
        need(name.startswith("run/"),"all original175 paths retain run prefix")
        item=saved_file(path)
        saved[name]=plain_saved(item)
    need(len(saved)==175,"complete original175 run files, no packet or checkout substitution")
    return saved

def input_snapshot(loaded,saved,additional=()):
    out={}
    all_items=list(loaded["items"].values())+[loaded["tool"]]
    if "system_tool" in loaded:
        all_items.append(loaded["system_tool"])
    if "bound_context_item" in loaded:
        all_items.append(loaded["bound_context_item"])
    all_items+=list(saved.values())+list(additional)
    for item in all_items:
        actual=saved_file(item["path"])
        need(actual["raw"]==item["raw"],"complete input equals admitted bytes")
        value={**identity(actual["raw"]),"mode":actual["mode"]}
        if item["path"] in out:
            need(out[item["path"]]==value,"same physical path has identical role identities")
        else:
            out[item["path"]]=value
    return out

def reread_snapshot(snapshot):
    for path,expected in snapshot.items():
        actual=saved_file(path)
        need({**identity(actual["raw"]),"mode":actual["mode"]}==expected,
             "whole original identity and mode unchanged: "+path)

def workflow_charge(roots, required_paths=(), pending_bytes=0, *, external_files=(), full_readback=True):
    """Count the whole task. Pipe writes use live lstat; checkpoints hash all bytes."""
    need(type(roots) is dict and set(roots)=={"task","checkout","setup"},
         "all three actual physical workflow roots are required")
    need(type(pending_bytes) is int and pending_bytes>=0,"pending complete output bytes")
    need(type(full_readback) is bool,"explicit full-byte or live-size budget mode")
    need(type(external_files) in (tuple,list) and
         all(str(path)==SYSTEM_TOOL_PATH for path in external_files),
         "only the fixed system tool may be outside the three complete roots")
    resolved={name:directory(path) for name,path in roots.items()}
    inventory={}
    def include(path):
        path=Path(path)
        need(path.is_absolute() and path.resolve(strict=True)==path and not path.is_symlink(),
             "canonical charged regular path")
        before=path.lstat()
        need(stat.S_ISREG(before.st_mode) and 0<=before.st_size<=MAX_FILE_BYTES,
             "bounded regular charged file")
        if full_readback:
            item=saved_file(path)
            value={**identity(item["raw"]),"mode":item["mode"]}
        else:
            value={"bytes":before.st_size,"mode":stat.S_IMODE(before.st_mode)}
        after=path.lstat()
        fields=("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns")
        need(all(getattr(before,k)==getattr(after,k) for k in fields),
             "stable actual file size/mode during budget check")
        absolute=str(path)
        if absolute in inventory:
            need(inventory[absolute]==value,"overlapping physical path is identical")
        else:
            inventory[absolute]=value
    for root in resolved.values():
        for path in sorted(root.rglob("*")):
            need(not path.is_symlink(),"no symbolic workflow path")
            if not path.is_dir():
                include(path)
    include(Path(SYSTEM_TOOL_PATH))
    tool=inventory[SYSTEM_TOOL_PATH]
    need(tool["bytes"]==TOOL_ID["bytes"],"original system tool length in every live budget")
    if full_readback:
        need({k:tool[k] for k in ("bytes","sha256","git_blob")}==TOOL_ID,
             "complete original system tool identity at checkpoint")
    for path in required_paths:
        need(str(path) in inventory,"every input/tool/source is charged: "+str(path))
    own=str(Path(__file__).resolve(strict=True))
    need(own in inventory,"enclosing source itself is physically charged")
    total=sum(row["bytes"] for row in inventory.values())
    need(total+pending_bytes<=MAX_ALL_BYTES,
         "128 MiB includes original175, all decoded data, sources, tools, checkout, setup and output")
    return {"roots":{k:str(v) for k,v in resolved.items()},"physical_files":len(inventory),
        "physical_bytes":total,"pending_output_bytes":pending_bytes,
        "total_with_pending":total+pending_bytes,"maximum_total_bytes":MAX_ALL_BYTES,
        "inventory":inventory,"complete_hash_readback":full_readback,
        "live_file_size_and_mode_readback":True,
        "deduplication":"only the identical canonical file path; distinct copies each count"}


def output_path(roots,output_directory):
    task=directory(roots["task"])
    path=Path(output_directory)
    need(path.is_absolute() and path.parent.resolve(strict=True)==path.parent
         and path.is_relative_to(task),"analysis output must be under the charged task root")
    need(not path.exists(),"fresh analysis output directory, preserve all earlier attempts")
    return path

def write_json_output(path,value,roots,required_paths):
    raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    need(len(raw)<=MAX_FILE_BYTES,"complete output report file bound")
    workflow_charge(roots,required_paths,len(raw))
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(descriptor,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return {**identity(raw),"path":str(path),"mode":stat.S_IMODE(Path(path).stat().st_mode)}


def prepare_observer_inputs(source_root,saved_root,tool_snapshot,budget_roots):
    """Load exact arguments for the separate observer; do not start it.

    Its first step calls bound build_checker_context, before its unique objdump.
    This function does not duplicate that call or execute a proof. Pass the
    returned global_budget as the observer's required keyword argument. Its
    every persistent write charges current task/checkout/setup bytes plus the
    whole additional write and reserved receipts; it cannot skip the callback.
    """
    binding=actual_binding()
    source_root=directory(source_root)
    loaded=load_sources(source_root,tool_snapshot)
    loaded["system_tool"]=saved_file(Path(SYSTEM_TOOL_PATH))
    need(identity(loaded["system_tool"]["raw"])==TOOL_ID,"whole actual system tool before observer")
    context_module=load_bound_context(source_root,loaded,binding)
    saved=load_original_run(saved_root)
    observer=pin_file(source_root,binding["observer"]["source"])
    roles={"observer":observer,"context":loaded["bound_context_item"],
           "output-contract":loaded["items"][OUTPUT_CONTRACT["path"]]}
    for role,pin in loaded["context_template"]["HELPER_SOURCES"].items():
        roles["helper-"+role]=loaded["items"][pin["path"]]
    need(len(roles)==9,"exact nine mandatory observer source roles")
    for name,item in loaded["items"].items():
        roles["enclosing-source/"+name]=item
    roles["enclosing-controller"]=saved_file(Path(__file__).resolve(strict=True))
    need(len(roles)==46 and len(roles)+12<=96,"whole source snapshot closure plus fixed observer outputs and failure slot")
    sources={name:plain_saved(item) for name,item in roles.items()}
    before=input_snapshot(loaded,saved,roles.values())
    charge=workflow_charge(budget_roots,before)
    reread_snapshot(before)
    def global_budget(pending_bytes=0,external_files=()):
        return workflow_charge(budget_roots,before,pending_bytes,
                               external_files=external_files,full_readback=False)
    return {"savedfiles":saved,"originalhelpers":loaded["helpers"],
            "context_module":context_module,"sourcefiles":sources,
            "loaded":loaded,"input_snapshot":before,"budget_before":charge,
            "source_loading_receipt":loaded["receipt"],"global_budget":global_budget,
            "context_not_yet_constructed":True,"observer_or_proof_not_invoked":True}

def load_observation(observation_directory,binding):
    root=directory(observation_directory)
    need(type(binding["observer"]["payloads"]) is dict,"actual observer outputs have not been frozen")
    observation={};items=[]
    for name,relative in OBSERVATION_FILES.items():
        item=saved_file(root/relative)
        expected=binding["observer"]["payloads"][name]
        need(identity(item["raw"])==exact_identity(expected) and item["mode"]==expected["mode"],
             "whole actual observer payload and original mode: "+name)
        observation[name]=item["raw"];items.append(item)
    need(observation["stderr"]==b"","original observer stderr remains empty")
    return observation,items

def analyze_saved(source_root,saved_root,tool_snapshot,observation_directory,output_directory,budget_roots):
    """Future bound entry: repeat saved bytes, then invoke the unchanged core once.

    The local 600-second timer covers context reconstruction, original proofs
    and analysis output. Source loading and earlier observer execution precede
    it. The future enclosing CI must retain its separate 600-second supervisor
    for the whole sequence; no whole-workflow execution is claimed here.
    """
    binding=actual_binding(require_observation=True)
    binding_before=json.dumps(binding,sort_keys=True)
    prepared=prepare_observer_inputs(source_root,saved_root,tool_snapshot,budget_roots)
    loaded=prepared["loaded"]
    observation,observed_items=load_observation(observation_directory,binding)
    before=input_snapshot(loaded,prepared["savedfiles"],
                          [*observed_items,*prepared["sourcefiles"].values()])
    output=output_path(budget_roots,output_directory)
    initial_budget=workflow_charge(budget_roots,before)
    output.mkdir(mode=0o700)
    started=time.monotonic()
    need(signal.getitimer(signal.ITIMER_REAL)==(0.0,0.0),"no existing analysis timer to override")
    old_handler=signal.getsignal(signal.SIGALRM)
    def timeout(signum,frame):
        raise TimeoutError("original saved analysis exceeded 600 seconds")
    signal.signal(signal.SIGALRM,timeout)
    signal.setitimer(signal.ITIMER_REAL,ANALYSIS_TIMEOUT_SECONDS)
    try:
        context=prepared["context_module"]["namespace"]["build_checker_context"](
            prepared["savedfiles"],prepared["originalhelpers"])
        need(context["receipt"]["original_raw_files"]==175
             and context["receipt"]["original_prove_calls"]==0
             and context["receipt"]["Analyzer_calls"]==0,"prepared context has no proof execution credit")
        context_identity=write_json_output(output/"context-receipt.json",context["receipt"],budget_roots,before)
        result=loaded["core"]["review_external_stacks"](
            context,loaded["root"],Path(loaded["tool"]["path"]),observation)
        need(result["status"]=="SYNCHRONOUS_BOOT_FAULT_SYSCALL_RETURN_BOUNDS_PASS",
             "original complete proof core result")
        reread_snapshot(before)
        need(json.dumps(ACTUAL_BINDING,sort_keys=True)==binding_before,"actual binding did not change")
        report={
            "schema":"heptakernel.vm-account-saved-caller-analysis.v1",
            "status":"ORIGINAL_SAVED_CALLER_ANALYSIS_COMPLETE",
            "context_receipt":context_identity,
            "source_loading":loaded["receipt"],
            "actual_context_source":binding["context_source"],
            "actual_observer_source":binding["observer"]["source"],
            "actual_observation":binding["observer"]["payloads"],
            "complete_original_input_snapshot":before,
            "original_result":result,
            "all_original_inputs_rechecked":True,
            "elapsed_seconds":time.monotonic()-started,
            "analysis_timeout_seconds":ANALYSIS_TIMEOUT_SECONDS,
            "analysis_timer_scope":"context reconstruction, original proofs and analysis output",
            "whole_workflow_supervisor_required_seconds":600,
            "budget_before":initial_budget,
            "new_compiler_linker_objdump_or_guest_processes":0,
            "runtime_activation":False,"full_linux_acceptance":"HOLD"}
        report_id=write_json_output(output/"report.json",report,budget_roots,before)
        final_budget=workflow_charge(budget_roots,before)
        reread_snapshot(before)
        return {"report":report,"report_identity":report_id,"final_budget":final_budget,
                "context":context,"observation":observation}
    except BaseException as error:
        failure={"schema":"heptakernel.vm-account-saved-caller-analysis-failure.v1",
            "status":"FAIL","type":type(error).__name__,"message":str(error),
            "elapsed_seconds":time.monotonic()-started,"original_inputs_retained":True,
            "no_success_promotion":True}
        try:
            write_json_output(output/"failure.json",failure,budget_roots,before)
        except BaseException:
            pass
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,old_handler)

def main():
    actual_binding(require_observation=True)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root",required=True)
    parser.add_argument("--saved-root",required=True)
    parser.add_argument("--tool-snapshot",required=True)
    parser.add_argument("--observation-directory",required=True)
    parser.add_argument("--output-directory",required=True)
    parser.add_argument("--task-root",required=True)
    parser.add_argument("--checkout-root",required=True)
    parser.add_argument("--setup-root",required=True)
    args=parser.parse_args()
    result=analyze_saved(args.source_root,args.saved_root,args.tool_snapshot,
        args.observation_directory,args.output_directory,
        {"task":args.task_root,"checkout":args.checkout_root,"setup":args.setup_root})
    print(json.dumps({"status":result["report"]["status"],
                      "report":result["report_identity"],
                      "charged_bytes":result["final_budget"]["physical_bytes"]},sort_keys=True))

if __name__=="__main__":
    main()
