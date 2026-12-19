#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Remap the fixed ready-selector source family as data.

No project module import, compiler, native object, guest or saved test execution.
Existing function bytes may change only at the declared selector call target.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

BASE_HEAD="f5e201a115eb4f58353ddabce0922ded3ac4eba2"
DEPENDENCY_MANIFEST="4153a877385cd051b8bdc59382fdcc6cb6461182"
HEADER=b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n"
BASE_PATHS=("src/x86_native_ready_exchange.hepta","src/x86_native_running_block.hepta","src/x86_native_idle_select.hepta")
UNCHANGED_PATHS=("src/x86_native_reserved_compensation.hepta","src/x86_native_rollback_compose.hepta")
CLAIM_PATH="src/x86_native_ready_claim.hepta"
SELECTOR_PATH="src/x86_ready_choose_bit_scan.hepta.in"
PROVIDER_PATH="src/linux_bit_scan.hepta.in"

def require(ok,message):
    if not ok:raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def read_regular(path,maximum=1<<20):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=maximum,"input extent/type")
        parts=[];left=a.st_size+1
        while left:
            part=os.read(fd,min(65536,left))
            if not part:break
            parts.append(part);left-=len(part)
        raw=b"".join(parts);b=os.fstat(fd)
        require(len(raw)==a.st_size,"input length changed")
        require((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
                (b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns),"input changed")
        return raw
    finally:os.close(fd)

def write_fresh(root,name,raw):
    require(type(raw) is bytes and len(raw)<=4<<20,"output extent/type")
    parts=name.split("/")
    require(parts and all(re.fullmatch(r"[A-Za-z0-9_.-]+",p) and p not in (".","..") for p in parts),"output path")
    dest=root.joinpath(*parts);dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(raw)
        while view:
            n=os.write(fd,view);require(n>0,"short write");view=view[n:]
    finally:os.close(fd)
    require(read_regular(dest,4<<20)==raw,"output readback")
    return identity(raw)

def json_bytes(value):
    return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode()

def functions(raw):
    require(type(raw) is bytes and raw.endswith(b"\n") and b"\r" not in raw,"source byte format")
    raw.decode("ascii")
    found={};order=[];name=None;start=0;offset=0;first=None
    for line in raw.splitlines(keepends=True):
        if line.startswith(b"fn "):
            require(name is None,"nested function")
            m=re.match(rb"fn ([A-Za-z_][A-Za-z_0-9]*)\(",line)
            require(m is not None,"function declaration")
            name=m[1].decode();require(name not in found,"duplicate function")
            start=offset
            if first is None:first=offset
        elif name is None and first is not None:
            require(line.strip()==b"","nonfunction trailing data")
        if line==b"end\n":
            require(name is not None,"unmatched function end")
            found[name]=raw[start:offset+len(line)];order.append(name);name=None
        offset+=len(line)
    require(name is None and first is not None,"unterminated or empty module")
    return raw[:first],order,found

def call_targets(body):
    targets=re.findall(rb'\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}',body)
    require(body.count(b'{"function":')==len(targets),"unaccounted function reference")
    require(len([x for x in body.splitlines() if b" = call(" in x])==len(targets),"unaccounted call")
    return [x.decode() for x in targets]

def rename_function(body,old_name,new_name,calls):
    before=b"fn "+old_name.encode()+b"("
    require(body.startswith(before),"function mapping source")
    renamed=b"fn "+new_name.encode()+b"("+body[len(before):]
    actual=set(call_targets(body))
    require(actual==set(calls),"complete call mapping required")
    def replace(match):
        old=match[1].decode();return b'{"function":"'+calls[old].encode()+b'"}'
    renamed=re.sub(rb'\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}',replace,renamed)
    require(call_targets(renamed)==[calls[x] for x in call_targets(body)],"call mapping order")
    return renamed

def module_header(raw,defined):
    lines=raw.splitlines(keepends=True)
    require(lines[0]==HEADER and re.fullmatch(rb"exports\(f[0-9]+(?:,f[0-9]+)*\)\n",lines[1]) is not None,"kernel header/exports")
    preamble,order,_=functions(raw)
    require(preamble==lines[0]+lines[1],"unexpected preamble")
    exports=lines[1][8:-2].decode().split(",")
    require(len(exports)==len(set(exports)) and all(x in defined for x in exports),"export resolution")
    require(all(re.fullmatch(r"f[0-9]+",name) for name in order),"module function IDs")
    return sorted(exports)

def canonical_pair(inputs):
    _,order,claim=functions(inputs[CLAIM_PATH])
    require(order==["f1","f0","f2","f3"],"fixed reference closure")
    _,_,selector=functions(inputs[SELECTOR_PATH])
    _,_,provider=functions(inputs[PROVIDER_PATH])
    require(rename_function(selector["native_x86_ready_choose_bit_scan"],"native_x86_ready_choose_bit_scan","f2",{"native_linux_fls64":"f3"})==claim["f2"],"canonical selector relation")
    require(rename_function(provider["native_linux_fls64"],"native_linux_fls64","f3",{})==claim["f3"],"canonical provider relation")
    pair=claim["f2"]+claim["f3"]
    require(inputs[CLAIM_PATH].endswith(pair) and len(pair)==2718,"reference suffix")
    return claim["f2"],claim["f3"]

INPUTS = {
  "src/linux_bit_scan.hepta.in": {
    "bytes": 2118,
    "sha256": "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
    "git_blob": "e14280f013433cae97b001e80c2accbfbb2a4f32"
  },
  "src/x86_native_dispatch_compose.hepta": {
    "bytes": 73857,
    "sha256": "6c62a8aa747ad2b27bb7ad393e00ee4abb65e3eae6f740bc0dfcac8cb7ce6bff",
    "git_blob": "5eeed88857c92f6ecb9b7b3bf18334543bd77c1d"
  },
  "src/x86_native_dispatch_failstop.hepta": {
    "bytes": 77891,
    "sha256": "7b3271f0d3683228ffe7d622fbf2d7e7eb5e3119ae083eb7fab3228146dc2d0a",
    "git_blob": "906b65f82ace84d5f06ccb8f170c6fc8a8babc42"
  },
  "src/x86_native_dispatch_policy.hepta": {
    "bytes": 17073,
    "sha256": "b3c9d577adf158eb374c828924a51ee87ddb748c0dc399dfd409787a06a7f69d",
    "git_blob": "e21d17189c76cd29d70e145f220a7940ac466467"
  },
  "src/x86_native_frame_content.hepta": {
    "bytes": 83554,
    "sha256": "3b8190e40322c72e00e8baf6c867e32c4201550a117a99a7d716ef883743b334",
    "git_blob": "83834ae93d357f7c41b4fa9289798373a21b6cf1"
  },
  "src/x86_native_idle_select.hepta": {
    "bytes": 5906,
    "sha256": "5ca59b92c4ff783f6d80dd42b00514585ae3fc097b3303d4213eaaf4cb803473",
    "git_blob": "fa927d714caf4f64f051c0aaecbf7ccf6a85ceb8"
  },
  "src/x86_native_ready_claim.hepta": {
    "bytes": 7333,
    "sha256": "dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e",
    "git_blob": "e84c5d490e0d556a386af425a5f10414087d9bba"
  },
  "src/x86_native_ready_exchange.hepta": {
    "bytes": 5133,
    "sha256": "e3ba0cf8e07a1011b617a2117e991d8d09361ef0bcfd56a632dce5b6818d83f8",
    "git_blob": "6d3d34e02c32cb9a9cfaf57d4fe2d310ef948e47"
  },
  "src/x86_native_reserved_compensation.hepta": {
    "bytes": 10556,
    "sha256": "8e43fbaf77f5645dfd464d02aaf94e35d89243190c2cb281c80c3f8cb83705da",
    "git_blob": "2f5eea43b7ed83ed1819371d185094bbd4f18c8b"
  },
  "src/x86_native_reserved_policy.hepta": {
    "bytes": 17782,
    "sha256": "4205e25e5b1ebcf441fffb1c71597e178c650610a8be35eaf0211d6be027ba9b",
    "git_blob": "3b5ae0872293ca1d19082fb0709c0acaf4fcf665"
  },
  "src/x86_native_restore_select.hepta": {
    "bytes": 81399,
    "sha256": "13e06a7a87552e3933e2cfc0f2fe7664b483c8e41e10e64cc16f9ac9b9c7dfe7",
    "git_blob": "9299e0e020ae14f38fdf52d9e49a333d9f9bec96"
  },
  "src/x86_native_rollback_compose.hepta": {
    "bytes": 36801,
    "sha256": "29a4af1ba4fa5990c458aff69fa18186fb6b121aa6f87955c6932eed37cc5b0a",
    "git_blob": "d761a246dd9e78620038c7064b2255180ee9f6d2"
  },
  "src/x86_native_running_block.hepta": {
    "bytes": 5083,
    "sha256": "2bd69af01669b1e00c3189770ed7fec086a42dfd3895b77c6952ff5f8962aa52",
    "git_blob": "6bbaa0b5358b46038b435c7624ca0c9fa6cd73ff"
  },
  "src/x86_native_stack_bounded_dispatch.hepta": {
    "bytes": 82892,
    "sha256": "cd7f6762c281973cc88d18df9b5af2dbb882d13c72fcb4534af679675baac6e7",
    "git_blob": "6cea876a60f0864377722ec220dc79394dd5d6ef"
  },
  "src/x86_native_terminal_dispatch.hepta": {
    "bytes": 76994,
    "sha256": "dd2b0fced36e2eacff9ca838793acec412c658d150ab54e616f39a8b40e5b4f4",
    "git_blob": "3f2d12698793483d2d8065544e9dd895e0d000de"
  },
  "src/x86_ready_choose_bit_scan.hepta.in": {
    "bytes": 2291,
    "sha256": "ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa",
    "git_blob": "e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c"
  }
}
MODULES = [
  {
    "path": "src/x86_native_ready_exchange.hepta",
    "targets": [
      {
        "function": "f0",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f1"
      }
    ],
    "new_pair": [
      "f2",
      "f3"
    ]
  },
  {
    "path": "src/x86_native_running_block.hepta",
    "targets": [
      {
        "function": "f0",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f1"
      }
    ],
    "new_pair": [
      "f2",
      "f3"
    ]
  },
  {
    "path": "src/x86_native_idle_select.hepta",
    "targets": [
      {
        "function": "f0",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f1"
      }
    ],
    "new_pair": [
      "f2",
      "f3"
    ]
  },
  {
    "path": "src/x86_native_dispatch_policy.hepta",
    "targets": [
      {
        "function": "f2",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f3"
      },
      {
        "function": "f4",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f5"
      },
      {
        "function": "f6",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f7"
      }
    ],
    "new_pair": [
      "f38",
      "f39"
    ]
  },
  {
    "path": "src/x86_native_reserved_policy.hepta",
    "targets": [
      {
        "function": "f2",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f3"
      },
      {
        "function": "f4",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f5"
      },
      {
        "function": "f6",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f7"
      }
    ],
    "new_pair": [
      "f38",
      "f39"
    ]
  },
  {
    "path": "src/x86_native_dispatch_compose.hepta",
    "targets": [
      {
        "function": "f22",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f23"
      },
      {
        "function": "f24",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f25"
      },
      {
        "function": "f26",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f27"
      }
    ],
    "new_pair": [
      "f38",
      "f39"
    ]
  },
  {
    "path": "src/x86_native_dispatch_failstop.hepta",
    "targets": [
      {
        "function": "f22",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f23"
      },
      {
        "function": "f24",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f25"
      },
      {
        "function": "f26",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f27"
      }
    ],
    "new_pair": [
      "f38",
      "f39"
    ]
  },
  {
    "path": "src/x86_native_terminal_dispatch.hepta",
    "targets": [
      {
        "function": "f22",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f23"
      },
      {
        "function": "f24",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f25"
      },
      {
        "function": "f26",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f27"
      }
    ],
    "new_pair": [
      "f38",
      "f39"
    ]
  },
  {
    "path": "src/x86_native_frame_content.hepta",
    "targets": [
      {
        "function": "f22",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f23"
      },
      {
        "function": "f24",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f25"
      },
      {
        "function": "f26",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f27"
      }
    ],
    "new_pair": [
      "f38",
      "f39"
    ]
  },
  {
    "path": "src/x86_native_restore_select.hepta",
    "targets": [
      {
        "function": "f22",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f23"
      },
      {
        "function": "f24",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f25"
      },
      {
        "function": "f26",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f27"
      }
    ],
    "new_pair": [
      "f38",
      "f39"
    ]
  },
  {
    "path": "src/x86_native_stack_bounded_dispatch.hepta",
    "targets": [
      {
        "function": "f22",
        "base": "src/x86_native_ready_exchange.hepta",
        "old_selector": "f23"
      },
      {
        "function": "f24",
        "base": "src/x86_native_running_block.hepta",
        "old_selector": "f25"
      },
      {
        "function": "f26",
        "base": "src/x86_native_idle_select.hepta",
        "old_selector": "f27"
      }
    ],
    "new_pair": [
      "f38",
      "f39"
    ]
  }
]

def derive_family(inputs):
    selector,provider=canonical_pair(inputs)
    original={path:functions(raw) for path,raw in inputs.items()}
    maximum=max(int(name[1:]) for spec in MODULES for name in original[spec["path"]][1])
    require(maximum==37,"fixed source-family maximum identifier")
    require(sum(len(spec["targets"]) for spec in MODULES)==27,"fixed inherited call sites")
    outputs={};records=[]
    for spec in MODULES:
        path=spec["path"];raw=inputs[path]
        preamble,order,old=original[path]
        exports=module_header(raw,old)
        for body in old.values():
            require(all(target in old for target in call_targets(body)),"original call resolution")
        local_selector,local_provider=spec["new_pair"]
        require(local_selector not in old and local_provider not in old,"helper collision")
        require(spec["new_pair"]==(["f2","f3"] if path in BASE_PATHS else ["f38","f39"]),"shared-pair allocation")
        new_selector=rename_function(selector,"f2",local_selector,{"f3":local_provider})
        new_provider=rename_function(provider,"f3",local_provider,{})
        suffix=new_selector+new_provider
        candidate=raw;changed=[];changed_names=set()
        for target in spec["targets"]:
            name=target["function"];base=target["base"];prior=target["old_selector"]
            require(name not in changed_names and base in BASE_PATHS,"mapping uniqueness/base")
            changed_names.add(name)
            base_f=original[base][2]
            inherited=rename_function(base_f["f0"],"f0",name,{"f1":prior})
            require(old[name]==inherited,"entire original inherited f0 mismatch")
            require(old[prior]==rename_function(base_f["f1"],"f1",prior,{}),"entire inherited legacy selector mismatch")
            before=b'  pick:u64 = call(cmask,cnum,ccursor) {"function":"'+prior.encode()+b'"}\n'
            after=b'  pick:u64 = call(cmask,cnum,ccursor) {"function":"'+local_selector.encode()+b'"}\n'
            require(old[name].count(before)==1,"one exact selector edge")
            updated=old[name].replace(before,after,1)
            require(updated.replace(after,before,1)==old[name],"whole function inverse")
            require(candidate.count(old[name])==1,"unique function replacement")
            candidate=candidate.replace(old[name],updated,1)
            changed.append({"function":name,"base":base,"old_selector":prior,"new_selector":local_selector,
                "before":identity(old[name]),"after":identity(updated),
                "source_byte_offset":raw.index(old[name])+old[name].index(before),
                "old_line":before.decode(),"new_line":after.decode(),
                "entire_function_other_than_this_target_unchanged":True})
        candidate+=suffix
        new_preamble,new_order,new=functions(candidate)
        require(new_preamble==preamble and new_order==order+[local_selector,local_provider],"header/function order")
        require(module_header(candidate,new)==exports,"public export identity")

        for name in order:
            require(new[name].splitlines()[0]==old[name].splitlines()[0],"existing ABI declaration changed")
            if name not in changed_names:require(new[name]==old[name],"untargeted function changed")
        inverse=candidate[:-len(suffix)]
        for item in changed:
            name=item["function"]
            require(inverse.count(new[name])==1,"inverse function uniqueness")
            inverse=inverse.replace(new[name],old[name],1)
        require(inverse==raw,"whole source inverse")
        edges={name:call_targets(body) for name,body in new.items()}
        require(all(dst in new for targets in edges.values() for dst in targets),"new call resolution")
        require(edges[local_selector]==[local_provider] and edges[local_provider]==[],"pure helper closure")
        require(new[local_selector]==new_selector and new[local_provider]==new_provider,"whole helper bytes")
        for target in spec["targets"]:
            base=target["base"];name=target["function"];prior=target["old_selector"]
            base_candidate=candidate if path==base else outputs[base]
            _,base_order,base_new=functions(base_candidate)
            require(base_order==["f1","f0","f2","f3"],"complete four-function base closure")
            require(base_new["f2"]==selector and base_new["f3"]==provider,"base canonical pair")
            require(base_new["f1"]==original[base][2]["f1"],"base legacy selector")
            require(new[name]==rename_function(base_new["f0"],"f0",name,{"f2":local_selector}),"entire new inherited f0 mismatch")
            require(new[prior]==rename_function(base_new["f1"],"f1",prior,{}),"new inherited legacy selector mismatch")
        outputs[path]=candidate
        records.append({"path":path,"original":identity(raw),"candidate":identity(candidate),
            "profile":"hepta.hia.program.kernel-tlb.v1","mode":"selfhost_elf",
            "header":preamble.decode(),"exports":exports,"existing_function_order":order,
            "new_function_order":new_order,"changed_functions":changed,
            "unchanged_functions":[{"function":n,**identity(old[n])} for n in order if n not in changed_names],
            "appended_pair":{"selector":local_selector,"provider":local_provider,"identity":identity(suffix),
                "selector_identity":identity(new_selector),"provider_identity":identity(new_provider)},
            "call_graph":edges,"all_calls_resolved_locally":True,"external_dependencies":[],
            "complete_forward_inverse_equal":True,"all_existing_ABI_declarations_unchanged":True})
    policy=outputs["src/x86_native_dispatch_policy.hepta"]
    reserved=outputs["src/x86_native_reserved_policy.hepta"]
    require(policy[:policy.index(b"fn f0(")]==reserved[:reserved.index(b"fn f0(")],"policy common prefix")
    frame=outputs["src/x86_native_frame_content.hepta"]
    stack=outputs["src/x86_native_stack_bounded_dispatch.hepta"]
    require(stack[:stack.index(b"fn f37(")]==frame[:frame.index(b"fn f34(")],"stack inherited prefix")
    require(stack[stack.index(b"fn f36("):stack.index(b"fn f0(packed:")]==frame[frame.index(b"fn f36("):frame.index(b"fn f0(packed:")],"stack f36 inherited span")
    return outputs,records,{"policy_reserved_common_prefix_equal":True,"stack_frame_inherited_prefix_equal":True,
        "stack_frame_f36_span_equal":True,"maximum_existing_identifier":37,"downstream_shared_pair":["f38","f39"]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    source=read_regular(Path(__file__).resolve())
    inputs={}
    for path,pin in INPUTS.items():
        raw=read_regular(args.inputs/path)
        require(identity(raw)==pin,"whole fixed input identity "+path)
        inputs[path]=raw
    require(len(inputs)==16 and sum(map(len,inputs.values()))==586663,"input inventory")
    outputs,records,relations=derive_family(inputs)
    require(len(outputs)==11,"module count")
    report={"schema":"heptakernel.ready-selector-source-closure-relations.v1",
        "status":"SOURCE_CLOSURE_REGENERATED_STATIC_RELATIONS_PASS_RUNTIME_UNOBSERVED",
        "base_head":BASE_HEAD,"dependency_manifest_git_blob":DEPENDENCY_MANIFEST,
        "method":identity(source),"input_files":[{"path":p,**INPUTS[p]} for p in INPUTS],
        "canonical_reference":INPUTS[CLAIM_PATH],"modules":records,"common_source_relations":relations,
        "changed_original_leaf_call_sites":3,"changed_inherited_source_call_sites_including_leaves":27,
        "retained_dead_copy_edges_updated":7,"removed_legacy_selector_definitions":0,
        "unchanged_excluded_sources":[{"path":p,**INPUTS[p]} for p in UNCHANGED_PATHS],
        "function_mapping":"Only exact declaration identifiers and explicit function-call metadata are renamed. No blind numeric offset and no unverified helper truncation.",
        "new_linux_functions":0,"component_catalog_count_change":0,
        "compiler_invocations":0,"saved_project_method_invocations":0,"native_or_guest_executions":0,
        "runtime_qualified":False,
        "scope":"Pure source derivation. New object identities require separately observed compilation. Existing native/guest assertions and prior runtime receipts are not renewed."}
    args.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    output_rows=[]
    for path,raw in outputs.items():
        saved=write_fresh(args.output,path,raw)
        record=next(r for r in records if r["path"]==path)
        output_rows.append({"path":path,**saved,"original":record["original"],
            "exports":record["exports"],"profile":record["profile"],"header":record["header"],
            "new_private_functions":record["appended_pair"],"changed_functions":record["changed_functions"],
            "all_calls_resolved_locally":True,"source_only":True})

    report_id=write_fresh(args.output,"source-relations.json",json_bytes(report))
    manifest={"schema":"heptakernel.ready-selector-eleven-candidate-manifest.v1",
        "status":"CANDIDATE_SOURCES_WITH_COMPLETE_STATIC_RELATIONS_NO_COMPILE_OBSERVATION",
        "base_head":BASE_HEAD,"modules":output_rows,"module_count":11,
        "total_source_bytes":sum(len(b) for b in outputs.values()),"source_relations":report_id,
        "method":identity(source),"original_input_bytes":586663,
        "dependency_manifest_git_blob":DEPENDENCY_MANIFEST,
        "unchanged_excluded_sources":report["unchanged_excluded_sources"],
        "compiler_invocations":0,"native_or_guest_executions":0}
    manifest_id=write_fresh(args.output,"candidate-manifest.json",json_bytes(manifest))
    for path,raw in inputs.items():require(read_regular(args.inputs/path)==raw,"original input postread")
    for path,raw in outputs.items():require(read_regular(args.output/path)==raw,"candidate output postread")
    require(read_regular(Path(__file__).resolve())==source,"method postread")
    print(json.dumps({"status":report["status"],"manifest":manifest_id,"relations":report_id,
        "modules":11,"source_bytes":manifest["total_source_bytes"],
        "compiler_invocations":0,"native_or_guest_executions":0},sort_keys=True))

if __name__=="__main__":
    main()
