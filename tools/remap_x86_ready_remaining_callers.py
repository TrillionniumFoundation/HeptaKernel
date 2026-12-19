#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive nine fixed ready-compensation caller sources as pure byte data.

No project imports, HIA evaluation, compiler, native object, guest or old test.
All original function bytes are retained except 23 exact call target fields.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

BASE_HEAD="512ff37e6197c3732d2e15e50c09e067d67f93f1"
SCOPE_READY="78557ff86b0dc77c762c7f090cb7c50b06c086dd"
CURRENT_ELEVEN_MANIFEST="7110c634c7d34ce389e731fdea0461cea589a0fa"
CURRENT_TEST_MAINTENANCE_READY="42295a081861b8a087886e06146b6580e8198873"
COPIED_FUNCTION_SOURCE="e861f3ab45aa7741b2086bdea81c63bb375c37ab"
HEADER=b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n"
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
    "bytes": 76578,
    "sha256": "c0c19d5129a0ea087ca347c3cf27084a2fe014a77187881ba6fc0552b8a8fbd6",
    "git_blob": "07ac080af3dfedbc2c01cea9dcb4b9c243f98db9"
  },
  "src/x86_native_dispatch_failstop.hepta": {
    "bytes": 80612,
    "sha256": "dadd943f3c6fcc3000358c66a4467cac92e3da048e1d342a3184eb067a006bad",
    "git_blob": "798aded6468a268b26a63cb9c1c4b8f0869f239e"
  },
  "src/x86_native_frame_content.hepta": {
    "bytes": 86275,
    "sha256": "abaa03e06b01f390c89c646b3ddf3b106b1d06848c2ef0122cb4eeda1c74a3dd",
    "git_blob": "99f4e12ba3dc1a8b621045ae9aea7cf8c6e5a966"
  },
  "src/x86_native_idle_compensation.hepta": {
    "bytes": 5736,
    "sha256": "2d86d0581211522e9b1935f80dfbb89b8edb3d644b5da4ddb51984be906025aa",
    "git_blob": "5ed051e76e266492f3a920a4fdcfb6189113494e"
  },
  "src/x86_native_ready_claim.hepta": {
    "bytes": 7333,
    "sha256": "dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e",
    "git_blob": "e84c5d490e0d556a386af425a5f10414087d9bba"
  },
  "src/x86_native_reserved_compensation.hepta": {
    "bytes": 10556,
    "sha256": "8e43fbaf77f5645dfd464d02aaf94e35d89243190c2cb281c80c3f8cb83705da",
    "git_blob": "2f5eea43b7ed83ed1819371d185094bbd4f18c8b"
  },
  "src/x86_native_restore_select.hepta": {
    "bytes": 84120,
    "sha256": "684059ff62d3c8bc34192cbf65e116b0185c8793dbb7a09f3bf6f00a30d33d10",
    "git_blob": "af484108c0402f599649b6c09696971081daeeeb"
  },
  "src/x86_native_rollback_compose.hepta": {
    "bytes": 36801,
    "sha256": "29a4af1ba4fa5990c458aff69fa18186fb6b121aa6f87955c6932eed37cc5b0a",
    "git_blob": "d761a246dd9e78620038c7064b2255180ee9f6d2"
  },
  "src/x86_native_stack_bounded_dispatch.hepta": {
    "bytes": 85613,
    "sha256": "3cee9d0d4aaf031b1029504c0a446bb6299e4964e01f37218a9c18c9d4fcf1b7",
    "git_blob": "5830f63c108abc299d63ced1e45cbdebade3f0fe"
  },
  "src/x86_native_terminal_dispatch.hepta": {
    "bytes": 79715,
    "sha256": "61b231ed8ef6c67328fb39cff6969be7bc19bb841eea829aeccda1aa91dac98e",
    "git_blob": "22472622da2d4fe8235603d51f5d4d8b7f1949ef"
  },
  "src/x86_ready_choose_bit_scan.hepta.in": {
    "bytes": 2291,
    "sha256": "ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa",
    "git_blob": "e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c"
  }
}

MODULES = json.loads(r'''[
  {
    "path": "src/x86_native_dispatch_compose.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 76578,
      "sha256": "a80b8148b3333bc2e927b08acc596311a6ca0a2347116744280a8d3737eb1605",
      "git_blob": "7dfb73ff5862e8bb52743274820b8af36625cbf5"
    }
  },
  {
    "path": "src/x86_native_dispatch_failstop.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 80612,
      "sha256": "e5718cdfdb6df0fd2c9b73d6bf516552f09d34e8085e24f1d9e6c50dee8723a9",
      "git_blob": "ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6"
    }
  },
  {
    "path": "src/x86_native_frame_content.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 86275,
      "sha256": "0548ed394f6ba8f11cb9d56da783ac62ffd4fb9019768c791b85bbd573e7c7d6",
      "git_blob": "a8d56c45715cb26af2b03441f41029177bcaabbe"
    }
  },
  {
    "path": "src/x86_native_idle_compensation.hepta",
    "targets": [
      {
        "function": "f0",
        "block": "choose",
        "old_selector": "f1"
      }
    ],
    "append_pair": true,
    "expected_output": {
      "bytes": 8458,
      "sha256": "8f289e0ce1631ccdff67a72a9ac2143d050bf95a2d27bbcc6bfe5eed7ddd976f",
      "git_blob": "8ddaf43736f244d94782661d044a41f78b887597"
    }
  },
  {
    "path": "src/x86_native_reserved_compensation.hepta",
    "targets": [
      {
        "function": "f4",
        "block": "choose",
        "old_selector": "f5"
      },
      {
        "function": "f0",
        "block": "preempt",
        "old_selector": "f5"
      }
    ],
    "append_pair": true,
    "expected_output": {
      "bytes": 13279,
      "sha256": "9f51708512ce86bfd181b732d005572f21a77426f929399e809c6dbd0f5c5d42",
      "git_blob": "574d30f973e47ae6a3259e565b92ab99b2b45c82"
    }
  },
  {
    "path": "src/x86_native_restore_select.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 84120,
      "sha256": "2893a04b4368b7c45a1c5bd3b40f95924137d0b73f02d1c8816ea0536cf7418e",
      "git_blob": "c9e3482dabcacd92167bebcd34f6fc90fe4f256f"
    }
  },
  {
    "path": "src/x86_native_rollback_compose.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      }
    ],
    "append_pair": true,
    "expected_output": {
      "bytes": 39522,
      "sha256": "5ee2529be5d3daad431f88ed281aa29a7c7c56dbb563eb80133365f0d47b95e5",
      "git_blob": "e014856779b4f36a557de5aa940eb79acdb76fba"
    }
  },
  {
    "path": "src/x86_native_stack_bounded_dispatch.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 85613,
      "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
      "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
    }
  },
  {
    "path": "src/x86_native_terminal_dispatch.hepta",
    "targets": [
      {
        "function": "f12",
        "block": "choose",
        "old_selector": "f13"
      },
      {
        "function": "f10",
        "block": "preempt",
        "old_selector": "f13"
      },
      {
        "function": "f31",
        "block": "choose",
        "old_selector": "f27"
      }
    ],
    "append_pair": false,
    "expected_output": {
      "bytes": 79715,
      "sha256": "c702fb9a7eefae604b333758ebaf354b396bfb2b7894c254edec19ee239f574a",
      "git_blob": "6b681b7140dccdf55313889c8a217e722f76010d"
    }
  }
]''')

def parse_module(raw):
    preamble,order,bodies=functions(raw)
    require(preamble+b"".join(bodies[name] for name in order)==raw,
            "complete header/function byte partition")
    exports=module_header(raw,bodies)
    require(exports==["f0"],"unchanged single public entry")
    for name in order:
        require(all(target in bodies for target in call_targets(bodies[name])),
                "full local call closure")
    return preamble,order,bodies,exports

def legacy_match(body,name,legacy):
    refs={target:target for target in call_targets(body)}
    return rename_function(body,name,"f1",refs)==legacy

def selected_call(body,target,block):
    current=None;found=[]
    for line in body.splitlines(keepends=True):
        if line.startswith(b"block "):
            current=line.split(b"(",1)[0][6:].decode()
        if b" = call(" in line and b'{"function":"'+target.encode()+b'"}' in line:
            found.append((current,line))
    require(len(found)==1 and found[0][0]==block,"unique fixed selected call block")
    require(call_targets(body).count(target)==1,"unique fixed selected call reference")
    require("f38" not in call_targets(body),"caller already uses selected shared helper")
    return found[0][1]

def fixed_inheritance(inputs,outputs,include_new_pair):
    rows=[]
    def source(name):
        path="src/x86_native_"+name+".hepta"
        raw=outputs[path] if include_new_pair else inputs[path]
        _,order,bodies,_=parse_module(raw)
        return path,raw,order,bodies
    def equal(source_name,fn,target_name,to,reference_names):
        sp,sraw,_,sb=source(source_name);tp,traw,_,tb=source(target_name)
        require(fn in sb and to in tb,"complete inherited declaration")
        targets=call_targets(sb[fn])
        require(all(t in reference_names for t in targets),"inherited explicit reference coverage")
        refs={t:reference_names[t] for t in targets}
        mapped=rename_function(sb[fn],fn,to,refs)
        require(mapped==tb[to],"whole inherited function equality")
        rows.append({"source":sp,"source_whole":identity(sraw),"source_function":fn,
            "target":tp,"target_whole":identity(traw),"target_function":to,
            "reference_map":refs,"source_function_identity":identity(sb[fn]),
            "target_function_identity":identity(tb[to]),
            "whole_function_equal_after_explicit_mapping":True})
    idle_map={"f0":"f4","f1":"f5","f38":"f38","f39":"f39"}
    names=["f1","f0"]+(["f38","f39"] if include_new_pair else [])
    for name in names:equal("idle_compensation",name,"reserved_compensation",idle_map[name],idle_map)
    comp_map={"f0":"f10","f2":"f11","f4":"f12","f5":"f13","f38":"f38","f39":"f39"}
    _,_,names,_=source("reserved_compensation")
    for name in names:equal("reserved_compensation",name,"rollback_compose",comp_map[name],comp_map)
    _,_,names,_=source("rollback_compose")
    rollback_map={name:("f17" if name=="f0" else name) for name in names}
    for name in names:equal("rollback_compose",name,"dispatch_compose",rollback_map[name],rollback_map)
    for target in ("terminal_dispatch","dispatch_failstop","restore_select","frame_content","stack_bounded_dispatch"):
        _,_,_,bodies=source("dispatch_compose")
        names=["f12","f10","f31"]+(["f38","f39"] if include_new_pair else [])
        for name in names:
            equal("dispatch_compose",name,target,name,{t:t for t in call_targets(bodies[name])})
    require(len(rows)==(51 if include_new_pair else 35),"fixed complete inheritance count")
    return rows

def derive_family(inputs):
    """Return outputs, module records, relations; all values are pure byte data."""
    require(type(inputs) is dict and set(inputs)==set(INPUTS),"exact fixed input set")
    require(all(type(raw) is bytes for raw in inputs.values()),"input bytes only")
    for path,pin in INPUTS.items():
        require(identity(inputs[path])==pin,"complete fixed input identity "+path)
    require(len(inputs)==12 and sum(map(len,inputs.values()))==557748,"complete input inventory")
    selector,provider=canonical_pair(inputs)
    shared_selector=rename_function(selector,"f2","f38",{"f3":"f39"})
    shared_provider=rename_function(provider,"f3","f39",{})
    pair=shared_selector+shared_provider
    require(len(pair)==2721 and call_targets(shared_selector)==["f39"] and
            call_targets(shared_provider)==[],"complete canonical shared pair")
    _,_,claim=functions(inputs[CLAIM_PATH])
    legacy=claim["f1"]
    outputs={};records=[];changed_total=0;appended=0
    before_legacy=0;after_legacy=0;after_legacy_calls=0
    for spec in MODULES:
        path=spec["path"];raw=inputs[path]
        preamble,order,bodies,exports=parse_module(raw)
        require(path not in outputs,"unique output module")
        if spec["append_pair"]:
            require("f38" not in bodies and "f39" not in bodies,"new private identifiers free")
            appended+=1
        else:
            require("f38" in bodies and "f39" in bodies,"existing pair complete")
            require(bodies["f38"]+bodies["f39"]==pair and raw.endswith(pair),
                    "existing canonical pair/suffix unchanged")
        for name in order:
            before_legacy+=int(legacy_match(bodies[name],name,legacy))
        changed={};change_rows=[]
        for target in spec["targets"]:
            name=target["function"];old=target["old_selector"]
            require(name in bodies and old in bodies and name not in changed,
                    "fixed selected caller/callee")
            require(legacy_match(bodies[old],old,legacy),"whole old selector matches reference")
            old_line=selected_call(bodies[name],old,target["block"])
            refs={t:("f38" if t==old else t) for t in call_targets(bodies[name])}
            new=rename_function(bodies[name],name,name,refs)
            new_line=old_line.replace(b'{"function":"'+old.encode()+b'"}',b'{"function":"f38"}')
            require(new==bodies[name].replace(old_line,new_line,1),"only exact selected target changed")
            reverse={t:(old if t=="f38" else t) for t in call_targets(new)}
            require(rename_function(new,name,name,reverse)==bodies[name],"whole caller inverse")
            require(new.splitlines()[0]==bodies[name].splitlines()[0],"typed signature/effects unchanged")
            changed[name]=new;changed_total+=1
            change_rows.append({"function":name,"block":target["block"],"old_selector":old,
                "new_selector":"f38","before":identity(bodies[name]),"after":identity(new),
                "original_call_line":old_line.decode(),"new_call_line":new_line.decode(),
                "typed_declaration":bodies[name].splitlines()[0].decode(),
                "complete_inverse_equal":True})
        candidate=preamble+b"".join(changed.get(name,bodies[name]) for name in order)
        if spec["append_pair"]:candidate+=pair
        np,no,nb,nexports=parse_module(candidate)
        require(np==preamble and nexports==exports,"complete public header unchanged")
        require(no==order+(["f38","f39"] if spec["append_pair"] else []),"complete function order")
        require(candidate.endswith(pair) and nb["f38"]+nb["f39"]==pair,"one exact canonical suffix")
        require(not {"f38","f39"}.intersection(nexports),"private helper exports")
        unchanged=[]
        for name in order:
            if name not in changed:
                require(nb[name]==bodies[name],"other complete function bytes changed")
                unchanged.append({"function":name,"identity":identity(bodies[name]),"unchanged":True})
        restored={}
        for name in order:
            if name in changed:
                old=next(t["old_selector"] for t in spec["targets"] if t["function"]==name)
                refs={t:(old if t=="f38" else t) for t in call_targets(nb[name])}
                restored[name]=rename_function(nb[name],name,name,refs)
            else:restored[name]=nb[name]
        whole_inverse=np+b"".join(restored[name] for name in order)
        require(whole_inverse==raw,"whole source inverse")
        for name in no:
            after_legacy+=int(legacy_match(nb[name],name,legacy))
            for t in call_targets(nb[name]):
                after_legacy_calls+=int(legacy_match(nb[t],t,legacy))
        require(identity(candidate)==spec["expected_output"],"independent source-scope projection identity")
        outputs[path]=candidate
        records.append({"path":path,**identity(candidate),"original":identity(raw),
            "header":preamble.decode(),"profile":"hepta.hia.program.kernel-tlb.v1",
            "exports":exports,"original_function_order":order,"new_function_order":no,
            "appended_pair":["f38","f39"] if spec["append_pair"] else [],
            "canonical_pair":identity(pair),"changed_functions":change_rows,
            "unchanged_original_functions":unchanged,"whole_inverse_input":identity(whole_inverse),
            "all_calls_resolved_locally":True,"source_only":True})
    require(len(outputs)==9 and changed_total==23 and appended==3,"nine-source change extent")
    require(before_legacy==27 and after_legacy==27 and after_legacy_calls==0,
            "legacy definitions retained and no target-module incoming legacy calls")
    require(sum(map(len,outputs.values()))==554172,"complete output source inventory")
    relations={
        "before":fixed_inheritance(inputs,outputs,False),
        "after":fixed_inheritance(inputs,outputs,True),
        "whole_source_inverse_count":9,"changed_call_target_count":23,
        "appended_private_pairs":3,"reused_private_pairs":6,
        "retained_legacy_definitions_in_nine_modules":27,
        "incoming_legacy_calls_in_nine_outputs":0,
        "canonical_selector_source":INPUTS[SELECTOR_PATH],
        "canonical_provider_source":INPUTS[PROVIDER_PATH],
        "canonical_reference_closure":INPUTS[CLAIM_PATH],
        "whole_pair":identity(pair),
        "prospective_scope_identity_matches":9,
        "existing_composer_prefixes":"Bound by exact output equality to the eight prospective full-prefix checks in the fixed source-scope packet. Existing tests/helper were not called.",
        "public_exports_unchanged":True,"all_other_original_function_bytes_unchanged":True}
    return outputs,records,relations

def run(inputs_root,output_root):
    require(sys.implementation.name=="cpython" and sys.platform=="linux","CPython/Linux")
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            not sys.flags.optimize and __debug__,"use Python -I -S -B without optimization")
    source_path=Path(__file__).resolve()
    method=read_regular(source_path)
    inputs_root=inputs_root.resolve(strict=True)
    output_root=output_root.resolve()
    require(output_root!=inputs_root and inputs_root not in output_root.parents,
            "output must be outside the fixed input tree")
    require(not output_root.exists(),"fresh output directory required")
    inputs={}
    for path,pin in INPUTS.items():
        raw=read_regular(inputs_root/path)
        require(identity(raw)==pin,"fixed input before generation "+path)
        inputs[path]=raw
    outputs,records,relations=derive_family(inputs)
    report={"schema":"heptakernel.ready-selector-next-nine-source-relations.v1",
        "status":"PURE_DATA_SOURCE_RELATIONS_PASS_RUNTIME_UNOBSERVED",
        "base_head":BASE_HEAD,"scope_ready_git_blob":SCOPE_READY,
        "current_eleven_manifest_git_blob":CURRENT_ELEVEN_MANIFEST,
        "current_test_maintenance_ready_git_blob":CURRENT_TEST_MAINTENANCE_READY,
        "method":identity(method),"copied_function_source_git_blob":COPIED_FUNCTION_SOURCE,
        "inputs":[{"path":p,**INPUTS[p]} for p in INPUTS],
        "modules":records,"relations":relations,
        "source_input_bytes":557748,"candidate_source_bytes":554172,
        "compiler_invocations":0,"old_project_method_invocations":0,
        "native_or_guest_executions":0,"runtime_qualified":False,
        "new_stack_budget_qualified":False,"old_tests_or_helper_invoked":False,
        "handoff_requires_successful_original_process_exit":True,
        "scope":"New source bytes only. Existing compiler/native/guest receipts and stack-byte bounds are not renewed."}
    output_root.mkdir(mode=0o700,parents=True,exist_ok=False)
    try:
        output_rows=[]
        for path,raw in outputs.items():
            saved=write_fresh(output_root,path,raw)
            record=next(r for r in records if r["path"]==path)
            output_rows.append({"path":path,**saved,"original":record["original"],
                "header":record["header"],"profile":record["profile"],"exports":record["exports"],
                "appended_pair":record["appended_pair"],"changed_functions":record["changed_functions"],
                "all_calls_resolved_locally":True,"source_only":True})
        report_raw=json_bytes(report)
        report_id=write_fresh(output_root,"source-relations.json",report_raw)
        manifest={"schema":"heptakernel.ready-selector-next-nine-candidate-manifest.v1",
            "status":"CANDIDATE_SOURCES_WITH_COMPLETE_STATIC_RELATIONS_NO_COMPILE_OBSERVATION",
            "base_head":BASE_HEAD,"scope_ready_git_blob":SCOPE_READY,
            "current_eleven_manifest_git_blob":CURRENT_ELEVEN_MANIFEST,
            "current_test_maintenance_ready_git_blob":CURRENT_TEST_MAINTENANCE_READY,
            "method":identity(method),"modules":output_rows,"module_count":9,
            "total_source_bytes":554172,"original_input_count":12,"original_input_bytes":557748,
            "source_relations":report_id,"changed_call_targets":23,"new_private_pairs":3,
            "reused_private_pairs":6,"compiler_invocations":0,"native_or_guest_executions":0,
            "new_stack_budget_qualified":False,
            "handoff_requires_successful_original_process_exit":True}
        manifest_raw=json_bytes(manifest)
        manifest_id=write_fresh(output_root,"candidate-manifest.json",manifest_raw)
        for path,raw in inputs.items():require(read_regular(inputs_root/path)==raw,"original input postread")
        for path,raw in outputs.items():require(read_regular(output_root/path)==raw,"candidate output postread")
        require(read_regular(output_root/"source-relations.json",4<<20)==report_raw,"relations postread")
        require(read_regular(output_root/"candidate-manifest.json",4<<20)==manifest_raw,"manifest postread")
        require(read_regular(source_path)==method,"method postread")
        result={"schema":"heptakernel.ready-selector-next-nine-generation-result.v1",
            "status":"PURE_DATA_SOURCE_GENERATION_PASS_RUNTIME_UNOBSERVED",
            "method":identity(method),"manifest":manifest_id,"source_relations":report_id,
            "input_files":12,"input_bytes":557748,"output_source_files":9,"output_source_bytes":554172,
            "whole_source_inverse_checks":9,"single_target_changes":23,
            "before_whole_function_relations":35,"after_whole_function_relations":51,
            "all_input_and_output_postreads_equal":True,"method_postread_equal":True,
            "compiler_invocations":0,"old_project_method_invocations":0,
            "native_or_guest_executions":0,"existing_helper_calls":0,
            "runtime_qualified":False,"new_stack_budget_qualified":False,
            "requires_original_successful_process_exit":True,
            "failure_marker":"generation-failure.json"}
        result_id=write_fresh(output_root,"generation-result.json",json_bytes(result))
        print(json.dumps({"status":result["status"],"manifest":manifest_id,
            "relations":report_id,"result":result_id,"modules":9,"source_bytes":554172,
            "compiler_invocations":0,"native_or_guest_executions":0},sort_keys=True))
        return result
    except BaseException as exc:
        failure={"schema":"heptakernel.ready-selector-next-nine-generation-failure.v1",
            "status":"FAILED","error_type":type(exc).__name__,"error":str(exc)[:8192],
            "compiler_invocations":0,"native_or_guest_executions":0}
        try:write_fresh(output_root,"generation-failure.json",json_bytes(failure))
        except BaseException:pass
        raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    run(args.inputs,args.output)

if __name__=="__main__":
    main()
