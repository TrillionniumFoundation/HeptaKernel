#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Give the frozen owner-current-frame HIA function-wide unique SSA names.

Only SSA identifiers change. Opcodes, types, constants, call targets, effects,
block labels/edges, exports, function order and all other source bytes remain.
The frozen source is never overwritten. This is compiler input normalization,
not a compiler qualification change or native-execution claim.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/x86_native_owner_current_frame_v1.hepta"
SOURCE_SHA256="433fe50556c39b5b3b9dccf4d58f77ec9eb6a3a595455f4d047d635eaec9515b"
SOURCE_BYTES=95522
SCHEMA="heptakernel.owner-current-frame-ssa-normalization.v1"
IDENT=r"[A-Za-z_][A-Za-z_0-9]*"
PARAM=re.compile(r"("+IDENT+r"):(u64|u32|bool)")
FUNCTION=re.compile(r"fn (f[0-9]+)\(([^)]*)\)( -> \(u64\) effects\([^)]*\) entry\(("+IDENT+r")\)\n)")
BLOCK=re.compile(r"block ("+IDENT+r")\(([^)]*)\)\n")
INSTRUCTION=re.compile(r"  (?:("+IDENT+r"):(u64|u32|bool)|(_)) = ([A-Za-z0-9_.]+)\(([^)]*)\)( [^\n]+)?\n")
RETURN=re.compile(r"  ret\(("+IDENT+r")\)\n")
JUMP=re.compile(r"  jump ("+IDENT+r")\(([^)]*)\)\n")
BRANCH=re.compile(r"  branch ("+IDENT+r") ("+IDENT+r")\(([^)]*)\) ("+IDENT+r")\(([^)]*)\)\n")


def require(value,message):
    if not value: raise ValueError(message)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve()
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def parameters(raw):
    result=[]
    for item in raw.split(",") if raw else []:
        m=PARAM.fullmatch(item)
        require(m is not None,"Unsupported parameter grammar")
        result.append(tuple(m.groups()))
    require(len({name for name,_ in result})==len(result),"Duplicate block parameter")
    return result


def arguments(raw):
    result=raw.split(",") if raw else []
    require(all(re.fullmatch(IDENT,name) for name in result),"Unsupported argument grammar")
    return result


def parse(source):
    lines=source.splitlines(keepends=True)
    require(len(lines)>2 and lines[0]=="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n",
            "Unsupported program header")
    m=re.fullmatch(r"exports\((f[0-9]+(?:,f[0-9]+)*)\)\n",lines[1])
    require(m is not None,"Unsupported exports")
    exports=m[1].split(",")
    require(len(exports)==len(set(exports)),"Duplicate export")
    functions=[]
    at=2
    trailing=""
    while at<len(lines):
        leading=""
        while at<len(lines) and not lines[at].strip():
            leading+=lines[at]
            at+=1
        if at==len(lines):
            trailing=leading
            break
        m=FUNCTION.fullmatch(lines[at])
        require(m is not None,"Unsupported function header at line "+str(at+1))
        f=dict(name=m[1],parameters=parameters(m[2]),suffix=m[3],entry=m[4],blocks=[],leading=leading)
        at+=1
        while at<len(lines) and lines[at]!="end\n":
            m=BLOCK.fullmatch(lines[at])
            require(m is not None,"Unsupported block header at line "+str(at+1))
            block=dict(name=m[1],parameters=parameters(m[2]),instructions=[])
            at+=1
            leading=""
            while at<len(lines):
                line=lines[at]
                if not line.strip():
                    leading+=line
                    at+=1
                    continue
                m=INSTRUCTION.fullmatch(line)
                if m:
                    block["instructions"].append(dict(name=m[1] or "_",type=m[2],
                        op=m[4],args=arguments(m[5]),attributes=m[6] or "",leading=leading))
                    leading=""
                    at+=1
                    continue
                if (m:=RETURN.fullmatch(line)):
                    block["term"]=dict(kind="ret",args=[m[1]])
                elif (m:=JUMP.fullmatch(line)):
                    block["term"]=dict(kind="jump",edges=[(m[1],arguments(m[2]))])
                elif (m:=BRANCH.fullmatch(line)):
                    block["term"]=dict(kind="branch",condition=m[1],
                        edges=[(m[2],arguments(m[3])),(m[4],arguments(m[5]))])
                else:
                    raise ValueError("Unsupported terminator at line "+str(at+1))
                block["term"]["leading"]=leading
                at+=1
                break
            require("term" in block,"Missing terminator")
            f["blocks"].append(block)
        require(at<len(lines) and lines[at]=="end\n","Missing function end")
        at+=1
        functions.append(f)
    names={f["name"] for f in functions}
    require(len(names)==len(functions) and set(exports)<=names,"Function/export universe differs")
    return dict(header="".join(lines[:2]),exports=exports,functions=functions,trailing=trailing)


def semantics(program):
    """Independent name-free def-use representation, with typed CFG edges."""
    all_functions={f["name"]:f for f in program["functions"]}
    result=[]
    for f in program["functions"]:
        blocks={b["name"]:b for b in f["blocks"]}
        require(len(blocks)==len(f["blocks"]) and f["entry"] in blocks,"Block/entry universe differs")
        require(blocks[f["entry"]]["parameters"]==f["parameters"],"Signature and entry differ")
        rows=[]
        for b in f["blocks"]:
            env={}
            def define(name,typ):
                require(name not in env,"Duplicate SSA definition inside block")
                env[name]=(len(env),typ)
            def use(name):
                require(name in env,"Use outside current block or before definition: "+name)
                return env[name]
            for name,typ in b["parameters"]: define(name,typ)
            instructions=[]
            for ins in b["instructions"]:
                inputs=[use(name) for name in ins["args"]]
                if ins["op"]=="call":
                    attr=json.loads(ins["attributes"].strip())
                    target=all_functions[attr["function"]]
                    require([t for _,t in inputs]==[t for _,t in target["parameters"]],"Call signature differs")
                instructions.append([ins["type"],ins["op"],inputs,ins["attributes"]])
                if ins["name"]!="_": define(ins["name"],ins["type"])
            term=b["term"]
            if term["kind"]=="ret":
                value=use(term["args"][0])
                require(value[1]=="u64","Return type differs")
                ending=["ret",value]
            else:
                edges=[]
                for label,args in term["edges"]:
                    require(label in blocks,"Missing edge target")
                    values=[use(arg) for arg in args]
                    require([t for _,t in values]==[t for _,t in blocks[label]["parameters"]],
                            "CFG argument type/arity differs")
                    edges.append([label,values])
                if term["kind"]=="branch":
                    condition=use(term["condition"])
                    require(condition[1]=="bool","Condition type differs")
                    ending=["branch",condition,edges]
                else: ending=["jump",edges]
            rows.append([b["name"],[t for _,t in b["parameters"]],instructions,ending])
        result.append([f["name"],[t for _,t in f["parameters"]],f["suffix"],rows])
    return [program["header"],result]


def render(program, restore=None):
    output=[program["header"]]
    mappings={}
    for f in program["functions"]:
        serial=0
        body=[]
        block_maps={}
        mappings[f["name"]]={}
        for b in f["blocks"]:
            env={}
            rows=[]
            expected=restore[f["name"]][b["name"]] if restore is not None else None
            def define(name,typ,kind):
                nonlocal serial
                if expected is None:
                    target="v"+str(serial)
                    row=dict(original=name,normalized=target,type=typ,kind=kind)
                else:
                    require(len(rows)<len(expected),"Inverse mapping is incomplete")
                    row=expected[len(rows)]
                    require((row["normalized"],row["type"],row["kind"])==(name,typ,kind),
                            "Inverse declaration mapping differs")
                    target=row["original"]
                require(name not in env,"Repeated definition during render")
                env[name]=target
                rows.append(row)
                serial+=1
                return target
            def use(name):
                require(name in env,"Undefined render operand")
                return env[name]
            params=[(define(name,typ,"parameter"),typ) for name,typ in b["parameters"]]
            block_maps[b["name"]]=dict(env)
            body.append("block "+b["name"]+"("+",".join(n+":"+t for n,t in params)+")\n")
            for ins in b["instructions"]:
                args=[use(name) for name in ins["args"]]
                lhs=("_" if ins["name"]=="_" else
                     define(ins["name"],ins["type"],"instruction")+":"+ins["type"])
                body.append(ins["leading"]+"  "+lhs+" = "+ins["op"]+"("+",".join(args)+")"+ins["attributes"]+"\n")
            term=b["term"]
            body.append(term["leading"])
            if term["kind"]=="ret":
                body.append("  ret("+use(term["args"][0])+")\n")
            else:
                edges=[label+"("+",".join(use(a) for a in args)+")" for label,args in term["edges"]]
                if term["kind"]=="branch":
                    body.append("  branch "+use(term["condition"])+" "+" ".join(edges)+"\n")
                else: body.append("  jump "+edges[0]+"\n")
            if expected is not None: require(len(rows)==len(expected),"Extra inverse mapping entries")
            mappings[f["name"]][b["name"]]=rows
        entry=block_maps[f["entry"]]
        params=",".join(entry[name]+":"+typ for name,typ in f["parameters"])
        output.append(f["leading"]+"fn "+f["name"]+"("+params+")"+f["suffix"])
        output.extend(body)
        output.append("end\n")
    output.append(program["trailing"])
    return "".join(output),mappings


def normalize(source):
    original=parse(source)
    before=semantics(original)
    normalized,mapping=render(original)
    after=parse(normalized)
    require(semantics(after)==before,"Normalization changed typed def-use, opcodes or CFG")
    inverse,_=render(after,restore=mapping)
    require(inverse==source,"Normalization inverse did not restore exact original source")
    repeated={}
    definitions=0
    for name,blocks in mapping.items():
        rows=[row for records in blocks.values() for row in records]
        counts=Counter(row["original"] for row in rows)
        repeated[name]={n:c for n,c in sorted(counts.items()) if c>1}
        unique=[row["normalized"] for row in rows]
        require(len(unique)==len(set(unique)),"Normalized function still repeats SSA names")
        definitions+=len(rows)
    require(render(after)[0]==normalized,"Normalization is not idempotent")
    proof=dict(schema=SCHEMA,original_bytes=len(source.encode()),original_sha256=sha(source.encode()),
        normalized_bytes=len(normalized.encode()),normalized_sha256=sha(normalized.encode()),
        functions=len(original["functions"]),exports=original["exports"],
        block_count=sum(len(f["blocks"]) for f in original["functions"]),
        ssa_definitions=definitions,function_global_original_duplicates=repeated,
        declaration_mapping=mapping,typed_def_use_and_cfg_identical=True,
        opcodes_types_literals_effects_labels_call_targets_exports_and_order_unchanged=True,
        exact_original_inverse=True,idempotent=True,function_global_ssa_unique=True,
        native_compiler_executions=0,native_target_executions=0,guest_executions=0,
        frozen_source_edited=False)
    return normalized,proof


def verify(original, normalized, proof):
    actual,expected=normalize(original)
    require(actual==normalized and expected==proof,"Saved normalization or mapping changed")
    return proof


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source",type=Path,default=SOURCE)
    ap.add_argument("--output",type=Path,required=True)
    args=ap.parse_args(argv)
    original=args.source.read_bytes()
    require(len(original)==SOURCE_BYTES and sha(original)==SOURCE_SHA256,
            "Expected the unchanged frozen owner-current-frame source")
    normalized,proof=normalize(original.decode("ascii"))
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    (output/"original.hepta").write_bytes(original)
    (output/"normalized.hepta").write_text(normalized)
    (output/"normalization.json").write_text(json.dumps(proof,indent=2,sort_keys=True)+"\n")
    require(args.source.read_bytes()==original,"Frozen source changed")
    verify((output/"original.hepta").read_text(),(output/"normalized.hepta").read_text(),
           json.loads((output/"normalization.json").read_bytes()))
    result=dict(schema=SCHEMA,status="NORMALIZED",source=identity(args.source),
        normalized=identity(output/"normalized.hepta"),proof=identity(output/"normalization.json"),
        normalizer=identity(Path(__file__)),functions=proof["functions"],
        exports=proof["exports"],ssa_definitions=proof["ssa_definitions"],
        functions_with_original_duplicate_names=sum(bool(v) for v in proof["function_global_original_duplicates"].values()),
        source_only=True,compiler_qualification_changed=False,
        native_compiler_executions=0,native_target_executions=0,guest_executions=0)
    (output/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    main()
