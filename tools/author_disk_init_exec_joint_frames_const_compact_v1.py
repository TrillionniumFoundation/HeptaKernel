#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Remove only dominated duplicate scalar constants from the frozen joint owner.

This is a separately named source provider. No original file, compiler, native
gate, ownership transition, buffer operation, or stack policy is changed.
The independent checker reconstructs every deleted definition and rewritten
operand and compares complete typed, literal-expanded instruction streams.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Joint-owner constant compaction requires assertions")
ROOT = Path(__file__).resolve().parents[1]
PARENT = ROOT / "src/disk_init_exec_joint_frames_v1.hepta"
PARENT_SHA = "eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5"
SOURCE = ROOT / "src/disk_init_exec_joint_frames_const_compact_v1.hepta"
ABI = ROOT / "compatibility/disk-init-exec-joint-frames-const-compact-v1-abi.json"
IDENT = r"[A-Za-z_][A-Za-z_0-9]*"
OP = re.compile(r"^(  )((?:"+IDENT+r"):(?:"+IDENT+r")|_) = ("+IDENT+r"(?:\."+IDENT+r")*)\(([^()]*)\)(.*)$")
CONST = re.compile(r"^  ("+IDENT+r"):("+IDENT+r") = const\(\) (\{.*\})$")
BLOCK = re.compile(r"^block ("+IDENT+r")\(([^()]*)\)$")
FN = re.compile(r"^fn ("+IDENT+r")\(([^()]*)\) -> \(([^()]*)\) effects\(([^()]*)\) entry\(("
                +IDENT+r")\)$")
BRANCH = re.compile(r"^  branch ("+IDENT+r") ("+IDENT+r")\(([^()]*)\) ("+IDENT+r")\(([^()]*)\)$")
JUMP = re.compile(r"^  jump ("+IDENT+r")\(([^()]*)\)$")
RET = re.compile(r"^  ret\(([^()]*)\)$")
SCALARS = {"u8":8,"u16":16,"u32":32,"u64":64,"usize":64,"bool":1}


def require(test, message):
    if not test:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()


def lines_of(raw):
    require(type(raw) is bytes and raw.endswith(b"\n") and b"\r" not in raw,
            "complete canonical source bytes")
    return raw.decode("ascii").splitlines()


def parameters(raw):
    out=[]
    for value in raw.split(",") if raw else []:
        require(re.fullmatch(IDENT+":"+IDENT,value) is not None,"typed parameter")
        out.append(tuple(value.split(":")))
    require(len({name for name,_ in out}) == len(out),"distinct parameters")
    return out


def literal(line):
    match=CONST.fullmatch(line)
    require(match is not None,"complete scalar const")
    name,kind,attrs=match.groups()
    require(kind in SCALARS,"only scalar constants can be compacted")
    value=json.loads(attrs)
    require(type(value) is dict and set(value)=={"value"},"exact constant attributes")
    item=value["value"]
    require((kind=="bool" and type(item) is bool) or
            (kind!="bool" and type(item) is int and 0<=item<(1<<SCALARS[kind])),
            "typed in-range constant literal")
    return name,kind,item


def context_table(raw):
    table={};function=None;block=None
    for index,line in enumerate(lines_of(raw),1):
        match=FN.fullmatch(line)
        if match:
            require(function is None,"no nested function")
            function=match[1];block=None
        match=BLOCK.fullmatch(line)
        if match:
            require(function is not None,"block belongs to function")
            block=match[1]
        table[index]=(function,block)
        if line=="end":
            require(function is not None and block is not None,"complete function")
            function=None;block=None
    require(function is None,"closed source")
    return table


def rewrite_operands(line, aliases):
    """Rewrite only operand positions; never attributes, labels or definitions."""
    def args(raw):
        values=raw.split(",") if raw else []
        require(all(re.fullmatch(IDENT,x) for x in values),"identifier operands")
        return ",".join(aliases.get(x,x) for x in values)
    match=OP.fullmatch(line)
    if match:
        return match[1]+match[2]+" = "+match[3]+"("+args(match[4])+")"+match[5]
    match=BRANCH.fullmatch(line)
    if match:
        return ("  branch "+aliases.get(match[1],match[1])+" "+match[2]+"("+args(match[3])+") "
                +match[4]+"("+args(match[5])+")")
    match=JUMP.fullmatch(line)
    if match:
        return "  jump "+match[1]+"("+args(match[2])+")"
    match=RET.fullmatch(line)
    if match:
        return "  ret("+args(match[1])+")"
    require(not line.startswith("  "),"unknown instruction or terminator")
    return line


def transform(raw):
    contexts=context_table(raw)
    retained={};aliases={};result=[];substitutions=[];rewrites=[]
    for index,line in enumerate(lines_of(raw),1):
        if FN.fullmatch(line) or BLOCK.fullmatch(line) or line=="end":
            retained={};aliases={}
        match=CONST.fullmatch(line)
        if match:
            name,kind,value=literal(line)
            key=(kind,json.dumps(value,separators=(",",":"),allow_nan=False))
            if key in retained:
                kept,kept_line=retained[key]
                aliases[name]=kept
                function,block=contexts[index]
                substitutions.append(dict(function=function,block=block,removed=name,retained=kept,
                    type=kind,value=value,removed_line=index,retained_line=kept_line,
                    removed_statement=line))
                continue
            retained[key]=(name,index)
        changed=rewrite_operands(line,aliases)
        if changed!=line:
            rewrites.append(dict(line=index,before=line,after=changed))
        result.append(changed)
    candidate=("\n".join(result)+"\n").encode("ascii")
    ledger=dict(substitutions=substitutions,rewritten_lines=rewrites)
    return candidate,ledger


def expanded_stream(raw):
    """Independent typed parser: no producer aliases, rewrite code or ledger."""
    stream=[];env={};defined=set();function=None;block=None;counts=Counter()
    for line in lines_of(raw):
        match=FN.fullmatch(line)
        if match:
            require(function is None,"nested function")
            function=match[1];defined=set();env={};block=None
            parameters(match[2])
            stream.append(["function",line]);counts["functions"]+=1
            continue
        match=BLOCK.fullmatch(line)
        if match:
            require(function is not None,"orphan block")
            block=match[1];env={}
            for name,kind in parameters(match[2]):
                require(name not in defined,"duplicate SSA definition")
                defined.add(name);env[name]=["ssa",name,kind]
            stream.append(["block",line]);counts["blocks"]+=1
            continue
        if line=="end":
            require(function is not None and block is not None,"incomplete function")
            stream.append(["end"]);function=None;block=None;env={};continue
        if function is None:
            require(line.startswith(("hia-asm.v1 ","exports(","import ")),"unknown declaration")
            stream.append(["declaration",line]);continue
        require(block is not None,"instruction outside block")
        def value(name):
            require(name in env,("undefined or nonlocal SSA operand",function,block,name))
            return env[name]
        match=OP.fullmatch(line)
        if match:
            target,operation,argtext,attributes=match[2],match[3],match[4],match[5]
            args=[value(name) for name in argtext.split(",")] if argtext else []
            output=None
            if target!="_":
                name,kind=target.split(":")
                require(name not in defined,"duplicate SSA definition")
                defined.add(name);output=[name,kind]
            if operation=="const":
                require(output is not None and not args,"scalar const shape")
                n,k,v=literal(line)
                require([n,k]==output,"literal definition binding")
                env[n]=["literal",k,v];counts["constant_definitions"]+=1
            else:
                require(not attributes or (attributes.startswith(" ") and
                    type(json.loads(attributes[1:])) is dict),"complete instruction attributes")
                stream.append(["operation",output,operation,args,attributes])
                counts["nonconstant_operations"]+=1
                if output:
                    env[output[0]]=["ssa",*output]
            continue
        match=BRANCH.fullmatch(line)
        if match:
            cond=value(match[1])
            stream.append(["branch",cond,match[2],
                [value(x) for x in match[3].split(",")] if match[3] else [],
                match[4],[value(x) for x in match[5].split(",")] if match[5] else []])
            counts["branches"]+=1;continue
        match=JUMP.fullmatch(line)
        if match:
            stream.append(["jump",match[1],[value(x) for x in match[2].split(",")] if match[2] else []])
            counts["jumps"]+=1;continue
        match=RET.fullmatch(line)
        if match:
            stream.append(["return",[value(x) for x in match[1].split(",")] if match[1] else []])
            counts["returns"]+=1;continue
        raise AssertionError(("unrecognized complete source line",line))
    require(function is None,"complete closed source")
    return stream,dict(counts)


def verify_transform(original,candidate,ledger):
    """Check exact dominance/typed substitutions and full semantic stream."""
    require(type(ledger) is dict and set(ledger)=={"substitutions","rewritten_lines"},
            "complete transform ledger fields")
    old=lines_of(original);contexts=context_table(original)
    removed={};by_context={};seen_names=set()
    for row in ledger["substitutions"]:
        require(type(row) is dict and set(row)=={
            "function","block","removed","retained","type","value","removed_line",
            "retained_line","removed_statement"},"complete substitution record")
        at,previous=row["removed_line"],row["retained_line"]
        require(type(at) is int and type(previous) is int and 1<=previous<at<=len(old),
                "retained definition strictly dominates same-block deletion")
        require(at not in removed,"one record per removed definition")
        require(contexts[at]==contexts[previous]==(row["function"],row["block"]) and
                row["function"] is not None and row["block"] is not None,"same function and block")
        actual=literal(old[at-1]);prior=literal(old[previous-1])
        require(actual[:2]==(row["removed"],row["type"]) and
                prior[:2]==(row["retained"],row["type"]),"same scalar type and exact SSA names")
        require(encoded(actual[2])==encoded(prior[2])==encoded(row["value"]),
                "same exact typed literal including bool/integer distinction")
        require(row["removed_statement"]==old[at-1],"complete deleted statement")
        key=(row["function"],row["removed"])
        require(key not in seen_names,"unique removed SSA")
        seen_names.add(key)
        removed[at]=row
        by_context.setdefault(contexts[at],{})[row["removed"]]=row["retained"]
    require(all(row["retained_line"] not in removed for row in removed.values()),
            "all replacement definitions actually retained")
    rewrites={}
    for row in ledger["rewritten_lines"]:
        require(type(row) is dict and set(row)=={"line","before","after"},"rewrite receipt fields")
        at=row["line"]
        require(type(at) is int and 1<=at<=len(old) and at not in rewrites and at not in removed,
                "one ordered original instruction per rewrite")
        require(old[at-1]==row["before"] and row["before"]!=row["after"],"original rewrite bytes")
        rewrites[at]=row["after"]
    reconstructed=[]
    for at,line in enumerate(old,1):
        if at in removed:
            continue
        applicable={row["removed"]:row["retained"] for row in removed.values()
                    if contexts[at]==(row["function"],row["block"]) and row["removed_line"]<at}
        expected=rewrite_operands(line,applicable)
        require(rewrites.get(at,line)==expected,"only recorded dominated operand substitutions")
        reconstructed.append(rewrites.get(at,line))
    require(candidate==("\n".join(reconstructed)+"\n").encode("ascii"),
            "complete candidate reconstructs from exact original lines and ledger")
    old_stream,old_counts=expanded_stream(original)
    new_stream,new_counts=expanded_stream(candidate)
    require(encoded(old_stream)==encoded(new_stream),
            "complete typed literal-expanded nonconstant instruction/CFG/loan/ABI stream")
    require(old_counts["constant_definitions"]-new_counts["constant_definitions"]==len(removed),
            "exact removed constant count")
    require({k:v for k,v in old_counts.items() if k!="constant_definitions"}==
            {k:v for k,v in new_counts.items() if k!="constant_definitions"},
            "every nonconstant operation and control-flow count unchanged")
    return dict(original_counts=old_counts,compact_counts=new_counts,
        removed_constants=len(removed),rewritten_lines=len(rewrites),
        per_function=dict(sorted(Counter(row["function"] for row in removed.values()).items())),
        complete_expanded_stream_sha256=sha(encoded(old_stream)),
        strict_same_block_dominance=True,exact_scalar_types_and_literals=True,
        complete_nonconstant_order_unchanged=True,complete_cfg_loan_and_abi_unchanged=True)


def generate():
    original=PARENT.read_bytes()
    require(sha(original)==PARENT_SHA,"complete frozen joint owner source")
    candidate,ledger=transform(original)
    proof=verify_transform(original,candidate,ledger)
    require(proof["original_counts"]["functions"]==20 and proof["removed_constants"]==141,
            "exact frozen-owner transform inventory")
    return candidate,dict(ledger=ledger,proof=proof)


def contract(raw,certificate):
    return dict(schema="heptakernel.disk-init-exec-joint-frames-const-compact-abi.v1",
        source=SOURCE.relative_to(ROOT).as_posix(),source_bytes=len(raw),source_sha256=sha(raw),
        profile="hepta.hia.program.disjoint.v1",
        parent=dict(path=PARENT.relative_to(ROOT).as_posix(),bytes=len(PARENT.read_bytes()),
                    sha256=PARENT_SHA),
        transformation="Only same-block, same-type, identical scalar const definitions are removed.",
        exports=["native_disk_init_exec_joint_reserve_v1","native_disk_init_exec_joint_abort_v1",
                 "native_disk_init_exec_joint_handoff_v1"],
        import_provider="native_disk_init_pmm_pages",
        certificate=certificate,source_semantics_preserved=True,
        new_ownership_or_rollback_semantics=False,
        compiler_or_stack_policy_changed=False,original_source_modified=False,
        native_subject_executions=0,guest_executions=0,hardware_qualification=False,
        full_linux_acceptance="HOLD")


def source_binding():
    raw,certificate=generate()
    require(SOURCE.read_bytes()==raw,"complete compact owner source")
    expected=encoded(contract(raw,certificate))
    require(ABI.read_bytes()==expected,"complete compact owner substitution certificate")
    return dict(source=SOURCE.relative_to(ROOT).as_posix(),bytes=len(raw),sha256=sha(raw),
        parent=PARENT.relative_to(ROOT).as_posix(),parent_sha256=PARENT_SHA,
        certificate=ABI.relative_to(ROOT).as_posix(),certificate_sha256=sha(expected),
        removed_constants=certificate["proof"]["removed_constants"],
        complete_expanded_stream_sha256=certificate["proof"]["complete_expanded_stream_sha256"])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    raw,certificate=generate()
    if args.check:
        binding=source_binding()
    else:
        require(not SOURCE.exists() and not ABI.exists(),"new provider targets must be absent")
        SOURCE.write_bytes(raw);ABI.write_bytes(encoded(contract(raw,certificate)))
        binding=source_binding()
    print(json.dumps(dict(status="SOURCE_EQUIVALENCE_CHECKED",binding=binding,
        hia_compiler_invocations=0,native_subject_executions=0,guest_executions=0),sort_keys=True))


if __name__=="__main__":
    main()
