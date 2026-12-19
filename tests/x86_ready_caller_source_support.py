#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure source-composition assertions for the fixed ready-caller family.

No file I/O, project imports, compiler, native object or guest execution.
The returned cores are comparison data only. They omit already-verified private
helper suffixes and must never replace the full source bytes used by a build.
"""
from __future__ import annotations
import hashlib
import re

# The five parsing/mapping functions below are complete text copies from
# tools/remap_x86_ready_caller_sources.py, Git e861f3ab45aa7741b2086bdea81c63bb375c37ab.
HEADER=b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n"

def require(ok,message):
    if not ok:raise ValueError(message)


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


EXPECTED_ORDERS = {
    "idle_comp": ["f1","f0"],
    "reserved_comp": ["f2","f5","f4","f0"],
    "rollback_compose": ["f2","f3","f4","f1","f6","f7","f8","f9","f11","f13","f12","f10","f14","f0"],
    "exchange": [
        "f1",
        "f0"
    ],
    "block": [
        "f1",
        "f0"
    ],
    "idle": [
        "f1",
        "f0"
    ],
    "policy": [
        "f3",
        "f2",
        "f5",
        "f4",
        "f7",
        "f6",
        "f0"
    ],
    "reserved": [
        "f3",
        "f2",
        "f5",
        "f4",
        "f7",
        "f6",
        "f0"
    ],
    "dispatch_compose": [
        "f2",
        "f3",
        "f4",
        "f1",
        "f6",
        "f7",
        "f8",
        "f9",
        "f11",
        "f13",
        "f12",
        "f10",
        "f14",
        "f17",
        "f15",
        "f16",
        "f23",
        "f22",
        "f25",
        "f24",
        "f27",
        "f26",
        "f20",
        "f30",
        "f31",
        "f0"
    ],
    "terminal_dispatch": [
        "f2",
        "f3",
        "f4",
        "f1",
        "f6",
        "f7",
        "f8",
        "f9",
        "f11",
        "f13",
        "f12",
        "f10",
        "f14",
        "f17",
        "f15",
        "f16",
        "f23",
        "f22",
        "f25",
        "f24",
        "f27",
        "f26",
        "f20",
        "f30",
        "f31",
        "f32",
        "f33",
        "f0"
    ],
    "failstop": [
        "f2",
        "f3",
        "f4",
        "f1",
        "f6",
        "f7",
        "f8",
        "f9",
        "f11",
        "f13",
        "f12",
        "f10",
        "f14",
        "f17",
        "f15",
        "f16",
        "f23",
        "f22",
        "f25",
        "f24",
        "f27",
        "f26",
        "f20",
        "f30",
        "f31",
        "f32",
        "f33",
        "f34",
        "f0"
    ],
    "restore_select": [
        "f2",
        "f3",
        "f4",
        "f1",
        "f6",
        "f7",
        "f8",
        "f9",
        "f11",
        "f13",
        "f12",
        "f10",
        "f14",
        "f17",
        "f15",
        "f16",
        "f23",
        "f22",
        "f25",
        "f24",
        "f27",
        "f26",
        "f20",
        "f30",
        "f31",
        "f32",
        "f33",
        "f34",
        "f35",
        "f0"
    ],
    "frame_content": [
        "f2",
        "f3",
        "f4",
        "f1",
        "f6",
        "f7",
        "f8",
        "f9",
        "f11",
        "f13",
        "f12",
        "f10",
        "f14",
        "f17",
        "f15",
        "f16",
        "f23",
        "f22",
        "f25",
        "f24",
        "f27",
        "f26",
        "f20",
        "f30",
        "f31",
        "f32",
        "f33",
        "f34",
        "f35",
        "f36",
        "f0"
    ],
    "stack_bounded_dispatch": [
        "f2",
        "f3",
        "f4",
        "f1",
        "f6",
        "f7",
        "f8",
        "f9",
        "f11",
        "f13",
        "f12",
        "f10",
        "f14",
        "f17",
        "f15",
        "f16",
        "f23",
        "f22",
        "f25",
        "f24",
        "f27",
        "f26",
        "f20",
        "f30",
        "f31",
        "f32",
        "f33",
        "f37",
        "f36",
        "f0"
    ]
}

LEAVES=("exchange","block","idle")
DERIVED={"policy":2,"reserved":2,"dispatch_compose":22,
         "terminal_dispatch":22,"failstop":22,"restore_select":22,
         "frame_content":22,"stack_bounded_dispatch":22}
# Complete original f1 and canonical f2+f3, both bound to e84c5d49;
# e84's whole functions were independently checked against e200252d/e14280f0.
LEGACY_SELECTOR=(2057,"c4bacf1783f044d99bfe47a167313d2aa94c4c324bed663e5411d9005fdd5d6f")
CANONICAL_PAIR=(2718,"690340fe90a902249e44092a067ce397e51e4d4c35af274929362456c9fc432b")

def _pin(raw,expected,label):
    require((len(raw),hashlib.sha256(raw).hexdigest())==expected,label)

def _module(raw,key,pair_names):
    require(type(raw) is bytes and len(raw)<=1<<20,"source extent/type")
    preamble,order,bodies=functions(raw)
    require(preamble+b"".join(bodies[name] for name in order)==raw,
            "all source bytes must belong to the header or complete functions")
    require(order==EXPECTED_ORDERS[key]+list(pair_names),"fixed complete function order")
    wanted=["f0","f1"] if key=="exchange" else ["f0"]
    require(module_header(raw,bodies)==wanted,"public exports changed")
    require(not set(pair_names).intersection(wanted),"helper exported")
    for body in bodies.values():
        require(all(target in bodies for target in call_targets(body)),
                "full module has an unresolved call")
    suffix=b"".join(bodies[name] for name in pair_names)
    require(raw.endswith(suffix),"private pair is not the complete suffix")
    core=raw[:-len(suffix)]
    require(core==preamble+b"".join(bodies[name] for name in EXPECTED_ORDERS[key]),
            "exact core/suffix partition")
    return preamble,order,bodies,core

def _mapped_body(bodies,order,declarations,shared_calls):
    """Rename all core declarations and every call reference explicitly."""
    require(set(order)==set(declarations),"complete declaration mapping required")
    require(len(set(declarations.values()))==len(declarations),"declaration collision")
    require(not set(declarations).intersection(shared_calls),"core/shared map overlap")
    require(not set(declarations.values()).intersection(shared_calls.values()),
            "mapped core/shared identifier collision")
    names=dict(declarations)
    names.update(shared_calls)
    result=[]
    for name in order:
        calls=call_targets(bodies[name])
        require(all(target in names for target in calls),"incomplete reference mapping")
        result.append(rename_function(bodies[name],name,declarations[name],
                                      {target:names[target] for target in calls}))
    return b"".join(result)


def _plain_module(raw,order):
    """Validate a complete unpaired parent before checking inherited bodies."""
    require(type(raw) is bytes and len(raw)<=1<<20,"parent source extent/type")
    preamble,actual,bodies=functions(raw)
    require(actual==list(order),"fixed complete unpaired parent order")
    require(preamble+b"".join(bodies[name] for name in actual)==raw,
            "all parent bytes must belong to complete header/functions")
    require(module_header(raw,bodies)==["f0"],"parent public exports changed")
    require(all(target in bodies for body in bodies.values()
                for target in call_targets(body)),"unresolved parent call")
    return bodies

def _inherit(source_bodies,source_order,target_bodies,declarations,shared_calls,label):
    """Check every complete inherited function, including every renamed call."""
    require(all(name in target_bodies for name in declarations.values()),
            "inherited target declaration missing")
    expected=_mapped_body(source_bodies,source_order,declarations,shared_calls)
    actual=b"".join(target_bodies[declarations[name]] for name in source_order)
    require(actual==expected,label)

def _secondary_roles(sources,cores,parsed,shared_selector,shared_provider):
    """Validate the complete new compensation closure before omitting any pair."""
    shared_pair=shared_selector+shared_provider
    shared={"f38":"f38","f39":"f39"}
    for key in ("idle_comp","reserved_comp","rollback_compose"):
        if key not in sources:
            continue
        value=_module(sources[key],key,("f38","f39"))
        _,_,bodies,core=value
        require(bodies["f38"]+bodies["f39"]==shared_pair,
                "secondary whole shared pair mismatch")
        require(call_targets(bodies["f38"])==["f39"] and
                call_targets(bodies["f39"])==[],"secondary helper closure")
        parsed[key]=value
        cores[key]=core

    if "idle_comp" in parsed:
        bodies=parsed["idle_comp"][2]
        _pin(bodies["f1"],LEGACY_SELECTOR,"idle compensation legacy selector changed")
        require(call_targets(bodies["f0"])==["f38"],
                "idle compensation must call shared selector once")

    if "reserved_comp" in parsed:
        require("idle_comp" in parsed and "compensation" in sources,
                "complete reserved-compensation parents required")
        bodies=parsed["reserved_comp"][2]
        ordinary=_plain_module(sources["compensation"],("f0",))
        _inherit(ordinary,("f0",),bodies,{"f0":"f2"},{},
                 "entire ready-compensation inherited function mismatch")
        _inherit(parsed["idle_comp"][2],EXPECTED_ORDERS["idle_comp"],bodies,
                 {"f0":"f4","f1":"f5"},shared,
                 "entire idle-to-reserved compensation inheritance mismatch")
        require(call_targets(bodies["f0"])==["f38","f2","f4"],
                "reserved compensation selector/compensation call sequence")

    if "rollback_compose" in parsed:
        require("reserved_comp" in parsed and "guarded_reverse" in sources,
                "complete rollback parents required")
        bodies=parsed["rollback_compose"][2]
        reverse_order=("f2","f3","f4","f1","f6","f7","f8","f0")
        reverse=_plain_module(sources["guarded_reverse"],reverse_order)
        reverse_names={name:("f9" if name=="f0" else name) for name in reverse_order}
        _inherit(reverse,reverse_order,bodies,reverse_names,{},
                 "entire guarded-reverse to rollback inheritance mismatch")
        _inherit(parsed["reserved_comp"][2],EXPECTED_ORDERS["reserved_comp"],bodies,
                 {"f0":"f10","f2":"f11","f4":"f12","f5":"f13"},shared,
                 "entire reserved-to-rollback compensation inheritance mismatch")

    deep=[key for key,start in DERIVED.items() if start==22 and key in parsed]
    if deep:
        require("rollback_compose" in parsed and "dispatch_compose" in parsed,
                "complete downstream rollback/dispatch parents required")
        rollback=parsed["rollback_compose"][2]
        order=EXPECTED_ORDERS["rollback_compose"]
        names={name:("f17" if name=="f0" else name) for name in order}
        prototype=parsed["dispatch_compose"][2]["f31"]
        require(call_targets(prototype)==["f38"],
                "dispatch selection check must call shared selector once")
        for key in deep:
            bodies=parsed[key][2]
            _inherit(rollback,order,bodies,names,shared,
                     "entire rollback-to-downstream function inheritance mismatch")
            require(bodies["f31"]==prototype,
                    "entire downstream selection-check prototype mismatch")

def ready_composition(sources):
    """Return (comparison_cores, policy_prefix, reserved_plus20_body).

    The caller's source dictionary and every full module remain unchanged.
    All available paired modules are checked before any suffix is omitted.
    A missing reserved module yields None for the unused third result.
    """
    require(type(sources) is dict and len(sources)<=64,"source map type/count")
    require(all(type(k) is str and type(v) is bytes for k,v in sources.items()),
            "source map entries")
    require(sum(map(len,sources.values()))<=4<<20,"source map extent")
    require(all(key in sources for key in (*LEAVES,"policy")),"missing base/policy")
    original_items=tuple(sources.items())
    cores=dict(sources)
    parsed={}
    for key in LEAVES:
        value=_module(sources[key],key,("f2","f3"))
        _,_,bodies,core=value
        _pin(bodies["f1"],LEGACY_SELECTOR,"legacy selector changed")
        _pin(bodies["f2"]+bodies["f3"],CANONICAL_PAIR,"canonical pair changed")
        require(call_targets(bodies["f0"])==["f2"],"leaf must call new selector once")
        require(call_targets(bodies["f1"])==[] and
                call_targets(bodies["f2"])==["f3"] and call_targets(bodies["f3"])==[],
                "leaf helper closure")
        parsed[key]=value
        cores[key]=core

    selector=parsed["exchange"][2]["f2"]
    provider=parsed["exchange"][2]["f3"]
    shared_selector=rename_function(selector,"f2","f38",{"f3":"f39"})
    shared_provider=rename_function(provider,"f3","f39",{})
    shared_pair=shared_selector+shared_provider
    for key,start in DERIVED.items():
        if key not in sources:
            continue
        value=_module(sources[key],key,("f38","f39"))
        _,_,bodies,core=value
        require(bodies["f38"]+bodies["f39"]==shared_pair,"whole shared pair mismatch")
        require(call_targets(bodies["f38"])==["f39"] and
                call_targets(bodies["f39"])==[],"derived helper closure")
        for number,leaf in enumerate(LEAVES):
            target="f"+str(start+2*number)
            old_selector="f"+str(start+2*number+1)
            leaf_bodies=parsed[leaf][2]
            require(bodies[target]==rename_function(leaf_bodies["f0"],"f0",target,
                                                    {"f2":"f38"}),
                    "entire inherited leaf entry mismatch")
            require(bodies[old_selector]==rename_function(leaf_bodies["f1"],"f1",
                                                          old_selector,{}),
                    "entire inherited legacy selector mismatch")
        parsed[key]=value
        cores[key]=core

    _secondary_roles(sources,cores,parsed,shared_selector,shared_provider)

    composed=HEADER+b"exports(f0)\n"
    for number,leaf in enumerate(LEAVES):
        bodies=parsed[leaf][2]
        declarations={"f0":"f"+str(2+2*number),"f1":"f"+str(3+2*number)}
        composed+=_mapped_body(bodies,EXPECTED_ORDERS[leaf],declarations,
                               {"f2":"f38","f3":"f39"})
    require(cores["policy"].startswith(composed) and
            cores["policy"][len(composed):].startswith(b"fn f0("),
            "complete policy inherited prefix")

    reserved_body=None
    if "reserved" in parsed:
        _,_,bodies,core=parsed["reserved"]
        require(core.startswith(composed) and core[len(composed):].startswith(b"fn f0("),
                "complete reserved inherited prefix")
        order=EXPECTED_ORDERS["reserved"]
        declarations={name:"f"+str(int(name[1:])+20) for name in order}
        reserved_body=_mapped_body(bodies,order,declarations,
                                   {"f38":"f38","f39":"f39"})
        if "dispatch_compose" in parsed:
            target_bodies=parsed["dispatch_compose"][2]
            for name in order:
                calls=call_targets(bodies[name])
                refs={target:(target if target in ("f38","f39") else
                              declarations[target]) for target in calls}
                mapped=rename_function(bodies[name],name,declarations[name],refs)
                require(target_bodies[declarations[name]]==mapped,
                        "entire reserved +20 function relation")
            require(target_bodies["f38"]==shared_selector and
                    target_bodies["f39"]==shared_provider,
                    "shared private pair must keep its identity under +20")

    require(tuple(sources.items())==original_items,"source map changed")
    return cores,composed,reserved_body

