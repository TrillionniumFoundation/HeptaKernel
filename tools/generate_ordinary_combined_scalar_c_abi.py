#!/usr/bin/env python3
"""Exact scalar-only ordinary cross-DSO declaration and corpus dispatch."""
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-ordinary-combined-scalar-c-abi-v1-lock.json"
PACK=ROOT/"compatibility/native-linux-ordinary-scalar-pack-v5-lock.json"
T={"u8":"uint8_t","u32":"uint32_t","u64":"uint64_t","i32":"int32_t","i64":"int64_t","bool":"bool"}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def catalog(path):
    l=json.loads(LOCK.read_bytes());b=path.read_bytes();d=l["math_catalog"];assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"]
    assert ident(PACK.read_bytes())==l["ordinary_pack_lock"]
    return json.loads(b)
def combined(path):
    d=catalog(path);scalar={}
    for n,x in d["exports"].items():
        if x["effects"] not in ([],["trap"]) or any(t not in T for t in x["hia_arguments"]+[x["hia_result"]]):continue
        args=x["hia_arguments"];result=x["hia_result"]
        declaration=f"{T[result]} {n}("+", ".join(f"{T[t]} arg{i}" for i,t in enumerate(args))+");"
        assert declaration==x["c_declaration"];scalar[n]=dict(params=args,result=result,effects=8 if x["effects"] else 0)
    l=json.loads(LOCK.read_bytes());assert len(scalar)==199 and sorted(set(d["exports"])-set(scalar))==l["excluded_buffer_exports"]
    old={}
    for module in json.loads(PACK.read_bytes())["objects"]:
        for n,x in module["exports"].items():
            assert n not in old and all(t in T for t in x["params"]+[x["result"]]);old[n]=x
    assert len(old)==124
    common=set(old)&set(scalar);assert len(common)==33 and all(old[n]==scalar[n] for n in common)
    union={**old,**scalar};assert len(union)==290
    return sorted(union.items()),old,scalar
def header(path):
    names,_,_=combined(path);sha=hashlib.sha256(LOCK.read_bytes()).hexdigest()
    lines=["/* SPDX-License-Identifier: GPL-2.0-only */","/* Scalar-only ordinary #434/#442 external pair; 22 buffer entries excluded. */",f"/* lock SHA-256: {sha} */","#ifndef HEPTAKERNEL_ORDINARY_COMBINED_SCALAR_V1_H","#define HEPTAKERNEL_ORDINARY_COMBINED_SCALAR_V1_H","#include <stdint.h>","#include <stdbool.h>","#ifdef __cplusplus",'extern "C" {',"#endif"]
    for n,v in names:lines.append(f"{T[v['result']]} {n}("+", ".join(f"{T[t]} a{i}" for i,t in enumerate(v["params"]))+");")
    lines+=["#ifdef __cplusplus","}","#endif","#endif",""]
    return "\n".join(lines).encode()
def dispatch(path):
    names,_,_=combined(path);args="abcdef"
    def cv(t,a):return f"signed64({a})" if t=="i64" else f"signed32({a})" if t=="i32" else f"({T[t]}){a}"
    lines=[]
    for i,(n,v) in enumerate(names):
        a=", ".join(cv(t,x) for t,x in zip(v["params"],args))
        lines.append(f"case {i}: assert(arity=={len(v['params'])}); got=(uint64_t){n}({a}); break;")
    return ("\n".join(lines)+"\n").encode()
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--math-catalog",type=Path,required=True);a=p.parse_args();print(header(a.math_catalog).decode(),end="")
