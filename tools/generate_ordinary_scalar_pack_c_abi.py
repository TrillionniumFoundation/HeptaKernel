#!/usr/bin/env python3
"""Deterministically generate ordinary pack C ABI from the frozen typed lock."""
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-ordinary-scalar-pack-v5-lock.json"
TYPES={"u64":"uint64_t","i64":"int64_t","u32":"uint32_t","i32":"int32_t","bool":"bool"}
def names():
    lock=json.loads(LOCK.read_bytes());exports={}
    for row in lock["objects"]:
        for n,d in row["exports"].items():
            assert n.startswith("native_linux_") and n.replace("_","").isalnum() and n not in exports
            assert all(x in TYPES for x in d["params"]+[d["result"]]) and 1<=len(d["params"])<=5 and d["effects"] in (0,8)
            exports[n]=d
    assert len(exports)==124
    return sorted(exports.items())
def header():
    rows=names();sha=hashlib.sha256(LOCK.read_bytes()).hexdigest()
    lines=["/* SPDX-License-Identifier: GPL-2.0-only */","/* Generated from the frozen ordinary scalar pack v5 typed lock. */",f"/* lock SHA-256: {sha} */","#ifndef HEPTAKERNEL_ORDINARY_SCALAR_PACK_V5_H","#define HEPTAKERNEL_ORDINARY_SCALAR_PACK_V5_H","#include <stdint.h>","#include <stdbool.h>","#ifdef __cplusplus",'extern "C" {',"#endif"]
    for n,d in rows:
        args=", ".join(f"{TYPES[t]} a{i}" for i,t in enumerate(d["params"]))
        lines.append(f"{TYPES[d['result']]} {n}({args});")
    lines+=["#ifdef __cplusplus","}","#endif","#endif",""]
    return "\n".join(lines).encode()
def dispatch():
    rows=names();args=["a","b","c","d","e"]
    def cv(t,a):return f"signed64({a})" if t=="i64" else f"signed32({a})" if t=="i32" else f"({TYPES[t]}){a}"
    lines=[]
    for i,(n,d) in enumerate(rows):
        a=", ".join(cv(t,x) for t,x in zip(d["params"],args))
        lines.append(f"case {i}: assert(arity=={len(d['params'])}); got=(uint64_t){n}({a}); break;")
    return ("\n".join(lines)+"\n").encode()
if __name__=="__main__":print(header().decode(),end="")
