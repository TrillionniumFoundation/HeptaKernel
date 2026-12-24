#!/usr/bin/env python3
"""Only the scoped scalar names with actual unchanged conservative proof."""
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-ordinary-admitted-scalar-16k-v10-lock.json"
T={"u8":"uint8_t","u32":"uint32_t","u64":"uint64_t","i32":"int32_t","i64":"int64_t","bool":"bool"}
def rows():
    d=json.loads(LOCK.read_bytes());r=sorted(d["admitted"].items())
    assert len(r)==281 and len(d["excluded_scalar_hold"])==9 and not {n for n,x in r}&set(d["excluded_scalar_hold"])
    return r
def header():
    sha=hashlib.sha256(LOCK.read_bytes()).hexdigest()
    lines=["/* SPDX-License-Identifier: GPL-2.0-only */","/* Explicit ordinary external consumer profile, not a security boundary. */",f"/* admission lock SHA-256: {sha} */","#ifndef HEPTAKERNEL_ORDINARY_ADMITTED_SCALAR_V10_H","#define HEPTAKERNEL_ORDINARY_ADMITTED_SCALAR_V10_H","#include <stdint.h>","#include <stdbool.h>","#ifdef __cplusplus",'extern "C" {',"#endif"]
    for n,d in rows():lines.append(f"{T[d['result']]} {n}("+", ".join(f"{T[t]} a{i}" for i,t in enumerate(d["params"]))+");")
    lines+=["#ifdef __cplusplus","}","#endif","#endif",""]
    return "\n".join(lines).encode()
def dispatch():
    def cv(t,a):return f"signed64({a})" if t=="i64" else f"signed32({a})" if t=="i32" else f"({T[t]}){a}"
    lines=[]
    for i,(n,d) in enumerate(rows()):
        a=", ".join(cv(t,x) for t,x in zip(d["params"],"abcdef"))
        lines.append(f"case {i}: assert(arity=={len(d['params'])}); got=(uint64_t){n}({a}); break;")
    return ("\n".join(lines)+"\n").encode()
def arity():
    return ("static const unsigned char arity_table[281]={"+",".join(str(len(d["params"])) for n,d in rows())+"};\n").encode()
if __name__=="__main__":print(header().decode(),end="")
