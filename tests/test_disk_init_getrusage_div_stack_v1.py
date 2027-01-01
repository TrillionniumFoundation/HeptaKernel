#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject unsupported implicit arithmetic effects without changing stack limits."""
from pathlib import Path
import json,sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import check_disk_init_getrusage_div_stack_v1 as selected
old=selected.original

def graph(raw,operation,operands):
    rows=[(b"\x55","push","rbp"),(b"\x48\x89\xe5","mov","rbp,rsp"),
          (b"\x48\x83\xec\x10","sub","rsp,0x10"),(raw,operation,operands),
          (b"\xc9","leave",""),(b"\xc3","ret","")]
    address=0x1000;result={}
    for data,op,args in rows:
        result[address]=old.Instruction(address,data,op,args)
        address+=len(data)
    return result,[(0x1000,address)]

def test():
    selected.derivation()
    accepted,rejected=0,[]
    instructions,spans=graph(bytes.fromhex("48f7f1"),"div","rcx")
    analyzer=selected.Analyzer(instructions,spans,{},-1,65536)
    result=analyzer.function(0x1000)
    assert result["bytes"]==24 and result["return_sites"]==1 and analyzer.division_sites=={0x1008}
    accepted+=1
    instructions,spans=graph(bytes.fromhex("48f7d0"),"not","rax")
    analyzer=selected.Analyzer(instructions,spans,{},-1,65536)
    result=analyzer.function(0x1000)
    assert result["bytes"]==24 and result["return_sites"]==1 and analyzer.complement_sites=={0x1008}
    assert not analyzer.division_sites
    accepted+=1
    cases=[("original-still-refuses",old.Analyzer,"48f7f1","div","rcx"),
           ("wrong-width",selected.Analyzer,"f7f1","div","ecx"),
           ("operand-encoding-disagree",selected.Analyzer,"48f7f2","div","rcx"),
           ("stack-register-operand",selected.Analyzer,"48f7f4","div","rsp"),
           ("memory-operand",selected.Analyzer,"48f731","div","QWORD PTR [rcx]"),
           ("signed-division",selected.Analyzer,"48f7f9","idiv","rcx"),
           ("complement-wrong-width",selected.Analyzer,"f7d0","not","eax"),
           ("complement-frame-register",selected.Analyzer,"48f7d5","not","rbp"),
           ("complement-memory",selected.Analyzer,"48f710","not","QWORD PTR [rax]")]
    for name,cls,raw,op,args in cases:
        instructions,spans=graph(bytes.fromhex(raw),op,args)
        try:cls(instructions,spans,{},-1,65536).function(0x1000)
        except old.ProofError as error:rejected.append(dict(name=name,error=str(error)))
        else:raise AssertionError("Unsupported arithmetic accepted: "+name)
    assert len(rejected)==9
    return dict(status="PASS",accepted_exact_encoding=accepted,negative_controls=rejected,
                native_guest_executions=0,original_checker_unchanged=True)

if __name__=="__main__":
    print(json.dumps(test(),sort_keys=True))
