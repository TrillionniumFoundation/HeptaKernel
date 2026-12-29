#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure admission-model checks; never execute C, HIA, a compiler or a target library."""
from __future__ import annotations
import argparse
import importlib.util
import itertools
import json
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions must remain enabled")
ROOT=Path(__file__).resolve().parents[1]
def audit(event,args):
    if event.startswith(("ctypes.","subprocess.","socket.","os.exec","os.spawn")) or event in (
        "os.system","os.fork","os.forkpty","pty.spawn"):
        raise RuntimeError("Target/process/network operation forbidden in pure source check: "+event)
sys.addaudithook(audit)
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result
checker=module("string_token_host_source_checker",ROOT/"tools/check_linux_string_token_v1_host_reference.py")
model=module("string_token_frozen_independent_model",ROOT/"tests/linux_string_token_v1_cases.py")
def admission(case):
    """Transcribe only wrapper admission, with bounded modeled reads and no stores."""
    roots={name:bytes.fromhex(value) for name,value in case["roots"].items()}
    lengths=case.get("declared_lengths",{name:len(raw) for name,raw in roots.items()})
    checker.require(set(lengths)==set(roots),"Wrong modeled length set")
    for value in lengths.values():model.exact_u64(value)
    loads={name:0 for name in roots}
    def read(name,index):
        checker.require(0<=index<lengths[name] and index<len(roots[name]),"Out-of-bounds modeled read")
        loads[name]+=1
        return roots[name][index]
    def admitted_resident():
        checker.require(all(lengths[n]==len(raw) for n,raw in roots.items()),
                        "Admitted modeled roots must have complete bytes")
    if case["export"]==model.SEARCH:
        if lengths["root"]>model.MAX_VIEW:return False,loads
        admitted_resident()
        count=model.exact_u64(case["scalars"]["count"])
        value=model.exact_u64(case["scalars"]["value"])&255
        index=0
        while index<count:
            if index>=lengths["root"]:return False,loads
            byte=read("root",index)
            if byte==0 or byte==value:return True,loads
            index+=1
        return True,loads
    checker.require(case["export"]==model.SEPARATE,"Wrong export")
    if lengths["source"]>model.MAX_VIEW or lengths["delimiters"]>model.MAX_VIEW or lengths["cursor"]!=8:
        return False,loads
    admitted_resident()
    begin=sum(read("cursor",i)<<(8*i) for i in range(8))
    if begin==model.MASK:return True,loads
    index=begin
    while True:
        if index>=lengths["source"]:return False,loads
        byte=read("source",index)
        if byte==0:return True,loads
        delimiter_index=0
        while True:
            if delimiter_index>=lengths["delimiters"]:return False,loads
            delimiter=read("delimiters",delimiter_index)
            if delimiter==byte:return True,loads
            if delimiter==0:break
            delimiter_index+=1
        index+=1
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path)
    args=parser.parse_args()
    files,host=checker.reference_files()
    before={row["local_path"]:checker.check(row) for row in host["published_inputs"]}
    totals=dict(catalog_cases=0,logical_shape_cases=0,declared_control_admission_cases=0,
                finite_search_cases=0,finite_separator_cases=0,admitted=0,refused=0,modeled_loads=0)
    maximal={};checks=0
    def check(case,category):
        nonlocal checks
        allowed,loads=admission(case)
        expected=model.expected(case)
        checker.require(allowed==(expected["return_code"]!=model.BAD),
                        "Admission differs from independent model: "+case["id"])
        totals[category]+=1;totals["admitted" if allowed else "refused"]+=1
        totals["modeled_loads"]+=sum(loads.values());checks+=1
        for name,value in loads.items():maximal[name]=max(maximal.get(name,0),value)
        if "declared_lengths" in case:
            checker.require(sum(loads.values())==0,"Invalid shape unexpectedly accessed data")
        if case["export"]==model.SEARCH and case["scalars"]["count"]==0:
            checker.require(loads["root"]==0,"Zero count accessed data")
        if case["export"]==model.SEPARATE and len(bytes.fromhex(case["roots"]["cursor"]))==8:
            original=int.from_bytes(bytes.fromhex(case["roots"]["cursor"]),"little")
            if original==model.MASK and allowed:
                checker.require(loads==dict(source=0,delimiters=0,cursor=8),
                                "NULL cursor accessed source/delimiter")
    for case in model.cases():check(case,"catalog_cases")
    for case in model.logical_shape_cases():check(case,"logical_shape_cases")
    for case in model.controls():check(case,"declared_control_admission_cases")
    words=[bytes(values) for length in range(4)
           for values in itertools.product((0,44,97,255),repeat=length)]
    delimiters=[bytes(values) for length in range(3)
                for values in itertools.product((0,44,97,255),repeat=length)]
    for wi,word in enumerate(words):
        for count in sorted({0,1,2,3,4,(1<<32)+1,(1<<63)+1,model.MASK}):
            for value in (0,44,97,255,(1<<32)+97,(1<<63),model.MASK):
                check(model.search("finite-%d-%d-%d"%(wi,count,value),word,value,count),"finite_search_cases")
        for di,delimiter in enumerate(delimiters):
            for begin in sorted({0,1,len(word),model.MASK,(1<<32)+1}):
                check(model.separate("finite-%d-%d-%d"%(wi,di,begin),word,delimiter,begin),
                      "finite_separator_cases")
    checker.require(totals["catalog_cases"]==56 and totals["logical_shape_cases"]==12 and
                    totals["declared_control_admission_cases"]==3,"Changed frozen catalog sizes")
    for name,raw in before.items():
        checker.require(checker.relative(name).read_bytes()==raw,"Published source changed")
    report=dict(schema="heptakernel.string-token-host-admission-model-check.v1",status="PASS_SOURCE_ONLY",
        role="Pure Python admission predicate against the existing independent bytes-search/set model.",
        checker=checker.identity(ROOT/"tools/check_linux_string_token_v1_host_reference.py"),
        selfcheck=checker.identity(Path(__file__)),host_lock=checker.identity(checker.LOCK),
        frozen_model=checker.identity(ROOT/"tests/linux_string_token_v1_cases.py"),
        totals=totals,total_admission_checks=checks,max_modeled_loads_by_root=maximal,
        finite_search_alphabet=[0,44,97,255],finite_search_max_length=3,
        finite_delimiter_max_length=2,admission_stores=0,all_modeled_reads_in_bounds=True,
        expected_entry_rule="Model refusal is distinct from every legal offset and NULL under the fixed extent bound.",
        original_C_admission_observed=False,actual_original_return_or_stores_observed=False,
        published_inputs_unchanged=13,planned_compiler_dependencies=len(files),
        compiler_calls=0,subject_library_loads=0,native_calls=0,original_C_calls=0,
        HIA_source_interpreter_calls=0,guest_calls=0,network_operations=0,subprocesses=0,
        default_runtime_adopted=False,full_linux_acceptance="HOLD")
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        with args.report.open("xb") as output:
            output.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
    print(json.dumps({k:report[k] for k in ("status","total_admission_checks","totals",
        "planned_compiler_dependencies","compiler_calls","native_calls","original_C_calls")},sort_keys=True))
if __name__=="__main__":main()
