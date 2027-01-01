#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject independently altered saved accounting/reap observations."""
from __future__ import annotations
import argparse, copy, json, sys, shutil
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_task_accounting_reap_v2 as consumer
native=consumer.native

def forbid_execution():
    """Replay may statically decode bytes; no library load or compiler run."""
    decoder = Path(shutil.which("objdump")).resolve()
    expected = native.identity(decoder)
    def audit(event, args):
        if event == "ctypes.dlopen":
            raise RuntimeError("Saved replay cannot load a library")
        if event in ("os.system", "os.posix_spawn", "os.exec", "os.fork"):
            raise RuntimeError("Saved replay cannot start target execution")
        if event == "subprocess.Popen":
            executable = Path(args[0]).resolve()
            if executable != decoder or native.identity(executable) != expected:
                raise RuntimeError("Saved replay may execute only the identified static objdump decoder")
    sys.addaudithook(audit)
    return expected

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    original=args.report.resolve();source=original.read_bytes();base=json.loads(source)
    decoder=forbid_execution()
    baseline=consumer.verify(original)
    journal_path=Path(base["observations"]["path"]);journal_bytes=journal_path.read_bytes()
    journal=[json.loads(line) for line in journal_bytes.splitlines()]
    receipts=[]
    for name in ("high-status-truncated","public-result-byte","retained-address","missing-return","entry-count","object-hash","clone-exclusion-accounting-byte","clone-retained-address","admission-code"):
        report=copy.deepcopy(base);rows=copy.deepcopy(journal)
        if name=="high-status-truncated":
            row=next(row for row in rows if row["event"]=="RETURN" and row["operation"]=="step-high")
            assert row["return_code"]==1<<32;row["return_code"]=0
        elif name=="public-result-byte":
            row=next(row for row in rows if row["event"]=="RETURN" and row["name"]=="state/2/0")
            data=bytearray.fromhex(row["after"][2]);data[8]^=1;row["after"][2]=data.hex()
            data=bytearray.fromhex(row["envelopes"][2]);data[72]^=1;row["envelopes"][2]=data.hex()
        elif name=="retained-address":
            row=next(row for row in rows if row["event"]=="ATTEMPT" and row["name"]=="retained/normal/1")
            row["pointers"][1]+=4096
        elif name=="clone-exclusion-accounting-byte":
            row=next(row for row in rows if row["event"]=="RETURN" and row["name"]=="retained-clone-wall/0000000000000000/0")
            data=bytearray.fromhex(row["after"][1]);data[152]^=1;row["after"][1]=data.hex()
            data=bytearray.fromhex(row["envelopes"][1]);data[216]^=1;row["envelopes"][1]=data.hex()
        elif name=="clone-retained-address":
            row=next(row for row in rows if row["event"]=="ATTEMPT" and row["name"]=="retained-clone-wall/0000000000000000/1")
            row["pointers"][2]+=4096
        elif name=="admission-code":report["builds"]["production"]["graph"]["prelink"]["code"]=1
        elif name=="missing-return":rows.pop()
        elif name=="entry-count":report["subject_entry_calls"]+=1
        elif name=="object-hash":report["builds"]["production"]["objects"]["reap"]["object_sha256"]="0"*64
        if name in ("high-status-truncated","public-result-byte","retained-address","missing-return","clone-exclusion-accounting-byte","clone-retained-address"):
            changed=output/(name+".jsonl")
            changed.write_text("".join(json.dumps(row,sort_keys=True)+"\n" for row in rows))
            report["observations"]=native.identity(changed)
        target=output/(name+".report.json");native.write_json(target,report)
        try:consumer.verify(target)
        except (AssertionError,ValueError,KeyError) as error:
            receipts.append(dict(control=name,rejected=True,error=type(error).__name__,message=str(error)[:200],
                mutated_report=native.identity(target)))
        else:raise AssertionError("Altered evidence accepted: "+name)
    assert original.read_bytes()==source and journal_path.read_bytes()==journal_bytes
    result=dict(schema="heptakernel.task-accounting-reap-saved-controls.v2",status="PASS",baseline=baseline,
        controls=receipts,control_count=len(receipts),subject_entry_calls=0,compiler_executions=0,
        runtime_execution_forbidden=True,static_decoder=decoder,
        library_loads=0,guest_executions=0,source_consumer=native.identity(Path(consumer.__file__)),
        control_driver=native.identity(Path(__file__)),original_report=native.identity(original))
    native.write_json(output/"report.json",result)
    print(json.dumps(dict(status="PASS",controls=len(receipts),subject_entry_calls=0),sort_keys=True))

if __name__=="__main__":main()
