#!/usr/bin/env python3
"""Actual mutation/refusal checks over the saved bit-scan host observations."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_bit_scan_native
import linux_time64_native as native
import linux_bit_scan_v1_reference as reference

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host-report",type=Path,required=True)
    args=p.parse_args()
    host=args.host_report.resolve(strict=True)
    linux_bit_scan_native.native.COMPONENTS["bit_scan"]="linux_bit_scan_v1"
    replay=native.verify_host(host)
    report=json.loads(host.read_bytes())
    build=json.loads(Path(report["build_report"]["path"]).read_bytes())
    subject=native.component("bit_scan")
    rows=[json.loads(x) for x in (host.parent/"observations.jsonl").read_text().splitlines()]
    cases=list(subject["cases"].selected_cases())
    assert len(rows)==len(cases)==replay["rechecked_calls"]
    valid=rows[0]
    assert native.validate_observation(cases[0],0,valid,subject)==0
    controls=[]
    def reject(label,fn):
        try:
            fn()
        except (AssertionError,ValueError):
            controls.append(label)
        else:
            raise AssertionError("unexpected acceptance: "+label)
    defects={"wrong_result":lambda x:x.update(result=(x["result"]+1)%2**64),
             "wrong_input":lambda x:x["arguments"][0].update(word=1),
             "wrong_id":lambda x:x.update(id="wrong"),
             "wrong_entry":lambda x:x.update(entry=reference.EXPORTS[-1]),
             "wrong_alignment":lambda x:x.update(alignment=1),
             "missing_arguments":lambda x:x.update(arguments=[]),
             "bool_word":lambda x:x["arguments"][0].update(word=False),
             "unexpected_root":lambda x:x.update(roots=[{}])}
    for name,mut in defects.items():
        damaged=copy.deepcopy(valid);mut(damaged)
        reject(name,lambda:native.validate_observation(cases[0],0,damaged,subject))
    for word in (-1,1<<64,True):
        reject("invalid_carrier_"+str(word),lambda:reference.evaluate(reference.EXPORTS[0],word))
    for idx in (3,4):
        first=idx*(len(rows)//5)
        assert rows[first]["arguments"]==[{"word":0}] and rows[first]["result"]==reference.EINVAL
    obj=Path(build["object"]["path"])
    library=Path(build["library"]["path"])
    raw=obj.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        damaged=Path(temp)/"object.o"
        magic=raw.index(b"HIALVW01")
        x=bytearray(raw);x[magic]^=1;damaged.write_bytes(x)
        reject("abi_magic_corruption",lambda:native.inspect_object(damaged,subject))
        _,exports=native.inspect_object(obj,subject)
        section=native.elf(raw)["sections"][".text"]["data"]
        off=raw.index(section)
        x=bytearray(raw);x[off+exports[reference.EXPORTS[0]]["value"]]^=1;damaged.write_bytes(x)
        reject("object_text_not_linked_text",lambda:native.text_binding(damaged,library,subject))
    print(json.dumps({"status":"PASS","strict_refusals":controls,
                      "count":len(controls),"saved_baseline_rows":len(rows),
                      "new_subject_calls":0},sort_keys=True))

if __name__=="__main__":
    main()
