#!/usr/bin/env python3
"""Actual saved bitmap evidence mutation, tail/capacity/no-read controls."""
import argparse
import copy
import json
from pathlib import Path
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_time64_native as native
import linux_find_bit_v1_reference as reference
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--host-report",type=Path,required=True);a=p.parse_args()
    native.COMPONENTS["find_bit"]="linux_find_bit_v1";host=a.host_report.resolve(strict=True);replay=native.verify_host(host);report=json.loads(host.read_bytes())
    build=json.loads(Path(report["build_report"]["path"]).read_bytes());subject=native.component("find_bit")
    rows=[json.loads(line) for line in (host.parent/"observations.jsonl").read_text().splitlines()];cases=list(subject["cases"].selected_cases())
    assert len(rows)==len(cases)*len(report["alignments"])==replay["rechecked_calls"]
    index=next(i for i,c in enumerate(cases) if len(c["args"])==4 and all(len(x)>=16 for x in c["args"][:-2]) and c["args"][-1]<c["args"][-2])
    baseline=rows[index];case=cases[index];assert native.validate_observation(case,0,baseline,subject)>0
    def flip(text,index):
        data=bytearray.fromhex(text);data[index]^=1;return data.hex()
    rejected=[]
    def reject(label,fn):
        try:fn()
        except (AssertionError,ValueError):rejected.append(label)
        else:raise AssertionError("unexpected acceptance: "+label)
    defects={"wrong_result":lambda x:x.update(result=(x["result"]+1)%2**64),
             "wrong_size":lambda x:x["arguments"][-2].update(word=0),
             "wrong_offset":lambda x:x["arguments"][-1].update(word=case["args"][-1]+1),
             "wrong_id":lambda x:x.update(id="wrong"),
             "wrong_alignment":lambda x:x.update(alignment=1),
             "wrong_root_input":lambda x:x["arguments"][0].update(hex=flip(x["arguments"][0]["hex"],0)),
             "missing_second_root":lambda x:x["roots"].pop(),
             "swapped_roots":lambda x:x["roots"].reverse(),
             "before_guard_corruption":lambda x:x["roots"][0].update(before_hex=flip(x["roots"][0]["before_hex"],0)),
             "after_guard_corruption":lambda x:x["roots"][0].update(after_hex=flip(x["roots"][0]["after_hex"],0)),
             "after_payload_corruption":lambda x:x["roots"][1].update(after_hex=flip(x["roots"][1]["after_hex"],native.GUARD)),
             "after_suffix_corruption":lambda x:x["roots"][1].update(after_hex=flip(x["roots"][1]["after_hex"],-1)),
             "root_address_offset":lambda x:x["roots"][0].update(address=x["roots"][0]["address"]+1)}
    for name,mut in defects.items():
        damaged=copy.deepcopy(baseline);mut(damaged)
        reject(name,lambda:native.validate_observation(case,0,damaged,subject))
    # Require actual host observations of domain/precedence sentinel scenarios.
    checked=[]
    for entry,(n,_) in reference.SPECS.items():
        for label,args,want in [("oversize",(*([b""]*n),4097,4097),reference.EINVAL),
                                ("zero_size_no_read",(*([b""]*n),0,0),0),
                                ("short_root",(*([b""]*n),65,0),reference.EINVAL),
                                ("exhausted_short_root",(*([b""]*n),65,65),65)]:
            i=next(i for i,c in enumerate(cases) if c["entry"]==entry and c["args"]==args)
            for al in range(len(report["alignments"])):
                assert rows[al*len(cases)+i]["result"]==want
            checked.append(entry+":"+label)
    obj=Path(build["object"]["path"]);lib=Path(build["library"]["path"]);raw=obj.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        damaged=Path(temp)/"object.o";x=bytearray(raw);x[raw.index(b"HIALVW01")]^=1;damaged.write_bytes(x)
        reject("abi_magic_corruption",lambda:native.inspect_object(damaged,subject))
        _,exports=native.inspect_object(obj,subject)
        txt=native.elf(raw)["sections"][".text"]["data"];x=bytearray(raw);x[raw.index(txt)+exports[reference.EXPORTS[0]]["value"]]^=1;damaged.write_bytes(x)
        reject("object_text_not_linked_text",lambda:native.text_binding(damaged,lib,subject))
    print(json.dumps({"status":"PASS","count":len(rejected),"strict_refusals":rejected,"actual_boundary_controls":len(checked)*len(report["alignments"]),"saved_baseline_rows":len(rows),"new_subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
