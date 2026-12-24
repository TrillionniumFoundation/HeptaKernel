#!/usr/bin/env python3
"""Negative controls on actual saved rotate observations and linked object."""
import argparse
import copy
import json
from pathlib import Path
import tempfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_time64_native as native
import linux_rotate_v1_reference as reference
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--host-report",type=Path,required=True);a=p.parse_args()
    native.COMPONENTS["rotate"]="linux_rotate_v1"
    host=a.host_report.resolve(strict=True);replay=native.verify_host(host);report=json.loads(host.read_bytes())
    build=json.loads(Path(report["build_report"]["path"]).read_bytes()); subject=native.component("rotate")
    rows=[json.loads(line) for line in (host.parent/"observations.jsonl").read_text().splitlines()]
    cases=list(subject["cases"].selected_cases());assert len(rows)==len(cases)==replay["rechecked_calls"]
    baseline=rows[0];assert native.validate_observation(cases[0],0,baseline,subject)==0
    rejected=[]
    def reject(label,fn):
        try:fn()
        except (AssertionError,ValueError):rejected.append(label)
        else:raise AssertionError("unexpected acceptance: "+label)
    defects={"wrong_result":lambda x:x.update(result=(x["result"]+1)%2**64),
             "wrong_word":lambda x:x["arguments"][0].update(word=1),
             "wrong_shift":lambda x:x["arguments"][1].update(word=1),
             "wrong_id":lambda x:x.update(id="wrong"),
             "wrong_entry":lambda x:x.update(entry=reference.EXPORTS[-1]),
             "wrong_alignment":lambda x:x.update(alignment=1),
             "missing_argument":lambda x:x["arguments"].pop(),
             "bool_shift":lambda x:x["arguments"][1].update(word=False),
             "unexpected_root":lambda x:x.update(roots=[{}])}
    for name,mut in defects.items():
        damaged=copy.deepcopy(baseline);mut(damaged)
        reject(name,lambda:native.validate_observation(cases[0],0,damaged,subject))
    for word in (-1,1<<64,True):
        reject("invalid_word_"+str(word),lambda:reference.evaluate(reference.EXPORTS[0],word,1))
        reject("invalid_shift_"+str(word),lambda:reference.evaluate(reference.EXPORTS[0],1,word))
    obj=Path(build["object"]["path"]); library=Path(build["library"]["path"]);raw=obj.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        damaged=Path(temp)/"object.o";x=bytearray(raw);x[raw.index(b"HIALVW01")]^=1;damaged.write_bytes(x)
        reject("abi_magic_corruption",lambda:native.inspect_object(damaged,subject))
        _,exports=native.inspect_object(obj,subject)
        txt=native.elf(raw)["sections"][".text"]["data"];x=bytearray(raw);x[raw.index(txt)+exports[reference.EXPORTS[0]]["value"]]^=1;damaged.write_bytes(x)
        reject("object_text_not_linked_text",lambda:native.text_binding(damaged,library,subject))
    print(json.dumps({"status":"PASS","count":len(rejected),"strict_refusals":rejected,"saved_baseline_rows":len(rows),"new_subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
