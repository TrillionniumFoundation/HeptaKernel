#!/usr/bin/env python3
"""Actual three-native-arm original model/guard comparison for multi-arena."""
import argparse,hashlib,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_pmm_multi_arena as t
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("candidate","core","adapted","single","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();o=a.output;o.mkdir()
    core=t.load(a.core);adapt=t.load(a.adapted);orig=t.invoke;counts=0;state_bytes=0;digest=hashlib.sha256()
    def compare(native,req,before,rlen=24):
        nonlocal counts,state_bytes
        c=orig(core,req,before,rlen);d=orig(adapt,req,before,rlen);got=orig(native,req,before,rlen)
        assert c==d==got,"original Core and actual default provider/serialized provider differ"
        counts+=1;state_bytes+=len(before);digest.update(struct.pack("<QQ",got[0],len(before)));digest.update(got[1] or b"");digest.update(got[2])
        return got
    t.invoke=compare
    r=t.run_model(a.candidate,a.single)
    assert counts==r["cases"]==7753
    result=dict(status="PASS",actual_native_calls_per_arm=counts,compared_state_bytes_per_arm=state_bytes,comparison_sha256=digest.hexdigest(),model=r,full_linux_acceptance="HOLD",production_changed=False)
    (o/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(json.dumps(result))
if __name__=="__main__":main()
