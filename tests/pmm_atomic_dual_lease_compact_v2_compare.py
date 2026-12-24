#!/usr/bin/env python3
"""Run the unchanged lease lifecycle against both actual native candidates."""
import argparse
import ctypes
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import pmm_atomic_dual_lease_v1_lifecycle as lifecycle
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--candidate",type=Path,required=True);p.add_argument("--baseline",type=Path,required=True);p.add_argument("--core",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    bind=lifecycle.bind;old=bind(a.baseline,6);calls=0
    def instrument(path,n):
        native=bind(path,n)
        if n!=6:return native
        def both(ptr,extent,op,addr,token,cancel):
            nonlocal calls
            # Original fixture owns a 24-word aligned guarded root. The only
            # unaligned negative pointer is +1; copy its actual enclosing root.
            aligned=ptr&~7;delta=ptr-aligned
            original=(ctypes.c_uint64*24).from_address(aligned-8)
            clone=(ctypes.c_uint64*24)(*original)
            expected=old(ctypes.addressof(clone)+8+delta,extent,op,addr,token,cancel)
            actual=native(ptr,extent,op,addr,token,cancel)
            assert actual==expected and tuple(original)==tuple(clone),("original lease native differential",op,addr,token,cancel,actual,expected)
            calls+=1;return actual
        return both
    lifecycle.bind=instrument
    sys.argv=[sys.argv[0],"--candidate",str(a.candidate),"--core",str(a.core),"--output",str(a.output)]
    lifecycle.main()
    summary=a.output/"summary.json";j=json.loads(summary.read_bytes())
    assert j["actual_calls"]["candidate_calls"]==calls
    j["exact_original_lease_native_calls"]=calls;j["full_envelope_equal"]=True
    summary.write_text(json.dumps(j,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
