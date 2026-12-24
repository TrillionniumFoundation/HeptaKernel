#!/usr/bin/env python3
"""Full 16-bit bitmap/counter/first-free native lease differential."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import sys
from collections import Counter
sys.path.insert(0,str(Path(__file__).resolve().parent))
import pmm_atomic_dual_lease_v1_lifecycle as ref
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--candidate",type=Path,required=True);p.add_argument("--baseline",type=Path,required=True);p.add_argument("--core",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    new=ref.bind(a.candidate,6);old=ref.bind(a.baseline,6);core=ref.bind(a.core,4)
    counts=Counter();digest=hashlib.sha256()
    def one(root,op,address,cred):
        expect,wanted,core_case=ref.model(root,op,address,cred,0)
        ar=(ctypes.c_uint64*24)(*root);br=(ctypes.c_uint64*24)(*root)
        actual=new(ctypes.addressof(ar)+8,176,op,address,cred,0)
        baseline=old(ctypes.addressof(br)+8,176,op,address,cred,0)
        assert actual==baseline==expect and list(ar)==list(br)==wanted,("differential",root[2],op,address,cred)
        if core_case is not None:
            qop,qaddr,qword=core_case;r=(ctypes.c_uint64*4)(*root[2:6])
            value=core(ctypes.addressof(r),32,qop,qaddr)
            assert value==expect and r[0]==qword and list(r)[1:]==root[3:6]
            counts["packed_core_native_calls"]+=1
        counts["candidate_native_calls"]+=1;counts["baseline_lease_native_calls"]+=1
        counts[f"op{op}_status{actual>>52}"]+=1
        digest.update(struct.pack("<24Q",*root));digest.update(struct.pack("<4Q",op,address,cred,actual));digest.update(struct.pack("<24Q",*wanted))
    token=(1<<40)|17
    for bits in range(65536):
        live=[(i,(1<<40)|(i+1)) for i in range(16) if bits&(1<<i)]
        root=ref.fresh(r0=0,r1=0,inc=1,epoch=16,occupied=live)
        one(root,2,0,0)
        one(root,0,0,token)
        broken=root.copy();broken[2]^=1<<16
        one(broken,2,0,0)
        idx=(bits^(bits>>8))%16
        addr=ref.address(idx,root[3],root[4]);tok=root[7+idx] or token
        one(root,1,addr,tok)
    report={"status":"PASS","exhaustive_bitmap_states":65536,"candidate_calls":dict(counts),"complete_envelope_equal":True,"comparison_sha256":digest.hexdigest(),"full_linux_acceptance":"HOLD"}
    (a.output/"summary.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
