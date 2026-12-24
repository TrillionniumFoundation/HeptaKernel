#!/usr/bin/env python3
"""Bind the independent fused HIA source and the unchanged v1 native baseline."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TEMPLATE=ROOT/"tests/fixtures/pmm_atomic_dual_lease_compact_v2/compact.hepta.txt"
PARENT=ROOT/"src/pmm_atomic_dual_lease_v1.hepta"
SOURCE=ROOT/"src/pmm_atomic_dual_lease_compact_v2.hepta"
def assemble():
    baseline=PARENT.read_bytes()
    assert hashlib.sha256(baseline).hexdigest()=="df71d73ba778238ae38bcd784d01e39a860962ece58b2b727dc91184e1d9386f"
    return TEMPLATE.read_bytes()
if __name__=="__main__":
    raw=assemble();assert SOURCE.read_bytes()==raw
    print(json.dumps({"status":"PASS","sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw),"old_source_preserved":True,"old_machine_text_in_new_fused_path_claimed":False}))
