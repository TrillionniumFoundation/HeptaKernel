#!/usr/bin/env python3
"""Compose the actual HIA lease lifecycle with an exact renamed native core."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
WRAPPER=ROOT/"tests/fixtures/pmm_atomic_dual_lease_v1/wrapper.hepta.txt"
CORE=ROOT/"src/pmm_atomic_dual_owner_v1.hepta"
SOURCE=ROOT/"src/pmm_atomic_dual_lease_v1.hepta"
def assemble():
    wrapper=WRAPPER.read_bytes()
    core=CORE.read_bytes()
    assert hashlib.sha256(core).hexdigest()=="86cca9dc0e5b28c6c2910a7f2e893b4d66fa98b11dc253e5bcf8ece3567044fb"
    head,export,body=core.split(b"\n",2)
    assert head==b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf" and export==b"exports(f0)"
    assert body.count(b"fn f0(")==1
    renamed=body.replace(b"fn f0(",b"fn pmm_owner_core(",1)
    assert renamed.replace(b"fn pmm_owner_core(",b"fn f0(",1)==body
    assert wrapper.count(b"exports(f0)")==1
    return wrapper+renamed
if __name__=="__main__":
    raw=assemble();assert SOURCE.read_bytes()==raw
    print(json.dumps({"status":"PASS","source_sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw),"retained_core_exact_inverse":True}))
