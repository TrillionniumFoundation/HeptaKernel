#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the HIA successful memory-admission publication owner."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/disk_init_memory_commit_v1.hepta"
ABI = ROOT / "compatibility/disk-init-memory-commit-v1.json"
EXPORT = "native_disk_init_memory_commit"
ORIGINAL = ROOT / "src/disk_init_memory_admit.hepta"
ORIGINAL_SHA256 = "89797b21ce0e72e9d99d1c2bb0a513174a6914b76fc331194c94da0ab8db8de8"
MAIN = """hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_memory_commit)
import native_disk_init_memory_admit(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn native_disk_init_memory_commit(low:readbuf,extra:readbuf,startup:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(low:readbuf,extra:readbuf,startup:mutbuf)
  status:u64 = call(low,extra,startup) {"function":"native_disk_init_memory_admit"}
  zero:u64 = const() {"value":0}
  admitted:bool = compare.eq(status,zero)
  branch admitted publish(startup,status) complete(status)
block publish(state:mutbuf,published_result:u64)
  phase_at:usize = const() {"value":48}
  phase_two:u64 = const() {"value":2}
  phase_written:u32 = call(state,phase_at,phase_two) {"function":"memory_commit_write_word"}
  ret(published_result)
block complete(completed_result:u64)
  ret(completed_result)
end
"""

def module():
    raw = ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == ORIGINAL_SHA256
    anchor = b"fn memory_admit_write_word("
    assert raw.count(anchor) == 1
    helper = raw[raw.index(anchor):].replace(b"memory_admit_write_word", b"memory_commit_write_word")
    return MAIN.encode() + helper

def contract(raw):
    return dict(
        schema="heptakernel.disk-init-memory-commit.v1",
        source=str(SOURCE.relative_to(ROOT)), source_sha256=hashlib.sha256(raw).hexdigest(),
        export=EXPORT, profile="hepta.hia.program.disjoint.v1",
        parameters=["readbuf","readbuf","mutbuf"], result="u64",
        effects=["read","write","trap"],
        import_export="native_disk_init_memory_admit",
        original_source_sha256=ORIGINAL_SHA256,
        original_provider_objects=5,
        original_provider_objects_byte_identical=True,
        roots=["low","extra","startup"],
        exact_root_bytes=[1048576,None,184240],
        startup_phase=[48,8], published_phase=2,
        call_order=["call unchanged native_disk_init_memory_admit with exact three views",
                    "compare complete u64 return with zero",
                    "on zero publish complete u64 phase 2 at startup[48:56]",
                    "return unchanged complete provider u64"],
        no_outer_shape_or_content_prevalidation=True,
        no_publication_before_provider_return=True,
        no_additional_writes_on_nonzero=True,
        old_count_status_request_work_and_gap_bytes_retained=True,
        successful_additional_write_bytes=8,
        closed_graph=dict(objects=6,records=11,relocations=5,native_gate_capacity=24),
        machine_scope="cold single BSP with interrupts disabled before PMM start",
        component_scope="ordinary native composition; no privileged guest claim",
        runtime_qualified=False,guest_executions=0,full_linux_acceptance="HOLD")

def check():
    raw=module()
    assert SOURCE.read_bytes()==raw
    assert ABI.read_bytes()==(json.dumps(contract(raw),sort_keys=True,indent=2)+"\n").encode()
    return dict(status="SOURCE_BOUND",source_sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    if args.write:
        assert not SOURCE.exists() and not ABI.exists()
        raw=module()
        SOURCE.write_bytes(raw)
        ABI.write_text(json.dumps(contract(raw),sort_keys=True,indent=2)+"\n")
    print(json.dumps(check(),sort_keys=True))

if __name__=="__main__":
    main()
