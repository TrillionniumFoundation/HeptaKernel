#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an independent full-width callback classifier; no runtime adoption."""
from pathlib import Path
import argparse, hashlib, json
ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/"src/disk_init_callback_dispatch.hepta"
SOURCE=ROOT/"src/disk_init_callback_dispatch_fullwidth_v1.hepta"
ABI=ROOT/"compatibility/disk-init-callback-dispatch-fullwidth-v1-abi.json"
OLD="native_disk_init_callback_dispatch"
EXPORT="native_disk_init_callback_dispatch_fullwidth_v1"
PROVIDER="native_disk_init_callback_finish"
OLD_SHA="f854552c4cd42f543e643f0c79fbd2f0aafcab26ebab8975e434d19aa0bd35f1"
PROVIDER_SHA="ae67bf920330d8a1dca46ad774cacd2f74caf999d649c0e327ce40afb0558330"
sha=lambda b:hashlib.sha256(b).hexdigest()
EDITS=[
 ("exports("+OLD+")","exports("+EXPORT+")"),
 ("fn "+OLD+"(","fn "+EXPORT+"("),
 ('  bridge_low:u32 = int.cast(bridge_status) {"mode":"wrap"}\n',""),
 ("terminal_low:u32","terminal_full:u64"),
 ("compare.eq(bridge_low,terminal_low)","compare.eq(bridge_status,terminal_full)"),
 ("classify(frame,runtime,frame_address,bridge_status,bridge_low)","classify(frame,runtime,frame_address,bridge_status)"),
 ("classify_status:u64,classify_low:u32","classify_status:u64"),
 ("zero:u32","zero:u64"),
 ("compare.eq(classify_low,zero)","compare.eq(classify_status,zero)")
]
def compose():
    original=ORIGINAL.read_bytes()
    assert sha(original)==OLD_SHA
    assert sha((ROOT/"src/disk_init_callback_finish.hepta").read_bytes())==PROVIDER_SHA
    source=original.decode()
    for before,after in EDITS:
        assert source.count(before)==1,(before,source.count(before))
        source=source.replace(before,after,1)
    raw=source.encode()
    # Recreate the exact old module; the omitted cast has an explicit location.
    inverse=source
    for before,after in reversed(EDITS):
        if after:
            assert inverse.count(after)==1,(after,inverse.count(after))
            inverse=inverse.replace(after,before,1)
        else:
            anchor="block start(frame:readbuf,runtime:mutbuf,frame_address:u64,bridge_status:u64)\n"
            assert inverse.count(anchor)==1
            inverse=inverse.replace(anchor,anchor+before,1)
    assert inverse.encode()==original
    contract=dict(schema="heptakernel.disk-init-callback-dispatch-fullwidth.v1",
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_bytes=len(raw),
        profile="hepta.hia.program.disjoint.v1",export=EXPORT,
        parameters=["readbuf","mutbuf","u64","u64"],result="u64",
        effects=["read","write","trap"],public_register_words=6,
        provider=dict(name=PROVIDER,parameters=["readbuf","mutbuf","u64"],result="u64",
            effects=["read","write","trap"],register_words=5,
            source="src/disk_init_callback_finish.hepta",source_sha256=PROVIDER_SHA,
            exact_call_sites=1,original_body_unchanged=True),
        original=dict(source=str(ORIGINAL.relative_to(ROOT)),source_sha256=OLD_SHA,
            complete_source_inverse_equal=True,edits=[dict(before=a,after=b) for a,b in EDITS]),
        classification_bits=64,normal_bridge=0,exit_bridge=16,exit_action=16,
        provider_collision=16,provider_collision_refusal=-71,
        ordering=[
            "Only exact full-u64 16 selects the retained exit action; it never calls finish.",
            "Only exact full-u64 zero calls the original finish provider once.",
            "Every other nonzero bridge result is returned unchanged without root access.",
            "Original provider exact16 is mapped to original -EPROTO to avoid exit collision.",
            "Every other provider result and every provider effect are preserved."],
        full_width_nonzero_never_calls_finish=True,root_checks_delegated_to_original_provider=True,
        nonzero_paths_payload_accesses=0,normal_provider_root_bytes=[160,512],
        frame_scalar_opaque=True,frame_address_provenance_established=False,
        frame_not_modified=True,errno_written_to_raw_frame=False,
        completed_exec_or_error_delivery_inferred_from_admission_zero=False,
        bridge_control_is_not_user_rax=True,
        callers=[
            "The scalar is the actual bridge/terminal control result, not a saved status.",
            "Zero requires prior actual normal-return or completed error-frame delivery. Private exec admission zero is insufficient.",
            "Exact16 retains only the original process-exit control meaning; this entry does not reinterpret arbitrary positive admission statuses.",
            "User errno must already be delivered separately to raw.RAX before a normal bridge zero.",
            "The caller compares returned action16 with full64 equality and sends other nonzero diagnostics to its defined refusal path.",
            "On zero, restore the actual captured frame address to architectural RAX; component status is not a frame pointer.",
            "Original stable disjoint roots, exclusive nonreentrant ownership and finish preconditions remain required."],
        source_only=True,compiler_qualified=False,closed_graph_qualified=False,
        runtime_qualified=False,default_runtime_adopted=False,guest_executions=0,
        generated_subject_executions=0,hardware_publications=0,
        full_linux_acceptance="HOLD")
    return raw,(json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true")
    args=p.parse_args();source,abi=compose()
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status="SOURCE_DERIVED",source_bytes=len(source),source_sha256=sha(source),abi_sha256=sha(abi))))
if __name__=="__main__":main()
