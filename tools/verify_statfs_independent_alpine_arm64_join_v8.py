#!/usr/bin/env python3
"""Join the unchanged 39-profile inventory to one independent A64 original-C witness."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

PINS={
 "v6":"7edd6bc47c0f65d502a69265246d846f3ded359dce8455ef33600e17715ab41c",
 "v7":"d35c28fa9e11219a0931b4449e97976cfa1c4307d337e7ba0cec92b967e15b71",
 "layout":"a1fd3ec6dd4fb89fd93bc312fa64a912ad1ef7a034fd46ba45354bd6a328b1d2",
 "dependencies":"3b9ea514291aefdeb45e5623d3060188f87c680852bca10da49bdd61b5bbf89b",
 "new_witness":"b21b44f024ce20114004258342f9c8d91a5f20e569b62c1dfec3a6857fd46752",
 "archive_manifest":"2326ee72ca9bc07f9e1ef6f85d89bd4bb722c4cb68f71c9677643a2deab9f7af",
 "alpine":"b2f1dffa639afa28168b650159968b3313553cd5df56f22a2a0965657c769860",
 "prior_ppc":"a3638d739b3f7c0ffeb04da480b0129e8d2f2ec9aa49550172fb006087d0aa66",
 "v29":"70244fe158b4db3eb3cc97147e2753b58c3210321efb0156170ae146745e860d"}
NEW_REF="3e57d2c393787f10e663a4bf93e5a408a4d000ce"
NEW_BLOB="c551bb5d0aee4fef886aeb91a72df4eefa9aa853"
ARCHIVE_BLOB="f8e8d2347865e327d1168bb86420c30f02e19845"


def require(ok,msg):
    if not ok:raise ValueError(msg)


def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}


def audit(paths):
    evidence={};ids={}
    for n,p in paths.items():
        b=p.read_bytes();i=identity(b);require(i["sha256"]==PINS[n],"fixed "+n+" receipt differs")
        evidence[n]=json.loads(b);ids[n]=i
    v6=evidence["v6"];v7=evidence["v7"];layout=evidence["layout"];w=evidence["new_witness"]
    require(ids["new_witness"]["git_blob_sha1"]==NEW_BLOB and ids["archive_manifest"]["git_blob_sha1"]==ARCHIVE_BLOB,
            "fixed remote artifact blob differs")
    all_profiles=set(layout["profiles"]);direct=set(v6["direct_original_C_subset_targets"])
    wire=set(v6["wire_only_targets"]);hold=set(v6["remaining_target_C_behavior_HOLD"])
    require(len(all_profiles)==39 and len(direct)==24 and len(wire)==2 and len(hold)==13
            and not(direct&wire or direct&hold or wire&hold) and direct|wire|hold==all_profiles,
            "old 39 profile partition differs")
    require(set(v7["target_availability"])==hold
            and v7["unchanged_direct_original_C_subset_count"]==24
            and v7["unchanged_wire_only_count"]==2 and v7["actual_remaining_exact_HOLD_count"]==13,
            "old fixed package availability differs")
    old_a=v7["target_availability"]["arm64"]
    require(old_a=={"budget":15728640,"bytes":16661520,
                    "status":"HOLD_ORIGINAL_TOOL_ALONE_EXCEEDS_STAGE_BUDGET"},"old ARM64 tool HOLD differs")
    require(w["profile"]=="arm64" and w["status"]=="PASS_AARCH64_ORIGINAL_C_COPIED_RAW120_IN_INDEPENDENT_ALPINE_STATIC_PROFILE"
            and not w.get("inventory_complete",False) and w["physical_target_hia"]=="HOLD",
            "new AArch64 profile status differs")
    require(w["layout_inventory_sha256"]==PINS["layout"] and w["layout_dependencies_sha256"]==PINS["dependencies"],
            "new profile is not fixed previous AArch64 layout")
    require(w["actual_C_target_compiler"]["sha256"]==layout["profiles"]["arm64"]["compiler_sha256"],
            "actual AArch64 compiler differs")
    fields=layout["profiles"]["arm64"]["values"]
    require(fields["statfs_size"]==fields["statfs64_size"]==120,"prior raw native layouts differ")
    aw=evidence["alpine"]
    require(w["alpine_receipt"]==PINS["alpine"] and w["signed_qemu_binary"]==aw["signed_package"]["binary"]
            and aw["static_ELF64_x86_64"] and aw["ELF_interpreter"] is None and aw["DT_NEEDED"]==[]
            and w["old_exact_qemu_budget_HOLD_unchanged"] and w["peak_complete_stage_bytes_before_receipt"]<=w["budget"]==15728640,
            "wrong separate signed emulator or budget")
    require(w["prior_joint_v29_receipt"]==PINS["v29"] and w["x64_joint_provider"]==evidence["v29"]["provider"],
            "prior existing x64 object provider changed")
    pp=evidence["prior_ppc"]
    require(w["exact_ppc_prior_corpus_receipt"]==PINS["prior_ppc"] and w["full_original_rows"]==673
            and w["cases_each_x64_provider"]==1346 and w["guards"]==24 and w["raw_spare_or_padding_nonzero"]==557
            and w["transcript_sha256"]==pp["transcript_sha256"]
            and w["actual_original_target_C_modes_per_row"]==2 and w["two_cold_C_original_results_exact"],
            "original complete anonymous corpus scope differs")
    re=w["original_target_replay"]
    require({n:v["rc"] for n,v in re["originals"].items()}=={"O0":0,"O2":0,"O2_negative":2},
            "actual original C result or negative differs")
    for n in ("positive","negative"):
        require(re["fixtures"][n]["payload"]==pp["fixture_objects"]["m0_"+n]["payload"],
                "original corpus actual data payload differs")
    require(len(evidence["dependencies"])==len(re["restored_exact_header_map"])==12,
            "AArch64 header closure denominator differs")
    for row in evidence["dependencies"]:
        require(re["restored_exact_header_map"][row["installed_path"]]["sha256"]==row["installed_sha256"],
                "AArch64 recovered original installed header differs")
    members=evidence["archive_manifest"]["members"]
    for n,v in re["originals"].items():
        require(members["cold_both/"+n]==v["binary"] and members["cold_both/"+n+".o"]==v["caller"],
                "archived original C target artifact differs")
    require(members["receipt.json"]==ids["new_witness"],"archive receipt differs")
    expanded=direct|{"arm64"};remain=hold-{"arm64"}
    require(len(expanded)==25 and len(wire)==2 and len(remain)==12 and expanded|wire|remain==all_profiles,
            "new independent partition differs")
    return {"status":"PASS_SEPARATE_SIGNED_ALPINE_AARCH64_ORIGINAL_C_SUBSET_WITNESS_JOIN",
            "fixed_original_39_profile_inventory":ids["layout"],
            "unchanged_old_v6_direct_targets":sorted(direct),"unchanged_old_v6_wire_targets":sorted(wire),
            "unchanged_old_fixed_package_HOLD_targets":sorted(hold),"unchanged_old_fixed_package_arm64_HOLD":old_a,
            "independent_expanded_original_C_subset_targets":sorted(expanded),
            "independent_wire_only_targets":sorted(wire),"independent_remaining_HOLD_targets":sorted(remain),
            "independent_partition_counts":{"direct_original_C_subset":25,"wire_only":2,"remaining_HOLD":12},
            "old_original_package_partition_counts":{"direct_original_C_subset":24,"wire_only":2,"remaining_HOLD":13},
            "new_independent_arm64_witness":{"remote_abi_commit":NEW_REF,"receipt_blob":NEW_BLOB,
              "receipt":ids["new_witness"],"archive_manifest":ids["archive_manifest"],
              "emulator":"official signed Alpine v3.22 qemu-aarch64 static PIE 10.0.0-r1",
              "original_target_modi":2,"original_rows":673,"actual_original_C_outcomes":{"O0":0,"O2":0,"O2_negative":2},
              "physical_target_HIA":"HOLD","new_HIA_exports":0},
            "fixed_inputs":ids,"full_rewrite_complete":False,"inventory_complete":False,
            "physical_target_hia":"HOLD",
            "scope":"one independent original-C subset witness with anonymous copied native/statfs64 values only. No actual FS or kernel operations, no physical HIA, no old exact QEMU gate alteration."}


def main():
    p=argparse.ArgumentParser()
    for n in PINS:p.add_argument("--"+n.replace("_","-"),type=Path,required=True)
    p.add_argument("--expected",type=Path)
    a=p.parse_args()
    try:
        result=(json.dumps(audit({n:getattr(a,n) for n in PINS}),sort_keys=True,indent=2)+"\n").encode()
        if a.expected:require(a.expected.read_bytes()==result,"exact receipt differs")
    except (ValueError,KeyError,TypeError,OSError) as e:
        print("independent join rejected: "+str(e),file=sys.stderr);return 1
    sys.stdout.buffer.write(result);return 0

if __name__=="__main__":sys.exit(main())
