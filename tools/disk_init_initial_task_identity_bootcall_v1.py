#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact runtime108 bootcall proof with explicit 108-to-109 inventory."""
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Initial identity runtime109 bootcall retention requires assertions')

def retained_bootcall_aggregate(before, after):
    """Preserve original contracts while admitting fully rebound text addresses.

    Both aggregates must come from bootcall.bind_image on their respective
    complete images. A larger boot observer can move every retained function;
    text bases, exported addresses and resolved calls are image coordinates,
    not immutable object identity. bind_image has already checked every byte
    and relocation against the original objects in each image.
    """
    assert set(before) == set(after)
    assert before["object_inventory_count"] == 108 and after["object_inventory_count"] == 109
    changed = {"object_inventory_count", "input_sha256", "callers"}
    for field in set(before) - changed:
        assert before[field] == after[field], ("changed bootcall contract", field)
    old_callers, new_callers = before["callers"], after["callers"]
    assert len(old_callers) == len(new_callers) == before["contributing_objects"]
    assert len({row["path"] for row in old_callers}) == len(old_callers)
    image_fields = {"text_base", "exports", "relocations", "loaded_text_sha256"}
    target_addresses = ({}, {})
    moves, sites = [], 0
    for old, new in zip(old_callers, new_callers, strict=True):
        assert set(old) == set(new)
        for field in set(old) - image_fields:
            assert old[field] == new[field], ("changed bootcall object", old["path"], field)
        assert set(old["exports"]) == set(new["exports"])
        for name in old["exports"]:
            offset = old["exports"][name] - old["text_base"]
            assert 0 <= offset < old["text_bytes"]
            assert new["exports"][name] - new["text_base"] == offset, ("moved export in object", name)
        assert len(old["relocations"]) == len(new["relocations"])
        for left, right in zip(old["relocations"], new["relocations"], strict=True):
            assert set(left) == set(right) == {"offset", "target", "address", "displacement"}
            assert (left["offset"], left["target"]) == (right["offset"], right["target"])
            for side, caller, relocation in ((0, old, left), (1, new, right)):
                at = relocation["offset"]
                assert 1 <= at and at + 4 <= caller["text_bytes"]
                assert relocation["displacement"] == relocation["address"] - caller["text_base"] - at - 4
                assert -(1 << 31) <= relocation["displacement"] < (1 << 31)
                target, address = relocation["target"], relocation["address"]
                assert target_addresses[side].setdefault(target, address) == address
            sites += 1
        moves.append(dict(path=old["path"], object_sha256=old["object_sha256"],
                          previous_text_base=old["text_base"], current_text_base=new["text_base"],
                          address_delta=new["text_base"] - old["text_base"]))
    assert sites == before["external_call_sites"]
    assert set(target_addresses[0]) == set(target_addresses[1])
    return dict(schema="heptakernel.disk-init-initial-task-identity-retained-bootcall.v1", status="BOUND",
                retained_callers=len(moves), retained_external_call_sites=sites,
                complete_original_objects_and_metadata_preserved=True,
                original_export_offsets_preserved=True, original_call_sites_and_targets_preserved=True,
                both_images_fully_rebound=True, caller_addresses=moves,
                provider_addresses={name: dict(previous=target_addresses[0][name],
                                               current=target_addresses[1][name])
                                    for name in sorted(target_addresses[0])})
