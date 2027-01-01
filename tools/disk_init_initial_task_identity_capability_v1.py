#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep the no-child proof closed after adding boot-owned initial identity."""
from __future__ import annotations
import struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Initial identity capability requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_getrusage_nochild_capability_v1 as retained
import author_initial_task_identity_v1 as identity_author
SCHEMA="heptakernel.disk-init-initial-task-identity-capability.v1"
PREDECESSOR_SHA="e64f03a2d70967075489febe00b2b37a4daa213259ff105db5a0c801f06eb962"
IDENTITY_SOURCE="src/initial_task_identity_v1.hepta"
IDENTITY_SHA="ada6162ddc0935f8aa7b5a3123881f8c7e1193e1b6183b00ddc5d1b7412536f3"
identity,read,sha,Buffer=retained.identity,retained.read,retained.sha,retained.Buffer

class Evaluator(retained.Evaluator):
    def __init__(self,root):
        super().__init__(root)
        functions,exports=retained.parse(root/IDENTITY_SOURCE)
        assert set(exports)==set(identity_author.EXPORTS)
        assert IDENTITY_SOURCE not in self.modules
        self.modules[IDENTITY_SOURCE]=functions
        for name in exports:
            assert name not in self.exports
            self.exports[name]=IDENTITY_SOURCE

def source_binding():
    identity_author.check(ROOT)
    assert identity(Path(retained.__file__).resolve())["sha256"]==PREDECESSOR_SHA
    sources={name:identity(ROOT/name) for name in retained.PINS}
    for name,row in sources.items():assert row["sha256"]==retained.PINS[name],name
    sources[IDENTITY_SOURCE]=identity(ROOT/IDENTITY_SOURCE)
    assert sources[IDENTITY_SOURCE]["sha256"]==IDENTITY_SHA
    results=[]
    for number in (56,57,58,435):
        vm=Evaluator(ROOT)
        raw=[("raw",index) for index in range(160)]
        raw[112:120]=list(struct.pack("<Q",number))
        for offset,value in ((32,0x202),(96,0x40000200),(120,0x40000200),
                             (128,0x43),(136,0x202),(144,0x40002f40),(152,0x3b)):
            raw[offset:offset+8]=list(struct.pack("<Q",value))
        user=[("user",index) for index in range(4096)]
        context=[("context",index) for index in range(122880)]
        context[79280:79312]=[0]*32
        initial_user=list(user);initial_vfs=context[70112:79136]
        selected=vm.call(identity_author.EXPORTS[2],[Buffer(raw)])
        assert selected==0
        old_selected=vm.call("native_disk_init_getrusage_nochild_select_v1",[Buffer(raw)])
        assert old_selected==0
        result=vm.call("native_disk_init_usercopy_frame",[Buffer(raw),Buffer(user),Buffer(context)])
        assert result==0 and retained.word(raw,112)==((-38)&retained.MASK)
        assert context[79280:79312]==[0]*32
        assert context[70112:79136]==initial_vfs and user==initial_user
        exports=[name for name in vm.calls if name in vm.exports]
        assert exports==[identity_author.EXPORTS[2],"native_disk_init_getrusage_nochild_select_v1"]+retained.ROUTE
        terminal="src/x86_linux_vfs_dispatch.hepta:native_linux_vfs_dispatch:unsupported"
        assert vm.blocks.get(terminal)==1
        results.append(dict(number=number,identity_selector_action=selected,getrusage_selector_action=old_selected,
            component_status=result,linux_result=retained.word(raw,112),signed_linux_result=-38,
            external_calls=exports,blocks=vm.blocks,abstract_steps=vm.steps,
            abstract_pure_helpers=sorted(vm.abstract_pure_calls),every_reachable_branch_resolved=True,
            all_six_creation_arguments_arbitrary=True,arbitrary_user_bytes=True,
            arbitrary_resident_vfs_state=True,active_process_state_bytes=32,
            user_data_and_vfs_ownership_state_unchanged=True,actual_target_executions=0))
    return dict(schema=SCHEMA+".source",status="SOURCE_CONTROL_FLOW_CHECK_PASS",
        sources=sources,results=results,creation_numbers=[56,57,58,435],
        identity_selector_delegates_every_creation_number=True,
        frozen_predecessor_evaluator=identity(Path(retained.__file__).resolve()),
        native_subject_calls=0,guest_executions=0,compiler_invocations=0,
        arbitrary_data_branch_acceptance=False,static_model_only=True)

def binding(built):
    """Consume only the already strictly verified complete runtime109 image."""
    import build_disk_init_initial_task_identity_runtime_v1 as composition
    assert built["schema"]==composition.SCHEMA
    assert built["status"]=="BUILT" and built["native_linked_object_count"]==109
    predecessor_row=built["inputs"]["baseline"]
    assert identity(predecessor_row["path"])==predecessor_row
    predecessor=read(predecessor_row["path"])
    assert predecessor["status"]=="BUILT" and predecessor["native_linked_object_count"]==108
    original_row=predecessor["inputs"]["baseline"]
    assert identity(original_row["path"])==original_row and original_row["sha256"]==retained.BASELINE_SHA
    original=read(original_row["path"])
    assert original["status"]=="BUILT" and original["native_linked_object_count"]==105
    old,new=predecessor["inventory_extension"],built["inventory_extension"]
    assert len(old["object_paths"])==len(old["object_sha256"])==108
    assert len(new["object_paths"])==len(new["object_sha256"])==109
    assert new["object_paths"][:108]==old["object_paths"]
    assert new["object_sha256"][:108]==old["object_sha256"]
    objects=[]
    for path,digest in zip(new["object_paths"],new["object_sha256"],strict=True):
        row=identity(path);assert row["sha256"]==digest;objects.append(row)
    current_sources=built["source_inputs"]
    for row in predecessor["source_inputs"].values():
        assert identity(row["path"])==row and current_sources[row["path"]]==row
        mirror=composition.mirror_source(row);current=identity(mirror)
        assert current_sources[str(mirror)]==current
        assert all(current[k]==row[k] for k in ("bytes","sha256"))
    source=source_binding()
    for row in source["sources"].values():assert current_sources[row["path"]]==row
    old_stack=original["proofs"]["syscall_exit_stack_proof"]
    assert old_stack["status"]=="PASS" and old_stack["native_regions"]==105
    for key in ("all_reachable_native_calls_analyzed","all_original_objects_reread"):
        assert old_stack[key] is True
    assert old_stack["explicit_resolved_indirect_callbacks"]==1
    for key in ("unresolved_indirect_calls","recursive_calls","unknown_instructions","unknown_stack_mutations"):
        assert old_stack[key]==0
    assert set(retained.ROUTE)-{"native_vfs_resident_bridge"}<={row["name"] for row in old_stack["functions"]}
    original_resident=retained.resident_body_binding(
        original["executable"]["executable_binding"]["images"][0]["native"],
        old_stack,original["proofs"]["physical_binding"]["symbols"])
    stack=built["proofs"]["syscall_stack_proof"]
    assert stack["status"]=="PASS" and stack["native_regions"]==109
    assert stack["getrusage_component_full64_zero_required"] is True
    assert stack["identity_status_full64_zero_required"] is True
    assert stack["callback"]["bridge_export"]=="native_disk_init_usercopy_frame"
    bound=built["executable"]["executable_binding"]
    assert bound["total_native_object_count"]==109 and bound["original_native_objects_unchanged"]==108
    assert bound["appended_native_objects"]==1
    assert bound["complete_added_getrusage_text_and_metadata_bound"] is True
    assert bound["complete_initial_identity_text_and_metadata_bound"] is True
    assert bound["full_native_placement_reverified"] is True
    current_resident=retained.resident_body_binding(bound["images"][0]["native"],stack,
        built["proofs"]["physical_binding"]["symbols"])
    identity_object=bound["images"][0]["native"][108]
    assert set(identity_object["exports"])==set(identity_author.EXPORTS)
    assert identity_object["relocations"]==[]
    assert identity_object["object_sha256"]==built["provider_binding"]["initial_identity_provider"]["object_sha256"]
    assert identity(predecessor_row["path"])==predecessor_row and identity(original_row["path"])==original_row
    return dict(schema=SCHEMA,status="BOUND",retained_runtime108_report=predecessor_row,
        original_runtime105_report=original_row,runtime_image=built["executable"]["image"],
        retained_source_files_reread=len(predecessor["source_inputs"]),complete_native_objects=objects,
        original_objects=108,added_objects=1,source_control_flow=source,
        resolved_indirect_callbacks=1,unresolved_indirect_calls=0,
        complete_original_callback_graph_retained=True,original_resident_internal_body=original_resident,
        current_resident_internal_body=current_resident,identity_external_relocations=0,
        creation_requests_reach_actual_unsupported_block=True,component_status=0,
        raw_linux_result=(-38)&retained.MASK,empty_child_set_depends_on_this_finite_closed_graph=True,
        general_task_creation_or_child_lifecycle_qualified=False,requires_strict_composition_verification=True,
        native_subject_calls=0,guest_executions=0,compiler_invocations=0,full_linux_acceptance="HOLD")

def verify(path):
    import build_disk_init_initial_task_identity_runtime_v1 as composition
    return binding(composition.verify(path))

if __name__=="__main__":
    import argparse,json
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report",type=Path);parser.add_argument("--check-sources",action="store_true")
    args=parser.parse_args()
    assert bool(args.build_report)!=args.check_sources
    print(json.dumps(source_binding() if args.check_sources else verify(args.build_report),sort_keys=True))
