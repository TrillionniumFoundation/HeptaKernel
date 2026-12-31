#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the prepared shared-VM coordinator without compiling or executing it."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Source derivation requires assertions")
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/disk_init_prepared_shared_vm_coordinator_v1.hepta"
ABI = ROOT / "compatibility/disk-init-prepared-shared-vm-coordinator-v1-abi.json"
CONTRACT = ROOT / "compatibility/disk-init-prepared-shared-vm-coordinator-v1-contract.json"
BASE = "src/disk_init_shared_vm_coordinator.hepta"
BASE_ABI = "compatibility/disk-init-shared-vm-coordinator-abi.json"
BASE_WIRE = "compatibility/disk-init-shared-vm-coordinator-contract.json"
SHARED = "compatibility/disk-init-shared-vm-v2.json"
PREPARE = "src/disk_init_brk_prepare_v1.hepta"
PREPARE_ABI = "compatibility/disk-init-brk-prepare-v1-abi.json"
PROFILE = "hepta.hia.program.vmviews.v1"
CAPTURE_EXPORT = "native_disk_init_brk_prepare_capture_v1"
PREPARE_EXPORT = "native_disk_init_brk_prepare_v1"
CAPTURE_SOURCE = "src/disk_init_brk_prepare_capture_v1.hepta"
CAPTURE_ABI = "compatibility/disk-init-brk-prepare-capture-v1-abi.json"
CAPTURE_PINS = {
    CAPTURE_SOURCE: "ebcf9db1e017c0b351f994b81641715ff38235b81d0c82d8aa19422c71a9e72f",
    CAPTURE_ABI: "473b8d7e775286d275aec6a587d0b88b8eee0286135f715d310f28892b3089b3",
}
PINS = {
    BASE: "34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba",
    BASE_ABI: "2ce38e26d6ad2840cab193d1570dae65783cc46465d17cab1c27045d0680c1ad",
    BASE_WIRE: "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c",
    SHARED: "da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a",
    PREPARE: "3c42a600436a410e07ffc140a1b793e23cfd7a3fda8e55429a13f5d9b9a85da5",
    PREPARE_ABI: "e06733d9a2dc28919d3377b9d69b20f04610dbc302dd1e5603bf2fd682344558",
}
RENAMES = {
    "native_disk_init_shared_anon_init": "native_disk_init_prepared_shared_anon_init_v1",
    "native_disk_init_shared_anon_syscall": "native_disk_init_prepared_shared_anon_syscall_v1",
    "native_disk_init_brk_syscall": "native_disk_init_prepared_brk_syscall_v1",
}
TYPE_CODES = {"readbuf": 6, "mutbuf": 7, "u64": 1, "u32": 3}
EFFECT_BITS = {"privilege": 16, "read": 2, "write": 4, "trap": 8}
PREPARE_MAGIC = int.from_bytes(b"HIABRQ01", "little")

OLD_PLAN_BLOCK = r'''block plan(native_disk_init_brk_syscall__plan__pool:readbuf,native_disk_init_brk_syscall__plan__claim:readbuf,native_disk_init_brk_syscall__plan__context:mutbuf)
  route_v654:u64 = call(native_disk_init_brk_syscall__plan__context) {"function":"bc_receipt_begin"}
  route_v655:u64 = call(native_disk_init_brk_syscall__plan__context) {"function":"bc_plan"}
  route_v656:u64 = const() {"value":0}
  route_v657:bool = compare.eq(route_v655,route_v656)
  branch route_v657 decision(native_disk_init_brk_syscall__plan__pool,native_disk_init_brk_syscall__plan__claim,native_disk_init_brk_syscall__plan__context) internal(native_disk_init_brk_syscall__plan__context)
'''
NEW_PLAN_BLOCK = r'''block plan(native_disk_init_brk_syscall__plan__pool:readbuf,native_disk_init_brk_syscall__plan__claim:readbuf,native_disk_init_brk_syscall__plan__context:mutbuf)
  prepared_status:u64 = call(native_disk_init_brk_syscall__plan__context) {"function":"bc_plan"}
  prepared_zero:u64 = const() {"value":0}
  prepared_ok:bool = compare.eq(prepared_status,prepared_zero)
  branch prepared_ok prepared_header(native_disk_init_brk_syscall__plan__pool,native_disk_init_brk_syscall__plan__claim,native_disk_init_brk_syscall__plan__context) prepared_private(prepared_status)
block prepared_header(prepared_header_pool:readbuf,prepared_header_claim:readbuf,prepared_header_context:mutbuf)
  prepared_magic_at:u64 = const() {"value":1584}
  prepared_magic:u64 = call(prepared_header_context,prepared_magic_at) {"function":"ac_work_read"}
  prepared_magic_expected:u64 = const() {"value":@PREPARE_MAGIC@}
  prepared_magic_ok:bool = compare.eq(prepared_magic,prepared_magic_expected)
  prepared_disposition_at:u64 = const() {"value":1592}
  prepared_disposition:u64 = call(prepared_header_context,prepared_disposition_at) {"function":"ac_work_read"}
  prepared_disposition_max:u64 = const() {"value":2}
  prepared_disposition_ok:bool = compare.le(prepared_disposition,prepared_disposition_max)
  prepared_old_at:u64 = const() {"value":1600}
  prepared_old:u64 = call(prepared_header_context,prepared_old_at) {"function":"ac_work_read"}
  prepared_current_at:u64 = const() {"value":784}
  prepared_current:u64 = call(prepared_header_context,prepared_current_at) {"function":"ac_work_read"}
  prepared_old_ok:bool = compare.eq(prepared_old,prepared_current)
  prepared_requested_at:u64 = const() {"value":1608}
  prepared_requested:u64 = call(prepared_header_context,prepared_requested_at) {"function":"ac_work_read"}
  prepared_live_at:u64 = const() {"value":400}
  prepared_live:u64 = call(prepared_header_context,prepared_live_at) {"function":"ac_work_read"}
  prepared_requested_ok:bool = compare.eq(prepared_requested,prepared_live)
  prepared_header_left:bool = bool.and(prepared_magic_ok,prepared_disposition_ok)
  prepared_header_right:bool = bool.and(prepared_old_ok,prepared_requested_ok)
  prepared_header_valid:bool = bool.and(prepared_header_left,prepared_header_right)
  branch prepared_header_valid prepared_disposition(prepared_header_pool,prepared_header_claim,prepared_header_context,prepared_disposition,prepared_old) prepared_bad_reply()
block prepared_disposition(prepared_dispatch_pool:readbuf,prepared_dispatch_claim:readbuf,prepared_dispatch_context:mutbuf,prepared_dispatch_value:u64,prepared_dispatch_old:u64)
  prepared_ready_value:u64 = const() {"value":0}
  prepared_ready:bool = compare.eq(prepared_dispatch_value,prepared_ready_value)
  branch prepared_ready prepared_install(prepared_dispatch_pool,prepared_dispatch_claim,prepared_dispatch_context) prepared_old_break(prepared_dispatch_old)
block prepared_install(prepared_install_pool:readbuf,prepared_install_claim:readbuf,prepared_install_context:mutbuf)
  prepared_copied:u64 = call(prepared_install_context) {"function":"bc_install_prepared_plan"}
  prepared_receipt:u64 = call(prepared_install_context) {"function":"bc_receipt_begin"}
  jump decision(prepared_install_pool,prepared_install_claim,prepared_install_context)
block prepared_old_break(prepared_return_old:u64)
  ret(prepared_return_old)
block prepared_private(prepared_private_status:u64)
  ret(prepared_private_status)
block prepared_bad_reply()
  prepared_integrity:u64 = const() {"value":18446744073709551611}
  ret(prepared_integrity)
'''.replace("@PREPARE_MAGIC@", str(PREPARE_MAGIC))
NEW_BC_PLAN = r'''fn bc_plan(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  capture_status:u64 = call(context) {"function":"native_disk_init_brk_prepare_capture_v1"}
  capture_zero:u64 = const() {"value":0}
  capture_ok:bool = compare.eq(capture_status,capture_zero)
  branch capture_ok prepare(context) returned(capture_status)
block prepare(preparation_context:mutbuf)
  preparation_request_at:usize = const() {"value":1408}
  preparation_request_bytes:usize = const() {"value":168}
  preparation_state_at:usize = const() {"value":752}
  preparation_state_bytes:usize = const() {"value":64}
  preparation_output_at:usize = const() {"value":1584}
  preparation_output_bytes:usize = const() {"value":160}
  preparation_request:readbuf = borrow.read_range(preparation_context,preparation_request_at,preparation_request_bytes)
  preparation_state:readbuf = borrow.read_range(preparation_context,preparation_state_at,preparation_state_bytes)
  preparation_output:mutbuf = borrow.mut_range(preparation_context,preparation_output_at,preparation_output_bytes)
  preparation_status:u64 = call(preparation_request,preparation_state,preparation_output) {"function":"native_disk_init_brk_prepare_v1"}
  _ = loan.end(preparation_output)
  _ = loan.end(preparation_state)
  _ = loan.end(preparation_request)
  ret(preparation_status)
block returned(returned_status:u64)
  ret(returned_status)
end
'''
INSTALL_PLAN = r'''fn bc_install_prepared_plan(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  install_source_at:usize = const() {"value":1616}
  install_source_bytes:usize = const() {"value":128}
  install_target_at:usize = const() {"value":816}
  install_target_bytes:usize = const() {"value":128}
  install_source:readbuf = borrow.read_range(context,install_source_at,install_source_bytes)
  install_target:mutbuf = borrow.mut_range(context,install_target_at,install_target_bytes)
  installed:u64 = call(install_source,install_target) {"function":"ac_copy"}
  _ = loan.end(install_target)
  _ = loan.end(install_source)
  ret(installed)
end
'''


def sha(raw):
    return hashlib.sha256(raw.encode() if isinstance(raw, str) else raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def body_map(raw):
    text = raw.decode() if isinstance(raw, bytes) else raw
    matches = list(re.finditer(r"^fn (\w+)\([\s\S]*?^end\n", text, re.M))
    result = {m[1]: m[0] for m in matches}
    assert len(result) == len(matches) == len(re.findall(r"^fn ", text, re.M))
    assert matches and text[matches[0].start():] == "".join(result.values())
    return text[:matches[0].start()], result


def definition_name(body, old, new):
    prefix = "fn " + old + "("
    assert body.startswith(prefix)
    return "fn " + new + "(" + body[len(prefix):]


def pinned_inputs():
    assert set(CAPTURE_PINS) == {CAPTURE_SOURCE, CAPTURE_ABI}, "capture provider must be frozen"
    result = {}
    for path, expected in {**PINS, **CAPTURE_PINS}.items():
        raw = (ROOT / path).read_bytes()
        assert sha(raw) == expected, (path, "source identity changed")
        result[path] = raw
    return result


def import_rows(header):
    result = {}
    for match in re.finditer(
        r"^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$", header, re.M
    ):
        name, parameters, result_type, effects = match.groups()
        assert name not in result
        result[name] = dict(parameters=parameters.split(",") if parameters else [],
                            result=result_type, effects=effects.split(",") if effects else [])
    assert len(result) == len(re.findall(r"^import ", header, re.M))
    return result


def declaration(source, imports, originals, current, inputs, inverse):
    calls = re.findall(r'"function":"([^"]+)"', source)
    import_metadata = {
        name: dict(parameters=[TYPE_CODES[p] for p in spec["parameters"]],
                   result=TYPE_CODES[spec["result"]],
                   effects=sum(EFFECT_BITS[e] for e in spec["effects"]),
                   call_sites=calls.count(name))
        for name, spec in imports.items()
    }
    assert all(v["call_sites"] for v in import_metadata.values())
    output_names = {RENAMES.get(name, name) for name in originals} | {"bc_install_prepared_plan"}
    assert set(calls) <= output_names | set(imports)
    unchanged, renamed, adapted = [], [], []
    for old_name, old_body in originals.items():
        name = RENAMES.get(old_name, old_name)
        body = current[name]
        row = dict(source_function=old_name, output_function=name,
                   source_sha256=sha(old_body), output_sha256=sha(body))
        if body == old_body:
            unchanged.append(row)
        elif old_name in RENAMES and body == definition_name(old_body, old_name, name):
            renamed.append(row)
        else:
            adapted.append(row)
    assert len(unchanged) == 60 and len(renamed) == len(adapted) == 2
    assert {x["source_function"] for x in adapted} == {"bc_plan", "native_disk_init_brk_syscall"}
    assert len(imports) == 11 and sum(v["call_sites"] for v in import_metadata.values()) == 19
    exports = {name: dict(parameters=[6, 6, 7], result=1, effects=30, call_sites=0)
               for name in RENAMES.values()}
    return dict(
        schema="heptakernel.disk-init-prepared-shared-vm-coordinator-v1.abi.v1",
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source),
        profile=PROFILE, exports=dict(zip(("init", "anonymous_syscall", "brk_syscall"), RENAMES.values())),
        parameters=["readbuf", "readbuf", "mutbuf"], root_bytes=[12288, 12288, 40960],
        result="u64", effects=["privilege", "read", "write", "trap"], machine_argument_words=6,
        metadata=dict(section=".hia.vabi", magic="HIAVMW01", contract=3, record_bytes=320,
                      records=14, imports=import_metadata, exports=exports, external_calls=19),
        source_lineage=dict(
            base_source=dict(path=BASE, sha256=sha(inputs[BASE])),
            base_abi=dict(path=BASE_ABI, sha256=sha(inputs[BASE_ABI])),
            full_source_inverse=inverse,
            unchanged_original_functions=unchanged,
            definition_only_renamed_functions=renamed,
            adapted_original_functions=adapted,
            added_functions=[dict(name="bc_install_prepared_plan", sha256=sha(INSTALL_PLAN))],
            total_original_functions=64, total_functions=65,
        ),
        imported_provider_contracts={
            CAPTURE_EXPORT: dict(source=CAPTURE_SOURCE, abi=CAPTURE_ABI,
                source_sha256=CAPTURE_PINS[CAPTURE_SOURCE], abi_sha256=CAPTURE_PINS[CAPTURE_ABI],
                parameters=["mutbuf"], root_bytes=[40960], machine_argument_words=2,
                result="u64", effects=["read", "write", "trap"]),
            PREPARE_EXPORT: dict(source=PREPARE, abi=PREPARE_ABI,
                source_sha256=PINS[PREPARE], abi_sha256=PINS[PREPARE_ABI],
                parameters=["readbuf", "readbuf", "mutbuf"], root_bytes=[168, 64, 160],
                machine_argument_words=6, result="u64", effects=["read", "write", "trap"]),
        },
        input_identities={path: dict(bytes=len(raw), sha256=sha(raw)) for path, raw in inputs.items()},
        qualification=dict(status="SOURCE_DERIVED_NOT_NATIVE_QUALIFIED", native_compilation=False,
            native_subject_calls=0, privileged_executions=0, guest_executions=0,
            final_stack_qualified=False, runtime_route_installed=False, default_runtime_adopted=False,
            full_linux_acceptance="HOLD"),
    )


def wire_contract(abi, inputs):
    base = json.loads(inputs[BASE_WIRE])
    context = dict(base["context"])
    context.update(protected_policy=[1280, 128], preparation_request=[1408, 168],
                   preparation_alignment_gap=[1576, 8], preparation_output=[1584, 160],
                   remaining_reserved_gap=[1744, 304])
    return dict(
        schema="heptakernel.disk-init-prepared-shared-vm-coordinator-v1.contract.v1",
        status="SOURCE_DERIVED_NOT_ACTIVATED", source=abi["source"], source_sha256=abi["source_sha256"],
        base_contract=dict(path=BASE_WIRE, sha256=PINS[BASE_WIRE]),
        shared_contract=dict(path=SHARED, sha256=PINS[SHARED]),
        exports=abi["exports"], context=context,
        argument_schemas={
            "public_coordinator": dict(parameters=["readbuf", "readbuf", "mutbuf"],
                roots=[12288, 12288, 40960], machine_words=6, result="full u64"),
            "capture": dict(export=CAPTURE_EXPORT, parameters=["mutbuf"], roots=[40960],
                machine_words=2, result="full u64", requested_offset=400),
            "prepare": dict(export=PREPARE_EXPORT,
                parameters=["readbuf", "readbuf", "mutbuf"], roots=[168, 64, 160],
                machine_words=6, result="full u64"),
            "policy_boot": dict(export="native_disk_init_brk_policy_boot_v1",
                parameters=["readbuf", "mutbuf"], roots=["accepted immutable ELF prefix", 128],
                machine_words=4, called_by_this_coordinator=False),
        },
        root_binding=dict(
            context_bytes=40960, context_offset_within_system=0,
            pool_offset_within_system=40960, pool_bytes=12288,
            claim_offset_within_system=53312, claim_bytes=12288,
            all_new_regions_relative_to_context=True, context_extended=False,
            final_physical_pointer_identity_and_custody_required=True,
            final_image_geometry_qualified=False,
            fs_owner_and_adapter_unmodified_by_this_source=True,
            fs_nonoverlap_requires_actual_final_root_binding=True),
        preparation_order=[
            "Preserve original root/configuration/combined-ownership/live-state/active-table/phase/nr12 admission.",
            "Capture protected policy, current state, and the already captured full-u64 request.",
            "Propagate every nonzero capture status at full u64 before prepare or receipt mutation.",
            "Borrow disjoint request168, state64, output160; call the frozen preparation provider.",
            "End every preparation loan before using the parent context.",
            "Propagate every nonzero preparation status at full u64 before output interpretation or receipt mutation.",
            "Validate output magic, disposition in0..2, old break against state+32 and request against context+400.",
            "Disposition1/2 returns validated old break without reading or copying any plan bytes.",
            "Only disposition0 copies the complete new128-byte plan after ending all preparation loans.",
            "Only then begin the old backend receipt and enter the preserved decision/backend sequence.",
        ],
        policy_refusal=dict(
            dispositions=[1, 2], result="validated preparation old break",
            original_plan_unchanged=True, original_backend_receipt_unchanged=True,
            finish_calls=0, allocator_calls=0, zero_calls=0, publisher_calls=0,
            preparation_output_plan_unread=True, backend_receipt_remains_historical=True,
            immutable_pool_and_claim_unchanged=True, official_state_and_owners_unchanged=True),
        private_failures=dict(
            capture_and_prepare="exact nonzero u64 forwarded, including low32-zero statuses",
            malformed_success_header="full-u64 -EIO",
            linux_errno_published=False, canonical_state_unchanged=True,
            original_plan_unchanged=True, backend_receipt_unchanged=True,
            capture_scratch_may_change_on_later_prepare_failure=True,
            caller_must_classify_private_result_before_frame_conversion=True),
        plan_ready=dict(
            target_committed_by_prepare=False, original_plan_decision_still_required=True,
            original_receipt_and_backend_paths_preserved=True),
        custody=[
            "Caller binds the exact protected context allocation to the sole admitted process and captured frame.",
            "In-band identity equality is a stale-record check, not current-task authentication.",
            "One nonreentrant BSP holds coherent policy/mm/state ownership across capture, prepare, and commit.",
            "No IRQ/NMI/task switch, other processor, or external writer changes any borrowed state.",
            "All roots and the entire transitive active stack are resident, stable, correctly sized, and disjoint as required.",
            "Original publication-before-official-commit ordering and fail-stop obligations remain unchanged.",
        ],
        coupled_runtime_activation={
            "configuration": "HKVMC002/version2 plus an authenticated same-image policy bootstrap",
            "init_and_anonymous_syscalls": "this versioned shared coordinator, not the v1 single-book owner",
            "occupancy": "native_disk_init_combined_ownership over six retained frames and both books",
            "publisher": "src/disk_init_brk_publish.hepta with its complete legacy and heap modes",
            "zero": "unchanged real src/disk_init_arena_anon_zero.hepta",
            "pmm": "unchanged real PMM operations after complete combined-owner admissions",
            "usercopy_plan": "src/disk_init_shared_usercopy_plan.hepta / HKUCP002",
            "usercopy_transfer": "src/disk_init_shared_usercopy_transfer.hepta / HKUCP002",
            "epoch": "anonymous_generation + (heap_generation - 1), checked before addition",
            "frame": "separately bound syscall12 route with full-u64 private failure classification",
            "final_image": "new complete object/import/metadata/transport/stack proof and independent shared-v2 guest oracle",
        },
        unchanged_stack_budgets=dict(boot=65536, fault=16384, syscall=262144, irq=262144),
        scope=dict(source_derivation_only=True, new_ordinary_exports_executed=0,
            native_compilation=False, native_linking=False, actual_physical_zeroing=False,
            actual_mapping_or_tlb_qualified=False, syscall12_installed=False,
            default_runtime_adopted=False, immutable_singleton_infinity_policy_only=True,
            finite_limit_mutation_integrated=False, full_linux_acceptance="HOLD"),
    )


def compose():
    inputs = pinned_inputs()
    header, original = body_map(inputs[BASE])
    assert len(original) == 64
    expected_old = "exports(" + ",".join(RENAMES) + ")\n"
    expected_new = "exports(" + ",".join(RENAMES.values()) + ")\n"
    assert header.count(expected_old) == 1
    new_header = header.replace(expected_old, expected_new)
    old_import = "import native_disk_init_brk_plan(readbuf,mutbuf,u64) -> (u64) effects(read,write,trap)\n"
    finish_import = "import native_disk_init_brk_finish(mutbuf,readbuf,u64) -> (u64) effects(read,write,trap)\n"
    assert new_header.count(old_import) == new_header.count(finish_import) == 1
    new_header = new_header.replace(old_import, "")
    added_imports = (
        "import " + CAPTURE_EXPORT + "(mutbuf) -> (u64) effects(read,write,trap)\n"
        "import " + PREPARE_EXPORT + "(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
    )
    new_header += added_imports
    current = {}
    for old_name, body in original.items():
        new_name = RENAMES.get(old_name, old_name)
        changed = body
        if old_name == "bc_plan":
            changed = NEW_BC_PLAN
        elif old_name == "native_disk_init_brk_syscall":
            assert body.count(OLD_PLAN_BLOCK) == 1
            changed = body.replace(OLD_PLAN_BLOCK, NEW_PLAN_BLOCK)
        if old_name in RENAMES:
            changed = definition_name(changed, old_name, new_name)
        current[new_name] = changed
    assert "bc_install_prepared_plan" not in current
    current["bc_install_prepared_plan"] = INSTALL_PLAN
    source = new_header + "".join(current.values())
    assert source.endswith("\n") and "\r" not in source
    assert all(line.strip() for line in source.splitlines())
    checked_header, checked_bodies = body_map(source)
    assert checked_header == new_header and checked_bodies == current
    assert checked_header.endswith(added_imports)
    inverse_header = checked_header[:-len(added_imports)]
    assert inverse_header.count(expected_new) == inverse_header.count(finish_import) == 1
    inverse_header = inverse_header.replace(expected_new, expected_old)
    inverse_header = inverse_header.replace(finish_import, old_import + finish_import)
    assert inverse_header == header
    restored = {}
    assert current["bc_install_prepared_plan"] == INSTALL_PLAN
    for old_name in original:
        name = RENAMES.get(old_name, old_name)
        body = current[name]
        if old_name in RENAMES:
            body = definition_name(body, name, old_name)
        if old_name == "bc_plan":
            assert body == NEW_BC_PLAN
            body = original[old_name]
        elif old_name == "native_disk_init_brk_syscall":
            assert body.count(NEW_PLAN_BLOCK) == 1
            body = body.replace(NEW_PLAN_BLOCK, OLD_PLAN_BLOCK)
        restored[old_name] = body
    inverse_raw = inverse_header + "".join(restored.values())
    assert inverse_raw.encode() == inputs[BASE], "full original source inverse failed"
    capture_source = inputs[CAPTURE_SOURCE].decode()
    assert capture_source.startswith("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n")
    assert ("exports(" + CAPTURE_EXPORT + ")\n") in capture_source
    expected_capture = "fn " + CAPTURE_EXPORT + "(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)\n"
    assert capture_source.count(expected_capture) == 1
    capture_abi = json.loads(inputs[CAPTURE_ABI])
    assert capture_abi["source"] == CAPTURE_SOURCE
    assert capture_abi["source_sha256"] == CAPTURE_PINS[CAPTURE_SOURCE]
    assert capture_abi["export"] == CAPTURE_EXPORT
    assert capture_abi["profile"] == "hepta.hia.program.disjoint.v1"
    assert capture_abi["parameters"] == ["mutbuf"] and capture_abi["parameter_codes"] == [7]
    assert capture_abi["exact_root_bytes"] == [40960] and capture_abi["machine_argument_words"] == 2
    assert capture_abi["result"] == "u64" and capture_abi["effect_bits"] == 14
    for key, expected in (("policy", [1280, 128]), ("prepare", [1408, 168]),
                          ("output_reserved_for_consumer", [1584, 160]),
                          ("canonical_brk_state", [752, 64]), ("shared_context_base", 0)):
        assert capture_abi["runtime_regions"][key] == expected
    assert capture_abi["preservation"]["backend_receipt_unchanged"] is True
    assert capture_abi["preservation"]["existing_plan_unchanged"] is True
    assert capture_abi["preservation"]["consumer_output_unchanged"] is True
    prepare_abi = json.loads(inputs[PREPARE_ABI])
    assert prepare_abi["exact_root_bytes"] == [168, 64, 160]
    assert prepare_abi["machine_argument_words"] == 6
    assert prepare_abi["parameter_codes"] == [6, 6, 7] and prepare_abi["effect_bits"] == 14
    assert prepare_abi["result"] == "u64" and prepare_abi["export"] == PREPARE_EXPORT
    assert prepare_abi["output"]["magic"] == PREPARE_MAGIC
    abi = declaration(source, import_rows(new_header), original, current, inputs,
                      dict(checked=True, restored_bytes=len(inputs[BASE]), restored_sha256=sha(inverse_raw)))
    contract = wire_contract(abi, inputs)
    abi["wire_contract"] = dict(path=str(CONTRACT.relative_to(ROOT)), sha256=sha(encoded(contract)))
    return source.encode(), encoded(abi), encoded(contract)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args()
    source, abi, contract = compose()
    for path, raw in ((SOURCE, source), (ABI, abi), (CONTRACT, contract)):
        if args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        else:
            assert path.read_bytes() == raw, (str(path), "generated bytes differ")
    print(json.dumps(dict(status="PASS", source_sha256=sha(source), source_bytes=len(source),
        abi_sha256=sha(abi), contract_sha256=sha(contract), full_source_inverse=True,
        source_functions=65, abi_records=14, external_call_sites=19,
        native_compilations=0, native_subject_calls=0, guest_executions=0,
        runtime_route_installed=False, full_linux_acceptance="HOLD"), sort_keys=True))


if __name__ == "__main__":
    main()
