#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add default-frame PIT capture without changing the original authority bodies."""
from __future__ import annotations
import argparse, copy, hashlib, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import default_task_authority_build_support as original

SOURCE = ROOT / "src/default_task_authority_pit_v2.hepta"
ABI = ROOT / "compatibility/default-task-authority-pit-v2-abi.json"
EXPORT = "native_default_task_pit_capture_v2"
HARDWARE = "dt_pit_hardware_valid_v2"
EXPORTS = original.CALLER_EXPORTS + (EXPORT,)
OVERLAY = ROOT / "tools/hia_irq_user_overlay.py"
ENTRY = ROOT / "src/x86_native_irq_user.hepta"
OVERLAY_SHA256 = "2ffba268ee0429e48d438128645913f3567e0c06abfe57335af97587ac11a92a"
ENTRY_SHA256 = "a0fd2237ae5f14c7ba55f0329c973e72f682a999f9cee6563f36ed08b0a2e461"
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def functions(raw):
    pairs = re.findall(rb"(?ms)^(fn ([A-Za-z0-9_]+)\(.*?^end\n)", raw)
    result = {name.decode(): body for body, name in pairs}
    assert len(result) == len(pairs)
    return result


def once(raw, before, after):
    assert raw.count(before) == 1, (before, raw.count(before))
    return raw.replace(before, after)


def source_paths():
    return sorted(set(original.source_paths()) | {SOURCE, ABI, OVERLAY, ENTRY, Path(__file__).resolve()})


def render():
    baseline = original.source_binding()
    old = original.SOURCE.read_bytes()
    old_abi = original.ABI.read_bytes()
    assert sha(old) == original.SOURCE_SHA256
    assert sha(OVERLAY.read_bytes()) == OVERLAY_SHA256
    assert sha(ENTRY.read_bytes()) == ENTRY_SHA256
    prior = functions(old)
    assert len(prior) == 36

    # The original native entry pushes fifteen GPRs after the five-word CPL3
    # hardware frame.  Its indirect CALL performs the sole further stack write
    # before the callback entry.  This describes entry RSP, before a prologue.
    hardware = once(prior["dt_hardware_valid"], b"fn dt_hardware_valid(",
                    ("fn " + HARDWARE + "(").encode())
    edits = (
        (b'  start__w16:u64 = const() {"value":1}', b'  start__w16:u64 = const() {"value":2}'),
        (b'  start__w48:usize = const() {"value":1320}', b'  start__w48:usize = const() {"value":1336}'),
        (b'  start__w52:u64 = const() {"value":224}', b'  start__w52:u64 = const() {"value":168}'),
        (b'  start__w83:bool = const() {"value":true}', b'  start__w83:bool = const() {"value":false}'),
    )
    for before, after in edits:
        hardware = once(hardware, before, after)

    capture = once(prior["native_default_task_capture"], b"fn native_default_task_capture(",
                   ("fn " + EXPORT + "(").encode())
    capture = once(capture, b'{"function":"dt_hardware_valid"}',
                   ('{"function":"' + HARDWARE + '"}').encode())
    old_save = b'''block save(save__r:readbuf,save__a:mutbuf)
  save__saved:u32 = call(save__r,save__a) {"function":"dt_save_frame"}
  save__phase_at:usize = const() {"value":56}
  save__captured:u64 = const() {"value":6}
  save__published:u32 = call(save__a,save__phase_at,save__captured) {"function":"dt_write"}
  save__zero:u64 = const() {"value":0}
  ret(save__zero)
'''
    new_save = b'''block save(save__r:readbuf,save__a:mutbuf)
  save__saved:u32 = call(save__r,save__a) {"function":"dt_save_frame"}
  save__slot_at:usize = const() {"value":24}
  save__slot:u64 = call(save__a,save__slot_at) {"function":"dt_mut_read"}
  save__one:u64 = const() {"value":1}
  save__other:u64 = bit.xor(save__slot,save__one)
  save__zero:u64 = const() {"value":0}
  save__parent:bool = compare.eq(save__other,save__zero)
  save__parent_state:usize = const() {"value":232}
  save__child_state:usize = const() {"value":296}
  save__state_at:usize = select(save__parent,save__parent_state,save__child_state)
  save__state:u64 = call(save__a,save__state_at) {"function":"dt_mut_read"}
  save__runnable:u64 = const() {"value":2}
  save__ready:bool = compare.eq(save__state,save__runnable)
  save__next:u64 = select(save__ready,save__other,save__slot)
  save__selected:u64 = call(save__a,save__next) {"function":"dt_select"}
  ret(save__selected)
'''
    capture = once(capture, old_save, new_save)
    old_exports = ("exports(" + ",".join(original.CALLER_EXPORTS) + ")\n").encode()
    new_exports = ("exports(" + ",".join(EXPORTS) + ")\n").encode()
    source = once(old, old_exports, new_exports) + hardware + capture
    derived = functions(source)
    assert len(derived) == 38 and all(derived[name] == body for name, body in prior.items())
    assert source.removesuffix(hardware + capture).replace(new_exports, old_exports, 1) == old
    assert set(derived) - set(prior) == {HARDWARE, EXPORT}
    assert re.findall(rb"^import ([A-Za-z0-9_]+)\(", source, re.M) == [n.encode() for n in original.IMPORTS]

    spec = copy.deepcopy(baseline["contract"])
    spec.update(schema="heptakernel.default-task-authority-pit-v2-abi.v1", version=2,
                status="AUTHORED_UNQUALIFIED", source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source))
    spec["exports"].append(dict(name=EXPORT, parameters=["readbuf", "readbuf", "mutbuf"],
                                root_bytes=[160,112,1408], result="u64", meaning="selected slot 0/1 or full-u64 negative refusal",
                                effects=["read", "write", "trap"]))
    graph = spec["planned_graph"]
    graph.update(records=17, caller_records=11, exports=13)
    graph["all_seven_original_caller_exports_and_bodies_preserved"] = True
    graph["ordinary_graph_does_not_admit_privileged_irq_transport"] = True
    spec["original_derivation"] = spec.pop("derivation")
    spec["derivation"] = dict(
        original_source=str(original.SOURCE.relative_to(ROOT)), original_source_sha256=sha(old),
        original_abi=str(original.ABI.relative_to(ROOT)), original_abi_sha256=sha(old_abi),
        unchanged_functions={name: sha(body) for name, body in prior.items()},
        added_functions={HARDWARE: sha(hardware), EXPORT: sha(capture)},
        hardware_edits=[dict(before=a.decode(), after=b.decode()) for a,b in edits],
        capture_save_before_sha256=sha(old_save), capture_save_after_sha256=sha(new_save),
        original_source_exactly_recoverable=True,
        ordinary_authority_layout_version_retained=1,
        same_names_are_an_explicit_alternative_object_not_a_second_linked_owner=True)
    pit = copy.deepcopy(spec["hardware_witness"])
    pit["words"][1] = ["entry_kind_pit", 8, 2]
    pit["words"][10] = ["actual_direct_callback_entry_rsp", 80]
    pit.update(raw_frame_address="irq_stack_top -160", callback_rsp="irq_stack_top -168",
               callback_rsp_observed_before_prologue=True, pit_entry_supported=True,
               same_frame_return_of_original_transport_not_changed=True,
               transport_source=str(ENTRY.relative_to(ROOT)), transport_source_sha256=ENTRY_SHA256,
               transport_codegen=str(OVERLAY.relative_to(ROOT)), transport_codegen_sha256=OVERLAY_SHA256,
               stack_geometry=dict(hardware_frame_bytes=40, pushed_gpr_words=15,
                                   raw_frame_bytes=160, direct_call_return_address_bytes=8,
                                   adjustments_between_frame_capture_and_direct_call=0))
    spec["pit_hardware_witness"] = pit
    spec["frame"]["pit_binding"] = "The same default frame order with syscall=false: RCX and R11 retain arbitrary interrupted GPR values. All160 bytes are copied unchanged."
    spec["protocol"]["pit_capture"] = (
        "Exact shape; original complete authority validation; selected slot0/1 and action equals slot; "
        "capture serial below UINT64_MAX; protected PIT witness and default frame. Before this point every refusal "
        "preserves all roots. Save all160 bytes and advance serial once; select the other slot only in RUNNABLE2, "
        "otherwise retain the current RUNNING task. Reuse dt_select for states, selected/action and ready mask. "
        "Return selected0/1, not a Linux syscall result. No imported wait or terminal function runs on this path.")
    spec["protocol"]["scope"] += " Additive PIT logical capture and selection preserves this authority layout; actual privileged selected-frame return and default runtime adoption require separate binding."
    spec["qualification"].update(source_authored=True, native_compiler_runs=0, subject_entry_calls=0,
                                  provider_entry_calls=0, guest_boots=0, pit_switch_qualified=False)
    return source, (json.dumps(spec, indent=2, sort_keys=True) + "\n").encode()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true")
    args = p.parse_args()
    outputs = dict(zip((SOURCE, ABI), render(), strict=True))
    for path, raw in outputs.items():
        if args.check:
            assert path.read_bytes() == raw, path
        else:
            with path.open("xb") as stream:
                stream.write(raw)
    print(json.dumps(dict(status="CHECKED" if args.check else "AUTHORED",
                          files={str(p.relative_to(ROOT)): dict(bytes=len(raw), sha256=sha(raw)) for p,raw in outputs.items()},
                          subject_entry_calls=0, guest_executions=0), sort_keys=True))


if __name__ == "__main__":
    main()
