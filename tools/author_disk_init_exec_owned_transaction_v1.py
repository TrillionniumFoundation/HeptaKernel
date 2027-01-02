#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary owned-input exec transaction with real upstream returns.

This entry starts with caller-owned capture/input bytes already in the packet.
It neither captures user pointers nor authenticates a firmware memory map.
All observation fields are written by executed HIA after their actual callees.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys


if sys.flags.optimize or not __debug__:
    raise SystemExit("Owned exec source authoring requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT / "tools"))
import author_disk_init_exec_joint_frames_const_compact_v1 as compact_owner
SOURCE = ROOT / "src/disk_init_exec_owned_transaction_v1.hepta"
ABI = ROOT / "compatibility/disk-init-exec-owned-transaction-v1-abi.json"
PARENT = ROOT / "tools/author_disk_init_exec_joint_path_reserve_v1.py"
PARENT_BLOB = "5008a7abe64114035bc50cf150ccee82f0219f98"
PREPARE = "native_disk_init_exec_commit_prepare_compact_v1"
EXPORT = "native_disk_init_exec_owned_prepare_v1"
ABORT = "native_disk_init_exec_owned_abort_v1"
RESERVE = "native_disk_init_exec_joint_reserve_v1"
OWNER_ABORT = "native_disk_init_exec_joint_abort_v1"
BIND = "native_disk_init_exec_joint_bind_v1"
PACKET_AT, PACKET_BYTES = 132096, 390704
CONTEXT_BYTES, WORK_BYTES = 122880, 522800
U64 = (1 << 64) - 1
FAULTS = ("binder-packet-version", "binder-packet-version-and-stale-pmm")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def parent():
    raw = PARENT.read_bytes()
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == PARENT_BLOB
    spec = importlib.util.spec_from_file_location("owned_exec_retained_author", PARENT)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value, raw


def put_function():
    lines = ["fn eot_owned_put(work:mutbuf,offset:u64,value:u64) -> (u32) effects(write,trap) entry(start)",
             "block start(work:mutbuf,offset:u64,value:u64)"]
    for i in range(8):
        k = str(i)
        lines.extend([
            "  op_shift_" + k + ':u64 = const() {"value":' + str(8 * i) + "}",
            "  op_shifted_" + k + ":u64 = int.shr.checked(value,op_shift_" + k + ")",
            "  op_byte_" + k + ':u8 = int.cast(op_shifted_' + k + ') {"mode":"wrap"}',
            "  op_delta_" + k + ':u64 = const() {"value":' + k + "}",
            "  op_at_" + k + ":u64 = int.add.wrap(offset,op_delta_" + k + ")",
            "  op_index_" + k + ':usize = int.cast(op_at_' + k + ') {"mode":"wrap"}',
            "  _ = buffer.store(work,op_index_" + k + ",op_byte_" + k + ")",
        ])
    lines.extend(['  op_done:u32 = const() {"value":0}', "  ret(op_done)", "end"])
    return ("\n".join(lines) + "\n").encode()



def sequencing(original, fault):
    """Inline the deepest prepare call; guarded phases keep full-width returns."""
    F = original.Function
    t = F(EXPORT, "raw:readbuf,context:mutbuf,workspace:mutbuf")
    admitted = t.call("u64", "ejr_preflight", "raw", "context", "workspace")
    okay = t.eq(admitted, t.c(0))
    t.line(f"  branch {okay} execute(raw,context,workspace) forward({admitted})")
    t.block("execute", "pr:readbuf,pc:mutbuf,pw:mutbuf")
    context_view = t.op("readbuf", "borrow.read", "pc")
    packet_view = t.view("pw", PACKET_AT, PACKET_BYTES, True)
    prepared = t.call("u64", PREPARE, "pr", context_view, packet_view)
    t.end_loans(context_view, packet_view)
    t.call("u32", "ejr_retire_prepare", "pw", prepared)
    reserved = t.call("u64", "ejr_reserve_observe", prepared, "pc", "pw")
    bound = t.call("u64", "ejr_bind_observe", prepared, reserved, "pc", "pw")
    selected = t.call("u64", "ejr_rollback_observe", prepared, reserved, bound, "pc", "pw")
    t.ret(t.call("u64", "ejr_complete", selected, "pw"))
    t.block("forward", "status:u64")
    t.ret("status")
    parts = [t.text()]

    t = F("ejr_preflight", "raw:readbuf,context:mutbuf,workspace:mutbuf",
          effects="read,trap")
    shape = t.shape([("raw",160),("context",CONTEXT_BYTES),("workspace",WORK_BYTES)])
    t.line(f"  branch {shape} receipt(workspace) invalid()")
    t.block("receipt", "checked:mutbuf")
    view = t.view("checked",0,256)
    empty = t.call("bool","ejr_empty",view)
    t.end_loans(view)
    t.line(f"  branch {empty} yes() busy()")
    t.block("yes");t.ret(t.c(0))
    t.block("invalid");t.ret(t.c((-22)&U64))
    t.block("busy");t.ret(t.c((-16)&U64))
    parts.append(t.text())

    t = F("ejr_retire_prepare", "work:mutbuf,status:u64", "u32", effects="write,trap")
    t.clear_ready("work", original.CAPTURE_READY)
    t.fill("work",0,original.BUNDLE_BYTES)
    t.call("u32","ejr_report_reset","work")
    t.put("work",original.CONTROL_AT+16,t.c(1))
    t.put("work",original.CONTROL_AT+24,"status")
    t.ret(t.c(0,"u32"))
    parts.append(t.text())

    t = F("ejr_reserve_observe", "prepare_status:u64,context:mutbuf,work:mutbuf")
    okay = t.eq("prepare_status",t.c(0))
    t.line(f"  branch {okay} reserve(context,work) forward(prepare_status)")
    t.block("reserve","rc:mutbuf,rw:mutbuf")
    status = original.metadata_call(t,RESERVE,"rc","rw")
    t.put("rw",original.CONTROL_AT+16,t.c(3))
    t.put("rw",original.CONTROL_AT+32,status)
    t.ret(status)
    t.block("forward","status:u64");t.ret("status")
    parts.append(t.text())

    t = F("ejr_bind_observe", "prepare_status:u64,reserve_status:u64,context:mutbuf,work:mutbuf")
    zero = t.c(0)
    prepared = t.eq("prepare_status",zero)
    reserved = t.eq("reserve_status",zero)
    okay = t.op("bool","bool.and",prepared,reserved)
    current = t.op("u64","select",prepared,"reserve_status","prepare_status")
    t.line(f"  branch {okay} bind(prepare_status,reserve_status,context,work) forward({current})")
    t.block("bind","ps:u64,rs:u64,bc:mutbuf,bw:mutbuf")
    if fault:
        t.line('  owned_fault_at:u64 = const() {"value":132104}')
        t.line('  owned_fault_value:u64 = const() {"value":2}')
        t.line('  owned_fault_write:u32 = call(bw,owned_fault_at,owned_fault_value) {"function":"ejr_epp_epc_owned_put"}')
        if fault == FAULTS[1]:
            t.line('  owned_fault_meta_at:u64 = const() {"value":8184}')
            t.line('  owned_fault_meta_value:u64 = const() {"value":1}')
            t.line('  owned_fault_meta_write:u32 = call(bc,owned_fault_meta_at,owned_fault_meta_value) {"function":"ejr_epp_epc_owned_put"}')
    packet = t.view("bw",PACKET_AT,PACKET_BYTES)
    bundle = t.view("bw",0,original.BUNDLE_BYTES,True)
    status = t.call("u64",BIND,"ps","rs",packet,bundle)
    t.end_loans(packet,bundle)
    t.put("bw",original.CONTROL_AT+16,t.c(7))
    t.put("bw",original.CONTROL_AT+40,status)
    t.ret(status)
    t.block("forward","status:u64");t.ret("status")
    parts.append(t.text())

    t = F("ejr_rollback_observe",
          "prepare_status:u64,reserve_status:u64,bind_status:u64,context:mutbuf,work:mutbuf")
    zero = t.c(0)
    prepared = t.eq("prepare_status",zero)
    reserved = t.eq("reserve_status",zero)
    bound = t.op("bool","compare.ne","bind_status",zero)
    prior_okay = t.op("bool","bool.and",prepared,reserved)
    rollback = t.op("bool","bool.and",prior_okay,bound)
    prior = t.op("u64","select",prepared,"reserve_status","prepare_status")
    current = t.op("u64","select",prior_okay,"bind_status",prior)
    t.line(f"  branch {rollback} rollback(context,work,bind_status) forward({current})")
    t.block("rollback","rc:mutbuf,rw:mutbuf,failed:u64")
    # The two official metadata bounds are the same typed 4096 constant.
    pool = t.view("rc",40960,12288)
    official_extent = t.c(4096,"usize")
    official = t.op("mutbuf","borrow.mut_range","rc",official_extent,official_extent)
    lease = t.view("rw",0,20480,True)
    status = t.call("u64",OWNER_ABORT,pool,official,lease)
    t.end_loans(pool,official,lease)
    # This returning observation helper is reached only after the real abort
    # and all three loan endings. Its frame is absent from the abort call chain.
    t.call("u32","ejr_retire_rollback","rw",status)
    okay = t.eq(status,t.c(0))
    t.ret(t.op("u64","select",okay,"failed",status))
    t.block("forward","status:u64");t.ret("status")
    parts.append(t.text())

    t = F("ejr_retire_rollback","work:mutbuf,status:u64","u32",effects="write,trap")
    t.put("work",original.CONTROL_AT+16,t.c(15))
    t.put("work",original.CONTROL_AT+48,"status")
    t.ret(t.c(0,"u32"))
    parts.append(t.text())

    t = F("ejr_complete","status:u64,work:mutbuf")
    okay = t.eq("status",t.c(0))
    t.line(f"  branch {okay} success(work) refuse(work,status)")
    t.block("success","sw:mutbuf")
    t.ret(t.call("u64","ejr_finish","sw",t.c(0)))
    t.block("refuse","fw:mutbuf,fs:u64")
    t.ret(t.call("u64","ejr_refuse","fw","fs"))
    parts.append(t.text())
    return b"".join(parts)

def source(fault=None):
    assert fault is None or fault in FAULTS
    original, raw_author = parent()
    compact = (ROOT/"src/disk_init_exec_commit_prepare_compact_v1.hepta").read_bytes()
    assert sha(compact) == "56babe6a8b4bcdfca2d851e2653639511dc1938aebd89abc836909fe19e46e30"
    frozen = (ROOT/"src/disk_init_exec_commit_prepare_v1.hepta").read_bytes()
    functions = lambda data: re.findall(rb"(?m)^fn [\s\S]*?^end$",data)
    assert functions(compact)[5:] == functions(frozen)[1:] and len(functions(frozen)[1:]) == 22
    entry = sequencing(original,fault)
    abort = original.abort_wrapper().replace(original.ABORT_EXPORT.encode(), ABORT.encode(), 1)
    # Once the original owner actually revokes the lease, also retire the
    # candidate and terminal outputs. Refused abort paths never enter this block.
    reset = re.search(rb'  ejr_v[0-9]+:u32 = call\(rw\) \{"function":"ejr_report_reset"\}\n', abort)
    assert reset is not None
    clear = (
        b'  owned_retire_at:usize = const() {"value":65600}\n'
        b'  owned_retire_bytes:usize = const() {"value":32768}\n'
        b'  owned_retire_zero:u8 = const() {"value":0}\n'
        b'  _ = buffer.fill_range(rw,owned_retire_at,owned_retire_bytes,owned_retire_zero)\n'
    )
    abort = abort[:reset.start()] + clear + abort[reset.start():]
    body = entry + abort + original.helpers()
    body = body.replace(b"ejr_", b"eot_").replace(b"eot_epp_epc_owned_put", b"eot_owned_put")
    imports = (
        "import " + PREPARE + "(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)",
        "import " + RESERVE + "(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)",
        "import " + OWNER_ABORT + "(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)",
        "import " + BIND + "(u64,u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)",
    )
    header = ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
              "exports(" + EXPORT + "," + ABORT + ")\n" + "\n".join(imports) + "\n").encode()
    out = header + body + put_function()
    assert all(token not in out for token in
               (b"privilege", b"x86.", b"borrow.address", b"buffer.address", b"mmio.", b"atomic."))
    locals_ = set(re.findall(rb"^fn (\w+)\(", out, re.M))
    imported = set(re.findall(rb"^import (\w+)\(", out, re.M))
    calls = re.findall(rb'"function":"(\w+)"', out)
    assert len(locals_) == 15 and len(imported) == 4
    assert set(calls) <= locals_ | imported
    assert {name.decode(): calls.count(name) for name in imported} == {
        PREPARE: 1, RESERVE: 1, OWNER_ABORT: 2, BIND: 1}
    original.cfg_reachability(out)
    entry = re.findall(rb"^fn "+EXPORT.encode()+rb"\([\s\S]*?^end\n",out,re.M)[0]
    assert entry.index(b"loan.end") < entry.index(b'"function":"eot_retire_prepare"')
    return out


def contract(raw):
    original, author_raw = parent()
    rows = [
        (0, "magic", "Written last by native finish after selecting the actual current return."),
        (8, "version", "Constant format version 1 after admitted preparation or successful explicit abort."),
        (16, "called_mask", "1 after prepare returns; 3 after reserve; 7 after bind; 15 after rollback; 8 after explicit abort."),
        (24, "prepare_status", "Full actual u64 return from ordinary commit_prepare, else U64 not-called."),
        (32, "reserve_status", "Full actual u64 return from original joint reserve, else U64 not-called."),
        (40, "bind_status", "Full actual u64 return from original joint binder, else U64 not-called."),
        (48, "abort_status", "Full actual u64 return from original owner abort, else U64 not-called."),
        (56, "returned_status", "Actual selected full-width zero/negative return; unexpected positive becomes -EIO."),
    ]
    return dict(
        schema="heptakernel.disk-init-exec-owned-transaction-abi.v1",
        source=SOURCE.relative_to(ROOT).as_posix(), source_bytes=len(raw), source_sha256=sha(raw),
        profile="hepta.hia.program.disjoint.v1", exports=[EXPORT, ABORT],
        parameters=[["readbuf", "mutbuf", "mutbuf"], ["mutbuf", "mutbuf"]],
        exact_root_bytes=[[160, CONTEXT_BYTES, WORK_BYTES], [CONTEXT_BYTES, WORK_BYTES]],
        result="u64", parent_author=dict(path=PARENT.relative_to(ROOT).as_posix(),
            bytes=len(author_raw), sha256=sha(author_raw), git_blob=PARENT_BLOB),
        preparation_provider=dict(
            export=PREPARE, source="src/disk_init_exec_commit_prepare_compact_v1.hepta",
            source_sha256="56babe6a8b4bcdfca2d851e2653639511dc1938aebd89abc836909fe19e46e30",
            frozen_parent_source="src/disk_init_exec_commit_prepare_v1.hepta",
            unchanged_original_helpers=22, packet_and_failure_abi_unchanged=True),
        sequencing_frames="Prepare is called directly in the admitted entry block; rollback observation runs after the owner returns and loans end.",
        ownership_provider=compact_owner.source_binding(),
        predecessor_guards=dict(full_u64_forwarding=True, no_provider_or_success_record_writes_after_nonzero_predecessor=True,
            original_abort_status_selected_only_after_actual_bind_refusal=True),
        scope="Caller-owned capture/input at workspace[132352:145536]; no user-pointer capture is executed.",
        input_validation="Original compact commit_prepare validates raw frame, owned input, fresh canonical FD/pin state, vectors and nonblock state.",
        record=dict(offset=65536, bytes=64, magic="HKXTC001", authority=False,
            fields=[dict(offset=offset, name=name, origin=origin) for offset, name, origin in rows]),
        stages=[
            "Check all exact root extents before payload access.",
            "Check all 256 receipt bytes empty before prepare or any write.",
            "Call original separately named compact commit_prepare on raw, readonly current context and the owned packet subview.",
            "End packet and context loans; revoke capture-ready words 123040 and 131912.",
            "Clear reusable bundle [0,65536); initialize the observation with not-called sentinels.",
            "Call original joint reserve on original pool, actual official PMM and sole lease.",
            "Call original binder with the actual full-width prepare and reserve returns.",
            "On bind refusal, call original abort exactly once; preserve a failed-abort lease.",
            "Clear packet/binding ready on admitted failure; publish the current observation magic last.",
        ],
        failure_contract=dict(
            invalid_extent_all_roots_unchanged=True, occupied_receipt_all_roots_unchanged=True,
            prepare_refusal_never_reserves=True, reserve_refusal_never_aborts=True,
            bind_refusal_always_calls_original_abort=True, rollback_success_returns_bind_status=True,
            rollback_refusal_returns_abort_status=True, rollback_refusal_preserves_lease=True,
            explicit_abort_refusal_never_clears_private_outputs=True,
            successful_explicit_abort_retires_candidate_and_tables=[65600,98368],
            no_phase_two_rollback=True, statuses_never_narrowed=True),
        alias_and_authority=dict(
            roots_must_be_resident_stable_pairwise_disjoint=True,
            native_consumer_checks_complete_address_intervals=True,
            compile_time_disjoint_view_loans=True, runtime_pointer_alias_detector=False,
            unique_authoritative_lease=[0,20480], nonreentrant_exclusive_interval=True,
            no_other_cpu_dma_writer=True, copies_never_create_authority=True),
        ordinary_graph=dict(objects_added=1, abi_records=6, external_call_relocations=5,
            privileged_objects=0, original_24_object_gate_required=True),
        source_controls=list(FAULTS), default_runtime_adopted=False,
        production_user_capture_qualified=False, physical_frame_accesses=0,
        hardware_publications=0, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    raw = source()
    abi = encoded(contract(raw))
    if args.check:
        assert SOURCE.read_bytes() == raw and ABI.read_bytes() == abi
    else:
        assert not SOURCE.exists() and not ABI.exists(), "New source targets must be absent"
        SOURCE.write_bytes(raw)
        ABI.write_bytes(abi)
    print(json.dumps(dict(status="PASS", source_bytes=len(raw), source_sha256=sha(raw),
                         ordinary_imports=4, native_subject_calls=0, guest_executions=0),
                     sort_keys=True))


if __name__ == "__main__":
    main()
