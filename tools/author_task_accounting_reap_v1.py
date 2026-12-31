#!/usr/bin/env python3
"""Read-only complete-text author for task_accounting_reap_v1.

Default and --check both read and compare files. There is no write mode.
The source is a literal new HIA prefix plus three complete, exactly renamed
helpers from the pinned original provider. No HIA, AST, provider Python,
model, test, compiler, native subject, guest, subprocess or network is run.
This author itself has not been executed for the SOURCE_ONLY_UNEXECUTED delivery.
"""
import argparse
import hashlib
import json
from pathlib import Path

SOURCE_PIN = ["src/task_accounting_reap_v1.hepta","92ce3609a6b63b45005c1231e7f11dafc160abe0",13528]
ABI_PIN = ["compatibility/task-accounting-reap-v1-abi.json","09e94b3626773a45b91aa23ad11ce35e9b5c8340",12307]
LOCK_PIN = ["compatibility/task-accounting-reap-v1-source-lock.json","5e6f86b3a83771699ad879d111cc5938854150ab",4709]
INPUT_PINS = [
  [
    "src/task_wait4_rusage_step.hepta",
    "9f882040a48e6cfa439cc9a018561fb6c2579d2a",
    14942
  ],
  [
    "src/task_accounting_owner.hepta",
    "8fe367138cedbfe60a772aed37b493236f18ece1",
    18499
  ],
  [
    "src/task_wait4_plan.hepta",
    "9ed33e60cc977e8c151d05674f1fb60c7a7b84f4",
    9609
  ],
  [
    "src/task_terminal_wait.hepta",
    "4e3b888353dc359f717af19304c7177f189d80a3",
    37192
  ],
  [
    "src/task_rusage_values.hepta",
    "7a2894abf2e442e0c97c69596260bd6586f5494b",
    17056
  ],
  [
    "compatibility/task-wait4-rusage-step-abi.json",
    "324d0fc1048117c549e8b03e80995ec010a77a8b",
    7571
  ],
  [
    "compatibility/task-accounting-owner-abi.json",
    "41750aab04c3c7944f32d30315bc2da37740065d",
    2732
  ],
  [
    "compatibility/task-wait4-plan-abi.json",
    "a0f5657abe239416d12aa60a71b665428f65a3ea",
    7755
  ],
  [
    "compatibility/task-terminal-wait-abi.json",
    "8f58387d296d8013efe3cdc8336e96a2c5e209c8",
    7285
  ],
  [
    "compatibility/task-rusage-values-abi.json",
    "7801f513d7709c6ea9c340582b54f4b48264b52b",
    19056
  ]
]
RENAMES = [
    ("wrs_read64", "acrp_read64"),
    ("wrs_write64", "acrp_write64"),
    ("wrs_copy", "acrp_copy"),
]

PREFIX = r"""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_task_accounting_reap_v1)
import native_task_wait4_rusage_step(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)
import native_task_accounting_publish(readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn native_task_accounting_reap_v1(raw:readbuf,live:mutbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(raw:readbuf,live:mutbuf,work:mutbuf)
  start_raw_n:usize = buffer.len(raw)
  start_raw_w:usize = const() {"value":64}
  start_raw_ok:bool = compare.eq(start_raw_n,start_raw_w)
  start_live_n:usize = buffer.len(live)
  start_live_w:usize = const() {"value":576}
  start_live_ok:bool = compare.eq(start_live_n,start_live_w)
  start_work_n:usize = buffer.len(work)
  start_work_w:usize = const() {"value":2368}
  start_work_ok:bool = compare.eq(start_work_n,start_work_w)
  start_first_ok:bool = bool.and(start_raw_ok,start_live_ok)
  start_all_ok:bool = bool.and(start_first_ok,start_work_ok)
  branch start_all_ok stage_ledger(raw,live,work) invalid()
block stage_ledger(sl_raw:readbuf,sl_live:mutbuf,sl_work:mutbuf)
  sl_live_at:usize = const() {"value":328}
  sl_bytes:usize = const() {"value":128}
  sl_source:readbuf = borrow.read_range(sl_live,sl_live_at,sl_bytes)
  sl_work_at:usize = const() {"value":272}
  sl_target:mutbuf = borrow.mut_range(sl_work,sl_work_at,sl_bytes)
  sl_copied:u32 = call(sl_source,sl_target) {"function":"acrp_copy"}
  _ = loan.end(sl_target)
  _ = loan.end(sl_source)
  jump stage_children(sl_raw,sl_live,sl_work)
block stage_children(sc_raw:readbuf,sc_live:mutbuf,sc_work:mutbuf)
  sc_live_at:usize = const() {"value":152}
  sc_bytes:usize = const() {"value":88}
  sc_source:readbuf = borrow.read_range(sc_live,sc_live_at,sc_bytes)
  sc_work_at:usize = const() {"value":400}
  sc_target:mutbuf = borrow.mut_range(sc_work,sc_work_at,sc_bytes)
  sc_copied:u32 = call(sc_source,sc_target) {"function":"acrp_copy"}
  _ = loan.end(sc_target)
  _ = loan.end(sc_source)
  jump stage_child_event(sc_raw,sc_live,sc_work)
block stage_child_event(se_raw:readbuf,se_live:mutbuf,se_work:mutbuf)
  se_live_at:usize = const() {"value":456}
  se_bytes:usize = const() {"value":120}
  se_source:readbuf = borrow.read_range(se_live,se_live_at,se_bytes)
  se_work_at:usize = const() {"value":488}
  se_target:mutbuf = borrow.mut_range(se_work,se_work_at,se_bytes)
  se_copied:u32 = call(se_source,se_target) {"function":"acrp_copy"}
  _ = loan.end(se_target)
  _ = loan.end(se_source)
  jump call_step(se_raw,se_live,se_work)
block call_step(cs_raw:readbuf,cs_live:mutbuf,cs_work:mutbuf)
  cs_live_at:usize = const() {"value":272}
  cs_live_bytes:usize = const() {"value":336}
  cs_private_live:mutbuf = borrow.mut_range(cs_work,cs_live_at,cs_live_bytes)
  cs_work_at:usize = const() {"value":608}
  cs_work_bytes:usize = const() {"value":1224}
  cs_private_work:mutbuf = borrow.mut_range(cs_work,cs_work_at,cs_work_bytes)
  cs_status:u64 = call(cs_raw,cs_private_live,cs_private_work) {"function":"native_task_wait4_rusage_step"}
  _ = loan.end(cs_private_work)
  _ = loan.end(cs_private_live)
  cs_zero:u64 = const() {"value":0}
  cs_ok:bool = compare.eq(cs_status,cs_zero)
  branch cs_ok select_result(cs_live,cs_work) refused(cs_status)
block select_result(sr_live:mutbuf,sr_work:mutbuf)
  sr_result_at:usize = const() {"value":608}
  sr_result_bytes:usize = const() {"value":272}
  sr_result:readbuf = borrow.read_range(sr_work,sr_result_at,sr_result_bytes)
  sr_disposition_at:u64 = const() {"value":24}
  sr_disposition:u64 = call(sr_result,sr_disposition_at) {"function":"acrp_read64"}
  _ = loan.end(sr_result)
  sr_normal_child:u64 = const() {"value":3}
  sr_is_child:bool = compare.eq(sr_disposition,sr_normal_child)
  branch sr_is_child match_parent(sr_live,sr_work) publish_result(sr_work)
block match_parent(mp_live:mutbuf,mp_work:mutbuf)
  mp_owner_at:usize = const() {"value":0}
  mp_owner_bytes:usize = const() {"value":328}
  mp_owner:readbuf = borrow.read_range(mp_live,mp_owner_at,mp_owner_bytes)
  mp_ledger_at:usize = const() {"value":272}
  mp_ledger_bytes:usize = const() {"value":128}
  mp_ledger:readbuf = borrow.read_range(mp_work,mp_ledger_at,mp_ledger_bytes)
  mp_matches:bool = call(mp_owner,mp_ledger) {"function":"acrp_parent_matches"}
  _ = loan.end(mp_ledger)
  _ = loan.end(mp_owner)
  branch mp_matches stage_owner(mp_live,mp_work) stale()
block stage_owner(so_live:mutbuf,so_work:mutbuf)
  so_source_at:usize = const() {"value":0}
  so_bytes:usize = const() {"value":328}
  so_source:readbuf = borrow.read_range(so_live,so_source_at,so_bytes)
  so_target_at:usize = const() {"value":1832}
  so_target:mutbuf = borrow.mut_range(so_work,so_target_at,so_bytes)
  so_copied:u32 = call(so_source,so_target) {"function":"acrp_copy"}
  _ = loan.end(so_target)
  _ = loan.end(so_source)
  jump prepare_header(so_live,so_work)
block prepare_header(ph_live:mutbuf,ph_work:mutbuf)
  ph_source_at:usize = const() {"value":1848}
  ph_bytes:usize = const() {"value":24}
  ph_source:readbuf = borrow.read_range(ph_work,ph_source_at,ph_bytes)
  ph_target_at:usize = const() {"value":2168}
  ph_target:mutbuf = borrow.mut_range(ph_work,ph_target_at,ph_bytes)
  ph_copied:u32 = call(ph_source,ph_target) {"function":"acrp_copy"}
  _ = loan.end(ph_target)
  _ = loan.end(ph_source)
  ph_request_at:usize = const() {"value":2160}
  ph_request_bytes:usize = const() {"value":208}
  ph_request:mutbuf = borrow.mut_range(ph_work,ph_request_at,ph_request_bytes)
  ph_version_at:u64 = const() {"value":0}
  ph_version:u64 = const() {"value":1}
  ph_stored:u32 = call(ph_request,ph_version_at,ph_version) {"function":"acrp_write64"}
  _ = loan.end(ph_request)
  jump prepare_own(ph_live,ph_work)
block prepare_own(po_live:mutbuf,po_work:mutbuf)
  po_source_at:usize = const() {"value":1896}
  po_bytes:usize = const() {"value":88}
  po_source:readbuf = borrow.read_range(po_work,po_source_at,po_bytes)
  po_target_at:usize = const() {"value":2192}
  po_target:mutbuf = borrow.mut_range(po_work,po_target_at,po_bytes)
  po_copied:u32 = call(po_source,po_target) {"function":"acrp_copy"}
  _ = loan.end(po_target)
  _ = loan.end(po_source)
  jump prepare_merged_children(po_live,po_work)
block prepare_merged_children(pc_live:mutbuf,pc_work:mutbuf)
  pc_source_at:usize = const() {"value":400}
  pc_bytes:usize = const() {"value":88}
  pc_source:readbuf = borrow.read_range(pc_work,pc_source_at,pc_bytes)
  pc_target_at:usize = const() {"value":2280}
  pc_target:mutbuf = borrow.mut_range(pc_work,pc_target_at,pc_bytes)
  pc_copied:u32 = call(pc_source,pc_target) {"function":"acrp_copy"}
  _ = loan.end(pc_target)
  _ = loan.end(pc_source)
  jump call_publish(pc_live,pc_work)
block call_publish(cp_live:mutbuf,cp_work:mutbuf)
  cp_request_at:usize = const() {"value":2160}
  cp_request_bytes:usize = const() {"value":208}
  cp_request:readbuf = borrow.read_range(cp_work,cp_request_at,cp_request_bytes)
  cp_owner_at:usize = const() {"value":1832}
  cp_owner_bytes:usize = const() {"value":328}
  cp_owner:mutbuf = borrow.mut_range(cp_work,cp_owner_at,cp_owner_bytes)
  cp_status:u64 = call(cp_request,cp_owner) {"function":"native_task_accounting_publish"}
  _ = loan.end(cp_owner)
  _ = loan.end(cp_request)
  cp_zero:u64 = const() {"value":0}
  cp_ok:bool = compare.eq(cp_status,cp_zero)
  branch cp_ok commit_owner(cp_live,cp_work) refused(cp_status)
block commit_owner(co_live:mutbuf,co_work:mutbuf)
  co_source_at:usize = const() {"value":1832}
  co_bytes:usize = const() {"value":328}
  co_source:readbuf = borrow.read_range(co_work,co_source_at,co_bytes)
  co_target_at:usize = const() {"value":0}
  co_target:mutbuf = borrow.mut_range(co_live,co_target_at,co_bytes)
  co_copied:u32 = call(co_source,co_target) {"function":"acrp_copy"}
  _ = loan.end(co_target)
  _ = loan.end(co_source)
  jump commit_ledger(co_live,co_work)
block commit_ledger(cl_live:mutbuf,cl_work:mutbuf)
  cl_source_at:usize = const() {"value":272}
  cl_bytes:usize = const() {"value":128}
  cl_source:readbuf = borrow.read_range(cl_work,cl_source_at,cl_bytes)
  cl_target_at:usize = const() {"value":328}
  cl_target:mutbuf = borrow.mut_range(cl_live,cl_target_at,cl_bytes)
  cl_copied:u32 = call(cl_source,cl_target) {"function":"acrp_copy"}
  _ = loan.end(cl_target)
  _ = loan.end(cl_source)
  jump publish_result(cl_work)
block publish_result(pr_work:mutbuf)
  pr_source_at:usize = const() {"value":616}
  pr_bytes:usize = const() {"value":264}
  pr_source:readbuf = borrow.read_range(pr_work,pr_source_at,pr_bytes)
  pr_target_at:usize = const() {"value":8}
  pr_target:mutbuf = borrow.mut_range(pr_work,pr_target_at,pr_bytes)
  pr_copied:u32 = call(pr_source,pr_target) {"function":"acrp_copy"}
  _ = loan.end(pr_target)
  _ = loan.end(pr_source)
  pr_ready_at:u64 = const() {"value":0}
  pr_ready:u64 = const() {"value":3544423291496253768}
  pr_stored:u32 = call(pr_work,pr_ready_at,pr_ready) {"function":"acrp_write64"}
  pr_zero:u64 = const() {"value":0}
  ret(pr_zero)
block refused(refused_status:u64)
  ret(refused_status)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
block stale()
  stale_status:u64 = const() {"value":18446744073709551605}
  ret(stale_status)
end
fn acrp_parent_matches(owner:readbuf,ledger:readbuf) -> (bool) effects(read,trap) entry(start)
block start(owner:readbuf,ledger:readbuf)
  ap_owner_pid_at:u64 = const() {"value":16}
  ap_owner_pid:u64 = call(owner,ap_owner_pid_at) {"function":"acrp_read64"}
  ap_owner_incarnation_at:u64 = const() {"value":24}
  ap_owner_incarnation:u64 = call(owner,ap_owner_incarnation_at) {"function":"acrp_read64"}
  ap_parent_pid_at:u64 = const() {"value":24}
  ap_parent_pid:u64 = call(ledger,ap_parent_pid_at) {"function":"acrp_read64"}
  ap_parent_incarnation_at:u64 = const() {"value":32}
  ap_parent_incarnation:u64 = call(ledger,ap_parent_incarnation_at) {"function":"acrp_read64"}
  ap_pid_equal:bool = compare.eq(ap_owner_pid,ap_parent_pid)
  ap_incarnation_equal:bool = compare.eq(ap_owner_incarnation,ap_parent_incarnation)
  ap_equal:bool = bool.and(ap_pid_equal,ap_incarnation_equal)
  ret(ap_equal)
end
"""

def git_blob_sha(data):
    header = b"blob " + str(len(data)).encode("ascii") + b"\0"
    return hashlib.sha1(header + data).hexdigest()


def require_identity(data, pin):
    relative, expected_blob, expected_bytes = pin
    if len(data) != expected_bytes:
        raise ValueError("Full byte count differs: " + relative)
    if git_blob_sha(data) != expected_blob:
        raise ValueError("Full Git blob identity differs: " + relative)
    return data


def read_pinned(root, pin):
    return require_identity((root / pin[0]).read_bytes(), pin)


def render_source(inputs):
    original = inputs["src/task_wait4_rusage_step.hepta"].decode("ascii")
    begin_marker = "fn wrs_read64("
    end_marker = "fn wrs_clear("
    if original.count(begin_marker) != 1 or original.count(end_marker) != 1:
        raise ValueError("Original complete helper boundaries differ")
    first = original.index(begin_marker)
    last = original.index(end_marker, first)
    helpers = original[first:last]
    if not helpers.endswith("end\n"):
        raise ValueError("Original complete helper end differs")
    renamed = helpers
    for before, after in RENAMES:
        renamed = renamed.replace(before, after)
    inverse = renamed
    for before, after in RENAMES:
        inverse = inverse.replace(after, before)
    if inverse != helpers:
        raise ValueError("Complete helper literal inverse differs")
    return require_identity((PREFIX + renamed).encode("ascii"), SOURCE_PIN)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", type=Path,
                        help="Read and compare this HIA file; default is the repository source.")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    lock_bytes = read_pinned(root, LOCK_PIN)
    lock = json.loads(lock_bytes)
    locked_pins = []
    for provider in lock["providers"]:
        for kind in ("source", "abi"):
            entry = provider[kind]
            locked_pins.append([entry["path"], entry["git_blob"], entry["bytes"]])
    if sorted(locked_pins) != sorted(INPUT_PINS):
        raise ValueError("Complete locked provider input inventory differs")
    inputs = {pin[0]: read_pinned(root, pin) for pin in INPUT_PINS}
    expected = render_source(inputs)
    selected = args.check if args.check is not None else root / SOURCE_PIN[0]
    observed = selected.read_bytes()
    if observed != expected:
        raise ValueError("Complete HIA source differs from the read-only author")
    require_identity(observed, SOURCE_PIN)
    abi_bytes = read_pinned(root, ABI_PIN)
    abi = json.loads(abi_bytes)
    if abi["source"]["git_blob"] != SOURCE_PIN[1]:
        raise ValueError("ABI does not bind the complete source")
    if abi["source_lock"]["git_blob"] != LOCK_PIN[1]:
        raise ValueError("ABI does not bind the complete source lock")
    print(json.dumps({
        "status": "SOURCE_TEXT_MATCH",
        "source": SOURCE_PIN[0],
        "source_bytes": len(observed),
        "source_git_blob": git_blob_sha(observed),
        "source_sha256": hashlib.sha256(observed).hexdigest(),
        "abi_git_blob": git_blob_sha(abi_bytes),
        "source_lock_git_blob": git_blob_sha(lock_bytes),
        "complete_original_files_checked": len(INPUT_PINS),
        "helper_inverse_equal": True,
        "linux_reference_validation": "Fixed complete-source identities and function boundaries in the source lock; no network reread.",
        "candidate_ast_parses": 0,
        "candidate_model_executions": 0,
        "hia_compiler_executions": 0,
        "hia_or_native_subject_calls": 0,
        "guest_executions": 0
    }, sort_keys=True))


if __name__ == "__main__":
    main()
