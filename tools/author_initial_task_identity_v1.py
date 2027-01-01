#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the bounded boot-owned initial-task identity and retained frame adapter."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("src/initial_task_identity_v1.hepta")
ABI = Path("compatibility/initial-task-identity-v1-abi.json")
ADAPTER = Path("src/x86_vfs_syscall_frame.hepta")
ADAPTER_SHA = "4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326"
LINUX = Path("tests/linux_reference/getrusage_values_locked/kernel/sys.c")
LINUX_SHA = "bfe454bcaac293a9ffc64947bde56916624b573caafe0e90f7ae45269c55122e"
LINUX_BLOB = "755bfa5ccd92c632298a84954e79e662cef0e442"
ENTRY = Path("src/disk_init_user_entry_v1.hepta")
ENTRY_SHA = "ff562a2944cc1b85308626db2a6be2178f976a491cd90fec94aaa0de90313639"
OBSERVE = Path("src/disk_init_callback_observe.hepta")
OBSERVE_SHA = "492c14df8e9f25c7ef1e2d173a10608c4d95d28720902b7a7ce8607ed2a9b287"
EXPORTS = ("native_initial_task_identity_boot_v1", "native_initial_task_identity_current_v1",
           "native_initial_task_identity_select_v1", "native_initial_task_identity_frame_v1")
OWNER_BYTES = 256
MAGIC = int.from_bytes(b"HIAID001", "little")
RUNTIME_MAGIC = int.from_bytes(b"HDKINIT1", "little")
WORDS = (MAGIC, 1, 1, 1, 0, 1, 1, 0)
MASK = (1 << 64) - 1
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def check_words(buffer, prefix, words, output, reader="read_req"):
    lines = []
    for index, (offset, value) in enumerate(words):
        name = prefix + str(index)
        lines += [f'  {name}_at:usize = const() {{"value":{offset}}}',
                  f'  {name}_value:u64 = call({buffer},{name}_at) {{"function":"{reader}"}}',
                  f'  {name}_wanted:u64 = const() {{"value":{value}}}',
                  f'  {name}_ok:bool = compare.eq({name}_value,{name}_wanted)']
        if index:
            previous = prefix + str(index - 1) + ("_all" if index > 1 else "_ok")
            lines += [f'  {name}_all:bool = bool.and({previous},{name}_ok)']
    last = prefix + str(len(words)-1) + ("_all" if len(words) > 1 else "_ok")
    lines += [f'  jump {output}({last})']
    return "\n".join(lines) + "\n"


def write_words(buffer, prefix, words):
    lines = []
    for index, (offset, value) in enumerate(words):
        name = prefix + str(index)
        lines += [f'  {name}_at:usize = const() {{"value":{offset}}}',
                  f'  {name}_value:u64 = const() {{"value":{value}}}',
                  f'  {name}_written:u32 = call({buffer},{name}_at,{name}_value) {{"function":"write_word"}}']
    return "\n".join(lines) + "\n"


BOOT = '''fn native_initial_task_identity_boot_v1(runtime:readbuf,process:readbuf,owner:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(runtime:readbuf,process:readbuf,owner:mutbuf)
  runtime_size:usize = buffer.len(runtime)
  process_size:usize = buffer.len(process)
  owner_size:usize = buffer.len(owner)
  runtime_wanted:usize = const() {"value":512}
  process_wanted:usize = const() {"value":32}
  owner_wanted:usize = const() {"value":256}
  runtime_shape:bool = compare.eq(runtime_size,runtime_wanted)
  process_shape:bool = compare.eq(process_size,process_wanted)
  owner_shape:bool = compare.eq(owner_size,owner_wanted)
  input_shapes:bool = bool.and(runtime_shape,process_shape)
  shapes:bool = bool.and(input_shapes,owner_shape)
  branch shapes phase(runtime,process,owner) invalid()
block phase(phase_runtime:readbuf,phase_process:readbuf,phase_owner:mutbuf)
  ready:bool = call(phase_runtime) {"function":"iid_boot_ready"}
  branch ready active(phase_process,phase_owner) invalid()
block active(active_process:readbuf,active_owner:mutbuf)
  zero_at:usize = const() {"value":0}
  process_end:usize = const() {"value":32}
  process_clear:bool = call(active_process,zero_at,process_end) {"function":"iid_zero"}
  branch process_clear empty(active_owner) inactive()
block empty(empty_owner:mutbuf)
  owner_at:usize = const() {"value":0}
  owner_end:usize = const() {"value":256}
  initial_owner:readbuf = borrow.read_range(empty_owner,owner_at,owner_end)
  owner_clear:bool = call(initial_owner,owner_at,owner_end) {"function":"iid_zero"}
  _ = loan.end(initial_owner)
  branch owner_clear publish(empty_owner) busy()
block publish(new_owner:mutbuf)
'''
BOOT_END = '''  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
block inactive()
  inactive_status:u64 = const() {"value":17}
  ret(inactive_status)
block busy()
  busy_status:u64 = const() {"value":18446744073709551600}
  ret(busy_status)
end
'''

CURRENT = '''fn native_initial_task_identity_current_v1(owner:readbuf,process:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(owner:readbuf,process:readbuf,output:mutbuf)
  owner_size:usize = buffer.len(owner)
  process_size:usize = buffer.len(process)
  output_size:usize = buffer.len(output)
  owner_wanted:usize = const() {"value":256}
  process_wanted:usize = const() {"value":32}
  output_wanted:usize = const() {"value":32}
  owner_shape:bool = compare.eq(owner_size,owner_wanted)
  process_shape:bool = compare.eq(process_size,process_wanted)
  output_shape:bool = compare.eq(output_size,output_wanted)
  input_shapes:bool = bool.and(owner_shape,process_shape)
  shapes:bool = bool.and(input_shapes,output_shape)
  branch shapes active(owner,process,output) invalid()
block active(active_owner:readbuf,active_process:readbuf,active_output:mutbuf)
  zero_at:usize = const() {"value":0}
  process_end:usize = const() {"value":32}
  process_clear:bool = call(active_process,zero_at,process_end) {"function":"iid_zero"}
  branch process_clear admitted(active_owner,active_output) inactive()
block admitted(admitted_owner:readbuf,admitted_output:mutbuf)
  owner_valid:bool = call(admitted_owner) {"function":"iid_owner_valid"}
  branch owner_valid publish(admitted_owner,admitted_output) invalid()
block publish(current_owner:readbuf,current_output:mutbuf)
'''
CURRENT_END = '''  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
block inactive()
  inactive_status:u64 = const() {"value":17}
  ret(inactive_status)
end
'''

SELECT = '''fn native_initial_task_identity_select_v1(raw:readbuf) -> (u64) effects(read,trap) entry(start)
block start(raw:readbuf)
  raw_size:usize = buffer.len(raw)
  raw_wanted:usize = const() {"value":160}
  shape:bool = compare.eq(raw_size,raw_wanted)
  branch shape select(raw) invalid()
block select(selected_raw:readbuf)
  number_at:usize = const() {"value":112}
  full_number:u64 = call(selected_raw,number_at) {"function":"read_req"}
  mask:u64 = const() {"value":4294967295}
  number:u64 = bit.and(full_number,mask)
  getpid:u64 = const() {"value":39}
  gettid:u64 = const() {"value":186}
  getppid:u64 = const() {"value":110}
  pid:bool = compare.eq(number,getpid)
  tid:bool = compare.eq(number,gettid)
  ppid:bool = compare.eq(number,getppid)
  own:bool = bool.or(pid,tid)
  selected:bool = bool.or(own,ppid)
  branch selected identity() legacy()
block identity()
  selected_identity:u64 = const() {"value":1}
  ret(selected_identity)
block legacy()
  selected_legacy:u64 = const() {"value":0}
  ret(selected_legacy)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
end
'''

FRAME = '''fn native_initial_task_identity_frame_v1(raw:mutbuf,process:readbuf,owner:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(raw:mutbuf,process:readbuf,owner:mutbuf)
  raw_size:usize = buffer.len(raw)
  process_size:usize = buffer.len(process)
  owner_size:usize = buffer.len(owner)
  raw_wanted:usize = const() {"value":160}
  process_wanted:usize = const() {"value":32}
  owner_wanted:usize = const() {"value":256}
  raw_shape:bool = compare.eq(raw_size,raw_wanted)
  process_shape:bool = compare.eq(process_size,process_wanted)
  owner_shape:bool = compare.eq(owner_size,owner_wanted)
  input_shapes:bool = bool.and(raw_shape,process_shape)
  shapes:bool = bool.and(input_shapes,owner_shape)
  branch shapes active(raw,process,owner) invalid()
block active(active_raw:mutbuf,active_process:readbuf,active_owner:mutbuf)
  zero_at:usize = const() {"value":0}
  process_end:usize = const() {"value":32}
  process_clear:bool = call(active_process,zero_at,process_end) {"function":"iid_zero"}
  branch process_clear admitted(active_raw,active_owner) inactive()
block admitted(admitted_raw:mutbuf,admitted_owner:mutbuf)
  owner_at:usize = const() {"value":0}
  owner_end:usize = const() {"value":256}
  owner_view:readbuf = borrow.read_range(admitted_owner,owner_at,owner_end)
  owner_valid:bool = call(owner_view) {"function":"iid_owner_valid"}
  _ = loan.end(owner_view)
  branch owner_valid prepare(admitted_raw,admitted_owner) invalid()
block prepare(prepare_raw:mutbuf,prepare_owner:mutbuf)
  operation_at:usize = const() {"value":64}
  result_at:usize = const() {"value":72}
  capture_operation:u64 = const() {"value":0}
  operation_written:u32 = call(prepare_owner,operation_at,capture_operation) {"function":"write_word"}
  result_written:u32 = call(prepare_owner,result_at,capture_operation) {"function":"write_word"}
  jump capture(prepare_raw,prepare_owner)
block capture(capture_raw:mutbuf,capture_owner:mutbuf)
  request_at:usize = const() {"value":64}
  request_size:usize = const() {"value":16}
  saved_at:usize = const() {"value":80}
  saved_size:usize = const() {"value":128}
  capture_request:readbuf = borrow.read_range(capture_owner,request_at,request_size)
  capture_saved:mutbuf = borrow.mut_range(capture_owner,saved_at,saved_size)
  capture_status:u32 = call(capture_request,capture_saved,capture_raw) {"function":"iid_adapter"}
  _ = loan.end(capture_saved)
  _ = loan.end(capture_request)
  zero:u32 = const() {"value":0}
  captured:bool = compare.eq(capture_status,zero)
  branch captured number(capture_raw,capture_owner) adapter_refusal(capture_status)
block number(number_raw:mutbuf,number_owner:mutbuf)
  number_at:usize = const() {"value":80}
  full_number:u64 = call(number_owner,number_at) {"function":"read_frame"}
  mask:u64 = const() {"value":4294967295}
  syscall:u64 = bit.and(full_number,mask)
  getpid:u64 = const() {"value":39}
  is_pid:bool = compare.eq(syscall,getpid)
  branch is_pid pid(number_raw,number_owner) tid_number(number_raw,number_owner,syscall)
block pid(pid_raw:mutbuf,pid_owner:mutbuf)
  tgid_at:usize = const() {"value":24}
  jump value(pid_raw,pid_owner,tgid_at)
block tid_number(tid_raw:mutbuf,tid_owner:mutbuf,tid_syscall:u64)
  gettid:u64 = const() {"value":186}
  is_tid:bool = compare.eq(tid_syscall,gettid)
  branch is_tid tid(tid_raw,tid_owner) ppid_number(tid_raw,tid_owner,tid_syscall)
block tid(tid_tid_raw:mutbuf,tid_tid_owner:mutbuf)
  tid_at:usize = const() {"value":16}
  jump value(tid_tid_raw,tid_tid_owner,tid_at)
block ppid_number(ppid_raw:mutbuf,ppid_owner:mutbuf,ppid_syscall:u64)
  getppid:u64 = const() {"value":110}
  is_ppid:bool = compare.eq(ppid_syscall,getppid)
  branch is_ppid ppid(ppid_raw,ppid_owner) unselected()
block ppid(ppid_ppid_raw:mutbuf,ppid_ppid_owner:mutbuf)
  ppid_at:usize = const() {"value":32}
  jump value(ppid_ppid_raw,ppid_ppid_owner,ppid_at)
block value(value_raw:mutbuf,value_owner:mutbuf,identity_at:usize)
  identity_value:u64 = call(value_owner,identity_at) {"function":"read_frame"}
  value_operation_at:usize = const() {"value":64}
  value_result_at:usize = const() {"value":72}
  publish_operation:u64 = const() {"value":1}
  value_operation_written:u32 = call(value_owner,value_operation_at,publish_operation) {"function":"write_word"}
  value_result_written:u32 = call(value_owner,value_result_at,identity_value) {"function":"write_word"}
  jump publish(value_raw,value_owner)
block publish(publish_raw:mutbuf,publish_owner:mutbuf)
  publish_request_at:usize = const() {"value":64}
  publish_request_size:usize = const() {"value":16}
  publish_saved_at:usize = const() {"value":80}
  publish_saved_size:usize = const() {"value":128}
  publish_request:readbuf = borrow.read_range(publish_owner,publish_request_at,publish_request_size)
  publish_saved:mutbuf = borrow.mut_range(publish_owner,publish_saved_at,publish_saved_size)
  publish_status:u32 = call(publish_request,publish_saved,publish_raw) {"function":"iid_adapter"}
  _ = loan.end(publish_saved)
  _ = loan.end(publish_request)
  jump adapter_refusal(publish_status)
block adapter_refusal(adapter_status:u32)
  full_status:u64 = int.cast(adapter_status) {"mode":"wrap"}
  ret(full_status)
block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
block inactive()
  inactive_status:u64 = const() {"value":17}
  ret(inactive_status)
block unselected()
  unselected_status:u64 = const() {"value":18446744073709551578}
  ret(unselected_status)
end
'''

VALID = '''fn iid_owner_valid(owner:readbuf) -> (bool) effects(read,trap) entry(start)
block start(owner:readbuf)
  prefix_ok:bool = call(owner) {"function":"iid_owner_words"}
  branch prefix_ok reserved(owner) invalid()
block reserved(reserved_owner:readbuf)
  first:usize = const() {"value":208}
  end:usize = const() {"value":256}
  clear:bool = call(reserved_owner,first,end) {"function":"iid_zero"}
  ret(clear)
block invalid()
  malformed:bool = const() {"value":false}
  ret(malformed)
end
fn iid_zero(bytes:readbuf,first:usize,end:usize) -> (bool) effects(read,trap) entry(start)
block start(bytes:readbuf,first:usize,end:usize)
  jump loop(bytes,first,end)
block loop(loop_bytes:readbuf,index:usize,limit:usize)
  more:bool = compare.lt(index,limit)
  branch more byte(loop_bytes,index,limit) yes()
block byte(byte_bytes:readbuf,at:usize,byte_limit:usize)
  value:u8 = buffer.load(byte_bytes,at)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  branch empty next(byte_bytes,at,byte_limit) no()
block next(next_bytes:readbuf,old_at:usize,next_limit:usize)
  one:usize = const() {"value":1}
  after:usize = int.add.wrap(old_at,one)
  jump loop(next_bytes,after,next_limit)
block yes()
  all_empty:bool = const() {"value":true}
  ret(all_empty)
block no()
  dirty:bool = const() {"value":false}
  ret(dirty)
end
'''


def generated(root=ROOT):
    root = Path(root)
    for path, digest in ((ADAPTER, ADAPTER_SHA), (LINUX, LINUX_SHA),
                         (ENTRY, ENTRY_SHA), (OBSERVE, OBSERVE_SHA)):
        assert sha((root / path).read_bytes()) == digest, str(path)
    linux = (root / LINUX).read_bytes()
    assert len(linux) == 74599
    assert hashlib.sha1(b"blob " + str(len(linux)).encode() + b"\0" + linux).hexdigest() == LINUX_BLOB
    for body in (b"SYSCALL_DEFINE0(getpid)\n{\n\treturn task_tgid_vnr(current);\n}",
                 b"SYSCALL_DEFINE0(gettid)\n{\n\treturn task_pid_vnr(current);\n}",
                 b"pid = task_tgid_vnr(rcu_dereference(current->real_parent));"):
        assert linux.count(body) == 1
    adapter = (root / ADAPTER).read_bytes()
    header, retained = adapter.split(b"\n", 1)
    assert header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf"
    assert retained.count(b"fn f0(") == 1
    retained = retained.replace(b"fn f0(", b"fn iid_adapter(", 1)
    assert retained.replace(b"fn iid_adapter(", b"fn f0(", 1) == adapter[len(header)+1:]
    source = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + ",".join(EXPORTS) + ")\n"
    source += BOOT + write_words("new_owner", "identity",
                                [(i * 8, WORDS[i]) for i in range(1, 8)] + [(0, MAGIC)]) + BOOT_END
    source += CURRENT
    for index, offset in enumerate((16, 24, 32, 40)):
        source += (f'  source_{index}:usize = const() {{"value":{offset}}}\n'
                   f'  value_{index}:u64 = call(current_owner,source_{index}) {{"function":"read_req"}}\n'
                   f'  destination_{index}:usize = const() {{"value":{index * 8}}}\n'
                   f'  written_{index}:u32 = call(current_output,destination_{index},value_{index}) {{"function":"write_word"}}\n')
    source += CURRENT_END + SELECT + FRAME
    source += "fn iid_boot_ready(runtime:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(runtime:readbuf)\n"
    source += check_words("runtime", "runtime", ((0, RUNTIME_MAGIC), (8, 1), (16, 11), (32, 0), (104, 1)), "done")
    source += "block done(result:bool)\n  ret(result)\nend\n"
    source += "fn iid_owner_words(owner:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(owner:readbuf)\n"
    source += check_words("owner", "owner", tuple((i * 8, v) for i, v in enumerate(WORDS)), "done")
    source += "block done(result:bool)\n  ret(result)\nend\n" + VALID
    raw = source.encode() + retained
    assert raw.endswith(b"\n") and not raw.endswith(b"\n\n")
    assert re.findall(rb"^fn ([A-Za-z_0-9]+)", raw, re.M) == [
        name.encode() for name in (*EXPORTS, "iid_boot_ready", "iid_owner_words", "iid_owner_valid",
                                  "iid_zero", "iid_adapter", "read_req", "read_frame", "write_word")]
    contract = dict(schema="heptakernel.initial-task-identity-abi.v1",
        source=str(SOURCE), source_sha256=sha(raw), profile="hepta.hia.program.disjoint.v1",
        exports=[
            dict(name=EXPORTS[0], parameters=["readbuf", "readbuf", "mutbuf"], root_bytes=[512, 32, 256],
                 result="u64", effects=["read", "write", "trap"], register_words=6),
            dict(name=EXPORTS[1], parameters=["readbuf", "readbuf", "mutbuf"], root_bytes=[256, 32, 32],
                 result="u64", effects=["read", "write", "trap"], register_words=6),
            dict(name=EXPORTS[2], parameters=["readbuf"], root_bytes=[160],
                 result="u64", effects=["read", "trap"], register_words=2),
            dict(name=EXPORTS[3], parameters=["mutbuf", "readbuf", "mutbuf"], root_bytes=[160, 32, 256],
                 result="u64", effects=["read", "write", "trap"], register_words=6)],
        imports=[], complete_objects=1, ordinary_abi_records=4, external_relocations=0,
        owner=dict(bytes=256, record=[0,64], adapter_request=[64,16], saved=[80,128], reserved=[208,48],
                   fields=["magic", "version", "tid", "tgid", "parent_tgid", "incarnation", "initial_task_kind", "reserved"],
                   initial_words=[str(value) for value in WORDS], mutable_query_scratch=[64,144],
                   current_snapshot_fields=["tid", "tgid", "parent_tgid", "incarnation"]),
        initialization=dict(before_any_write=dict(runtime_magic="HDKINIT1", runtime_version=1,
            runtime_phase=11, runtime_syscall_count=0, runtime_initial_entry_count=1,
            complete_legacy_process32_zero=True, complete_owner256_zero=True),
            record_magic_written_last=True, no_user_PID_input=True, no_reset_or_reuse=True,
            bytewise_publication_is_not_atomic=True),
        status_codes=dict(success=0, shape_or_record_or_boot_phase=MASK-21,
                          dirty_or_repeat_boot=MASK-15, inactive_process=17, unselected_frame=MASK-37,
                          retained_adapter_codes=[0,1,2,3,4,5,6]),
        selector=dict(syscall_number_low32=True, syscall_numbers=[39,110,186], legacy=0, identity=1),
        effects=dict(shape_checked_before_any_payload_access=True,
            all_boot_refusals_preserve_roots=True, current_refusals_preserve_roots=True,
            frame_preflight_refusals_preserve_roots=True, original_process32_always_readonly=True,
            identity_record64_and_reserved48_unchanged_after_boot=True,
            frame_adapter_refusals_may_retain_private_request_scratch=True,
            frame_success_changes_raw_RAX_only=True, current_output_32_bytes_only=True),
        retained_adapter=dict(source=str(ADAPTER), sha256=ADAPTER_SHA, original_function="f0",
            renamed_function="iid_adapter", complete_source_body_preserved=True,
            source_body_sha256=sha(adapter[len(header)+1:]), output_body_sha256=sha(retained),
            original_raw_bytes=160, original_saved_bytes=128, original_request_bytes=16,
            original_CS=67, original_SS=59, original_raw_RAX_offset=112),
        boot_phase_producers=[dict(path=str(ENTRY), sha256=ENTRY_SHA),
                              dict(path=str(OBSERVE), sha256=OBSERVE_SHA)],
        linux=dict(repository="gregkh/linux", commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            path=str(LINUX), bytes=74599, sha256=LINUX_SHA, git_blob=LINUX_BLOB,
            functions=["getpid: task_tgid_vnr(current)", "gettid: task_pid_vnr(current)",
                       "getppid: real_parent task_tgid_vnr under RCU"],
            bounded_scope="Sole initial single-thread process, tid=tgid=1, parent_tgid=0; no namespace/thread/reparenting claim"),
        caller_contract=["The initializer executes exactly once between the original first user-entry begin and enter-user call.",
            "All roots are actual disjoint kernel-owned allocations, supplied by the image caller, never user pointer arguments.",
            "The same protected owner allocation survives every syscall and the unchanged original process32 controls active lifetime.",
            "All handler statuses are checked as complete u64 before entering the original low32 callback classifier.",
            "Single BSP, one active task, masked kernel entry; no SMP, preemption or atomic publication is claimed.",
            "The identity page is outside every user mapping and all old resources; full image and guest proof is separate."],
        qualification=dict(source_candidate=True, native_executed=False, guest_executed=False,
            actual_current_authority_authenticated=False, CPU_time_sampled=False,
            default_runtime_integrated=False, syscall_complete=False, full_linux_acceptance="HOLD"))
    return raw, (json.dumps(contract, indent=2, sort_keys=True) + "\n").encode()


def check(root=ROOT):
    raw, abi = generated(root)
    assert (Path(root) / SOURCE).read_bytes() == raw
    assert (Path(root) / ABI).read_bytes() == abi
    return dict(source=str(SOURCE), source_sha256=sha(raw), abi_sha256=sha(abi))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    source, abi = generated()
    if args.check:
        result = check()
    else:
        for path, raw in ((SOURCE, source), (ABI, abi)):
            (ROOT / path).write_bytes(raw)
        result = check()
    print(json.dumps(dict(status="SOURCE_CHECK_PASS", **result, native_calls=0), sort_keys=True))


if __name__ == "__main__":
    main()
