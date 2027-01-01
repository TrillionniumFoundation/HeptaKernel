#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate empty-children getrusage route over the complete runtime105."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Source derivation requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"tests")]
import author_task_getrusage_owned_frame as owned
import author_disk_init_user_entry_boot_v1 as initial
EXPORT = "native_disk_init_getrusage_nochild_frame_v1"
SOURCE = ROOT/"src/disk_init_getrusage_nochild_frame_v1.hepta"
ABI = ROOT/"compatibility/disk-init-getrusage-nochild-v1-abi.json"
BOOT = ROOT/"arch/x86_64/disk_init_getrusage_nochild_v1_boot.S"
ORIGINAL_BOOT = ROOT/"arch/x86_64/disk_init_user_entry_boot_v1.S"
PROVIDERS = (
    "src/task_getrusage_owned_frame.hepta",
    "src/task_getrusage_values_step.hepta",
    "src/task_rusage_values.hepta",
    "src/disk_init_usercopy_frame.hepta",
    "src/disk_init_usercopy_plan.hepta",
    "src/disk_init_usercopy_transfer.hepta",
)
sha = lambda value: hashlib.sha256(value).hexdigest()
PINS = {'src/task_getrusage_owned_frame.hepta': '49057fd3f685fc028642680f99f082859b7fb8f26ac75e027aa52d59386e0ab7', 'src/task_getrusage_values_step.hepta': '1bf2290e7227ad3b87535c918fff91745c0fb7822c5f492d2590f041add49836', 'src/task_rusage_values.hepta': '037eba66890910ecf296688865dc14f69cbcdb2330ae73d28189d72e11ebf27f', 'src/disk_init_usercopy_frame.hepta': 'd337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e', 'src/disk_init_usercopy_plan.hepta': '0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe', 'src/disk_init_usercopy_transfer.hepta': 'b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff'}
SELECT_EXPORT = "native_disk_init_getrusage_nochild_select_v1"
SOURCE_TEXT = "fn native_disk_init_getrusage_nochild_select_v1(raw:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(raw:readbuf)\n  size:usize = buffer.len(raw)\n  expected:usize = const() {\"value\":160}\n  shape:bool = compare.eq(size,expected)\n  branch shape number(raw) invalid()\nblock number(number_raw:readbuf)\n  offset:usize = const() {\"value\":112}\n  raw_nr:u64 = call(number_raw,offset) {\"function\":\"gnc_read_request\"}\n  nr:u32 = int.cast(raw_nr) {\"mode\":\"wrap\"}\n  expected_nr:u32 = const() {\"value\":98}\n  selected:bool = compare.eq(nr,expected_nr)\n  branch selected selector(number_raw) legacy()\nblock selector(selector_raw:readbuf)\n  who_offset:usize = const() {\"value\":72}\n  raw_who:u64 = call(selector_raw,who_offset) {\"function\":\"gnc_read_request\"}\n  who:u32 = int.cast(raw_who) {\"mode\":\"wrap\"}\n  self:u32 = const() {\"value\":0}\n  thread:u32 = const() {\"value\":1}\n  self_selected:bool = compare.eq(who,self)\n  thread_selected:bool = compare.eq(who,thread)\n  preserved:bool = bool.or(self_selected,thread_selected)\n  branch preserved legacy() children()\nblock legacy()\n  legacy_action:u64 = const() {\"value\":0}\n  ret(legacy_action)\nblock children()\n  owned_action:u64 = const() {\"value\":1}\n  ret(owned_action)\nblock invalid()\n  invalid_status:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_status)\nend\nfn native_disk_init_getrusage_nochild_frame_v1(raw:mutbuf,owners:readbuf,context:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)\nblock start(raw:mutbuf,owners:readbuf,context:mutbuf)\n  raw_bytes:usize = buffer.len(raw)\n  raw_required:usize = const() {\"value\":160}\n  raw_shape:bool = compare.eq(raw_bytes,raw_required)\n  owner_bytes:usize = buffer.len(owners)\n  owner_required:usize = const() {\"value\":65600}\n  owner_shape:bool = compare.eq(owner_bytes,owner_required)\n  context_bytes:usize = buffer.len(context)\n  context_required:usize = const() {\"value\":5344}\n  context_shape:bool = compare.eq(context_bytes,context_required)\n  pair_shape:bool = bool.and(raw_shape,owner_shape)\n  all_shape:bool = bool.and(pair_shape,context_shape)\n  branch all_shape number(raw,owners,context) invalid()\nblock number(number_raw:mutbuf,number_owners:readbuf,number_context:mutbuf)\n  nr_offset:usize = const() {\"value\":112}\n  raw_nr:u64 = call(number_raw,nr_offset) {\"function\":\"gnc_read64\"}\n  nr:u32 = int.cast(raw_nr) {\"mode\":\"wrap\"}\n  nr98:u32 = const() {\"value\":98}\n  selected:bool = compare.eq(nr,nr98)\n  branch selected selector(number_raw,number_owners,number_context) unsupported()\nblock selector(selector_raw:mutbuf,selector_owners:readbuf,selector_context:mutbuf)\n  who_offset:usize = const() {\"value\":72}\n  raw_who:u64 = call(selector_raw,who_offset) {\"function\":\"gnc_read64\"}\n  who:u32 = int.cast(raw_who) {\"mode\":\"wrap\"}\n  self:u32 = const() {\"value\":0}\n  thread:u32 = const() {\"value\":1}\n  self_selected:bool = compare.eq(who,self)\n  thread_selected:bool = compare.eq(who,thread)\n  preserved:bool = bool.or(self_selected,thread_selected)\n  branch preserved unsupported() children(selector_raw,selector_owners,selector_context)\nblock children(children_raw:mutbuf,children_owners:readbuf,children_context:mutbuf)\n  initialized:u32 = call(children_context) {\"function\":\"gnc_zero_children\"}\n  status:u64 = call(children_raw,children_owners,children_context) {\"function\":\"native_task_getrusage_owned_frame\"}\n  ret(status)\nblock invalid()\n  invalid_status:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_status)\nblock unsupported()\n  unsupported_status:u64 = const() {\"value\":18446744073709551578}\n  ret(unsupported_status)\nend\nfn gnc_zero_children(context:mutbuf) -> (u32) effects(write,trap) entry(start)\nblock start(context:mutbuf)\n  first:usize = const() {\"value\":0}\n  jump clearing(context,first)\nblock clearing(clearing_context:mutbuf,index:usize)\n  limit:usize = const() {\"value\":272}\n  more:bool = compare.lt(index,limit)\n  branch more byte(clearing_context,index) records(clearing_context)\nblock byte(byte_context:mutbuf,byte_index:usize)\n  zero:u8 = const() {\"value\":0}\n  _ = buffer.store(byte_context,byte_index,zero)\n  step:usize = const() {\"value\":1}\n  next:usize = int.add.wrap(byte_index,step)\n  jump clearing(byte_context,next)\nblock records(records_context:mutbuf)\n  version:u64 = const() {\"value\":1}\n  page_shift:u64 = const() {\"value\":12}\n  header:usize = const() {\"value\":0}\n  self_version:usize = const() {\"value\":8}\n  self_shift:usize = const() {\"value\":16}\n  children_version:usize = const() {\"value\":96}\n  children_shift:usize = const() {\"value\":104}\n  thread_version:usize = const() {\"value\":184}\n  thread_shift:usize = const() {\"value\":192}\n  wrote_header:u32 = call(records_context,header,version) {\"function\":\"gnc_write64\"}\n  wrote_self_version:u32 = call(records_context,self_version,version) {\"function\":\"gnc_write64\"}\n  wrote_self_shift:u32 = call(records_context,self_shift,page_shift) {\"function\":\"gnc_write64\"}\n  wrote_children_version:u32 = call(records_context,children_version,version) {\"function\":\"gnc_write64\"}\n  wrote_children_shift:u32 = call(records_context,children_shift,page_shift) {\"function\":\"gnc_write64\"}\n  wrote_thread_version:u32 = call(records_context,thread_version,version) {\"function\":\"gnc_write64\"}\n  wrote_thread_shift:u32 = call(records_context,thread_shift,page_shift) {\"function\":\"gnc_write64\"}\n  done:u32 = const() {\"value\":0}\n  ret(done)\nend\nfn gnc_read64(root:mutbuf,offset:usize) -> (u64) effects(read,trap) entry(start)\nblock start(root:mutbuf,offset:usize)\n  zero:u64 = const() {\"value\":0}\n  jump loop(root,offset,zero,zero)\nblock loop(loop_root:mutbuf,loop_offset:usize,index:u64,value:u64)\n  eight:u64 = const() {\"value\":8}\n  more:bool = compare.lt(index,eight)\n  branch more byte(loop_root,loop_offset,index,value) done(value)\nblock byte(byte_root:mutbuf,byte_offset:usize,byte_index:u64,byte_value:u64)\n  index_usize:usize = int.cast(byte_index) {\"mode\":\"wrap\"}\n  at:usize = int.add.wrap(byte_offset,index_usize)\n  octet:u8 = buffer.load(byte_root,at)\n  wide:u64 = int.cast(octet) {\"mode\":\"wrap\"}\n  width:u64 = const() {\"value\":8}\n  shift:u64 = int.mul.wrap(byte_index,width)\n  part:u64 = int.shl.checked(wide,shift)\n  combined:u64 = bit.or(byte_value,part)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(byte_index,one)\n  jump loop(byte_root,byte_offset,next,combined)\nblock done(done_value:u64)\n  ret(done_value)\nend\nfn gnc_write64(root:mutbuf,offset:usize,value:u64) -> (u32) effects(write,trap) entry(start)\nblock start(root:mutbuf,offset:usize,value:u64)\n  zero:u64 = const() {\"value\":0}\n  jump loop(root,offset,value,zero)\nblock loop(loop_root:mutbuf,loop_offset:usize,loop_value:u64,index:u64)\n  eight:u64 = const() {\"value\":8}\n  more:bool = compare.lt(index,eight)\n  branch more byte(loop_root,loop_offset,loop_value,index) done()\nblock byte(byte_root:mutbuf,byte_offset:usize,byte_value:u64,byte_index:u64)\n  index_usize:usize = int.cast(byte_index) {\"mode\":\"wrap\"}\n  at:usize = int.add.wrap(byte_offset,index_usize)\n  width:u64 = const() {\"value\":8}\n  shift:u64 = int.mul.wrap(byte_index,width)\n  part:u64 = int.shr.checked(byte_value,shift)\n  octet:u8 = int.cast(part) {\"mode\":\"wrap\"}\n  _ = buffer.store(byte_root,at,octet)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(byte_index,one)\n  jump loop(byte_root,byte_offset,byte_value,next)\nblock done()\n  done_zero:u32 = const() {\"value\":0}\n  ret(done_zero)\nend\nfn gnc_read_request(root:readbuf,offset:usize) -> (u64) effects(read,trap) entry(start)\nblock start(root:readbuf,offset:usize)\n  zero:u64 = const() {\"value\":0}\n  jump loop(root,offset,zero,zero)\nblock loop(loop_root:readbuf,loop_offset:usize,index:u64,value:u64)\n  eight:u64 = const() {\"value\":8}\n  more:bool = compare.lt(index,eight)\n  branch more byte(loop_root,loop_offset,index,value) done(value)\nblock byte(byte_root:readbuf,byte_offset:usize,byte_index:u64,byte_value:u64)\n  index_usize:usize = int.cast(byte_index) {\"mode\":\"wrap\"}\n  at:usize = int.add.wrap(byte_offset,index_usize)\n  octet:u8 = buffer.load(byte_root,at)\n  wide:u64 = int.cast(octet) {\"mode\":\"wrap\"}\n  width:u64 = const() {\"value\":8}\n  shift:u64 = int.mul.wrap(byte_index,width)\n  part:u64 = int.shl.checked(wide,shift)\n  combined:u64 = bit.or(byte_value,part)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(byte_index,one)\n  jump loop(byte_root,byte_offset,next,combined)\nblock done(done_value:u64)\n  ret(done_value)\nend\n"
TRANSPORT = "getrusage_select_arguments_site:\n    movq captured_frame(%rip),%rdi\n    movl $160,%esi\ngetrusage_select_call_site:\n    call native_disk_init_getrusage_nochild_select_v1\ngetrusage_select_call_return:\n    testq %rax,%rax\n    je bridge_arguments_site\ngetrusage_select_legacy_guard_return:\n    cmpq $1,%rax\n    jne fatal_status\ngetrusage_select_owned_guard_return:\ngetrusage_nochild_arguments_site:\n    movq captured_frame(%rip),%rdi\n    movl $160,%esi\n    leaq system_context(%rip),%rdx\n    movl $65600,%ecx\n    leaq getrusage_nochild_context(%rip),%r8\n    movl $5344,%r9d\ngetrusage_nochild_call_site:\n    call native_disk_init_getrusage_nochild_frame_v1\ngetrusage_nochild_call_return:\n    testq %rax,%rax\n    jne fatal_status\ngetrusage_nochild_status_guard_return:\n    jmp bridge_call_return\ngetrusage_nochild_transport_end:\n"
WORKSPACE = "\n/* Dedicated supervisor workspace beyond every retained runtime105 resource. */\n.section .bss,\"aw\",@nobits\n.balign 4096\ngetrusage_nochild_pages:\ngetrusage_nochild_context:\n    .skip 5344\ngetrusage_nochild_context_end:\n    .skip 2848\ngetrusage_nochild_pages_end:\n.if getrusage_nochild_context_end-getrusage_nochild_context != 5344\n.error \"getrusage scratch must be exactly 5344 bytes\"\n.endif\n.if getrusage_nochild_pages_end-getrusage_nochild_pages != 8192\n.error \"getrusage scratch must own exactly two pages\"\n.endif\n"

def source():
    assert owned.SOURCE.read_bytes() == owned.source()
    for name,digest in PINS.items():assert sha((ROOT/name).read_bytes()) == digest,name
    original=owned.SOURCE.read_bytes()
    head,body=original.split(b"\nfn ",1)
    imports=[line for line in head.splitlines() if line.startswith(b"import ")]
    assert len(imports)==3
    result=b"hia-asm.v1 hepta.hia.program.userviews.v1 selfhost_elf\nexports("+SELECT_EXPORT.encode()+b","+EXPORT.encode()+b")\n"
    result+=b"\n".join(imports)+b"\n"+SOURCE_TEXT.encode()+b"fn "+body
    assert result.count(b"fn "+body)==1
    return result

def boot():
    initial.check()
    original=ORIGINAL_BOOT.read_bytes()
    marker=b"callback_observe_guard_return:\nbridge_arguments_site:\n"
    replacement=b"callback_observe_guard_return:\n"+TRANSPORT.encode()+b"bridge_arguments_site:\n"
    assert original.count(marker)==1
    result=original.replace(marker,replacement)+WORKSPACE.encode()
    assert result[:-len(WORKSPACE.encode())].replace(replacement,marker)==original
    assert result.count(b"    call native_disk_init_usercopy_frame\n")==1
    assert b"    movl $122880,%r9d\nbridge_call_site:\n" in result
    return result

def contract():
    return dict(schema="heptakernel.disk-init-getrusage-nochild-v1.abi",source=SOURCE.relative_to(ROOT).as_posix(),
      source_sha256=sha(source()),export=EXPORT,profile="hepta.hia.program.userviews.v1",
      parameters=["mutbuf","readbuf","mutbuf"],result="u64",effects=["privilege","read","write","trap"],
      machine_argument_words=6,root_bytes=[160,65600,5344],
      selector=dict(export=SELECT_EXPORT,profile="hepta.hia.program.userviews.v1",parameters=["readbuf"],
                    result="u64",effects=["read","trap"],root_bytes=[160],legacy_action=0,owned_action=1,
                    other_status="Full-width fail-stop; never truncate to an action"),
      context=dict(original_system_bytes=122880,original_system_layout_unchanged=True,owners_offset=0,owners_bytes=65600,
                   separate_getrusage_bytes=5344,page_owned_bytes=8192,page_size=4096,padding_bytes=2848,
                   no_original_padding_reused=True,boot_memory_admission_bytes=184240),
      syscall=dict(number=98,selector_normalization="low32",children_selector=4294967295,children_result_bytes=144,
                   self_thread="Delegate unchanged to original complete bridge",
                   invalid_selector="Existing owned getrusage EINVAL before usercopy"),
      empty_children=dict(required_runtime_objects=105,original_objects_preserved=True,additional_objects=3,
        finite_closed_graph_required=True,no_creation_capability_required=True,dynamic_task_authority=False,
        self_thread_accounting_produced=False,timer_repurposed=False,guest_creation_controls=[56,57,58,435]),
      return_protocol=dict(component_status="full u64; only zero enters retained callback dispatch",linux_result="raw frame RAX only",
                           partial_copy="-EFAULT with the actual accepted prefix retained"),
      dependencies={name:dict(bytes=(ROOT/name).stat().st_size,sha256=sha((ROOT/name).read_bytes())) for name in PROVIDERS},
      boot=dict(original=ORIGINAL_BOOT.relative_to(ROOT).as_posix(),original_sha256=sha(ORIGINAL_BOOT.read_bytes()),
                source=BOOT.relative_to(ROOT).as_posix(),sha256=sha(boot()),inverse_recovers_original=True),
      scope=dict(source_only=True,guest_qualified=False,default_runtime_adopted=False,full_linux_acceptance="HOLD"))

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--write",action="store_true")
    parser.add_argument("--check",action="store_true");args=parser.parse_args()
    generated={SOURCE:source(),BOOT:boot(),ABI:(json.dumps(contract(),sort_keys=True,indent=2)+"\n").encode()}
    if args.write:
        for path,data in generated.items():path.write_bytes(data)
    for path,data in generated.items():assert path.read_bytes()==data,str(path)
    print(json.dumps(dict(status="SOURCE_MATCH",sources={str(p.relative_to(ROOT)):sha(d) for p,d in generated.items()},
                         native_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
