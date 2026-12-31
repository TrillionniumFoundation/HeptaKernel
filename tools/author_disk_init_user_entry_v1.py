#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the ordinary HIA owner of initial user-entry state publication."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/disk_init_user_entry_v1.hepta"
ABI = ROOT / "compatibility/disk-init-user-entry-v1.json"
EXPORT = "native_disk_init_user_entry_state"
RUNTIME_BYTES = 512
PHASE_AT = 16
COUNT_AT = 104

MODULE = '''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_user_entry_state)
fn native_disk_init_user_entry_state(runtime:mutbuf,stage:u64) -> (u64) effects(read,write,trap) entry(start)
block start(runtime:mutbuf,stage:u64)
  actual:usize = buffer.len(runtime)
  wanted:usize = const() {"value":512}
  shape_ok:bool = compare.eq(actual,wanted)
  branch shape_ok select(runtime,stage) invalid()
block select(state:mutbuf,operation:u64)
  first:u64 = const() {"value":0}
  entering:bool = compare.eq(operation,first)
  branch entering begin(state) select_return(state,operation)
block select_return(return_state:mutbuf,return_operation:u64)
  second:u64 = const() {"value":1}
  returned:bool = compare.eq(return_operation,second)
  branch returned unexpected(return_state) invalid()
block begin(begin_state:mutbuf)
  phase_at:usize = const() {"value":16}
  entering_phase:u64 = const() {"value":11}
  phase_written:u32 = call(begin_state,phase_at,entering_phase) {"function":"user_entry_write_word"}
  count_at:usize = const() {"value":104}
  count:u64 = call(begin_state,count_at) {"function":"user_entry_read_word"}
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(count,one)
  count_written:u32 = call(begin_state,count_at,next) {"function":"user_entry_write_word"}
  success:u64 = const() {"value":0}
  ret(success)
block unexpected(unexpected_state:mutbuf)
  failed_phase_at:usize = const() {"value":16}
  failed_phase:u64 = const() {"value":14}
  failed_written:u32 = call(unexpected_state,failed_phase_at,failed_phase) {"function":"user_entry_write_word"}
  fatal:u64 = const() {"value":1}
  ret(fatal)
block invalid()
  refused:u64 = const() {"value":18446744073709551594}
  ret(refused)
end
fn user_entry_read_word(state:mutbuf,offset:usize) -> (u64) effects(read,trap) entry(start)
block start(state:mutbuf,offset:usize)
  zero_index:usize = const() {"value":0}
  zero_value:u64 = const() {"value":0}
  jump loop(state,offset,zero_index,zero_value)
block loop(loop_state:mutbuf,loop_offset:usize,index:usize,value:u64)
  width:usize = const() {"value":8}
  more:bool = compare.lt(index,width)
  branch more byte(loop_state,loop_offset,index,value) done(value)
block byte(byte_state:mutbuf,byte_offset:usize,byte_index:usize,byte_value:u64)
  address:usize = int.add.wrap(byte_offset,byte_index)
  eight:usize = const() {"value":8}
  shift_index:usize = int.mul.wrap(byte_index,eight)
  shift:u64 = int.cast(shift_index) {"mode":"wrap"}
  part:u8 = buffer.load(byte_state,address)
  widened:u64 = int.cast(part) {"mode":"wrap"}
  shifted:u64 = int.shl.checked(widened,shift)
  combined:u64 = bit.or(byte_value,shifted)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(byte_index,one)
  jump loop(byte_state,byte_offset,next,combined)
block done(result:u64)
  ret(result)
end
fn user_entry_write_word(state:mutbuf,offset:usize,value:u64) -> (u32) effects(write,trap) entry(start)
block start(state:mutbuf,offset:usize,value:u64)
  zero:usize = const() {"value":0}
  jump loop(state,offset,value,zero)
block loop(loop_state:mutbuf,loop_offset:usize,loop_value:u64,index:usize)
  width:usize = const() {"value":8}
  more:bool = compare.lt(index,width)
  branch more byte(loop_state,loop_offset,loop_value,index) done()
block byte(byte_state:mutbuf,byte_offset:usize,byte_value:u64,byte_index:usize)
  address:usize = int.add.wrap(byte_offset,byte_index)
  eight:usize = const() {"value":8}
  shift_index:usize = int.mul.wrap(byte_index,eight)
  shift:u64 = int.cast(shift_index) {"mode":"wrap"}
  shifted:u64 = int.shr.checked(byte_value,shift)
  part:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(byte_state,address,part)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(byte_index,one)
  jump loop(byte_state,byte_offset,byte_value,next)
block done()
  success:u32 = const() {"value":0}
  ret(success)
end
'''


def module():
    return MODULE.encode()


def contract(raw):
    return dict(
        schema="heptakernel.disk-init-user-entry.v1",
        source=str(SOURCE.relative_to(ROOT)),
        source_sha256=hashlib.sha256(raw).hexdigest(),
        export=EXPORT, profile="hepta.hia.program.disjoint.v1",
        parameters=["mutbuf", "u64"], result="u64", effects=["read", "write", "trap"],
        machine_argument_words=3, exact_runtime_bytes=RUNTIME_BYTES,
        runtime_fields=dict(phase=PHASE_AT, initial_entry_count=COUNT_AT),
        stages={"0": dict(name="before-initial-user-entry", phase=11, result=0,
                           writes=[[16, 8], [104, 8]],
                           order=["write phase 11", "read complete count", "write wrapped count + 1"]),
                "1": dict(name="unexpected-initial-entry-return", phase=14, result=1,
                           writes=[[16, 8]], order=["write phase 14", "return full-u64 fatal code 1"])},
        shape_or_stage_refusal=-22, full_width_stage_and_length=True,
        refusal_before_memory_access=True, count_bits=64, counter_wrap=True,
        unlisted_runtime_bytes_unchanged=True, phase_value_not_prevalidated=True,
        counter_value_not_prevalidated=True, stage_not_dereferenced=True,
        caller_scope="single BSP, IF clear, after timer activation, before the initial CPL3 transfer",
        exclusive_runtime_lifetime_required=True, initial_frame_terminal_unchanged=True,
        architectural_transfer_performed_by_component=False,
        privileged_operations=False, guest_executions=0, runtime_qualified=False,
        full_linux_acceptance="HOLD")


def check():
    raw = module()
    assert SOURCE.read_bytes() == raw
    assert ABI.read_bytes() == (json.dumps(contract(raw), sort_keys=True, indent=2) + "\n").encode()
    return dict(status="SOURCE_BOUND", source_sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        assert not SOURCE.exists() and not ABI.exists()
        SOURCE.write_bytes(module())
        ABI.write_text(json.dumps(contract(module()), sort_keys=True, indent=2) + "\n")
    print(json.dumps(check(), sort_keys=True))


if __name__ == "__main__":
    main()
