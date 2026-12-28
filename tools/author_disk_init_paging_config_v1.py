#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the ordinary HIA cold paging-header configuration owner."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/disk_init_paging_config_v1.hepta"
ABI = ROOT / "compatibility/disk-init-paging-config-v1.json"
EXPORT = "native_disk_init_paging_config"

ENTRY = r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_paging_config)
fn native_disk_init_paging_config(header:mutbuf,phase:readbuf,request:readbuf) -> (u64) effects(read,write,trap) entry(start)
block start(header:mutbuf,phase:readbuf,request:readbuf)
  header_size:usize = buffer.len(header)
  header_expected:usize = const() {"value":64}
  header_ok:bool = compare.eq(header_size,header_expected)
  phase_size:usize = buffer.len(phase)
  phase_expected:usize = const() {"value":8}
  phase_ok:bool = compare.eq(phase_size,phase_expected)
  request_size:usize = buffer.len(request)
  request_expected:usize = const() {"value":40}
  request_ok:bool = compare.eq(request_size,request_expected)
  shapes01:bool = bool.and(header_ok,phase_ok)
  shapes:bool = bool.and(shapes01,request_ok)
  branch shapes phase_check(header,phase,request) invalid()
block phase_check(ph:mutbuf,pp:readbuf,pr:readbuf)
  phase_at:usize = const() {"value":0}
  phase_word:u64 = call(pp,phase_at) {"function":"paging_config_read_word"}
  phase_required:u64 = const() {"value":2}
  phase_ready:bool = compare.eq(phase_word,phase_required)
  branch phase_ready request_check(ph,pr) busy()
block request_check(qh:mutbuf,qr:readbuf)
  header_at:usize = const() {"value":0}
  root_at:usize = const() {"value":8}
  copy_at:usize = const() {"value":16}
  end_at:usize = const() {"value":24}
  version_at:usize = const() {"value":32}
  base:u64 = call(qr,header_at) {"function":"paging_config_read_word"}
  root:u64 = call(qr,root_at) {"function":"paging_config_read_word"}
  copy:u64 = call(qr,copy_at) {"function":"paging_config_read_word"}
  end:u64 = call(qr,end_at) {"function":"paging_config_read_word"}
  version:u64 = call(qr,version_at) {"function":"paging_config_read_word"}
  version_one:u64 = const() {"value":1}
  version_ok:bool = compare.eq(version,version_one)
  geometry_ok:bool = call(base,root,copy,end) {"function":"paging_config_geometry"}
  request_valid:bool = bool.and(version_ok,geometry_ok)
  branch request_valid empty(qh,root,copy,end) invalid()
block empty(eh:mutbuf,er:u64,ec:u64,ee:u64)
  first:usize = const() {"value":0}
  limit:usize = const() {"value":64}
  clear:bool = call(eh,first,limit) {"function":"paging_config_empty"}
  branch clear publish(eh,er,ec,ee) busy()
block publish(wh:mutbuf,wr:u64,wc:u64,we:u64)
'''

GEOMETRY = r'''block invalid()
  invalid_status:u64 = const() {"value":18446744073709551594}
  ret(invalid_status)
block busy()
  busy_status:u64 = const() {"value":18446744073709551600}
  ret(busy_status)
end
fn paging_config_geometry(base:u64,root:u64,copy:u64,end:u64) -> (bool) effects() entry(start)
block start(base:u64,root:u64,copy:u64,end:u64)
  first:u64 = const() {"value":1048576}
  maximum:u64 = const() {"value":6156288}
  mask:u64 = const() {"value":4095}
  zero:u64 = const() {"value":0}
  end_bits:u64 = bit.and(end,mask)
  end_aligned:bool = compare.eq(end_bits,zero)
  end_low:bool = compare.gt(end,first)
  end_high:bool = compare.le(end,maximum)
  header_bytes:u64 = const() {"value":64}
  table_bytes:u64 = const() {"value":24576}
  copy_bytes:u64 = const() {"value":8192}
  header_valid:bool = call(base,header_bytes,end) {"function":"paging_config_extent"}
  tables_valid:bool = call(root,table_bytes,end) {"function":"paging_config_extent"}
  copy_valid:bool = call(copy,copy_bytes,end) {"function":"paging_config_extent"}
  header_tables:bool = call(base,header_bytes,root,table_bytes) {"function":"paging_config_disjoint"}
  header_copy:bool = call(base,header_bytes,copy,copy_bytes) {"function":"paging_config_disjoint"}
  tables_copy:bool = call(root,table_bytes,copy,copy_bytes) {"function":"paging_config_disjoint"}
  combined0:bool = bool.and(end_aligned,end_low)
  combined1:bool = bool.and(combined0,end_high)
  combined2:bool = bool.and(combined1,header_valid)
  combined3:bool = bool.and(combined2,tables_valid)
  combined4:bool = bool.and(combined3,copy_valid)
  combined5:bool = bool.and(combined4,header_tables)
  combined6:bool = bool.and(combined5,header_copy)
  combined7:bool = bool.and(combined6,tables_copy)
  ret(combined7)
end
fn paging_config_extent(base:u64,size:u64,end:u64) -> (bool) effects() entry(start)
block start(base:u64,size:u64,end:u64)
  minimum:u64 = const() {"value":1048576}
  mask:u64 = const() {"value":4095}
  zero:u64 = const() {"value":0}
  bits:u64 = bit.and(base,mask)
  aligned:bool = compare.eq(bits,zero)
  lower:bool = compare.ge(base,minimum)
  limit:u64 = int.add.wrap(base,size)
  no_wrap:bool = compare.gt(limit,base)
  upper:bool = compare.le(limit,end)
  pair0:bool = bool.and(aligned,lower)
  pair1:bool = bool.and(no_wrap,upper)
  result:bool = bool.and(pair0,pair1)
  ret(result)
end
fn paging_config_disjoint(left:u64,left_bytes:u64,right:u64,right_bytes:u64) -> (bool) effects() entry(start)
block start(left:u64,left_bytes:u64,right:u64,right_bytes:u64)
  left_end:u64 = int.add.wrap(left,left_bytes)
  right_end:u64 = int.add.wrap(right,right_bytes)
  left_first:bool = compare.le(left_end,right)
  right_first:bool = compare.le(right_end,left)
  apart:bool = bool.or(left_first,right_first)
  ret(apart)
end
'''

HELPERS = r'''fn paging_config_empty(state:mutbuf,begin:usize,end:usize) -> (bool) effects(read,trap) entry(start)
block start(state:mutbuf,begin:usize,end:usize)
  jump loop(state,begin,end)
block loop(ls:mutbuf,li:usize,le:usize)
  more:bool = compare.lt(li,le)
  branch more read(ls,li,le) yes()
block read(rs:mutbuf,ri:usize,re:usize)
  value:u8 = buffer.load(rs,ri)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(ri,one)
  branch empty loop(rs,next,re) no()
block yes()
  accepted:bool = const() {"value":true}
  ret(accepted)
block no()
  refused:bool = const() {"value":false}
  ret(refused)
end
fn paging_config_read_word(work:readbuf,at:usize) -> (u64) effects(read,trap) entry(start)
block start(work:readbuf,at:usize)
  index:usize = const() {"value":0}
  value:u64 = const() {"value":0}
  jump loop(work,at,index,value)
block loop(lwork:readbuf,lat:usize,lindex:usize,lvalue:u64)
  width:usize = const() {"value":8}
  more:bool = compare.lt(lindex,width)
  branch more byte(lwork,lat,lindex,lvalue) done(lvalue)
block byte(bwork:readbuf,bat:usize,bindex:usize,bvalue:u64)
  position:usize = int.add.wrap(bat,bindex)
  eight:usize = const() {"value":8}
  shift_index:usize = int.mul.wrap(bindex,eight)
  shift:u64 = int.cast(shift_index) {"mode":"wrap"}
  part:u8 = buffer.load(bwork,position)
  wide:u64 = int.cast(part) {"mode":"wrap"}
  shifted:u64 = int.shl.checked(wide,shift)
  combined:u64 = bit.or(bvalue,shifted)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(bindex,one)
  jump loop(bwork,bat,next,combined)
block done(result:u64)
  ret(result)
end
fn paging_config_write_word(state:mutbuf,at:usize,value:u64) -> (u32) effects(write,trap) entry(start)
block start(state:mutbuf,at:usize,value:u64)
  zero:usize = const() {"value":0}
  jump loop(state,at,value,zero)
block loop(ls:mutbuf,la:usize,lv:u64,li:usize)
  width:usize = const() {"value":8}
  more:bool = compare.lt(li,width)
  branch more byte(ls,la,lv,li) done()
block byte(bs:mutbuf,ba:usize,bv:u64,bi:usize)
  address:usize = int.add.wrap(ba,bi)
  eight:usize = const() {"value":8}
  shift_index:usize = int.mul.wrap(bi,eight)
  shift:u64 = int.cast(shift_index) {"mode":"wrap"}
  shifted:u64 = int.shr.checked(bv,shift)
  value_byte:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bs,address,value_byte)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(bi,one)
  jump loop(bs,ba,bv,next)
block done()
  success:u32 = const() {"value":0}
  ret(success)
end
'''

def module():
    words = (3, 0x100000, "we", "wr", 0, 0, 0, "wc")
    lines = []
    for index, value in enumerate(words):
        lines.append(f'  word{index}_at:usize = const() {{"value":{index * 8}}}')
        if isinstance(value, int):
            lines.append(f'  word{index}:u64 = const() {{"value":{value}}}')
        else:
            lines.append(f'  word{index}_delta:u64 = const() {{"value":0}}')
            lines.append(f'  word{index}:u64 = int.add.wrap({value},word{index}_delta)')
        lines.append(f'  word{index}_written:u32 = call(wh,word{index}_at,word{index}) {{"function":"paging_config_write_word"}}')
    lines.extend(('  success:u64 = const() {"value":0}', '  ret(success)'))
    return (ENTRY + "\n".join(lines) + "\n" + GEOMETRY + HELPERS).encode()


def contract(raw):
    return dict(schema="heptakernel.disk-init-paging-config-abi.v1",
        export=EXPORT, profile="hepta.hia.program.disjoint.v1",
        source_sha256=hashlib.sha256(raw).hexdigest(),
        parameters=[dict(name="header",type="mutbuf",bytes=64),
                    dict(name="phase",type="readbuf",bytes=8),
                    dict(name="request",type="readbuf",bytes=40)],
        machine_argument_words=6, result="u64", effects=["read","write","trap"],
        request_words=["paging_request","pml4","user_first","__kernel_end",1],
        required_phase=2, required_initial_header="all 64 bytes zero",
        published_words=[3,0x100000,"__kernel_end","pml4",0,0,0,"user_first"],
        only_write_interval=[0,64], readonly_views_preserved=["phase","request"],
        image_start=0x100000,image_end_maximum=0x5df000,alignment=4096,
        numeric_extents=dict(header=64,tables=24576,copy_pages=8192),
        geometry_extents_pairwise_disjoint=True,
        refusal_statuses=dict(invalid=((1<<64)-22),busy=((1<<64)-16)),
        validation_order=["all exact view lengths","phase","version and numeric geometry","complete zero header"],
        failure_preserves_all_views=True, repeat_after_success="busy",
        caller_preconditions=["valid accessible views","three views mutually disjoint",
            "readonly request values bound to actual pointers by final ELF"],
        component_checks_actual_buffer_pointer_identity=False,
        intended_call_after="memory_start_guard_return",
        intended_call_before="paging_arguments_site",
        original_static_header_removed_only_in_independent_candidate=True,
        default_runtime_installed=False, guest_executions=0,
        full_linux_acceptance="HOLD")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    raw=module()
    abi=(json.dumps(contract(raw),indent=2,sort_keys=True)+"\n").encode()
    if args.check:
        assert SOURCE.read_bytes()==raw and ABI.read_bytes()==abi
    else:
        assert not SOURCE.exists() and not ABI.exists(),"fresh source/ABI required"
        SOURCE.write_bytes(raw); ABI.write_bytes(abi)
    print(json.dumps(dict(status="SOURCE_PASS",source_sha256=hashlib.sha256(raw).hexdigest(),
                         source_bytes=len(raw)),sort_keys=True))


if __name__=="__main__":
    main()
