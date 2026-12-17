#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recompose the FIONBIO owner from typed HIA and exact retained helper bodies."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('FIONBIO source binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_fionbio.hepta'
ABI=ROOT/'compatibility/disk-init-fionbio-abi.json'
RETAINED={
  "adapter": {
    "path": "src/x86_vfs_syscall_frame.hepta",
    "blob": "030c61c7833f28cad523b5553d194ebebcb4d127",
    "names": {
      "f0": "fb_adapter",
      "read_req": "fb_adapter_read_req",
      "read_frame": "fb_adapter_read_frame",
      "write_word": "fb_adapter_write_word"
    }
  },
  "graph": {
    "path": "src/x86_vfs_fionread_syscalls.hepta",
    "blob": "c060e825d8c6f66b72d4bdf9a56e18af564ffc86",
    "names": {
      "fr_state_valid": "fb_graph_state_valid",
      "fr_fd_valid": "fb_graph_fd_valid",
      "fr_ofd_valid": "fb_graph_ofd_valid",
      "fr_count_refs": "fb_graph_count_refs",
      "fr_ofd_base": "fb_graph_ofd_base",
      "fr_request_at": "fb_graph_request_at",
      "fr_state_at": "fb_graph_state_at",
      "fr_field": "fb_graph_field",
      "fr_read_request_u64": "fb_graph_read_request_u64",
      "fr_read_table_u64": "fb_graph_read_table_u64"
    }
  },
  "authored_functions": [
    "native_disk_init_fionbio_preflight",
    "fb_fd_target",
    "fb_flags_valid",
    "native_disk_init_fionbio_commit",
    "native_disk_init_fionbio_frame",
    "fb_adapter_apply",
    "fb_decode_int"
  ]
}
HEADER="hia-asm.v1 hepta.hia.program.userviews.v1 selfhost_elf\nexports(native_disk_init_fionbio_frame,native_disk_init_fionbio_preflight,native_disk_init_fionbio_commit)\nimport native_disk_init_usercopy_plan(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\nimport native_disk_init_usercopy(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)\n"
# Block parameters are already explicit identifiers in this template.  Never
# perform textual block-variable substitution across JSON attribute objects.
BODY=r'''fn native_disk_init_fionbio_preflight(raw:readbuf,context:mutbuf) -> (u64) effects(read,trap) entry(start)
block start(raw:readbuf,context:mutbuf)
  fb_v1:usize = buffer.len(raw)
  fb_v2:usize = const() {"value":160}
  fb_v3:bool = compare.eq(fb_v1,fb_v2)
  fb_v4:usize = buffer.len(context)
  fb_v5:usize = const() {"value":122880}
  fb_v6:bool = compare.eq(fb_v4,fb_v5)
  fb_v7:bool = bool.and(fb_v3,fb_v6)
  branch fb_v7 select(raw,context) bad_shape()
block select(fbb_select_raw:readbuf,fbb_select_context:mutbuf)
  fb_v8:u64 = const() {"value":4294967295}
  fb_v9:u64 = const() {"value":112}
  fb_v10:u64 = call(fbb_select_raw,fb_v9) {"function":"fb_graph_request_at"}
  fb_v11:u64 = bit.and(fb_v10,fb_v8)
  fb_v12:u64 = const() {"value":80}
  fb_v13:u64 = call(fbb_select_raw,fb_v12) {"function":"fb_graph_request_at"}
  fb_v14:u64 = bit.and(fb_v13,fb_v8)
  fb_v15:u64 = const() {"value":16}
  fb_v16:bool = compare.eq(fb_v11,fb_v15)
  fb_v17:u64 = const() {"value":21537}
  fb_v18:bool = compare.eq(fb_v14,fb_v17)
  fb_v19:bool = bool.and(fb_v16,fb_v18)
  branch fb_v19 descriptor(fbb_select_raw,fbb_select_context) declined()
block descriptor(fbb_descriptor_raw:readbuf,fbb_descriptor_context:mutbuf)
  fb_v20:u64 = const() {"value":72}
  fb_v21:u64 = call(fbb_descriptor_raw,fb_v20) {"function":"fb_graph_request_at"}
  fb_v22:u64 = const() {"value":4294967295}
  fb_v23:u64 = bit.and(fb_v21,fb_v22)
  fb_v24:u64 = const() {"value":8}
  fb_v25:bool = compare.lt(fb_v23,fb_v24)
  branch fb_v25 graph(fbb_descriptor_context,fb_v23) bad_fd()
block graph(fbb_graph_context:mutbuf,fbb_graph_descriptor:u64)
  fb_v26:usize = const() {"value":70112}
  fb_v27:usize = const() {"value":8992}
  fb_v28:mutbuf = borrow.mut_range(fbb_graph_context,fb_v26,fb_v27)
  fb_v29:u64 = call(fb_v28,fbb_graph_descriptor) {"function":"fb_fd_target"}
  _ = loan.end(fb_v28)
  fb_v30:u64 = const() {"value":1}
  fb_v31:bool = compare.ge(fb_v29,fb_v30)
  fb_v32:u64 = const() {"value":8}
  fb_v33:bool = compare.le(fb_v29,fb_v32)
  fb_v34:bool = bool.and(fb_v31,fb_v33)
  branch fb_v34 sidecar(fbb_graph_context,fb_v29) returned(fb_v29)
block sidecar(fbb_sidecar_context:mutbuf,fbb_sidecar_selected:u64)
  fb_v35:bool = call(fbb_sidecar_context) {"function":"fb_flags_valid"}
  branch fb_v35 returned(fbb_sidecar_selected) bad_state()
block returned(fbb_returned_code:u64)
  ret(fbb_returned_code)
block bad_shape()
  fb_v36:u64 = const() {"value":18446744073709551594}
  ret(fb_v36)
block declined()
  fb_v37:u64 = const() {"value":18446744073709551521}
  ret(fb_v37)
block bad_fd()
  fb_v38:u64 = const() {"value":18446744073709551607}
  ret(fb_v38)
block bad_state()
  fb_v39:u64 = const() {"value":18446744073709551611}
  ret(fb_v39)
end
fn fb_fd_target(state:mutbuf,descriptor:u64) -> (u64) effects(read,trap) entry(start)
block start(state:mutbuf,descriptor:u64)
  fb_v1:bool = call(state,descriptor) {"function":"fb_graph_fd_valid"}
  branch fb_v1 live(state,descriptor) bad_state()
block live(fbb_live_state:mutbuf,fbb_live_descriptor:u64)
  fb_v2:u64 = const() {"value":32}
  fb_v3:u64 = int.mul.wrap(fbb_live_descriptor,fb_v2)
  fb_v4:u64 = const() {"value":8}
  fb_v5:u64 = int.add.wrap(fb_v3,fb_v4)
  fb_v6:u64 = call(fbb_live_state,fb_v5) {"function":"fb_graph_state_at"}
  fb_v7:u64 = const() {"value":0}
  fb_v8:bool = compare.ne(fb_v6,fb_v7)
  branch fb_v8 complete(fbb_live_state,fb_v6) bad_fd()
block complete(fbb_complete_state:mutbuf,fbb_complete_selected:u64)
  fb_v9:bool = call(fbb_complete_state) {"function":"fb_graph_state_valid"}
  branch fb_v9 returned(fbb_complete_selected) bad_state()
block returned(fbb_returned_selected:u64)
  ret(fbb_returned_selected)
block bad_fd()
  fb_v10:u64 = const() {"value":18446744073709551607}
  ret(fb_v10)
block bad_state()
  fb_v11:u64 = const() {"value":18446744073709551611}
  ret(fb_v11)
end
fn fb_flags_valid(context:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(context:mutbuf)
  fb_v1:u64 = const() {"value":0}
  jump loop(context,fb_v1)
block loop(fbb_loop_context:mutbuf,fbb_loop_index:u64)
  fb_v2:u64 = const() {"value":8}
  fb_v3:bool = compare.lt(fbb_loop_index,fb_v2)
  branch fb_v3 read(fbb_loop_context,fbb_loop_index) yes()
block read(fbb_read_context:mutbuf,fbb_read_index:u64)
  fb_v4:u64 = const() {"value":119040}
  fb_v5:u64 = const() {"value":8}
  fb_v6:u64 = int.mul.wrap(fbb_read_index,fb_v5)
  fb_v7:u64 = int.add.wrap(fb_v4,fb_v6)
  fb_v8:usize = int.cast(fb_v7) {"mode":"wrap"}
  fb_v9:u64 = call(fbb_read_context,fb_v8) {"function":"fb_adapter_read_frame"}
  fb_v10:u64 = const() {"value":0}
  fb_v11:bool = compare.eq(fb_v9,fb_v10)
  fb_v12:u64 = const() {"value":2048}
  fb_v13:bool = compare.eq(fb_v9,fb_v12)
  fb_v14:bool = bool.or(fb_v11,fb_v13)
  fb_v15:u64 = const() {"value":1}
  fb_v16:u64 = int.add.wrap(fbb_read_index,fb_v15)
  branch fb_v14 loop(fbb_read_context,fb_v16) no()
block yes()
  fb_v17:bool = const() {"value":true}
  ret(fb_v17)
block no()
  fb_v18:bool = const() {"value":false}
  ret(fb_v18)
end
fn native_disk_init_fionbio_commit(raw:readbuf,context:mutbuf,expected_object:u64,copied_int:u32) -> (u64) effects(read,write,trap) entry(start)
block start(raw:readbuf,context:mutbuf,expected_object:u64,copied_int:u32)
  fb_v1:u64 = call(raw,context) {"function":"native_disk_init_fionbio_preflight"}
  fb_v2:u64 = const() {"value":1}
  fb_v3:bool = compare.ge(fb_v1,fb_v2)
  fb_v4:u64 = const() {"value":8}
  fb_v5:bool = compare.le(fb_v1,fb_v4)
  fb_v6:bool = bool.and(fb_v3,fb_v5)
  branch fb_v6 same(context,expected_object,copied_int,fb_v1) returned(fb_v1)
block same(fbb_same_context:mutbuf,fbb_same_expected_object:u64,fbb_same_copied_int:u32,fbb_same_selected:u64)
  fb_v7:bool = compare.eq(fbb_same_selected,fbb_same_expected_object)
  branch fb_v7 publish(fbb_same_context,fbb_same_copied_int,fbb_same_selected) bad_state()
block publish(fbb_publish_context:mutbuf,fbb_publish_copied_int:u32,fbb_publish_selected:u64)
  fb_v8:u32 = const() {"value":0}
  fb_v9:bool = compare.ne(fbb_publish_copied_int,fb_v8)
  fb_v10:u64 = const() {"value":2048}
  fb_v11:u64 = const() {"value":0}
  fb_v12:u64 = select(fb_v9,fb_v10,fb_v11)
  fb_v13:u64 = const() {"value":1}
  fb_v14:u64 = int.sub.wrap(fbb_publish_selected,fb_v13)
  fb_v15:u64 = const() {"value":119040}
  fb_v16:u64 = const() {"value":8}
  fb_v17:u64 = int.mul.wrap(fb_v14,fb_v16)
  fb_v18:u64 = int.add.wrap(fb_v15,fb_v17)
  fb_v19:usize = int.cast(fb_v18) {"mode":"wrap"}
  fb_v20:u32 = call(fbb_publish_context,fb_v19,fb_v12) {"function":"fb_adapter_write_word"}
  fb_v21:u64 = const() {"value":0}
  ret(fb_v21)
block returned(fbb_returned_code:u64)
  ret(fbb_returned_code)
block bad_state()
  fb_v22:u64 = const() {"value":18446744073709551611}
  ret(fb_v22)
end
fn native_disk_init_fionbio_frame(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u32) effects(privilege,read,write,trap) entry(start)
block start(raw:mutbuf,user:mutbuf,context:mutbuf)
  fb_v1:usize = buffer.len(raw)
  fb_v2:usize = const() {"value":160}
  fb_v3:bool = compare.eq(fb_v1,fb_v2)
  fb_v4:usize = buffer.len(user)
  fb_v5:usize = const() {"value":4096}
  fb_v6:bool = compare.eq(fb_v4,fb_v5)
  fb_v7:bool = bool.and(fb_v3,fb_v6)
  fb_v8:usize = buffer.len(context)
  fb_v9:usize = const() {"value":122880}
  fb_v10:bool = compare.eq(fb_v8,fb_v9)
  fb_v11:bool = bool.and(fb_v7,fb_v10)
  branch fb_v11 select(raw,user,context) bad_shape()
block select(fbb_select_raw:mutbuf,fbb_select_user:mutbuf,fbb_select_context:mutbuf)
  fb_v12:u64 = const() {"value":4294967295}
  fb_v13:usize = const() {"value":112}
  fb_v14:u64 = call(fbb_select_raw,fb_v13) {"function":"fb_adapter_read_frame"}
  fb_v15:u64 = bit.and(fb_v14,fb_v12)
  fb_v16:usize = const() {"value":80}
  fb_v17:u64 = call(fbb_select_raw,fb_v16) {"function":"fb_adapter_read_frame"}
  fb_v18:u64 = bit.and(fb_v17,fb_v12)
  fb_v19:u64 = const() {"value":16}
  fb_v20:bool = compare.eq(fb_v15,fb_v19)
  fb_v21:u64 = const() {"value":21537}
  fb_v22:bool = compare.eq(fb_v18,fb_v21)
  fb_v23:bool = bool.and(fb_v20,fb_v22)
  branch fb_v23 process(fbb_select_raw,fbb_select_user,fbb_select_context) declined()
block process(fbb_process_raw:mutbuf,fbb_process_user:mutbuf,fbb_process_context:mutbuf)
  fb_v24:usize = const() {"value":79280}
  fb_v25:u64 = call(fbb_process_context,fb_v24) {"function":"fb_adapter_read_frame"}
  fb_v26:u64 = const() {"value":0}
  fb_v27:bool = compare.eq(fb_v25,fb_v26)
  fb_v28:usize = const() {"value":79288}
  fb_v29:u64 = call(fbb_process_context,fb_v28) {"function":"fb_adapter_read_frame"}
  fb_v30:u64 = const() {"value":0}
  fb_v31:bool = compare.eq(fb_v29,fb_v30)
  fb_v32:bool = bool.and(fb_v27,fb_v31)
  fb_v33:usize = const() {"value":79296}
  fb_v34:u64 = call(fbb_process_context,fb_v33) {"function":"fb_adapter_read_frame"}
  fb_v35:u64 = const() {"value":0}
  fb_v36:bool = compare.eq(fb_v34,fb_v35)
  fb_v37:bool = bool.and(fb_v32,fb_v36)
  fb_v38:usize = const() {"value":79304}
  fb_v39:u64 = call(fbb_process_context,fb_v38) {"function":"fb_adapter_read_frame"}
  fb_v40:u64 = const() {"value":0}
  fb_v41:bool = compare.eq(fb_v39,fb_v40)
  fb_v42:bool = bool.and(fb_v37,fb_v41)
  branch fb_v42 snapshot(fbb_process_raw,fbb_process_user,fbb_process_context) stopped()
block snapshot(fbb_snapshot_raw:mutbuf,fbb_snapshot_user:mutbuf,fbb_snapshot_context:mutbuf)
  fb_v43:u64 = const() {"value":0}
  fb_v44:usize = const() {"value":79264}
  fb_v45:u32 = call(fbb_snapshot_context,fb_v44,fb_v43) {"function":"fb_adapter_write_word"}
  fb_v46:u64 = const() {"value":0}
  fb_v47:usize = const() {"value":79272}
  fb_v48:u32 = call(fbb_snapshot_context,fb_v47,fb_v46) {"function":"fb_adapter_write_word"}
  fb_v49:u32 = call(fbb_snapshot_raw,fbb_snapshot_context) {"function":"fb_adapter_apply"}
  fb_v50:u32 = const() {"value":0}
  fb_v51:bool = compare.eq(fb_v49,fb_v50)
  branch fb_v51 preflight(fbb_snapshot_raw,fbb_snapshot_user,fbb_snapshot_context) returned(fb_v49)
block preflight(fbb_preflight_raw:mutbuf,fbb_preflight_user:mutbuf,fbb_preflight_context:mutbuf)
  fb_v52:readbuf = borrow.read(fbb_preflight_raw)
  fb_v53:u64 = call(fb_v52,fbb_preflight_context) {"function":"native_disk_init_fionbio_preflight"}
  _ = loan.end(fb_v52)
  fb_v54:u64 = const() {"value":1}
  fb_v55:bool = compare.ge(fb_v53,fb_v54)
  fb_v56:u64 = const() {"value":8}
  fb_v57:bool = compare.le(fb_v53,fb_v56)
  fb_v58:bool = bool.and(fb_v55,fb_v57)
  branch fb_v58 address(fbb_preflight_raw,fbb_preflight_user,fbb_preflight_context,fb_v53) finish(fbb_preflight_raw,fbb_preflight_context,fb_v53)
block address(fbb_address_raw:mutbuf,fbb_address_user:mutbuf,fbb_address_context:mutbuf,fbb_address_selected:u64)
  fb_v59:usize = const() {"value":88}
  fb_v60:u64 = call(fbb_address_raw,fb_v59) {"function":"fb_adapter_read_frame"}
  fb_v61:u64 = const() {"value":6291456}
  fb_v62:bool = compare.ge(fb_v60,fb_v61)
  fb_v63:u64 = const() {"value":6295552}
  fb_v64:bool = compare.lt(fb_v60,fb_v63)
  fb_v65:bool = bool.and(fb_v62,fb_v64)
  branch fb_v65 legacy_bound(fbb_address_raw,fbb_address_user,fbb_address_context,fbb_address_selected,fb_v60) plan_request(fbb_address_raw,fbb_address_context,fbb_address_selected,fb_v60)
block legacy_bound(fbb_legacy_bound_raw:mutbuf,fbb_legacy_bound_user:mutbuf,fbb_legacy_bound_context:mutbuf,fbb_legacy_bound_selected:u64,fbb_legacy_bound_address:u64)
  fb_v66:u64 = const() {"value":6295548}
  fb_v67:bool = compare.le(fbb_legacy_bound_address,fb_v66)
  fb_v68:u64 = const() {"value":6291456}
  fb_v69:u64 = int.sub.wrap(fbb_legacy_bound_address,fb_v68)
  fb_v70:usize = int.cast(fb_v69) {"mode":"wrap"}
  fb_v71:usize = const() {"value":0}
  fb_v72:u64 = const() {"value":18446744073709551602}
  branch fb_v67 legacy_loop(fbb_legacy_bound_raw,fbb_legacy_bound_user,fbb_legacy_bound_context,fbb_legacy_bound_selected,fb_v70,fb_v71) finish(fbb_legacy_bound_raw,fbb_legacy_bound_context,fb_v72)
block legacy_loop(fbb_legacy_loop_raw:mutbuf,fbb_legacy_loop_user:mutbuf,fbb_legacy_loop_context:mutbuf,fbb_legacy_loop_selected:u64,fbb_legacy_loop_offset:usize,fbb_legacy_loop_index:usize)
  fb_v73:usize = const() {"value":4}
  fb_v74:bool = compare.lt(fbb_legacy_loop_index,fb_v73)
  branch fb_v74 legacy_byte(fbb_legacy_loop_raw,fbb_legacy_loop_user,fbb_legacy_loop_context,fbb_legacy_loop_selected,fbb_legacy_loop_offset,fbb_legacy_loop_index) decoded(fbb_legacy_loop_raw,fbb_legacy_loop_context,fbb_legacy_loop_selected)
block legacy_byte(fbb_legacy_byte_raw:mutbuf,fbb_legacy_byte_user:mutbuf,fbb_legacy_byte_context:mutbuf,fbb_legacy_byte_selected:u64,fbb_legacy_byte_offset:usize,fbb_legacy_byte_index:usize)
  fb_v75:usize = int.add.wrap(fbb_legacy_byte_offset,fbb_legacy_byte_index)
  fb_v76:usize = const() {"value":66016}
  fb_v77:usize = int.add.wrap(fb_v76,fbb_legacy_byte_index)
  fb_v78:u8 = buffer.load(fbb_legacy_byte_user,fb_v75)
  _ = buffer.store(fbb_legacy_byte_context,fb_v77,fb_v78)
  fb_v79:usize = const() {"value":1}
  fb_v80:usize = int.add.wrap(fbb_legacy_byte_index,fb_v79)
  jump legacy_loop(fbb_legacy_byte_raw,fbb_legacy_byte_user,fbb_legacy_byte_context,fbb_legacy_byte_selected,fbb_legacy_byte_offset,fb_v80)
block plan_request(fbb_plan_request_raw:mutbuf,fbb_plan_request_context:mutbuf,fbb_plan_request_selected:u64,fbb_plan_request_address:u64)
  fb_v81:u64 = const() {"value":3544386032320727880}
  fb_v82:usize = const() {"value":79448}
  fb_v83:u32 = call(fbb_plan_request_context,fb_v82,fb_v81) {"function":"fb_adapter_write_word"}
  fb_v84:u64 = const() {"value":1}
  fb_v85:usize = const() {"value":79456}
  fb_v86:u32 = call(fbb_plan_request_context,fb_v85,fb_v84) {"function":"fb_adapter_write_word"}
  fb_v87:u64 = const() {"value":0}
  fb_v88:usize = const() {"value":79464}
  fb_v89:u32 = call(fbb_plan_request_context,fb_v88,fb_v87) {"function":"fb_adapter_write_word"}
  fb_v90:usize = const() {"value":79472}
  fb_v91:u32 = call(fbb_plan_request_context,fb_v90,fbb_plan_request_address) {"function":"fb_adapter_write_word"}
  fb_v92:u64 = const() {"value":4}
  fb_v93:usize = const() {"value":79480}
  fb_v94:u32 = call(fbb_plan_request_context,fb_v93,fb_v92) {"function":"fb_adapter_write_word"}
  fb_v95:u64 = const() {"value":0}
  fb_v96:usize = const() {"value":79488}
  fb_v97:u32 = call(fbb_plan_request_context,fb_v96,fb_v95) {"function":"fb_adapter_write_word"}
  fb_v98:u64 = const() {"value":0}
  fb_v99:usize = const() {"value":79496}
  fb_v100:u32 = call(fbb_plan_request_context,fb_v99,fb_v98) {"function":"fb_adapter_write_word"}
  fb_v101:u64 = const() {"value":0}
  fb_v102:usize = const() {"value":79504}
  fb_v103:u32 = call(fbb_plan_request_context,fb_v102,fb_v101) {"function":"fb_adapter_write_word"}
  fb_v104:usize = const() {"value":79448}
  fb_v105:usize = const() {"value":64}
  fb_v106:readbuf = borrow.read_range(fbb_plan_request_context,fb_v104,fb_v105)
  fb_v107:usize = const() {"value":0}
  fb_v108:usize = const() {"value":65600}
  fb_v109:readbuf = borrow.read_range(fbb_plan_request_context,fb_v107,fb_v108)
  fb_v110:usize = const() {"value":79512}
  fb_v111:usize = const() {"value":192}
  fb_v112:mutbuf = borrow.mut_range(fbb_plan_request_context,fb_v110,fb_v111)
  fb_v113:u64 = call(fb_v106,fb_v109,fb_v112) {"function":"native_disk_init_usercopy_plan"}
  _ = loan.end(fb_v112)
  _ = loan.end(fb_v109)
  _ = loan.end(fb_v106)
  fb_v114:u64 = const() {"value":0}
  fb_v115:bool = compare.eq(fb_v113,fb_v114)
  branch fb_v115 plan_extent(fbb_plan_request_raw,fbb_plan_request_context,fbb_plan_request_selected) plan_error(fbb_plan_request_raw,fbb_plan_request_context,fb_v113)
block plan_extent(fbb_plan_extent_raw:mutbuf,fbb_plan_extent_context:mutbuf,fbb_plan_extent_selected:u64)
  fb_v116:usize = const() {"value":79552}
  fb_v117:u64 = call(fbb_plan_extent_context,fb_v116) {"function":"fb_adapter_read_frame"}
  fb_v118:u64 = const() {"value":4}
  fb_v119:bool = compare.le(fb_v117,fb_v118)
  fb_v120:u64 = const() {"value":18446744073709551611}
  branch fb_v119 admitted(fbb_plan_extent_raw,fbb_plan_extent_context,fbb_plan_extent_selected,fb_v117) finish(fbb_plan_extent_raw,fbb_plan_extent_context,fb_v120)
block admitted(fbb_admitted_raw:mutbuf,fbb_admitted_context:mutbuf,fbb_admitted_selected:u64,fbb_admitted_amount:u64)
  fb_v121:u64 = const() {"value":4}
  fb_v122:bool = compare.eq(fbb_admitted_amount,fb_v121)
  fb_v123:u64 = const() {"value":18446744073709551602}
  branch fb_v122 transfer(fbb_admitted_raw,fbb_admitted_context,fbb_admitted_selected) finish(fbb_admitted_raw,fbb_admitted_context,fb_v123)
block transfer(fbb_transfer_raw:mutbuf,fbb_transfer_context:mutbuf,fbb_transfer_selected:u64)
  fb_v124:usize = const() {"value":79512}
  fb_v125:usize = const() {"value":192}
  fb_v126:readbuf = borrow.read_range(fbb_transfer_context,fb_v124,fb_v125)
  fb_v127:usize = const() {"value":0}
  fb_v128:usize = const() {"value":65600}
  fb_v129:readbuf = borrow.read_range(fbb_transfer_context,fb_v127,fb_v128)
  fb_v130:usize = const() {"value":66016}
  fb_v131:usize = const() {"value":4096}
  fb_v132:mutbuf = borrow.mut_range(fbb_transfer_context,fb_v130,fb_v131)
  fb_v133:u64 = call(fb_v126,fb_v129,fb_v132) {"function":"native_disk_init_usercopy"}
  _ = loan.end(fb_v132)
  _ = loan.end(fb_v129)
  _ = loan.end(fb_v126)
  fb_v134:u64 = const() {"value":4}
  fb_v135:bool = compare.eq(fb_v133,fb_v134)
  branch fb_v135 decoded(fbb_transfer_raw,fbb_transfer_context,fbb_transfer_selected) copy_error(fbb_transfer_raw,fbb_transfer_context,fb_v133)
block copy_error(fbb_copy_error_raw:mutbuf,fbb_copy_error_context:mutbuf,fbb_copy_error_copied:u64)
  fb_v136:u64 = const() {"value":4}
  fb_v137:bool = compare.lt(fbb_copy_error_copied,fb_v136)
  fb_v138:u64 = const() {"value":18446744073709551602}
  branch fb_v137 finish(fbb_copy_error_raw,fbb_copy_error_context,fb_v138) transfer_error(fbb_copy_error_raw,fbb_copy_error_context,fbb_copy_error_copied)
block transfer_error(fbb_transfer_error_raw:mutbuf,fbb_transfer_error_context:mutbuf,fbb_transfer_error_error:u64)
  fb_v139:u64 = const() {"value":18446744073709551594}
  fb_v140:bool = compare.eq(fbb_transfer_error_error,fb_v139)
  fb_v141:u64 = const() {"value":18446744073709551611}
  fb_v142:bool = compare.eq(fbb_transfer_error_error,fb_v141)
  fb_v143:bool = bool.or(fb_v140,fb_v142)
  fb_v144:u64 = const() {"value":18446744073709551600}
  fb_v145:bool = compare.eq(fbb_transfer_error_error,fb_v144)
  fb_v146:bool = bool.or(fb_v143,fb_v145)
  fb_v147:u64 = const() {"value":18446744073709551611}
  fb_v148:u64 = select(fb_v146,fbb_transfer_error_error,fb_v147)
  jump finish(fbb_transfer_error_raw,fbb_transfer_error_context,fb_v148)
block plan_error(fbb_plan_error_raw:mutbuf,fbb_plan_error_context:mutbuf,fbb_plan_error_error:u64)
  fb_v149:u64 = const() {"value":18446744073709551594}
  fb_v150:bool = compare.eq(fbb_plan_error_error,fb_v149)
  fb_v151:u64 = const() {"value":18446744073709551611}
  fb_v152:bool = compare.eq(fbb_plan_error_error,fb_v151)
  fb_v153:bool = bool.or(fb_v150,fb_v152)
  fb_v154:u64 = const() {"value":18446744073709551602}
  fb_v155:bool = compare.eq(fbb_plan_error_error,fb_v154)
  fb_v156:bool = bool.or(fb_v153,fb_v155)
  fb_v157:u64 = const() {"value":18446744073709551611}
  fb_v158:u64 = select(fb_v156,fbb_plan_error_error,fb_v157)
  jump finish(fbb_plan_error_raw,fbb_plan_error_context,fb_v158)
block decoded(fbb_decoded_raw:mutbuf,fbb_decoded_context:mutbuf,fbb_decoded_selected:u64)
  fb_v159:u32 = call(fbb_decoded_context) {"function":"fb_decode_int"}
  fb_v160:readbuf = borrow.read(fbb_decoded_raw)
  fb_v161:u64 = call(fb_v160,fbb_decoded_context,fbb_decoded_selected,fb_v159) {"function":"native_disk_init_fionbio_commit"}
  _ = loan.end(fb_v160)
  jump finish(fbb_decoded_raw,fbb_decoded_context,fb_v161)
block finish(fbb_finish_raw:mutbuf,fbb_finish_context:mutbuf,fbb_finish_code:u64)
  fb_v162:u64 = const() {"value":1}
  fb_v163:usize = const() {"value":79264}
  fb_v164:u32 = call(fbb_finish_context,fb_v163,fb_v162) {"function":"fb_adapter_write_word"}
  fb_v165:usize = const() {"value":79272}
  fb_v166:u32 = call(fbb_finish_context,fb_v165,fbb_finish_code) {"function":"fb_adapter_write_word"}
  fb_v167:u32 = call(fbb_finish_raw,fbb_finish_context) {"function":"fb_adapter_apply"}
  ret(fb_v167)
block returned(fbb_returned_status:u32)
  ret(fbb_returned_status)
block bad_shape()
  fb_v168:u32 = const() {"value":1}
  ret(fb_v168)
block stopped()
  fb_v169:u32 = const() {"value":17}
  ret(fb_v169)
block declined()
  fb_v170:u32 = const() {"value":4294967201}
  ret(fb_v170)
end
fn fb_adapter_apply(raw:mutbuf,context:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(raw:mutbuf,context:mutbuf)
  fb_v1:usize = const() {"value":79264}
  fb_v2:usize = const() {"value":16}
  fb_v3:readbuf = borrow.read_range(context,fb_v1,fb_v2)
  fb_v4:usize = const() {"value":79136}
  fb_v5:usize = const() {"value":128}
  fb_v6:mutbuf = borrow.mut_range(context,fb_v4,fb_v5)
  fb_v7:u32 = call(fb_v3,fb_v6,raw) {"function":"fb_adapter"}
  _ = loan.end(fb_v6)
  _ = loan.end(fb_v3)
  ret(fb_v7)
end
fn fb_decode_int(context:mutbuf) -> (u32) effects(read,trap) entry(start)
block start(context:mutbuf)
  fb_v1:usize = const() {"value":0}
  fb_v2:u64 = const() {"value":0}
  jump loop(context,fb_v1,fb_v2)
block loop(fbb_loop_context:mutbuf,fbb_loop_index:usize,fbb_loop_value:u64)
  fb_v3:usize = const() {"value":4}
  fb_v4:bool = compare.lt(fbb_loop_index,fb_v3)
  branch fb_v4 byte(fbb_loop_context,fbb_loop_index,fbb_loop_value) done(fbb_loop_value)
block byte(fbb_byte_context:mutbuf,fbb_byte_index:usize,fbb_byte_value:u64)
  fb_v5:usize = const() {"value":66016}
  fb_v6:usize = int.add.wrap(fb_v5,fbb_byte_index)
  fb_v7:u8 = buffer.load(fbb_byte_context,fb_v6)
  fb_v8:u64 = int.cast(fb_v7) {"mode":"wrap"}
  fb_v9:u64 = int.cast(fbb_byte_index) {"mode":"wrap"}
  fb_v10:u64 = const() {"value":8}
  fb_v11:u64 = int.mul.wrap(fb_v9,fb_v10)
  fb_v12:u64 = int.shl.checked(fb_v8,fb_v11)
  fb_v13:u64 = bit.or(fbb_byte_value,fb_v12)
  fb_v14:usize = const() {"value":1}
  fb_v15:usize = int.add.wrap(fbb_byte_index,fb_v14)
  jump loop(fbb_byte_context,fb_v15,fb_v13)
block done(fbb_done_value:u64)
  fb_v16:u32 = int.cast(fbb_done_value) {"mode":"wrap"}
  ret(fb_v16)
end
'''


def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


def functions(text):
    rows=re.findall(r'(?m)^fn ([A-Za-z0-9_]+)\([^\n]*\n[\s\S]*?^end\n',text)
    bodies=re.findall(r'(?m)^fn [A-Za-z0-9_]+\([^\n]*\n[\s\S]*?^end\n',text)
    assert len(rows)==len(set(rows))==len(bodies)
    return dict(zip(rows,bodies))


def _json(pairs):
    result={}
    for key,value in pairs:
        assert key not in result, 'duplicate HIA attribute key'
        result[key]=value
    return result


def validate_attributes(text):
    counts={}
    for index,line in enumerate(text.splitlines(),1):
        if not line.startswith('  ') or ' = ' not in line:
            continue
        operation=line.split(' = ',1)[1].split('(',1)[0]
        found=re.search(r' (\{.*\})$',line)
        attributes=json.loads(found.group(1),object_pairs_hook=_json) if found else {}
        expected={'const':{'value'},'call':{'function'},'int.cast':{'mode'}}.get(operation,set())
        assert set(attributes)==expected, (index,operation,sorted(attributes),sorted(expected))
        if operation=='const':
            kind=line.split(' = ',1)[0].rsplit(':',1)[1]
            assert type(attributes['value']) is (bool if kind=='bool' else int), (index,attributes)
        if operation=='call':
            assert isinstance(attributes['function'],str) and re.fullmatch('[A-Za-z0-9_]+',attributes['function'])
        if operation=='int.cast':
            assert attributes['mode']=='wrap'
        counts[operation]=counts.get(operation,0)+1
    return counts


def rename_function(body,old,new,names):
    assert body.startswith('fn '+old+'(')
    lines=body.replace('fn '+old+'(','fn '+new+'(',1).splitlines(keepends=True)
    for index,line in enumerate(lines):
        match=re.search(r' (\{"function":"([A-Za-z0-9_]+)"\})\n$',line)
        if match and match.group(2) in names:
            # Only the typed function-attribute value changes. JSON field names,
            # SSA operands, constants and all other bytes stay exactly intact.
            lines[index]=line[:match.start(1)]+json.dumps({'function':names[match.group(2)]},separators=(',',':'))+'\n'
    return ''.join(lines)


def compose():
    pieces=[HEADER,BODY]
    for group in ('adapter','graph'):
        row=RETAINED[group];raw=(ROOT/row['path']).read_bytes()
        assert git_blob(raw)==row['blob']
        original=functions(raw.decode())
        if group=='adapter':assert set(original)==set(row['names'])
        else:assert set(original)=={'vfs_fionread_syscalls',*row['names']}
        for old,new in row['names'].items():
            pieces.append(rename_function(original[old],old,new,row['names']))
    text=''.join(pieces)
    validate_attributes(text)
    assert set(functions(text))==set(RETAINED['authored_functions'])|set(RETAINED['adapter']['names'].values())|set(RETAINED['graph']['names'].values())
    return text.encode()


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true',required=True)
    args=parser.parse_args()
    generated=compose();assert SOURCE.read_bytes()==generated
    print(json.dumps(dict(status='EXACT_SOURCE_RECOMPOSITION',source=str(SOURCE),git_blob=git_blob(generated),bytes=len(generated))))
