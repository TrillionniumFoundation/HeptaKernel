#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce an inactive shared-VM coordinator from pinned original HIA.

Literal HIA and checked source edits are authored here; no native code is
emitted. The VM-views compiler and separately bound original provider objects
remain responsible for native lowering and admission. Arithmetic terminal
doubles used by an ordinary host campaign do not establish physical effects.
"""
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_shared_vm_coordinator.hepta'
ABI=ROOT/'compatibility/disk-init-shared-vm-coordinator-abi.json'
LEGACY=ROOT/'src/disk_init_anon_coordinator.hepta'
BRK=ROOT/'src/disk_init_brk_plan.hepta'
WIRE=ROOT/'compatibility/disk-init-shared-vm-coordinator-contract.json'
SHARED=ROOT/'compatibility/disk-init-shared-vm-v2.json'
PROFILE='hepta.hia.program.vmviews.v1'
sha=lambda raw:hashlib.sha256(raw.encode() if isinstance(raw,str) else raw).hexdigest()
TYPES=dict(readbuf=6,mutbuf=7,u64=1,u32=3)
EFFECTS=dict(privilege=16,read=2,write=4,trap=8)

IDENTITIES=json.loads(r'''{
  "legacy": "d093be67087e2a7c25a88b3669de11d2ca306ea4f597cfeb4952adbfa20c8504",
  "brk_plan": "009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29",
  "source": "34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba",
  "wire": "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c",
  "shared": "da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a"
}''')
PATCHES=json.loads(r'''[
  {
    "function": "native_disk_init_anon_syscall",
    "before": "const() {\"value\":4640}",
    "after": "const() {\"value\":5184}",
    "occurrences": 2
  },
  {
    "function": "ac_owner_live",
    "before": "const() {\"value\":4640}",
    "after": "const() {\"value\":5184}",
    "occurrences": 1
  },
  {
    "function": "ac_owner_live",
    "before": "\"function\":\"native_disk_init_anon_ownership\"",
    "after": "\"function\":\"native_disk_init_combined_ownership\"",
    "occurrences": 1
  },
  {
    "function": "ac_owner_stage",
    "before": "const() {\"value\":4640}",
    "after": "const() {\"value\":5184}",
    "occurrences": 1
  },
  {
    "function": "ac_owner_stage",
    "before": "\"function\":\"native_disk_init_anon_ownership\"",
    "after": "\"function\":\"native_disk_init_combined_ownership\"",
    "occurrences": 1
  },
  {
    "function": "ac_initial_commit",
    "before": "const() {\"value\":4640}",
    "after": "const() {\"value\":5184}",
    "occurrences": 2
  },
  {
    "function": "ac_commit",
    "before": "const() {\"value\":4640}",
    "after": "const() {\"value\":5184}",
    "occurrences": 2
  },
  {
    "function": "ac_protect_preserved",
    "before": "const() {\"value\":4640}",
    "after": "const() {\"value\":5184}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v37:u64 = const() {\"value\":3544385972359023432}",
    "after": "ac_config__v37:u64 = const() {\"value\":3616443566396951368}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v42:u64 = const() {\"value\":1}",
    "after": "ac_config__v42:u64 = const() {\"value\":2}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v121:u64 = const() {\"value\":0}",
    "after": "ac_config__v121:u64 = const() {\"value\":752}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v126:u64 = const() {\"value\":0}",
    "after": "ac_config__v126:u64 = const() {\"value\":8736}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v131:u64 = const() {\"value\":0}",
    "after": "ac_config__v131:u64 = const() {\"value\":16928}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v136:u64 = const() {\"value\":0}",
    "after": "ac_config__v136:u64 = const() {\"value\":2048}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v141:u64 = const() {\"value\":0}",
    "after": "ac_config__v141:u64 = const() {\"value\":24576}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v146:u64 = const() {\"value\":0}",
    "after": "ac_config__v146:u64 = const() {\"value\":1073774592}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v151:u64 = const() {\"value\":0}",
    "after": "ac_config__v151:u64 = const() {\"value\":1074036736}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "ac_config__v156:u64 = const() {\"value\":0}",
    "after": "ac_config__v156:u64 = const() {\"value\":5184}",
    "occurrences": 1
  },
  {
    "function": "ac_config",
    "before": "  ret(ac_config__v247)\n",
    "after": "  sc_configuration_extra:bool = call(context) {\"function\":\"sc_config_extra\"}\n  sc_configuration_complete:bool = bool.and(ac_config__v247,sc_configuration_extra)\n  ret(sc_configuration_complete)\n",
    "occurrences": 1
  },
  {
    "function": "ac_initial_empty",
    "before": "ac_initial_empty__v6:usize = const() {\"value\":544}",
    "after": "ac_initial_empty__v6:usize = const() {\"value\":1088}",
    "occurrences": 1
  },
  {
    "function": "ac_initial_empty",
    "before": "  ret(ac_initial_empty__v9)\n",
    "after": "  sc_initial_extra:bool = call(context) {\"function\":\"sc_initial_extra_empty\"}\n  sc_initial_all:bool = bool.and(ac_initial_empty__v9,sc_initial_extra)\n  ret(sc_initial_all)\n",
    "occurrences": 1
  },
  {
    "function": "native_disk_init_anon_init",
    "before": "\"function\":\"ac_initial_stage\"",
    "after": "\"function\":\"sc_initial_stage\"",
    "occurrences": 1
  },
  {
    "function": "native_disk_init_anon_init",
    "before": "  branch native_disk_init_anon_init__v18 prepare(sp,sc,sx) internal()\n",
    "after": "  sc_initial_zero:u64 = const() {\"value\":0}\n  sc_initial_prepared:bool = compare.eq(native_disk_init_anon_init__v15,sc_initial_zero)\n  sc_initial_ready:bool = bool.and(native_disk_init_anon_init__v18,sc_initial_prepared)\n  branch sc_initial_ready prepare(sp,sc,sx) internal()\n",
    "occurrences": 1
  },
  {
    "function": "ac_initial_commit",
    "before": "ac_initial_commit__v8:u64 = const() {\"value\":1}",
    "after": "ac_initial_commit__v8:u64 = const() {\"value\":2}",
    "occurrences": 1
  },
  {
    "function": "ac_initial_commit",
    "before": "ac_initial_commit__v17:u64 = const() {\"value\":0}",
    "after": "ac_initial_commit__v17:u64 = const() {\"value\":1}",
    "occurrences": 1
  },
  {
    "function": "ac_initial_commit",
    "before": "ac_initial_commit__v20:u64 = const() {\"value\":3544386036783532872}",
    "after": "ac_initial_commit__v20:u64 = const() {\"value\":3616443630821460808}",
    "occurrences": 1
  },
  {
    "function": "ac_initial_commit",
    "before": "  ac_initial_commit__v8:u64",
    "after": "  sc_initial_state_copy:u64 = call(context) {\"function\":\"sc_initial_state_commit\"}\n  ac_initial_commit__v8:u64",
    "occurrences": 1
  },
  {
    "function": "ac_state",
    "before": "ac_state__v28:u64 = const() {\"value\":3544386036783532872}",
    "after": "ac_state__v28:u64 = const() {\"value\":3616443630821460808}",
    "occurrences": 1
  },
  {
    "function": "ac_state",
    "before": "ac_state__v33:u64 = const() {\"value\":1}",
    "after": "ac_state__v33:u64 = const() {\"value\":2}",
    "occurrences": 1
  },
  {
    "function": "ac_state",
    "before": "  ac_state__v59:bool = compare.le(ac_state__v15,ac_state__v24)\n",
    "after": "  sc_heap_live_at:u64 = const() {\"value\":368}\n  sc_heap_live_width:u64 = const() {\"value\":8}\n  sc_heap_live:u64 = call(context,sc_heap_live_at,sc_heap_live_width) {\"function\":\"ac_read\"}\n  sc_combined_live:u64 = int.add.wrap(ac_state__v15,sc_heap_live)\n  ac_state__v59:bool = compare.le(sc_combined_live,ac_state__v24)\n",
    "occurrences": 1
  },
  {
    "function": "ac_state",
    "before": "ac_state__v60:u64 = int.sub.wrap(ac_state__v24,ac_state__v15)",
    "after": "ac_state__v60:u64 = int.sub.wrap(ac_state__v24,sc_combined_live)",
    "occurrences": 1
  },
  {
    "function": "ac_state",
    "before": "ac_state__v72:bool = compare.eq(ac_state__v70,ac_state__v71)",
    "after": "ac_state__v72:bool = call(context) {\"function\":\"sc_global_valid\"}",
    "occurrences": 1
  },
  {
    "function": "ac_state",
    "before": "ac_state__v76:u64 = const() {\"value\":0}",
    "after": "ac_state__v76:u64 = const() {\"value\":64}",
    "occurrences": 1
  },
  {
    "function": "ac_state",
    "before": "ac_state__v77:bool = compare.eq(ac_state__v75,ac_state__v76)",
    "after": "ac_state__v77:bool = compare.le(ac_state__v75,ac_state__v76)",
    "occurrences": 1
  },
  {
    "function": "ac_state",
    "before": "  branch ac_state__v97 count(context,ac_state__v15,ac_state__v98,ac_state__v99) no()\n",
    "after": "  sc_heap_logical_valid:bool = call(context) {\"function\":\"sc_heap_state\"}\n  sc_all_state_valid:bool = bool.and(ac_state__v97,sc_heap_logical_valid)\n  branch sc_all_state_valid count(context,ac_state__v15,ac_state__v98,ac_state__v99) no()\n",
    "occurrences": 1
  },
  {
    "function": "native_disk_init_anon_syscall",
    "before": "  branch native_disk_init_anon_syscall__v65 before(ep,ec,ex,evalue,ecount) overflow()\n",
    "after": "  sc_anonymous_global_room:bool = call(ex) {\"function\":\"sc_mapping_room\"}\n  sc_anonymous_epoch_room:bool = bool.and(native_disk_init_anon_syscall__v65,sc_anonymous_global_room)\n  branch sc_anonymous_epoch_room before(ep,ec,ex,evalue,ecount) overflow()\n",
    "occurrences": 1
  },
  {
    "function": "native_disk_init_anon_syscall",
    "before": "  branch native_disk_init_anon_syscall__v127 preservation(rx,rv,ra) internal()\n",
    "after": "  sc_heap_unchanged:bool = call(rx) {\"function\":\"sc_heap_preserved\"}\n  sc_union_ready:bool = bool.and(native_disk_init_anon_syscall__v127,sc_heap_unchanged)\n  branch sc_union_ready preservation(rx,rv,ra) internal()\n",
    "occurrences": 1
  },
  {
    "function": "ac_commit",
    "before": "ac_commit__v20:u64 = const() {\"value\":3544386036783532872}",
    "after": "ac_commit__v20:u64 = const() {\"value\":3616443630821460808}",
    "occurrences": 1
  },
  {
    "function": "ac_commit",
    "before": "  ac_commit__v39:u64 = const() {\"value\":256}\n",
    "after": "  sc_committed_global:u64 = call(context) {\"function\":\"sc_advance_global\"}\n  ac_commit__v39:u64 = const() {\"value\":256}\n",
    "occurrences": 1
  },
  {
    "function": "native_disk_init_anon_init",
    "before": "fn native_disk_init_anon_init(",
    "after": "fn native_disk_init_shared_anon_init(",
    "occurrences": 1
  },
  {
    "function": "native_disk_init_anon_syscall",
    "before": "fn native_disk_init_anon_syscall(",
    "after": "fn native_disk_init_shared_anon_syscall(",
    "occurrences": 1
  }
]''')
CLONE_RECIPES=json.loads(r'''{
  "bc_allocate": {
    "source_function": "ac_allocate",
    "before": "  bc_allocate__v21:u64 = const() {\"value\":520}\n  bc_allocate__v22:u64 = call(px,bc_allocate__v21) {\"function\":\"ac_work_read\"}\n  bc_allocate__v23:u64 = const() {\"value\":528}\n  bc_allocate__v24:u64 = call(px,bc_allocate__v23) {\"function\":\"ac_work_read\"}\n  bc_allocate__v25:u64 = const() {\"value\":288}\n  bc_allocate__v26:u64 = call(px,bc_allocate__v25) {\"function\":\"ac_work_read\"}\n  bc_allocate__v27:u64 = const() {\"value\":3544386071143271240}\n  bc_allocate__v28:u64 = const() {\"value\":1}\n  bc_allocate__v29:u64 = const() {\"value\":12587008}\n  bc_allocate__v30:u64 = const() {\"value\":67108864}\n  bc_allocate__v31:u64 = const() {\"value\":0}\n  bc_allocate__v32:u64 = const() {\"value\":672}\n  bc_allocate__v33:u64 = call(px,bc_allocate__v32,bc_allocate__v27) {\"function\":\"ac_write\"}\n  bc_allocate__v34:u64 = const() {\"value\":680}\n  bc_allocate__v35:u64 = call(px,bc_allocate__v34,bc_allocate__v28) {\"function\":\"ac_write\"}\n  bc_allocate__v36:u64 = const() {\"value\":688}\n  bc_allocate__v37:u64 = call(px,bc_allocate__v36,bc_allocate__v22) {\"function\":\"ac_write\"}\n  bc_allocate__v38:u64 = const() {\"value\":696}\n  bc_allocate__v39:u64 = call(px,bc_allocate__v38,bc_allocate__v24) {\"function\":\"ac_write\"}\n  bc_allocate__v40:u64 = const() {\"value\":704}\n  bc_allocate__v41:u64 = call(px,bc_allocate__v40,bc_allocate__v26) {\"function\":\"ac_write\"}\n  bc_allocate__v42:u64 = const() {\"value\":712}\n  bc_allocate__v43:u64 = call(px,bc_allocate__v42,bc_allocate__v29) {\"function\":\"ac_write\"}\n  bc_allocate__v44:u64 = const() {\"value\":720}\n  bc_allocate__v45:u64 = call(px,bc_allocate__v44,bc_allocate__v30) {\"function\":\"ac_write\"}\n  bc_allocate__v46:u64 = const() {\"value\":728}\n  bc_allocate__v47:u64 = call(px,bc_allocate__v46,bc_allocate__v31) {\"function\":\"ac_write\"}\n  bc_allocate__v48:u64 = call(px) {\"function\":\"ac_zero\"}\n  bc_allocate__v49:u64 = const() {\"value\":0}\n  bc_allocate__v50:bool = compare.eq(bc_allocate__v48,bc_allocate__v49)\n  branch bc_allocate__v50 retain(px,pn,pi,bc_allocate__v22) failed()\nblock retain(rx:mutbuf,rn:u64,ri:u64,rpa:u64)\n",
    "after": "  bc_allocate_record_at:u64 = const() {\"value\":1144}\n  bc_allocate_recorded:u64 = call(px,bc_allocate_record_at) {\"function\":\"bc_increment\"}\n  bc_allocate__v21:u64 = const() {\"value\":520}\n  bc_allocate__v22:u64 = call(px,bc_allocate__v21) {\"function\":\"ac_work_read\"}\n  bc_allocate__v23:u64 = const() {\"value\":528}\n  bc_allocate__v24:u64 = call(px,bc_allocate__v23) {\"function\":\"ac_work_read\"}\n  bc_allocate__v25:u64 = const() {\"value\":288}\n  bc_allocate__v26:u64 = call(px,bc_allocate__v25) {\"function\":\"ac_work_read\"}\n  bc_allocate__v27:u64 = const() {\"value\":3544386071143271240}\n  bc_allocate__v28:u64 = const() {\"value\":1}\n  bc_allocate__v29:u64 = const() {\"value\":12587008}\n  bc_allocate__v30:u64 = const() {\"value\":67108864}\n  bc_allocate__v31:u64 = const() {\"value\":0}\n  bc_allocate__v32:u64 = const() {\"value\":672}\n  bc_allocate__v33:u64 = call(px,bc_allocate__v32,bc_allocate__v27) {\"function\":\"ac_write\"}\n  bc_allocate__v34:u64 = const() {\"value\":680}\n  bc_allocate__v35:u64 = call(px,bc_allocate__v34,bc_allocate__v28) {\"function\":\"ac_write\"}\n  bc_allocate__v36:u64 = const() {\"value\":688}\n  bc_allocate__v37:u64 = call(px,bc_allocate__v36,bc_allocate__v22) {\"function\":\"ac_write\"}\n  bc_allocate__v38:u64 = const() {\"value\":696}\n  bc_allocate__v39:u64 = call(px,bc_allocate__v38,bc_allocate__v24) {\"function\":\"ac_write\"}\n  bc_allocate__v40:u64 = const() {\"value\":704}\n  bc_allocate__v41:u64 = call(px,bc_allocate__v40,bc_allocate__v26) {\"function\":\"ac_write\"}\n  bc_allocate__v42:u64 = const() {\"value\":712}\n  bc_allocate__v43:u64 = call(px,bc_allocate__v42,bc_allocate__v29) {\"function\":\"ac_write\"}\n  bc_allocate__v44:u64 = const() {\"value\":720}\n  bc_allocate__v45:u64 = call(px,bc_allocate__v44,bc_allocate__v30) {\"function\":\"ac_write\"}\n  bc_allocate__v46:u64 = const() {\"value\":728}\n  bc_allocate__v47:u64 = call(px,bc_allocate__v46,bc_allocate__v31) {\"function\":\"ac_write\"}\n  bc_zero_call_at:u64 = const() {\"value\":1048}\n  bc_zero_call_recorded:u64 = call(px,bc_zero_call_at) {\"function\":\"bc_increment\"}\n  bc_allocate__v48:u64 = call(px) {\"function\":\"ac_zero\"}\n  bc_allocate__v49:u64 = const() {\"value\":0}\n  bc_allocate__v50:bool = compare.eq(bc_allocate__v48,bc_allocate__v49)\n  branch bc_allocate__v50 retain(px,pn,pi,bc_allocate__v22) failed()\nblock retain(rx:mutbuf,rn:u64,ri:u64,rpa:u64)\n  bc_zero_success_at:u64 = const() {\"value\":1056}\n  bc_zero_success_recorded:u64 = call(rx,bc_zero_success_at) {\"function\":\"bc_increment\"}\n",
    "occurrences": 1
  },
  "bc_release": {
    "source_function": "ac_release",
    "before": "  bc_release__v7:u64 = const() {\"value\":8224}\n  bc_release__v8:u64 = int.add.wrap(bc_release__v6,bc_release__v7)\n  bc_release__v9:u64 = call(sx,bc_release__v8) {\"function\":\"ac_work_read\"}\n  bc_release__v10:u64 = const() {\"value\":0}\n  bc_release__v11:bool = compare.eq(bc_release__v9,bc_release__v10)\n  bc_release__v12:u64 = const() {\"value\":1}\n  bc_release__v13:u64 = int.add.wrap(si,bc_release__v12)\n  branch bc_release__v11 loop(sx,sf,sn,bc_release__v13,sc) release(sx,sf,sn,si,sc,bc_release__v9)\nblock release(rx:mutbuf,rf:u64,rn:u64,ri:u64,rc:u64,pa:u64)\n  bc_release__v14:u64 = const() {\"value\":1}\n  bc_release__v15:u64 = call(rx,bc_release__v14,pa) {\"function\":\"ac_pmm_request\"}\n  bc_release__v16:u32 = call(rx) {\"function\":\"ac_pmm\"}\n  bc_release__v17:u32 = const() {\"value\":0}\n  bc_release__v18:bool = compare.eq(bc_release__v16,bc_release__v17)\n  bc_release__v19:u64 = const() {\"value\":512}\n  bc_release__v20:u64 = call(rx,bc_release__v19) {\"function\":\"ac_work_read\"}\n  bc_release__v21:u64 = const() {\"value\":0}\n  bc_release__v22:bool = compare.eq(bc_release__v20,bc_release__v21)\n  bc_release__v23:u64 = const() {\"value\":520}\n  bc_release__v24:u64 = call(rx,bc_release__v23) {\"function\":\"ac_work_read\"}\n  bc_release__v25:bool = compare.eq(bc_release__v24,pa)\n  bc_release__v26:u64 = const() {\"value\":528}\n  bc_release__v27:u64 = call(rx,bc_release__v26) {\"function\":\"ac_work_read\"}\n  bc_release__v28:u64 = const() {\"value\":296}\n  bc_release__v29:u64 = call(rx,bc_release__v28) {\"function\":\"ac_work_read\"}\n  bc_release__v30:bool = compare.lt(bc_release__v27,bc_release__v29)\n  bc_release__v31:bool = bool.and(bc_release__v18,bc_release__v22)\n  bc_release__v32:bool = bool.and(bc_release__v31,bc_release__v25)\n  bc_release__v33:bool = bool.and(bc_release__v32,bc_release__v30)\n  bc_release__v34:u64 = const() {\"value\":1}\n  bc_release__v35:u64 = int.add.wrap(ri,bc_release__v34)\n  bc_release__v36:u64 = const() {\"value\":1}\n  bc_release__v37:u64 = int.add.wrap(rc,bc_release__v36)\n  branch bc_release__v33 loop(rx,rf,rn,bc_release__v35,bc_release__v37) failed()\n",
    "after": "  bc_release__v7:u64 = const() {\"value\":8768}\n  bc_release__v8:u64 = int.add.wrap(bc_release__v6,bc_release__v7)\n  bc_release__v9:u64 = call(sx,bc_release__v8) {\"function\":\"ac_work_read\"}\n  bc_release__v10:u64 = const() {\"value\":0}\n  bc_release__v11:bool = compare.eq(bc_release__v9,bc_release__v10)\n  bc_release__v12:u64 = const() {\"value\":1}\n  bc_release__v13:u64 = int.add.wrap(si,bc_release__v12)\n  branch bc_release__v11 loop(sx,sf,sn,bc_release__v13,sc) release(sx,sf,sn,si,sc,bc_release__v9)\nblock release(rx:mutbuf,rf:u64,rn:u64,ri:u64,rc:u64,pa:u64)\n  bc_release__v14:u64 = const() {\"value\":1}\n  bc_release__v15:u64 = call(rx,bc_release__v14,pa) {\"function\":\"ac_pmm_request\"}\n  bc_release__v16:u32 = call(rx) {\"function\":\"ac_pmm\"}\n  bc_release__v17:u32 = const() {\"value\":0}\n  bc_release__v18:bool = compare.eq(bc_release__v16,bc_release__v17)\n  bc_release__v19:u64 = const() {\"value\":512}\n  bc_release__v20:u64 = call(rx,bc_release__v19) {\"function\":\"ac_work_read\"}\n  bc_release__v21:u64 = const() {\"value\":0}\n  bc_release__v22:bool = compare.eq(bc_release__v20,bc_release__v21)\n  bc_release__v23:u64 = const() {\"value\":520}\n  bc_release__v24:u64 = call(rx,bc_release__v23) {\"function\":\"ac_work_read\"}\n  bc_release__v25:bool = compare.eq(bc_release__v24,pa)\n  bc_release__v26:u64 = const() {\"value\":528}\n  bc_release__v27:u64 = call(rx,bc_release__v26) {\"function\":\"ac_work_read\"}\n  bc_release__v28:u64 = const() {\"value\":296}\n  bc_release__v29:u64 = call(rx,bc_release__v28) {\"function\":\"ac_work_read\"}\n  bc_release__v30:bool = compare.lt(bc_release__v27,bc_release__v29)\n  bc_release__v31:bool = bool.and(bc_release__v18,bc_release__v22)\n  bc_release__v32:bool = bool.and(bc_release__v31,bc_release__v25)\n  bc_release__v33:bool = bool.and(bc_release__v32,bc_release__v30)\n  bc_release__v34:u64 = const() {\"value\":1}\n  bc_release__v35:u64 = int.add.wrap(ri,bc_release__v34)\n  bc_release__v36:u64 = const() {\"value\":1}\n  bc_release__v37:u64 = int.add.wrap(rc,bc_release__v36)\n  branch bc_release__v33 record(rx,rf,rn,bc_release__v35,bc_release__v37) failed()\nblock record(rec_context:mutbuf,rec_first:u64,rec_pages:u64,rec_index:u64,rec_released:u64)\n  bc_release_record_at:u64 = const() {\"value\":1152}\n  bc_release_recorded:u64 = call(rec_context,bc_release_record_at) {\"function\":\"bc_increment\"}\n  jump loop(rec_context,rec_first,rec_pages,rec_index,rec_released)\n",
    "occurrences": 1
  },
  "bc_transition": {
    "source_function": "ac_transition",
    "before": "  bc_transition__v7:usize = const() {\"value\":16384}\n",
    "after": "  bc_transition__v7:usize = const() {\"value\":16928}\n",
    "occurrences": 1
  }
}''')
CLONE_DESCRIPTIONS=json.loads(r'''{
  "bc_allocate": {
    "source_function": "ac_allocate",
    "changes": [
      "private function and temporary names",
      "record successful PMM allocation",
      "record zero call site before call",
      "record zero success after zero return0"
    ]
  },
  "bc_release": {
    "source_function": "ac_release",
    "changes": [
      "private function and temporary names",
      "read official heap slots at8768 instead of anonymous slots at8224",
      "record validated successful PMM release"
    ]
  },
  "bc_transition": {
    "source_function": "ac_transition",
    "changes": [
      "private function and temporary names",
      "select staged heap book at16928"
    ]
  }
}''')
SCOPE=json.loads(r'''{
  "ordinary_provider_objects_unchanged": true,
  "original_coordinator_object_replaced": true,
  "arithmetic_terminal_doubles_prove_physical_effects": false,
  "source_contract_alone_qualifies_runtime": false,
  "actual_physical_zeroing_qualified": false,
  "actual_mapping_or_tlb_qualified": false,
  "runtime_route_installed": false,
  "full_linux_acceptance": "HOLD"
}''')
AUTHORED=r'''fn sc_config_extra(context:readbuf) -> (bool) effects(read,trap) entry(start)
block start(context:readbuf)
  route_v1:u64 = const() {"value":64}
  route_v2:u64 = const() {"value":8}
  route_v3:u64 = call(context,route_v1,route_v2) {"function":"ac_read"}
  route_v4:u64 = const() {"value":24}
  route_v5:u64 = const() {"value":8}
  route_v6:u64 = call(context,route_v4,route_v5) {"function":"ac_read"}
  route_v7:u64 = const() {"value":32}
  route_v8:u64 = const() {"value":8}
  route_v9:u64 = call(context,route_v7,route_v8) {"function":"ac_read"}
  route_v10:u64 = const() {"value":65600}
  route_v11:u64 = int.add.wrap(route_v3,route_v10)
  route_v12:u64 = const() {"value":128}
  route_v13:u64 = const() {"value":8}
  route_v14:u64 = call(context,route_v12,route_v13) {"function":"ac_read"}
  route_v15:u64 = const() {"value":40960}
  route_v16:u64 = int.add.wrap(route_v3,route_v15)
  route_v17:bool = compare.eq(route_v14,route_v16)
  route_v18:u64 = const() {"value":144}
  route_v19:u64 = const() {"value":8}
  route_v20:u64 = call(context,route_v18,route_v19) {"function":"ac_read"}
  route_v21:u64 = const() {"value":53312}
  route_v22:u64 = int.add.wrap(route_v3,route_v21)
  route_v23:bool = compare.eq(route_v20,route_v22)
  route_v24:bool = compare.gt(route_v11,route_v3)
  route_v25:bool = compare.le(route_v11,route_v6)
  route_v26:u64 = const() {"value":24576}
  route_v27:u64 = const() {"value":65600}
  route_v28:bool = call(route_v9,route_v26,route_v3,route_v27) {"function":"ac_disjoint"}
  route_v29:bool = bool.and(route_v17,route_v23)
  route_v30:bool = bool.and(route_v29,route_v24)
  route_v31:bool = bool.and(route_v30,route_v25)
  route_v32:bool = bool.and(route_v31,route_v28)
  ret(route_v32)
end
fn sc_global_valid(context:readbuf) -> (bool) effects(read,trap) entry(start)
block start(context:readbuf)
  route_v33:u64 = const() {"value":272}
  route_v34:u64 = const() {"value":8}
  route_v35:u64 = call(context,route_v33,route_v34) {"function":"ac_read"}
  route_v36:u64 = const() {"value":8752}
  route_v37:u64 = const() {"value":8}
  route_v38:u64 = call(context,route_v36,route_v37) {"function":"ac_read"}
  route_v39:u64 = const() {"value":1}
  route_v40:u64 = int.sub.wrap(route_v38,route_v39)
  route_v41:u64 = const() {"value":0}
  route_v42:bool = compare.gt(route_v35,route_v41)
  route_v43:u64 = const() {"value":0}
  route_v44:bool = compare.gt(route_v38,route_v43)
  route_v45:u64 = const() {"value":18446744073709551615}
  route_v46:u64 = int.sub.wrap(route_v45,route_v40)
  route_v47:bool = compare.le(route_v35,route_v46)
  route_v48:u64 = const() {"value":360}
  route_v49:u64 = const() {"value":8}
  route_v50:u64 = call(context,route_v48,route_v49) {"function":"ac_read"}
  route_v51:u64 = int.add.wrap(route_v35,route_v40)
  route_v52:bool = compare.eq(route_v50,route_v51)
  route_v53:bool = bool.and(route_v42,route_v44)
  route_v54:bool = bool.and(route_v53,route_v47)
  route_v55:bool = bool.and(route_v54,route_v52)
  ret(route_v55)
end
fn sc_mapping_room(context:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(context:mutbuf)
  route_v56:u64 = const() {"value":360}
  route_v57:u64 = call(context,route_v56) {"function":"ac_work_read"}
  route_v58:u64 = const() {"value":18446744073709551615}
  route_v59:bool = compare.lt(route_v57,route_v58)
  ret(route_v59)
end
fn sc_advance_global(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v60:u64 = const() {"value":360}
  route_v61:u64 = call(context,route_v60) {"function":"ac_work_read"}
  route_v62:u64 = const() {"value":1}
  route_v63:u64 = int.add.wrap(route_v61,route_v62)
  route_v64:u64 = const() {"value":360}
  route_v65:u64 = call(context,route_v64,route_v63) {"function":"ac_write"}
  route_v66:u64 = const() {"value":0}
  ret(route_v66)
end
fn sc_initial_extra_empty(context:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(context:mutbuf)
  route_v67:usize = const() {"value":752}
  route_v68:usize = const() {"value":64}
  route_v69:readbuf = borrow.read_range(context,route_v67,route_v68)
  route_v70:bool = call(route_v69) {"function":"ac_empty"}
  _ = loan.end(route_v69)
  route_v71:usize = const() {"value":32768}
  route_v72:usize = const() {"value":8192}
  route_v73:readbuf = borrow.read_range(context,route_v71,route_v72)
  route_v74:bool = call(route_v73) {"function":"ac_empty"}
  _ = loan.end(route_v73)
  route_v75:bool = bool.and(route_v70,route_v74)
  ret(route_v75)
end
fn sc_initial_stage(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v76:u64 = call(context) {"function":"ac_initial_stage"}
  route_v77:usize = const() {"value":16384}
  route_v78:usize = const() {"value":544}
  route_v79:readbuf = borrow.read_range(context,route_v77,route_v78)
  route_v80:usize = const() {"value":16928}
  route_v81:usize = const() {"value":544}
  route_v82:mutbuf = borrow.mut_range(context,route_v80,route_v81)
  route_v83:u64 = call(route_v79,route_v82) {"function":"ac_copy"}
  _ = loan.end(route_v82)
  _ = loan.end(route_v79)
  route_v84:u64 = const() {"value":1200}
  route_v85:u64 = call(context,route_v84) {"function":"ac_work_read"}
  route_v86:usize = const() {"value":1168}
  route_v87:usize = const() {"value":32}
  route_v88:readbuf = borrow.read_range(context,route_v86,route_v87)
  route_v89:usize = const() {"value":1216}
  route_v90:usize = const() {"value":64}
  route_v91:mutbuf = borrow.mut_range(context,route_v89,route_v90)
  route_v92:u64 = call(route_v88,route_v91,route_v85) {"function":"native_disk_init_brk_init"}
  _ = loan.end(route_v91)
  _ = loan.end(route_v88)
  ret(route_v92)
end
fn sc_initial_state_commit(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v93:usize = const() {"value":1216}
  route_v94:usize = const() {"value":64}
  route_v95:readbuf = borrow.read_range(context,route_v93,route_v94)
  route_v96:usize = const() {"value":752}
  route_v97:usize = const() {"value":64}
  route_v98:mutbuf = borrow.mut_range(context,route_v96,route_v97)
  route_v99:u64 = call(route_v95,route_v98) {"function":"ac_copy"}
  _ = loan.end(route_v98)
  _ = loan.end(route_v95)
  route_v100:u64 = const() {"value":0}
  ret(route_v100)
end
fn sc_heap_state(context:readbuf) -> (bool) effects(read,trap) entry(start)
block start(context:readbuf)
  route_v101:u64 = const() {"value":8752}
  route_v102:u64 = const() {"value":8}
  route_v103:u64 = call(context,route_v101,route_v102) {"function":"ac_read"}
  route_v104:u64 = const() {"value":768}
  route_v105:u64 = const() {"value":8}
  route_v106:u64 = call(context,route_v104,route_v105) {"function":"ac_read"}
  route_v107:u64 = const() {"value":784}
  route_v108:u64 = const() {"value":8}
  route_v109:u64 = call(context,route_v107,route_v108) {"function":"ac_read"}
  route_v110:u64 = const() {"value":368}
  route_v111:u64 = const() {"value":8}
  route_v112:u64 = call(context,route_v110,route_v111) {"function":"ac_read"}
  route_v113:usize = const() {"value":752}
  route_v114:usize = const() {"value":64}
  route_v115:readbuf = borrow.read_range(context,route_v113,route_v114)
  route_v116:bool = call(route_v115) {"function":"sc_brk_valid_state"}
  _ = loan.end(route_v115)
  route_v117:u64 = const() {"value":4095}
  route_v118:u64 = int.add.wrap(route_v109,route_v117)
  route_v119:u64 = const() {"value":18446744073709547520}
  route_v120:u64 = bit.and(route_v118,route_v119)
  route_v121:u64 = const() {"value":1073774592}
  route_v122:u64 = int.sub.wrap(route_v120,route_v121)
  route_v123:u64 = const() {"value":12}
  route_v124:u64 = int.shr.checked(route_v122,route_v123)
  route_v125:u64 = const() {"value":1073774592}
  route_v126:bool = compare.eq(route_v109,route_v125)
  route_v127:u64 = const() {"value":0}
  route_v128:bool = compare.eq(route_v112,route_v127)
  route_v129:bool = bool.and(route_v126,route_v128)
  route_v130:u64 = const() {"value":776}
  route_v131:u64 = const() {"value":8}
  route_v132:u64 = call(context,route_v130,route_v131) {"function":"ac_read"}
  route_v133:u64 = const() {"value":1073774592}
  route_v134:bool = compare.eq(route_v132,route_v133)
  route_v135:u64 = const() {"value":800}
  route_v136:u64 = const() {"value":8}
  route_v137:u64 = call(context,route_v135,route_v136) {"function":"ac_read"}
  route_v138:u64 = const() {"value":1073774592}
  route_v139:bool = compare.eq(route_v137,route_v138)
  route_v140:u64 = const() {"value":808}
  route_v141:u64 = const() {"value":8}
  route_v142:u64 = call(context,route_v140,route_v141) {"function":"ac_read"}
  route_v143:u64 = const() {"value":1074036736}
  route_v144:bool = compare.eq(route_v142,route_v143)
  route_v145:u64 = const() {"value":0}
  route_v146:bool = compare.gt(route_v103,route_v145)
  route_v147:bool = compare.le(route_v103,route_v106)
  route_v148:bool = compare.eq(route_v112,route_v124)
  route_v149:u64 = const() {"value":64}
  route_v150:bool = compare.le(route_v124,route_v149)
  route_v151:u64 = const() {"value":1}
  route_v152:bool = compare.eq(route_v103,route_v151)
  route_v153:bool = bool.not(route_v152)
  route_v154:bool = bool.or(route_v153,route_v129)
  route_v155:bool = bool.and(route_v116,route_v134)
  route_v156:bool = bool.and(route_v155,route_v139)
  route_v157:bool = bool.and(route_v156,route_v144)
  route_v158:bool = bool.and(route_v157,route_v146)
  route_v159:bool = bool.and(route_v158,route_v147)
  route_v160:bool = bool.and(route_v159,route_v148)
  route_v161:bool = bool.and(route_v160,route_v150)
  route_v162:bool = bool.and(route_v161,route_v154)
  route_v163:u64 = const() {"value":0}
  branch route_v162 loop(context,route_v112,route_v163) no()
block loop(sc_heap_state__loop__context:readbuf,sc_heap_state__loop__pages:u64,sc_heap_state__loop__index:u64)
  route_v164:u64 = const() {"value":64}
  route_v165:bool = compare.lt(sc_heap_state__loop__index,route_v164)
  branch route_v165 slot(sc_heap_state__loop__context,sc_heap_state__loop__pages,sc_heap_state__loop__index) yes()
block slot(sc_heap_state__slot__context:readbuf,sc_heap_state__slot__pages:u64,sc_heap_state__slot__index:u64)
  route_v166:u64 = const() {"value":8768}
  route_v167:u64 = const() {"value":8}
  route_v168:u64 = int.mul.wrap(sc_heap_state__slot__index,route_v167)
  route_v169:u64 = int.add.wrap(route_v166,route_v168)
  route_v170:u64 = const() {"value":8}
  route_v171:u64 = call(sc_heap_state__slot__context,route_v169,route_v170) {"function":"ac_read"}
  route_v172:bool = compare.lt(sc_heap_state__slot__index,sc_heap_state__slot__pages)
  route_v173:u64 = const() {"value":0}
  route_v174:bool = compare.ne(route_v171,route_v173)
  route_v175:bool = bool.not(route_v174)
  route_v176:bool = select(route_v172,route_v174,route_v175)
  route_v177:u64 = const() {"value":1}
  route_v178:u64 = int.add.wrap(sc_heap_state__slot__index,route_v177)
  branch route_v176 loop(sc_heap_state__slot__context,sc_heap_state__slot__pages,route_v178) no()
block yes()
  route_v179:bool = const() {"value":true}
  ret(route_v179)
block no()
  route_v180:bool = const() {"value":false}
  ret(route_v180)
end
fn sc_heap_preserved(context:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(context:mutbuf)
  route_v181:u64 = const() {"value":0}
  jump loop(context,route_v181)
block loop(sc_heap_preserved__loop__context:mutbuf,sc_heap_preserved__loop__offset:u64)
  route_v182:u64 = const() {"value":544}
  route_v183:bool = compare.lt(sc_heap_preserved__loop__offset,route_v182)
  branch route_v183 word(sc_heap_preserved__loop__context,sc_heap_preserved__loop__offset) yes()
block word(sc_heap_preserved__word__context:mutbuf,sc_heap_preserved__word__offset:u64)
  route_v184:u64 = const() {"value":8736}
  route_v185:u64 = int.add.wrap(route_v184,sc_heap_preserved__word__offset)
  route_v186:u64 = call(sc_heap_preserved__word__context,route_v185) {"function":"ac_work_read"}
  route_v187:u64 = const() {"value":16928}
  route_v188:u64 = int.add.wrap(route_v187,sc_heap_preserved__word__offset)
  route_v189:u64 = call(sc_heap_preserved__word__context,route_v188) {"function":"ac_work_read"}
  route_v190:bool = compare.eq(route_v186,route_v189)
  route_v191:u64 = const() {"value":8}
  route_v192:u64 = int.add.wrap(sc_heap_preserved__word__offset,route_v191)
  branch route_v190 loop(sc_heap_preserved__word__context,route_v192) no()
block yes()
  route_v193:bool = const() {"value":true}
  ret(route_v193)
block no()
  route_v194:bool = const() {"value":false}
  ret(route_v194)
end
fn bc_increment(context:mutbuf,at:u64) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf,at:u64)
  route_v195:u64 = call(context,at) {"function":"ac_work_read"}
  route_v196:u64 = const() {"value":1}
  route_v197:u64 = int.add.wrap(route_v195,route_v196)
  route_v198:u64 = call(context,at,route_v197) {"function":"ac_write"}
  route_v199:u64 = const() {"value":0}
  ret(route_v199)
end
fn bc_receipt_begin(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v200:u64 = const() {"value":784}
  route_v201:u64 = call(context,route_v200) {"function":"ac_work_read"}
  route_v202:u64 = const() {"value":360}
  route_v203:u64 = call(context,route_v202) {"function":"ac_work_read"}
  route_v204:u64 = const() {"value":8752}
  route_v205:u64 = call(context,route_v204) {"function":"ac_work_read"}
  route_v206:u64 = const() {"value":312}
  route_v207:u64 = call(context,route_v206) {"function":"ac_work_read"}
  route_v208:u64 = const() {"value":768}
  route_v209:u64 = call(context,route_v208) {"function":"ac_work_read"}
  route_v210:u64 = const() {"value":3544386036748667720}
  route_v211:u64 = const() {"value":1}
  route_v212:u64 = const() {"value":12}
  route_v213:u64 = const() {"value":0}
  route_v214:u64 = const() {"value":0}
  route_v215:u64 = const() {"value":0}
  route_v216:u64 = const() {"value":0}
  route_v217:u64 = const() {"value":0}
  route_v218:u64 = const() {"value":0}
  route_v219:u64 = const() {"value":0}
  route_v220:u64 = const() {"value":0}
  route_v221:u64 = const() {"value":18446744073709551615}
  route_v222:u64 = const() {"value":0}
  route_v223:u64 = const() {"value":0}
  route_v224:u64 = const() {"value":0}
  route_v225:u64 = const() {"value":976}
  route_v226:u64 = call(context,route_v225,route_v210) {"function":"ac_write"}
  route_v227:u64 = const() {"value":984}
  route_v228:u64 = call(context,route_v227,route_v211) {"function":"ac_write"}
  route_v229:u64 = const() {"value":992}
  route_v230:u64 = call(context,route_v229,route_v212) {"function":"ac_write"}
  route_v231:u64 = const() {"value":1000}
  route_v232:u64 = call(context,route_v231,route_v213) {"function":"ac_write"}
  route_v233:u64 = const() {"value":1008}
  route_v234:u64 = call(context,route_v233,route_v201) {"function":"ac_write"}
  route_v235:u64 = const() {"value":1016}
  route_v236:u64 = call(context,route_v235,route_v214) {"function":"ac_write"}
  route_v237:u64 = const() {"value":1024}
  route_v238:u64 = call(context,route_v237,route_v215) {"function":"ac_write"}
  route_v239:u64 = const() {"value":1032}
  route_v240:u64 = call(context,route_v239,route_v216) {"function":"ac_write"}
  route_v241:u64 = const() {"value":1040}
  route_v242:u64 = call(context,route_v241,route_v217) {"function":"ac_write"}
  route_v243:u64 = const() {"value":1048}
  route_v244:u64 = call(context,route_v243,route_v218) {"function":"ac_write"}
  route_v245:u64 = const() {"value":1056}
  route_v246:u64 = call(context,route_v245,route_v219) {"function":"ac_write"}
  route_v247:u64 = const() {"value":1064}
  route_v248:u64 = call(context,route_v247,route_v220) {"function":"ac_write"}
  route_v249:u64 = const() {"value":1072}
  route_v250:u64 = call(context,route_v249,route_v221) {"function":"ac_write"}
  route_v251:u64 = const() {"value":1080}
  route_v252:u64 = call(context,route_v251,route_v203) {"function":"ac_write"}
  route_v253:u64 = const() {"value":1088}
  route_v254:u64 = call(context,route_v253,route_v203) {"function":"ac_write"}
  route_v255:u64 = const() {"value":1096}
  route_v256:u64 = call(context,route_v255,route_v205) {"function":"ac_write"}
  route_v257:u64 = const() {"value":1104}
  route_v258:u64 = call(context,route_v257,route_v205) {"function":"ac_write"}
  route_v259:u64 = const() {"value":1112}
  route_v260:u64 = call(context,route_v259,route_v207) {"function":"ac_write"}
  route_v261:u64 = const() {"value":1120}
  route_v262:u64 = call(context,route_v261,route_v207) {"function":"ac_write"}
  route_v263:u64 = const() {"value":1128}
  route_v264:u64 = call(context,route_v263,route_v209) {"function":"ac_write"}
  route_v265:u64 = const() {"value":1136}
  route_v266:u64 = call(context,route_v265,route_v209) {"function":"ac_write"}
  route_v267:u64 = const() {"value":1144}
  route_v268:u64 = call(context,route_v267,route_v222) {"function":"ac_write"}
  route_v269:u64 = const() {"value":1152}
  route_v270:u64 = call(context,route_v269,route_v223) {"function":"ac_write"}
  route_v271:u64 = const() {"value":1160}
  route_v272:u64 = call(context,route_v271,route_v224) {"function":"ac_write"}
  route_v273:u64 = const() {"value":0}
  ret(route_v273)
end
fn bc_receipt_plan(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v274:u64 = const() {"value":840}
  route_v275:u64 = call(context,route_v274) {"function":"ac_work_read"}
  route_v276:u64 = const() {"value":888}
  route_v277:u64 = call(context,route_v276) {"function":"ac_work_read"}
  route_v278:u64 = const() {"value":872}
  route_v279:u64 = call(context,route_v278) {"function":"ac_work_read"}
  route_v280:u64 = const() {"value":0}
  route_v281:bool = compare.eq(route_v277,route_v280)
  route_v282:u64 = const() {"value":0}
  route_v283:u64 = const() {"value":1073774592}
  route_v284:u64 = int.sub.wrap(route_v279,route_v283)
  route_v285:u64 = const() {"value":12}
  route_v286:u64 = int.shr.checked(route_v284,route_v285)
  route_v287:u64 = select(route_v281,route_v282,route_v286)
  route_v288:u64 = const() {"value":2}
  route_v289:bool = compare.eq(route_v275,route_v288)
  route_v290:u64 = const() {"value":0}
  route_v291:u64 = select(route_v289,route_v277,route_v290)
  route_v292:u64 = const() {"value":1016}
  route_v293:u64 = call(context,route_v292,route_v275) {"function":"ac_write"}
  route_v294:u64 = const() {"value":1024}
  route_v295:u64 = call(context,route_v294,route_v287) {"function":"ac_write"}
  route_v296:u64 = const() {"value":1032}
  route_v297:u64 = call(context,route_v296,route_v277) {"function":"ac_write"}
  route_v298:u64 = const() {"value":1040}
  route_v299:u64 = call(context,route_v298,route_v291) {"function":"ac_write"}
  route_v300:u64 = const() {"value":0}
  ret(route_v300)
end
fn bc_receipt_end(context:mutbuf,status:u64,result:u64,kind:u64) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf,status:u64,result:u64,kind:u64)
  route_v301:u64 = const() {"value":360}
  route_v302:u64 = call(context,route_v301) {"function":"ac_work_read"}
  route_v303:u64 = const() {"value":8752}
  route_v304:u64 = call(context,route_v303) {"function":"ac_work_read"}
  route_v305:u64 = const() {"value":312}
  route_v306:u64 = call(context,route_v305) {"function":"ac_work_read"}
  route_v307:u64 = const() {"value":768}
  route_v308:u64 = call(context,route_v307) {"function":"ac_work_read"}
  route_v309:u64 = const() {"value":1000}
  route_v310:u64 = call(context,route_v309,status) {"function":"ac_write"}
  route_v311:u64 = const() {"value":1008}
  route_v312:u64 = call(context,route_v311,result) {"function":"ac_write"}
  route_v313:u64 = const() {"value":1088}
  route_v314:u64 = call(context,route_v313,route_v302) {"function":"ac_write"}
  route_v315:u64 = const() {"value":1104}
  route_v316:u64 = call(context,route_v315,route_v304) {"function":"ac_write"}
  route_v317:u64 = const() {"value":1120}
  route_v318:u64 = call(context,route_v317,route_v306) {"function":"ac_write"}
  route_v319:u64 = const() {"value":1136}
  route_v320:u64 = call(context,route_v319,route_v308) {"function":"ac_write"}
  route_v321:u64 = const() {"value":1160}
  route_v322:u64 = call(context,route_v321,kind) {"function":"ac_write"}
  ret(result)
end
fn bc_failure(context:mutbuf,status:u64) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf,status:u64)
  route_v323:u64 = const() {"value":784}
  route_v324:u64 = call(context,route_v323) {"function":"ac_work_read"}
  route_v325:u64 = const() {"value":0}
  route_v326:u64 = call(context,status,route_v324,route_v325) {"function":"bc_receipt_end"}
  ret(route_v326)
end
fn bc_plan(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v327:u64 = const() {"value":400}
  route_v328:u64 = call(context,route_v327) {"function":"ac_work_read"}
  route_v329:usize = const() {"value":752}
  route_v330:usize = const() {"value":64}
  route_v331:readbuf = borrow.read_range(context,route_v329,route_v330)
  route_v332:usize = const() {"value":816}
  route_v333:usize = const() {"value":128}
  route_v334:mutbuf = borrow.mut_range(context,route_v332,route_v333)
  route_v335:u64 = call(route_v331,route_v334,route_v328) {"function":"native_disk_init_brk_plan"}
  _ = loan.end(route_v334)
  _ = loan.end(route_v331)
  ret(route_v335)
end
fn bc_finish_live(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v336:usize = const() {"value":752}
  route_v337:usize = const() {"value":64}
  route_v338:mutbuf = borrow.mut_range(context,route_v336,route_v337)
  route_v339:usize = const() {"value":816}
  route_v340:usize = const() {"value":128}
  route_v341:readbuf = borrow.read_range(context,route_v339,route_v340)
  route_v342:u64 = const() {"value":0}
  route_v343:u64 = call(route_v338,route_v341,route_v342) {"function":"native_disk_init_brk_finish"}
  _ = loan.end(route_v341)
  _ = loan.end(route_v338)
  ret(route_v343)
end
fn bc_prepare_state(context:mutbuf) -> (bool) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v344:usize = const() {"value":752}
  route_v345:usize = const() {"value":64}
  route_v346:readbuf = borrow.read_range(context,route_v344,route_v345)
  route_v347:usize = const() {"value":1216}
  route_v348:usize = const() {"value":64}
  route_v349:mutbuf = borrow.mut_range(context,route_v347,route_v348)
  route_v350:u64 = call(route_v346,route_v349) {"function":"ac_copy"}
  _ = loan.end(route_v349)
  _ = loan.end(route_v346)
  route_v351:usize = const() {"value":1216}
  route_v352:usize = const() {"value":64}
  route_v353:mutbuf = borrow.mut_range(context,route_v351,route_v352)
  route_v354:usize = const() {"value":816}
  route_v355:usize = const() {"value":128}
  route_v356:readbuf = borrow.read_range(context,route_v354,route_v355)
  route_v357:u64 = const() {"value":0}
  route_v358:u64 = call(route_v353,route_v356,route_v357) {"function":"native_disk_init_brk_finish"}
  _ = loan.end(route_v356)
  _ = loan.end(route_v353)
  route_v359:u64 = const() {"value":848}
  route_v360:u64 = call(context,route_v359) {"function":"ac_work_read"}
  route_v361:bool = compare.eq(route_v358,route_v360)
  route_v362:bool = call(context) {"function":"bc_staged_state_valid"}
  route_v363:bool = bool.and(route_v361,route_v362)
  ret(route_v363)
end
fn bc_staged_state_valid(context:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(context:mutbuf)
  route_v364:u64 = const() {"value":768}
  route_v365:u64 = call(context,route_v364) {"function":"ac_work_read"}
  route_v366:u64 = const() {"value":840}
  route_v367:u64 = call(context,route_v366) {"function":"ac_work_read"}
  route_v368:u64 = const() {"value":888}
  route_v369:u64 = call(context,route_v368) {"function":"ac_work_read"}
  route_v370:u64 = const() {"value":2}
  route_v371:bool = compare.eq(route_v367,route_v370)
  route_v372:u64 = const() {"value":3}
  route_v373:bool = compare.eq(route_v367,route_v372)
  route_v374:bool = bool.or(route_v371,route_v373)
  route_v375:u64 = const() {"value":18446744073709551615}
  route_v376:bool = compare.lt(route_v365,route_v375)
  route_v377:u64 = const() {"value":0}
  route_v378:bool = compare.gt(route_v369,route_v377)
  route_v379:bool = bool.and(route_v376,route_v378)
  route_v380:bool = bool.and(route_v379,route_v374)
  route_v381:u64 = const() {"value":0}
  branch route_v380 loop(context,route_v381) no()
block loop(bc_staged_state_valid__loop__context:mutbuf,bc_staged_state_valid__loop__index:u64)
  route_v382:u64 = const() {"value":8}
  route_v383:bool = compare.lt(bc_staged_state_valid__loop__index,route_v382)
  branch route_v383 word(bc_staged_state_valid__loop__context,bc_staged_state_valid__loop__index) yes()
block word(bc_staged_state_valid__word__context:mutbuf,bc_staged_state_valid__word__index:u64)
  route_v384:u64 = const() {"value":8}
  route_v385:u64 = int.mul.wrap(bc_staged_state_valid__word__index,route_v384)
  route_v386:u64 = const() {"value":752}
  route_v387:u64 = int.add.wrap(route_v386,route_v385)
  route_v388:u64 = call(bc_staged_state_valid__word__context,route_v387) {"function":"ac_work_read"}
  route_v389:u64 = const() {"value":1216}
  route_v390:u64 = int.add.wrap(route_v389,route_v385)
  route_v391:u64 = call(bc_staged_state_valid__word__context,route_v390) {"function":"ac_work_read"}
  route_v392:u64 = const() {"value":2}
  route_v393:bool = compare.eq(bc_staged_state_valid__word__index,route_v392)
  route_v394:u64 = const() {"value":1}
  route_v395:u64 = int.add.wrap(route_v388,route_v394)
  route_v396:u64 = select(route_v393,route_v395,route_v388)
  route_v397:u64 = const() {"value":4}
  route_v398:bool = compare.eq(bc_staged_state_valid__word__index,route_v397)
  route_v399:u64 = const() {"value":848}
  route_v400:u64 = call(bc_staged_state_valid__word__context,route_v399) {"function":"ac_work_read"}
  route_v401:u64 = select(route_v398,route_v400,route_v396)
  route_v402:bool = compare.eq(route_v391,route_v401)
  route_v403:u64 = const() {"value":1}
  route_v404:u64 = int.add.wrap(bc_staged_state_valid__word__index,route_v403)
  branch route_v402 loop(bc_staged_state_valid__word__context,route_v404) no()
block yes()
  route_v405:bool = const() {"value":true}
  ret(route_v405)
block no()
  route_v406:bool = const() {"value":false}
  ret(route_v406)
end
fn bc_commit(context:mutbuf,free:u64,heap_live:u64) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf,free:u64,heap_live:u64)
  route_v407:u64 = const() {"value":360}
  route_v408:u64 = call(context,route_v407) {"function":"ac_work_read"}
  route_v409:u64 = const() {"value":1}
  route_v410:u64 = int.add.wrap(route_v408,route_v409)
  route_v411:u64 = const() {"value":848}
  route_v412:u64 = call(context,route_v411) {"function":"ac_work_read"}
  route_v413:usize = const() {"value":12288}
  route_v414:usize = const() {"value":5184}
  route_v415:readbuf = borrow.read_range(context,route_v413,route_v414)
  route_v416:usize = const() {"value":4096}
  route_v417:usize = const() {"value":5184}
  route_v418:mutbuf = borrow.mut_range(context,route_v416,route_v417)
  route_v419:u64 = call(route_v415,route_v418) {"function":"ac_copy"}
  _ = loan.end(route_v418)
  _ = loan.end(route_v415)
  route_v420:usize = const() {"value":1216}
  route_v421:usize = const() {"value":64}
  route_v422:readbuf = borrow.read_range(context,route_v420,route_v421)
  route_v423:usize = const() {"value":752}
  route_v424:usize = const() {"value":64}
  route_v425:mutbuf = borrow.mut_range(context,route_v423,route_v424)
  route_v426:u64 = call(route_v422,route_v425) {"function":"ac_copy"}
  _ = loan.end(route_v425)
  _ = loan.end(route_v422)
  route_v427:u64 = const() {"value":312}
  route_v428:u64 = call(context,route_v427,free) {"function":"ac_write"}
  route_v429:u64 = const() {"value":368}
  route_v430:u64 = call(context,route_v429,heap_live) {"function":"ac_write"}
  route_v431:u64 = const() {"value":360}
  route_v432:u64 = call(context,route_v431,route_v410) {"function":"ac_write"}
  route_v433:u64 = const() {"value":0}
  route_v434:u64 = const() {"value":2}
  route_v435:u64 = call(context,route_v433,route_v412,route_v434) {"function":"bc_receipt_end"}
  ret(route_v435)
end
fn bc_packet(context:mutbuf,claim:readbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf,claim:readbuf)
  route_v436:u64 = const() {"value":280}
  route_v437:u64 = call(context,route_v436) {"function":"ac_work_read"}
  route_v438:u64 = const() {"value":80}
  route_v439:u64 = call(context,route_v438) {"function":"ac_work_read"}
  route_v440:u64 = const() {"value":88}
  route_v441:u64 = call(context,route_v440) {"function":"ac_work_read"}
  route_v442:u64 = const() {"value":0}
  route_v443:bool = compare.eq(route_v437,route_v442)
  route_v444:u64 = select(route_v443,route_v439,route_v441)
  route_v445:u64 = select(route_v443,route_v441,route_v439)
  route_v446:u64 = const() {"value":3544386028158733128}
  route_v447:u64 = const() {"value":1}
  route_v448:u64 = const() {"value":840}
  route_v449:u64 = call(context,route_v448) {"function":"ac_work_read"}
  route_v450:u64 = const() {"value":32}
  route_v451:u64 = call(context,route_v450) {"function":"ac_work_read"}
  route_v452:u64 = const() {"value":40}
  route_v453:u64 = call(context,route_v452) {"function":"ac_work_read"}
  route_v454:u64 = const() {"value":48}
  route_v455:u64 = call(context,route_v454) {"function":"ac_work_read"}
  route_v456:u64 = const() {"value":56}
  route_v457:u64 = call(context,route_v456) {"function":"ac_work_read"}
  route_v458:u64 = const() {"value":16}
  route_v459:u64 = call(context,route_v458) {"function":"ac_work_read"}
  route_v460:u64 = const() {"value":24}
  route_v461:u64 = call(context,route_v460) {"function":"ac_work_read"}
  route_v462:u64 = const() {"value":1073774592}
  route_v463:u64 = const() {"value":64}
  route_v464:u64 = const() {"value":12587008}
  route_v465:u64 = const() {"value":67108864}
  route_v466:u64 = const() {"value":64}
  route_v467:u64 = call(context,route_v466) {"function":"ac_work_read"}
  route_v468:u64 = const() {"value":2048}
  route_v469:u64 = call(context,route_v468,route_v446) {"function":"ac_write"}
  route_v470:u64 = const() {"value":2056}
  route_v471:u64 = call(context,route_v470,route_v447) {"function":"ac_write"}
  route_v472:u64 = const() {"value":2064}
  route_v473:u64 = call(context,route_v472,route_v449) {"function":"ac_write"}
  route_v474:u64 = const() {"value":2072}
  route_v475:u64 = call(context,route_v474,route_v451) {"function":"ac_write"}
  route_v476:u64 = const() {"value":2080}
  route_v477:u64 = call(context,route_v476,route_v453) {"function":"ac_write"}
  route_v478:u64 = const() {"value":2088}
  route_v479:u64 = call(context,route_v478,route_v455) {"function":"ac_write"}
  route_v480:u64 = const() {"value":2096}
  route_v481:u64 = call(context,route_v480,route_v457) {"function":"ac_write"}
  route_v482:u64 = const() {"value":2104}
  route_v483:u64 = call(context,route_v482,route_v444) {"function":"ac_write"}
  route_v484:u64 = const() {"value":2112}
  route_v485:u64 = call(context,route_v484,route_v445) {"function":"ac_write"}
  route_v486:u64 = const() {"value":2120}
  route_v487:u64 = call(context,route_v486,route_v459) {"function":"ac_write"}
  route_v488:u64 = const() {"value":2128}
  route_v489:u64 = call(context,route_v488,route_v461) {"function":"ac_write"}
  route_v490:u64 = const() {"value":2136}
  route_v491:u64 = call(context,route_v490,route_v462) {"function":"ac_write"}
  route_v492:u64 = const() {"value":2144}
  route_v493:u64 = call(context,route_v492,route_v463) {"function":"ac_write"}
  route_v494:u64 = const() {"value":2152}
  route_v495:u64 = call(context,route_v494,route_v464) {"function":"ac_write"}
  route_v496:u64 = const() {"value":2160}
  route_v497:u64 = call(context,route_v496,route_v465) {"function":"ac_write"}
  route_v498:u64 = const() {"value":2168}
  route_v499:u64 = call(context,route_v498,route_v467) {"function":"ac_write"}
  route_v500:usize = const() {"value":752}
  route_v501:usize = const() {"value":192}
  route_v502:readbuf = borrow.read_range(context,route_v500,route_v501)
  route_v503:usize = const() {"value":2176}
  route_v504:usize = const() {"value":192}
  route_v505:mutbuf = borrow.mut_range(context,route_v503,route_v504)
  route_v506:u64 = call(route_v502,route_v505) {"function":"ac_copy"}
  _ = loan.end(route_v505)
  _ = loan.end(route_v502)
  route_v507:usize = const() {"value":8736}
  route_v508:usize = const() {"value":544}
  route_v509:readbuf = borrow.read_range(context,route_v507,route_v508)
  route_v510:usize = const() {"value":2368}
  route_v511:usize = const() {"value":544}
  route_v512:mutbuf = borrow.mut_range(context,route_v510,route_v511)
  route_v513:u64 = call(route_v509,route_v512) {"function":"ac_copy"}
  _ = loan.end(route_v512)
  _ = loan.end(route_v509)
  route_v514:usize = const() {"value":16928}
  route_v515:usize = const() {"value":544}
  route_v516:readbuf = borrow.read_range(context,route_v514,route_v515)
  route_v517:usize = const() {"value":2912}
  route_v518:usize = const() {"value":544}
  route_v519:mutbuf = borrow.mut_range(context,route_v517,route_v518)
  route_v520:u64 = call(route_v516,route_v519) {"function":"ac_copy"}
  _ = loan.end(route_v519)
  _ = loan.end(route_v516)
  route_v521:usize = const() {"value":128}
  route_v522:usize = const() {"value":48}
  route_v523:readbuf = borrow.read_range(claim,route_v521,route_v522)
  route_v524:usize = const() {"value":3456}
  route_v525:usize = const() {"value":48}
  route_v526:mutbuf = borrow.mut_range(context,route_v524,route_v525)
  route_v527:u64 = call(route_v523,route_v526) {"function":"ac_copy"}
  _ = loan.end(route_v526)
  _ = loan.end(route_v523)
  route_v528:u64 = const() {"value":0}
  route_v529:u64 = const() {"value":3504}
  route_v530:u64 = call(context,route_v529,route_v528) {"function":"ac_write"}
  route_v531:u64 = const() {"value":0}
  route_v532:u64 = const() {"value":3512}
  route_v533:u64 = call(context,route_v532,route_v531) {"function":"ac_write"}
  route_v534:u64 = const() {"value":0}
  route_v535:u64 = const() {"value":3520}
  route_v536:u64 = call(context,route_v535,route_v534) {"function":"ac_write"}
  route_v537:u64 = const() {"value":0}
  route_v538:u64 = const() {"value":3528}
  route_v539:u64 = call(context,route_v538,route_v537) {"function":"ac_write"}
  route_v540:u64 = const() {"value":0}
  route_v541:u64 = const() {"value":3536}
  route_v542:u64 = call(context,route_v541,route_v540) {"function":"ac_write"}
  route_v543:u64 = const() {"value":0}
  route_v544:u64 = const() {"value":3544}
  route_v545:u64 = call(context,route_v544,route_v543) {"function":"ac_write"}
  route_v546:u64 = const() {"value":0}
  route_v547:u64 = const() {"value":3552}
  route_v548:u64 = call(context,route_v547,route_v546) {"function":"ac_write"}
  route_v549:u64 = const() {"value":0}
  route_v550:u64 = const() {"value":3560}
  route_v551:u64 = call(context,route_v550,route_v549) {"function":"ac_write"}
  route_v552:u64 = const() {"value":0}
  route_v553:u64 = const() {"value":3568}
  route_v554:u64 = call(context,route_v553,route_v552) {"function":"ac_write"}
  route_v555:u64 = const() {"value":0}
  route_v556:u64 = const() {"value":3576}
  route_v557:u64 = call(context,route_v556,route_v555) {"function":"ac_write"}
  route_v558:u64 = const() {"value":0}
  ret(route_v558)
end
fn bc_shadow(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  route_v559:u64 = const() {"value":280}
  route_v560:u64 = call(context,route_v559) {"function":"ac_work_read"}
  route_v561:u64 = const() {"value":0}
  route_v562:bool = compare.eq(route_v560,route_v561)
  branch route_v562 first(context) second(context)
block first(bc_shadow__first__context:mutbuf)
  route_v563:usize = const() {"value":2176}
  route_v564:usize = const() {"value":1280}
  route_v565:readbuf = borrow.read_range(bc_shadow__first__context,route_v563,route_v564)
  route_v566:usize = const() {"value":944}
  route_v567:usize = const() {"value":32}
  route_v568:mutbuf = borrow.mut_range(bc_shadow__first__context,route_v566,route_v567)
  route_v569:usize = const() {"value":36864}
  route_v570:usize = const() {"value":4096}
  route_v571:mutbuf = borrow.mut_range(bc_shadow__first__context,route_v569,route_v570)
  route_v572:u64 = call(route_v565,route_v568,route_v571) {"function":"native_disk_init_brk_shadow"}
  _ = loan.end(route_v571)
  _ = loan.end(route_v568)
  _ = loan.end(route_v565)
  ret(route_v572)
block second(bc_shadow__second__context:mutbuf)
  route_v573:usize = const() {"value":2176}
  route_v574:usize = const() {"value":1280}
  route_v575:readbuf = borrow.read_range(bc_shadow__second__context,route_v573,route_v574)
  route_v576:usize = const() {"value":944}
  route_v577:usize = const() {"value":32}
  route_v578:mutbuf = borrow.mut_range(bc_shadow__second__context,route_v576,route_v577)
  route_v579:usize = const() {"value":32768}
  route_v580:usize = const() {"value":4096}
  route_v581:mutbuf = borrow.mut_range(bc_shadow__second__context,route_v579,route_v580)
  route_v582:u64 = call(route_v575,route_v578,route_v581) {"function":"native_disk_init_brk_shadow"}
  _ = loan.end(route_v581)
  _ = loan.end(route_v578)
  _ = loan.end(route_v575)
  ret(route_v582)
end
fn bc_publish(context:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(context:mutbuf)
  route_v583:u64 = const() {"value":280}
  route_v584:u64 = call(context,route_v583) {"function":"ac_work_read"}
  route_v585:u64 = const() {"value":1064}
  route_v586:u64 = call(context,route_v585) {"function":"bc_increment"}
  route_v587:u64 = const() {"value":0}
  route_v588:bool = compare.eq(route_v584,route_v587)
  branch route_v588 first(context) second(context)
block first(bc_publish__first__context:mutbuf)
  route_v589:usize = const() {"value":2048}
  route_v590:usize = const() {"value":1536}
  route_v591:readbuf = borrow.read_range(bc_publish__first__context,route_v589,route_v590)
  route_v592:usize = const() {"value":32768}
  route_v593:usize = const() {"value":4096}
  route_v594:mutbuf = borrow.mut_range(bc_publish__first__context,route_v592,route_v593)
  route_v595:usize = const() {"value":36864}
  route_v596:usize = const() {"value":4096}
  route_v597:readbuf = borrow.read_range(bc_publish__first__context,route_v595,route_v596)
  route_v598:u64 = call(route_v591,route_v594,route_v597) {"function":"native_disk_init_anon_publish"}
  _ = loan.end(route_v597)
  _ = loan.end(route_v594)
  _ = loan.end(route_v591)
  route_v599:u64 = const() {"value":1072}
  route_v600:u64 = call(bc_publish__first__context,route_v599,route_v598) {"function":"ac_write"}
  ret(route_v598)
block second(bc_publish__second__context:mutbuf)
  route_v601:usize = const() {"value":2048}
  route_v602:usize = const() {"value":1536}
  route_v603:readbuf = borrow.read_range(bc_publish__second__context,route_v601,route_v602)
  route_v604:usize = const() {"value":36864}
  route_v605:usize = const() {"value":4096}
  route_v606:mutbuf = borrow.mut_range(bc_publish__second__context,route_v604,route_v605)
  route_v607:usize = const() {"value":32768}
  route_v608:usize = const() {"value":4096}
  route_v609:readbuf = borrow.read_range(bc_publish__second__context,route_v607,route_v608)
  route_v610:u64 = call(route_v603,route_v606,route_v609) {"function":"native_disk_init_anon_publish"}
  _ = loan.end(route_v609)
  _ = loan.end(route_v606)
  _ = loan.end(route_v603)
  route_v611:u64 = const() {"value":1072}
  route_v612:u64 = call(bc_publish__second__context,route_v611,route_v610) {"function":"ac_write"}
  ret(route_v610)
end
fn bc_anon_preserved(context:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(context:mutbuf)
  route_v613:u64 = const() {"value":0}
  jump loop(context,route_v613)
block loop(bc_anon_preserved__loop__context:mutbuf,bc_anon_preserved__loop__offset:u64)
  route_v614:u64 = const() {"value":544}
  route_v615:bool = compare.lt(bc_anon_preserved__loop__offset,route_v614)
  branch route_v615 word(bc_anon_preserved__loop__context,bc_anon_preserved__loop__offset) yes()
block word(bc_anon_preserved__word__context:mutbuf,bc_anon_preserved__word__offset:u64)
  route_v616:u64 = const() {"value":8192}
  route_v617:u64 = int.add.wrap(route_v616,bc_anon_preserved__word__offset)
  route_v618:u64 = call(bc_anon_preserved__word__context,route_v617) {"function":"ac_work_read"}
  route_v619:u64 = const() {"value":16384}
  route_v620:u64 = int.add.wrap(route_v619,bc_anon_preserved__word__offset)
  route_v621:u64 = call(bc_anon_preserved__word__context,route_v620) {"function":"ac_work_read"}
  route_v622:bool = compare.eq(route_v618,route_v621)
  route_v623:u64 = const() {"value":8}
  route_v624:u64 = int.add.wrap(bc_anon_preserved__word__offset,route_v623)
  branch route_v622 loop(bc_anon_preserved__word__context,route_v624) no()
block yes()
  route_v625:bool = const() {"value":true}
  ret(route_v625)
block no()
  route_v626:bool = const() {"value":false}
  ret(route_v626)
end
fn native_disk_init_brk_syscall(pool:readbuf,claim:readbuf,context:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(pool:readbuf,claim:readbuf,context:mutbuf)
  route_v627:usize = buffer.len(pool)
  route_v628:usize = const() {"value":12288}
  route_v629:bool = compare.eq(route_v627,route_v628)
  route_v630:usize = buffer.len(claim)
  route_v631:usize = const() {"value":12288}
  route_v632:bool = compare.eq(route_v630,route_v631)
  route_v633:usize = buffer.len(context)
  route_v634:usize = const() {"value":40960}
  route_v635:bool = compare.eq(route_v633,route_v634)
  route_v636:bool = bool.and(route_v629,route_v632)
  route_v637:bool = bool.and(route_v636,route_v635)
  branch route_v637 configuration(pool,claim,context) invalid()
block configuration(native_disk_init_brk_syscall__configuration__pool:readbuf,native_disk_init_brk_syscall__configuration__claim:readbuf,native_disk_init_brk_syscall__configuration__context:mutbuf)
  route_v638:readbuf = borrow.read(native_disk_init_brk_syscall__configuration__context)
  route_v639:bool = call(route_v638) {"function":"ac_config"}
  _ = loan.end(route_v638)
  branch route_v639 ownership(native_disk_init_brk_syscall__configuration__pool,native_disk_init_brk_syscall__configuration__claim,native_disk_init_brk_syscall__configuration__context) invalid()
block ownership(native_disk_init_brk_syscall__ownership__pool:readbuf,native_disk_init_brk_syscall__ownership__claim:readbuf,native_disk_init_brk_syscall__ownership__context:mutbuf)
  route_v640:u64 = call(native_disk_init_brk_syscall__ownership__pool,native_disk_init_brk_syscall__ownership__claim,native_disk_init_brk_syscall__ownership__context) {"function":"ac_owner_live"}
  route_v641:u64 = const() {"value":0}
  route_v642:bool = compare.eq(route_v640,route_v641)
  branch route_v642 state(native_disk_init_brk_syscall__ownership__pool,native_disk_init_brk_syscall__ownership__claim,native_disk_init_brk_syscall__ownership__context) untrusted()
block state(native_disk_init_brk_syscall__state__pool:readbuf,native_disk_init_brk_syscall__state__claim:readbuf,native_disk_init_brk_syscall__state__context:mutbuf)
  route_v643:readbuf = borrow.read(native_disk_init_brk_syscall__state__context)
  route_v644:bool = call(native_disk_init_brk_syscall__state__pool,native_disk_init_brk_syscall__state__claim,route_v643) {"function":"ac_state"}
  _ = loan.end(route_v643)
  branch route_v644 table(native_disk_init_brk_syscall__state__pool,native_disk_init_brk_syscall__state__claim,native_disk_init_brk_syscall__state__context) untrusted()
block table(native_disk_init_brk_syscall__table__pool:readbuf,native_disk_init_brk_syscall__table__claim:readbuf,native_disk_init_brk_syscall__table__context:mutbuf)
  route_v645:bool = call(native_disk_init_brk_syscall__table__context) {"function":"ac_live_table"}
  branch route_v645 phase(native_disk_init_brk_syscall__table__pool,native_disk_init_brk_syscall__table__claim,native_disk_init_brk_syscall__table__context) untrusted()
block phase(native_disk_init_brk_syscall__phase__pool:readbuf,native_disk_init_brk_syscall__phase__claim:readbuf,native_disk_init_brk_syscall__phase__context:mutbuf)
  route_v646:u64 = const() {"value":384}
  route_v647:u64 = call(native_disk_init_brk_syscall__phase__context,route_v646) {"function":"ac_work_read"}
  route_v648:u64 = const() {"value":0}
  route_v649:bool = compare.eq(route_v647,route_v648)
  branch route_v649 number(native_disk_init_brk_syscall__phase__pool,native_disk_init_brk_syscall__phase__claim,native_disk_init_brk_syscall__phase__context) invalid()
block number(native_disk_init_brk_syscall__number__pool:readbuf,native_disk_init_brk_syscall__number__claim:readbuf,native_disk_init_brk_syscall__number__context:mutbuf)
  route_v650:u64 = const() {"value":392}
  route_v651:u64 = call(native_disk_init_brk_syscall__number__context,route_v650) {"function":"ac_work_read"}
  route_v652:u64 = const() {"value":12}
  route_v653:bool = compare.eq(route_v651,route_v652)
  branch route_v653 plan(native_disk_init_brk_syscall__number__pool,native_disk_init_brk_syscall__number__claim,native_disk_init_brk_syscall__number__context) enosys()
block plan(native_disk_init_brk_syscall__plan__pool:readbuf,native_disk_init_brk_syscall__plan__claim:readbuf,native_disk_init_brk_syscall__plan__context:mutbuf)
  route_v654:u64 = call(native_disk_init_brk_syscall__plan__context) {"function":"bc_receipt_begin"}
  route_v655:u64 = call(native_disk_init_brk_syscall__plan__context) {"function":"bc_plan"}
  route_v656:u64 = const() {"value":0}
  route_v657:bool = compare.eq(route_v655,route_v656)
  branch route_v657 decision(native_disk_init_brk_syscall__plan__pool,native_disk_init_brk_syscall__plan__claim,native_disk_init_brk_syscall__plan__context) internal(native_disk_init_brk_syscall__plan__context)
block decision(native_disk_init_brk_syscall__decision__pool:readbuf,native_disk_init_brk_syscall__decision__claim:readbuf,native_disk_init_brk_syscall__decision__context:mutbuf)
  route_v658:u64 = call(native_disk_init_brk_syscall__decision__context) {"function":"bc_receipt_plan"}
  route_v659:u64 = const() {"value":888}
  route_v660:u64 = call(native_disk_init_brk_syscall__decision__context,route_v659) {"function":"ac_work_read"}
  route_v661:u64 = const() {"value":0}
  route_v662:bool = compare.eq(route_v660,route_v661)
  branch route_v662 byte(native_disk_init_brk_syscall__decision__context) span(native_disk_init_brk_syscall__decision__pool,native_disk_init_brk_syscall__decision__claim,native_disk_init_brk_syscall__decision__context,route_v660)
block byte(native_disk_init_brk_syscall__byte__context:mutbuf)
  route_v663:u64 = const() {"value":784}
  route_v664:u64 = call(native_disk_init_brk_syscall__byte__context,route_v663) {"function":"ac_work_read"}
  route_v665:u64 = const() {"value":848}
  route_v666:u64 = call(native_disk_init_brk_syscall__byte__context,route_v665) {"function":"ac_work_read"}
  route_v667:u64 = call(native_disk_init_brk_syscall__byte__context) {"function":"bc_finish_live"}
  route_v668:bool = compare.eq(route_v667,route_v666)
  branch route_v668 byte_done(native_disk_init_brk_syscall__byte__context,route_v664,route_v667) internal(native_disk_init_brk_syscall__byte__context)
block byte_done(native_disk_init_brk_syscall__byte_done__context:mutbuf,native_disk_init_brk_syscall__byte_done__old:u64,native_disk_init_brk_syscall__byte_done__result:u64)
  route_v669:bool = compare.eq(native_disk_init_brk_syscall__byte_done__old,native_disk_init_brk_syscall__byte_done__result)
  route_v670:u64 = const() {"value":0}
  route_v671:u64 = const() {"value":1}
  route_v672:u64 = select(route_v669,route_v670,route_v671)
  route_v673:u64 = const() {"value":0}
  route_v674:u64 = call(native_disk_init_brk_syscall__byte_done__context,route_v673,native_disk_init_brk_syscall__byte_done__result,route_v672) {"function":"bc_receipt_end"}
  ret(route_v674)
block span(native_disk_init_brk_syscall__span__pool:readbuf,native_disk_init_brk_syscall__span__claim:readbuf,native_disk_init_brk_syscall__span__context:mutbuf,native_disk_init_brk_syscall__span__pages:u64)
  route_v675:u64 = const() {"value":1024}
  route_v676:u64 = call(native_disk_init_brk_syscall__span__context,route_v675) {"function":"ac_work_read"}
  route_v677:u64 = const() {"value":840}
  route_v678:u64 = call(native_disk_init_brk_syscall__span__context,route_v677) {"function":"ac_work_read"}
  route_v679:u64 = const() {"value":2}
  route_v680:bool = compare.eq(route_v678,route_v679)
  route_v681:u64 = const() {"value":3}
  route_v682:bool = compare.eq(route_v678,route_v681)
  route_v683:bool = bool.or(route_v680,route_v682)
  route_v684:u64 = const() {"value":64}
  route_v685:bool = compare.lt(route_v676,route_v684)
  route_v686:u64 = const() {"value":64}
  route_v687:u64 = int.sub.wrap(route_v686,route_v676)
  route_v688:bool = compare.le(native_disk_init_brk_syscall__span__pages,route_v687)
  route_v689:bool = bool.and(route_v683,route_v685)
  route_v690:bool = bool.and(route_v689,route_v688)
  branch route_v690 epoch(native_disk_init_brk_syscall__span__pool,native_disk_init_brk_syscall__span__claim,native_disk_init_brk_syscall__span__context,route_v676,native_disk_init_brk_syscall__span__pages,route_v678) internal(native_disk_init_brk_syscall__span__context)
block epoch(native_disk_init_brk_syscall__epoch__pool:readbuf,native_disk_init_brk_syscall__epoch__claim:readbuf,native_disk_init_brk_syscall__epoch__context:mutbuf,native_disk_init_brk_syscall__epoch__first:u64,native_disk_init_brk_syscall__epoch__pages:u64,native_disk_init_brk_syscall__epoch__decision:u64)
  route_v691:bool = call(native_disk_init_brk_syscall__epoch__context) {"function":"sc_mapping_room"}
  route_v692:u64 = const() {"value":8752}
  route_v693:u64 = call(native_disk_init_brk_syscall__epoch__context,route_v692) {"function":"ac_work_read"}
  route_v694:u64 = const() {"value":18446744073709551615}
  route_v695:bool = compare.lt(route_v693,route_v694)
  route_v696:bool = bool.and(route_v691,route_v695)
  branch route_v696 prepare(native_disk_init_brk_syscall__epoch__pool,native_disk_init_brk_syscall__epoch__claim,native_disk_init_brk_syscall__epoch__context,native_disk_init_brk_syscall__epoch__first,native_disk_init_brk_syscall__epoch__pages,native_disk_init_brk_syscall__epoch__decision) overflow(native_disk_init_brk_syscall__epoch__context)
block prepare(native_disk_init_brk_syscall__prepare__pool:readbuf,native_disk_init_brk_syscall__prepare__claim:readbuf,native_disk_init_brk_syscall__prepare__context:mutbuf,native_disk_init_brk_syscall__prepare__first:u64,native_disk_init_brk_syscall__prepare__pages:u64,native_disk_init_brk_syscall__prepare__decision:u64)
  route_v697:bool = call(native_disk_init_brk_syscall__prepare__context) {"function":"bc_prepare_state"}
  branch route_v697 stage(native_disk_init_brk_syscall__prepare__pool,native_disk_init_brk_syscall__prepare__claim,native_disk_init_brk_syscall__prepare__context,native_disk_init_brk_syscall__prepare__first,native_disk_init_brk_syscall__prepare__pages,native_disk_init_brk_syscall__prepare__decision) internal(native_disk_init_brk_syscall__prepare__context)
block stage(native_disk_init_brk_syscall__stage__pool:readbuf,native_disk_init_brk_syscall__stage__claim:readbuf,native_disk_init_brk_syscall__stage__context:mutbuf,native_disk_init_brk_syscall__stage__first:u64,native_disk_init_brk_syscall__stage__pages:u64,native_disk_init_brk_syscall__stage__decision:u64)
  route_v698:usize = const() {"value":4096}
  route_v699:usize = const() {"value":5184}
  route_v700:readbuf = borrow.read_range(native_disk_init_brk_syscall__stage__context,route_v698,route_v699)
  route_v701:usize = const() {"value":12288}
  route_v702:usize = const() {"value":5184}
  route_v703:mutbuf = borrow.mut_range(native_disk_init_brk_syscall__stage__context,route_v701,route_v702)
  route_v704:u64 = call(route_v700,route_v703) {"function":"ac_copy"}
  _ = loan.end(route_v703)
  _ = loan.end(route_v700)
  route_v705:u64 = call(native_disk_init_brk_syscall__stage__context) {"function":"ac_count"}
  route_v706:u64 = const() {"value":312}
  route_v707:u64 = call(native_disk_init_brk_syscall__stage__context,route_v706) {"function":"ac_work_read"}
  route_v708:bool = compare.eq(route_v705,route_v707)
  branch route_v708 operation(native_disk_init_brk_syscall__stage__pool,native_disk_init_brk_syscall__stage__claim,native_disk_init_brk_syscall__stage__context,native_disk_init_brk_syscall__stage__first,native_disk_init_brk_syscall__stage__pages,native_disk_init_brk_syscall__stage__decision,route_v705) internal(native_disk_init_brk_syscall__stage__context)
block operation(native_disk_init_brk_syscall__operation__pool:readbuf,native_disk_init_brk_syscall__operation__claim:readbuf,native_disk_init_brk_syscall__operation__context:mutbuf,native_disk_init_brk_syscall__operation__first:u64,native_disk_init_brk_syscall__operation__pages:u64,native_disk_init_brk_syscall__operation__decision:u64,native_disk_init_brk_syscall__operation__before:u64)
  route_v709:u64 = const() {"value":2}
  route_v710:bool = compare.eq(native_disk_init_brk_syscall__operation__decision,route_v709)
  branch route_v710 capacity(native_disk_init_brk_syscall__operation__pool,native_disk_init_brk_syscall__operation__claim,native_disk_init_brk_syscall__operation__context,native_disk_init_brk_syscall__operation__first,native_disk_init_brk_syscall__operation__pages,native_disk_init_brk_syscall__operation__before) release(native_disk_init_brk_syscall__operation__pool,native_disk_init_brk_syscall__operation__claim,native_disk_init_brk_syscall__operation__context,native_disk_init_brk_syscall__operation__first,native_disk_init_brk_syscall__operation__pages,native_disk_init_brk_syscall__operation__before)
block capacity(native_disk_init_brk_syscall__capacity__pool:readbuf,native_disk_init_brk_syscall__capacity__claim:readbuf,native_disk_init_brk_syscall__capacity__context:mutbuf,native_disk_init_brk_syscall__capacity__first:u64,native_disk_init_brk_syscall__capacity__pages:u64,native_disk_init_brk_syscall__capacity__before:u64)
  route_v711:bool = compare.ge(native_disk_init_brk_syscall__capacity__before,native_disk_init_brk_syscall__capacity__pages)
  branch route_v711 allocate(native_disk_init_brk_syscall__capacity__pool,native_disk_init_brk_syscall__capacity__claim,native_disk_init_brk_syscall__capacity__context,native_disk_init_brk_syscall__capacity__first,native_disk_init_brk_syscall__capacity__pages,native_disk_init_brk_syscall__capacity__before) nomem(native_disk_init_brk_syscall__capacity__context)
block allocate(native_disk_init_brk_syscall__allocate__pool:readbuf,native_disk_init_brk_syscall__allocate__claim:readbuf,native_disk_init_brk_syscall__allocate__context:mutbuf,native_disk_init_brk_syscall__allocate__first:u64,native_disk_init_brk_syscall__allocate__pages:u64,native_disk_init_brk_syscall__allocate__before:u64)
  route_v712:u64 = call(native_disk_init_brk_syscall__allocate__context,native_disk_init_brk_syscall__allocate__pages) {"function":"bc_allocate"}
  route_v713:u64 = int.sub.wrap(native_disk_init_brk_syscall__allocate__before,native_disk_init_brk_syscall__allocate__pages)
  route_v714:u64 = const() {"value":0}
  route_v715:bool = compare.eq(route_v712,route_v714)
  route_v716:u64 = const() {"value":1}
  branch route_v715 proposal(native_disk_init_brk_syscall__allocate__pool,native_disk_init_brk_syscall__allocate__claim,native_disk_init_brk_syscall__allocate__context,native_disk_init_brk_syscall__allocate__first,native_disk_init_brk_syscall__allocate__pages,route_v713,route_v716) internal(native_disk_init_brk_syscall__allocate__context)
block release(native_disk_init_brk_syscall__release__pool:readbuf,native_disk_init_brk_syscall__release__claim:readbuf,native_disk_init_brk_syscall__release__context:mutbuf,native_disk_init_brk_syscall__release__first:u64,native_disk_init_brk_syscall__release__pages:u64,native_disk_init_brk_syscall__release__before:u64)
  route_v717:u64 = call(native_disk_init_brk_syscall__release__context,native_disk_init_brk_syscall__release__first,native_disk_init_brk_syscall__release__pages) {"function":"bc_release"}
  route_v718:u64 = int.add.wrap(native_disk_init_brk_syscall__release__before,native_disk_init_brk_syscall__release__pages)
  route_v719:bool = compare.eq(route_v717,native_disk_init_brk_syscall__release__pages)
  route_v720:u64 = const() {"value":2}
  branch route_v719 proposal(native_disk_init_brk_syscall__release__pool,native_disk_init_brk_syscall__release__claim,native_disk_init_brk_syscall__release__context,native_disk_init_brk_syscall__release__first,native_disk_init_brk_syscall__release__pages,route_v718,route_v720) internal(native_disk_init_brk_syscall__release__context)
block proposal(native_disk_init_brk_syscall__proposal__pool:readbuf,native_disk_init_brk_syscall__proposal__claim:readbuf,native_disk_init_brk_syscall__proposal__context:mutbuf,native_disk_init_brk_syscall__proposal__first:u64,native_disk_init_brk_syscall__proposal__pages:u64,native_disk_init_brk_syscall__proposal__after:u64,native_disk_init_brk_syscall__proposal__operation:u64)
  route_v721:u64 = const() {"value":8752}
  route_v722:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v721) {"function":"ac_work_read"}
  route_v723:u64 = const() {"value":9280}
  route_v724:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v723,native_disk_init_brk_syscall__proposal__operation) {"function":"ac_write"}
  route_v725:u64 = const() {"value":9288}
  route_v726:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v725,native_disk_init_brk_syscall__proposal__first) {"function":"ac_write"}
  route_v727:u64 = const() {"value":9296}
  route_v728:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v727,native_disk_init_brk_syscall__proposal__pages) {"function":"ac_write"}
  route_v729:u64 = const() {"value":9304}
  route_v730:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v729,route_v722) {"function":"ac_write"}
  route_v731:u32 = call(native_disk_init_brk_syscall__proposal__context) {"function":"bc_transition"}
  route_v732:u32 = const() {"value":0}
  route_v733:bool = compare.eq(route_v731,route_v732)
  route_v734:u64 = const() {"value":448}
  route_v735:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v734) {"function":"ac_work_read"}
  route_v736:u64 = const() {"value":0}
  route_v737:bool = compare.eq(route_v735,route_v736)
  route_v738:u64 = const() {"value":456}
  route_v739:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v738) {"function":"ac_work_read"}
  route_v740:u64 = const() {"value":1}
  route_v741:u64 = int.add.wrap(route_v722,route_v740)
  route_v742:bool = compare.eq(route_v739,route_v741)
  route_v743:u64 = const() {"value":464}
  route_v744:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v743) {"function":"ac_work_read"}
  route_v745:bool = compare.eq(route_v744,native_disk_init_brk_syscall__proposal__first)
  route_v746:u64 = const() {"value":472}
  route_v747:u64 = call(native_disk_init_brk_syscall__proposal__context,route_v746) {"function":"ac_work_read"}
  route_v748:bool = compare.eq(route_v747,native_disk_init_brk_syscall__proposal__pages)
  route_v749:bool = bool.and(route_v733,route_v737)
  route_v750:bool = bool.and(route_v749,route_v742)
  route_v751:bool = bool.and(route_v750,route_v745)
  route_v752:bool = bool.and(route_v751,route_v748)
  branch route_v752 reconcile(native_disk_init_brk_syscall__proposal__pool,native_disk_init_brk_syscall__proposal__claim,native_disk_init_brk_syscall__proposal__context,native_disk_init_brk_syscall__proposal__first,native_disk_init_brk_syscall__proposal__pages,native_disk_init_brk_syscall__proposal__after) internal(native_disk_init_brk_syscall__proposal__context)
block reconcile(native_disk_init_brk_syscall__reconcile__pool:readbuf,native_disk_init_brk_syscall__reconcile__claim:readbuf,native_disk_init_brk_syscall__reconcile__context:mutbuf,native_disk_init_brk_syscall__reconcile__first:u64,native_disk_init_brk_syscall__reconcile__pages:u64,native_disk_init_brk_syscall__reconcile__after:u64)
  route_v753:u64 = call(native_disk_init_brk_syscall__reconcile__pool,native_disk_init_brk_syscall__reconcile__claim,native_disk_init_brk_syscall__reconcile__context) {"function":"ac_owner_stage"}
  route_v754:bool = call(native_disk_init_brk_syscall__reconcile__context) {"function":"bc_anon_preserved"}
  route_v755:u64 = const() {"value":0}
  route_v756:bool = compare.eq(route_v753,route_v755)
  route_v757:bool = bool.and(route_v756,route_v754)
  branch route_v757 count(native_disk_init_brk_syscall__reconcile__pool,native_disk_init_brk_syscall__reconcile__claim,native_disk_init_brk_syscall__reconcile__context,native_disk_init_brk_syscall__reconcile__first,native_disk_init_brk_syscall__reconcile__pages,native_disk_init_brk_syscall__reconcile__after) internal(native_disk_init_brk_syscall__reconcile__context)
block count(native_disk_init_brk_syscall__count__pool:readbuf,native_disk_init_brk_syscall__count__claim:readbuf,native_disk_init_brk_syscall__count__context:mutbuf,native_disk_init_brk_syscall__count__first:u64,native_disk_init_brk_syscall__count__pages:u64,native_disk_init_brk_syscall__count__after:u64)
  route_v758:u64 = call(native_disk_init_brk_syscall__count__context) {"function":"ac_count"}
  route_v759:bool = compare.eq(route_v758,native_disk_init_brk_syscall__count__after)
  branch route_v759 packet(native_disk_init_brk_syscall__count__pool,native_disk_init_brk_syscall__count__claim,native_disk_init_brk_syscall__count__context,native_disk_init_brk_syscall__count__first,native_disk_init_brk_syscall__count__pages,native_disk_init_brk_syscall__count__after) internal(native_disk_init_brk_syscall__count__context)
block packet(native_disk_init_brk_syscall__packet__pool:readbuf,native_disk_init_brk_syscall__packet__claim:readbuf,native_disk_init_brk_syscall__packet__context:mutbuf,native_disk_init_brk_syscall__packet__first:u64,native_disk_init_brk_syscall__packet__pages:u64,native_disk_init_brk_syscall__packet__after:u64)
  route_v760:u64 = call(native_disk_init_brk_syscall__packet__context,native_disk_init_brk_syscall__packet__claim) {"function":"bc_packet"}
  route_v761:u64 = call(native_disk_init_brk_syscall__packet__context) {"function":"bc_shadow"}
  route_v762:u64 = const() {"value":0}
  route_v763:bool = compare.eq(route_v761,route_v762)
  route_v764:u64 = const() {"value":944}
  route_v765:u64 = call(native_disk_init_brk_syscall__packet__context,route_v764) {"function":"ac_work_read"}
  route_v766:u64 = const() {"value":0}
  route_v767:bool = compare.eq(route_v765,route_v766)
  route_v768:u64 = const() {"value":952}
  route_v769:u64 = call(native_disk_init_brk_syscall__packet__context,route_v768) {"function":"ac_work_read"}
  route_v770:u64 = const() {"value":848}
  route_v771:u64 = call(native_disk_init_brk_syscall__packet__context,route_v770) {"function":"ac_work_read"}
  route_v772:bool = compare.eq(route_v769,route_v771)
  route_v773:u64 = const() {"value":960}
  route_v774:u64 = call(native_disk_init_brk_syscall__packet__context,route_v773) {"function":"ac_work_read"}
  route_v775:bool = compare.eq(route_v774,native_disk_init_brk_syscall__packet__first)
  route_v776:u64 = const() {"value":968}
  route_v777:u64 = call(native_disk_init_brk_syscall__packet__context,route_v776) {"function":"ac_work_read"}
  route_v778:bool = compare.eq(route_v777,native_disk_init_brk_syscall__packet__pages)
  route_v779:bool = call(native_disk_init_brk_syscall__packet__context) {"function":"bc_staged_state_valid"}
  route_v780:bool = bool.and(route_v763,route_v767)
  route_v781:bool = bool.and(route_v780,route_v772)
  route_v782:bool = bool.and(route_v781,route_v775)
  route_v783:bool = bool.and(route_v782,route_v778)
  route_v784:bool = bool.and(route_v783,route_v779)
  branch route_v784 publish(native_disk_init_brk_syscall__packet__context,native_disk_init_brk_syscall__packet__after) internal(native_disk_init_brk_syscall__packet__context)
block publish(native_disk_init_brk_syscall__publish__context:mutbuf,native_disk_init_brk_syscall__publish__after:u64)
  route_v785:u64 = call(native_disk_init_brk_syscall__publish__context) {"function":"bc_publish"}
  route_v786:u64 = const() {"value":0}
  route_v787:bool = compare.eq(route_v785,route_v786)
  branch route_v787 commit(native_disk_init_brk_syscall__publish__context,native_disk_init_brk_syscall__publish__after) internal(native_disk_init_brk_syscall__publish__context)
block commit(native_disk_init_brk_syscall__commit__context:mutbuf,native_disk_init_brk_syscall__commit__after:u64)
  route_v788:u64 = const() {"value":864}
  route_v789:u64 = call(native_disk_init_brk_syscall__commit__context,route_v788) {"function":"ac_work_read"}
  route_v790:u64 = const() {"value":1073774592}
  route_v791:u64 = int.sub.wrap(route_v789,route_v790)
  route_v792:u64 = const() {"value":12}
  route_v793:u64 = int.shr.checked(route_v791,route_v792)
  route_v794:u64 = call(native_disk_init_brk_syscall__commit__context,native_disk_init_brk_syscall__commit__after,route_v793) {"function":"bc_commit"}
  ret(route_v794)
block internal(native_disk_init_brk_syscall__internal__context:mutbuf)
  route_v795:u64 = const() {"value":18446744073709551611}
  route_v796:u64 = call(native_disk_init_brk_syscall__internal__context,route_v795) {"function":"bc_failure"}
  ret(route_v796)
block nomem(native_disk_init_brk_syscall__nomem__context:mutbuf)
  route_v797:u64 = const() {"value":18446744073709551604}
  route_v798:u64 = call(native_disk_init_brk_syscall__nomem__context,route_v797) {"function":"bc_failure"}
  ret(route_v798)
block overflow(native_disk_init_brk_syscall__overflow__context:mutbuf)
  route_v799:u64 = const() {"value":18446744073709551541}
  route_v800:u64 = call(native_disk_init_brk_syscall__overflow__context,route_v799) {"function":"bc_failure"}
  ret(route_v800)
block invalid()
  route_v801:u64 = const() {"value":18446744073709551594}
  ret(route_v801)
block untrusted()
  route_v802:u64 = const() {"value":18446744073709551611}
  ret(route_v802)
block enosys()
  route_v803:u64 = const() {"value":18446744073709551578}
  ret(route_v803)
end
'''

def bodies(raw):
    text=raw.decode() if isinstance(raw,bytes) else raw
    matches=list(re.finditer(r'^fn (\w+)[\s\S]*?^end(?:\n|$)',text,re.M))
    result={m[1]:m[0].rstrip()+'\n' for m in matches}
    assert len(result)==len(matches)>0
    assert len(result)==len(re.findall(r'^fn ',text,re.M))
    return result


def compose():
    legacy,brk,wire,shared=LEGACY.read_bytes(),BRK.read_bytes(),WIRE.read_bytes(),SHARED.read_bytes()
    for name,raw in (('legacy',legacy),('brk_plan',brk),('wire',wire),('shared',shared)):
        assert sha(raw)==IDENTITIES[name],(name,'source identity changed')
    contract=json.loads(wire)
    original=bodies(legacy);order=list(original);current=dict(original)
    assert len(original)==35
    for change in PATCHES:
        name,before,after=change['function'],change['before'],change['after']
        assert current[name].count(before)==change['occurrences'],name
        current[name]=current[name].replace(before,after)
    clones={}
    for name,recipe in CLONE_RECIPES.items():
        prior=recipe['source_function']
        value=re.sub(r'\b'+prior+r'\b',name,original[prior]).replace(prior+'__',name+'__')
        assert value.count(recipe['before'])==recipe['occurrences'],name
        clones[name]=value.replace(recipe['before'],recipe['after'])
    brk_bodies=bodies(brk)
    helper_original={name:brk_bodies[name] for name in ('brk_valid_state','brk_read_word')}
    helpers=''.join(helper_original.values())
    for name in helper_original:helpers=re.sub(r'\b'+name+r'\b','sc_'+name,helpers)
    specifications={**contract['ordinary_imports'],**contract['privileged_imports']}
    header='hia-asm.v1 '+PROFILE+' selfhost_elf\nexports('+','.join(contract['exports'].values())+')\n'
    header+='\n'.join('import '+name+'('+','.join(spec['parameters'])+') -> ('+spec['result']+') effects('+','.join(spec['effects'])+')' for name,spec in specifications.items())+'\n'
    text=header+''.join(current[n].rstrip()+'\n' for n in order)+AUTHORED.rstrip()+'\n'+''.join(s.rstrip()+'\n' for s in clones.values())+helpers
    source=text.encode()
    assert source.endswith(b'\n') and b'\r' not in source, 'noncanonical HIA line ending'
    assert all(line.strip() for line in source.splitlines()), 'empty HIA source line'
    assert sha(source)==IDENTITIES['source'],'coordinator source changed'
    generated=bodies(source);assert len(generated)==64
    assert len(bodies(AUTHORED))==24 and len(clones)==3
    calls=re.findall(r'"function"\s*:\s*"([^"]+)"',text)
    assert set(calls)<=set(generated)|set(specifications),'unresolved source call'
    imports={name:dict(parameters=[TYPES[t] for t in spec['parameters']],result=TYPES[spec['result']],
        effects=sum(EFFECTS[e] for e in spec['effects']),call_sites=calls.count(name))
        for name,spec in specifications.items()}
    assert len(imports)==10 and all(spec['call_sites'] for spec in imports.values())
    unchanged=[n for n in order if current[n]==original[n]]
    adapted=[dict(source_function=n,output_function=re.match(r'fn (\w+)',current[n])[1],
        source_sha256=sha(original[n]),output_sha256=sha(current[n]),
        patches=sum(p['function']==n for p in PATCHES)) for n in order if current[n]!=original[n]]

    declaration=dict(schema='heptakernel.disk-init-shared-vm-coordinator-abi.v1',
        profile=PROFILE,source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),
        exports=contract['exports'],parameters=contract['parameters'],root_bytes=contract['root_bytes'],
        result=contract['result'],effects=contract['effects'],machine_argument_words=6,
        metadata=dict(section='.hia.vabi',magic='HIAVMW01',contract=3,record_bytes=320,records=13,
            external_calls=sum(v['call_sites'] for v in imports.values()),imports=imports,
            exports={n:dict(parameters=[6,6,7],result=1,effects=30,call_sites=0)
                for n in contract['exports'].values()}),
        wire_contract=dict(path=str(WIRE.relative_to(ROOT)),sha256=sha(wire)),
        shared_contract=dict(path=str(SHARED.relative_to(ROOT)),sha256=sha(shared)),
        lineage=dict(legacy_source=dict(path=str(LEGACY.relative_to(ROOT)),sha256=sha(legacy),original_function_count=35),
            unchanged_original_functions=[dict(name=n,sha256=sha(original[n])) for n in unchanged],
            adapted_original_functions=adapted,explicit_patch_count=len(PATCHES),
            cloned_functions=[dict(name=n,source_function=CLONE_RECIPES[n]['source_function'],
                source_sha256=sha(original[CLONE_RECIPES[n]['source_function']]),
                output_sha256=sha(s),changes=CLONE_DESCRIPTIONS[n]['changes']) for n,s in clones.items()],
            retained_brk_helpers=dict(source=str(BRK.relative_to(ROOT)),source_sha256=sha(brk),
                functions=[dict(source_function=n,output_function='sc_'+n,source_sha256=sha(s)) for n,s in helper_original.items()],
                allowed_changes='private definition and internal call target names only'),
            authored_functions=24,total_functions=64),
        scope=SCOPE)
    assert len(unchanged)==25 and len(adapted)==10 and len(PATCHES)==41
    assert declaration['metadata']['external_calls']==18
    return source,(json.dumps(declaration,indent=2,sort_keys=True)+'\n').encode()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    source,abi=compose()
    if args.check:
        assert SOURCE.read_bytes()==source,'generated HIA differs'
        assert ABI.read_bytes()==abi,'generated ABI differs'
    else:
        SOURCE.parent.mkdir(parents=True,exist_ok=True)
        ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status='PASS',source_sha256=sha(source),source_bytes=len(source),
        abi_sha256=sha(abi),functions=64,external_call_sites=18,generated_files_checked=args.check,
        native_subject_calls=0,runtime_route_installed=False),sort_keys=True))

if __name__=='__main__':main()
