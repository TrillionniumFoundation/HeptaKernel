#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only complete stack proof for the actual joined twenty-four-object graph.

No previous stack result is imported. Both caller entries and every public export
are analyzed independently against the complete actual linked text and ABI graph.
"""
from __future__ import annotations
import argparse
import ast
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace

if sys.flags.optimize or not __debug__:
    raise SystemExit("Static stack qualification requires assertions")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-exec-joint-path-admit-stack-proof.v1"
ENTRY = "native_disk_init_exec_joint_path_admit_v1"
ABORT_ENTRY = "native_disk_init_exec_joint_path_admit_abort_v1"
ENTRIES = (ENTRY, ABORT_ENTRY)
EXTRA_ROLES = ("frame_owner", "pmm_pages", "frame_bind", "shadow_tables", "bound_context", "live_context")
CAPTURE_ROLES = ("ownership","plan","transfer","root_stat")
PREPARE_ROLES = ("capture_adapter","prepare","joint","image","fd_plan","fd_close",
                 "metadata","layout","pages","fill","vectors","nonblock","return_frame")
ORDER = ("caller",*CAPTURE_ROLES,*PREPARE_ROLES,*EXTRA_ROLES)
CAPTURE_OBJECT_PINS = {
 "ownership": "481c89ebaa45a113911250d4bb5ff00d420bae5f213803cb963b89183237a63b",
 "plan": "f71b7bbd487faae59d0c1b24b76a710ee7b0a4108daab377f6dd6de972b55a9e",
 "transfer": "27a516ee19e789752b2c3b2ed38c2befe218c3eeebb1a9e5c9ecc9a1ea3d9d92",
 "root_stat": "57e3957d351d027b01b0fb4a3c86dab3f501479f2074bdecc350daa7feb1c274"}
CHECKER_PINS = {
 "tools/check_disk_init_boot_stack.py":
  (33004, "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"),
 "compatibility/disk-init-boot-stack-abi.json":
  (2251, "a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972")}
READER_PINS = {
 "tests/hia_link_scalar_support.py":
  (10416, "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7"),
 "tests/disk_init_production_exec_capture_v1_build_support.py":
  (15236, "2f8c4b1aa77d0f20e5b16302376df32b36ace44a3015a678e1b57234c7dddf5f"),
 "tests/hia_link_views_support.py":
  (10537, "cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455"),
 "tools/userviews_contract.py":
  (7284, "69c9daab5ca89cf33eb5b96bda886e0fcd922083c291de97413c834e3dd4084f")}
IMPORTS = {
 "native_disk_init_usercopy_plan": ([6,6,7],1,14,1),
 "native_disk_init_usercopy": ([6,6,7],1,30,1),
 "native_vfs_path_stat_root": ([6,7,6],1,14,1)}
EXPORTS = {ENTRY: ([6,7,7],1,30,0), ABORT_ENTRY: ([7,7],1,14,0)}
# Exact side-effect-free linker NOP bytes previously reviewed in complete static
# images; each new occurrence must fit wholly outside the object text spans.
LINKER_PADDING_BYTES = frozenset(bytes.fromhex(raw) for raw in (
    "90","6690","0f1f00","0f1f4000","0f1f440000","660f1f440000","0f1f8000000000",
    "660f1f840000000000","662e0f1f840000000000"))
BUILDER_PATH = "tools/build_disk_init_exec_joint_path_admit_static_v1.py"
# Complete reviewed builder; all numerical bounds still require the actual ELF.
BUILDER_PINS = ((43558,"8e4b40b0f12cc8404fb05f30be087b5da3af9b35f7243138bbff7fcb8f0da712"),)

STACK_NODES = (
 "ENTER_TAIL","CONDITIONAL","ORDINARY","READ_ONLY","SP_NAMES","BP_NAMES","R12_NAMES",
 "REG64","ProofError","require","Instruction","decode","direct_target",
 "push_pop_register","immediate","_frame_access","Analyzer")


PREPARE_PROVIDER = "native_disk_init_exec_capture_prepare_v1"
IMPORTS[PREPARE_PROVIDER] = ([1,6,7],1,14,1)
READER_PINS.update(json.loads(r'''{"tools/build_disk_init_exec_path_prepare_static_v1.py":[20980,"c260313333b6caa5937e6ed8fe3da00006c7efd2ac9b275083d5d93be0900d77"],"tools/author_disk_init_exec_path_prepare_v1.py":[14073,"4c1388391c60b1a4d3cb9c58a39541152cc607f74700905fc8702d0921874786"],"src/disk_init_exec_path_prepare_v1.hepta":[55770,"8738a7a5349a63da77fbe3a201d72048881eecafc6c61694d4c4b93f0565d718"],"compatibility/disk-init-exec-path-prepare-v1-abi.json":[9993,"004691d7c835a153f2c92811a11c7289d36bdbda01ad08922684ac0bc459d8d5"],"tests/disk_init_exec_capture_prepare_v1_build_support.py":[16769,"b0d23c3ee1b178808b02bb7b8cebe93123606a905f399a2fafdd5cd3155bc83d"],"tests/disk_init_exec_commit_prepare_compact_v1_build_support.py":[16174,"64945eb0ede79f3c4dc0adf8df2eb75b1bf1b6bb4a5901131f8c7befbe0c03f1"],"tests/disk_init_exec_commit_prepare_v1_build_support.py":[18033,"da865ed9ba6e092f30dcb90e3872b702381e6b667c22d8f067d3055623ff56c7"],"tests/disk_init_production_exec_plan_v1_build_support.py":[18801,"8eea59a113e1e216dc6657e7ff10a5b0416d3a3e5ade6412e40ceea92c51d586"],"tests/disk_init_exec_image_plan_build_support.py":[25225,"38f15a069445a08d6824363572c88fb8892cf18e86095a96a3a854dfde9b8c4a"]}'''))
PREPARE_RECORDS = json.loads(r'''{"fd_plan":[["native_disk_init_exec_fd_plan",2,[6,6,7],1,14,6,0,1],["native_disk_init_exec_fd_plan_validate",2,[6,6,6],1,10,6,0,1],["fd_exec_close",1,[6,7,7],3,14,6,1,1]],"fd_close":[["fd_exec_close",2,[6,7,7],3,14,6,0,1]],"metadata":[["native_disk_exec_load",2,[6,7,7],3,14,6,0,1]],"layout":[["native_disk_init_elf_layout",2,[6,6,7],3,14,6,0,1]],"pages":[["native_disk_exec_plan",2,[6,7,7],3,14,6,0,1],["native_disk_init_elf_pages",2,[7,7,7],3,14,6,0,1],["native_disk_exec_fill",1,[6,7,7],3,14,6,5,1]],"fill":[["native_disk_exec_fill",2,[6,7,7],3,14,6,0,1]],"image":[["native_disk_init_exec_image_plan",2,[6,7],1,14,4,0,1],["native_disk_init_exec_image_plan_validate",2,[6,6,7],1,14,6,0,1],["native_disk_init_exec_fd_plan",1,[6,6,7],1,14,6,1,1],["native_disk_exec_load",1,[6,7,7],3,14,6,1,1],["native_disk_init_elf_layout",1,[6,6,7],3,14,6,1,1],["native_disk_init_elf_pages",1,[7,7,7],3,14,6,1,1]],"joint":[["native_disk_init_production_exec_plan_v1",2,[6,7],1,14,4,0,1],["native_disk_init_production_exec_plan_v1_validate",2,[6,6,7],1,14,6,0,1],["native_disk_init_exec_image_plan",1,[6,7],1,14,4,1,1],["native_disk_init_production_exec_vectors_v1",1,[6,7],1,14,4,1,1]],"vectors":[["native_disk_init_production_exec_vectors_v1",2,[6,7],1,14,4,0,1]],"prepare":[["native_disk_init_exec_commit_prepare_compact_v1",2,[6,6,7],1,14,6,0,1],["native_disk_init_nonblock_begin",1,[7,7],1,14,4,1,1],["native_disk_init_production_exec_plan_v1",1,[6,7],1,14,4,1,1],["native_disk_init_production_exec_plan_v1_validate",1,[6,6,7],1,14,6,1,1],["vfs_exec_return_frame",1,[6,7,7],3,14,6,1,1],["native_disk_init_nonblock_end",1,[7,7,3],1,14,5,1,1]],"nonblock":[["native_disk_init_nonblock_begin",2,[7,7],1,14,4,0,1],["native_disk_init_nonblock_end",2,[7,7,3],1,14,5,0,1]],"return_frame":[["vfs_exec_return_frame",2,[6,7,7],3,14,6,0,1]],"caller":[["native_disk_init_exec_capture_prepare_v1",2,[1,6,7],1,14,5,0,1],["native_disk_init_exec_commit_prepare_compact_v1",1,[6,6,7],1,14,6,1,1]]}''')
PROVIDER_PINS = json.loads(r'''{"fd_plan":{"source_sha256":"8469921b5baddbdc105a92c79531c1a93c67472355e9f00b78cc1461181e4134","object_sha256":"d71157e5b693dc0dbab938519998ba0adf4b24c1b512f123ca73b8cf38035c59"},"fd_close":{"source_sha256":"7789f716b5e3292d775e355185546a358c98274d3f5fc69d91ed9bc7fde9ba8b","object_sha256":"2d00884ac4fb2527592400ba294e13db7a6a2f89486310a5a8bffef3353eb8d4"},"metadata":{"source_sha256":"2b17b72c120241525610c8101df5f3323cf96f2b2381d0cd9f3419a3286d3109","object_sha256":"f60b9da5ce77ed2ab1ad5166ac6bc28f60fe7e77b7653006ed90becf82424113"},"layout":{"source_sha256":"8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6","object_sha256":"029b291ed2df971abb56e1e045a98201b01c43902851008c21b29fccdfe843ee"},"pages":{"source_sha256":"1dedd05b6d9c6d1cf7521f8f307ff9453361073baad97902c7dcbae1eeec6ea0","object_sha256":"9938dde4987757951bcce5707d6337a0c7ea07183e3611d3e6ef8910f8eb347d"},"fill":{"source_sha256":"97499a1f3e5797552f4c839bc134e2131d41c6b58fd25367f2a7a7c76b939eb0","object_sha256":"e16743d1bd567efc069b530e07fbb07899afc49db1628ecd88907de606388a7a"}}''')
COMPILERS = json.loads(r'''{"core":"87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54","kernel":"b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78","views":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4","disjoint":"f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07","user-views":"8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a"}''')
SOURCE_PINS = json.loads(r'''{"caller":"8738a7a5349a63da77fbe3a201d72048881eecafc6c61694d4c4b93f0565d718","ownership":"31e8e87d19032bbbf9af116315aa1d204f8be8cddd67b7715078d491cbd901cf","plan":"0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe","transfer":"b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff","root_stat":"713f3e3089bbb64365b2909c1d1a3263faed00908312144a2cc43f102357a5b4","capture_adapter":"684c63c39cd4b82345ba5a9c279d69ab539d73f7e003f07bf0ba3de3aead6264","prepare":"56babe6a8b4bcdfca2d851e2653639511dc1938aebd89abc836909fe19e46e30","joint":"196c8b80a79dba4456b5b0065a8ef32d0b82047754360112e7784c8d2296a4dd","image":"63f9fd67b2334ecf8a3916c9037d494e496791809c91e0331e5663fa020fb59b","vectors":"e77bdd1d835bd86c877bd5eabd0219bef63d2ac57a49a63ca03bb71b9f15e458","nonblock":"bda4e5cb5830e7e21c17599a4376cfd06a9bcdd274fc98c7857caf35551d96e6","return_frame":"d0c1084a0a2fd45aca927b343bc65cf1ababadfe954c180cfe4c290e8ad760ec"}''')
SOURCE_PINS.update({role:row["source_sha256"]for role,row in PROVIDER_PINS.items()})

READER_PINS[BUILDER_PATH] = BUILDER_PINS[0]
READER_PINS.update(json.loads(r'''{"tools/author_disk_init_exec_path_reserve_v1.py":[21655,"c9befedf45dbf77f567fdb63e755158522a0dfaac74505d35fac32c023c71d58"],"src/disk_init_exec_path_reserve_v1.hepta":[68610,"38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292"],"compatibility/disk-init-exec-path-reserve-v1-abi.json":[8044,"f56ed4215e8c74e64666cb39f75283019501d7e0bc3102da9f2cca3e3ffb1778"],"tools/build_disk_init_exec_frame_reserve_static_v1.py":[18994,"bfc584385e0100ae6f6be25faf2b34a6ab9f2f8baf765f8835c22a1ad43dc940"],"tools/author_disk_init_exec_frame_reserve_v1.py":[19569,"847d59ab4c95b06a13dd0dddb86f06dd762aa60df52429ffd24f2b3e35e74375"],"src/disk_init_exec_frame_reserve_v1.hepta":[65227,"d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80"],"compatibility/disk-init-exec-frame-reserve-v1-abi.json":[6042,"47ea2dba4a1621b08beab35d9a6deb8d8b3eb7c08d1f841d9308d4d56128886f"],"tools/author_disk_init_exec_frame_bind_v1.py":[13386,"5213033bbfcea9a7c752f120302a2c7c16ef138cdb559d5ae739d7315f3fbbe4"],"src/disk_init_exec_frame_bind_v1.hepta":[54685,"2aecd9d677994fbc4f083968bf3899cdf458f37cd93045cb1e4f7222e45fa549"],"compatibility/disk-init-exec-frame-bind-v1-abi.json":[5088,"0a8e74db3dc40e0ebd1926d62fd0b5e4a91f8069f8c2c1525d0b164e32cbf831"],"src/disk_init_user_memory_claim.hepta":[59644,"5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7"],"src/pmm_multi_arena.hepta":[64581,"d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c"],"tests/disk_init_pmm_build_support.py":[12099,"d06c30015d01f907bd715d7c97cbbc4b17a24ec45ffa7b5fcb593d887b4bb608"]}'''))
SOURCE_PINS.update(json.loads(r'''{"caller":"38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292","frame_owner":"d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80","pmm_pages":"92e3be9e0cb4244aef5840b6f66bb95f7f7da31bc2e422e1801103f9d342976c","frame_bind":"2aecd9d677994fbc4f083968bf3899cdf458f37cd93045cb1e4f7222e45fa549"}'''))
NEW_OBJECT_PINS = json.loads(r'''{"caller":"4ef9ab95a482a0a8c8c3143b68d7eff0bebd82dccca26bc88c5c3d93277421f6","frame_owner":"d97ac0232f43fc4f4604d4718bfa20adf93464fe64e38bd8c8c0d70d4d147704","pmm_pages":"e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7","frame_bind":"7e6741cd2d187e2b5309375ac88465dbcec77217349bddac4be30c90f581b896"}''')
EXTRA_RECORDS = json.loads(r'''{"frame_owner":[["native_disk_init_exec_joint_reserve_v1",2,[6,7,7],1,14,6,0,1],["native_disk_init_exec_joint_abort_v1",2,[6,7,7],1,14,6,0,1],["native_disk_init_exec_joint_handoff_v1",2,[6,6,7],1,14,6,0,1],["native_disk_init_pmm_pages",1,[6,7,7],3,14,6,1,1]],"pmm_pages":[["native_disk_init_pmm_pages",2,[6,7,7],3,14,6,0,1]],"frame_bind":[["native_disk_init_exec_joint_bind_v1",2,[1,1,6,7],1,14,6,0,1]]}''')
IMPORTS.update({
 "native_disk_init_exec_joint_reserve_v1": ([6,7,7],1,14,1),
 "native_disk_init_exec_joint_abort_v1": ([6,7,7],1,14,2),
 "native_disk_init_exec_joint_bind_v1": ([1,1,6,7],1,14,1)})
JOINING_ORDINARY_IMPORTS = frozenset((
 "native_disk_init_usercopy_plan","native_vfs_path_stat_root",PREPARE_PROVIDER,
 "native_disk_init_exec_joint_reserve_v1","native_disk_init_exec_joint_abort_v1",
 "native_disk_init_exec_joint_bind_v1"))

# New joint inputs are fixed independently; no earlier numeric bound is imported.
READER_PINS.update({
  "src/disk_init_exec_joint_frames_v1.hepta": [
    65227,
    "eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5"
  ],
  "tools/author_disk_init_exec_joint_frames_v1.py": [
    11854,
    "7885aaeecdf5f9337062568cfe76dafb876b38d29e18731938f6434d1f5d6a58"
  ],
  "compatibility/disk-init-exec-joint-frames-v1-abi.json": [
    10002,
    "fbb9c1a8cbc569c661c7e4eab17519d499b23871ba4d0354ae9f5fee587abb7b"
  ],
  "src/disk_init_exec_joint_bind_v1.hepta": [
    64132,
    "0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f"
  ],
  "tools/author_disk_init_exec_joint_bind_v1.py": [
    17493,
    "33674f722d2adbd25ccd2a407490d89d51b91f28945ec5633654f438c3381a48"
  ],
  "compatibility/disk-init-exec-joint-bind-v1-abi.json": [
    8757,
    "21a7f6517617592cdbf316769163b0af29878ed20f062774e1761764ee4b4955"
  ],
  "src/disk_init_exec_shadow_tables_v1.hepta": [
    18540,
    "42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f"
  ],
  "tools/author_disk_init_exec_shadow_tables_v1.py": [
    10310,
    "c95005c8fb33e2d0a6dd9007edb971e5727c444a11036bcc842a5a59e7057cb4"
  ],
  "compatibility/disk-init-exec-shadow-tables-v1-abi.json": [
    4571,
    "129cf9ff0e1482ac3611b49064fbf991901ef23e7577d01ad8b37733998372a2"
  ],
  "src/disk_init_exec_joint_path_reserve_v1.hepta": [
    68634,
    "17ac4ff12b5f777e99bebc96393ddd28e9e3c8ca7f8d399b7ad0985b6733315e"
  ],
  "tools/author_disk_init_exec_joint_path_reserve_v1.py": [
    26139,
    "5f3cef3334acf10c32207fec97af50b63a7e68b5aea4e29c8c41047a6aaf0d7f"
  ],
  "compatibility/disk-init-exec-joint-path-reserve-v1-abi.json": [
    13352,
    "a7f14fcd73f31f3525588c09dc354e21c6d26b7af8cc225164e570f0573d21c0"
  ]
})
READER_PINS["tools/build_disk_init_exec_path_reserve_static_v1.py"] = (29417,"2c2d4d15a62799925d82ad0c3ba4cda7a3e5d590fad66a2ea820aac1748e8209")
SOURCE_PINS.update({
 "caller":"17ac4ff12b5f777e99bebc96393ddd28e9e3c8ca7f8d399b7ad0985b6733315e",
 "frame_owner":"eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5",
 "frame_bind":"0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f",
 "shadow_tables":"42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f"})
NEW_OBJECT_PINS.update({
 "caller":"9ab7fcfde30b86644779a9ef4871c55a34abd2db52e673e9256032012b75202f",
 "frame_owner":"3631fbf4eeeeee8e82977a9f5f5293aa55c9c36cfa7941b82435fee47839623b",
 "frame_bind":"8374ee6145ee842619082484bfabc20b7ad004e1b1ecf18f37e10209a3c375be",
 "shadow_tables":"df296ec874a121120fbc5bc3942d4b3899b5bbcc408f61101663ba449a1f34a3"})
EXTRA_RECORDS["frame_bind"].append(["native_disk_init_exec_shadow_tables_v1",1,[1,6,7],1,14,5,1,1])
EXTRA_RECORDS["shadow_tables"] = [["native_disk_init_exec_shadow_tables_v1",2,[1,6,7],1,14,5,0,1]]

# Admission and both ordinary read-only gates are independently fixed inputs.
READER_PINS.update(json.loads(r'''{"src/disk_init_exec_joint_live_context_v1.hepta":[15383,"ad93914245121df68d2846adb1c70eb520a5706d8b8014ba898ed40302571aa3"],"tools/author_disk_init_exec_joint_live_context_v1.py":[7084,"dc3bace8af1108e66a82687829a69ebbe911fa211732ff0b7a37837b0118afb3"],"compatibility/disk-init-exec-joint-live-context-v1-abi.json":[7164,"2ee999141b3e783faf4b296a9de832d8e9bd98eb7c6c5d0ff0445888fcfe0fb8"],"src/disk_init_exec_joint_bound_context_v1.hepta":[66878,"a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f"],"tools/author_disk_init_exec_joint_bound_context_v1.py":[10133,"7317c92e4e9e3159fc6303287800b8755c6c04a8980a5cf85a7e1d4abd44fda1"],"compatibility/disk-init-exec-joint-bound-context-v1-abi.json":[4556,"0987e7d803482090a577062f56bd16d415df1923d34020ac4c892a7f8f9bf768"],"src/disk_init_exec_live_context_v1.hepta":[15313,"a2813a1dec9dc2f52b0cc5382f12866d35d5b3efb8738e09f29374891c36112e"],"compatibility/disk-init-exec-live-context-v1-abi.json":[3923,"40b2ab19ad5349bac6376b314c00cec0cb4d2e91ce69860b8ef84fffdcd66721"],"tools/author_disk_init_exec_bound_context_v1.py":[11790,"026147cfd07cc2004dd8e89b30eb5bd16e1deb9b4308451acc64878c3524eb92"],"src/disk_init_exec_joint_path_admit_v1.hepta":[69895,"2d05d7785ddc9bca67b85cb18aacd2c8425191e7a801d8341430d248c650ef7f"],"tools/author_disk_init_exec_joint_path_admit_v1.py":[11985,"8e859d391b2172b5acc471994ff505930e5cf894fdb05509a564a1ddd000c3a1"],"compatibility/disk-init-exec-joint-path-admit-v1-abi.json":[7010,"f0f5acdbe8c5cf08acbb76295f387e889456015664a2e8b737f352cc8d0b3560"],"tools/build_disk_init_exec_joint_path_reserve_static_v1.py":[36377,"6a7f2c3a9531f04e03bd337294df918a167017672813c919e5d0a1937d3d319e"]}'''))
SOURCE_PINS.update({
 "caller":"2d05d7785ddc9bca67b85cb18aacd2c8425191e7a801d8341430d248c650ef7f",
 "bound_context":"a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f",
 "live_context":"ad93914245121df68d2846adb1c70eb520a5706d8b8014ba898ed40302571aa3"})
NEW_OBJECT_PINS.update({
 "caller":"a176a37b830c1d79092612d3c8b35aa1b4fc3616a101581ffea501e0cba4e3c0",
 "bound_context":"60b7658f9e34330c3cdf20003ff82d77246ccbce87a2a980bda3b927a0a98372",
 "live_context":"991020884dac8f68581002ee35e5b726bf0b3c9cd98839b73f92e27b72f1ee23"})
BOUND_EXPORT = "native_disk_init_exec_joint_bound_context_v1"
LIVE_EXPORT = "native_disk_init_exec_joint_live_context_v1"
EXTRA_RECORDS["bound_context"] = [
 [BOUND_EXPORT,2,[1,6,6],1,10,5,0,1],
 [LIVE_EXPORT,1,[1,6,6],1,10,5,1,1]]
EXTRA_RECORDS["live_context"] = [[LIVE_EXPORT,2,[1,6,6],1,10,5,0,1]]
IMPORTS[BOUND_EXPORT] = ([1,6,6],1,10,1)
JOINING_ORDINARY_IMPORTS = JOINING_ORDINARY_IMPORTS | {BOUND_EXPORT}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path)
    require(path == path.resolve(strict=True) and stat.S_ISREG(path.lstat().st_mode),
            "Canonical regular file required: " + str(path))
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                mode=stat.S_IMODE(path.stat().st_mode))


def checked(path, pin):
    before = identity(path)
    require((before["bytes"],before["sha256"]) == tuple(pin), "Pinned file differs: " + str(path))
    raw = Path(path).read_bytes()
    require(identity(path) == before, "File changed while reading")
    return raw,before


def checked_builder(path):
    """Admit only a complete, independently reviewed twenty-four-object builder."""
    before = identity(path)
    pin = (before["bytes"],before["sha256"])
    require(pin in BUILDER_PINS,"Unreviewed complete static builder identity")
    raw,after = checked(path,pin)
    require(after==before,"Reviewed builder changed while reading")
    return raw,after


def json_bytes(value):
    return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()


def relative(value):
    p = PurePosixPath(value)
    require(isinstance(value,str) and value and str(p)==value and not p.is_absolute()
            and not any(x in (".","..") for x in p.parts), "Noncanonical member path")
    return Path(*p.parts)


def inventory(root):
    receipt = identity(root/"report.json")
    raw = (root/"report.json").read_bytes()
    require(identity(root/"report.json")==receipt,"Original report changed while reading")
    original = json.loads(raw)
    require(original["schema"]=="heptakernel.disk-init-exec-joint-path-admit-static-link.v1" and
            original["status"]=="STATIC_LINKED", "Original static build required")
    require(original["source_inputs"] and original["artifacts"] and
            original["complete_source_readback"] is True and original["complete_native_text_and_metadata_bound"] is True,
            "Complete original inventory and binding required")
    old = Path(original["output"])
    require(old.is_absolute(), "Original output must be absolute")
    observed = {}
    for name,row in original["artifacts"].items():
        p = relative(name)
        require(Path(row["path"])==old/p, "Artifact is outside original root")
        _,observed[name] = checked(root/p,(row["bytes"],row["sha256"]))
    found = set()
    for p in root.rglob("*"):
        require(not p.is_symlink(), "Evidence symlink refused")
        if p.is_file():
            found.add(str(p.relative_to(root)))
        else:
            require(p.is_dir(), "Evidence special file refused")
    require(found==set(observed)|{"report.json"}, "Extra or missing evidence files")
    for name,row in original["source_inputs"].items():
        relative(name)
        seen = observed["inputs/"+name]
        require((seen["bytes"],seen["sha256"])==(row["bytes"],row["sha256"]),
                "Frozen source input differs")
    require(set(original["objects"])==set(ORDER) and original["compiler_invocations"]==
            original["compiler_launch_requests"]==48 and not original["blocked_operations"] and
            original["graph"]["object_order"]==list(ORDER),"Original twenty-four-object compilation differs")
    require(original["runtime_qualified"] is False and original["default_runtime_adopted"] is False,
            "Unexpected runtime qualification claim")
    require(original["disabled_foreign_transports"] == ["ctypes", "mmap"] and
            original["inert_legacy_default_tokens"] == ["ctypes.c_uint64"] and
            not original["blocked_foreign_transport_access"], "Original foreign transport isolation differs")
    for profile,digest in COMPILERS.items():
        require(original["toolchain_qualification"]["compilers"][profile]["sha256"]==digest,
                "Selected compiler identity differs")
    for key in ("subject_calls","generated_library_loads","guest_executions",
                "physical_copy_executions","native_admission_gate_executions"):
        require(type(original[key]) is int and original[key]==0,"Original scope differs: "+key)
    return original,receipt,observed


def nodes(path,names,globals_,transcript):
    """Use exact original definitions; never import mixed native transports."""
    raw = Path(path).read_bytes()
    selected,details,wanted = [],[],set(names)
    for node in ast.parse(raw,filename=str(path)).body:
        labels = ([node.name] if isinstance(node,(ast.FunctionDef,ast.ClassDef)) else
                  [x.id for t in node.targets for x in ast.walk(t) if isinstance(x,ast.Name)]
                  if isinstance(node,ast.Assign) else [])
        if wanted.intersection(labels):
            require(set(labels)<=wanted and not any(isinstance(x,(ast.Import,ast.ImportFrom))
                    for x in ast.walk(node)), "Unadmitted selected definition")
            selected.append(node)
            start = min([node.lineno]+[d.lineno for d in getattr(node,"decorator_list",[])])
            segment = b"".join(raw.splitlines(keepends=True)[start-1:node.end_lineno])
            details.append(dict(names=labels,first_line=start,last_line=node.end_lineno,
                                bytes=len(segment),sha256=sha(segment),
                                ast_sha256=sha(ast.dump(node,include_attributes=False).encode())))
    require({x for row in details for x in row["names"]}==wanted,"Incomplete original closure")
    namespace = dict(globals_,__name__=__name__)
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(path),"exec"),namespace)
    transcript.append(dict(source=identity(path),original_definitions=details,
                           complete_module_imported=False))
    return SimpleNamespace(**{name:namespace[name] for name in names})


def decoder_guard(decoder,scratch):
    calls,blocked = [],[]
    pinned = identity(decoder)
    prefix = [str(decoder),"-D","-z","-w","-b","binary","-m","i386:x86-64",
              "-M","intel","--insn-width=16"]
    env_hash = lambda env: sha(json_bytes(sorted(dict(os.environ if env is None else env).items())))
    def observe(event,args):
        if event in ("ctypes.dlopen","ctypes.dlsym","mmap.__new__","os.system","os.exec",
                     "os.posix_spawnp") or event.startswith("socket."):
            blocked.append(dict(event=event))
            raise RuntimeError("Operation outside read-only stack scope: "+event)
        if event=="os.posix_spawn":
            executable,argv,environment = args
            try:
                require(len(calls)==1 and "posix_spawn_event" not in calls[0] and
                        str(executable)==str(decoder) and list(map(str,argv))==calls[0]["argv"] and
                        env_hash(environment)==calls[0]["environment_sha256"] and
                        identity(decoder)==pinned, "Spawn differs from preceding decoder request")
                calls[0]["posix_spawn_event"] = event
            except BaseException:
                blocked.append(dict(event=event,executable=str(executable)))
                raise
            return
        if event!="subprocess.Popen":
            return
        executable,argv,cwd,env = args
        argv = list(map(str,argv))
        try:
            require(str(executable)==str(decoder) and identity(decoder)==pinned,
                    "Unadmitted executable")
            require(len(argv)==13 and argv[:11]==prefix and
                    re.fullmatch(r"--adjust-vma=[0-9]+",argv[11]), "Decoder command differs")
            p = Path(argv[12])
            require(p.resolve().is_relative_to(scratch) and p.name=="text.bin" and
                    cwd is None and env is None and not calls, "Decoder scope differs")
            calls.append(dict(argv=argv,decoder=pinned,input=identity(p),cwd=cwd,
                              environment_sha256=env_hash(env)))
        except BaseException:
            blocked.append(dict(event=event,executable=str(executable)))
            raise
    sys.addaudithook(observe)
    return calls,blocked


def profile_for(role):
    if role == "caller":
        return "user-views"
    if role == "transfer":
        return "kernel"
    return "views" if role in ("ownership", "root_stat", "metadata", "layout", "fill", "pmm_pages") else "disjoint"


def compile_inputs(root, original, objects, scalar):
    """Bind every whole stdin, paired output, object, and selected compiler."""
    old = Path(original["output"])
    require(original["graph"]["object_paths"] == [original["objects"][role]["path"] for role in ORDER] and
            original["graph"]["object_sha256"] == [original["objects"][role]["object_sha256"] for role in ORDER],
            "Graph object/digest vector differs")
    original_pmm = (root / "inputs/src/pmm_multi_arena.hepta").read_bytes()
    header, body = original_pmm.split(b"\n", 1)
    require(header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf" and
            body.count(b"fn pmm_multi_arena(") == 1, "Original PMM definition differs")
    adapted = (b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
               b"exports(native_disk_init_pmm_pages)\n" +
               body.replace(b"fn pmm_multi_arena(", b"fn native_disk_init_pmm_pages(", 1))
    complete_sources = {
        "caller": (root / "inputs/src/disk_init_exec_joint_path_admit_v1.hepta").read_bytes(),
        "frame_owner": (root / "inputs/src/disk_init_exec_joint_frames_v1.hepta").read_bytes(),
        "pmm_pages": adapted,
        "frame_bind": (root / "inputs/src/disk_init_exec_joint_bind_v1.hepta").read_bytes(),
        "shadow_tables": (root / "inputs/src/disk_init_exec_shadow_tables_v1.hepta").read_bytes(),
        "bound_context": (root / "inputs/src/disk_init_exec_joint_bound_context_v1.hepta").read_bytes(),
        "live_context": (root / "inputs/src/disk_init_exec_joint_live_context_v1.hepta").read_bytes()}
    result = {}
    for role, path in objects.items():
        row, raw = original["objects"][role], path.read_bytes()
        require(sha(raw) == row["object_sha256"], "Object differs: " + role)
        if role in CAPTURE_ROLES:
            require(sha(raw) == CAPTURE_OBJECT_PINS[role], "Released capture provider differs")
        if role in PROVIDER_PINS:
            require(sha(raw) == PROVIDER_PINS[role]["object_sha256"], "Original prepare provider differs")
        if role in NEW_OBJECT_PINS:
            require(sha(raw) == NEW_OBJECT_PINS[role], "Independently compiled new object differs: " + role)
        source = root / Path(row["source"]["path"]).relative_to(old) if "source" in row else path.with_suffix(".hepta")
        stdin = source.read_bytes()
        require(sha(stdin) == SOURCE_PINS[role], "Compile stdin differs: " + role)
        if role in complete_sources:
            require(stdin == complete_sources[role], "Complete new compile source differs: " + role)
        if "source_sha256" in row:
            require(row["source_sha256"] == sha(stdin), "Declared compiler stdin differs")
        profile = profile_for(role)
        digest = row["compiler"]["sha256"] if "compiler" in row else row["compiler_sha256"]
        require(digest == COMPILERS[profile], "Compiler profile differs: " + role)
        if "text_bytes" in row:
            text = scalar.elf(raw)["sections"][".text"]["data"]
            require((len(text), sha(text)) == (row["text_bytes"], row["text_sha256"]),
                    "Original whole object text differs: " + role)
        prefix = "" if role in ("caller", "transfer") else path.stem + "."
        expected = (path.parent / "native.o").read_bytes() if role == "transfer" else raw
        require(role != "transfer" or sha(expected) ==
                "a6cc3e6325c344be060fcc5b2c738a0b466c6d93b69feb77c5be38b9f62cf3d7",
                "Original pre-rename terminal differs")
        streams = []
        for index in range(2):
            out = path.parent / (prefix + "compile-" + str(index) + ".stdout")
            err = path.parent / (prefix + "compile-" + str(index) + ".stderr")
            require(out.read_bytes() == expected and err.read_bytes() == b"", "Compiler streams differ: " + role)
            streams.append(dict(stdout=identity(out), stderr=identity(err)))
        result[role] = dict(object=identity(path), source=identity(source), profile=profile,
                            compiler_sha256=digest, paired_original_streams=streams)
    launches = [row for row in original["build_tool_invocations"] if row["compiler"]]
    compile_order = ("caller", "ownership", "plan", "root_stat", "transfer", *PREPARE_ROLES, *EXTRA_ROLES)
    require(len(launches) == 48, "Exactly forty-eight compiler launches required")
    for launch, role in zip(launches, [role for role in compile_order for _ in range(2)], strict=True):
        selected = original["toolchain_qualification"]["compilers"][profile_for(role)]
        require(launch["argv"] == [selected["path"]] and launch["environment"] == {"PATH": ""} and
                launch["cwd"] is None and all(launch["executable"][key] == selected[key]
                for key in ("path", "bytes", "sha256")), "Recorded compiler invocation differs: " + role)
    return result


def bind_process_results(root, original, compiles):
    """Bind every real exit and retained byte stream to its observed launch."""
    old = Path(original["output"])
    launches, results = original["build_tool_invocations"], original["process_results"]
    require(len(launches) == len(results) == 51, "Exactly fifty-one original process results required")
    compile_order = ("caller", "ownership", "plan", "root_stat", "transfer", *PREPARE_ROLES, *EXTRA_ROLES)
    expected_compiles = [(role, index) for role in compile_order for index in range(2)]
    completed_compiles, rebound = 0, []
    for index, (launch, row) in enumerate(zip(launches, results, strict=True), 1):
        require(type(row["index"]) is int and row["index"] == index and
                row["status"] == "COMPLETED" and row["command_completed"] is True and
                type(row["returncode"]) is int and row["returncode"] == 0,
                "Original process did not complete with exit zero")
        require(all(row[key] == launch[key] for key in ("argv", "cwd", "environment")),
                "Original process launch/result differs")
        relative_record = Path("processes") / ("command-" + str(index).zfill(4) + ".json")
        require(json.loads((root / relative_record).read_bytes()) == row,
                "Original per-process JSON differs from complete report")
        streams = {}
        for name in ("stdin", "stdout", "stderr"):
            stream = row[name]
            require(type(stream.get("captured")) is bool, "Missing original stream capture state")
            if not stream["captured"]:
                require(stream == {"captured": False}, "Uncaptured original stream has extra fields")
                streams[name] = None
                continue
            expected = relative_record.with_suffix("." + name)
            require(Path(stream["path"]) == old / expected, "Original stream path differs")
            raw, observed = checked(root / expected, (stream["bytes"], stream["sha256"]))
            streams[name] = raw
        require(streams["stdout"] is not None and streams["stderr"] is not None,
                "Original static command output streams are missing")
        require(type(launch["compiler"]) is bool, "Original compiler marker must be boolean")
        item = dict(index=index, returncode=0, command_completed=True,
                    command=identity(root / relative_record),
                    streams={name: None if raw is None else dict(bytes=len(raw), sha256=sha(raw))
                             for name, raw in streams.items()})
        if launch["compiler"]:
            role, occurrence = expected_compiles[completed_compiles]
            selected = compiles[role]
            require(streams["stdin"] == Path(selected["source"]["path"]).read_bytes() and
                    streams["stdout"] == Path(selected["paired_original_streams"][occurrence]["stdout"]["path"]).read_bytes() and
                    streams["stderr"] == Path(selected["paired_original_streams"][occurrence]["stderr"]["path"]).read_bytes(),
                    "Recorded compiler process streams differ from complete object compile: " + role)
            require(row["timeout_seconds"] == (120 if role in ("caller", "transfer") else 60),
                    "Original compiler timeout differs: " + role)
            item.update(compiler=True, object_role=role, compile_index=occurrence)
            completed_compiles += 1
        else:
            require(streams["stdin"] is None, "Non-compiler static command unexpectedly has stdin")
            executable = launch["executable"]
            matches = [name for name, tool in original["tools"].items() if tool == executable]
            require(len(matches) == 1 and matches[0] in ("ld", "nm", "objcopy"),
                    "Original non-compiler executable differs")
            tool = matches[0]
            transfer = Path(original["objects"]["transfer"]["path"])
            if tool == "nm":
                expected = [executable["path"], "-u", str(transfer.parent / "native.o")]
            elif tool == "objcopy":
                expected = [executable["path"], "--redefine-sym", "f0=native_disk_init_usercopy",
                            str(transfer.parent / "native.o"), str(transfer)]
            else:
                expected = original["graph"]["argv"]
                require(len(expected) == 32 and
                        expected[1:7] == ["-shared", "-Bsymbolic", "--no-undefined", "-z", "noexecstack", "-o"] and
                        expected[7] == original["graph"]["shared_library"]["path"] and
                        all(re.fullmatch(r"/proc/self/fd/[0-9]+", value) for value in expected[8:]),
                        "Complete original sealed linker arguments differ")
            require(row["argv"] == expected and row["cwd"] is None and row["environment"] is None and
                    row["timeout_seconds"] == 120 and streams["stdout"] == streams["stderr"] == b"",
                    "Complete original static tool result differs: " + tool)
            item.update(compiler=False, static_tool=tool)
        rebound.append(item)
    require(completed_compiles == 48, "Every compiler process result must be bound")
    require([row["static_tool"] for row in rebound if not row["compiler"]] == ["nm", "objcopy", "ld"],
            "Complete original static command sequence differs")
    return dict(completed_processes=len(rebound), completed_compilers=completed_compiles,
                every_original_exit_zero=True, every_original_stream_bound=True, commands=rebound)


def bind_ordinary_abi(objects, abi_reader, user_contract, caller):
    """Independently reconstruct all ordinary signatures and graph edges."""
    roles = ("ownership", "plan", "root_stat", *PREPARE_ROLES, *EXTRA_ROLES)
    records = {role: abi_reader.abi_records(objects[role]) for role in roles}
    fields = ("name", "kind", "parameters", "result", "effects", "register_words", "calls", "contract")
    for role in EXTRA_ROLES:
        observed = [[row[field] for field in fields] for row in records[role]]
        require(observed == EXTRA_RECORDS[role], "Complete new ordinary ABI differs: " + role)
    exports = {}
    for role, rows in records.items():
        for row in rows:
            require(row["kind"] in (1, 2) and row["contract"] == 1 and not row["effects"] & 16,
                    "Only complete ordinary contract-one records")
            if row["kind"] == 2:
                require(row["name"] not in exports and row["calls"] == 0,
                        "Duplicate or invalid ordinary export")
                exports[row["name"]] = dict(role=role, record=row)
    connections = []
    for role, rows in records.items():
        for row in rows:
            if row["kind"] != 1:
                continue
            require(type(row["calls"]) is int and row["calls"] > 0 and row["name"] in exports,
                    "Unbound ordinary import")
            target = exports[row["name"]]
            for field in ("parameters", "result", "effects", "register_words"):
                require(row[field] == target["record"][field],
                        "Ordinary signature differs: " + role + " " + row["name"] + " " + field)
            connections.append(dict(caller=role, provider=target["role"], name=row["name"], calls=row["calls"]))
    joining = user_contract.bind_ordinary_providers(caller, [row for rows in records.values() for row in rows])
    require({row["name"] for row in joining} == JOINING_ORDINARY_IMPORTS,
            "Complete joining ordinary imports differ")
    return dict(original_provider_imports=connections, joining_owner_imports=joining,
                complete_ordinary_export_names=sorted(exports)), records


def bind_relocation_counts(binding, records, caller):
    """ABI call counts must equal the actual external relocation inventory."""
    for role, obj in zip(ORDER, binding["objects"], strict=True):
        actual = {}
        for relocation in obj["rel32"]:
            name = relocation["target"]
            actual[name] = actual.get(name, 0) + 1
        declared = ({row["name"]: row["calls"] for row in caller["records"] if row["kind"] == 1}
                    if role == "caller" else
                    {row["name"]: row["calls"] for row in records[role] if row["kind"] == 1}
                    if role in records else {})
        require(actual == declared, "ABI and actual external rel32 counts differ: " + role)


def longest_path(entry, analyzer, spans, names):
    result = []
    for index, address in enumerate(entry["chain"]):
        matches = [row for (start, mode), row in analyzer.functions.items() if start == address]
        require(len(matches) == 1, "Ambiguous longest-path function mode")
        row = matches[0]
        target = entry["chain"][index + 1] if index + 1 < len(entry["chain"]) else None
        edges = [edge for edge in row["calls"] if edge["target"] == target and edge["bound"] == row["bytes"]]
        require(target is None or edges, "Longest-path edge is not bound")
        role = next(role for role, (lo, hi) in zip(ORDER, spans) if lo <= address < hi)
        result.append(dict(address=address, name=names.get(address, "native@" + hex(address)),
            object_role=role, object_offset=address - spans[ORDER.index(role)][0],
            transitive_bytes=row["bytes"], matching_calls=edges,
            contribution_bytes=edges[0]["caller_debt"] + 8 if edges else row["bytes"],
            call_return_bytes=8 if edges else 0))
    require(sum(row["contribution_bytes"] for row in result) == entry["bytes"], "Longest-path sum differs")
    return result


def check_linker_padding(instruction,spans):
    """Admit exact NOP bytes only when no byte overlaps a native object."""
    require(all(instruction.following<=lo or instruction.address>=hi for lo,hi in spans),
            "Padding instruction crosses an object boundary")
    require(instruction.raw in LINKER_PADDING_BYTES,
            "Non-padding instruction outside objects at "+hex(instruction.address)+
            ": "+instruction.raw.hex()+" "+instruction.operation+" "+instruction.operands)
    return dict(address=instruction.address,bytes=len(instruction.raw),
                raw_hex=instruction.raw.hex(),operation=instruction.operation,
                operands=instruction.operands)


def prove(root,output,candidate):
    root,output = root.absolute(),output.absolute()
    require(root==root.resolve(strict=True) and root.is_dir(),"Canonical evidence root required")
    require(output==output.resolve() and not output.exists() and not output.is_relative_to(root)
            and not output.is_relative_to(ROOT),"Fresh output outside evidence and checkout required")
    require(type(candidate) is int and 16<=candidate<=2**30 and candidate%16==0,
            "Candidate must be a 16-byte multiple at most 1 GiB")
    output.mkdir(parents=True)
    report = dict(schema=SCHEMA,status="FAIL",scope="two private caller entries and all thirty-two exports in the actual twenty-four-object graph",
        candidate_only=True,candidate_bytes=candidate,compiler_invocations=0,
        generated_library_loads=0,subject_calls=0,physical_copy_executions=0,
        guest_executions=0,runtime_qualified=False,default_runtime_adopted=False,
        full_linux_acceptance="HOLD",previous_stack_result_imported=False,
        entry_bounds_summed=False, numerical_scope="maximum of independently analyzed public exports")
    calls,blocked = [],[]
    saved_temp = tempfile.tempdir
    try:
        original,receipt,observed = inventory(root)
        report["original_report"] = receipt
        report["input_readback"] = dict(source_count=len(original["source_inputs"]),artifact_count=len(observed),artifacts=observed)
        sources = {}
        for namespace,base,pins in (("",ROOT,CHECKER_PINS),("original/",root/"inputs",READER_PINS)):
            for name,pin in pins.items():
                if namespace=="original/" and name==BUILDER_PATH:
                    raw,row = checked_builder(base/name)
                    report["selected_builder_identity"] = row
                    report["reviewed_builder_identities"] = [dict(bytes=n,sha256=h) for n,h in BUILDER_PINS]
                else:
                    raw,row = checked(base/name,pin)
                sources[namespace+name] = row
                target = output/"inputs"/(namespace+name)
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(raw)
        own = Path(__file__).resolve()
        sources["tools/check_disk_init_exec_joint_path_admit_stack_v1.py"] = identity(own)
        (output/"inputs/tools/check_disk_init_exec_joint_path_admit_stack_v1.py").write_bytes(own.read_bytes())
        report["checker_sources"] = sources
        policy = json.loads((ROOT/"compatibility/disk-init-boot-stack-abi.json").read_bytes())
        require((policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096),
                "Existing margin arithmetic changed")
        report["margin_policy"] = dict(minimum_capacity_multiple=3,additional_reserve_bytes=4096,
            reference=sources["compatibility/disk-init-boot-stack-abi.json"],
            existing_syscall_and_irq_capacity_bytes=262144, existing_fault_capacity_bytes=16384,
            boot_entry_preconditions_not_inherited=True)
        decoder = Path(shutil.which("objdump") or "").resolve(strict=True)
        report["decoder"] = identity(decoder)
        report["interpreter"] = identity(Path(sys.executable).resolve(strict=True))
        scratch = output/"decode-scratch"
        scratch.mkdir()
        tempfile.tempdir = str(scratch)
        calls,blocked = decoder_guard(decoder,scratch)
        def retained_run(*args, **kwargs):
            try:
                completed = subprocess.run(*args, **kwargs)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                streams = {}
                for name, value in (("stdout", error.stdout), ("stderr", error.stderr)):
                    if value is None:
                        streams[name] = dict(captured=False)
                    else:
                        require(isinstance(value, (str, bytes)), "Unexpected decoder diagnostic type")
                        raw = value.encode("utf-8") if isinstance(value, str) else value
                        path = output / ("objdump." + name + ".txt")
                        path.write_bytes(raw)
                        streams[name] = dict(captured=True, **identity(path))
                report["failed_decoder_streams"] = streams
                report["decoder_exit_code"] = error.returncode if isinstance(error, subprocess.CalledProcessError) else None
                report["decoder_completed"] = not isinstance(error, subprocess.TimeoutExpired)
                if isinstance(error, subprocess.TimeoutExpired):
                    report["decoder_timeout_seconds"] = error.timeout
                raise
            for name in ("stdout","stderr"):
                value = getattr(completed, name)
                require(isinstance(value, str), "Original text-mode decoder required")
                (output / ("objdump." + name + ".txt")).write_bytes(value.encode("utf-8"))
            report["decoder_exit_code"], report["decoder_completed"] = completed.returncode, True
            return completed
        closure = []
        stack = nodes(ROOT/"tools/check_disk_init_boot_stack.py",STACK_NODES,
            dict(dataclass=dataclass,re=re,struct=struct,subprocess=SimpleNamespace(run=retained_run),
                 tempfile=tempfile,Path=Path),closure)
        scalar = nodes(root/"inputs/tests/hia_link_scalar_support.py",("elf",),dict(struct=struct),closure)
        linked_reader = nodes(root/"inputs/tests/disk_init_production_exec_capture_v1_build_support.py",
            ("linked_bindings",),dict(Path=Path,struct=struct,sha=sha,
                retained=SimpleNamespace(object_elf=scalar.elf)),closure)
        abi_reader = nodes(root/"inputs/tests/hia_link_views_support.py",("abi_records",),
            dict(Path=Path,struct=struct,elf=scalar.elf),closure)
        contract = nodes(root/"inputs/tools/userviews_contract.py",
            ("SECTION","MAGIC","CONTRACT","TERMINALS","inspect_object","bind_ordinary_providers"),
            dict(struct=struct,elf=scalar.elf,sha=sha),closure)
        report["original_function_closures"] = closure
        old = Path(original["output"])
        objects = {role:root/Path(original["objects"][role]["path"]).relative_to(old) for role in ORDER}
        report["complete_compile_inputs"] = compile_inputs(root,original,objects,scalar)
        report["complete_original_process_results"] = bind_process_results(root, original, report["complete_compile_inputs"])
        linked = root/Path(original["graph"]["shared_library"]["path"]).relative_to(old)
        image = original["graph"]["shared_library"]
        require((identity(linked)["bytes"],identity(linked)["sha256"])==(image["bytes"],image["sha256"]),
                "Complete linked image differs")
        binding = linked_reader.linked_bindings(list(objects.values()),linked)
        require(binding==original["graph"]["linked_text_and_metadata"] and
                len(binding["objects"])==24 and sum(len(r["rel32"]) for r in binding["objects"])==31,
                "Complete original twenty-four-object binding differs")
        caller = contract.inspect_object(objects["caller"].read_bytes(),imports=IMPORTS,exports=EXPORTS)
        require(caller==original["objects"]["caller"]["contract"] and
                len(caller["records"])==10 and len(caller["relocations"])==9, "Complete caller ABI differs")
        ordinary = nodes(root/"inputs/tests/disk_init_exec_capture_prepare_v1_build_support.py",
            ("inspect_object",),dict(ROLES=("caller",*PREPARE_ROLES[1:]),RECORDS=PREPARE_RECORDS,
                Path=Path,sha=sha,struct=struct,elf=scalar.elf,abi_records=abi_reader.abi_records),closure)
        for role in PREPARE_ROLES:
            ordinary.inspect_object(dict(original["objects"][role],path=str(objects[role])),
                                    "caller"if role=="capture_adapter"else role)
        for role in EXTRA_ROLES:
            native = scalar.elf(objects[role].read_bytes())
            require({name for name in native["sections"] if name.startswith(".hia.")} == {".hia.abi"},
                    "Exact ordinary-only metadata required for joint provider: " + role)
        ordinary_binding, ordinary_records = bind_ordinary_abi(objects, abi_reader, contract, caller)
        require(ordinary_binding == original["graph"]["ordinary_import_binding"], "Ordinary ABI links differ")
        frame_reader = nodes(root / "inputs/tools/build_disk_init_exec_frame_reserve_static_v1.py",
            ("bind_abi",), dict(Path=Path, ORDER=("owner","pages"), require=require,
                EXPORTS=("native_disk_init_exec_joint_reserve_v1","native_disk_init_exec_joint_abort_v1",
                         "native_disk_init_exec_joint_handoff_v1"), PROVIDER="native_disk_init_pmm_pages",
                original=SimpleNamespace(production=SimpleNamespace(abi_records=abi_reader.abi_records))), closure)
        mapped = {key: dict(original["objects"][role], path=str(objects[role]))
                  for key, role in (("owner","frame_owner"), ("pages","pmm_pages"))}
        frame_binding = dict(frame_owner=frame_reader.bind_abi(mapped),
                             frame_bind=ordinary_records["frame_bind"],
                             shadow_tables=ordinary_records["shadow_tables"])
        require(frame_binding == original["graph"]["frame_abi_binding"], "Complete frame ABI differs")
        context_binding = dict(
            records={role: ordinary_records[role] for role in ("bound_context", "live_context")},
            abi_records=3, external_rel32_calls=1,
            ordinary_imports=[dict(caller="bound_context", provider="live_context", name=LIVE_EXPORT, calls=1)],
            closed_exports=sorted((BOUND_EXPORT, LIVE_EXPORT)),
            read_only_effects=10, ordinary_native_admission_pass_claimed=False)
        require(context_binding == original["graph"]["context_abi_binding"],
                "Complete ordinary context ABI differs")
        bind_relocation_counts(binding, ordinary_records, caller)
        expected_exports = set(ordinary_binding["complete_ordinary_export_names"]) | set(ENTRIES) | {"native_disk_init_usercopy"}
        require(set(binding["closed_exports"]) == expected_exports and len(expected_exports) == 32,
                "Complete public export inventory differs")
        report.update(complete_linked_binding=binding, caller_abi=caller,
            ordinary_import_binding=ordinary_binding, ordinary_abi_records=ordinary_records,
            frame_abi_binding=frame_binding, context_abi_binding=context_binding,
            complete_native_text_binding=True,
            complete_ordinary_abi_bound=True, abi_and_external_relocation_counts_equal=True)
        parsed = scalar.elf(linked.read_bytes())
        text = parsed["sections"][".text"]
        (output/"linked-text.bin").write_bytes(text["data"])
        spans = [(r["base"],r["base"]+r["bytes"]) for r in binding["objects"]]
        require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"Object spans overlap")
        symbols = {n:r["value"] for n,r in parsed["symbols"].items()}
        names = {symbols[n]:n for n in binding["closed_exports"]}
        instructions = stack.decode(text["data"],text["address"],decoder)
        inside = {address for address in instructions if any(lo <= address < hi for lo, hi in spans)}
        padding = []
        for address, instruction in instructions.items():
            if address in inside:
                require(any(lo <= address and instruction.following <= hi for lo, hi in spans),
                        "Instruction crosses an object boundary")
            else:
                padding.append(check_linker_padding(instruction, spans))
        public, all_functions, union, traps = {}, {}, set(), set()
        # Use a new Analyzer for each export; capacities do not limit the proof.
        for name in (*ENTRIES, *sorted(expected_exports - set(ENTRIES))):
            analyzer = stack.Analyzer(instructions, spans, symbols, None, 2**30)
            entry = analyzer.function(symbols[name])
            require(entry["return_sites"] > 0 and not analyzer.handoff_sites, "Ordinary export return differs: " + name)
            require(analyzer.decoded_reachable <= inside, "Reachable instruction outside native text")
            maximum = entry["bytes"] + 8
            required = maximum * 3 + 4096
            public[name] = dict(entry_address=symbols[name], entry_bound_bytes=entry["bytes"],
                external_entry_return_bytes=8, maximum_invocation_bytes=maximum,
                required_stack_bytes=required, candidate_fits_raw_bound=maximum <= candidate,
                candidate_meets_margin=required <= candidate,
                candidate_margin_deficit_bytes=max(0, required-candidate),
                longest_path=longest_path(entry, analyzer, spans, names),
                reachable_functions=len(analyzer.functions), reachable_instructions=len(analyzer.decoded_reachable),
                direct_call_sites=sum(len(row["calls"]) for row in analyzer.functions.values()),
                synchronous_trap_sites=sorted(analyzer.trap_sites),
                complete_entry_reachable_instruction_coverage=True)
            union.update(analyzer.decoded_reachable)
            traps.update(analyzer.trap_sites)
            for key, row in analyzer.functions.items():
                if key in all_functions:
                    require(all_functions[key]["analysis"] == row, "Function bound differs between independent entries")
                    all_functions[key]["entry_names"].append(name)
                else:
                    all_functions[key] = dict(analysis=row, entry_names=[name])
        functions = []
        for (address, mode), item in sorted(all_functions.items()):
            role = next(role for role, (lo, hi) in zip(ORDER, spans) if lo <= address < hi)
            functions.append(dict(item["analysis"], name=names.get(address, "native@" + hex(address)),
                object_role=role, object_offset=address-spans[ORDER.index(role)][0],
                reachable_from_exports=item["entry_names"]))
        maximum_export = max(public, key=lambda name: public[name]["maximum_invocation_bytes"])
        primary_maximum = max(ENTRIES, key=lambda name: public[name]["maximum_invocation_bytes"])
        maximum, required = public[maximum_export]["maximum_invocation_bytes"], public[maximum_export]["required_stack_bytes"]
        report.update(entry_bounds={name: public[name] for name in ENTRIES},
            public_export_bounds=public, public_exports=sorted(expected_exports),
            maximum_public_export=maximum_export, maximum_primary_entry=primary_maximum,
            primary_maximum_invocation_bytes=public[primary_maximum]["maximum_invocation_bytes"],
            primary_required_stack_bytes=public[primary_maximum]["required_stack_bytes"],
            maximum_invocation_bytes=maximum, required_stack_bytes=required,
            candidate_fits_raw_bound=maximum <= candidate, candidate_meets_margin=required <= candidate,
            candidate_margin_deficit_bytes=max(0, required-candidate),
            all_internal_return_addresses_included=True, longest_path=public[maximum_export]["longest_path"],
            functions=functions, decoded_instructions=len(instructions),
            complete_entry_reachable_instruction_coverage=True,
            complete_native_instruction_coverage=union == inside,
            all_public_exports_analyzed=True, independent_export_analyses=len(public),
            all_export_reachable_functions=len(functions), all_export_reachable_instructions=len(union),
            all_export_direct_call_sites=sum(len(row["calls"]) for row in functions),
            unreachable_native_instructions=sorted(inside-union),
            linked_text_bytes=len(text["data"]), linked_text_sha256=sha(text["data"]),
            linker_padding=padding, linker_padding_instructions=len(padding), linker_padding_is_byte_bound=True,
            synchronous_trap_sites=sorted(traps), indirect_calls=0, recursive_calls=0,
            unknown_reachable_instructions=0, unknown_stack_mutations=0, inconsistent_stack_merges=0,
            analysis_ceiling_bytes=2**30, function_boundaries_inferred_from_prologues=False,
            bound_includes_workspace_bytes=False, other_export_bounds_added_to_entry=False,
            maximum_is_across_independent_exports=True,
            preconditions=[
              "One selected public entry executes synchronously with intact code and exclusive stack ownership.",
              "The external caller aligns RSP to 16 bytes before CALL; its return address costs 8 bytes.",
              "The admitted HIA source, ABI, root extents, resident pointers and disjoint ownership contracts hold.",
              "The pool and actual official PMM metadata have the authenticated current-context provenance.",
              "The workspace prefix is one authoritative linear lease; byte copies and reports are not more owners.",
              "One exclusive nonreentrant BSP interval extends through reserve, abort or future terminal settlement.",
              "No exception, IRQ, NMI, concurrent/DMA mutation or asynchronous consumer uses this stack."],
            limitations=[
              "The two caller bounds and all thirty-two public-export bounds are separately calculated.",
              "The aggregate budget uses the largest public-export bound; no separate invocation bounds are summed.",
              "This proves stack depth and local stack references, not arbitrary memory safety or compiler correctness.",
              "UD2 ends a synchronous modeled path; fault-handler stack consumption remains unqualified.",
              "The 160-byte raw, 122880-byte context and 522800-byte workspace roots are external storage.",
              "Phase-2 owner abort is forbidden; a copied old phase-1 receipt has no independent authority.",
              "The single joint lease and private shadow bytes are included; physical materialization, live publication and the complete terminal remain unqualified.",
              "The private prepare/reserve/bind/admit path and both ordinary context gates are included.",
              "Their static stack bounds do not establish a live syscall59 or image publication result.",
              "Unreachable native instructions are explicitly reported; all object bytes are bound and decoded.",
              "The 65536-byte diagnostic is not the configured syscall/IRQ stack capacity.",
              "Candidate arithmetic changes no kernel stack budget or default runtime."])
        before = dict(observed,**{"report.json":receipt})
        require(all(identity(root/name)==row for name,row in before.items()),"Original evidence changed")
        require(all(identity(row["path"])==row for row in sources.values()),"Checker source changed")
        require(identity(decoder)==report["decoder"] and identity(report["interpreter"]["path"])==
                report["interpreter"],"Analysis tool changed")
        require(len(calls)==1 and not blocked,"Unexpected execution request")
        report.update(status="STATIC_STACK_PASS" if required<=candidate else "MARGIN_INSUFFICIENT",
            complete_input_readback=True,original_static_build_unmodified=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        tempfile.tempdir = saved_temp
        report["decoder_invocations"],report["blocked_operations"] = calls,blocked
        report["artifacts"] = {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*")) if p.is_file()}
        (output/"report.json").write_bytes(json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--candidate-bytes", type=int, required=True)
    args = parser.parse_args()
    report = prove(args.evidence_root, args.output, args.candidate_bytes)
    print(json.dumps({key: report[key] for key in
        ("schema", "status", "candidate_bytes", "maximum_invocation_bytes", "required_stack_bytes",
         "primary_maximum_invocation_bytes", "primary_required_stack_bytes", "maximum_public_export",
         "maximum_primary_entry", "independent_export_analyses", "complete_input_readback",
         "runtime_qualified", "default_runtime_adopted")}, sort_keys=True))
    return 0 if report["status"] == "STATIC_STACK_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
