#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Readonly exact-source checks for supplied-value times100 projection.

No candidate AST, model, HIA interpreter, compiler, native target or guest is run.
The generate() API returns text; this tool never writes a source file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.task-times-values-v1.source-check.v1"
SOURCE_PATH = "src/task_times_values_v1.hepta"
ABI_PATH = "compatibility/native-task-times-values-v1-abi.json"
AUTHOR_PATH = "tools/author_task_times_values_v1.py"
ACCOUNTING_PATH = "src/task_accounting_owner.hepta"
CLOCK_PATH = "src/linux_jiffies_clock_hz_v1.hepta"
CLOCK_EXPORT = "native_linux_jiffies_64_to_clock_t_hz_v1"
EXPECTED_SOURCE = {
    "bytes": 17974,
    "sha256": "99b5973bc1c28fdba5d92db051eec34870d63b5b3eb25c96d6395b06d369d1a9",
    "git_blob": "e74670af1fd8fb9848060e380ed2aa15657cfe5f"
}
EXPECTED_ABI = {
    "bytes": 9009,
    "sha256": "69dbd0da85d3d5fe25314ba6067e856b594a039d3a550c36632bae9bc2fd5942",
    "git_blob": "5a4a660db14bf598e2dd3ee703354739ba36d504"
}
PINNED_INPUTS = {
    "compatibility/hia-link-disjoint-toolchain-lock.json": {
        "bytes": 4436,
        "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
        "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
    },
    "compatibility/native-linux-jiffies-clock-hz-v1-abi.json": {
        "bytes": 4947,
        "sha256": "9dabf6fe6d267b00e37c3c2fe353ed7dc309726aefc681a3ca8bf54e9301d678",
        "git_blob": "c23576186d244f0e086aa3dcc79b30740203277c"
    },
    "compatibility/native-linux-jiffies-clock-hz-v1-linux-source-lock.json": {
        "bytes": 18958,
        "sha256": "3b1f1e17ac4c71638e51a7caf037481d9ac4a7c349167a54c679a2f50fe38110",
        "git_blob": "58e1e717301cf3fefc0771e589f6a103ff9c7bc9"
    },
    "compatibility/task-accounting-owner-abi.json": {
        "bytes": 2732,
        "sha256": "add9ebd181537900edb66fe17887a362344bd5f6b891074920a8e6b1c7a64f1d",
        "git_blob": "41750aab04c3c7944f32d30315bc2da37740065d"
    },
    "src/linux_jiffies_clock_hz_v1.hepta": {
        "bytes": 19651,
        "sha256": "f7be9608c30dd8e98764c47b40f02424d59005ffcf0b5fc739bd898e433886bd",
        "git_blob": "b6f2cb722ae43451b29f73c9b4bd9fd2fecebeef"
    },
    "src/task_accounting_owner.hepta": {
        "bytes": 18499,
        "sha256": "0090b0b85d9d158923210bbfdc8dec128623842af3d08c015140b6af3d75561b",
        "git_blob": "8fe367138cedbfe60a772aed37b493236f18ece1"
    },
    "tests/compiler_reference/gcc_14_2_locked/gcc/doc/implement-c.texi": {
        "bytes": 25299,
        "sha256": "9f874ba692c35ab5ce874d9165dfa63ae486ad0473d8581f2174344d9af0ffa4",
        "git_blob": "c73cf878b9db350d46aa2ba79339c6c8e05df26c"
    },
    "tests/linux_jiffies_clock_hz_v1_reference.py": {
        "bytes": 3318,
        "sha256": "cc32b3107e031688af3a629d01383625669d1f7353ed7d8cf313e6edd1a3de54",
        "git_blob": "a74f7809dc308604bc567a77df870e22e8b338d4"
    },
    "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h": {
        "bytes": 3113,
        "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb",
        "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47"
    },
    "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h": {
        "bytes": 6173,
        "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9",
        "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0"
    },
    "tests/linux_reference/dirent64_locked/arch/x86/entry/syscalls/syscall_64.tbl": {
        "bytes": 15906,
        "sha256": "37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2",
        "git_blob": "d5b6045b0090cce8f4fe91d113b53d6b814fde45"
    },
    "tests/linux_reference/getrusage_values_locked/kernel/sys.c": {
        "bytes": 74599,
        "sha256": "bfe454bcaac293a9ffc64947bde56916624b573caafe0e90f7ae45269c55122e",
        "git_blob": "755bfa5ccd92c632298a84954e79e662cef0e442"
    },
    "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h": {
        "bytes": 21834,
        "sha256": "71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650",
        "git_blob": "bbd57061802cd090ee65a1458cda4dbf82058c90"
    },
    "tests/linux_reference/jiffies_clock_locked/arch/x86/include/asm/Kbuild": {
        "bytes": 438,
        "sha256": "1fa7e22b68e0a60137c3cd81c1df16df9cc21020a65d6a751a0bbcebb3653b1f",
        "git_blob": "47ef8cb482e3bfd7e38af1236d8db2d8dace030d"
    },
    "tests/linux_reference/jiffies_clock_locked/arch/x86/include/asm/posix_types.h": {
        "bytes": 144,
        "sha256": "164faac20bfb4165f3c2267c199b75ad78a39f249597e2db015e9a564d7609a1",
        "git_blob": "374336e217ff7b1467aef8db843f0c68d5668504"
    },
    "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/Kbuild": {
        "bytes": 117,
        "sha256": "0d4c0278e93a0b2ce1efbc2d3872fbca69282af3041c1a4985a34c8dac1c4b13",
        "git_blob": "39606a856d3bc24b1328b56b42df888094b138c7"
    },
    "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/posix_types.h": {
        "bytes": 250,
        "sha256": "c7273fd75b14e5e029619af15bf176f5c676bf3ac0cf71ec7de9e1b3586acd19",
        "git_blob": "c661e95f0134dbedab539462c1d620e2071a8e5b"
    },
    "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/posix_types_64.h": {
        "bytes": 609,
        "sha256": "5cdabc01dac0a3e9731ac16353210a615ca44e85b6ec9eafd2e79206e0b26c76",
        "git_blob": "515afb8059ce359f9deef21dba95003fc11e2781"
    },
    "tests/linux_reference/jiffies_clock_locked/include/asm-generic/param.h": {
        "bytes": 372,
        "sha256": "35763c3ded5ab8966539b4f3096a41de2c7b7d374d9e26ad99cf32426e6ffbc5",
        "git_blob": "8348c116aa3b8d94ceb15eb007be657853f275f5"
    },
    "tests/linux_reference/jiffies_clock_locked/include/linux/time64.h": {
        "bytes": 4793,
        "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
        "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e"
    },
    "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/Kbuild": {
        "bytes": 928,
        "sha256": "7f798a9dee418ae8169e28cfcfd4646cfdbf265e74907ce99191c1029a5cc1c0",
        "git_blob": "ebb180aac74e310c6b03b3eb0acfee3e8ffa45c8"
    },
    "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/param.h": {
        "bytes": 422,
        "sha256": "aebe74d8dfe3078a039a3a5faad35d9840c67e6472239e78bd8340bb6deaebfe",
        "git_blob": "3ed505dfea13054e8abcd14ceed3e42e1fd44237"
    },
    "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/posix_types.h": {
        "bytes": 2446,
        "sha256": "7f53b56be32916547aca34f8cede9eb1018adea3d223b9f01ba30b1ff0e7ef3a",
        "git_blob": "0a90ad92dbf3a29df42901afeb643feeddbe87ae"
    },
    "tests/linux_reference/jiffies_clock_locked/include/uapi/linux/posix_types.h": {
        "bytes": 1098,
        "sha256": "bc68636a383418f235d3457e4b21cf27cefc7c7f3edea4c1f6706f1018db196f",
        "git_blob": "9a7a740b35a2c97b178228c291edbe04af84a2a6"
    },
    "tests/linux_reference/jiffies_clock_locked/include/vdso/jiffies.h": {
        "bytes": 278,
        "sha256": "8ddcec4187616b2a4855e4219b454ee0890a4eeb52bad4f51d8384d76a84a3c3",
        "git_blob": "8ca04a141412ecd5df4d0dfa58152bf9580f310f"
    },
    "tests/linux_reference/jiffies_clock_locked/scripts/Makefile.asm-headers": {
        "bytes": 3511,
        "sha256": "d7e2ce8e68e062d87191b6470e8e6249db7bbc83b023959c17beae436ee25598",
        "git_blob": "f1c3d287c14b04f1a718fd2f675c13e3788f92a6"
    },
    "tests/linux_reference/ktime_delta_locked/Makefile": {
        "bytes": 81061,
        "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
        "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
    },
    "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
        "bytes": 321,
        "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
        "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
    },
    "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
        "bytes": 1466,
        "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
        "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
    },
    "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
        "bytes": 863,
        "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
        "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
    },
    "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
        "bytes": 7039,
        "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
        "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
    },
    "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
        "bytes": 1107,
        "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
        "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
    },
    "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
        "bytes": 879,
        "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
        "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
    },
    "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
        "bytes": 2035,
        "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
        "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
    },
    "tests/linux_reference/ktime_units_locked/include/vdso/time64.h": {
        "bytes": 426,
        "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
        "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"
    },
    "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h": {
        "bytes": 6091,
        "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
        "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
    },
    "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h": {
        "bytes": 11555,
        "sha256": "818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4",
        "git_blob": "99189410d4bb73dd8ecaf63f998b87ca47d31506"
    },
    "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h": {
        "bytes": 1325,
        "sha256": "3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75",
        "git_blob": "22ae212f8b28fe0323d3e5b707c09d516a282b83"
    },
    "tests/linux_reference/task_times_values_v1_locked/include/uapi/linux/times.h": {
        "bytes": 278,
        "sha256": "515f93bf266325f24361c4fdd54efdb139052c8c64445c16fa8158b295f84875",
        "git_blob": "9c72df662f5f7a72be7305b46f135873b36248cb"
    },
    "tests/linux_reference/time64_locked/kernel/time/time.c": {
        "bytes": 27895,
        "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e",
        "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839"
    },
    "tests/task_accounting_owner_oracle.py": {
        "bytes": 3815,
        "sha256": "de189426063aed6ebcc9eadc4ddb2c9f7e12ea0ecdd88e159c6ce9797964989b",
        "git_blob": "2aedb04939c040eb3129e2c11e4b04bff1cca723"
    }
}
HELPER_NAMES = ["ao_header_valid","ao_raw_valid","ao_state_valid","ao_admit","ao_equal","ao_read64","ao_write64"]
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_task_times_values_v1)\nimport native_linux_jiffies_64_to_clock_t_hz_v1(u64,u64,mutbuf) -> (u64) effects(write,trap)\nfn native_task_times_values_v1(request:readbuf,owner:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(request:readbuf,owner:readbuf,output:mutbuf)\n  request_bytes:usize = buffer.len(request)\n  request_required:usize = const() {\"value\":64}\n  request_shape:bool = compare.eq(request_bytes,request_required)\n  output_bytes:usize = buffer.len(output)\n  output_required:usize = const() {\"value\":40}\n  output_shape:bool = compare.eq(output_bytes,output_required)\n  complete_shape:bool = bool.and(request_shape,output_shape)\n  branch complete_shape format(request,owner,output) invalid()\nblock format(format_request:readbuf,format_owner:readbuf,format_output:mutbuf)\n  version_offset:u64 = const() {\"value\":0}\n  version:u64 = call(format_request,version_offset) {\"function\":\"ttv1_ao_read64\"}\n  version_one:u64 = const() {\"value\":1}\n  version_valid:bool = compare.eq(version,version_one)\n  branch version_valid selector(format_request,format_owner,format_output) invalid()\nblock selector(selector_request:readbuf,selector_owner:readbuf,selector_output:mutbuf)\n  number_offset:u64 = const() {\"value\":32}\n  number:u64 = call(selector_request,number_offset) {\"function\":\"ttv1_ao_read64\"}\n  times_number:u64 = const() {\"value\":100}\n  number_valid:bool = compare.eq(number,times_number)\n  branch number_valid profile(selector_request,selector_owner,selector_output) unknown()\nblock profile(profile_request:readbuf,profile_owner:readbuf,profile_output:mutbuf)\n  present_offset:u64 = const() {\"value\":56}\n  present:u64 = call(profile_request,present_offset) {\"function\":\"ttv1_ao_read64\"}\n  present_limit:u64 = const() {\"value\":1}\n  present_valid:bool = compare.le(present,present_limit)\n  hz_offset:u64 = const() {\"value\":48}\n  raw_hz:u64 = call(profile_request,hz_offset) {\"function\":\"ttv1_ao_read64\"}\n  hz_low:u32 = int.cast(raw_hz) {\"mode\":\"wrap\"}\n  hz:u64 = int.cast(hz_low) {\"mode\":\"wrap\"}\n  hz_min:u64 = const() {\"value\":12}\n  hz_limit:u64 = const() {\"value\":12288}\n  hz_at_least_min:bool = compare.ge(hz,hz_min)\n  hz_below_limit:bool = compare.lt(hz,hz_limit)\n  hz_valid:bool = bool.and(hz_at_least_min,hz_below_limit)\n  profile_valid:bool = bool.and(present_valid,hz_valid)\n  branch profile_valid select_output(profile_request,profile_owner,profile_output,present,raw_hz) invalid()\nblock select_output(select_request:readbuf,select_owner:readbuf,select_result:mutbuf,select_present:u64,select_hz:u64)\n  no_tms:u64 = const() {\"value\":0}\n  skip_accounting:bool = compare.eq(select_present,no_tms)\n  branch skip_accounting clock_only(select_request,select_result,select_hz) owner_shape(select_request,select_owner,select_result,select_hz)\nblock clock_only(clock_request:readbuf,clock_output:mutbuf,clock_hz:u64)\n  clock_value_offset:u64 = const() {\"value\":40}\n  clock_value:u64 = call(clock_request,clock_value_offset) {\"function\":\"ttv1_ao_read64\"}\n  clock_result_offset:usize = const() {\"value\":32}\n  clock_result_bytes:usize = const() {\"value\":8}\n  clock_result:mutbuf = borrow.mut_range(clock_output,clock_result_offset,clock_result_bytes)\n  clock_status:u64 = call(clock_value,clock_hz,clock_result) {\"function\":\"native_linux_jiffies_64_to_clock_t_hz_v1\"}\n  _ = loan.end(clock_result)\n  ret(clock_status)\nblock owner_shape(shape_request:readbuf,shape_owner:readbuf,shape_output:mutbuf,shape_hz:u64)\n  owner_bytes:usize = buffer.len(shape_owner)\n  owner_required:usize = const() {\"value\":328}\n  owner_shape_ok:bool = compare.eq(owner_bytes,owner_required)\n  branch owner_shape_ok admit(shape_request,shape_owner,shape_output,shape_hz) invalid()\nblock admit(admit_request:readbuf,admit_owner:readbuf,admit_output:mutbuf,admit_hz:u64)\n  prefix_start:usize = const() {\"value\":0}\n  prefix_bytes:usize = const() {\"value\":32}\n  request_prefix:readbuf = borrow.read_range(admit_request,prefix_start,prefix_bytes)\n  admitted_status:u64 = call(request_prefix,admit_owner) {\"function\":\"ttv1_ao_admit\"}\n  _ = loan.end(request_prefix)\n  success_word:u64 = const() {\"value\":0}\n  admitted:bool = compare.eq(admitted_status,success_word)\n  branch admitted project(admit_request,admit_owner,admit_output,admit_hz) failure(admitted_status)\nblock project(project_request:readbuf,project_owner:readbuf,project_output:mutbuf,project_hz:u64)\n  own_user_offset:u64 = const() {\"value\":80}\n  own_user_ns:u64 = call(project_owner,own_user_offset) {\"function\":\"ttv1_ao_read64\"}\n  own_system_offset:u64 = const() {\"value\":88}\n  own_system_ns:u64 = call(project_owner,own_system_offset) {\"function\":\"ttv1_ao_read64\"}\n  child_user_offset:u64 = const() {\"value\":168}\n  child_user_ns:u64 = call(project_owner,child_user_offset) {\"function\":\"ttv1_ao_read64\"}\n  child_system_offset:u64 = const() {\"value\":176}\n  child_system_ns:u64 = call(project_owner,child_system_offset) {\"function\":\"ttv1_ao_read64\"}\n  nsec_per_user_tick:u64 = const() {\"value\":10000000}\n  own_user_ticks:u64 = call(own_user_ns,nsec_per_user_tick) {\"function\":\"ttv1_div_u64_u32\"}\n  own_system_ticks:u64 = call(own_system_ns,nsec_per_user_tick) {\"function\":\"ttv1_div_u64_u32\"}\n  child_user_ticks:u64 = call(child_user_ns,nsec_per_user_tick) {\"function\":\"ttv1_div_u64_u32\"}\n  child_system_ticks:u64 = call(child_system_ns,nsec_per_user_tick) {\"function\":\"ttv1_div_u64_u32\"}\n  supplied_jiffies_offset:u64 = const() {\"value\":40}\n  supplied_jiffies:u64 = call(project_request,supplied_jiffies_offset) {\"function\":\"ttv1_ao_read64\"}\n  projected_clock_offset:usize = const() {\"value\":32}\n  projected_clock_bytes:usize = const() {\"value\":8}\n  projected_clock:mutbuf = borrow.mut_range(project_output,projected_clock_offset,projected_clock_bytes)\n  projected_clock_status:u64 = call(supplied_jiffies,project_hz,projected_clock) {\"function\":\"native_linux_jiffies_64_to_clock_t_hz_v1\"}\n  _ = loan.end(projected_clock)\n  projected_success_word:u64 = const() {\"value\":0}\n  projected_clock_ok:bool = compare.eq(projected_clock_status,projected_success_word)\n  branch projected_clock_ok publish(project_output,own_user_ticks,own_system_ticks,child_user_ticks,child_system_ticks) failure(projected_clock_status)\nblock publish(publish_output:mutbuf,publish_own_user:u64,publish_own_system:u64,publish_child_user:u64,publish_child_system:u64)\n  own_user_result_offset:u64 = const() {\"value\":0}\n  stored_own_user:u32 = call(publish_output,own_user_result_offset,publish_own_user) {\"function\":\"ttv1_ao_write64\"}\n  own_system_result_offset:u64 = const() {\"value\":8}\n  stored_own_system:u32 = call(publish_output,own_system_result_offset,publish_own_system) {\"function\":\"ttv1_ao_write64\"}\n  child_user_result_offset:u64 = const() {\"value\":16}\n  stored_child_user:u32 = call(publish_output,child_user_result_offset,publish_child_user) {\"function\":\"ttv1_ao_write64\"}\n  child_system_result_offset:u64 = const() {\"value\":24}\n  stored_child_system:u32 = call(publish_output,child_system_result_offset,publish_child_system) {\"function\":\"ttv1_ao_write64\"}\n  completed:u64 = const() {\"value\":0}\n  ret(completed)\nblock failure(failure_status:u64)\n  ret(failure_status)\nblock invalid()\n  invalid_status:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_status)\nblock unknown()\n  unknown_status:u64 = const() {\"value\":18446744073709551578}\n  ret(unknown_status)\nend\n"

def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(
            b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
        ).hexdigest(),
    }


def read_exact(root, relative, expected):
    raw = (Path(root) / relative).read_bytes()
    require(identity(raw) == expected, "identity differs: " + relative)
    return raw


def source_paths(root=ROOT):
    return tuple(Path(root) / path for path in
                 sorted((*PINNED_INPUTS, SOURCE_PATH, ABI_PATH, AUTHOR_PATH)))


def _inputs(root):
    sources = {}
    rows = []
    for path, expected in PINNED_INPUTS.items():
        sources[path] = read_exact(root, path, expected).decode("utf-8")
        rows.append({"path": path, **expected})
    require(len(rows) == 41 and sum(row["bytes"] for row in rows) == 381027,
            "fixed input inventory differs")
    return sources, rows


def functions(text):
    found = {}
    for match in re.finditer(r"^fn (\w+)[^\n]*\n[\s\S]*?^end\n", text, re.M):
        require(match[1] not in found, "duplicate function")
        found[match[1]] = match[0]
    return found


def _lexical(text):
    functions_by_name = functions(text)
    require(len(functions_by_name) == 9, "nine complete functions required")
    allowed_calls = set(functions_by_name) | {CLOCK_EXPORT}
    rows = []
    for name, body in functions_by_name.items():
        blocks = list(re.finditer(r"^block (\w+)\(([^)]*)\)$", body, re.M))
        block_names = {match[1] for match in blocks}
        require(len(block_names) == len(blocks), "duplicate block: " + name)
        declarations = []
        for block in blocks:
            declarations.extend(arg.split(":")[0]
                                for arg in block[2].split(",") if arg)
        declarations.extend(re.findall(r"^  ([A-Za-z]\w*):\w+\s*=", body, re.M))
        require(len(set(declarations)) == len(declarations),
                "duplicate local: " + name)
        for target in re.findall(r'"function":"([^"]+)"', body):
            require(target in allowed_calls, "unknown textual call target")
        for line in body.splitlines():
            jump = re.fullmatch(r"  jump (\w+)\([^)]*\)", line)
            branch = re.fullmatch(
                r"  branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)", line)
            if jump:
                require(jump[1] in block_names, "unknown jump target")
            if branch:
                require(branch[1] in block_names and branch[2] in block_names,
                        "unknown branch target")
        rows.append({"name": name, "blocks": len(blocks),
                     "local_declarations": len(declarations)})
    require(sum(row["blocks"] for row in rows) == 45, "45 blocks required")
    return rows


def _derive(sources):
    accounting = functions(sources[ACCOUNTING_PATH])
    clock = functions(sources[CLOCK_PATH])
    require(len(accounting) == 13 and len(clock) == 6,
            "provider function inventories differ")
    pieces = [PUBLIC_SOURCE]
    retained = []
    for name in HELPER_NAMES:
        original = accounting[name]
        candidate = re.sub(r"\bao_[A-Za-z0-9_]+\b",
                           lambda match: "ttv1_" + match[0], original)
        require(candidate.replace("ttv1_ao_", "ao_") == original,
                "helper inverse differs")
        pieces.append(candidate)
        retained.append({
            "original_name": name,
            "candidate_name": "ttv1_" + name,
            "original": identity(original.encode("utf-8")),
            "candidate": identity(candidate.encode("utf-8")),
        })
    divider_name = "jiffies_clock_div_u64_u32"
    divider = clock[divider_name]
    renamed = divider.replace(divider_name, "ttv1_div_u64_u32")
    require(renamed.replace("ttv1_div_u64_u32", divider_name) == divider,
            "divider inverse differs")
    pieces.append(renamed)
    retained.append({
        "original_name": divider_name,
        "candidate_name": "ttv1_div_u64_u32",
        "original": identity(divider.encode("utf-8")),
        "candidate": identity(renamed.encode("utf-8")),
    })
    candidate = "".join(pieces)
    require(identity(candidate.encode("utf-8")) == EXPECTED_SOURCE,
            "derived source identity differs")
    return candidate, {"helpers": retained, "lexical": _lexical(candidate)}


def generate(root=ROOT):
    sources, _ = _inputs(Path(root))
    return _derive(sources)[0]


def check(root=ROOT):
    root = Path(root)
    sources, rows = _inputs(root)
    expected, derivation = _derive(sources)
    actual = read_exact(root, SOURCE_PATH, EXPECTED_SOURCE)
    require(actual == expected.encode("utf-8"), "complete source differs")
    abi = json.loads(read_exact(root, ABI_PATH, EXPECTED_ABI))
    require(abi["source_identity"] == EXPECTED_SOURCE
            and abi["source"] == SOURCE_PATH, "source binding differs")
    require(abi["exports"][0]["name"] == "native_task_times_values_v1"
            and abi["exports"][0]["parameters"] == ["readbuf", "readbuf", "mutbuf"]
            and abi["exports"][0]["parameter_codes"] == [6, 6, 7]
            and abi["exports"][0]["register_words"] == 6,
            "public ABI differs")
    imported = abi["imports"][0]
    require(len(abi["imports"]) == 1 and imported["name"] == CLOCK_EXPORT
            and imported["provider_source"]["git_blob"] ==
            PINNED_INPUTS[CLOCK_PATH]["git_blob"], "CLOCK64 dependency differs")
    require(abi["request_words"][4]["value"] == 100
            and abi["request_words"][7]["values"] == [0, 1],
            "selector or output selection differs")
    require([field["offset"] for field in abi["output_fields"]] ==
            [0, 8, 16, 24, 32], "output field order differs")
    require(abi["accounting_owner"]["raw_input_offsets"] ==
            {"self_user_ns": 80, "self_system_ns": 88,
             "children_user_ns": 168, "children_system_ns": 176},
            "input field offsets differ")
    require(abi["accounting_owner"]["owner_mutated"] is False
            and abi["accounting_owner"]["terminal_revision_read_allowed"] is True,
            "read-only accounting contract differs")
    require(abi["linux"]["USER_HZ"] == 100
            and abi["linux"]["commit"] ==
            "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "Linux profile differs")
    require(abi["default_runtime_integrated"] is False
            and abi["full_linux_acceptance"] == "HOLD"
            and abi["stack_policy"]["compiled_bound_available"] is False,
            "qualification overclaimed")
    public = functions(expected)["native_task_times_values_v1"]
    require(public.count('{"function":"ttv1_div_u64_u32"}') == 4,
            "four independent CPU divisions required")
    require(public.count('{"function":"' + CLOCK_EXPORT + '"}') == 2,
            "two alternative CLOCK64 calls required")
    require("_ = call(publish_output" not in public,
            "typed writer result bindings required")
    require(len(source_paths(root)) == 44, "44-source outer cohort required")
    return {
        "schema": SCHEMA,
        "status": "PASS_SOURCE_ONLY",
        "source": {"path": SOURCE_PATH, **EXPECTED_SOURCE},
        "abi": {"path": ABI_PATH, **EXPECTED_ABI},
        "inputs": rows,
        "input_file_count": len(rows),
        "input_bytes": sum(row["bytes"] for row in rows),
        "source_paths_count": len(source_paths(root)),
        "derivation": derivation,
        "native_or_default_runtime_qualification": False,
        "scope": "source identities, exact helper copies and ABI data only",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="readonly check; also the default")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    print(json.dumps(check(args.root), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
