#!/usr/bin/env python3
"""Deterministic bounded Linux bitmap arr32 HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_arr32_v1.hepta"
ABI = "compatibility/native-linux-bitmap-arr32-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-arr32-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_from_arr32_32_v1","native_linux_bitmap_to_arr32_32_v1","native_linux_bitmap_from_arr32_64_v1","native_linux_bitmap_to_arr32_64_v1",)
CORE_PATHS = (
    "src/linux_bitmap_arr32_v1.hepta",
    "compatibility/native-linux-bitmap-arr32-v1-abi.json",
    "compatibility/native-linux-bitmap-arr32-v1-linux-source-lock.json",
    "tools/author_linux_bitmap_arr32_v1.py",
    "tests/linux_bitmap_arr32_v1_reference.py",
    "tests/linux_bitmap_arr32_v1_cases.py",
    "tests/linux_bitmap_arr32_v1_text.py",
    "tests/test_linux_bitmap_arr32_v1.py",
    "docs/native-linux-bitmap-arr32-v1.md",
    "tests/fixtures/linux_bitmap_arr32_v1/hia-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr32_v1/reference-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr32_v1/cases-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr32_v1/typed-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr32_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr32_v1/controls-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr32_v1/abi-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr32_v1/lock-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr32_v1/doc-whole-inverse.json",
)

PINS = json.loads(r'''[
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/math.h",
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/linux/limits.h",
    "bytes": 809,
    "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33",
    "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/limits.h",
    "bytes": 564,
    "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544",
    "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
    "mode": 420
  },
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/hia-parent.hepta.txt",
    "bytes": 15021,
    "sha256": "2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6",
    "git_blob": "959e087657b6491a0e7150882a1cbdebf71d5f8d",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/reference-parent.py.txt",
    "bytes": 2622,
    "sha256": "3bf074c00e70ab45a6793a7a6e9c10d2938cb0b702a9192ef62573f41dd5dc0d",
    "git_blob": "efd1d948ac7859b844b2c38f49a0d4ffc07b108c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/cases-parent.py.txt",
    "bytes": 2290,
    "sha256": "148f6e64c3324af7dd49d9719c0d73599666eb9c9e106184583458041d6e8a92",
    "git_blob": "a8da746bdcfefbdd34927f6990f6cc292f6412a9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/typed-parent.py.txt",
    "bytes": 17807,
    "sha256": "401c2049cfe9f8e40738464b2f1e68afcf82352c73210ac9b15b32ecfdd4ccd6",
    "git_blob": "dc7baba4645a73f4ca7b1292e07851a93d247920",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/author-parent.py.txt",
    "bytes": 50798,
    "sha256": "015421f02d8735325b870bcb955cba7c5117722f8ad8ef203949929ef1d2f1bf",
    "git_blob": "c54112699d072527c0ecd666cce18cb3e05406b6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/controls-parent.py.txt",
    "bytes": 60523,
    "sha256": "9ea57fc0411ac0162a09be2eaefcc294fafea555cee1319f2235ce5981ef6f87",
    "git_blob": "5641104b77e05583f4c5221f62319a8420e68ba9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/abi-parent.json.txt",
    "bytes": 7456,
    "sha256": "e8d8e0d1da5114617b6933f3fdd850bab23eaf65576979896defb62e81f29109",
    "git_blob": "899b65f3a784cf390933b8a623b82dc4a083b1f1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/lock-parent.json.txt",
    "bytes": 12608,
    "sha256": "789d5781e1e731b5f8a7c6089e0fd364a935264b4d4609f70da92f6ac29e49fd",
    "git_blob": "49ee0d6eac76d94ee62b4ef27b4f6bc51db06bf2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/doc-parent.md.txt",
    "bytes": 7104,
    "sha256": "cd6c8befe2ff9389c9a239d957d3aee9cd48a44d0e4235f6d48e0000bbe3e597",
    "git_blob": "d1dcb3a51fcf761b0fae21cbc92b59733734a54b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr32_v1/literal-goldens.py.txt",
    "bytes": 33449,
    "sha256": "89b722c722f909c3b8bc459705102cf952864026fabd54fe5b68c543796c7bcf",
    "git_blob": "0939bdcb71823876c419b8515002fb19d4b0e855",
    "mode": 420
  }
]''')
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_from_arr32_32_v1,native_linux_bitmap_to_arr32_32_v1,native_linux_bitmap_from_arr32_64_v1,native_linux_bitmap_to_arr32_64_v1)\nfn native_linux_bitmap_from_arr32_32_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_arr:u64 = const() {\"value\":5}\n  ex_arr_last:u64 = int.shr.checked(ex_last,ex_log_arr)\n  ex_halfwords:u64 = int.add.wrap(ex_arr_last,ex_one)\n  ex_log_arr_bytes:u64 = const() {\"value\":2}\n  ex_arr:u64 = int.shl.checked(ex_halfwords,ex_log_arr_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_arr)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_last,ex_arr,ex_arr) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_last:u64,se_input:u64,se_output:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_input)\n  branch se_enough initialize(se_source,se_destination,se_last,se_output) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_last:u64,in_output:u64)\n  in_log_byte:u64 = const() {\"value\":3}\n  in_last_byte64:u64 = int.shr.checked(in_last,in_log_byte)\n  in_last_byte:usize = int.cast(in_last_byte64) {\"mode\":\"wrap\"}\n  in_bit_mask:u64 = const() {\"value\":7}\n  in_tail_index:u64 = bit.and(in_last,in_bit_mask)\n  in_one64:u64 = const() {\"value\":1}\n  in_kept:u64 = int.add.wrap(in_tail_index,in_one64)\n  in_mask_hi:u64 = int.shl.checked(in_one64,in_kept)\n  in_mask:u64 = int.sub.wrap(in_mask_hi,in_one64)\n  in_zero:usize = const() {\"value\":0}\n  in_one:usize = const() {\"value\":1}\n  in_limit:usize = int.cast(in_output) {\"mode\":\"wrap\"}\n  in_prefix:bool = compare.lt(in_zero,in_last_byte)\n  branch in_prefix copy(in_source,in_destination,in_zero,in_last_byte,in_limit,in_one,in_mask) tail(in_source,in_destination,in_last_byte,in_limit,in_one,in_mask)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_last:usize,co_limit:usize,co_one:usize,co_mask:u64)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_last)\n  branch co_more copy(co_source,co_destination,co_next,co_last,co_limit,co_one,co_mask) tail(co_source,co_destination,co_last,co_limit,co_one,co_mask)\nblock tail(ta_source:readbuf,ta_destination:mutbuf,ta_at:usize,ta_limit:usize,ta_one:usize,ta_mask:u64)\n  ta_value:u8 = buffer.load(ta_source,ta_at)\n  ta_wide:u64 = int.cast(ta_value) {\"mode\":\"wrap\"}\n  ta_masked:u64 = bit.and(ta_wide,ta_mask)\n  ta_byte:u8 = int.cast(ta_masked) {\"mode\":\"wrap\"}\n  _ = buffer.store(ta_destination,ta_at,ta_byte)\n  ta_next:usize = int.add.wrap(ta_at,ta_one)\n  ta_zero:u8 = const() {\"value\":0}\n  ta_more:bool = compare.lt(ta_next,ta_limit)\n  branch ta_more zero_pad(ta_destination,ta_next,ta_limit,ta_one,ta_zero) success()\nblock zero_pad(ze_destination:mutbuf,ze_at:usize,ze_limit:usize,ze_one:usize,ze_zero:u8)\n  _ = buffer.store(ze_destination,ze_at,ze_zero)\n  ze_next:usize = int.add.wrap(ze_at,ze_one)\n  ze_more:bool = compare.lt(ze_next,ze_limit)\n  branch ze_more zero_pad(ze_destination,ze_next,ze_limit,ze_one,ze_zero) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_to_arr32_32_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_arr:u64 = const() {\"value\":5}\n  ex_arr_last:u64 = int.shr.checked(ex_last,ex_log_arr)\n  ex_halfwords:u64 = int.add.wrap(ex_arr_last,ex_one)\n  ex_log_arr_bytes:u64 = const() {\"value\":2}\n  ex_arr:u64 = int.shl.checked(ex_halfwords,ex_log_arr_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_arr)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_last,ex_arr,ex_arr) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_last:u64,se_input:u64,se_output:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_input)\n  branch se_enough initialize(se_source,se_destination,se_last,se_output) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_last:u64,in_output:u64)\n  in_log_byte:u64 = const() {\"value\":3}\n  in_last_byte64:u64 = int.shr.checked(in_last,in_log_byte)\n  in_last_byte:usize = int.cast(in_last_byte64) {\"mode\":\"wrap\"}\n  in_bit_mask:u64 = const() {\"value\":7}\n  in_tail_index:u64 = bit.and(in_last,in_bit_mask)\n  in_one64:u64 = const() {\"value\":1}\n  in_kept:u64 = int.add.wrap(in_tail_index,in_one64)\n  in_mask_hi:u64 = int.shl.checked(in_one64,in_kept)\n  in_mask:u64 = int.sub.wrap(in_mask_hi,in_one64)\n  in_zero:usize = const() {\"value\":0}\n  in_one:usize = const() {\"value\":1}\n  in_limit:usize = int.cast(in_output) {\"mode\":\"wrap\"}\n  in_prefix:bool = compare.lt(in_zero,in_last_byte)\n  branch in_prefix copy(in_source,in_destination,in_zero,in_last_byte,in_limit,in_one,in_mask) tail(in_source,in_destination,in_last_byte,in_limit,in_one,in_mask)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_last:usize,co_limit:usize,co_one:usize,co_mask:u64)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_last)\n  branch co_more copy(co_source,co_destination,co_next,co_last,co_limit,co_one,co_mask) tail(co_source,co_destination,co_last,co_limit,co_one,co_mask)\nblock tail(ta_source:readbuf,ta_destination:mutbuf,ta_at:usize,ta_limit:usize,ta_one:usize,ta_mask:u64)\n  ta_value:u8 = buffer.load(ta_source,ta_at)\n  ta_wide:u64 = int.cast(ta_value) {\"mode\":\"wrap\"}\n  ta_masked:u64 = bit.and(ta_wide,ta_mask)\n  ta_byte:u8 = int.cast(ta_masked) {\"mode\":\"wrap\"}\n  _ = buffer.store(ta_destination,ta_at,ta_byte)\n  ta_next:usize = int.add.wrap(ta_at,ta_one)\n  ta_zero:u8 = const() {\"value\":0}\n  ta_more:bool = compare.lt(ta_next,ta_limit)\n  branch ta_more zero_pad(ta_destination,ta_next,ta_limit,ta_one,ta_zero) success()\nblock zero_pad(ze_destination:mutbuf,ze_at:usize,ze_limit:usize,ze_one:usize,ze_zero:u8)\n  _ = buffer.store(ze_destination,ze_at,ze_zero)\n  ze_next:usize = int.add.wrap(ze_at,ze_one)\n  ze_more:bool = compare.lt(ze_next,ze_limit)\n  branch ze_more zero_pad(ze_destination,ze_next,ze_limit,ze_one,ze_zero) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_from_arr32_64_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_arr:u64 = const() {\"value\":5}\n  ex_arr_last:u64 = int.shr.checked(ex_last,ex_log_arr)\n  ex_halfwords:u64 = int.add.wrap(ex_arr_last,ex_one)\n  ex_log_arr_bytes:u64 = const() {\"value\":2}\n  ex_arr:u64 = int.shl.checked(ex_halfwords,ex_log_arr_bytes)\n  ex_log_bitmap:u64 = const() {\"value\":6}\n  ex_bitmap_last:u64 = int.shr.checked(ex_last,ex_log_bitmap)\n  ex_words:u64 = int.add.wrap(ex_bitmap_last,ex_one)\n  ex_log_bitmap_bytes:u64 = const() {\"value\":3}\n  ex_bitmap:u64 = int.shl.checked(ex_words,ex_log_bitmap_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_bitmap)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_last,ex_arr,ex_bitmap) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_last:u64,se_input:u64,se_output:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_input)\n  branch se_enough initialize(se_source,se_destination,se_last,se_output) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_last:u64,in_output:u64)\n  in_log_byte:u64 = const() {\"value\":3}\n  in_last_byte64:u64 = int.shr.checked(in_last,in_log_byte)\n  in_last_byte:usize = int.cast(in_last_byte64) {\"mode\":\"wrap\"}\n  in_bit_mask:u64 = const() {\"value\":7}\n  in_tail_index:u64 = bit.and(in_last,in_bit_mask)\n  in_one64:u64 = const() {\"value\":1}\n  in_kept:u64 = int.add.wrap(in_tail_index,in_one64)\n  in_mask_hi:u64 = int.shl.checked(in_one64,in_kept)\n  in_mask:u64 = int.sub.wrap(in_mask_hi,in_one64)\n  in_zero:usize = const() {\"value\":0}\n  in_one:usize = const() {\"value\":1}\n  in_limit:usize = int.cast(in_output) {\"mode\":\"wrap\"}\n  in_prefix:bool = compare.lt(in_zero,in_last_byte)\n  branch in_prefix copy(in_source,in_destination,in_zero,in_last_byte,in_limit,in_one,in_mask) tail(in_source,in_destination,in_last_byte,in_limit,in_one,in_mask)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_last:usize,co_limit:usize,co_one:usize,co_mask:u64)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_last)\n  branch co_more copy(co_source,co_destination,co_next,co_last,co_limit,co_one,co_mask) tail(co_source,co_destination,co_last,co_limit,co_one,co_mask)\nblock tail(ta_source:readbuf,ta_destination:mutbuf,ta_at:usize,ta_limit:usize,ta_one:usize,ta_mask:u64)\n  ta_value:u8 = buffer.load(ta_source,ta_at)\n  ta_wide:u64 = int.cast(ta_value) {\"mode\":\"wrap\"}\n  ta_masked:u64 = bit.and(ta_wide,ta_mask)\n  ta_byte:u8 = int.cast(ta_masked) {\"mode\":\"wrap\"}\n  _ = buffer.store(ta_destination,ta_at,ta_byte)\n  ta_next:usize = int.add.wrap(ta_at,ta_one)\n  ta_zero:u8 = const() {\"value\":0}\n  ta_more:bool = compare.lt(ta_next,ta_limit)\n  branch ta_more zero_pad(ta_destination,ta_next,ta_limit,ta_one,ta_zero) success()\nblock zero_pad(ze_destination:mutbuf,ze_at:usize,ze_limit:usize,ze_one:usize,ze_zero:u8)\n  _ = buffer.store(ze_destination,ze_at,ze_zero)\n  ze_next:usize = int.add.wrap(ze_at,ze_one)\n  ze_more:bool = compare.lt(ze_next,ze_limit)\n  branch ze_more zero_pad(ze_destination,ze_next,ze_limit,ze_one,ze_zero) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_to_arr32_64_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_arr:u64 = const() {\"value\":5}\n  ex_arr_last:u64 = int.shr.checked(ex_last,ex_log_arr)\n  ex_halfwords:u64 = int.add.wrap(ex_arr_last,ex_one)\n  ex_log_arr_bytes:u64 = const() {\"value\":2}\n  ex_arr:u64 = int.shl.checked(ex_halfwords,ex_log_arr_bytes)\n  ex_log_bitmap:u64 = const() {\"value\":6}\n  ex_bitmap_last:u64 = int.shr.checked(ex_last,ex_log_bitmap)\n  ex_words:u64 = int.add.wrap(ex_bitmap_last,ex_one)\n  ex_log_bitmap_bytes:u64 = const() {\"value\":3}\n  ex_bitmap:u64 = int.shl.checked(ex_words,ex_log_bitmap_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_arr)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_last,ex_bitmap,ex_arr) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_last:u64,se_input:u64,se_output:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_input)\n  branch se_enough initialize(se_source,se_destination,se_last,se_output) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_last:u64,in_output:u64)\n  in_log_byte:u64 = const() {\"value\":3}\n  in_last_byte64:u64 = int.shr.checked(in_last,in_log_byte)\n  in_last_byte:usize = int.cast(in_last_byte64) {\"mode\":\"wrap\"}\n  in_bit_mask:u64 = const() {\"value\":7}\n  in_tail_index:u64 = bit.and(in_last,in_bit_mask)\n  in_one64:u64 = const() {\"value\":1}\n  in_kept:u64 = int.add.wrap(in_tail_index,in_one64)\n  in_mask_hi:u64 = int.shl.checked(in_one64,in_kept)\n  in_mask:u64 = int.sub.wrap(in_mask_hi,in_one64)\n  in_zero:usize = const() {\"value\":0}\n  in_one:usize = const() {\"value\":1}\n  in_limit:usize = int.cast(in_output) {\"mode\":\"wrap\"}\n  in_prefix:bool = compare.lt(in_zero,in_last_byte)\n  branch in_prefix copy(in_source,in_destination,in_zero,in_last_byte,in_limit,in_one,in_mask) tail(in_source,in_destination,in_last_byte,in_limit,in_one,in_mask)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_last:usize,co_limit:usize,co_one:usize,co_mask:u64)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_last)\n  branch co_more copy(co_source,co_destination,co_next,co_last,co_limit,co_one,co_mask) tail(co_source,co_destination,co_last,co_limit,co_one,co_mask)\nblock tail(ta_source:readbuf,ta_destination:mutbuf,ta_at:usize,ta_limit:usize,ta_one:usize,ta_mask:u64)\n  ta_value:u8 = buffer.load(ta_source,ta_at)\n  ta_wide:u64 = int.cast(ta_value) {\"mode\":\"wrap\"}\n  ta_masked:u64 = bit.and(ta_wide,ta_mask)\n  ta_byte:u8 = int.cast(ta_masked) {\"mode\":\"wrap\"}\n  _ = buffer.store(ta_destination,ta_at,ta_byte)\n  ta_next:usize = int.add.wrap(ta_at,ta_one)\n  ta_zero:u8 = const() {\"value\":0}\n  ta_more:bool = compare.lt(ta_next,ta_limit)\n  branch ta_more zero_pad(ta_destination,ta_next,ta_limit,ta_one,ta_zero) success()\nblock zero_pad(ze_destination:mutbuf,ze_at:usize,ze_limit:usize,ze_one:usize,ze_zero:u8)\n  _ = buffer.store(ze_destination,ze_at,ze_zero)\n  ze_next:usize = int.add.wrap(ze_at,ze_one)\n  ze_more:bool = compare.lt(ze_next,ze_limit)\n  branch ze_more zero_pad(ze_destination,ze_next,ze_limit,ze_one,ze_zero) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\n"
ABI_BYTES = r'''{
  "admission_order": [
    "Validate resident byte views and exact u64 carrier; source/output roots are separate.",
    "Require destination length <=4096, then captured source length <=4096.",
    "Normalize low32 nbits; zero succeeds without data access.",
    "Require nonzero nbits<=32768 before subtracting one or rounding.",
    "Require the complete direction-specific destination extent, then complete source extent.",
    "Preserve the logical bits and zero all destination padding through its complete word boundary; keep all suffix and guard bytes unchanged."
  ],
  "default_runtime_integrated": false,
  "exact_cost": {
    "D": "complete destination byte extent",
    "V": "ceil(nbits/8) for admitted nonzero count",
    "empty": "15 instructions; 4 blocks; zero memory events",
    "max_blocks": 4104,
    "max_instructions32": 20531,
    "max_instructions64": 20536,
    "refusal_instructions": {
      "count_bound": 18,
      "destination_cap": 6,
      "short_destination32": 29,
      "short_destination64": 34,
      "short_source32": 33,
      "short_source64": 38,
      "source_cap": 10
    },
    "word32": "51+V+4*D instructions; D+8 blocks; V loads, D stores",
    "word64": "56+V+4*D instructions; D+8 blocks; V loads, D stores"
  },
  "expected_metadata_bytes": 1312,
  "export_count": 4,
  "exports": [
    {
      "effect_mask": 14,
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "input_extent": "ceil(nbits/32)*4",
      "metadata_contract": 1,
      "name": "native_linux_bitmap_from_arr32_32_v1",
      "normalization": "raw_nbits modulo 2^32",
      "operation": "from_arr32",
      "output_argument_index": 1,
      "output_extent": "ceil(nbits/W)*(W/8)",
      "parameter_codes": [
        6,
        7,
        1
      ],
      "parameters": [
        "captured:readbuf",
        "destination:mutbuf",
        "raw_nbits:u64"
      ],
      "result": "u64",
      "result_code": 1,
      "scalar_register_words": 5,
      "unsigned_int_bits": 32,
      "unsigned_long_bits": 32
    },
    {
      "effect_mask": 14,
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "input_extent": "ceil(nbits/W)*(W/8)",
      "metadata_contract": 1,
      "name": "native_linux_bitmap_to_arr32_32_v1",
      "normalization": "raw_nbits modulo 2^32",
      "operation": "to_arr32",
      "output_argument_index": 1,
      "output_extent": "ceil(nbits/32)*4",
      "parameter_codes": [
        6,
        7,
        1
      ],
      "parameters": [
        "captured:readbuf",
        "destination:mutbuf",
        "raw_nbits:u64"
      ],
      "result": "u64",
      "result_code": 1,
      "scalar_register_words": 5,
      "unsigned_int_bits": 32,
      "unsigned_long_bits": 32
    },
    {
      "effect_mask": 14,
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "input_extent": "ceil(nbits/32)*4",
      "metadata_contract": 1,
      "name": "native_linux_bitmap_from_arr32_64_v1",
      "normalization": "raw_nbits modulo 2^32",
      "operation": "from_arr32",
      "output_argument_index": 1,
      "output_extent": "ceil(nbits/W)*(W/8)",
      "parameter_codes": [
        6,
        7,
        1
      ],
      "parameters": [
        "captured:readbuf",
        "destination:mutbuf",
        "raw_nbits:u64"
      ],
      "result": "u64",
      "result_code": 1,
      "scalar_register_words": 5,
      "unsigned_int_bits": 32,
      "unsigned_long_bits": 64
    },
    {
      "effect_mask": 14,
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "input_extent": "ceil(nbits/W)*(W/8)",
      "metadata_contract": 1,
      "name": "native_linux_bitmap_to_arr32_64_v1",
      "normalization": "raw_nbits modulo 2^32",
      "operation": "to_arr32",
      "output_argument_index": 1,
      "output_extent": "ceil(nbits/32)*4",
      "parameter_codes": [
        6,
        7,
        1
      ],
      "parameters": [
        "captured:readbuf",
        "destination:mutbuf",
        "raw_nbits:u64"
      ],
      "result": "u64",
      "result_code": 1,
      "scalar_register_words": 5,
      "unsigned_int_bits": 32,
      "unsigned_long_bits": 64
    }
  ],
  "failure_preserves_entire_output_root": true,
  "full_linux_acceptance": "HOLD",
  "import_count": 0,
  "imports": [],
  "input_domain": "Each source/output view <=4096 bytes, nonzero logical nbits<=32768; normalized zero permits empty views. Stable disjoint roots and explicit little-endian numeric serialization.",
  "linux_reference": {
    "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "lock": "compatibility/native-linux-bitmap-arr32-v1-linux-source-lock.json"
  },
  "linux_source_lock": "compatibility/native-linux-bitmap-arr32-v1-linux-source-lock.json",
  "metadata_contract": 1,
  "output": {
    "dynamic_bytes": true,
    "failure_errno": {
      "invalid": -22
    },
    "failure_return_u64": {
      "invalid": "18446744073709551594"
    },
    "logical_tail": "All bits >=low32(nbits) within the destination word extent are zero on successful nonempty conversion.",
    "output_argument_index": 1,
    "outside_extent": "All bytes after the complete destination extent and both guards remain unchanged.",
    "success_status": 0
  },
  "preconditions": [
    "Output is an exclusive synchronous mutable borrow.",
    "Source/output roots are disjoint; overlap semantics are not modeled.",
    "No concurrent mutation, device memory, faulting pointers, kernel state, allocation or synchronization."
  ],
  "profile": "hepta.hia.program.disjoint.v1",
  "qualification": {
    "new_guest_boots": 0,
    "new_hia_compilations": 0,
    "new_library_loads": 0,
    "new_native_calls": 0,
    "stage": "unexecuted_source_candidate"
  },
  "schema": "heptakernel.native-linux-bitmap-arr32-v1-abi.v1",
  "source": "src/linux_bitmap_arr32_v1.hepta",
  "source_counts": {
    "blocks": 48,
    "functions": 4,
    "instructions": 278
  },
  "source_identity": {
    "bytes": 19074,
    "git_blob": "bed52b1611b08c985900c6ff634682eea5b43703",
    "sha256": "308473021259b2ba8dc93bebb68417765c208d0a5a6ad983d51a1789059db9bf"
  },
  "source_interpreter_bounds": {
    "active_frames": 1,
    "block_fuel": 8192,
    "blocks_per_function": 32,
    "instruction_fuel": 65536,
    "instructions_per_block": 16,
    "max_source_bytes": 65536,
    "max_source_lines": 1024
  },
  "support_notes": [
    "Linux functions are void; 0 and encoded EINVAL are explicit wrapper status values.",
    "32/64 select numeric unsigned-long widths, not an executed 32-bit native ABI.",
    "The common logical tail-clear result does not erase distinct input/output extents or original conditional implementations.",
    "No compiler/profile/shared runner changes, bitmap allocation, cpumask integration or full-subsystem completion."
  ]
}
'''
LINUX_LOCK_BYTES = r'''{
  "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  "definitions": [
    {
      "bytes": 1461,
      "first_line": 800,
      "git_blob": "ab917634a56d046fe271b11eb334e1b875fb6d7c",
      "mode": 420,
      "sha256": "6d95654aa024b20385aabd4cf75e3938a8129b561a3cfe376bfbfa835c692a90",
      "text": "#if BITS_PER_LONG == 64\n/**\n * bitmap_from_arr32 - copy the contents of u32 array of bits to bitmap\n *\t@bitmap: array of unsigned longs, the destination bitmap\n *\t@buf: array of u32 (in host byte order), the source bitmap\n *\t@nbits: number of bits in @bitmap\n */\nvoid bitmap_from_arr32(unsigned long *bitmap, const u32 *buf, unsigned int nbits)\n{\n\tunsigned int i, halfwords;\n\n\thalfwords = DIV_ROUND_UP(nbits, 32);\n\tfor (i = 0; i < halfwords; i++) {\n\t\tbitmap[i/2] = (unsigned long) buf[i];\n\t\tif (++i < halfwords)\n\t\t\tbitmap[i/2] |= ((unsigned long) buf[i]) << 32;\n\t}\n\n\t/* Clear tail bits in last word beyond nbits. */\n\tif (nbits % BITS_PER_LONG)\n\t\tbitmap[(halfwords - 1) / 2] &= BITMAP_LAST_WORD_MASK(nbits);\n}\nEXPORT_SYMBOL(bitmap_from_arr32);\n\n/**\n * bitmap_to_arr32 - copy the contents of bitmap to a u32 array of bits\n *\t@buf: array of u32 (in host byte order), the dest bitmap\n *\t@bitmap: array of unsigned longs, the source bitmap\n *\t@nbits: number of bits in @bitmap\n */\nvoid bitmap_to_arr32(u32 *buf, const unsigned long *bitmap, unsigned int nbits)\n{\n\tunsigned int i, halfwords;\n\n\thalfwords = DIV_ROUND_UP(nbits, 32);\n\tfor (i = 0; i < halfwords; i++) {\n\t\tbuf[i] = (u32) (bitmap[i/2] & UINT_MAX);\n\t\tif (++i < halfwords)\n\t\t\tbuf[i] = (u32) (bitmap[i/2] >> 32);\n\t}\n\n\t/* Clear tail bits in last element of array beyond nbits. */\n\tif (nbits % BITS_PER_LONG)\n\t\tbuf[halfwords - 1] &= (u32) (UINT_MAX >> ((-nbits) & 31));\n}\nEXPORT_SYMBOL(bitmap_to_arr32);\n#endif\n",
      "upstream_path": "lib/bitmap.c"
    },
    {
      "bytes": 446,
      "first_line": 807,
      "git_blob": "b39b86bfbbe6d0fad35053b623920a435b46cf7d",
      "mode": 420,
      "sha256": "5a6a587bd9a530463aebafb01a7fb12bdd8dd29dca13e8c6a9f5491800f0c919",
      "text": "void bitmap_from_arr32(unsigned long *bitmap, const u32 *buf, unsigned int nbits)\n{\n\tunsigned int i, halfwords;\n\n\thalfwords = DIV_ROUND_UP(nbits, 32);\n\tfor (i = 0; i < halfwords; i++) {\n\t\tbitmap[i/2] = (unsigned long) buf[i];\n\t\tif (++i < halfwords)\n\t\t\tbitmap[i/2] |= ((unsigned long) buf[i]) << 32;\n\t}\n\n\t/* Clear tail bits in last word beyond nbits. */\n\tif (nbits % BITS_PER_LONG)\n\t\tbitmap[(halfwords - 1) / 2] &= BITMAP_LAST_WORD_MASK(nbits);\n}\n",
      "upstream_path": "lib/bitmap.c"
    },
    {
      "bytes": 446,
      "first_line": 830,
      "git_blob": "e6077ff45a784b15e4718791769a7adb2d616c8f",
      "mode": 420,
      "sha256": "9ec59ea3666b0661ac35cfe16aa7a382892ab4b4b9cc5b111d5f33ea2088ae0c",
      "text": "void bitmap_to_arr32(u32 *buf, const unsigned long *bitmap, unsigned int nbits)\n{\n\tunsigned int i, halfwords;\n\n\thalfwords = DIV_ROUND_UP(nbits, 32);\n\tfor (i = 0; i < halfwords; i++) {\n\t\tbuf[i] = (u32) (bitmap[i/2] & UINT_MAX);\n\t\tif (++i < halfwords)\n\t\t\tbuf[i] = (u32) (bitmap[i/2] >> 32);\n\t}\n\n\t/* Clear tail bits in last element of array beyond nbits. */\n\tif (nbits % BITS_PER_LONG)\n\t\tbuf[halfwords - 1] &= (u32) (UINT_MAX >> ((-nbits) & 31));\n}\n",
      "upstream_path": "lib/bitmap.c"
    },
    {
      "bytes": 957,
      "first_line": 295,
      "git_blob": "48c767d3656ae69da4b53117b6da9e2d5d1498be",
      "mode": 420,
      "sha256": "8de537af315ddcc45ba5fe7693a7ee6ba135082ca6b3ece99b0fd14f8f15d478",
      "text": "/*\n * On 32-bit systems bitmaps are represented as u32 arrays internally. On LE64\n * machines the order of hi and lo parts of numbers match the bitmap structure.\n * In both cases conversion is not needed when copying data from/to arrays of\n * u32. But in LE64 case, typecast in bitmap_copy_clear_tail() may lead\n * to out-of-bound access. To avoid that, both LE and BE variants of 64-bit\n * architectures are not using bitmap_copy_clear_tail().\n */\n#if BITS_PER_LONG == 64\nvoid bitmap_from_arr32(unsigned long *bitmap, const u32 *buf,\n\t\t\t\t\t\t\tunsigned int nbits);\nvoid bitmap_to_arr32(u32 *buf, const unsigned long *bitmap,\n\t\t\t\t\t\t\tunsigned int nbits);\n#else\n#define bitmap_from_arr32(bitmap, buf, nbits)\t\t\t\\\n\tbitmap_copy_clear_tail((unsigned long *) (bitmap),\t\\\n\t\t\t(const unsigned long *) (buf), (nbits))\n#define bitmap_to_arr32(buf, bitmap, nbits)\t\t\t\\\n\tbitmap_copy_clear_tail((unsigned long *) (buf),\t\t\\\n\t\t\t(const unsigned long *) (bitmap), (nbits))\n#endif\n",
      "upstream_path": "include/linux/bitmap.h"
    },
    {
      "bytes": 242,
      "first_line": 275,
      "git_blob": "1f77d4b050352c9e28d088e01560466be3875c5c",
      "mode": 420,
      "sha256": "91c5c7f5b0c3420abe53b12a042ba1048fe105d91cbca899ed86c93e74d17b28",
      "text": "static __always_inline\nvoid bitmap_copy_clear_tail(unsigned long *dst, const unsigned long *src, unsigned int nbits)\n{\n\tbitmap_copy(dst, src, nbits);\n\tif (nbits % BITS_PER_LONG)\n\t\tdst[nbits / BITS_PER_LONG] &= BITMAP_LAST_WORD_MASK(nbits);\n}\n",
      "upstream_path": "include/linux/bitmap.h"
    },
    {
      "bytes": 228,
      "first_line": 261,
      "git_blob": "149efa2958525cb889891cb84509bad8bb5d880c",
      "mode": 420,
      "sha256": "75d76ba7412ea627830c21cf90ad7e70532fdcfb44708f9afb44638724904547",
      "text": "static __always_inline\nvoid bitmap_copy(unsigned long *dst, const unsigned long *src, unsigned int nbits)\n{\n\tunsigned int len = bitmap_size(nbits);\n\n\tif (small_const_nbits(nbits))\n\t\t*dst = *src;\n\telse\n\t\tmemcpy(dst, src, len);\n}\n",
      "upstream_path": "include/linux/bitmap.h"
    },
    {
      "bytes": 80,
      "first_line": 237,
      "git_blob": "331c8bff7f150d0dec07fba7c76829e2357d4c57",
      "mode": 420,
      "sha256": "e626f2369078bbd2075c42414af7e3925e1be418ff4aff85263dbf9348af061b",
      "text": "#define BITMAP_LAST_WORD_MASK(nbits) (~0UL >> (-(nbits) & (BITS_PER_LONG - 1)))\n",
      "upstream_path": "include/linux/bitmap.h"
    },
    {
      "bytes": 73,
      "first_line": 239,
      "git_blob": "440b0351e892f391882e7389073517eacdabb2bb",
      "mode": 420,
      "sha256": "5f72d67a27c5815dcfd3811d7fcec48e1857fe00cdb936415a54deadf142028a",
      "text": "#define bitmap_size(nbits)\t(ALIGN(nbits, BITS_PER_LONG) / BITS_PER_BYTE)\n",
      "upstream_path": "include/linux/bitmap.h"
    },
    {
      "bytes": 43,
      "first_line": 49,
      "git_blob": "8dd55136b4a786ff615b1a00d52da7ea35dd7d44",
      "mode": 420,
      "sha256": "39fcc528424348215e6dabdc4684c1c53497725d63e28d81f5dcfd083bf9500c",
      "text": "#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP\n",
      "upstream_path": "include/linux/math.h"
    },
    {
      "bytes": 60,
      "first_line": 51,
      "git_blob": "543265e57a7d842f7944f5581769bf1ad8cefdce",
      "mode": 420,
      "sha256": "c0ee4615033348a7a630fdbeb9be51e18a7b5567c69a427eaca7f7b6e8df0b1e",
      "text": "#define __KERNEL_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))\n",
      "upstream_path": "include/uapi/linux/const.h"
    },
    {
      "bytes": 23,
      "first_line": 10,
      "git_blob": "a50906442665cfb9cf9fe5c31b5a7b5801f04abd",
      "mode": 420,
      "sha256": "2e743f3b13950bfe1e6bee4e37b65f21479547e107cb6eabfdfe4d196cb6d953",
      "text": "#define UINT_MAX\t(~0U)\n",
      "upstream_path": "include/vdso/limits.h"
    },
    {
      "bytes": 73,
      "first_line": 11,
      "git_blob": "fc76272c276d9e3b4cca6edd5715841f346a37ce",
      "mode": 420,
      "sha256": "1ea243f410bc0597ec692f54b3554c7da69153ce373fe8d70c7902502ae9c16d",
      "text": "#define BITS_TO_LONGS(nr)\t__KERNEL_DIV_ROUND_UP(nr, BITS_PER_TYPE(long))\n",
      "upstream_path": "include/linux/bitops.h"
    },
    {
      "bytes": 46,
      "first_line": 8,
      "git_blob": "beb974ca89762591b93a68304505d2909cbdb0bd",
      "mode": 420,
      "sha256": "52bb5d0a5ca124cf0c26bb71e3ac8c5224daa4dbf3a041d02f28cda069b21d90",
      "text": "#define ALIGN(x, a)\t\t__ALIGN_KERNEL((x), (a))\n",
      "upstream_path": "include/vdso/align.h"
    },
    {
      "bytes": 42,
      "first_line": 26,
      "git_blob": "2c5711a2e225ee13df46b874d4384d34ee6c7b3f",
      "mode": 420,
      "sha256": "c52371d89f5c699e8366b35f9874a0e84f750453c8234c05e8d3e103add3280b",
      "text": "#define\tEINVAL\t\t22\t/* Invalid argument */\n",
      "upstream_path": "include/uapi/asm-generic/errno-base.h"
    },
    {
      "bytes": 109,
      "first_line": 44,
      "git_blob": "dfff1006c5ef8398a63eb43474c7dd742b6219ea",
      "mode": 420,
      "sha256": "7a46d7baeb5b5baa6d6f24dc3ef2785c4514a609e71a95e1884b3c5a002b23ed",
      "text": "#define small_const_nbits(nbits) \\\n\t(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)\n",
      "upstream_path": "include/asm-generic/bitsperlong.h"
    },
    {
      "bytes": 77,
      "first_line": 48,
      "git_blob": "fd4c3d65b1116af88b2b428522fbae9bfc7a07b8",
      "mode": 420,
      "sha256": "ada9fec85ac677be60f6943af151e97e7c6963005c80dc39a2e6e4a4281b2f15",
      "text": "#define __ALIGN_KERNEL(x, a)\t\t__ALIGN_KERNEL_MASK(x, (__typeof__(x))(a) - 1)\n",
      "upstream_path": "include/uapi/linux/const.h"
    },
    {
      "bytes": 64,
      "first_line": 49,
      "git_blob": "c6a7687409aeac4ef82a7f8db38a63decf32ddfd",
      "mode": 420,
      "sha256": "9b39a451170eaa6d553dda8e73a1b5a49439be9f3ba9d61589b87732449c9c9f",
      "text": "#define __ALIGN_KERNEL_MASK(x, mask)\t(((x) + (mask)) & ~(mask))\n",
      "upstream_path": "include/uapi/linux/const.h"
    },
    {
      "bytes": 25,
      "first_line": 12,
      "git_blob": "03b05dcdc7a1d3ae23bce50b5668467ab2c5dec2",
      "mode": 420,
      "sha256": "3b3f26306e090cd3488befd944b5c961e1ca589ca5d66f39b3358622b3115c08",
      "text": "#define BITS_PER_BYTE\t\t8\n",
      "upstream_path": "include/linux/bits.h"
    },
    {
      "bytes": 28,
      "first_line": 27,
      "git_blob": "09be46ce71e17e3842898c8077247f13491d2229",
      "mode": 420,
      "sha256": "1ea6cb11b7ad6518162571d98bf5e3fb4ecdfcb104e0690e759f2c9a0678e095",
      "text": "typedef unsigned int __u32;\n",
      "upstream_path": "include/uapi/asm-generic/int-ll64.h"
    },
    {
      "bytes": 19,
      "first_line": 21,
      "git_blob": "4c145009909e1ed950423e175ba8eb2779c98d1a",
      "mode": 420,
      "sha256": "12655a3619719455674e482735b80138fe9deeb919ca6bcacdde39396d624fdb",
      "text": "typedef __u32 u32;\n",
      "upstream_path": "include/asm-generic/int-ll64.h"
    },
    {
      "bytes": 149,
      "first_line": 603,
      "git_blob": "18df684ab420bf656a2e45826fd57d62d84868f0",
      "mode": 420,
      "sha256": "8d6eeb54ed4a856d9862546f451c062c9f81e4f45acdf71d51f06ff8a548e93a",
      "text": "void *memcpy(void *dest, const void *src, size_t count)\n{\n\tchar *tmp = dest;\n\tconst char *s = src;\n\n\twhile (count--)\n\t\t*tmp++ = *s++;\n\treturn dest;\n}",
      "upstream_path": "lib/string.c"
    }
  ],
  "exact_source_notes": [
    "On BITS_PER_LONG==32 both names are macros into bitmap_copy_clear_tail; input/output each require ceil(nbits/32)*4 bytes and clear the logical last-word tail.",
    "On BITS_PER_LONG==64 bitmap_from_arr32 reads ceil(nbits/32) u32 elements and writes ceil(nbits/64) unsigned-long words; an odd last u32 is zero extended and bits beyond nbits are cleared.",
    "On BITS_PER_LONG==64 bitmap_to_arr32 requires complete unsigned-long source words but writes only ceil(nbits/32) u32 elements. Its tail condition is nbits%64, with final mask UINT_MAX >> ((-nbits)&31); at nbits%32==0 that mask is all ones.",
    "The header warns that replacing the 64-bit definitions with bitmap_copy_clear_tail can access outside the shorter u32 array. Input/output extents remain direction-specific.",
    "The wrapper caps each view at 4096 bytes, normalizes low32 nbits, handles zero without data access and rejects nonzero counts above 32768 before rounding. Unsafe u32 rounding overflow inputs outside this domain are not represented as C-equivalent calls.",
    "Each numeric u32/unsigned-long word is explicitly little-endian serialized, not a raw host-endian C ABI or an executed 32-bit ABI. Overlapping source/output ownership is excluded."
  ],
  "files": [
    {
      "bytes": 31839,
      "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bitmap.h",
      "mode": 420,
      "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
      "upstream_path": "include/linux/bitmap.h"
    },
    {
      "bytes": 139,
      "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/align.h",
      "mode": 420,
      "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
      "upstream_path": "include/linux/align.h"
    },
    {
      "bytes": 551,
      "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/align.h",
      "mode": 420,
      "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
      "upstream_path": "include/vdso/align.h"
    },
    {
      "bytes": 196,
      "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/const.h",
      "mode": 420,
      "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
      "upstream_path": "include/vdso/const.h"
    },
    {
      "bytes": 2185,
      "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/const.h",
      "mode": 420,
      "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
      "upstream_path": "include/uapi/linux/const.h"
    },
    {
      "bytes": 100,
      "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/const.h",
      "mode": 420,
      "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
      "upstream_path": "include/linux/const.h"
    },
    {
      "bytes": 1466,
      "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/asm-generic/bitsperlong.h",
      "mode": 420,
      "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
      "upstream_path": "include/asm-generic/bitsperlong.h"
    },
    {
      "bytes": 321,
      "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "mode": 420,
      "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
      "upstream_path": "arch/x86/include/uapi/asm/bitsperlong.h"
    },
    {
      "bytes": 1107,
      "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/bitsperlong.h",
      "mode": 420,
      "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
      "upstream_path": "include/uapi/asm-generic/bitsperlong.h"
    },
    {
      "bytes": 2901,
      "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bits.h",
      "mode": 420,
      "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
      "upstream_path": "include/linux/bits.h"
    },
    {
      "bytes": 10494,
      "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/bitops.h",
      "mode": 420,
      "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
      "upstream_path": "include/linux/bitops.h"
    },
    {
      "bytes": 19201,
      "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/string.h",
      "mode": 420,
      "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
      "upstream_path": "include/linux/string.h"
    },
    {
      "bytes": 18566,
      "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/lib/string.c",
      "mode": 420,
      "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
      "upstream_path": "lib/string.c"
    },
    {
      "bytes": 7039,
      "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/types.h",
      "mode": 420,
      "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
      "upstream_path": "include/linux/types.h"
    },
    {
      "bytes": 863,
      "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/asm-generic/int-ll64.h",
      "mode": 420,
      "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
      "upstream_path": "include/asm-generic/int-ll64.h"
    },
    {
      "bytes": 879,
      "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/int-ll64.h",
      "mode": 420,
      "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
      "upstream_path": "include/uapi/asm-generic/int-ll64.h"
    },
    {
      "bytes": 248,
      "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/types.h",
      "mode": 420,
      "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
      "upstream_path": "include/uapi/asm-generic/types.h"
    },
    {
      "bytes": 2035,
      "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/types.h",
      "mode": 420,
      "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
      "upstream_path": "include/uapi/linux/types.h"
    },
    {
      "bytes": 1481,
      "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/errno.h",
      "mode": 420,
      "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
      "upstream_path": "include/linux/errno.h"
    },
    {
      "bytes": 23,
      "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/linux/errno.h",
      "mode": 420,
      "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
      "upstream_path": "include/uapi/linux/errno.h"
    },
    {
      "bytes": 1612,
      "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/errno-base.h",
      "mode": 420,
      "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
      "upstream_path": "include/uapi/asm-generic/errno-base.h"
    },
    {
      "bytes": 5826,
      "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/uapi/asm-generic/errno.h",
      "mode": 420,
      "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
      "upstream_path": "include/uapi/asm-generic/errno.h"
    },
    {
      "bytes": 27989,
      "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/lib/bitmap.c",
      "mode": 420,
      "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
      "upstream_path": "lib/bitmap.c"
    },
    {
      "bytes": 6091,
      "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/math.h",
      "mode": 420,
      "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
      "upstream_path": "include/linux/math.h"
    },
    {
      "bytes": 809,
      "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/linux/limits.h",
      "mode": 420,
      "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33",
      "upstream_path": "include/linux/limits.h"
    },
    {
      "bytes": 564,
      "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
      "local_path": "tests/linux_reference/bitmap_arr32_locked/include/vdso/limits.h",
      "mode": 420,
      "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544",
      "upstream_path": "include/vdso/limits.h"
    }
  ],
  "repository": "https://github.com/gregkh/linux",
  "schema": "heptakernel.native-linux-bitmap-arr32-source-lock.v1",
  "scope": "Four bounded captured-byte bitmap/arr32 conversion exports, unsigned-long value widths 32/64 and unsigned-int low32 nbits; disjoint source/output roots and explicit little-endian numeric serialization.",
  "selected_functions": [
    "bitmap_from_arr32",
    "bitmap_to_arr32",
    "bitmap_copy_clear_tail",
    "bitmap_copy"
  ]
}
'''

def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(data):
    require(type(data) is bytes, "raw complete bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}


def read_pin(row):
    path = ROOT / row["path"]
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and (st.st_mode & 0o777) == row["mode"],
            "regular pinned mode: " + row["path"])
    data = path.read_bytes()
    require(identity(data) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
            "complete pinned bytes: " + row["path"])
    return data


def source_paths():
    return tuple(ROOT / path for path in sorted(set(CORE_PATHS) | {r["path"] for r in PINS}))


def derive_source():
    return PUBLIC_SOURCE.encode("ascii")


def abi_contract():
    return json.loads(ABI_BYTES)


def lexical_counts(source):
    text = source.decode("ascii")
    require(text.endswith("\n") and "\n\n" not in text, "exact HIA line grammar")
    functions = {}
    active = None
    for line in text.splitlines():
        if line.startswith("fn "):
            require(active is None, "closed function")
            active = re.fullmatch(r"fn ([A-Za-z_][A-Za-z_0-9]*)\(.*", line).group(1)
            require(active not in functions, "unique function")
            functions[active] = set()
        elif line == "end":
            require(active is not None, "matched end")
            active = None
        elif line.startswith("block "):
            require(active is not None, "block belongs to function")
            fields = line[line.index("(") + 1:-1]
            names = [item.split(":")[0] for item in fields.split(",")] if fields else []
            require(len(names) == len(set(names)), "unique block names")
            require(functions[active].isdisjoint(names), "function-wide block SSA")
            functions[active].update(names)
        else:
            match = re.match(r"  ([A-Za-z_][A-Za-z_0-9]*):(?:u64|usize|u8|bool) = ", line)
            if match:
                require(active is not None and match.group(1) not in functions[active],
                        "function-wide instruction SSA")
                functions[active].add(match.group(1))
    require(active is None and tuple(functions) == EXPORTS, "exact four-function scope")
    counts = {"functions": len(functions),
              "blocks": sum(line.startswith("block ") for line in text.splitlines()),
              "instructions": sum(line.startswith("  ") for line in text.splitlines())}
    require(counts == {"functions": 4, "blocks": 48, "instructions": 278},
            "complete source counts")
    return counts


def check():
    for row in PINS:
        read_pin(row)
    lock = (ROOT / LINUX_LOCK).read_bytes()
    require(lock == LINUX_LOCK_BYTES.encode("ascii"), "whole Linux lock")
    data = (ROOT / SOURCE).read_bytes()
    require(data == derive_source(), "exact generated HIA")
    counts = lexical_counts(data)
    contract = abi_contract()
    require(contract["source_identity"] == identity(data), "HIA identity in ABI")
    require(contract["source_counts"] == counts, "ABI source counts")
    require((ROOT / ABI).read_bytes() == ABI_BYTES.encode("ascii"), "exact generated ABI")
    compiler = json.loads(read_pin(next(r for r in PINS if r["path"].endswith("hia-link-disjoint-toolchain-lock.json"))))
    require(compiler["profile"] == contract["profile"] and not compiler["alloc_allowed_in_link_profile"],
            "original ordinary Disjoint profile")
    require(all(counts[key] <= compiler["link_payload_limits"][key]
                for key in ("functions", "blocks", "instructions")), "original payload limits")
    return {"status": "PASS", "source": identity(data), "counts": counts,
            "function_wide_ssa_unique": True, "pinned_data_files": len(PINS),
            "compiler_invocations": 0, "decoder_invocations": 0, "gate_calls": 0,
            "native_loads": 0, "native_calls": 0, "guest_executions": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        for row in PINS:
            read_pin(row)
        require((ROOT / LINUX_LOCK).read_bytes() == LINUX_LOCK_BYTES.encode("ascii"),
                "locked selected Linux files")
        for relative, data in ((SOURCE, derive_source()), (ABI, ABI_BYTES.encode("ascii"))):
            path = ROOT / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o644)
    print(json.dumps(check(), sort_keys=True))


if __name__ == "__main__":
    main()
