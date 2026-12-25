#!/usr/bin/env python3
"""Deterministic bounded Linux bitmap arr64 HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_arr64_v1.hepta"
ABI = "compatibility/native-linux-bitmap-arr64-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-arr64-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_from_arr64_32_v1","native_linux_bitmap_to_arr64_32_v1","native_linux_bitmap_from_arr64_64_v1","native_linux_bitmap_to_arr64_64_v1",)
CORE_PATHS = (
    "src/linux_bitmap_arr64_v1.hepta",
    "compatibility/native-linux-bitmap-arr64-v1-abi.json",
    "compatibility/native-linux-bitmap-arr64-v1-linux-source-lock.json",
    "tools/author_linux_bitmap_arr64_v1.py",
    "tests/linux_bitmap_arr64_v1_reference.py",
    "tests/linux_bitmap_arr64_v1_cases.py",
    "tests/linux_bitmap_arr64_v1_text.py",
    "tests/test_linux_bitmap_arr64_v1.py",
    "docs/native-linux-bitmap-arr64-v1.md",
    "tests/fixtures/linux_bitmap_arr64_v1/hia-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr64_v1/reference-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr64_v1/cases-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr64_v1/typed-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr64_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr64_v1/controls-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr64_v1/abi-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr64_v1/lock-whole-inverse.json",
    "tests/fixtures/linux_bitmap_arr64_v1/doc-whole-inverse.json",
)

PINS = json.loads(r'''[
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 139,
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/align.h",
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
  },
  {
    "bytes": 551,
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/align.h",
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
  },
  {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/const.h",
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 19201,
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/string.h",
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  },
  {
    "bytes": 18566,
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/lib/string.c",
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 27989,
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/lib/bitmap.c",
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
  },
  {
    "bytes": 6091,
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/math.h",
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
  },
  {
    "bytes": 809,
    "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/limits.h",
    "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33"
  },
  {
    "bytes": 564,
    "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/limits.h",
    "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544"
  },
  {
    "bytes": 20051,
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/overflow.h",
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  },
  {
    "bytes": 13352,
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/compiler.h",
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7"
  },
  {
    "bytes": 3184,
    "git_blob": "d3dc5dc5f916ff4ecc2db640b253d2e6cdccb373",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/build_bug.h",
    "sha256": "b07d5766598af42aa57e398e9ceb89ee8f73da6efac2b81192426ebf43f46ec9"
  },
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 19074,
    "git_blob": "bed52b1611b08c985900c6ff634682eea5b43703",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/hia-parent.hepta.txt",
    "sha256": "308473021259b2ba8dc93bebb68417765c208d0a5a6ad983d51a1789059db9bf"
  },
  {
    "bytes": 2818,
    "git_blob": "d52109ab9c41596f243a2f301aa9dcebf0a4a885",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/reference-parent.py.txt",
    "sha256": "1a7097f338cc7181fbdd41ccd2af215decedcd7cc5848443ef5dc821a70cb6a4"
  },
  {
    "bytes": 2368,
    "git_blob": "14470fe4956b0a37f861687f158355596d5b971b",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/cases-parent.py.txt",
    "sha256": "d07403d948d1a4625814c684ed36af25f00578bfc14521d5ec83f6815c869188"
  },
  {
    "bytes": 17650,
    "git_blob": "eef605bdb61ffdd34ef6cdcbb89b67aec68d5dc1",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/typed-parent.py.txt",
    "sha256": "ed30784365d4d8bff435c0b384ba05ccd633a25d97a3cefcddf01a98e1b55f0b"
  },
  {
    "bytes": 64643,
    "git_blob": "8b06a0ea2cfbbfe883d6f59dd266231d8f0b3a66",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/author-parent.py.txt",
    "sha256": "502eedee7453873bccedb01f5d3867b7a582964f69978741d58f951c66ea234f"
  },
  {
    "bytes": 219022,
    "git_blob": "4aa07e13e14c0c8df9a57881f6e1d8f4d2dd7166",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/controls-parent.py.txt",
    "sha256": "b0626cf886cbf51e6dd9a7ee7fa630028f0f693a6aa73f6427a016a9410076ee"
  },
  {
    "bytes": 6870,
    "git_blob": "897c84f7529f609dcd1766ad2835686221e4b7e9",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/abi-parent.json.txt",
    "sha256": "71356956df5a29de05c45000060c5325ec90a88b1f78b8bc8f0c91a28dae4e3b"
  },
  {
    "bytes": 21707,
    "git_blob": "6a45bf760f309b644bda2377b123019ebcf7b89c",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/lock-parent.json.txt",
    "sha256": "609e652d1cd8fd1749e6225fa06abff5a9a3e5a12922f4cc8f7d1585b58fbcb9"
  },
  {
    "bytes": 9758,
    "git_blob": "c374dab74e5fddfba973cc3101cd9f1b33d5de87",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/doc-parent.md.txt",
    "sha256": "07f56801e4540cade36f2ba51c1efbb9eb60af50260b30a9a637786451275fb3"
  },
  {
    "bytes": 33641,
    "git_blob": "d38bd90bf426e6c3457724251f28f5e28bc0e858",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_arr64_v1/literal-goldens.py.txt",
    "sha256": "aa0e4d05a1603ca50183d62a29e66a93db7e1407e5a1a21c5d5946b8011bc86e"
  }
]''')
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_from_arr64_32_v1,native_linux_bitmap_to_arr64_32_v1,native_linux_bitmap_from_arr64_64_v1,native_linux_bitmap_to_arr64_64_v1)\nfn native_linux_bitmap_from_arr64_32_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_arr:u64 = const() {\"value\":6}\n  ex_arr_last:u64 = int.shr.checked(ex_last,ex_log_arr)\n  ex_halfwords:u64 = int.add.wrap(ex_arr_last,ex_one)\n  ex_log_arr_bytes:u64 = const() {\"value\":3}\n  ex_arr:u64 = int.shl.checked(ex_halfwords,ex_log_arr_bytes)\n  ex_log_bitmap:u64 = const() {\"value\":5}\n  ex_bitmap_last:u64 = int.shr.checked(ex_last,ex_log_bitmap)\n  ex_words:u64 = int.add.wrap(ex_bitmap_last,ex_one)\n  ex_log_bitmap_bytes:u64 = const() {\"value\":2}\n  ex_bitmap:u64 = int.shl.checked(ex_words,ex_log_bitmap_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_bitmap)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_last,ex_arr,ex_bitmap) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_last:u64,se_input:u64,se_output:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_input)\n  branch se_enough initialize(se_source,se_destination,se_last,se_output) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_last:u64,in_output:u64)\n  in_log_byte:u64 = const() {\"value\":3}\n  in_last_byte64:u64 = int.shr.checked(in_last,in_log_byte)\n  in_last_byte:usize = int.cast(in_last_byte64) {\"mode\":\"wrap\"}\n  in_bit_mask:u64 = const() {\"value\":7}\n  in_tail_index:u64 = bit.and(in_last,in_bit_mask)\n  in_one64:u64 = const() {\"value\":1}\n  in_kept:u64 = int.add.wrap(in_tail_index,in_one64)\n  in_mask_hi:u64 = int.shl.checked(in_one64,in_kept)\n  in_mask:u64 = int.sub.wrap(in_mask_hi,in_one64)\n  in_zero:usize = const() {\"value\":0}\n  in_one:usize = const() {\"value\":1}\n  in_limit:usize = int.cast(in_output) {\"mode\":\"wrap\"}\n  in_prefix:bool = compare.lt(in_zero,in_last_byte)\n  branch in_prefix copy(in_source,in_destination,in_zero,in_last_byte,in_limit,in_one,in_mask) tail(in_source,in_destination,in_last_byte,in_limit,in_one,in_mask)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_last:usize,co_limit:usize,co_one:usize,co_mask:u64)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_last)\n  branch co_more copy(co_source,co_destination,co_next,co_last,co_limit,co_one,co_mask) tail(co_source,co_destination,co_last,co_limit,co_one,co_mask)\nblock tail(ta_source:readbuf,ta_destination:mutbuf,ta_at:usize,ta_limit:usize,ta_one:usize,ta_mask:u64)\n  ta_value:u8 = buffer.load(ta_source,ta_at)\n  ta_wide:u64 = int.cast(ta_value) {\"mode\":\"wrap\"}\n  ta_masked:u64 = bit.and(ta_wide,ta_mask)\n  ta_byte:u8 = int.cast(ta_masked) {\"mode\":\"wrap\"}\n  _ = buffer.store(ta_destination,ta_at,ta_byte)\n  ta_next:usize = int.add.wrap(ta_at,ta_one)\n  ta_zero:u8 = const() {\"value\":0}\n  ta_more:bool = compare.lt(ta_next,ta_limit)\n  branch ta_more zero_pad(ta_destination,ta_next,ta_limit,ta_one,ta_zero) success()\nblock zero_pad(ze_destination:mutbuf,ze_at:usize,ze_limit:usize,ze_one:usize,ze_zero:u8)\n  _ = buffer.store(ze_destination,ze_at,ze_zero)\n  ze_next:usize = int.add.wrap(ze_at,ze_one)\n  ze_more:bool = compare.lt(ze_next,ze_limit)\n  branch ze_more zero_pad(ze_destination,ze_next,ze_limit,ze_one,ze_zero) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_to_arr64_32_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_arr:u64 = const() {\"value\":6}\n  ex_arr_last:u64 = int.shr.checked(ex_last,ex_log_arr)\n  ex_halfwords:u64 = int.add.wrap(ex_arr_last,ex_one)\n  ex_log_arr_bytes:u64 = const() {\"value\":3}\n  ex_arr:u64 = int.shl.checked(ex_halfwords,ex_log_arr_bytes)\n  ex_log_bitmap:u64 = const() {\"value\":5}\n  ex_bitmap_last:u64 = int.shr.checked(ex_last,ex_log_bitmap)\n  ex_words:u64 = int.add.wrap(ex_bitmap_last,ex_one)\n  ex_log_bitmap_bytes:u64 = const() {\"value\":2}\n  ex_bitmap:u64 = int.shl.checked(ex_words,ex_log_bitmap_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_arr)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_last,ex_bitmap,ex_arr) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_last:u64,se_input:u64,se_output:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_input)\n  branch se_enough initialize(se_source,se_destination,se_last,se_output) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_last:u64,in_output:u64)\n  in_log_byte:u64 = const() {\"value\":3}\n  in_last_byte64:u64 = int.shr.checked(in_last,in_log_byte)\n  in_last_byte:usize = int.cast(in_last_byte64) {\"mode\":\"wrap\"}\n  in_bit_mask:u64 = const() {\"value\":7}\n  in_tail_index:u64 = bit.and(in_last,in_bit_mask)\n  in_one64:u64 = const() {\"value\":1}\n  in_kept:u64 = int.add.wrap(in_tail_index,in_one64)\n  in_mask_hi:u64 = int.shl.checked(in_one64,in_kept)\n  in_mask:u64 = int.sub.wrap(in_mask_hi,in_one64)\n  in_zero:usize = const() {\"value\":0}\n  in_one:usize = const() {\"value\":1}\n  in_limit:usize = int.cast(in_output) {\"mode\":\"wrap\"}\n  in_prefix:bool = compare.lt(in_zero,in_last_byte)\n  branch in_prefix copy(in_source,in_destination,in_zero,in_last_byte,in_limit,in_one,in_mask) tail(in_source,in_destination,in_last_byte,in_limit,in_one,in_mask)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_last:usize,co_limit:usize,co_one:usize,co_mask:u64)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_last)\n  branch co_more copy(co_source,co_destination,co_next,co_last,co_limit,co_one,co_mask) tail(co_source,co_destination,co_last,co_limit,co_one,co_mask)\nblock tail(ta_source:readbuf,ta_destination:mutbuf,ta_at:usize,ta_limit:usize,ta_one:usize,ta_mask:u64)\n  ta_value:u8 = buffer.load(ta_source,ta_at)\n  ta_wide:u64 = int.cast(ta_value) {\"mode\":\"wrap\"}\n  ta_masked:u64 = bit.and(ta_wide,ta_mask)\n  ta_byte:u8 = int.cast(ta_masked) {\"mode\":\"wrap\"}\n  _ = buffer.store(ta_destination,ta_at,ta_byte)\n  ta_next:usize = int.add.wrap(ta_at,ta_one)\n  ta_zero:u8 = const() {\"value\":0}\n  ta_more:bool = compare.lt(ta_next,ta_limit)\n  branch ta_more zero_pad(ta_destination,ta_next,ta_limit,ta_one,ta_zero) success()\nblock zero_pad(ze_destination:mutbuf,ze_at:usize,ze_limit:usize,ze_one:usize,ze_zero:u8)\n  _ = buffer.store(ze_destination,ze_at,ze_zero)\n  ze_next:usize = int.add.wrap(ze_at,ze_one)\n  ze_more:bool = compare.lt(ze_next,ze_limit)\n  branch ze_more zero_pad(ze_destination,ze_next,ze_limit,ze_one,ze_zero) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_from_arr64_64_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_arr:u64 = const() {\"value\":6}\n  ex_arr_last:u64 = int.shr.checked(ex_last,ex_log_arr)\n  ex_halfwords:u64 = int.add.wrap(ex_arr_last,ex_one)\n  ex_log_arr_bytes:u64 = const() {\"value\":3}\n  ex_arr:u64 = int.shl.checked(ex_halfwords,ex_log_arr_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_arr)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_last,ex_arr,ex_arr) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_last:u64,se_input:u64,se_output:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_input)\n  branch se_enough initialize(se_source,se_destination,se_last,se_output) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_last:u64,in_output:u64)\n  in_log_byte:u64 = const() {\"value\":3}\n  in_last_byte64:u64 = int.shr.checked(in_last,in_log_byte)\n  in_last_byte:usize = int.cast(in_last_byte64) {\"mode\":\"wrap\"}\n  in_bit_mask:u64 = const() {\"value\":7}\n  in_tail_index:u64 = bit.and(in_last,in_bit_mask)\n  in_one64:u64 = const() {\"value\":1}\n  in_kept:u64 = int.add.wrap(in_tail_index,in_one64)\n  in_mask_hi:u64 = int.shl.checked(in_one64,in_kept)\n  in_mask:u64 = int.sub.wrap(in_mask_hi,in_one64)\n  in_zero:usize = const() {\"value\":0}\n  in_one:usize = const() {\"value\":1}\n  in_limit:usize = int.cast(in_output) {\"mode\":\"wrap\"}\n  in_prefix:bool = compare.lt(in_zero,in_last_byte)\n  branch in_prefix copy(in_source,in_destination,in_zero,in_last_byte,in_limit,in_one,in_mask) tail(in_source,in_destination,in_last_byte,in_limit,in_one,in_mask)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_last:usize,co_limit:usize,co_one:usize,co_mask:u64)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_last)\n  branch co_more copy(co_source,co_destination,co_next,co_last,co_limit,co_one,co_mask) tail(co_source,co_destination,co_last,co_limit,co_one,co_mask)\nblock tail(ta_source:readbuf,ta_destination:mutbuf,ta_at:usize,ta_limit:usize,ta_one:usize,ta_mask:u64)\n  ta_value:u8 = buffer.load(ta_source,ta_at)\n  ta_wide:u64 = int.cast(ta_value) {\"mode\":\"wrap\"}\n  ta_masked:u64 = bit.and(ta_wide,ta_mask)\n  ta_byte:u8 = int.cast(ta_masked) {\"mode\":\"wrap\"}\n  _ = buffer.store(ta_destination,ta_at,ta_byte)\n  ta_next:usize = int.add.wrap(ta_at,ta_one)\n  ta_zero:u8 = const() {\"value\":0}\n  ta_more:bool = compare.lt(ta_next,ta_limit)\n  branch ta_more zero_pad(ta_destination,ta_next,ta_limit,ta_one,ta_zero) success()\nblock zero_pad(ze_destination:mutbuf,ze_at:usize,ze_limit:usize,ze_one:usize,ze_zero:u8)\n  _ = buffer.store(ze_destination,ze_at,ze_zero)\n  ze_next:usize = int.add.wrap(ze_at,ze_one)\n  ze_more:bool = compare.lt(ze_next,ze_limit)\n  branch ze_more zero_pad(ze_destination,ze_next,ze_limit,ze_one,ze_zero) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\nfn native_linux_bitmap_to_arr64_64_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n  st_length:usize = buffer.len(destination)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid capture_source(captured,destination,raw_nbits) invalid()\nblock capture_source(cp_source:readbuf,cp_destination:mutbuf,cp_count:u64)\n  cp_length:usize = buffer.len(cp_source)\n  cp_cap:usize = const() {\"value\":4096}\n  cp_valid:bool = compare.le(cp_length,cp_cap)\n  branch cp_valid normalize(cp_source,cp_destination,cp_count) invalid()\nblock normalize(no_source:readbuf,no_destination:mutbuf,no_count:u64)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_nbits:u64 = bit.and(no_count,no_mask)\n  no_zero:u64 = const() {\"value\":0}\n  no_empty:bool = compare.eq(no_nbits,no_zero)\n  branch no_empty success() bound(no_source,no_destination,no_nbits)\nblock bound(bo_source:readbuf,bo_destination:mutbuf,bo_count:u64)\n  bo_limit:u64 = const() {\"value\":32768}\n  bo_valid:bool = compare.le(bo_count,bo_limit)\n  branch bo_valid extent(bo_source,bo_destination,bo_count) invalid()\nblock extent(ex_source:readbuf,ex_destination:mutbuf,ex_count:u64)\n  ex_one:u64 = const() {\"value\":1}\n  ex_last:u64 = int.sub.wrap(ex_count,ex_one)\n  ex_log_arr:u64 = const() {\"value\":6}\n  ex_arr_last:u64 = int.shr.checked(ex_last,ex_log_arr)\n  ex_halfwords:u64 = int.add.wrap(ex_arr_last,ex_one)\n  ex_log_arr_bytes:u64 = const() {\"value\":3}\n  ex_arr:u64 = int.shl.checked(ex_halfwords,ex_log_arr_bytes)\n  ex_length:usize = buffer.len(ex_destination)\n  ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}\n  ex_enough:bool = compare.ge(ex_length64,ex_arr)\n  branch ex_enough source_extent(ex_source,ex_destination,ex_last,ex_arr,ex_arr) invalid()\nblock source_extent(se_source:readbuf,se_destination:mutbuf,se_last:u64,se_input:u64,se_output:u64)\n  se_length:usize = buffer.len(se_source)\n  se_length64:u64 = int.cast(se_length) {\"mode\":\"wrap\"}\n  se_enough:bool = compare.ge(se_length64,se_input)\n  branch se_enough initialize(se_source,se_destination,se_last,se_output) invalid()\nblock initialize(in_source:readbuf,in_destination:mutbuf,in_last:u64,in_output:u64)\n  in_log_byte:u64 = const() {\"value\":3}\n  in_last_byte64:u64 = int.shr.checked(in_last,in_log_byte)\n  in_last_byte:usize = int.cast(in_last_byte64) {\"mode\":\"wrap\"}\n  in_bit_mask:u64 = const() {\"value\":7}\n  in_tail_index:u64 = bit.and(in_last,in_bit_mask)\n  in_one64:u64 = const() {\"value\":1}\n  in_kept:u64 = int.add.wrap(in_tail_index,in_one64)\n  in_mask_hi:u64 = int.shl.checked(in_one64,in_kept)\n  in_mask:u64 = int.sub.wrap(in_mask_hi,in_one64)\n  in_zero:usize = const() {\"value\":0}\n  in_one:usize = const() {\"value\":1}\n  in_limit:usize = int.cast(in_output) {\"mode\":\"wrap\"}\n  in_prefix:bool = compare.lt(in_zero,in_last_byte)\n  branch in_prefix copy(in_source,in_destination,in_zero,in_last_byte,in_limit,in_one,in_mask) tail(in_source,in_destination,in_last_byte,in_limit,in_one,in_mask)\nblock copy(co_source:readbuf,co_destination:mutbuf,co_at:usize,co_last:usize,co_limit:usize,co_one:usize,co_mask:u64)\n  co_value:u8 = buffer.load(co_source,co_at)\n  _ = buffer.store(co_destination,co_at,co_value)\n  co_next:usize = int.add.wrap(co_at,co_one)\n  co_more:bool = compare.lt(co_next,co_last)\n  branch co_more copy(co_source,co_destination,co_next,co_last,co_limit,co_one,co_mask) tail(co_source,co_destination,co_last,co_limit,co_one,co_mask)\nblock tail(ta_source:readbuf,ta_destination:mutbuf,ta_at:usize,ta_limit:usize,ta_one:usize,ta_mask:u64)\n  ta_value:u8 = buffer.load(ta_source,ta_at)\n  ta_wide:u64 = int.cast(ta_value) {\"mode\":\"wrap\"}\n  ta_masked:u64 = bit.and(ta_wide,ta_mask)\n  ta_byte:u8 = int.cast(ta_masked) {\"mode\":\"wrap\"}\n  _ = buffer.store(ta_destination,ta_at,ta_byte)\n  ta_next:usize = int.add.wrap(ta_at,ta_one)\n  ta_zero:u8 = const() {\"value\":0}\n  ta_more:bool = compare.lt(ta_next,ta_limit)\n  branch ta_more zero_pad(ta_destination,ta_next,ta_limit,ta_one,ta_zero) success()\nblock zero_pad(ze_destination:mutbuf,ze_at:usize,ze_limit:usize,ze_one:usize,ze_zero:u8)\n  _ = buffer.store(ze_destination,ze_at,ze_zero)\n  ze_next:usize = int.add.wrap(ze_at,ze_one)\n  ze_more:bool = compare.lt(ze_next,ze_limit)\n  branch ze_more zero_pad(ze_destination,ze_next,ze_limit,ze_one,ze_zero) success()\nblock success()\n  success_status:u64 = const() {\"value\":0}\n  ret(success_status)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\n"
ABI_BYTES = r'''{
  "admission_order": [
    "Validate resident byte views and exact u64 carrier; source/output roots are separate.",
    "Require destination length <=4096, then captured source length <=4096.",
    "Normalize low32 nbits; zero succeeds without data access.",
    "Require nonzero nbits<=32768 before subtracting one or rounding.",
    "Require the complete direction-specific destination extent, then complete source extent.",
    "Preserve the logical bits and zero all destination padding through its complete word boundary; keep all suffix and guard bytes unchanged."
  ],
  "compiler_list_limits": {
    "actual_max_physical": 9,
    "actual_max_typed": 7,
    "fixed_compiler_source_git_blob": "23502affa36632f440ba2b7fa624c87863a9b0b6",
    "physical_jump_arguments": 16,
    "physical_parameters": 16,
    "typed_jump_arguments": 16,
    "typed_parameters": 16
  },
  "default_runtime_integrated": false,
  "exact_cost": {
    "D": "complete destination byte extent",
    "V": "ceil(nbits/8) for admitted nonzero count",
    "empty": "15 instructions; 4 blocks; zero memory events",
    "max_blocks": 4104,
    "max_instructions32": 20536,
    "max_instructions64": 20531,
    "refusal_instructions": {
      "count_bound": 18,
      "destination_cap": 6,
      "short_destination32": 34,
      "short_destination64": 29,
      "short_source32": 38,
      "short_source64": 33,
      "source_cap": 10
    },
    "word32": "56+V+4*D instructions; D+8 blocks; V loads, D stores",
    "word64": "51+V+4*D instructions; D+8 blocks; V loads, D stores"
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
      "input_extent": "ceil(nbits/64)*8",
      "metadata_contract": 1,
      "name": "native_linux_bitmap_from_arr64_32_v1",
      "normalization": "raw_nbits modulo 2^32",
      "operation": "from_arr64",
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
      "name": "native_linux_bitmap_to_arr64_32_v1",
      "normalization": "raw_nbits modulo 2^32",
      "operation": "to_arr64",
      "output_argument_index": 1,
      "output_extent": "ceil(nbits/64)*8",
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
      "input_extent": "ceil(nbits/64)*8",
      "metadata_contract": 1,
      "name": "native_linux_bitmap_from_arr64_64_v1",
      "normalization": "raw_nbits modulo 2^32",
      "operation": "from_arr64",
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
      "name": "native_linux_bitmap_to_arr64_64_v1",
      "normalization": "raw_nbits modulo 2^32",
      "operation": "to_arr64",
      "output_argument_index": 1,
      "output_extent": "ceil(nbits/64)*8",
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
    "lock": "compatibility/native-linux-bitmap-arr64-v1-linux-source-lock.json"
  },
  "linux_source_lock": "compatibility/native-linux-bitmap-arr64-v1-linux-source-lock.json",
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
  "schema": "heptakernel.native-linux-bitmap-arr64-v1-abi.v1",
  "source": "src/linux_bitmap_arr64_v1.hepta",
  "source_counts": {
    "blocks": 48,
    "functions": 4,
    "instructions": 278
  },
  "source_identity": {
    "bytes": 19074,
    "git_blob": "5575677e82e43b0204b3f213b1e43ffa78b24a51",
    "sha256": "79c1a627053330bde8b5ef5be1e07fbd11ed1c6404e1c78ae07e1fa0db53978c"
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
    "The 32-bit C implementation reads/writes different u64-array and bitmap extents; the 64-bit header uses bitmap_copy_clear_tail. These distinct paths and extents remain explicit.",
    "Only nbits<=32768 after low32 normalization is represented: the 32-bit from_arr64 implementation uses signed int n, and arbitrary full-u32 C calls are outside this wrapper contract.",
    "The HIA loads only ceil(nbits/8) logical bytes after requiring complete word extents; it does not reproduce C source-load granularity or memory access traces.",
    "No compiler/profile/shared runner changes, bitmap allocation, cpumask integration or full-subsystem completion."
  ]
}
'''
LINUX_LOCK_BYTES = r'''{
  "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  "definitions": [
    {
      "bytes": 1462,
      "first_line": 848,
      "git_blob": "2273653c4ea1dd6ea8c288fa1ddde8f7b718f55b",
      "mode": 420,
      "sha256": "cdfd277f00af7181edbb49156d985ae97207e5d23d45b9f98272e4d3387b8719",
      "text": "#if BITS_PER_LONG == 32\n/**\n * bitmap_from_arr64 - copy the contents of u64 array of bits to bitmap\n *\t@bitmap: array of unsigned longs, the destination bitmap\n *\t@buf: array of u64 (in host byte order), the source bitmap\n *\t@nbits: number of bits in @bitmap\n */\nvoid bitmap_from_arr64(unsigned long *bitmap, const u64 *buf, unsigned int nbits)\n{\n\tint n;\n\n\tfor (n = nbits; n > 0; n -= 64) {\n\t\tu64 val = *buf++;\n\n\t\t*bitmap++ = val;\n\t\tif (n > 32)\n\t\t\t*bitmap++ = val >> 32;\n\t}\n\n\t/*\n\t * Clear tail bits in the last word beyond nbits.\n\t *\n\t * Negative index is OK because here we point to the word next\n\t * to the last word of the bitmap, except for nbits == 0, which\n\t * is tested implicitly.\n\t */\n\tif (nbits % BITS_PER_LONG)\n\t\tbitmap[-1] &= BITMAP_LAST_WORD_MASK(nbits);\n}\nEXPORT_SYMBOL(bitmap_from_arr64);\n\n/**\n * bitmap_to_arr64 - copy the contents of bitmap to a u64 array of bits\n *\t@buf: array of u64 (in host byte order), the dest bitmap\n *\t@bitmap: array of unsigned longs, the source bitmap\n *\t@nbits: number of bits in @bitmap\n */\nvoid bitmap_to_arr64(u64 *buf, const unsigned long *bitmap, unsigned int nbits)\n{\n\tconst unsigned long *end = bitmap + BITS_TO_LONGS(nbits);\n\n\twhile (bitmap < end) {\n\t\t*buf = *bitmap++;\n\t\tif (bitmap < end)\n\t\t\t*buf |= (u64)(*bitmap++) << 32;\n\t\tbuf++;\n\t}\n\n\t/* Clear tail bits in the last element of array beyond nbits. */\n\tif (nbits % 64)\n\t\tbuf[-1] &= GENMASK_ULL((nbits - 1) % 64, 0);\n}\nEXPORT_SYMBOL(bitmap_to_arr64);\n#endif\n",
      "upstream_path": "lib/bitmap.c"
    },
    {
      "bytes": 507,
      "first_line": 855,
      "git_blob": "5fcde3c36fa6e0385ad4c5e28fa45a7afbb7726f",
      "mode": 420,
      "sha256": "bcc9edaa832a93d2994bec2aaf1513e46579db9ce6cf0c9a34474a4ecbdc534c",
      "text": "void bitmap_from_arr64(unsigned long *bitmap, const u64 *buf, unsigned int nbits)\n{\n\tint n;\n\n\tfor (n = nbits; n > 0; n -= 64) {\n\t\tu64 val = *buf++;\n\n\t\t*bitmap++ = val;\n\t\tif (n > 32)\n\t\t\t*bitmap++ = val >> 32;\n\t}\n\n\t/*\n\t * Clear tail bits in the last word beyond nbits.\n\t *\n\t * Negative index is OK because here we point to the word next\n\t * to the last word of the bitmap, except for nbits == 0, which\n\t * is tested implicitly.\n\t */\n\tif (nbits % BITS_PER_LONG)\n\t\tbitmap[-1] &= BITMAP_LAST_WORD_MASK(nbits);\n}\n",
      "upstream_path": "lib/bitmap.c"
    },
    {
      "bytes": 386,
      "first_line": 885,
      "git_blob": "23af60005f91a55b782ae6ace8f8744fda64b77f",
      "mode": 420,
      "sha256": "011d6b887b6cf5b05b1c6d323522bb6d66da7bcd719d2c29a69243bd3287253a",
      "text": "void bitmap_to_arr64(u64 *buf, const unsigned long *bitmap, unsigned int nbits)\n{\n\tconst unsigned long *end = bitmap + BITS_TO_LONGS(nbits);\n\n\twhile (bitmap < end) {\n\t\t*buf = *bitmap++;\n\t\tif (bitmap < end)\n\t\t\t*buf |= (u64)(*bitmap++) << 32;\n\t\tbuf++;\n\t}\n\n\t/* Clear tail bits in the last element of array beyond nbits. */\n\tif (nbits % 64)\n\t\tbuf[-1] &= GENMASK_ULL((nbits - 1) % 64, 0);\n}\n",
      "upstream_path": "lib/bitmap.c"
    },
    {
      "bytes": 634,
      "first_line": 317,
      "git_blob": "927655950e258698d5813ff78c216db6b49793c0",
      "mode": 420,
      "sha256": "ed474968823806d470b3b6fbe9c81b4e24216370fd58587593962e8f499b938c",
      "text": "/*\n * On 64-bit systems bitmaps are represented as u64 arrays internally. So,\n * the conversion is not needed when copying data from/to arrays of u64.\n */\n#if BITS_PER_LONG == 32\nvoid bitmap_from_arr64(unsigned long *bitmap, const u64 *buf, unsigned int nbits);\nvoid bitmap_to_arr64(u64 *buf, const unsigned long *bitmap, unsigned int nbits);\n#else\n#define bitmap_from_arr64(bitmap, buf, nbits)\t\t\t\\\n\tbitmap_copy_clear_tail((unsigned long *)(bitmap), (const unsigned long *)(buf), (nbits))\n#define bitmap_to_arr64(buf, bitmap, nbits)\t\t\t\\\n\tbitmap_copy_clear_tail((unsigned long *)(buf), (const unsigned long *)(bitmap), (nbits))\n#endif\n",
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
    },
    {
      "bytes": 197,
      "first_line": 29,
      "git_blob": "0faaebd386bcf61bd0a97fc65c6b1a55d82e9848",
      "mode": 420,
      "sha256": "3f0769e2f7cf2f5ee950d178912e859216bfcaab294cab6b6fe13889e5d59cdc",
      "text": "#ifdef __GNUC__\n__extension__ typedef __signed__ long long __s64;\n__extension__ typedef unsigned long long __u64;\n#else\ntypedef __signed__ long long __s64;\ntypedef unsigned long long __u64;\n#endif\n",
      "upstream_path": "include/uapi/asm-generic/int-ll64.h"
    },
    {
      "bytes": 19,
      "first_line": 23,
      "git_blob": "4b2400e8af12fd59233ba092e5161ef4544db6e5",
      "mode": 420,
      "sha256": "76fe7cad35171449b64f6f82db0e8365ae0525e540a323454d40e275ed955c48",
      "text": "typedef __u64 u64;\n",
      "upstream_path": "include/asm-generic/int-ll64.h"
    },
    {
      "bytes": 59,
      "first_line": 13,
      "git_blob": "425dd28030cb8e01bae441d218db66cb48d89207",
      "mode": 420,
      "sha256": "4a173e1089abfc4ae6036a168201d3c078275a074b5fd1c0910b4be2de261e3f",
      "text": "#define BITS_PER_TYPE(type)\t(sizeof(type) * BITS_PER_BYTE)\n",
      "upstream_path": "include/linux/bits.h"
    },
    {
      "bytes": 75,
      "first_line": 34,
      "git_blob": "c9f7a9a77fb23c97ee94a6298b63ae97656ef9d3",
      "mode": 420,
      "sha256": "03cb77ad57b4d44d1a43612785cbcbbae580dc7f70443b4e418743925ef21c73",
      "text": "#define GENMASK_INPUT_CHECK(h, l) BUILD_BUG_ON_ZERO(const_true((l) > (h)))\n",
      "upstream_path": "include/linux/bits.h"
    },
    {
      "bytes": 284,
      "first_line": 46,
      "git_blob": "74409ed4f738ef917870d6b1fe51493f00e278b5",
      "mode": 420,
      "sha256": "6cbb90a6667f33f433daee9ffa753955940eb5df3d72dc04ec9c9ac8721c0f0f",
      "text": "#define GENMASK_TYPE(t, h, l)\t\t\t\t\t\\\n\t((t)(GENMASK_INPUT_CHECK(h, l) +\t\t\t\\\n\t     (type_max(t) << (l) &\t\t\t\t\\\n\t      type_max(t) >> (BITS_PER_TYPE(t) - 1 - (h)))))\n\n#define GENMASK(h, l)\t\tGENMASK_TYPE(unsigned long, h, l)\n#define GENMASK_ULL(h, l)\tGENMASK_TYPE(unsigned long long, h, l)\n",
      "upstream_path": "include/linux/bits.h"
    },
    {
      "bytes": 204,
      "first_line": 33,
      "git_blob": "c168353f297f9194655d1d3df07a314aa6afb7b7",
      "mode": 420,
      "sha256": "75463383725414f60693f016793c7e532eae6ff4bd05bc31316a67ea15ab41ad",
      "text": "#define __type_half_max(type) ((type)1 << (8*sizeof(type) - 1 - is_signed_type(type)))\n#define __type_max(T) ((T)((__type_half_max(T) - 1) + __type_half_max(T)))\n#define type_max(t)\t__type_max(typeof(t))\n",
      "upstream_path": "include/linux/overflow.h"
    },
    {
      "bytes": 62,
      "first_line": 329,
      "git_blob": "eccd17bf5b1714c1f7d6eab1ed2371691a2911b5",
      "mode": 420,
      "sha256": "9beeb6a7a02faa4bf6e2e9a1a2fdf5a62c759689ed2ef2a39bca542fa98139af",
      "text": "#define is_signed_type(type) (((type)(-1)) < (__force type)1)\n",
      "upstream_path": "include/linux/compiler.h"
    },
    {
      "bytes": 214,
      "first_line": 196,
      "git_blob": "f7b39047411800712c48f8a8d97f3984fec910d0",
      "mode": 420,
      "sha256": "e63978fef911a7e3e0b2937dbc24360815936bf0f8076f7f08d4582f8b877a75",
      "text": "\n#ifdef __CHECKER__\n#define __BUILD_BUG_ON_ZERO_MSG(e, msg, ...) (0)\n#else /* __CHECKER__ */\n#define __BUILD_BUG_ON_ZERO_MSG(e, msg, ...) ((int)sizeof(struct {_Static_assert(!(e), msg);}))\n#endif /* __CHECKER__ */\n",
      "upstream_path": "include/linux/compiler.h"
    },
    {
      "bytes": 99,
      "first_line": 322,
      "git_blob": "854f97e7bc1261a2ba41b183a89e2e063cc38107",
      "mode": 420,
      "sha256": "66e662f74a29ce89a884026eaee7d8a45f1c69469ee1d5d9e91ab739fb107784",
      "text": "#define __is_constexpr(x) \\\n\t(sizeof(int) == sizeof(*(8 ? ((void *)((long)(x) * 0l)) : (int *)8)))\n",
      "upstream_path": "include/linux/compiler.h"
    },
    {
      "bytes": 73,
      "first_line": 361,
      "git_blob": "faf4566d51dc9a63267b81de56af94964fb9a7d5",
      "mode": 420,
      "sha256": "1883683ac895d0e7979d744b2845b378e85d8080f7ca7f19650c062c25291a7d",
      "text": "#define const_true(x) __builtin_choose_expr(__is_constexpr(x), x, false)\n",
      "upstream_path": "include/linux/compiler.h"
    },
    {
      "bytes": 94,
      "first_line": 16,
      "git_blob": "2bca31583e966f548cf1b2b112b835d8398c0d59",
      "mode": 420,
      "sha256": "451ac877e588d3d972a8a8cbff2741317cb51a4d3df4e6f115f46d75675bb7ac",
      "text": "#define BUILD_BUG_ON_ZERO(e, ...) \\\n\t__BUILD_BUG_ON_ZERO_MSG(e, ##__VA_ARGS__, #e \" is true\")\n",
      "upstream_path": "include/linux/build_bug.h"
    }
  ],
  "exact_source_notes": [
    "On BITS_PER_LONG==32 bitmap_from_arr64 reads ceil(nbits/64) complete u64 elements and writes ceil(nbits/32) unsigned-long words; n>32 controls the second word, and bitmap[-1] is masked only for a nonzero remainder modulo32.",
    "On BITS_PER_LONG==32 bitmap_to_arr64 reads ceil(nbits/32) complete unsigned-long words and writes ceil(nbits/64) u64 elements; the last unpaired 32-bit word is zero extended. A nonzero remainder modulo64 masks buf[-1] with GENMASK_ULL((nbits-1)%64,0).",
    "On BITS_PER_LONG==64 both names are macros into bitmap_copy_clear_tail; source and destination each require ceil(nbits/64)*8 bytes and clear the logical tail.",
    "The array64 extent and bitmap32 extent are different for counts1..32 modulo64. Neither direction is replaced by an unconditional equal-sized raw copy.",
    "The wrapper caps each view at4096 bytes, normalizes raw_nbits to low32, handles zero without data access and rejects nonzero counts above32768 before subtraction or rounding. The32-bit from_arr64 signed int loop variable is only modeled within this bounded positive range.",
    "Each numeric u64/unsigned-long word is explicitly little-endian serialized, not a raw host-endian C ABI or an executed32-bit ABI. Source/output aliasing is excluded. Complete source extents are required even though the HIA reads only logical bytes.",
    "The fixed GENMASK_ULL C definition and its type_max, unsigned-type, constant-expression and zero-valued compile-time assertion definitions are recorded as source evidence. This is not a complete preprocessor include closure or a C compiler execution."
  ],
  "files": [
    {
      "bytes": 31839,
      "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bitmap.h",
      "mode": 420,
      "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
      "upstream_path": "include/linux/bitmap.h"
    },
    {
      "bytes": 139,
      "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/align.h",
      "mode": 420,
      "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
      "upstream_path": "include/linux/align.h"
    },
    {
      "bytes": 551,
      "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/align.h",
      "mode": 420,
      "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
      "upstream_path": "include/vdso/align.h"
    },
    {
      "bytes": 196,
      "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/const.h",
      "mode": 420,
      "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
      "upstream_path": "include/vdso/const.h"
    },
    {
      "bytes": 2185,
      "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/const.h",
      "mode": 420,
      "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
      "upstream_path": "include/uapi/linux/const.h"
    },
    {
      "bytes": 100,
      "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/const.h",
      "mode": 420,
      "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
      "upstream_path": "include/linux/const.h"
    },
    {
      "bytes": 1466,
      "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/asm-generic/bitsperlong.h",
      "mode": 420,
      "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
      "upstream_path": "include/asm-generic/bitsperlong.h"
    },
    {
      "bytes": 321,
      "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "mode": 420,
      "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
      "upstream_path": "arch/x86/include/uapi/asm/bitsperlong.h"
    },
    {
      "bytes": 1107,
      "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/bitsperlong.h",
      "mode": 420,
      "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
      "upstream_path": "include/uapi/asm-generic/bitsperlong.h"
    },
    {
      "bytes": 2901,
      "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bits.h",
      "mode": 420,
      "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
      "upstream_path": "include/linux/bits.h"
    },
    {
      "bytes": 10494,
      "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bitops.h",
      "mode": 420,
      "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
      "upstream_path": "include/linux/bitops.h"
    },
    {
      "bytes": 19201,
      "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/string.h",
      "mode": 420,
      "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
      "upstream_path": "include/linux/string.h"
    },
    {
      "bytes": 18566,
      "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/lib/string.c",
      "mode": 420,
      "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
      "upstream_path": "lib/string.c"
    },
    {
      "bytes": 7039,
      "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/types.h",
      "mode": 420,
      "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
      "upstream_path": "include/linux/types.h"
    },
    {
      "bytes": 863,
      "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/asm-generic/int-ll64.h",
      "mode": 420,
      "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
      "upstream_path": "include/asm-generic/int-ll64.h"
    },
    {
      "bytes": 879,
      "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/int-ll64.h",
      "mode": 420,
      "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
      "upstream_path": "include/uapi/asm-generic/int-ll64.h"
    },
    {
      "bytes": 248,
      "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/types.h",
      "mode": 420,
      "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
      "upstream_path": "include/uapi/asm-generic/types.h"
    },
    {
      "bytes": 2035,
      "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/types.h",
      "mode": 420,
      "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
      "upstream_path": "include/uapi/linux/types.h"
    },
    {
      "bytes": 1481,
      "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/errno.h",
      "mode": 420,
      "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
      "upstream_path": "include/linux/errno.h"
    },
    {
      "bytes": 23,
      "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/errno.h",
      "mode": 420,
      "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
      "upstream_path": "include/uapi/linux/errno.h"
    },
    {
      "bytes": 1612,
      "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/errno-base.h",
      "mode": 420,
      "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
      "upstream_path": "include/uapi/asm-generic/errno-base.h"
    },
    {
      "bytes": 5826,
      "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/errno.h",
      "mode": 420,
      "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
      "upstream_path": "include/uapi/asm-generic/errno.h"
    },
    {
      "bytes": 27989,
      "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/lib/bitmap.c",
      "mode": 420,
      "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
      "upstream_path": "lib/bitmap.c"
    },
    {
      "bytes": 6091,
      "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/math.h",
      "mode": 420,
      "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
      "upstream_path": "include/linux/math.h"
    },
    {
      "bytes": 809,
      "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/limits.h",
      "mode": 420,
      "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33",
      "upstream_path": "include/linux/limits.h"
    },
    {
      "bytes": 564,
      "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/limits.h",
      "mode": 420,
      "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544",
      "upstream_path": "include/vdso/limits.h"
    },
    {
      "bytes": 20051,
      "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/overflow.h",
      "mode": 420,
      "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
      "upstream_path": "include/linux/overflow.h"
    },
    {
      "bytes": 13352,
      "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/compiler.h",
      "mode": 420,
      "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7",
      "upstream_path": "include/linux/compiler.h"
    },
    {
      "bytes": 3184,
      "git_blob": "d3dc5dc5f916ff4ecc2db640b253d2e6cdccb373",
      "local_path": "tests/linux_reference/bitmap_arr64_locked/include/linux/build_bug.h",
      "mode": 420,
      "sha256": "b07d5766598af42aa57e398e9ceb89ee8f73da6efac2b81192426ebf43f46ec9",
      "upstream_path": "include/linux/build_bug.h"
    }
  ],
  "repository": "https://github.com/gregkh/linux",
  "schema": "heptakernel.native-linux-bitmap-arr64-source-lock.v1",
  "scope": "Four bounded captured-byte bitmap/arr64 conversion exports, unsigned-long value widths 32/64 and unsigned-int low32 nbits; disjoint source/output roots and explicit little-endian numeric serialization.",
  "selected_functions": [
    "bitmap_from_arr64",
    "bitmap_to_arr64",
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
    types = {}
    for line in text.splitlines():
        if line.startswith("fn "):
            require(active is None, "closed function")
            match = re.fullmatch(r"fn ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\).*", line)
            require(match is not None, "function signature")
            active = match.group(1)
            require(active not in functions, "unique function")
            parameters = match.group(2).split(",") if match.group(2) else []
            require(len(parameters) <= 16, "compiler function parameter limit")
            require(sum(2 if field.rsplit(":", 1)[1] in ("readbuf", "mutbuf") else 1
                        for field in parameters) <= 16, "compiler function physical limit")
            functions[active] = set()
            types = {}
        elif line == "end":
            require(active is not None, "matched end")
            active = None
        elif line.startswith("block "):
            require(active is not None, "block belongs to function")
            fields = line[line.index("(") + 1:-1]
            parameters = [item.split(":") for item in fields.split(",")] if fields else []
            require(len(parameters) <= 16, "compiler block parameter limit")
            require(sum(2 if typ in ("readbuf", "mutbuf") else 1
                        for _, typ in parameters) <= 16, "compiler block physical limit")
            names = [name for name, _ in parameters]
            require(len(names) == len(set(names)), "unique block names")
            require(functions[active].isdisjoint(names), "function-wide block SSA")
            functions[active].update(names)
            types.update(parameters)
        else:
            match = re.match(r"  ([A-Za-z_][A-Za-z_0-9]*):(u64|usize|u8|bool) = ", line)
            if match:
                require(active is not None and match.group(1) not in functions[active],
                        "function-wide instruction SSA")
                functions[active].add(match.group(1))
                types[match.group(1)] = match.group(2)
            if line.startswith(("  branch ", "  jump ")):
                require(active is not None, "edge belongs to function")
                for fields in re.findall(r"[A-Za-z_][A-Za-z_0-9]*\(([^()]*)\)", line):
                    arguments = fields.split(",") if fields else []
                    require(len(arguments) <= 16, "compiler jump argument limit")
                    require(all(name in types for name in arguments), "typed edge arguments")
                    require(sum(2 if types[name] in ("readbuf", "mutbuf") else 1
                                for name in arguments) <= 16, "compiler jump physical limit")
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
