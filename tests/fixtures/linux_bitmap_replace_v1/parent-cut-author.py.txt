#!/usr/bin/env python3
"""Deterministic bounded Linux bitmap-cut HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_cut_v1.hepta"
ABI = "compatibility/native-linux-bitmap-cut-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_cut32_v1", "native_linux_bitmap_cut64_v1")
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
MASK = (1 << 64) - 1
LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
SIGNATURES = {name: (("mutbuf", "u64", "u64", "u64", "u64"), ("read", "write", "trap"))
              for name in EXPORTS}
CORE_PATHS = (
    "src/linux_bitmap_cut_v1.hepta",
    "compatibility/native-linux-bitmap-cut-v1-abi.json",
    "compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json",
    "tools/author_linux_bitmap_cut_v1.py",
    "tests/linux_bitmap_cut_v1_reference.py",
    "tests/linux_bitmap_cut_v1_cases.py",
    "tests/linux_bitmap_cut_v1_text.py",
    "tests/test_linux_bitmap_cut_v1.py",
    "docs/native-linux-bitmap-cut-v1.md",
    "tests/fixtures/linux_bitmap_cut_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_cut_v1/controls-whole-inverse.json",
)
PINS = json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/hia-text-builder.js.txt",
    "bytes": 15091,
    "sha256": "a612ae4f53bf8b93e0523960cb72733855e8341fe7f41abd9825ef57e049d5fc",
    "git_blob": "dda6544dd8284a37df9be28b17127301cc23c36f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/hia-whole-inverse.json",
    "bytes": 85249,
    "sha256": "008960b47337f4b9e125c2e4ba1c92f82cfacd788ff781dfa381883582bdbaff",
    "git_blob": "a9f957bfd0048bda4886d1c84c882887043841b1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/independent-literal-proof.json",
    "bytes": 33928,
    "sha256": "cd982fa15f38fe4bdba8b56d421da04b9545a812c8bd1a5183b58113d36c1341",
    "git_blob": "7abcfbdafe51c3d452ae28df03a69ca0df191551",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/literal-goldens.py.txt",
    "bytes": 39046,
    "sha256": "05665ed8e62805f2c38407e663aa115cec010147efcc3ac24e2d04518f32e896",
    "git_blob": "e63add19464bbfa509a4a93d7b43200c4f4a5806",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-author.py.txt",
    "bytes": 66654,
    "sha256": "adee2f27061e740f92eaa352f898f2cc82117547a2846e4478544daeca71a4e5",
    "git_blob": "058651fc2cff9450af0f3d4ff68cd4f464f59714",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-controls.py.txt",
    "bytes": 73921,
    "sha256": "b7d7ea01e2c31884c558c4e535e4aa18d213d6410cd44114be1662a5a03d530b",
    "git_blob": "7d1c77b05bf7abc67cab887f115eb78d33a169b5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-typed.py.txt",
    "bytes": 18211,
    "sha256": "d08f024dd4c63c724ed25b0cccd8110b052456d9e063c1272c0beaa2079bd872",
    "git_blob": "8a41eb6719921261daa3bd8aaf44a027bc8e29df",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-shift.hepta.txt",
    "bytes": 23641,
    "sha256": "c3cdecdc9137f782cfe2b4c615688dc500e84bf3dd58dbd376b96258f2d28667",
    "git_blob": "238ceb0ab9612b339af359194596fa02ebc8c042",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parser-refusals.json",
    "bytes": 10012,
    "sha256": "bf357404e38687e817d01b4febae527e49d3a188cf291c9bbf0eb852689c9d86",
    "git_blob": "aeea5dcd3e8a3138385fad40fcba3687a3d853d9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/semantic-mutants.json",
    "bytes": 64535,
    "sha256": "291c905b596103606e879f87aeb29cb34a09a6d9e4308333803424278931c855",
    "git_blob": "d1a3f4614e019552b4fa51e961d210d7aa0f4f24",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/static-core-proof.json",
    "bytes": 483693,
    "sha256": "52c4574b94cc057c3d3b00abbd6226850e0a58616c71c6929c03fbe79e623e27",
    "git_blob": "2e8321d60c8f7035eb718e52e7dab3141254bc03",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/typed-whole-inverse.json",
    "bytes": 3576,
    "sha256": "5d416340dc77ba3708df91467fefa7c860802a4e1be78edd99bd44b8a8a1010b",
    "git_blob": "35e9319f8469d2dda316cdac1c187ad7d1b5fa27",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "mode": 420,
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/asm-generic/bitsperlong.h",
    "mode": 420,
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/asm-generic/int-ll64.h",
    "mode": 420,
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/align.h",
    "mode": 420,
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bitmap.h",
    "mode": 420,
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bitops.h",
    "mode": 420,
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bits.h",
    "mode": 420,
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/const.h",
    "mode": 420,
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/errno.h",
    "mode": 420,
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/string.h",
    "mode": 420,
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/types.h",
    "mode": 420,
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/bitsperlong.h",
    "mode": 420,
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/errno-base.h",
    "mode": 420,
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/errno.h",
    "mode": 420,
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/int-ll64.h",
    "mode": 420,
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/types.h",
    "mode": 420,
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/const.h",
    "mode": 420,
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/errno.h",
    "mode": 420,
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/types.h",
    "mode": 420,
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/vdso/align.h",
    "mode": 420,
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/vdso/const.h",
    "mode": 420,
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/lib/bitmap.c",
    "mode": 420,
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4"
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/lib/string.c",
    "mode": 420,
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c"
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"schema\": \"heptakernel.native-linux-bitmap-cut-v1-linux-source-lock.v1\",\n  \"repository\": \"gregkh/linux\",\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"selected_functions\": [\n    \"lib/bitmap.c:bitmap_cut\",\n    \"lib/string.c:memmove\"\n  ],\n  \"scope\": \"Pinned C behavior source and conservative data closure for two bounded unsigned-long numeric profiles. No C compilation or executing this source is implied.\",\n  \"files\": [\n    {\n      \"bytes\": 31839,\n      \"git_blob\": \"7df1573a409c3c4959d119c337672965e27d5102\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/linux/bitmap.h\",\n      \"mode\": 420,\n      \"sha256\": \"394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 139,\n      \"git_blob\": \"55debf105a5d610c592e5c53a4153018ea1ae2c6\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/linux/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36\",\n      \"upstream_path\": \"include/linux/align.h\"\n    },\n    {\n      \"bytes\": 551,\n      \"git_blob\": \"02dd8626b5c5aa59d2ee0b15799b6e9adb343f65\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/vdso/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8\",\n      \"upstream_path\": \"include/vdso/align.h\"\n    },\n    {\n      \"bytes\": 196,\n      \"git_blob\": \"94b385ad438d3c0e1f120c89a9147cdbac1166b3\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/vdso/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490\",\n      \"upstream_path\": \"include/vdso/const.h\"\n    },\n    {\n      \"bytes\": 2185,\n      \"git_blob\": \"565f309b9df8b158b8c5f91ccec25b55e957480d\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/uapi/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 100,\n      \"git_blob\": \"81b8aae5a8559c9fabf0665c48d8e8659db4f239\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf\",\n      \"upstream_path\": \"include/linux/const.h\"\n    },\n    {\n      \"bytes\": 1466,\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 321,\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 1107,\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 2901,\n      \"git_blob\": \"b7509f15718e620d5508040e84c456c9ce96618f\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/linux/bits.h\",\n      \"mode\": 420,\n      \"sha256\": \"6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 10494,\n      \"git_blob\": \"657eab2725ceff50516fd807458620c5ea5a1b86\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/linux/bitops.h\",\n      \"mode\": 420,\n      \"sha256\": \"fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 19201,\n      \"git_blob\": \"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/linux/string.h\",\n      \"mode\": 420,\n      \"sha256\": \"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\n      \"upstream_path\": \"include/linux/string.h\"\n    },\n    {\n      \"bytes\": 18566,\n      \"git_blob\": \"a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/lib/string.c\",\n      \"mode\": 420,\n      \"sha256\": \"708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497\",\n      \"upstream_path\": \"lib/string.c\"\n    },\n    {\n      \"bytes\": 7039,\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"upstream_path\": \"include/linux/types.h\"\n    },\n    {\n      \"bytes\": 863,\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 879,\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 248,\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\"\n    },\n    {\n      \"bytes\": 2035,\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/uapi/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"upstream_path\": \"include/uapi/linux/types.h\"\n    },\n    {\n      \"bytes\": 1481,\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"upstream_path\": \"include/linux/errno.h\"\n    },\n    {\n      \"bytes\": 23,\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/uapi/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"upstream_path\": \"include/uapi/linux/errno.h\"\n    },\n    {\n      \"bytes\": 1612,\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/errno-base.h\",\n      \"mode\": 420,\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 5826,\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\"\n    },\n    {\n      \"bytes\": 27989,\n      \"git_blob\": \"ed685127a1073b175f8a15352b59749b790dd8d4\",\n      \"local_path\": \"tests/linux_reference/bitmap_cut_locked/lib/bitmap.c\",\n      \"mode\": 420,\n      \"sha256\": \"6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    }\n  ],\n  \"definitions\": [\n    {\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 163,\n      \"text\": \"/**\\n * bitmap_cut() - remove bit region from bitmap and right shift remaining bits\\n * @dst: destination bitmap, might overlap with src\\n * @src: source bitmap\\n * @first: start bit of region to be removed\\n * @cut: number of bits to remove\\n * @nbits: bitmap size, in bits\\n *\\n * Set the n-th bit of @dst iff the n-th bit of @src is set and\\n * n is less than @first, or the m-th bit of @src is set for any\\n * m such that @first <= n < nbits, and m = n + @cut.\\n *\\n * In pictures, example for a big-endian 32-bit architecture:\\n *\\n * The @src bitmap is::\\n *\\n *   31                                   63\\n *   |                                    |\\n *   10000000 11000001 11110010 00010101  10000000 11000001 01110010 00010101\\n *                   |  |              |                                    |\\n *                  16  14             0                                   32\\n *\\n * if @cut is 3, and @first is 14, bits 14-16 in @src are cut and @dst is::\\n *\\n *   31                                   63\\n *   |                                    |\\n *   10110000 00011000 00110010 00010101  00010000 00011000 00101110 01000010\\n *                      |              |                                    |\\n *                      14 (bit 17     0                                   32\\n *                          from @src)\\n *\\n * Note that @dst and @src might overlap partially or entirely.\\n *\\n * This is implemented in the obvious way, with a shift and carry\\n * step for each moved bit. Optimisation is left as an exercise\\n * for the compiler.\\n */\\n\",\n      \"bytes\": 1542,\n      \"sha256\": \"67b9d06b30e6c2bf6bacfddf285404d122ac205f3eedbb6bcfec1e061981a085\",\n      \"git_blob\": \"6b8ee86249079f4506d0c8360e85788d0992d746\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 200,\n      \"text\": \"void bitmap_cut(unsigned long *dst, const unsigned long *src,\\n\\t\\tunsigned int first, unsigned int cut, unsigned int nbits)\\n{\\n\\tunsigned int len = BITS_TO_LONGS(nbits);\\n\\tunsigned long keep = 0, carry;\\n\\tint i;\\n\\n\\tif (first % BITS_PER_LONG) {\\n\\t\\tkeep = src[first / BITS_PER_LONG] &\\n\\t\\t       (~0UL >> (BITS_PER_LONG - first % BITS_PER_LONG));\\n\\t}\\n\\n\\tmemmove(dst, src, len * sizeof(*dst));\\n\\n\\twhile (cut--) {\\n\\t\\tfor (i = first / BITS_PER_LONG; i < len; i++) {\\n\\t\\t\\tif (i < len - 1)\\n\\t\\t\\t\\tcarry = dst[i + 1] & 1UL;\\n\\t\\t\\telse\\n\\t\\t\\t\\tcarry = 0;\\n\\n\\t\\t\\tdst[i] = (dst[i] >> 1) | (carry << (BITS_PER_LONG - 1));\\n\\t\\t}\\n\\t}\\n\\n\\tdst[first / BITS_PER_LONG] &= ~0UL << (first % BITS_PER_LONG);\\n\\tdst[first / BITS_PER_LONG] |= keep;\\n}\\nEXPORT_SYMBOL(bitmap_cut);\\n\",\n      \"bytes\": 719,\n      \"sha256\": \"83dd7d0f83b2fc1cd388650ff5c42098073f04049fa27a4730063b69ef137da4\",\n      \"git_blob\": \"223f63dd36c8db7912bd897297b4f9e8116d1163\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"first_line\": 165,\n      \"text\": \"void bitmap_cut(unsigned long *dst, const unsigned long *src,\\n\\t\\tunsigned int first, unsigned int cut, unsigned int nbits);\\n\",\n      \"bytes\": 123,\n      \"sha256\": \"dec2715ecfd8e253ea5b0074b6675aa44b0574b6877dd557f60aae8ab5ef67d3\",\n      \"git_blob\": \"4877b77d0da886536c37f17270242c3737b09753\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"lib/string.c\",\n      \"first_line\": 616,\n      \"text\": \"/**\\n * memmove - Copy one area of memory to another\\n * @dest: Where to copy to\\n * @src: Where to copy from\\n * @count: The size of the area.\\n *\\n * Unlike memcpy(), memmove() copes with overlapping areas.\\n */\\nvoid *memmove(void *dest, const void *src, size_t count)\\n{\\n\\tchar *tmp;\\n\\tconst char *s;\\n\\n\\tif (dest <= src) {\\n\\t\\ttmp = dest;\\n\\t\\ts = src;\\n\\t\\twhile (count--)\\n\\t\\t\\t*tmp++ = *s++;\\n\\t} else {\\n\\t\\ttmp = dest;\\n\\t\\ttmp += count;\\n\\t\\ts = src;\\n\\t\\ts += count;\\n\\t\\twhile (count--)\\n\\t\\t\\t*--tmp = *--s;\\n\\t}\\n\\treturn dest;\\n}\\nEXPORT_SYMBOL(memmove);\\n\",\n      \"bytes\": 520,\n      \"sha256\": \"e3e2f6c2a7ad998fbc1b92d5fda62eb73897917dd8da2811d863ced9b724cbbd\",\n      \"git_blob\": \"ac15e69e8f5fa3a89d563501ee250df361fd65e5\",\n      \"mode\": 420\n    },\n    {\n      \"bytes\": 73,\n      \"first_line\": 11,\n      \"git_blob\": \"fc76272c276d9e3b4cca6edd5715841f346a37ce\",\n      \"mode\": 420,\n      \"sha256\": \"1ea243f410bc0597ec692f54b3554c7da69153ce373fe8d70c7902502ae9c16d\",\n      \"text\": \"#define BITS_TO_LONGS(nr)\\t__KERNEL_DIV_ROUND_UP(nr, BITS_PER_TYPE(long))\\n\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 84,\n      \"first_line\": 12,\n      \"git_blob\": \"53c8de7621ae7e87fd84222d91bb2ccbd71ae7fb\",\n      \"mode\": 420,\n      \"sha256\": \"faa1bd46d03b67f2f0f9e95b7e291a807afa83abdfb10fd54ce8937b1b3636b7\",\n      \"text\": \"#define BITS_PER_BYTE\\t\\t8\\n#define BITS_PER_TYPE(type)\\t(sizeof(type) * BITS_PER_BYTE)\\n\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 60,\n      \"first_line\": 51,\n      \"git_blob\": \"543265e57a7d842f7944f5581769bf1ad8cefdce\",\n      \"mode\": 420,\n      \"sha256\": \"c0ee4615033348a7a630fdbeb9be51e18a7b5567c69a427eaca7f7b6e8df0b1e\",\n      \"text\": \"#define __KERNEL_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))\\n\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 102,\n      \"first_line\": 8,\n      \"git_blob\": \"df5cc30f3b147c6a87a6c59616580838c380b18c\",\n      \"mode\": 420,\n      \"sha256\": \"97832b73ba41d6a6cfa3a3a570fab328b208f695801d6e216312ea6b1f3d98d6\",\n      \"text\": \"#ifdef CONFIG_64BIT\\n#define BITS_PER_LONG 64\\n#else\\n#define BITS_PER_LONG 32\\n#endif /* CONFIG_64BIT */\\n\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 116,\n      \"first_line\": 5,\n      \"git_blob\": \"3a784e4eaea242fc6377c8d62593563736b4b595\",\n      \"mode\": 420,\n      \"sha256\": \"38bd9ed8912aee6b1bd79c538477d31d1e2ee84e854b1f1261ec11fcb7a2a0b5\",\n      \"text\": \"#if defined(__x86_64__) && !defined(__ILP32__)\\n# define __BITS_PER_LONG 64\\n#else\\n# define __BITS_PER_LONG 32\\n#endif\\n\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 58,\n      \"first_line\": 26,\n      \"git_blob\": \"b5966c2e23184c512dbf051c6a2092150369ad02\",\n      \"mode\": 420,\n      \"sha256\": \"85db07b6d1ef00d62b9dbc7a09e06b7981f5d8d78ff2ace3630c979f2b789bf9\",\n      \"text\": \"typedef __signed__ int __s32;\\ntypedef unsigned int __u32;\\n\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 76,\n      \"first_line\": 20,\n      \"git_blob\": \"426883272df5bb68585b72323151ba004787918f\",\n      \"mode\": 420,\n      \"sha256\": \"2e2cd6d3afcadc8ceef656a90dea40b8b77eac1fb094ba443dddbc0a1d25e5a7\",\n      \"text\": \"typedef __s32 s32;\\ntypedef __u32 u32;\\ntypedef __s64 s64;\\ntypedef __u64 u64;\\n\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 42,\n      \"first_line\": 26,\n      \"git_blob\": \"2c5711a2e225ee13df46b874d4384d34ee6c7b3f\",\n      \"mode\": 420,\n      \"sha256\": \"c52371d89f5c699e8366b35f9874a0e84f750453c8234c05e8d3e103add3280b\",\n      \"text\": \"#define\\tEINVAL\\t\\t22\\t/* Invalid argument */\\n\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    }\n  ],\n  \"exact_source_notes\": [\n    \"bitmap_cut reads keep from src[first/W] before memmove whenever first%W is nonzero.\",\n    \"memmove copies the entire BITS_TO_LONGS(nbits)*sizeof(unsigned long) prefix and explicitly supports partial and complete overlaps.\",\n    \"The loop shifts all padded words from floor(first/W) through len-1; it does not apply BITMAP_LAST_WORD_MASK.\",\n    \"The final destination first word is always read and written, even when nbits or cut is zero or first>=nbits. Conditional source keep and unconditional destination extent are therefore independently required by the bounded ABI.\",\n    \"The same captured mutable arena models Linux source and destination pointer relationships without creating overlapping borrowed HIA arguments. Numeric little-endian byte semantics include unaligned offsets as an explicit wrapper extension.\",\n    \"Definition git_blob values are hashes of exact excerpt text; files[].git_blob values identify actual complete pinned Git source objects. Author checks whole file bytes and all exact first_line/text regions.\"\n  ]\n}\n"
ABI_BYTES = "{\n  \"schema\": \"heptakernel.native-linux-bitmap-cut-v1-abi.v1\",\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"source\": \"src/linux_bitmap_cut_v1.hepta\",\n  \"source_identity\": {\n    \"bytes\": 58951,\n    \"git_blob\": \"b69a61da93cf3d7e438ecd3a87c8aca5ef0236b1\",\n    \"sha256\": \"17d6b4a1ee84ee88ab4f84e7327e6ca0042da316b56bbc509d25eb4dac9f92b4\"\n  },\n  \"source_counts\": {\n    \"functions\": 2,\n    \"blocks\": 74,\n    \"instructions\": 456\n  },\n  \"export_count\": 2,\n  \"expected_metadata_bytes\": 672,\n  \"metadata_contract\": 1,\n  \"imports\": [],\n  \"import_count\": 0,\n  \"exports\": [\n    {\n      \"name\": \"native_linux_bitmap_cut32_v1\",\n      \"operation\": \"bitmap_cut\",\n      \"unsigned_long_bits\": 32,\n      \"unsigned_int_bits\": 32,\n      \"parameters\": [\n        \"arena:mutbuf\",\n        \"packed_offsets:u64\",\n        \"raw_first:u64\",\n        \"raw_cut:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"parameter_codes\": [\n        7,\n        1,\n        1,\n        1,\n        1\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"metadata_contract\": 1,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"effect_mask\": 14,\n      \"scalar_register_words\": 6,\n      \"output_argument_index\": 0,\n      \"normalization\": \"first, cut and nbits each retain the complete raw-u64 carrier and use its unsigned-int low32 value; offsets are two distinct packed unsigned-32 byte offsets.\"\n    },\n    {\n      \"name\": \"native_linux_bitmap_cut64_v1\",\n      \"operation\": \"bitmap_cut\",\n      \"unsigned_long_bits\": 64,\n      \"unsigned_int_bits\": 32,\n      \"parameters\": [\n        \"arena:mutbuf\",\n        \"packed_offsets:u64\",\n        \"raw_first:u64\",\n        \"raw_cut:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"parameter_codes\": [\n        7,\n        1,\n        1,\n        1,\n        1\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"metadata_contract\": 1,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"effect_mask\": 14,\n      \"scalar_register_words\": 6,\n      \"output_argument_index\": 0,\n      \"normalization\": \"first, cut and nbits each retain the complete raw-u64 carrier and use its unsigned-int low32 value; offsets are two distinct packed unsigned-32 byte offsets.\"\n    }\n  ],\n  \"linux_reference\": {\n    \"repository\": \"gregkh/linux\",\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json\",\n    \"function\": \"lib/bitmap.c:bitmap_cut\",\n    \"overlap_reference\": \"lib/string.c:memmove\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json\",\n  \"input_domain\": \"One exclusively borrowed resident mutable byte arena of at most 8192 bytes. A reversible packed word selects source and destination byte offsets within this same arena. The complete arena is captured before and after; true partial and exact overlaps are supported. Three exact raw-u64 carriers are normalized low32. nbits<=32768 and every required complete-word access must fit.\",\n  \"offset_contract\": {\n    \"encoding\": \"packed_offsets = source_byte_offset | (destination_byte_offset << 32)\",\n    \"decoding\": {\n      \"source\": \"packed_offsets & 0xffffffff\",\n      \"destination\": \"packed_offsets >> 32\"\n    },\n    \"source_offset_range\": \"0..0xffffffff\",\n    \"destination_offset_range\": \"0..0xffffffff\",\n    \"total_physical_words\": 6,\n    \"byte_order\": \"little-endian\",\n    \"alignment\": \"Byte loads/stores define an unaligned-safe numeric-profile extension; no claim of a 32-bit C ABI execution or every platform's unaligned C pointer behavior.\"\n  },\n  \"admission_order\": [\n    \"Require the complete mutable arena capture<=8192 before any source or destination access.\",\n    \"Decode both packed offsets exactly; normalize raw_first, raw_cut and raw_nbits independently to unsigned-int low32.\",\n    \"Require nbits<=32768, source_offset<=arena_length, and destination_offset<=arena_length in this order.\",\n    \"Compute N=ceil(nbits/W)*(W/8), F=floor(first/W)*(W/8), r=first%W and need=F+W/8 in wide arithmetic.\",\n    \"Require the source prefix of N bytes, destination prefix of N bytes, and destination first-word extent need, in that order.\",\n    \"If r!=0, additionally require the source first-word extent need. If r==0, that source word is never loaded; a one-past source offset is valid only when N==0.\",\n    \"Only after all checks read keep from the original source first word, then memmove N bytes with overlap-safe direction.\",\n    \"Shift the entire padded destination suffix starting at F right by cut bits. There is no logical-nbits tail mask and no implicit clamp of first or cut.\",\n    \"Always merge keep into the destination first word, including nbits==0 or first beyond the copied prefix; preserve every other arena byte.\"\n  ],\n  \"output\": {\n    \"success_status\": 0,\n    \"failure_errno\": {\n      \"invalid\": -22\n    },\n    \"failure_return_u64\": {\n      \"invalid\": \"18446744073709551594\"\n    },\n    \"dynamic_bytes\": true,\n    \"in_place\": true,\n    \"roots\": 1,\n    \"outside_extent\": \"Every byte outside the copied destination prefix and the destination first word is unchanged. The source is a region of the same mutable arena; overlapping destination writes may change it.\",\n    \"zero_nbits\": \"No prefix copy or shift; still performs the original conditional source keep and unconditional destination first-word read/merge/write.\",\n    \"refusal\": \"All admission refusals return encoded EINVAL before the first load/store and preserve the entire arena.\"\n  },\n  \"failure_preserves_entire_output_root\": true,\n  \"preconditions\": [\n    \"The entire arena is exclusively borrowed for the synchronous call; no other live view is passed.\",\n    \"Both bitmap regions refer to this same captured allocation, so actual partial/complete aliasing is represented without violating the compiler's mutable-view disjointness contract.\",\n    \"No concurrent mutation, device memory, faulting pointers, kernel state, allocation, synchronization, C runtime, guest or privileged action is modeled.\"\n  ],\n  \"source_interpreter_bounds\": {\n    \"active_frames\": 1,\n    \"instruction_fuel\": 65536,\n    \"block_fuel\": 8192,\n    \"max_source_bytes\": 65536,\n    \"max_source_lines\": 1024,\n    \"blocks_per_function\": 40,\n    \"instructions_per_block\": 16,\n    \"typed_parameters_per_block\": 16,\n    \"physical_parameters_per_block\": 16,\n    \"actual_max_typed_parameters\": 11,\n    \"actual_max_physical_parameters\": 12\n  },\n  \"exact_cost\": {\n    \"definitions\": {\n      \"Wb\": \"profile bytes 4 or 8\",\n      \"N\": \"ceil(nbits/W)*(W/8),0..4096\",\n      \"F\": \"floor(first/W)*(W/8)\",\n      \"G\": \"floor(N/3)\",\n      \"T\": \"N modulo 3\",\n      \"P\": \"41 + (first%W ? 15+10*Wb : 0)\",\n      \"final\": \"13+16*Wb instructions;3+2*Wb blocks;Wb loads and Wb stores\"\n    },\n    \"empty\": \"P+4+13+16*Wb instructions. Empty nbits is not a no-access path.\",\n    \"nonempty_before_shift\": \"P+4+15+2+(dst>src?7:3)+14*G+3+8*T+2 instructions.\",\n    \"shift_inactive\": \"F>=N adds0; F<N and cut==0 adds3.\",\n    \"shift_zero\": \"F<N and cut>=8*(N-F)>0 adds12+4*(N-F).\",\n    \"shift_nonzero\": \"0<cut<8*(N-F) adds19+11*C+4*O, where O=floor(cut/8),C=N-F-O.\",\n    \"maxima\": {\n      \"instructions\": 64503,\n      \"blocks\": 5509,\n      \"loads\": 8208,\n      \"stores\": 8200\n    },\n    \"maximum_witness\": {\n      \"word_bits\": 64,\n      \"arena_bytes\": 4097,\n      \"source_offset\": 0,\n      \"destination_offset\": 1,\n      \"raw_first\": \"1\",\n      \"raw_cut\": \"1\",\n      \"raw_nbits\": \"32768\",\n      \"actual_partial_overlap\": true\n    },\n    \"static_proof\": \"tests/fixtures/linux_bitmap_cut_v1/static-core-proof.json\",\n    \"division_by_three\": \"((N*2863311531)>>33)==floor(N/3) independently checked for all4097 possible N; no multiplication wraps.\"\n  },\n  \"support_notes\": [\n    \"The Linux C function returns void. This captured ABI adds success0 and encodedEINVAL as explicit wrapper status; failures are outside the admitted bounded domain.\",\n    \"Linux documents complete and partial overlap. keep is snapshotted before memmove, and the final first-word merge follows every cut iteration.\",\n    \"Repeated one-bit shifts are replaced by the equivalent whole padded suffix shift; huge normalized cut may zero the suffix in bounded time. The original raw cut is never rewritten.\",\n    \"first>nbits and cut==0 are not assigned shift-helper semantics. Extra first-word accesses are admitted whenever their actual complete-word extents fit.\",\n    \"Cap8192 describes one allocation that can contain two full4096-byte prefixes; it does not reduce the32768-bit bitmap cap.\",\n    \"Component parser cap40 admits the37 source blocks per function. Compiler payload caps, six public physical words,16 typed/physical internal parameters, instruction fuel65536 and block fuel8192 are unchanged.\",\n    \"The two word sizes are numeric profiles in a common64-bit ordinary ABI. No new source, native, VM, compiler, guest or shared runtime qualification is claimed.\"\n  ],\n  \"qualification\": {\n    \"stage\": \"unexecuted_source_candidate\",\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"new_guest_boots\": 0\n  },\n  \"default_runtime_integrated\": false,\n  \"full_linux_acceptance\": \"HOLD\"\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_cut32_v1,native_linux_bitmap_cut64_v1)\nfn native_linux_bitmap_cut32_v1(start_a:mutbuf,start_packed:u64,start_first:u64,start_cut:u64,start_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_a:mutbuf,start_packed:u64,start_first:u64,start_cut:u64,start_nbits:u64)\n  start_v_len:usize = buffer.len(start_a)\n  start_v_cap:usize = const() {\"value\":8192}\n  start_v_ok:bool = compare.le(start_v_len,start_v_cap)\n  branch start_v_ok normalize(start_a,start_packed,start_first,start_cut,start_nbits,start_v_len) invalid()\nblock normalize(normalize_a:mutbuf,normalize_packed:u64,normalize_first:u64,normalize_cut:u64,normalize_nbits:u64,normalize_len:usize)\n  normalize_v_mask:u64 = const() {\"value\":4294967295}\n  normalize_v_sh:u64 = const() {\"value\":32}\n  normalize_v_s:u64 = bit.and(normalize_packed,normalize_v_mask)\n  normalize_v_d:u64 = int.shr.checked(normalize_packed,normalize_v_sh)\n  normalize_v_first:u64 = bit.and(normalize_first,normalize_v_mask)\n  normalize_v_cut:u64 = bit.and(normalize_cut,normalize_v_mask)\n  normalize_v_n:u64 = bit.and(normalize_nbits,normalize_v_mask)\n  normalize_v_len:u64 = int.cast(normalize_len) {\"mode\":\"wrap\"}\n  normalize_v_cap:u64 = const() {\"value\":32768}\n  normalize_v_ok:bool = compare.le(normalize_v_n,normalize_v_cap)\n  branch normalize_v_ok source_offset(normalize_a,normalize_v_s,normalize_v_d,normalize_v_first,normalize_v_cut,normalize_v_n,normalize_v_len) invalid()\nblock source_offset(source_offset_a:mutbuf,source_offset_s:u64,source_offset_d:u64,source_offset_first:u64,source_offset_cut:u64,source_offset_nbits:u64,source_offset_len:u64)\n  source_offset_v_ok:bool = compare.le(source_offset_s,source_offset_len)\n  branch source_offset_v_ok destination_offset(source_offset_a,source_offset_s,source_offset_d,source_offset_first,source_offset_cut,source_offset_nbits,source_offset_len) invalid()\nblock destination_offset(destination_offset_a:mutbuf,destination_offset_s:u64,destination_offset_d:u64,destination_offset_first:u64,destination_offset_cut:u64,destination_offset_nbits:u64,destination_offset_len:u64)\n  destination_offset_v_ok:bool = compare.le(destination_offset_d,destination_offset_len)\n  branch destination_offset_v_ok layout(destination_offset_a,destination_offset_s,destination_offset_d,destination_offset_first,destination_offset_cut,destination_offset_nbits,destination_offset_len) invalid()\nblock layout(layout_a:mutbuf,layout_s:u64,layout_d:u64,layout_first:u64,layout_cut:u64,layout_nbits:u64,layout_len:u64)\n  layout_v_mask:u64 = const() {\"value\":31}\n  layout_v_log:u64 = const() {\"value\":5}\n  layout_v_wb:u64 = const() {\"value\":4}\n  layout_v_round:u64 = int.add.wrap(layout_nbits,layout_v_mask)\n  layout_v_words:u64 = int.shr.checked(layout_v_round,layout_v_log)\n  layout_v_n:u64 = int.mul.wrap(layout_v_words,layout_v_wb)\n  layout_v_fw:u64 = int.shr.checked(layout_first,layout_v_log)\n  layout_v_fb:u64 = int.mul.wrap(layout_v_fw,layout_v_wb)\n  layout_v_rem:u64 = bit.and(layout_first,layout_v_mask)\n  layout_v_need:u64 = int.add.wrap(layout_v_fb,layout_v_wb)\n  layout_v_final:u64 = int.add.wrap(layout_d,layout_v_fb)\n  layout_v_sl:u64 = int.sub.wrap(layout_len,layout_s)\n  layout_v_dl:u64 = int.sub.wrap(layout_len,layout_d)\n  layout_v_ok:bool = compare.ge(layout_v_sl,layout_v_n)\n  branch layout_v_ok destination_prefix(layout_a,layout_s,layout_d,layout_cut,layout_v_n,layout_v_final,layout_v_rem,layout_v_need,layout_v_sl,layout_v_dl) invalid()\nblock destination_prefix(destination_prefix_a:mutbuf,destination_prefix_s:u64,destination_prefix_d:u64,destination_prefix_cut:u64,destination_prefix_n:u64,destination_prefix_final:u64,destination_prefix_rem:u64,destination_prefix_need:u64,destination_prefix_source_left:u64,destination_prefix_dest_left:u64)\n  destination_prefix_v_ok:bool = compare.ge(destination_prefix_dest_left,destination_prefix_n)\n  branch destination_prefix_v_ok final_extent(destination_prefix_a,destination_prefix_s,destination_prefix_d,destination_prefix_cut,destination_prefix_n,destination_prefix_final,destination_prefix_rem,destination_prefix_need,destination_prefix_source_left,destination_prefix_dest_left) invalid()\nblock final_extent(final_extent_a:mutbuf,final_extent_s:u64,final_extent_d:u64,final_extent_cut:u64,final_extent_n:u64,final_extent_final:u64,final_extent_rem:u64,final_extent_need:u64,final_extent_source_left:u64,final_extent_dest_left:u64)\n  final_extent_v_ok:bool = compare.ge(final_extent_dest_left,final_extent_need)\n  branch final_extent_v_ok keep_test(final_extent_a,final_extent_s,final_extent_d,final_extent_cut,final_extent_n,final_extent_final,final_extent_rem,final_extent_need,final_extent_source_left,final_extent_dest_left) invalid()\nblock keep_test(keep_test_a:mutbuf,keep_test_s:u64,keep_test_d:u64,keep_test_cut:u64,keep_test_n:u64,keep_test_final:u64,keep_test_rem:u64,keep_test_need:u64,keep_test_source_left:u64,keep_test_dest_left:u64)\n  keep_test_v_zero:u64 = const() {\"value\":0}\n  keep_test_v_empty:bool = compare.eq(keep_test_rem,keep_test_v_zero)\n  branch keep_test_v_empty copy_gate(keep_test_a,keep_test_s,keep_test_d,keep_test_cut,keep_test_n,keep_test_final,keep_test_rem,keep_test_v_zero) keep_extent(keep_test_a,keep_test_s,keep_test_d,keep_test_cut,keep_test_n,keep_test_final,keep_test_rem,keep_test_need,keep_test_source_left,keep_test_dest_left)\nblock keep_extent(keep_extent_a:mutbuf,keep_extent_s:u64,keep_extent_d:u64,keep_extent_cut:u64,keep_extent_n:u64,keep_extent_final:u64,keep_extent_rem:u64,keep_extent_need:u64,keep_extent_source_left:u64,keep_extent_dest_left:u64)\n  keep_extent_v_ok:bool = compare.ge(keep_extent_source_left,keep_extent_need)\n  branch keep_extent_v_ok keep_setup(keep_extent_a,keep_extent_s,keep_extent_d,keep_extent_cut,keep_extent_n,keep_extent_final,keep_extent_rem) invalid()\nblock keep_setup(keep_setup_a:mutbuf,keep_setup_s:u64,keep_setup_d:u64,keep_setup_cut:u64,keep_setup_n:u64,keep_setup_final:u64,keep_setup_rem:u64)\n  keep_setup_v_wb:u64 = const() {\"value\":4}\n  keep_setup_v_fb:u64 = int.sub.wrap(keep_setup_final,keep_setup_d)\n  keep_setup_v_address:u64 = int.add.wrap(keep_setup_s,keep_setup_v_fb)\n  keep_setup_v_at:usize = int.cast(keep_setup_v_address) {\"mode\":\"wrap\"}\n  keep_setup_v_end64:u64 = int.add.wrap(keep_setup_v_address,keep_setup_v_wb)\n  keep_setup_v_end:usize = int.cast(keep_setup_v_end64) {\"mode\":\"wrap\"}\n  keep_setup_v_zero:u64 = const() {\"value\":0}\n  jump keep_read(keep_setup_a,keep_setup_s,keep_setup_d,keep_setup_cut,keep_setup_n,keep_setup_final,keep_setup_rem,keep_setup_v_at,keep_setup_v_end,keep_setup_v_zero,keep_setup_v_zero)\nblock keep_read(keep_read_a:mutbuf,keep_read_s:u64,keep_read_d:u64,keep_read_cut:u64,keep_read_n:u64,keep_read_final:u64,keep_read_rem:u64,keep_read_at:usize,keep_read_end:usize,keep_read_acc:u64,keep_read_shift:u64)\n  keep_read_v_byte:u8 = buffer.load(keep_read_a,keep_read_at)\n  keep_read_v_wide:u64 = int.cast(keep_read_v_byte) {\"mode\":\"wrap\"}\n  keep_read_v_shifted:u64 = int.shl.checked(keep_read_v_wide,keep_read_shift)\n  keep_read_v_acc:u64 = bit.or(keep_read_acc,keep_read_v_shifted)\n  keep_read_v_one:usize = const() {\"value\":1}\n  keep_read_v_eight:u64 = const() {\"value\":8}\n  keep_read_v_next:usize = int.add.wrap(keep_read_at,keep_read_v_one)\n  keep_read_v_shift:u64 = int.add.wrap(keep_read_shift,keep_read_v_eight)\n  keep_read_v_more:bool = compare.lt(keep_read_v_next,keep_read_end)\n  branch keep_read_v_more keep_read(keep_read_a,keep_read_s,keep_read_d,keep_read_cut,keep_read_n,keep_read_final,keep_read_rem,keep_read_v_next,keep_read_end,keep_read_v_acc,keep_read_v_shift) keep_mask(keep_read_a,keep_read_s,keep_read_d,keep_read_cut,keep_read_n,keep_read_final,keep_read_rem,keep_read_v_acc)\nblock keep_mask(keep_mask_a:mutbuf,keep_mask_s:u64,keep_mask_d:u64,keep_mask_cut:u64,keep_mask_n:u64,keep_mask_final:u64,keep_mask_rem:u64,keep_mask_acc:u64)\n  keep_mask_v_one:u64 = const() {\"value\":1}\n  keep_mask_v_power:u64 = int.shl.checked(keep_mask_v_one,keep_mask_rem)\n  keep_mask_v_mask:u64 = int.sub.wrap(keep_mask_v_power,keep_mask_v_one)\n  keep_mask_v_keep:u64 = bit.and(keep_mask_acc,keep_mask_v_mask)\n  jump copy_gate(keep_mask_a,keep_mask_s,keep_mask_d,keep_mask_cut,keep_mask_n,keep_mask_final,keep_mask_rem,keep_mask_v_keep)\nblock copy_gate(copy_gate_a:mutbuf,copy_gate_s:u64,copy_gate_d:u64,copy_gate_cut:u64,copy_gate_n:u64,copy_gate_final:u64,copy_gate_rem:u64,copy_gate_keep:u64)\n  copy_gate_v_zero:u64 = const() {\"value\":0}\n  copy_gate_v_empty:bool = compare.eq(copy_gate_n,copy_gate_v_zero)\n  copy_gate_v_final:usize = int.cast(copy_gate_final) {\"mode\":\"wrap\"}\n  branch copy_gate_v_empty final_setup(copy_gate_a,copy_gate_v_final,copy_gate_rem,copy_gate_keep) copy_arithmetic(copy_gate_a,copy_gate_s,copy_gate_d,copy_gate_cut,copy_gate_n,copy_gate_final,copy_gate_rem,copy_gate_keep)\nblock copy_arithmetic(copy_arithmetic_a:mutbuf,copy_arithmetic_s:u64,copy_arithmetic_d:u64,copy_arithmetic_cut:u64,copy_arithmetic_n:u64,copy_arithmetic_final:u64,copy_arithmetic_rem:u64,copy_arithmetic_keep:u64)\n  copy_arithmetic_v_magic:u64 = const() {\"value\":2863311531}\n  copy_arithmetic_v_prod:u64 = int.mul.wrap(copy_arithmetic_n,copy_arithmetic_v_magic)\n  copy_arithmetic_v_sh:u64 = const() {\"value\":33}\n  copy_arithmetic_v_groups:u64 = int.shr.checked(copy_arithmetic_v_prod,copy_arithmetic_v_sh)\n  copy_arithmetic_v_three:u64 = const() {\"value\":3}\n  copy_arithmetic_v_bulk:u64 = int.mul.wrap(copy_arithmetic_v_groups,copy_arithmetic_v_three)\n  copy_arithmetic_v_tail:u64 = int.sub.wrap(copy_arithmetic_n,copy_arithmetic_v_bulk)\n  copy_arithmetic_v_s:usize = int.cast(copy_arithmetic_s) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_d:usize = int.cast(copy_arithmetic_d) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_bulk_i:usize = int.cast(copy_arithmetic_v_bulk) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_tail_i:usize = int.cast(copy_arithmetic_v_tail) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_end64:u64 = int.add.wrap(copy_arithmetic_d,copy_arithmetic_n)\n  copy_arithmetic_v_end:usize = int.cast(copy_arithmetic_v_end64) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_final:usize = int.cast(copy_arithmetic_final) {\"mode\":\"wrap\"}\n  jump copy_direction(copy_arithmetic_a,copy_arithmetic_v_s,copy_arithmetic_v_d,copy_arithmetic_v_bulk_i,copy_arithmetic_v_tail_i,copy_arithmetic_v_end,copy_arithmetic_v_final,copy_arithmetic_rem,copy_arithmetic_keep,copy_arithmetic_cut)\nblock copy_direction(copy_direction_a:mutbuf,copy_direction_s:usize,copy_direction_d:usize,copy_direction_bulk:usize,copy_direction_tail:usize,copy_direction_end:usize,copy_direction_final:usize,copy_direction_rem:u64,copy_direction_keep:u64,copy_direction_cut:u64)\n  copy_direction_v_forward:bool = compare.le(copy_direction_d,copy_direction_s)\n  branch copy_direction_v_forward forward_setup(copy_direction_a,copy_direction_s,copy_direction_d,copy_direction_bulk,copy_direction_tail,copy_direction_end,copy_direction_final,copy_direction_rem,copy_direction_keep,copy_direction_cut) backward_setup(copy_direction_a,copy_direction_s,copy_direction_d,copy_direction_bulk,copy_direction_tail,copy_direction_end,copy_direction_final,copy_direction_rem,copy_direction_keep,copy_direction_cut)\nblock forward_setup(forward_setup_a:mutbuf,forward_setup_s:usize,forward_setup_d:usize,forward_setup_bulk:usize,forward_setup_tail:usize,forward_setup_end:usize,forward_setup_final:usize,forward_setup_rem:u64,forward_setup_keep:u64,forward_setup_cut:u64)\n  forward_setup_v_stop:usize = int.add.wrap(forward_setup_s,forward_setup_bulk)\n  forward_setup_v_one:usize = const() {\"value\":1}\n  jump copy_forward(forward_setup_a,forward_setup_s,forward_setup_d,forward_setup_v_stop,forward_setup_tail,forward_setup_end,forward_setup_final,forward_setup_rem,forward_setup_keep,forward_setup_cut,forward_setup_v_one)\nblock backward_setup(backward_setup_a:mutbuf,backward_setup_s:usize,backward_setup_d:usize,backward_setup_bulk:usize,backward_setup_tail:usize,backward_setup_end:usize,backward_setup_final:usize,backward_setup_rem:u64,backward_setup_keep:u64,backward_setup_cut:u64)\n  backward_setup_v_n:usize = int.sub.wrap(backward_setup_end,backward_setup_d)\n  backward_setup_v_se:usize = int.add.wrap(backward_setup_s,backward_setup_v_n)\n  backward_setup_v_one:usize = const() {\"value\":1}\n  backward_setup_v_sc:usize = int.sub.wrap(backward_setup_v_se,backward_setup_v_one)\n  backward_setup_v_dc:usize = int.sub.wrap(backward_setup_end,backward_setup_v_one)\n  backward_setup_v_stop:usize = int.sub.wrap(backward_setup_v_sc,backward_setup_bulk)\n  jump copy_backward(backward_setup_a,backward_setup_v_sc,backward_setup_v_dc,backward_setup_v_stop,backward_setup_tail,backward_setup_end,backward_setup_final,backward_setup_rem,backward_setup_keep,backward_setup_cut,backward_setup_v_one)\nblock copy_forward(copy_forward_a:mutbuf,copy_forward_sc:usize,copy_forward_dc:usize,copy_forward_stop:usize,copy_forward_tail:usize,copy_forward_end:usize,copy_forward_final:usize,copy_forward_rem:u64,copy_forward_keep:u64,copy_forward_cut:u64,copy_forward_one:usize)\n  copy_forward_v_byte0:u8 = buffer.load(copy_forward_a,copy_forward_sc)\n  _ = buffer.store(copy_forward_a,copy_forward_dc,copy_forward_v_byte0)\n  copy_forward_v_src0:usize = int.add.wrap(copy_forward_sc,copy_forward_one)\n  copy_forward_v_dst0:usize = int.add.wrap(copy_forward_dc,copy_forward_one)\n  copy_forward_v_byte1:u8 = buffer.load(copy_forward_a,copy_forward_v_src0)\n  _ = buffer.store(copy_forward_a,copy_forward_v_dst0,copy_forward_v_byte1)\n  copy_forward_v_src1:usize = int.add.wrap(copy_forward_v_src0,copy_forward_one)\n  copy_forward_v_dst1:usize = int.add.wrap(copy_forward_v_dst0,copy_forward_one)\n  copy_forward_v_byte2:u8 = buffer.load(copy_forward_a,copy_forward_v_src1)\n  _ = buffer.store(copy_forward_a,copy_forward_v_dst1,copy_forward_v_byte2)\n  copy_forward_v_src2:usize = int.add.wrap(copy_forward_v_src1,copy_forward_one)\n  copy_forward_v_dst2:usize = int.add.wrap(copy_forward_v_dst1,copy_forward_one)\n  copy_forward_v_more:bool = compare.ne(copy_forward_v_src2,copy_forward_stop)\n  branch copy_forward_v_more copy_forward(copy_forward_a,copy_forward_v_src2,copy_forward_v_dst2,copy_forward_stop,copy_forward_tail,copy_forward_end,copy_forward_final,copy_forward_rem,copy_forward_keep,copy_forward_cut,copy_forward_one) forward_tail_check(copy_forward_a,copy_forward_v_src2,copy_forward_v_dst2,copy_forward_tail,copy_forward_end,copy_forward_final,copy_forward_rem,copy_forward_keep,copy_forward_cut,copy_forward_one)\nblock forward_tail_check(forward_tail_check_a:mutbuf,forward_tail_check_sc:usize,forward_tail_check_dc:usize,forward_tail_check_tail:usize,forward_tail_check_end:usize,forward_tail_check_final:usize,forward_tail_check_rem:u64,forward_tail_check_keep:u64,forward_tail_check_cut:u64,forward_tail_check_one:usize)\n  forward_tail_check_v_zero:usize = const() {\"value\":0}\n  forward_tail_check_v_done:bool = compare.eq(forward_tail_check_tail,forward_tail_check_v_zero)\n  branch forward_tail_check_v_done shift_gate(forward_tail_check_a,forward_tail_check_final,forward_tail_check_end,forward_tail_check_rem,forward_tail_check_keep,forward_tail_check_cut) forward_tail(forward_tail_check_a,forward_tail_check_sc,forward_tail_check_dc,forward_tail_check_tail,forward_tail_check_end,forward_tail_check_final,forward_tail_check_rem,forward_tail_check_keep,forward_tail_check_cut,forward_tail_check_one)\nblock forward_tail(forward_tail_a:mutbuf,forward_tail_sc:usize,forward_tail_dc:usize,forward_tail_tail:usize,forward_tail_end:usize,forward_tail_final:usize,forward_tail_rem:u64,forward_tail_keep:u64,forward_tail_cut:u64,forward_tail_one:usize)\n  forward_tail_v_byte:u8 = buffer.load(forward_tail_a,forward_tail_sc)\n  _ = buffer.store(forward_tail_a,forward_tail_dc,forward_tail_v_byte)\n  forward_tail_v_sc:usize = int.add.wrap(forward_tail_sc,forward_tail_one)\n  forward_tail_v_dc:usize = int.add.wrap(forward_tail_dc,forward_tail_one)\n  forward_tail_v_tail:usize = int.sub.wrap(forward_tail_tail,forward_tail_one)\n  forward_tail_v_zero:usize = const() {\"value\":0}\n  forward_tail_v_more:bool = compare.ne(forward_tail_v_tail,forward_tail_v_zero)\n  branch forward_tail_v_more forward_tail(forward_tail_a,forward_tail_v_sc,forward_tail_v_dc,forward_tail_v_tail,forward_tail_end,forward_tail_final,forward_tail_rem,forward_tail_keep,forward_tail_cut,forward_tail_one) shift_gate(forward_tail_a,forward_tail_final,forward_tail_end,forward_tail_rem,forward_tail_keep,forward_tail_cut)\nblock copy_backward(copy_backward_a:mutbuf,copy_backward_sc:usize,copy_backward_dc:usize,copy_backward_stop:usize,copy_backward_tail:usize,copy_backward_end:usize,copy_backward_final:usize,copy_backward_rem:u64,copy_backward_keep:u64,copy_backward_cut:u64,copy_backward_one:usize)\n  copy_backward_v_byte0:u8 = buffer.load(copy_backward_a,copy_backward_sc)\n  _ = buffer.store(copy_backward_a,copy_backward_dc,copy_backward_v_byte0)\n  copy_backward_v_src0:usize = int.sub.wrap(copy_backward_sc,copy_backward_one)\n  copy_backward_v_dst0:usize = int.sub.wrap(copy_backward_dc,copy_backward_one)\n  copy_backward_v_byte1:u8 = buffer.load(copy_backward_a,copy_backward_v_src0)\n  _ = buffer.store(copy_backward_a,copy_backward_v_dst0,copy_backward_v_byte1)\n  copy_backward_v_src1:usize = int.sub.wrap(copy_backward_v_src0,copy_backward_one)\n  copy_backward_v_dst1:usize = int.sub.wrap(copy_backward_v_dst0,copy_backward_one)\n  copy_backward_v_byte2:u8 = buffer.load(copy_backward_a,copy_backward_v_src1)\n  _ = buffer.store(copy_backward_a,copy_backward_v_dst1,copy_backward_v_byte2)\n  copy_backward_v_src2:usize = int.sub.wrap(copy_backward_v_src1,copy_backward_one)\n  copy_backward_v_dst2:usize = int.sub.wrap(copy_backward_v_dst1,copy_backward_one)\n  copy_backward_v_more:bool = compare.ne(copy_backward_v_src2,copy_backward_stop)\n  branch copy_backward_v_more copy_backward(copy_backward_a,copy_backward_v_src2,copy_backward_v_dst2,copy_backward_stop,copy_backward_tail,copy_backward_end,copy_backward_final,copy_backward_rem,copy_backward_keep,copy_backward_cut,copy_backward_one) backward_tail_check(copy_backward_a,copy_backward_v_src2,copy_backward_v_dst2,copy_backward_tail,copy_backward_end,copy_backward_final,copy_backward_rem,copy_backward_keep,copy_backward_cut,copy_backward_one)\nblock backward_tail_check(backward_tail_check_a:mutbuf,backward_tail_check_sc:usize,backward_tail_check_dc:usize,backward_tail_check_tail:usize,backward_tail_check_end:usize,backward_tail_check_final:usize,backward_tail_check_rem:u64,backward_tail_check_keep:u64,backward_tail_check_cut:u64,backward_tail_check_one:usize)\n  backward_tail_check_v_zero:usize = const() {\"value\":0}\n  backward_tail_check_v_done:bool = compare.eq(backward_tail_check_tail,backward_tail_check_v_zero)\n  branch backward_tail_check_v_done shift_gate(backward_tail_check_a,backward_tail_check_final,backward_tail_check_end,backward_tail_check_rem,backward_tail_check_keep,backward_tail_check_cut) backward_tail(backward_tail_check_a,backward_tail_check_sc,backward_tail_check_dc,backward_tail_check_tail,backward_tail_check_end,backward_tail_check_final,backward_tail_check_rem,backward_tail_check_keep,backward_tail_check_cut,backward_tail_check_one)\nblock backward_tail(backward_tail_a:mutbuf,backward_tail_sc:usize,backward_tail_dc:usize,backward_tail_tail:usize,backward_tail_end:usize,backward_tail_final:usize,backward_tail_rem:u64,backward_tail_keep:u64,backward_tail_cut:u64,backward_tail_one:usize)\n  backward_tail_v_byte:u8 = buffer.load(backward_tail_a,backward_tail_sc)\n  _ = buffer.store(backward_tail_a,backward_tail_dc,backward_tail_v_byte)\n  backward_tail_v_sc:usize = int.sub.wrap(backward_tail_sc,backward_tail_one)\n  backward_tail_v_dc:usize = int.sub.wrap(backward_tail_dc,backward_tail_one)\n  backward_tail_v_tail:usize = int.sub.wrap(backward_tail_tail,backward_tail_one)\n  backward_tail_v_zero:usize = const() {\"value\":0}\n  backward_tail_v_more:bool = compare.ne(backward_tail_v_tail,backward_tail_v_zero)\n  branch backward_tail_v_more backward_tail(backward_tail_a,backward_tail_v_sc,backward_tail_v_dc,backward_tail_v_tail,backward_tail_end,backward_tail_final,backward_tail_rem,backward_tail_keep,backward_tail_cut,backward_tail_one) shift_gate(backward_tail_a,backward_tail_final,backward_tail_end,backward_tail_rem,backward_tail_keep,backward_tail_cut)\nblock shift_gate(shift_gate_a:mutbuf,shift_gate_final:usize,shift_gate_end:usize,shift_gate_rem:u64,shift_gate_keep:u64,shift_gate_cut:u64)\n  shift_gate_v_active:bool = compare.lt(shift_gate_final,shift_gate_end)\n  branch shift_gate_v_active shift_cut_check(shift_gate_a,shift_gate_final,shift_gate_end,shift_gate_rem,shift_gate_keep,shift_gate_cut) final_setup(shift_gate_a,shift_gate_final,shift_gate_rem,shift_gate_keep)\nblock shift_cut_check(shift_cut_check_a:mutbuf,shift_cut_check_final:usize,shift_cut_check_end:usize,shift_cut_check_rem:u64,shift_cut_check_keep:u64,shift_cut_check_cut:u64)\n  shift_cut_check_v_zero:u64 = const() {\"value\":0}\n  shift_cut_check_v_none:bool = compare.eq(shift_cut_check_cut,shift_cut_check_v_zero)\n  branch shift_cut_check_v_none final_setup(shift_cut_check_a,shift_cut_check_final,shift_cut_check_rem,shift_cut_check_keep) shift_setup(shift_cut_check_a,shift_cut_check_final,shift_cut_check_end,shift_cut_check_rem,shift_cut_check_keep,shift_cut_check_cut)\nblock shift_setup(shift_setup_a:mutbuf,shift_setup_final:usize,shift_setup_end:usize,shift_setup_rem:u64,shift_setup_keep:u64,shift_setup_cut:u64)\n  shift_setup_v_n:usize = int.sub.wrap(shift_setup_end,shift_setup_final)\n  shift_setup_v_wide:u64 = int.cast(shift_setup_v_n) {\"mode\":\"wrap\"}\n  shift_setup_v_three:u64 = const() {\"value\":3}\n  shift_setup_v_bits:u64 = int.shl.checked(shift_setup_v_wide,shift_setup_v_three)\n  shift_setup_v_zero:bool = compare.ge(shift_setup_cut,shift_setup_v_bits)\n  branch shift_setup_v_zero zero_setup(shift_setup_a,shift_setup_final,shift_setup_end,shift_setup_rem,shift_setup_keep) right_setup(shift_setup_a,shift_setup_final,shift_setup_end,shift_setup_rem,shift_setup_keep,shift_setup_cut)\nblock zero_setup(zero_setup_a:mutbuf,zero_setup_final:usize,zero_setup_end:usize,zero_setup_rem:u64,zero_setup_keep:u64)\n  zero_setup_v_zero:u8 = const() {\"value\":0}\n  zero_setup_v_one:usize = const() {\"value\":1}\n  jump zero_loop(zero_setup_a,zero_setup_final,zero_setup_end,zero_setup_final,zero_setup_rem,zero_setup_keep,zero_setup_v_zero,zero_setup_v_one)\nblock zero_loop(zero_loop_a:mutbuf,zero_loop_at:usize,zero_loop_end:usize,zero_loop_final:usize,zero_loop_rem:u64,zero_loop_keep:u64,zero_loop_zero:u8,zero_loop_one:usize)\n  _ = buffer.store(zero_loop_a,zero_loop_at,zero_loop_zero)\n  zero_loop_v_next:usize = int.add.wrap(zero_loop_at,zero_loop_one)\n  zero_loop_v_more:bool = compare.lt(zero_loop_v_next,zero_loop_end)\n  branch zero_loop_v_more zero_loop(zero_loop_a,zero_loop_v_next,zero_loop_end,zero_loop_final,zero_loop_rem,zero_loop_keep,zero_loop_zero,zero_loop_one) final_setup(zero_loop_a,zero_loop_final,zero_loop_rem,zero_loop_keep)\nblock right_setup(right_setup_a:mutbuf,right_setup_final:usize,right_setup_end:usize,right_setup_rem:u64,right_setup_keep:u64,right_setup_cut:u64)\n  right_setup_v_three:u64 = const() {\"value\":3}\n  right_setup_v_seven:u64 = const() {\"value\":7}\n  right_setup_v_eight:u64 = const() {\"value\":8}\n  right_setup_v_off:u64 = int.shr.checked(right_setup_cut,right_setup_v_three)\n  right_setup_v_rem:u64 = bit.and(right_setup_cut,right_setup_v_seven)\n  right_setup_v_back:u64 = int.sub.wrap(right_setup_v_eight,right_setup_v_rem)\n  right_setup_v_off_i:usize = int.cast(right_setup_v_off) {\"mode\":\"wrap\"}\n  right_setup_v_at:usize = int.add.wrap(right_setup_final,right_setup_v_off_i)\n  right_setup_v_byte:u8 = buffer.load(right_setup_a,right_setup_v_at)\n  right_setup_v_prev:u64 = int.cast(right_setup_v_byte) {\"mode\":\"wrap\"}\n  right_setup_v_one:usize = const() {\"value\":1}\n  right_setup_v_next:usize = int.add.wrap(right_setup_v_at,right_setup_v_one)\n  right_setup_v_more:bool = compare.lt(right_setup_v_next,right_setup_end)\n  branch right_setup_v_more right_loop(right_setup_a,right_setup_v_next,right_setup_final,right_setup_end,right_setup_rem,right_setup_keep,right_setup_final,right_setup_v_rem,right_setup_v_back,right_setup_v_prev,right_setup_v_one) right_last(right_setup_a,right_setup_final,right_setup_end,right_setup_rem,right_setup_keep,right_setup_final,right_setup_v_rem,right_setup_v_prev,right_setup_v_one)\nblock right_loop(right_loop_a:mutbuf,right_loop_src:usize,right_loop_dst:usize,right_loop_end:usize,right_loop_firstrem:u64,right_loop_keep:u64,right_loop_final:usize,right_loop_shift:u64,right_loop_back:u64,right_loop_prev:u64,right_loop_one:usize)\n  right_loop_v_byte:u8 = buffer.load(right_loop_a,right_loop_src)\n  right_loop_v_wide:u64 = int.cast(right_loop_v_byte) {\"mode\":\"wrap\"}\n  right_loop_v_lo:u64 = int.shr.checked(right_loop_prev,right_loop_shift)\n  right_loop_v_hi:u64 = int.shl.checked(right_loop_v_wide,right_loop_back)\n  right_loop_v_both:u64 = bit.or(right_loop_v_lo,right_loop_v_hi)\n  right_loop_v_out:u8 = int.cast(right_loop_v_both) {\"mode\":\"wrap\"}\n  _ = buffer.store(right_loop_a,right_loop_dst,right_loop_v_out)\n  right_loop_v_sn:usize = int.add.wrap(right_loop_src,right_loop_one)\n  right_loop_v_dn:usize = int.add.wrap(right_loop_dst,right_loop_one)\n  right_loop_v_more:bool = compare.lt(right_loop_v_sn,right_loop_end)\n  branch right_loop_v_more right_loop(right_loop_a,right_loop_v_sn,right_loop_v_dn,right_loop_end,right_loop_firstrem,right_loop_keep,right_loop_final,right_loop_shift,right_loop_back,right_loop_v_wide,right_loop_one) right_last(right_loop_a,right_loop_v_dn,right_loop_end,right_loop_firstrem,right_loop_keep,right_loop_final,right_loop_shift,right_loop_v_wide,right_loop_one)\nblock right_last(right_last_a:mutbuf,right_last_dst:usize,right_last_end:usize,right_last_firstrem:u64,right_last_keep:u64,right_last_final:usize,right_last_shift:u64,right_last_prev:u64,right_last_one:usize)\n  right_last_v_lo:u64 = int.shr.checked(right_last_prev,right_last_shift)\n  right_last_v_out:u8 = int.cast(right_last_v_lo) {\"mode\":\"wrap\"}\n  _ = buffer.store(right_last_a,right_last_dst,right_last_v_out)\n  right_last_v_next:usize = int.add.wrap(right_last_dst,right_last_one)\n  right_last_v_more:bool = compare.lt(right_last_v_next,right_last_end)\n  right_last_v_zero:u8 = const() {\"value\":0}\n  branch right_last_v_more zero_loop(right_last_a,right_last_v_next,right_last_end,right_last_final,right_last_firstrem,right_last_keep,right_last_v_zero,right_last_one) final_setup(right_last_a,right_last_final,right_last_firstrem,right_last_keep)\nblock final_setup(final_setup_a:mutbuf,final_setup_final:usize,final_setup_rem:u64,final_setup_keep:u64)\n  final_setup_v_wb:usize = const() {\"value\":4}\n  final_setup_v_end:usize = int.add.wrap(final_setup_final,final_setup_v_wb)\n  final_setup_v_zero:u64 = const() {\"value\":0}\n  jump final_read(final_setup_a,final_setup_final,final_setup_v_end,final_setup_v_zero,final_setup_v_zero,final_setup_final,final_setup_rem,final_setup_keep)\nblock final_read(final_read_a:mutbuf,final_read_at:usize,final_read_end:usize,final_read_acc:u64,final_read_shift:u64,final_read_final:usize,final_read_rem:u64,final_read_keep:u64)\n  final_read_v_byte:u8 = buffer.load(final_read_a,final_read_at)\n  final_read_v_wide:u64 = int.cast(final_read_v_byte) {\"mode\":\"wrap\"}\n  final_read_v_sh:u64 = int.shl.checked(final_read_v_wide,final_read_shift)\n  final_read_v_acc:u64 = bit.or(final_read_acc,final_read_v_sh)\n  final_read_v_one:usize = const() {\"value\":1}\n  final_read_v_eight:u64 = const() {\"value\":8}\n  final_read_v_next:usize = int.add.wrap(final_read_at,final_read_v_one)\n  final_read_v_shift:u64 = int.add.wrap(final_read_shift,final_read_v_eight)\n  final_read_v_more:bool = compare.lt(final_read_v_next,final_read_end)\n  branch final_read_v_more final_read(final_read_a,final_read_v_next,final_read_end,final_read_v_acc,final_read_v_shift,final_read_final,final_read_rem,final_read_keep) final_mask(final_read_a,final_read_final,final_read_end,final_read_v_acc,final_read_rem,final_read_keep)\nblock final_mask(final_mask_a:mutbuf,final_mask_final:usize,final_mask_end:usize,final_mask_acc:u64,final_mask_rem:u64,final_mask_keep:u64)\n  final_mask_v_all:u64 = const() {\"value\":18446744073709551615}\n  final_mask_v_mask:u64 = int.shl.checked(final_mask_v_all,final_mask_rem)\n  final_mask_v_high:u64 = bit.and(final_mask_acc,final_mask_v_mask)\n  final_mask_v_value:u64 = bit.or(final_mask_v_high,final_mask_keep)\n  final_mask_v_one:usize = const() {\"value\":1}\n  final_mask_v_eight:u64 = const() {\"value\":8}\n  jump final_write(final_mask_a,final_mask_final,final_mask_end,final_mask_v_value,final_mask_v_one,final_mask_v_eight)\nblock final_write(final_write_a:mutbuf,final_write_at:usize,final_write_end:usize,final_write_word:u64,final_write_one:usize,final_write_eight:u64)\n  final_write_v_byte:u8 = int.cast(final_write_word) {\"mode\":\"wrap\"}\n  _ = buffer.store(final_write_a,final_write_at,final_write_v_byte)\n  final_write_v_word:u64 = int.shr.checked(final_write_word,final_write_eight)\n  final_write_v_next:usize = int.add.wrap(final_write_at,final_write_one)\n  final_write_v_more:bool = compare.lt(final_write_v_next,final_write_end)\n  branch final_write_v_more final_write(final_write_a,final_write_v_next,final_write_end,final_write_v_word,final_write_one,final_write_eight) success()\nblock success()\n  success_v_return:u64 = const() {\"value\":0}\n  ret(success_v_return)\nblock invalid()\n  invalid_v_return:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_v_return)\nend\nfn native_linux_bitmap_cut64_v1(start_a:mutbuf,start_packed:u64,start_first:u64,start_cut:u64,start_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_a:mutbuf,start_packed:u64,start_first:u64,start_cut:u64,start_nbits:u64)\n  start_v_len:usize = buffer.len(start_a)\n  start_v_cap:usize = const() {\"value\":8192}\n  start_v_ok:bool = compare.le(start_v_len,start_v_cap)\n  branch start_v_ok normalize(start_a,start_packed,start_first,start_cut,start_nbits,start_v_len) invalid()\nblock normalize(normalize_a:mutbuf,normalize_packed:u64,normalize_first:u64,normalize_cut:u64,normalize_nbits:u64,normalize_len:usize)\n  normalize_v_mask:u64 = const() {\"value\":4294967295}\n  normalize_v_sh:u64 = const() {\"value\":32}\n  normalize_v_s:u64 = bit.and(normalize_packed,normalize_v_mask)\n  normalize_v_d:u64 = int.shr.checked(normalize_packed,normalize_v_sh)\n  normalize_v_first:u64 = bit.and(normalize_first,normalize_v_mask)\n  normalize_v_cut:u64 = bit.and(normalize_cut,normalize_v_mask)\n  normalize_v_n:u64 = bit.and(normalize_nbits,normalize_v_mask)\n  normalize_v_len:u64 = int.cast(normalize_len) {\"mode\":\"wrap\"}\n  normalize_v_cap:u64 = const() {\"value\":32768}\n  normalize_v_ok:bool = compare.le(normalize_v_n,normalize_v_cap)\n  branch normalize_v_ok source_offset(normalize_a,normalize_v_s,normalize_v_d,normalize_v_first,normalize_v_cut,normalize_v_n,normalize_v_len) invalid()\nblock source_offset(source_offset_a:mutbuf,source_offset_s:u64,source_offset_d:u64,source_offset_first:u64,source_offset_cut:u64,source_offset_nbits:u64,source_offset_len:u64)\n  source_offset_v_ok:bool = compare.le(source_offset_s,source_offset_len)\n  branch source_offset_v_ok destination_offset(source_offset_a,source_offset_s,source_offset_d,source_offset_first,source_offset_cut,source_offset_nbits,source_offset_len) invalid()\nblock destination_offset(destination_offset_a:mutbuf,destination_offset_s:u64,destination_offset_d:u64,destination_offset_first:u64,destination_offset_cut:u64,destination_offset_nbits:u64,destination_offset_len:u64)\n  destination_offset_v_ok:bool = compare.le(destination_offset_d,destination_offset_len)\n  branch destination_offset_v_ok layout(destination_offset_a,destination_offset_s,destination_offset_d,destination_offset_first,destination_offset_cut,destination_offset_nbits,destination_offset_len) invalid()\nblock layout(layout_a:mutbuf,layout_s:u64,layout_d:u64,layout_first:u64,layout_cut:u64,layout_nbits:u64,layout_len:u64)\n  layout_v_mask:u64 = const() {\"value\":63}\n  layout_v_log:u64 = const() {\"value\":6}\n  layout_v_wb:u64 = const() {\"value\":8}\n  layout_v_round:u64 = int.add.wrap(layout_nbits,layout_v_mask)\n  layout_v_words:u64 = int.shr.checked(layout_v_round,layout_v_log)\n  layout_v_n:u64 = int.mul.wrap(layout_v_words,layout_v_wb)\n  layout_v_fw:u64 = int.shr.checked(layout_first,layout_v_log)\n  layout_v_fb:u64 = int.mul.wrap(layout_v_fw,layout_v_wb)\n  layout_v_rem:u64 = bit.and(layout_first,layout_v_mask)\n  layout_v_need:u64 = int.add.wrap(layout_v_fb,layout_v_wb)\n  layout_v_final:u64 = int.add.wrap(layout_d,layout_v_fb)\n  layout_v_sl:u64 = int.sub.wrap(layout_len,layout_s)\n  layout_v_dl:u64 = int.sub.wrap(layout_len,layout_d)\n  layout_v_ok:bool = compare.ge(layout_v_sl,layout_v_n)\n  branch layout_v_ok destination_prefix(layout_a,layout_s,layout_d,layout_cut,layout_v_n,layout_v_final,layout_v_rem,layout_v_need,layout_v_sl,layout_v_dl) invalid()\nblock destination_prefix(destination_prefix_a:mutbuf,destination_prefix_s:u64,destination_prefix_d:u64,destination_prefix_cut:u64,destination_prefix_n:u64,destination_prefix_final:u64,destination_prefix_rem:u64,destination_prefix_need:u64,destination_prefix_source_left:u64,destination_prefix_dest_left:u64)\n  destination_prefix_v_ok:bool = compare.ge(destination_prefix_dest_left,destination_prefix_n)\n  branch destination_prefix_v_ok final_extent(destination_prefix_a,destination_prefix_s,destination_prefix_d,destination_prefix_cut,destination_prefix_n,destination_prefix_final,destination_prefix_rem,destination_prefix_need,destination_prefix_source_left,destination_prefix_dest_left) invalid()\nblock final_extent(final_extent_a:mutbuf,final_extent_s:u64,final_extent_d:u64,final_extent_cut:u64,final_extent_n:u64,final_extent_final:u64,final_extent_rem:u64,final_extent_need:u64,final_extent_source_left:u64,final_extent_dest_left:u64)\n  final_extent_v_ok:bool = compare.ge(final_extent_dest_left,final_extent_need)\n  branch final_extent_v_ok keep_test(final_extent_a,final_extent_s,final_extent_d,final_extent_cut,final_extent_n,final_extent_final,final_extent_rem,final_extent_need,final_extent_source_left,final_extent_dest_left) invalid()\nblock keep_test(keep_test_a:mutbuf,keep_test_s:u64,keep_test_d:u64,keep_test_cut:u64,keep_test_n:u64,keep_test_final:u64,keep_test_rem:u64,keep_test_need:u64,keep_test_source_left:u64,keep_test_dest_left:u64)\n  keep_test_v_zero:u64 = const() {\"value\":0}\n  keep_test_v_empty:bool = compare.eq(keep_test_rem,keep_test_v_zero)\n  branch keep_test_v_empty copy_gate(keep_test_a,keep_test_s,keep_test_d,keep_test_cut,keep_test_n,keep_test_final,keep_test_rem,keep_test_v_zero) keep_extent(keep_test_a,keep_test_s,keep_test_d,keep_test_cut,keep_test_n,keep_test_final,keep_test_rem,keep_test_need,keep_test_source_left,keep_test_dest_left)\nblock keep_extent(keep_extent_a:mutbuf,keep_extent_s:u64,keep_extent_d:u64,keep_extent_cut:u64,keep_extent_n:u64,keep_extent_final:u64,keep_extent_rem:u64,keep_extent_need:u64,keep_extent_source_left:u64,keep_extent_dest_left:u64)\n  keep_extent_v_ok:bool = compare.ge(keep_extent_source_left,keep_extent_need)\n  branch keep_extent_v_ok keep_setup(keep_extent_a,keep_extent_s,keep_extent_d,keep_extent_cut,keep_extent_n,keep_extent_final,keep_extent_rem) invalid()\nblock keep_setup(keep_setup_a:mutbuf,keep_setup_s:u64,keep_setup_d:u64,keep_setup_cut:u64,keep_setup_n:u64,keep_setup_final:u64,keep_setup_rem:u64)\n  keep_setup_v_wb:u64 = const() {\"value\":8}\n  keep_setup_v_fb:u64 = int.sub.wrap(keep_setup_final,keep_setup_d)\n  keep_setup_v_address:u64 = int.add.wrap(keep_setup_s,keep_setup_v_fb)\n  keep_setup_v_at:usize = int.cast(keep_setup_v_address) {\"mode\":\"wrap\"}\n  keep_setup_v_end64:u64 = int.add.wrap(keep_setup_v_address,keep_setup_v_wb)\n  keep_setup_v_end:usize = int.cast(keep_setup_v_end64) {\"mode\":\"wrap\"}\n  keep_setup_v_zero:u64 = const() {\"value\":0}\n  jump keep_read(keep_setup_a,keep_setup_s,keep_setup_d,keep_setup_cut,keep_setup_n,keep_setup_final,keep_setup_rem,keep_setup_v_at,keep_setup_v_end,keep_setup_v_zero,keep_setup_v_zero)\nblock keep_read(keep_read_a:mutbuf,keep_read_s:u64,keep_read_d:u64,keep_read_cut:u64,keep_read_n:u64,keep_read_final:u64,keep_read_rem:u64,keep_read_at:usize,keep_read_end:usize,keep_read_acc:u64,keep_read_shift:u64)\n  keep_read_v_byte:u8 = buffer.load(keep_read_a,keep_read_at)\n  keep_read_v_wide:u64 = int.cast(keep_read_v_byte) {\"mode\":\"wrap\"}\n  keep_read_v_shifted:u64 = int.shl.checked(keep_read_v_wide,keep_read_shift)\n  keep_read_v_acc:u64 = bit.or(keep_read_acc,keep_read_v_shifted)\n  keep_read_v_one:usize = const() {\"value\":1}\n  keep_read_v_eight:u64 = const() {\"value\":8}\n  keep_read_v_next:usize = int.add.wrap(keep_read_at,keep_read_v_one)\n  keep_read_v_shift:u64 = int.add.wrap(keep_read_shift,keep_read_v_eight)\n  keep_read_v_more:bool = compare.lt(keep_read_v_next,keep_read_end)\n  branch keep_read_v_more keep_read(keep_read_a,keep_read_s,keep_read_d,keep_read_cut,keep_read_n,keep_read_final,keep_read_rem,keep_read_v_next,keep_read_end,keep_read_v_acc,keep_read_v_shift) keep_mask(keep_read_a,keep_read_s,keep_read_d,keep_read_cut,keep_read_n,keep_read_final,keep_read_rem,keep_read_v_acc)\nblock keep_mask(keep_mask_a:mutbuf,keep_mask_s:u64,keep_mask_d:u64,keep_mask_cut:u64,keep_mask_n:u64,keep_mask_final:u64,keep_mask_rem:u64,keep_mask_acc:u64)\n  keep_mask_v_one:u64 = const() {\"value\":1}\n  keep_mask_v_power:u64 = int.shl.checked(keep_mask_v_one,keep_mask_rem)\n  keep_mask_v_mask:u64 = int.sub.wrap(keep_mask_v_power,keep_mask_v_one)\n  keep_mask_v_keep:u64 = bit.and(keep_mask_acc,keep_mask_v_mask)\n  jump copy_gate(keep_mask_a,keep_mask_s,keep_mask_d,keep_mask_cut,keep_mask_n,keep_mask_final,keep_mask_rem,keep_mask_v_keep)\nblock copy_gate(copy_gate_a:mutbuf,copy_gate_s:u64,copy_gate_d:u64,copy_gate_cut:u64,copy_gate_n:u64,copy_gate_final:u64,copy_gate_rem:u64,copy_gate_keep:u64)\n  copy_gate_v_zero:u64 = const() {\"value\":0}\n  copy_gate_v_empty:bool = compare.eq(copy_gate_n,copy_gate_v_zero)\n  copy_gate_v_final:usize = int.cast(copy_gate_final) {\"mode\":\"wrap\"}\n  branch copy_gate_v_empty final_setup(copy_gate_a,copy_gate_v_final,copy_gate_rem,copy_gate_keep) copy_arithmetic(copy_gate_a,copy_gate_s,copy_gate_d,copy_gate_cut,copy_gate_n,copy_gate_final,copy_gate_rem,copy_gate_keep)\nblock copy_arithmetic(copy_arithmetic_a:mutbuf,copy_arithmetic_s:u64,copy_arithmetic_d:u64,copy_arithmetic_cut:u64,copy_arithmetic_n:u64,copy_arithmetic_final:u64,copy_arithmetic_rem:u64,copy_arithmetic_keep:u64)\n  copy_arithmetic_v_magic:u64 = const() {\"value\":2863311531}\n  copy_arithmetic_v_prod:u64 = int.mul.wrap(copy_arithmetic_n,copy_arithmetic_v_magic)\n  copy_arithmetic_v_sh:u64 = const() {\"value\":33}\n  copy_arithmetic_v_groups:u64 = int.shr.checked(copy_arithmetic_v_prod,copy_arithmetic_v_sh)\n  copy_arithmetic_v_three:u64 = const() {\"value\":3}\n  copy_arithmetic_v_bulk:u64 = int.mul.wrap(copy_arithmetic_v_groups,copy_arithmetic_v_three)\n  copy_arithmetic_v_tail:u64 = int.sub.wrap(copy_arithmetic_n,copy_arithmetic_v_bulk)\n  copy_arithmetic_v_s:usize = int.cast(copy_arithmetic_s) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_d:usize = int.cast(copy_arithmetic_d) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_bulk_i:usize = int.cast(copy_arithmetic_v_bulk) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_tail_i:usize = int.cast(copy_arithmetic_v_tail) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_end64:u64 = int.add.wrap(copy_arithmetic_d,copy_arithmetic_n)\n  copy_arithmetic_v_end:usize = int.cast(copy_arithmetic_v_end64) {\"mode\":\"wrap\"}\n  copy_arithmetic_v_final:usize = int.cast(copy_arithmetic_final) {\"mode\":\"wrap\"}\n  jump copy_direction(copy_arithmetic_a,copy_arithmetic_v_s,copy_arithmetic_v_d,copy_arithmetic_v_bulk_i,copy_arithmetic_v_tail_i,copy_arithmetic_v_end,copy_arithmetic_v_final,copy_arithmetic_rem,copy_arithmetic_keep,copy_arithmetic_cut)\nblock copy_direction(copy_direction_a:mutbuf,copy_direction_s:usize,copy_direction_d:usize,copy_direction_bulk:usize,copy_direction_tail:usize,copy_direction_end:usize,copy_direction_final:usize,copy_direction_rem:u64,copy_direction_keep:u64,copy_direction_cut:u64)\n  copy_direction_v_forward:bool = compare.le(copy_direction_d,copy_direction_s)\n  branch copy_direction_v_forward forward_setup(copy_direction_a,copy_direction_s,copy_direction_d,copy_direction_bulk,copy_direction_tail,copy_direction_end,copy_direction_final,copy_direction_rem,copy_direction_keep,copy_direction_cut) backward_setup(copy_direction_a,copy_direction_s,copy_direction_d,copy_direction_bulk,copy_direction_tail,copy_direction_end,copy_direction_final,copy_direction_rem,copy_direction_keep,copy_direction_cut)\nblock forward_setup(forward_setup_a:mutbuf,forward_setup_s:usize,forward_setup_d:usize,forward_setup_bulk:usize,forward_setup_tail:usize,forward_setup_end:usize,forward_setup_final:usize,forward_setup_rem:u64,forward_setup_keep:u64,forward_setup_cut:u64)\n  forward_setup_v_stop:usize = int.add.wrap(forward_setup_s,forward_setup_bulk)\n  forward_setup_v_one:usize = const() {\"value\":1}\n  jump copy_forward(forward_setup_a,forward_setup_s,forward_setup_d,forward_setup_v_stop,forward_setup_tail,forward_setup_end,forward_setup_final,forward_setup_rem,forward_setup_keep,forward_setup_cut,forward_setup_v_one)\nblock backward_setup(backward_setup_a:mutbuf,backward_setup_s:usize,backward_setup_d:usize,backward_setup_bulk:usize,backward_setup_tail:usize,backward_setup_end:usize,backward_setup_final:usize,backward_setup_rem:u64,backward_setup_keep:u64,backward_setup_cut:u64)\n  backward_setup_v_n:usize = int.sub.wrap(backward_setup_end,backward_setup_d)\n  backward_setup_v_se:usize = int.add.wrap(backward_setup_s,backward_setup_v_n)\n  backward_setup_v_one:usize = const() {\"value\":1}\n  backward_setup_v_sc:usize = int.sub.wrap(backward_setup_v_se,backward_setup_v_one)\n  backward_setup_v_dc:usize = int.sub.wrap(backward_setup_end,backward_setup_v_one)\n  backward_setup_v_stop:usize = int.sub.wrap(backward_setup_v_sc,backward_setup_bulk)\n  jump copy_backward(backward_setup_a,backward_setup_v_sc,backward_setup_v_dc,backward_setup_v_stop,backward_setup_tail,backward_setup_end,backward_setup_final,backward_setup_rem,backward_setup_keep,backward_setup_cut,backward_setup_v_one)\nblock copy_forward(copy_forward_a:mutbuf,copy_forward_sc:usize,copy_forward_dc:usize,copy_forward_stop:usize,copy_forward_tail:usize,copy_forward_end:usize,copy_forward_final:usize,copy_forward_rem:u64,copy_forward_keep:u64,copy_forward_cut:u64,copy_forward_one:usize)\n  copy_forward_v_byte0:u8 = buffer.load(copy_forward_a,copy_forward_sc)\n  _ = buffer.store(copy_forward_a,copy_forward_dc,copy_forward_v_byte0)\n  copy_forward_v_src0:usize = int.add.wrap(copy_forward_sc,copy_forward_one)\n  copy_forward_v_dst0:usize = int.add.wrap(copy_forward_dc,copy_forward_one)\n  copy_forward_v_byte1:u8 = buffer.load(copy_forward_a,copy_forward_v_src0)\n  _ = buffer.store(copy_forward_a,copy_forward_v_dst0,copy_forward_v_byte1)\n  copy_forward_v_src1:usize = int.add.wrap(copy_forward_v_src0,copy_forward_one)\n  copy_forward_v_dst1:usize = int.add.wrap(copy_forward_v_dst0,copy_forward_one)\n  copy_forward_v_byte2:u8 = buffer.load(copy_forward_a,copy_forward_v_src1)\n  _ = buffer.store(copy_forward_a,copy_forward_v_dst1,copy_forward_v_byte2)\n  copy_forward_v_src2:usize = int.add.wrap(copy_forward_v_src1,copy_forward_one)\n  copy_forward_v_dst2:usize = int.add.wrap(copy_forward_v_dst1,copy_forward_one)\n  copy_forward_v_more:bool = compare.ne(copy_forward_v_src2,copy_forward_stop)\n  branch copy_forward_v_more copy_forward(copy_forward_a,copy_forward_v_src2,copy_forward_v_dst2,copy_forward_stop,copy_forward_tail,copy_forward_end,copy_forward_final,copy_forward_rem,copy_forward_keep,copy_forward_cut,copy_forward_one) forward_tail_check(copy_forward_a,copy_forward_v_src2,copy_forward_v_dst2,copy_forward_tail,copy_forward_end,copy_forward_final,copy_forward_rem,copy_forward_keep,copy_forward_cut,copy_forward_one)\nblock forward_tail_check(forward_tail_check_a:mutbuf,forward_tail_check_sc:usize,forward_tail_check_dc:usize,forward_tail_check_tail:usize,forward_tail_check_end:usize,forward_tail_check_final:usize,forward_tail_check_rem:u64,forward_tail_check_keep:u64,forward_tail_check_cut:u64,forward_tail_check_one:usize)\n  forward_tail_check_v_zero:usize = const() {\"value\":0}\n  forward_tail_check_v_done:bool = compare.eq(forward_tail_check_tail,forward_tail_check_v_zero)\n  branch forward_tail_check_v_done shift_gate(forward_tail_check_a,forward_tail_check_final,forward_tail_check_end,forward_tail_check_rem,forward_tail_check_keep,forward_tail_check_cut) forward_tail(forward_tail_check_a,forward_tail_check_sc,forward_tail_check_dc,forward_tail_check_tail,forward_tail_check_end,forward_tail_check_final,forward_tail_check_rem,forward_tail_check_keep,forward_tail_check_cut,forward_tail_check_one)\nblock forward_tail(forward_tail_a:mutbuf,forward_tail_sc:usize,forward_tail_dc:usize,forward_tail_tail:usize,forward_tail_end:usize,forward_tail_final:usize,forward_tail_rem:u64,forward_tail_keep:u64,forward_tail_cut:u64,forward_tail_one:usize)\n  forward_tail_v_byte:u8 = buffer.load(forward_tail_a,forward_tail_sc)\n  _ = buffer.store(forward_tail_a,forward_tail_dc,forward_tail_v_byte)\n  forward_tail_v_sc:usize = int.add.wrap(forward_tail_sc,forward_tail_one)\n  forward_tail_v_dc:usize = int.add.wrap(forward_tail_dc,forward_tail_one)\n  forward_tail_v_tail:usize = int.sub.wrap(forward_tail_tail,forward_tail_one)\n  forward_tail_v_zero:usize = const() {\"value\":0}\n  forward_tail_v_more:bool = compare.ne(forward_tail_v_tail,forward_tail_v_zero)\n  branch forward_tail_v_more forward_tail(forward_tail_a,forward_tail_v_sc,forward_tail_v_dc,forward_tail_v_tail,forward_tail_end,forward_tail_final,forward_tail_rem,forward_tail_keep,forward_tail_cut,forward_tail_one) shift_gate(forward_tail_a,forward_tail_final,forward_tail_end,forward_tail_rem,forward_tail_keep,forward_tail_cut)\nblock copy_backward(copy_backward_a:mutbuf,copy_backward_sc:usize,copy_backward_dc:usize,copy_backward_stop:usize,copy_backward_tail:usize,copy_backward_end:usize,copy_backward_final:usize,copy_backward_rem:u64,copy_backward_keep:u64,copy_backward_cut:u64,copy_backward_one:usize)\n  copy_backward_v_byte0:u8 = buffer.load(copy_backward_a,copy_backward_sc)\n  _ = buffer.store(copy_backward_a,copy_backward_dc,copy_backward_v_byte0)\n  copy_backward_v_src0:usize = int.sub.wrap(copy_backward_sc,copy_backward_one)\n  copy_backward_v_dst0:usize = int.sub.wrap(copy_backward_dc,copy_backward_one)\n  copy_backward_v_byte1:u8 = buffer.load(copy_backward_a,copy_backward_v_src0)\n  _ = buffer.store(copy_backward_a,copy_backward_v_dst0,copy_backward_v_byte1)\n  copy_backward_v_src1:usize = int.sub.wrap(copy_backward_v_src0,copy_backward_one)\n  copy_backward_v_dst1:usize = int.sub.wrap(copy_backward_v_dst0,copy_backward_one)\n  copy_backward_v_byte2:u8 = buffer.load(copy_backward_a,copy_backward_v_src1)\n  _ = buffer.store(copy_backward_a,copy_backward_v_dst1,copy_backward_v_byte2)\n  copy_backward_v_src2:usize = int.sub.wrap(copy_backward_v_src1,copy_backward_one)\n  copy_backward_v_dst2:usize = int.sub.wrap(copy_backward_v_dst1,copy_backward_one)\n  copy_backward_v_more:bool = compare.ne(copy_backward_v_src2,copy_backward_stop)\n  branch copy_backward_v_more copy_backward(copy_backward_a,copy_backward_v_src2,copy_backward_v_dst2,copy_backward_stop,copy_backward_tail,copy_backward_end,copy_backward_final,copy_backward_rem,copy_backward_keep,copy_backward_cut,copy_backward_one) backward_tail_check(copy_backward_a,copy_backward_v_src2,copy_backward_v_dst2,copy_backward_tail,copy_backward_end,copy_backward_final,copy_backward_rem,copy_backward_keep,copy_backward_cut,copy_backward_one)\nblock backward_tail_check(backward_tail_check_a:mutbuf,backward_tail_check_sc:usize,backward_tail_check_dc:usize,backward_tail_check_tail:usize,backward_tail_check_end:usize,backward_tail_check_final:usize,backward_tail_check_rem:u64,backward_tail_check_keep:u64,backward_tail_check_cut:u64,backward_tail_check_one:usize)\n  backward_tail_check_v_zero:usize = const() {\"value\":0}\n  backward_tail_check_v_done:bool = compare.eq(backward_tail_check_tail,backward_tail_check_v_zero)\n  branch backward_tail_check_v_done shift_gate(backward_tail_check_a,backward_tail_check_final,backward_tail_check_end,backward_tail_check_rem,backward_tail_check_keep,backward_tail_check_cut) backward_tail(backward_tail_check_a,backward_tail_check_sc,backward_tail_check_dc,backward_tail_check_tail,backward_tail_check_end,backward_tail_check_final,backward_tail_check_rem,backward_tail_check_keep,backward_tail_check_cut,backward_tail_check_one)\nblock backward_tail(backward_tail_a:mutbuf,backward_tail_sc:usize,backward_tail_dc:usize,backward_tail_tail:usize,backward_tail_end:usize,backward_tail_final:usize,backward_tail_rem:u64,backward_tail_keep:u64,backward_tail_cut:u64,backward_tail_one:usize)\n  backward_tail_v_byte:u8 = buffer.load(backward_tail_a,backward_tail_sc)\n  _ = buffer.store(backward_tail_a,backward_tail_dc,backward_tail_v_byte)\n  backward_tail_v_sc:usize = int.sub.wrap(backward_tail_sc,backward_tail_one)\n  backward_tail_v_dc:usize = int.sub.wrap(backward_tail_dc,backward_tail_one)\n  backward_tail_v_tail:usize = int.sub.wrap(backward_tail_tail,backward_tail_one)\n  backward_tail_v_zero:usize = const() {\"value\":0}\n  backward_tail_v_more:bool = compare.ne(backward_tail_v_tail,backward_tail_v_zero)\n  branch backward_tail_v_more backward_tail(backward_tail_a,backward_tail_v_sc,backward_tail_v_dc,backward_tail_v_tail,backward_tail_end,backward_tail_final,backward_tail_rem,backward_tail_keep,backward_tail_cut,backward_tail_one) shift_gate(backward_tail_a,backward_tail_final,backward_tail_end,backward_tail_rem,backward_tail_keep,backward_tail_cut)\nblock shift_gate(shift_gate_a:mutbuf,shift_gate_final:usize,shift_gate_end:usize,shift_gate_rem:u64,shift_gate_keep:u64,shift_gate_cut:u64)\n  shift_gate_v_active:bool = compare.lt(shift_gate_final,shift_gate_end)\n  branch shift_gate_v_active shift_cut_check(shift_gate_a,shift_gate_final,shift_gate_end,shift_gate_rem,shift_gate_keep,shift_gate_cut) final_setup(shift_gate_a,shift_gate_final,shift_gate_rem,shift_gate_keep)\nblock shift_cut_check(shift_cut_check_a:mutbuf,shift_cut_check_final:usize,shift_cut_check_end:usize,shift_cut_check_rem:u64,shift_cut_check_keep:u64,shift_cut_check_cut:u64)\n  shift_cut_check_v_zero:u64 = const() {\"value\":0}\n  shift_cut_check_v_none:bool = compare.eq(shift_cut_check_cut,shift_cut_check_v_zero)\n  branch shift_cut_check_v_none final_setup(shift_cut_check_a,shift_cut_check_final,shift_cut_check_rem,shift_cut_check_keep) shift_setup(shift_cut_check_a,shift_cut_check_final,shift_cut_check_end,shift_cut_check_rem,shift_cut_check_keep,shift_cut_check_cut)\nblock shift_setup(shift_setup_a:mutbuf,shift_setup_final:usize,shift_setup_end:usize,shift_setup_rem:u64,shift_setup_keep:u64,shift_setup_cut:u64)\n  shift_setup_v_n:usize = int.sub.wrap(shift_setup_end,shift_setup_final)\n  shift_setup_v_wide:u64 = int.cast(shift_setup_v_n) {\"mode\":\"wrap\"}\n  shift_setup_v_three:u64 = const() {\"value\":3}\n  shift_setup_v_bits:u64 = int.shl.checked(shift_setup_v_wide,shift_setup_v_three)\n  shift_setup_v_zero:bool = compare.ge(shift_setup_cut,shift_setup_v_bits)\n  branch shift_setup_v_zero zero_setup(shift_setup_a,shift_setup_final,shift_setup_end,shift_setup_rem,shift_setup_keep) right_setup(shift_setup_a,shift_setup_final,shift_setup_end,shift_setup_rem,shift_setup_keep,shift_setup_cut)\nblock zero_setup(zero_setup_a:mutbuf,zero_setup_final:usize,zero_setup_end:usize,zero_setup_rem:u64,zero_setup_keep:u64)\n  zero_setup_v_zero:u8 = const() {\"value\":0}\n  zero_setup_v_one:usize = const() {\"value\":1}\n  jump zero_loop(zero_setup_a,zero_setup_final,zero_setup_end,zero_setup_final,zero_setup_rem,zero_setup_keep,zero_setup_v_zero,zero_setup_v_one)\nblock zero_loop(zero_loop_a:mutbuf,zero_loop_at:usize,zero_loop_end:usize,zero_loop_final:usize,zero_loop_rem:u64,zero_loop_keep:u64,zero_loop_zero:u8,zero_loop_one:usize)\n  _ = buffer.store(zero_loop_a,zero_loop_at,zero_loop_zero)\n  zero_loop_v_next:usize = int.add.wrap(zero_loop_at,zero_loop_one)\n  zero_loop_v_more:bool = compare.lt(zero_loop_v_next,zero_loop_end)\n  branch zero_loop_v_more zero_loop(zero_loop_a,zero_loop_v_next,zero_loop_end,zero_loop_final,zero_loop_rem,zero_loop_keep,zero_loop_zero,zero_loop_one) final_setup(zero_loop_a,zero_loop_final,zero_loop_rem,zero_loop_keep)\nblock right_setup(right_setup_a:mutbuf,right_setup_final:usize,right_setup_end:usize,right_setup_rem:u64,right_setup_keep:u64,right_setup_cut:u64)\n  right_setup_v_three:u64 = const() {\"value\":3}\n  right_setup_v_seven:u64 = const() {\"value\":7}\n  right_setup_v_eight:u64 = const() {\"value\":8}\n  right_setup_v_off:u64 = int.shr.checked(right_setup_cut,right_setup_v_three)\n  right_setup_v_rem:u64 = bit.and(right_setup_cut,right_setup_v_seven)\n  right_setup_v_back:u64 = int.sub.wrap(right_setup_v_eight,right_setup_v_rem)\n  right_setup_v_off_i:usize = int.cast(right_setup_v_off) {\"mode\":\"wrap\"}\n  right_setup_v_at:usize = int.add.wrap(right_setup_final,right_setup_v_off_i)\n  right_setup_v_byte:u8 = buffer.load(right_setup_a,right_setup_v_at)\n  right_setup_v_prev:u64 = int.cast(right_setup_v_byte) {\"mode\":\"wrap\"}\n  right_setup_v_one:usize = const() {\"value\":1}\n  right_setup_v_next:usize = int.add.wrap(right_setup_v_at,right_setup_v_one)\n  right_setup_v_more:bool = compare.lt(right_setup_v_next,right_setup_end)\n  branch right_setup_v_more right_loop(right_setup_a,right_setup_v_next,right_setup_final,right_setup_end,right_setup_rem,right_setup_keep,right_setup_final,right_setup_v_rem,right_setup_v_back,right_setup_v_prev,right_setup_v_one) right_last(right_setup_a,right_setup_final,right_setup_end,right_setup_rem,right_setup_keep,right_setup_final,right_setup_v_rem,right_setup_v_prev,right_setup_v_one)\nblock right_loop(right_loop_a:mutbuf,right_loop_src:usize,right_loop_dst:usize,right_loop_end:usize,right_loop_firstrem:u64,right_loop_keep:u64,right_loop_final:usize,right_loop_shift:u64,right_loop_back:u64,right_loop_prev:u64,right_loop_one:usize)\n  right_loop_v_byte:u8 = buffer.load(right_loop_a,right_loop_src)\n  right_loop_v_wide:u64 = int.cast(right_loop_v_byte) {\"mode\":\"wrap\"}\n  right_loop_v_lo:u64 = int.shr.checked(right_loop_prev,right_loop_shift)\n  right_loop_v_hi:u64 = int.shl.checked(right_loop_v_wide,right_loop_back)\n  right_loop_v_both:u64 = bit.or(right_loop_v_lo,right_loop_v_hi)\n  right_loop_v_out:u8 = int.cast(right_loop_v_both) {\"mode\":\"wrap\"}\n  _ = buffer.store(right_loop_a,right_loop_dst,right_loop_v_out)\n  right_loop_v_sn:usize = int.add.wrap(right_loop_src,right_loop_one)\n  right_loop_v_dn:usize = int.add.wrap(right_loop_dst,right_loop_one)\n  right_loop_v_more:bool = compare.lt(right_loop_v_sn,right_loop_end)\n  branch right_loop_v_more right_loop(right_loop_a,right_loop_v_sn,right_loop_v_dn,right_loop_end,right_loop_firstrem,right_loop_keep,right_loop_final,right_loop_shift,right_loop_back,right_loop_v_wide,right_loop_one) right_last(right_loop_a,right_loop_v_dn,right_loop_end,right_loop_firstrem,right_loop_keep,right_loop_final,right_loop_shift,right_loop_v_wide,right_loop_one)\nblock right_last(right_last_a:mutbuf,right_last_dst:usize,right_last_end:usize,right_last_firstrem:u64,right_last_keep:u64,right_last_final:usize,right_last_shift:u64,right_last_prev:u64,right_last_one:usize)\n  right_last_v_lo:u64 = int.shr.checked(right_last_prev,right_last_shift)\n  right_last_v_out:u8 = int.cast(right_last_v_lo) {\"mode\":\"wrap\"}\n  _ = buffer.store(right_last_a,right_last_dst,right_last_v_out)\n  right_last_v_next:usize = int.add.wrap(right_last_dst,right_last_one)\n  right_last_v_more:bool = compare.lt(right_last_v_next,right_last_end)\n  right_last_v_zero:u8 = const() {\"value\":0}\n  branch right_last_v_more zero_loop(right_last_a,right_last_v_next,right_last_end,right_last_final,right_last_firstrem,right_last_keep,right_last_v_zero,right_last_one) final_setup(right_last_a,right_last_final,right_last_firstrem,right_last_keep)\nblock final_setup(final_setup_a:mutbuf,final_setup_final:usize,final_setup_rem:u64,final_setup_keep:u64)\n  final_setup_v_wb:usize = const() {\"value\":8}\n  final_setup_v_end:usize = int.add.wrap(final_setup_final,final_setup_v_wb)\n  final_setup_v_zero:u64 = const() {\"value\":0}\n  jump final_read(final_setup_a,final_setup_final,final_setup_v_end,final_setup_v_zero,final_setup_v_zero,final_setup_final,final_setup_rem,final_setup_keep)\nblock final_read(final_read_a:mutbuf,final_read_at:usize,final_read_end:usize,final_read_acc:u64,final_read_shift:u64,final_read_final:usize,final_read_rem:u64,final_read_keep:u64)\n  final_read_v_byte:u8 = buffer.load(final_read_a,final_read_at)\n  final_read_v_wide:u64 = int.cast(final_read_v_byte) {\"mode\":\"wrap\"}\n  final_read_v_sh:u64 = int.shl.checked(final_read_v_wide,final_read_shift)\n  final_read_v_acc:u64 = bit.or(final_read_acc,final_read_v_sh)\n  final_read_v_one:usize = const() {\"value\":1}\n  final_read_v_eight:u64 = const() {\"value\":8}\n  final_read_v_next:usize = int.add.wrap(final_read_at,final_read_v_one)\n  final_read_v_shift:u64 = int.add.wrap(final_read_shift,final_read_v_eight)\n  final_read_v_more:bool = compare.lt(final_read_v_next,final_read_end)\n  branch final_read_v_more final_read(final_read_a,final_read_v_next,final_read_end,final_read_v_acc,final_read_v_shift,final_read_final,final_read_rem,final_read_keep) final_mask(final_read_a,final_read_final,final_read_end,final_read_v_acc,final_read_rem,final_read_keep)\nblock final_mask(final_mask_a:mutbuf,final_mask_final:usize,final_mask_end:usize,final_mask_acc:u64,final_mask_rem:u64,final_mask_keep:u64)\n  final_mask_v_all:u64 = const() {\"value\":18446744073709551615}\n  final_mask_v_mask:u64 = int.shl.checked(final_mask_v_all,final_mask_rem)\n  final_mask_v_high:u64 = bit.and(final_mask_acc,final_mask_v_mask)\n  final_mask_v_value:u64 = bit.or(final_mask_v_high,final_mask_keep)\n  final_mask_v_one:usize = const() {\"value\":1}\n  final_mask_v_eight:u64 = const() {\"value\":8}\n  jump final_write(final_mask_a,final_mask_final,final_mask_end,final_mask_v_value,final_mask_v_one,final_mask_v_eight)\nblock final_write(final_write_a:mutbuf,final_write_at:usize,final_write_end:usize,final_write_word:u64,final_write_one:usize,final_write_eight:u64)\n  final_write_v_byte:u8 = int.cast(final_write_word) {\"mode\":\"wrap\"}\n  _ = buffer.store(final_write_a,final_write_at,final_write_v_byte)\n  final_write_v_word:u64 = int.shr.checked(final_write_word,final_write_eight)\n  final_write_v_next:usize = int.add.wrap(final_write_at,final_write_one)\n  final_write_v_more:bool = compare.lt(final_write_v_next,final_write_end)\n  branch final_write_v_more final_write(final_write_a,final_write_v_next,final_write_end,final_write_v_word,final_write_one,final_write_eight) success()\nblock success()\n  success_v_return:u64 = const() {\"value\":0}\n  ret(success_v_return)\nblock invalid()\n  invalid_v_return:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_v_return)\nend\n"

def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(data):
    require(type(data) is bytes, "raw complete bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}


def verify_pin(row, data, mode):
    require(type(row) is dict and set(row) == {"path", "mode", "bytes", "sha256", "git_blob"},
            "exact source pin metadata")
    require(type(row["path"]) is str and row["path"] and not Path(row["path"]).is_absolute()
            and ".." not in Path(row["path"]).parts, "relative declared source pin")
    require(type(row["bytes"]) is int and row["bytes"] >= 0 and
            type(row["mode"]) is int and row["mode"] == 0o644 and
            type(mode) is int and mode == row["mode"], "exact pinned size and mode")
    require(type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"]) is not None
            and type(row["git_blob"]) is str and re.fullmatch("[0-9a-f]{40}", row["git_blob"]) is not None,
            "canonical pin digests")
    require(type(data) is bytes and identity(data) == {key: row[key] for key in
            ("bytes", "sha256", "git_blob")}, "complete pinned bytes: " + row["path"])
    return data


def read_pin(row):
    path = ROOT / row["path"]
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "regular single-link pinned file")
    return verify_pin(row, path.read_bytes(), st.st_mode & 0o777)



def source_paths():
    return tuple(ROOT / path for path in sorted(set(CORE_PATHS) | {r["path"] for r in PINS}))


def derive_source():
    return PUBLIC_SOURCE.encode("ascii")


def abi_contract():
    return json.loads(ABI_BYTES)


def annotation(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate annotation key")
            result[key] = value
        return result
    return json.loads(text or "null", object_pairs_hook=unique)


def parameters(text):
    result = []
    for field in text.split(",") if text else ():
        match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool|readbuf|mutbuf)", field)
        require(match is not None, "typed scalar/view parameter")
        result.append(match.groups())
    require(len(result) == len({name for name, _ in result}), "unique parameters")
    return tuple(result)


def arguments(text):
    result = tuple(text.split(",")) if text else ()
    require(all(re.fullmatch(NAME, value) for value in result), "argument names")
    return result


def compiler_shape(source_bytes):
    require(type(source_bytes) is bytes, "complete ASCII source bytes")
    source = source_bytes.decode("ascii")
    require(type(source) is str and 0 < len(source) <= 65536 and source.endswith("\n"), "complete bounded source")
    lines = source.splitlines()
    require(len(lines) <= 1024 and tuple(lines[:2]) == (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + ",".join(EXPORTS) + ")"), "exact public profile")
    functions = {}
    function = block = None
    for line in lines[2:]:
        match = re.fullmatch(r"fn (" + NAME + r")\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(start\)", line)
        if match:
            require(function is None, "no nested function")
            name, raw_parameters, raw_effects = match.groups()
            require(name in SIGNATURES and name not in functions, "exact unique functions")
            params = parameters(raw_parameters)
            effects = tuple(raw_effects.split(",")) if raw_effects else ()
            require((tuple(t for _, t in params), effects) == SIGNATURES[name], "signature/effects")
            function = {"name": name, "parameters": params, "effects": effects, "blocks": {}}
            functions[name] = function
            block = None
            continue
        if line == "end":
            require(function is not None and block is not None, "complete function")
            function = block = None
            continue
        require(function is not None, "outside function or blank line")
        match = re.fullmatch(r"block (" + NAME + r")\(([^)]*)\)", line)
        if match:
            name, raw_parameters = match.groups()
            require(name not in function["blocks"], "unique block")
            block = {"parameters": parameters(raw_parameters), "lines": []}
            function["blocks"][name] = block
            continue
        require(block is not None and line.startswith("  "), "instruction indentation")
        block["lines"].append(line[2:])
    require(function is None and tuple(functions) == EXPORTS, "complete exact functions")
    calls = {name: set() for name in functions}
    for function in functions.values():
        definitions = set()
        blocks = function["blocks"]
        require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-cut blocks")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        require(sum(2 if typ in ("readbuf", "mutbuf") else 1 for _, typ in function["parameters"]) <= 6, "six flattened words per function")
        for block in blocks.values():
            require(len(block["parameters"]) <= 16 and
                    sum(2 if typ in ("readbuf", "mutbuf") else 1
                        for _, typ in block["parameters"]) <= 16,
                    "qualified compiler typed and physical block parameter caps")
            scope = dict(block["parameters"])
            require(definitions.isdisjoint(scope), "function-wide SSA block parameters")
            definitions.update(scope)
            require(1 <= len(block["lines"]) <= 16, "bounded instructions")
            code = []
            def edge(target, raw_args):
                args = arguments(raw_args)
                require(target in blocks and target != "start", "known non-entry edge")
                require(all(x in scope for x in args), "edge SSA values")
                require(tuple(scope[x] for x in args) == tuple(t for _, t in blocks[target]["parameters"]), "all edge types")
                return target, args
            for index, line in enumerate(block["lines"]):
                last = index == len(block["lines"]) - 1
                match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if match:
                    require(not last, "assignment requires terminal")
                    name, typ, op, raw_args, raw_annotation = match.groups()
                    args = arguments(raw_args)
                    require(name not in scope and all(x in scope for x in args), "block-local SSA")
                    types = tuple(scope[x] for x in args)
                    literal = None
                    if op == "const":
                        literal_object = annotation(raw_annotation)
                        require(not args and type(literal_object) is dict and set(literal_object) == {"value"}, "constant annotation")
                        literal = literal_object["value"]
                        require(type(literal) is int and 0 <= literal <= LIMITS[typ], "typed constant range")
                    elif op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
                        require(raw_annotation is None and typ in ("u64", "usize") and types == (typ, typ), "wrapping arithmetic types")
                    elif op in ("int.shl.checked", "int.shr.checked"):
                        require(raw_annotation is None and typ == "u64" and types == ("u64", "u64"), "checked shift types")
                        require("trap" in function["effects"], "checked shift effect")
                    elif op in ("bit.and", "bit.or"):
                        require(raw_annotation is None and typ == "u64" and types == ("u64", "u64"), "bit operation types")
                    elif op == "bit.not":
                        require(raw_annotation is None and typ == "u64" and types == ("u64",), "unary bit complement type")
                    elif op in ("compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"):
                        require(raw_annotation is None and typ == "bool" and len(types) == 2 and
                                types[0] == types[1] and types[0] in ("u64", "usize"), "unsigned comparison types")
                    elif op == "buffer.len":
                        require(raw_annotation is None and typ == "usize" and types in (("readbuf",), ("mutbuf",)), "view length types")
                    elif op == "buffer.load":
                        require(raw_annotation is None and typ == "u8" and types == ("mutbuf", "usize"), "mutable byte load types")
                        require({"read", "trap"} <= set(function["effects"]), "byte load effects")
                    elif op == "int.cast":
                        require(typ in ("u64", "usize", "u8") and len(types) == 1 and types[0] in ("u64", "usize", "u8") and annotation(raw_annotation) == {"mode": "wrap"}, "unsigned wrapping cast")
                    elif op == "call":
                        call = annotation(raw_annotation)
                        require(type(call) is dict and set(call) == {"function"}, "exact named call annotation")
                        literal = call["function"]
                        require(type(literal) is str and literal in SIGNATURES and typ == "u64" and types == SIGNATURES[literal][0], "complete local call signature")
                        require(set(SIGNATURES[literal][1]) <= set(function["effects"]), "call effect inclusion")
                        calls[function["name"]].add(literal)
                    else:
                        raise ValueError("operation outside leaf grammar")
                    require(name not in definitions, "function-wide SSA instruction result")
                    definitions.add(name)
                    scope[name] = typ
                    code.append(("assign", name, typ, op, args, literal))
                    continue
                match = re.fullmatch(r"_ = buffer.store\(([^)]*)\)", line)
                if match:
                    require(not last and {"write", "trap"} <= set(function["effects"]), "store effects and terminal")
                    args = arguments(match.group(1))
                    require(all(x in scope for x in args) and tuple(scope[x] for x in args) == ("mutbuf", "usize", "u8"), "store types")
                    code.append(("store", args))
                    continue
                match = re.fullmatch("branch (" + NAME + ") (" + NAME + r")\(([^)]*)\) (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    condition, yes, yes_args, no, no_args = match.groups()
                    require(last and scope.get(condition) == "bool", "terminal canonical branch")
                    code.append(("branch", condition, (edge(yes, yes_args), edge(no, no_args))))
                    continue
                match = re.fullmatch("jump (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    require(last, "terminal jump")
                    code.append(("jump", edge(*match.groups())))
                    continue
                match = re.fullmatch(r"ret\((" + NAME + r")\)", line)
                if match:
                    require(last and scope.get(match.group(1)) == "u64", "full-word return")
                    code.append(("return", match.group(1)))
                    continue
                raise ValueError("unrecognized instruction or effect")
            require(code[-1][0] in ("branch", "jump", "return"), "terminal required")
            block["instructions"] = tuple(code)
        pending, reached = ["start"], set()
        while pending:
            label = pending.pop()
            if label in reached:
                continue
            reached.add(label)
            terminal = blocks[label]["instructions"][-1]
            if terminal[0] == "branch":
                pending.extend(target for target, _ in terminal[2])
            elif terminal[0] == "jump":
                pending.append(terminal[1][0])
        require(reached == set(blocks), "all blocks reachable")
    require(calls == {name: set() for name in EXPORTS}, "exact two-function call-free graph")
    require(all(len(line) <= 1024 for line in lines), "bounded source line length")
    counts = {"functions": len(functions),
              "blocks": sum(len(function["blocks"]) for function in functions.values()),
              "instructions": sum(len(block["lines"]) for function in functions.values()
                                  for block in function["blocks"].values())}
    all_blocks = [block for function in functions.values() for block in function["blocks"].values()]
    return {**counts,
            "maximum_typed_parameters": max(len(block["parameters"]) for block in all_blocks),
            "maximum_physical_parameters": max(sum(2 if typ in ("readbuf", "mutbuf") else 1
                                                   for _, typ in block["parameters"]) for block in all_blocks),
            "maximum_block_instructions": max(len(block["lines"]) for block in all_blocks),
            "maximum_blocks_per_function": max(len(function["blocks"]) for function in functions.values())}


def lexical_counts(source):
    shape = compiler_shape(source)
    counts = {key: shape[key] for key in ("functions", "blocks", "instructions")}
    require(counts == {"functions": 2, "blocks": 74, "instructions": 456},
            "complete bitmap-cut source counts")
    return counts



def check():
    for row in PINS:
        read_pin(row)
    lock_bytes = (ROOT / LINUX_LOCK).read_bytes()
    require(lock_bytes == LINUX_LOCK_BYTES.encode("ascii"), "whole Linux lock")
    lock = json.loads(lock_bytes)
    require(set(lock) == {"schema", "repository", "commit", "selected_functions",
                         "scope", "files", "definitions", "exact_source_notes"}, "flat Linux lock schema")
    require(lock["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d" and
            len(lock["files"]) == 23 and len(lock["definitions"]) == 12, "fixed Linux source closure")
    rows_by_upstream = {row["upstream_path"]: row for row in lock["files"]}
    pins_by_path = {row["path"]: row for row in PINS}
    for upstream, row in rows_by_upstream.items():
        pin = pins_by_path[row["local_path"]]
        require(all(row[key] == pin[key] for key in ("bytes", "mode", "sha256", "git_blob")),
                "complete Linux file identity: " + upstream)
    for region in lock["definitions"]:
        full = (ROOT / rows_by_upstream[region["upstream_path"]]["local_path"]).read_text(encoding="utf-8")
        begin = region["first_line"] - 1
        require(type(begin) is int and begin >= 0 and
                "\n".join(full.split("\n")[begin:]).startswith(region["text"]),
                "exact original Linux definition at fixed line")
        require(identity(region["text"].encode("utf-8")) ==
                {key: region[key] for key in ("bytes", "sha256", "git_blob")},
                "complete original definition identity")
    data = (ROOT / SOURCE).read_bytes()
    require(data == derive_source(), "exact generated HIA")
    counts = lexical_counts(data)
    shape = compiler_shape(data)
    contract = abi_contract()
    require(contract["source_identity"] == identity(data), "HIA identity in ABI")
    require(contract["source_counts"] == counts, "ABI source counts")
    require((ROOT / ABI).read_bytes() == ABI_BYTES.encode("ascii"), "exact generated ABI")
    require((shape["maximum_typed_parameters"], shape["maximum_physical_parameters"],
             shape["maximum_block_instructions"], shape["maximum_blocks_per_function"]) ==
            (11, 12, 15, 37), "exact compiler boundary census")
    compiler = json.loads(read_pin(next(row for row in PINS
        if row["path"].endswith("hia-link-disjoint-toolchain-lock.json"))))
    require(compiler["profile"] == contract["profile"] and not compiler["alloc_allowed_in_link_profile"],
            "original ordinary Disjoint profile")
    require(all(counts[key] <= compiler["link_payload_limits"][key]
                for key in ("functions", "blocks", "instructions")), "original payload limits")
    return {"status": "PASS", "source": identity(data), "counts": counts, "compiler_shape": shape,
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
