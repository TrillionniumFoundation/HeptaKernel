#!/usr/bin/env python3
"""Deterministic bounded Linux bitmap-replace HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_replace_v1.hepta"
ABI = "compatibility/native-linux-bitmap-replace-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1")
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
MASK = (1 << 64) - 1
LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
SIGNATURES = {name: (("mutbuf", "u64", "u64", "u64"), ("read", "write", "trap"))
              for name in EXPORTS}
CORE_PATHS = (
    "src/linux_bitmap_replace_v1.hepta",
    "compatibility/native-linux-bitmap-replace-v1-abi.json",
    "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json",
    "tools/author_linux_bitmap_replace_v1.py",
    "tests/linux_bitmap_replace_v1_reference.py",
    "tests/linux_bitmap_replace_v1_cases.py",
    "tests/linux_bitmap_replace_v1_text.py",
    "tests/test_linux_bitmap_replace_v1.py",
    "docs/native-linux-bitmap-replace-v1.md",
    "tests/fixtures/linux_bitmap_replace_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_replace_v1/controls-whole-inverse.json",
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
    "path": "tests/fixtures/linux_bitmap_replace_v1/hia-text-builder.js.txt",
    "bytes": 6330,
    "sha256": "89a4b5278f580d62b1068059bbf8a261d407f2c19f1cf2adf94ce818c179a3b7",
    "git_blob": "4aa04a20a04b3bc3f4babe6d3a511b8e58bcf7aa",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/hia-whole-inverse.json",
    "bytes": 85607,
    "sha256": "e17d4d76a38f5f4ee11e5a13402e7cbe7530495bf1429a53d05b1edc9c82fd80",
    "git_blob": "4f1d8778a9a9ceba8967b0ee4f482eab46679e08",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/independent-literal-proof.json",
    "bytes": 117248,
    "sha256": "1a136d38eecd1bec997f752abddc9d0ed3e7140402f48ecda11be181af698cc3",
    "git_blob": "acdac4cb36cc93bb9d8b2e042f947bb099071575",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/independent-word-bit-math.js.txt",
    "bytes": 1688,
    "sha256": "04969f0bc08780a12f1fb3094d2fb68cbc980c8f966ab97dd39f36035acda55c",
    "git_blob": "70bbe4e79029fc5b1e4d6142271ca44483ad1016",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/literal-builder.js.txt",
    "bytes": 1162,
    "sha256": "322f6d8c21204b3787cc7f649e52aa947f52b979c33de686bf98110182d86739",
    "git_blob": "ba1d7c2d8ffc71969d701e5e50c3b9ad9ece4701",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt",
    "bytes": 347163,
    "sha256": "878d1ae21d48e913f3445c4a66a6f5fba83f07e6b929d48620b93b696b94d1b3",
    "git_blob": "4f86f51be854f1a8157e6304ece6efc342187b95",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parent-cut-author.py.txt",
    "bytes": 115780,
    "sha256": "0d5d8026a4f7b2aefc61b76a7f1873134b36171cd2ea8c084b5f90de8ff35271",
    "git_blob": "b5e57b8aeb024b1a4195cb6d982bc09143fa449f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parent-cut-controls.py.txt",
    "bytes": 53744,
    "sha256": "24ce3704378dfb3a1b43d11c4e4df5b1ff56953a8cbffd4a2f5825254fa043d0",
    "git_blob": "03d67d63931f5a05797d4d4c9420723a5ff4fcb1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parent-cut-typed.py.txt",
    "bytes": 18447,
    "sha256": "9b0111805dc4e3f06f8e9454c19dc2c1792218082182fb08675256bbefc831ad",
    "git_blob": "998cacf64d6a908de2e87c04b81bcb6ddb0801c5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parent-cut.hepta.txt",
    "bytes": 58951,
    "sha256": "17d6b4a1ee84ee88ab4f84e7327e6ca0042da316b56bbc509d25eb4dac9f92b4",
    "git_blob": "b69a61da93cf3d7e438ecd3a87c8aca5ef0236b1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/parser-refusals.json",
    "bytes": 10594,
    "sha256": "c95eb24837bd7eb45028501d0be399bf7bfa61acc34dc718e40c9cf9634b61a2",
    "git_blob": "06bb4c387bad6cd377c96a7a96f908550338783f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/pinned-hia-opcodes.py.txt",
    "bytes": 20723,
    "sha256": "05d09dad1057b9a929389ac80de1fddf533652e63160434ace41818c22f0289b",
    "git_blob": "eb2d086258503e6e4e9b5aa16ccb059eebe1d4b3",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/pinned-selfhost.hepta.txt",
    "bytes": 466227,
    "sha256": "388b182e42675f11435867dd99520e9452a4ff48e23c0766a3952b662acc7627",
    "git_blob": "c4c6ca0c9db815cc862d824915489c51cb4e3570",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/semantic-mutant-builder.js.txt",
    "bytes": 6115,
    "sha256": "c4c2785bf490ef13337cbb195aec6d12089ae52283513851fb5684fb08bbb9e8",
    "git_blob": "1c8b28ecaeb18ef51bf74cb96d31807d1c1d457a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/semantic-mutants.json",
    "bytes": 310981,
    "sha256": "6fe4fb95aa3b0c6c115bd41da56d26417c53bf9e1906599c3565b03e9fe90b23",
    "git_blob": "32d54062d7e1785fa2361652c5caf5ffe7d4a4e6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/static-shape-checker.js.txt",
    "bytes": 5313,
    "sha256": "7f01f09abf2d73bdab2a2a7756b86e91d58cedfc3fb143078358ba672fb0cc61",
    "git_blob": "718b708cad871b13a90233c9f5c2389dc171845a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/static-shape-cost.json",
    "bytes": 2121,
    "sha256": "9a4547bcf22194b707a0826830168d1c1bcc190271354646949ab6ae485970ed",
    "git_blob": "1acc98c39bd1866b0d0d15e304626d90f7a3c478",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/typed-whole-inverse.json",
    "bytes": 4250,
    "sha256": "62a1346acddc86a379800f93fa0d311400abd9f6834f92c4b3d9d799f244067a",
    "git_blob": "fe18de05897f5dd946550449538e4e176c700ced",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_replace_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"schema\": \"heptakernel.native-linux-bitmap-replace-v1-linux-source-lock.v1\",\n  \"repository\": \"gregkh/linux\",\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"selected_functions\": [\n    \"lib/bitmap.c:__bitmap_replace\",\n    \"include/linux/bitmap.h:bitmap_replace\"\n  ],\n  \"scope\": \"Complete pinned Linux sources and exact definitions for bounded 32/64 unsigned-long value profiles. No C execution or complete kernel qualification.\",\n  \"files\": [\n    {\n      \"bytes\": 31839,\n      \"git_blob\": \"7df1573a409c3c4959d119c337672965e27d5102\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h\",\n      \"mode\": 420,\n      \"sha256\": \"394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f\",\n      \"upstream_path\": \"include/linux/bitmap.h\"\n    },\n    {\n      \"bytes\": 139,\n      \"git_blob\": \"55debf105a5d610c592e5c53a4153018ea1ae2c6\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/linux/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36\",\n      \"upstream_path\": \"include/linux/align.h\"\n    },\n    {\n      \"bytes\": 551,\n      \"git_blob\": \"02dd8626b5c5aa59d2ee0b15799b6e9adb343f65\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/vdso/align.h\",\n      \"mode\": 420,\n      \"sha256\": \"8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8\",\n      \"upstream_path\": \"include/vdso/align.h\"\n    },\n    {\n      \"bytes\": 196,\n      \"git_blob\": \"94b385ad438d3c0e1f120c89a9147cdbac1166b3\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/vdso/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490\",\n      \"upstream_path\": \"include/vdso/const.h\"\n    },\n    {\n      \"bytes\": 2185,\n      \"git_blob\": \"565f309b9df8b158b8c5f91ccec25b55e957480d\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/uapi/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 100,\n      \"git_blob\": \"81b8aae5a8559c9fabf0665c48d8e8659db4f239\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/linux/const.h\",\n      \"mode\": 420,\n      \"sha256\": \"17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf\",\n      \"upstream_path\": \"include/linux/const.h\"\n    },\n    {\n      \"bytes\": 1466,\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 321,\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 1107,\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"mode\": 420,\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 2901,\n      \"git_blob\": \"b7509f15718e620d5508040e84c456c9ce96618f\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/linux/bits.h\",\n      \"mode\": 420,\n      \"sha256\": \"6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 10494,\n      \"git_blob\": \"657eab2725ceff50516fd807458620c5ea5a1b86\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/linux/bitops.h\",\n      \"mode\": 420,\n      \"sha256\": \"fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 19201,\n      \"git_blob\": \"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/linux/string.h\",\n      \"mode\": 420,\n      \"sha256\": \"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\n      \"upstream_path\": \"include/linux/string.h\"\n    },\n    {\n      \"bytes\": 18566,\n      \"git_blob\": \"a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/lib/string.c\",\n      \"mode\": 420,\n      \"sha256\": \"708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497\",\n      \"upstream_path\": \"lib/string.c\"\n    },\n    {\n      \"bytes\": 7039,\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"upstream_path\": \"include/linux/types.h\"\n    },\n    {\n      \"bytes\": 863,\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 879,\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"mode\": 420,\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 248,\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\"\n    },\n    {\n      \"bytes\": 2035,\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/uapi/linux/types.h\",\n      \"mode\": 420,\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"upstream_path\": \"include/uapi/linux/types.h\"\n    },\n    {\n      \"bytes\": 1481,\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"upstream_path\": \"include/linux/errno.h\"\n    },\n    {\n      \"bytes\": 23,\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/uapi/linux/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"upstream_path\": \"include/uapi/linux/errno.h\"\n    },\n    {\n      \"bytes\": 1612,\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/errno-base.h\",\n      \"mode\": 420,\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    },\n    {\n      \"bytes\": 5826,\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/include/uapi/asm-generic/errno.h\",\n      \"mode\": 420,\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\"\n    },\n    {\n      \"bytes\": 27989,\n      \"git_blob\": \"ed685127a1073b175f8a15352b59749b790dd8d4\",\n      \"local_path\": \"tests/linux_reference/bitmap_replace_locked/lib/bitmap.c\",\n      \"mode\": 420,\n      \"sha256\": \"6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56\",\n      \"upstream_path\": \"lib/bitmap.c\"\n    }\n  ],\n  \"definitions\": [\n    {\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 284,\n      \"text\": \"void __bitmap_replace(unsigned long *dst,\\n\\t\\t      const unsigned long *old, const unsigned long *new,\\n\\t\\t      const unsigned long *mask, unsigned int nbits)\\n{\\n\\tunsigned int k;\\n\\tunsigned int nr = BITS_TO_LONGS(nbits);\\n\\n\\tfor (k = 0; k < nr; k++)\\n\\t\\tdst[k] = (old[k] & ~mask[k]) | (new[k] & mask[k]);\\n}\\nEXPORT_SYMBOL(__bitmap_replace);\\n\",\n      \"bytes\": 332,\n      \"sha256\": \"8628937319a45083b2a3357df2db2aeb6ff266997ebfc0f1324d0ce6f5a131da\",\n      \"git_blob\": \"5975a1fd41c968aca31decb8225d5cc9cbf65ac5\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"first_line\": 179,\n      \"text\": \"void __bitmap_replace(unsigned long *dst,\\n\\t\\t      const unsigned long *old, const unsigned long *new,\\n\\t\\t      const unsigned long *mask, unsigned int nbits);\\n\",\n      \"bytes\": 158,\n      \"sha256\": \"7eb49f1a18317396f4d4fea7d23357e7a848ca6f280668628f2c08c7e743c5f8\",\n      \"git_blob\": \"c4c4761eede09aae2cd9164ededcda2d7b5a1ec1\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"first_line\": 585,\n      \"text\": \"static __always_inline\\nvoid bitmap_replace(unsigned long *dst,\\n\\t\\t    const unsigned long *old,\\n\\t\\t    const unsigned long *new,\\n\\t\\t    const unsigned long *mask,\\n\\t\\t    unsigned int nbits)\\n{\\n\\tif (small_const_nbits(nbits))\\n\\t\\t*dst = (*old & ~(*mask)) | (*new & *mask);\\n\\telse\\n\\t\\t__bitmap_replace(dst, old, new, mask, nbits);\\n}\\n\",\n      \"bytes\": 320,\n      \"sha256\": \"d524b0f98a83f3414a39a0dc7604b10297e82157c803baa8b0dfeca24aeefd41\",\n      \"git_blob\": \"9a1c674a73524790a004519da51e7632079bd36b\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\",\n      \"first_line\": 44,\n      \"text\": \"#define small_const_nbits(nbits) \\\\\\n\\t(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)\\n\",\n      \"bytes\": 109,\n      \"sha256\": \"7a46d7baeb5b5baa6d6f24dc3ef2785c4514a609e71a95e1884b3c5a002b23ed\",\n      \"git_blob\": \"dfff1006c5ef8398a63eb43474c7dd742b6219ea\",\n      \"mode\": 420\n    },\n    {\n      \"bytes\": 73,\n      \"first_line\": 11,\n      \"git_blob\": \"fc76272c276d9e3b4cca6edd5715841f346a37ce\",\n      \"mode\": 420,\n      \"sha256\": \"1ea243f410bc0597ec692f54b3554c7da69153ce373fe8d70c7902502ae9c16d\",\n      \"text\": \"#define BITS_TO_LONGS(nr)\\t__KERNEL_DIV_ROUND_UP(nr, BITS_PER_TYPE(long))\\n\",\n      \"upstream_path\": \"include/linux/bitops.h\"\n    },\n    {\n      \"bytes\": 84,\n      \"first_line\": 12,\n      \"git_blob\": \"53c8de7621ae7e87fd84222d91bb2ccbd71ae7fb\",\n      \"mode\": 420,\n      \"sha256\": \"faa1bd46d03b67f2f0f9e95b7e291a807afa83abdfb10fd54ce8937b1b3636b7\",\n      \"text\": \"#define BITS_PER_BYTE\\t\\t8\\n#define BITS_PER_TYPE(type)\\t(sizeof(type) * BITS_PER_BYTE)\\n\",\n      \"upstream_path\": \"include/linux/bits.h\"\n    },\n    {\n      \"bytes\": 60,\n      \"first_line\": 51,\n      \"git_blob\": \"543265e57a7d842f7944f5581769bf1ad8cefdce\",\n      \"mode\": 420,\n      \"sha256\": \"c0ee4615033348a7a630fdbeb9be51e18a7b5567c69a427eaca7f7b6e8df0b1e\",\n      \"text\": \"#define __KERNEL_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))\\n\",\n      \"upstream_path\": \"include/uapi/linux/const.h\"\n    },\n    {\n      \"bytes\": 102,\n      \"first_line\": 8,\n      \"git_blob\": \"df5cc30f3b147c6a87a6c59616580838c380b18c\",\n      \"mode\": 420,\n      \"sha256\": \"97832b73ba41d6a6cfa3a3a570fab328b208f695801d6e216312ea6b1f3d98d6\",\n      \"text\": \"#ifdef CONFIG_64BIT\\n#define BITS_PER_LONG 64\\n#else\\n#define BITS_PER_LONG 32\\n#endif /* CONFIG_64BIT */\\n\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 116,\n      \"first_line\": 5,\n      \"git_blob\": \"3a784e4eaea242fc6377c8d62593563736b4b595\",\n      \"mode\": 420,\n      \"sha256\": \"38bd9ed8912aee6b1bd79c538477d31d1e2ee84e854b1f1261ec11fcb7a2a0b5\",\n      \"text\": \"#if defined(__x86_64__) && !defined(__ILP32__)\\n# define __BITS_PER_LONG 64\\n#else\\n# define __BITS_PER_LONG 32\\n#endif\\n\",\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\"\n    },\n    {\n      \"bytes\": 58,\n      \"first_line\": 26,\n      \"git_blob\": \"b5966c2e23184c512dbf051c6a2092150369ad02\",\n      \"mode\": 420,\n      \"sha256\": \"85db07b6d1ef00d62b9dbc7a09e06b7981f5d8d78ff2ace3630c979f2b789bf9\",\n      \"text\": \"typedef __signed__ int __s32;\\ntypedef unsigned int __u32;\\n\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 76,\n      \"first_line\": 20,\n      \"git_blob\": \"426883272df5bb68585b72323151ba004787918f\",\n      \"mode\": 420,\n      \"sha256\": \"2e2cd6d3afcadc8ceef656a90dea40b8b77eac1fb094ba443dddbc0a1d25e5a7\",\n      \"text\": \"typedef __s32 s32;\\ntypedef __u32 u32;\\ntypedef __s64 s64;\\ntypedef __u64 u64;\\n\",\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\"\n    },\n    {\n      \"bytes\": 42,\n      \"first_line\": 26,\n      \"git_blob\": \"2c5711a2e225ee13df46b874d4384d34ee6c7b3f\",\n      \"mode\": 420,\n      \"sha256\": \"c52371d89f5c699e8366b35f9874a0e84f750453c8234c05e8d3e103add3280b\",\n      \"text\": \"#define\\tEINVAL\\t\\t22\\t/* Invalid argument */\\n\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\"\n    }\n  ],\n  \"exact_source_notes\": [\n    \"Both generic and small-constant inline branches compute every bit of a complete word. Neither applies BITMAP_LAST_WORD_MASK.\",\n    \"small_const_nbits excludes zero. The generic zero-count loop performs no reads or writes.\",\n    \"Every iteration completes the complete-word RHS before its destination word assignment. Aliases into later words see earlier stores; a whole-call snapshot would also be incorrect for such overlaps.\",\n    \"A single captured mutable arena expresses actual four-region aliases without overlapping HIA borrowed arguments. Unaligned byte offsets are a defined numeric-wrapper extension, not a claim about arbitrary C pointer alignment.\",\n    \"The new arena cap is 16384, accommodating four independent 4096-byte prefixes. Each logical prefix remains bounded by nbits<=32768 and ceil(nbits/W)*(W/8)<=4096.\",\n    \"Definition identities hash complete exact excerpts; files identify complete upstream objects. Their distinct identity domains are retained.\"\n  ]\n}\n"
ABI_BYTES = "{\n  \"schema\": \"heptakernel.native-linux-bitmap-replace-v1-abi.v1\",\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"source\": \"src/linux_bitmap_replace_v1.hepta\",\n  \"source_identity\": {\n    \"bytes\": 24574,\n    \"sha256\": \"c20b50cbf8027a48bcfe6097a41cb3ac63b4b7a8c9d77a172cf5592997038120\",\n    \"git_blob\": \"e3fa80f234e1491eb87803385f0aa121d4a7d5a9\"\n  },\n  \"source_counts\": {\n    \"functions\": 2,\n    \"blocks\": 47,\n    \"instructions\": 279\n  },\n  \"export_count\": 2,\n  \"expected_metadata_bytes\": 672,\n  \"metadata_contract\": 1,\n  \"imports\": [],\n  \"import_count\": 0,\n  \"exports\": [\n    {\n      \"name\": \"native_linux_bitmap_replace32_v1\",\n      \"operation\": \"bitmap_replace\",\n      \"unsigned_long_bits\": 32,\n      \"unsigned_int_bits\": 32,\n      \"parameters\": [\n        \"arena:mutbuf\",\n        \"packed_dst_old:u64\",\n        \"packed_new_mask:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"parameter_codes\": [\n        7,\n        1,\n        1,\n        1\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"metadata_contract\": 1,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"effect_mask\": 14,\n      \"scalar_register_words\": 5,\n      \"output_argument_index\": 0,\n      \"normalization\": \"raw_nbits retains its raw-u64 word and uses low32. Both halves of each packed offset word are distinct actual u32 offsets; no offset half is discarded.\"\n    },\n    {\n      \"name\": \"native_linux_bitmap_replace64_v1\",\n      \"operation\": \"bitmap_replace\",\n      \"unsigned_long_bits\": 64,\n      \"unsigned_int_bits\": 32,\n      \"parameters\": [\n        \"arena:mutbuf\",\n        \"packed_dst_old:u64\",\n        \"packed_new_mask:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"parameter_codes\": [\n        7,\n        1,\n        1,\n        1\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"metadata_contract\": 1,\n      \"effects\": [\n        \"read\",\n        \"write\",\n        \"trap\"\n      ],\n      \"effect_mask\": 14,\n      \"scalar_register_words\": 5,\n      \"output_argument_index\": 0,\n      \"normalization\": \"raw_nbits retains its raw-u64 word and uses low32. Both halves of each packed offset word are distinct actual u32 offsets; no offset half is discarded.\"\n    }\n  ],\n  \"linux_reference\": {\n    \"repository\": \"gregkh/linux\",\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json\",\n    \"generic\": \"lib/bitmap.c:__bitmap_replace\",\n    \"inline\": \"include/linux/bitmap.h:bitmap_replace\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json\",\n  \"input_domain\": {\n    \"arena_bytes_max\": 16384,\n    \"logical_prefix_bytes_max\": 4096,\n    \"nbits_low32_max\": 32768,\n    \"roots\": 1,\n    \"full_capture\": true\n  },\n  \"offset_contract\": {\n    \"packed_dst_old\": \"destination_offset | (old_offset << 32)\",\n    \"packed_new_mask\": \"new_offset | (mask_offset << 32)\",\n    \"each_offset\": \"unsigned32 byte offset into the same arena\",\n    \"endianness\": \"little\",\n    \"alignment\": \"Explicit unaligned-safe numeric extension; not a 32-bit C ABI or arbitrary C pointer claim.\"\n  },\n  \"admission_order\": [\n    \"Validate exact raw-u64 carriers and one contiguous mutable view at the source interface.\",\n    \"Require complete arena length<=16384 before even zero-count success.\",\n    \"Normalize raw_nbits low32. If zero return0 without decoding or checking offsets or accessing any byte.\",\n    \"For nonzero require nbits<=32768; decode all four offsets and compute N=ceil(nbits/W)*(W/8) in u64.\",\n    \"For destination, old, new and mask in that order require offset<=arena_length then N<=arena_length-offset. All four complete prefixes are checked before the first load.\",\n    \"Iterate ascending words. Read three complete current input words and compute every output byte before the first store of that word. Store the complete destination word; proceed to the next word using the resulting arena.\",\n    \"Preserve all bytes outside the complete destination prefix. Do not clear the last word's logical tail.\"\n  ],\n  \"output\": {\n    \"success_status\": 0,\n    \"failure_errno\": {\n      \"invalid\": -22\n    },\n    \"failure_return_u64\": {\n      \"invalid\": \"18446744073709551594\"\n    },\n    \"dynamic_bytes\": true,\n    \"in_place\": true,\n    \"roots\": 1,\n    \"zero_nbits\": \"No accesses and unchanged arena after the arena cap; offset words ignored for access.\",\n    \"refusal\": \"Encoded EINVAL before all loads/stores; complete arena and guards unchanged.\"\n  },\n  \"failure_preserves_entire_output_root\": true,\n  \"preconditions\": [\n    \"One exclusively borrowed resident mutable arena for the synchronous call; no other live view passed.\",\n    \"Input regions and destination may overlap partially or exactly within the same allocation; source bytes are not separately readonly roots.\",\n    \"No concurrent mutation, volatile/device memory, faults, allocation, kernel state, synchronization, guest or privileged action.\"\n  ],\n  \"source_interpreter_bounds\": {\n    \"active_frames\": 1,\n    \"instruction_fuel\": 65536,\n    \"block_fuel\": 8192,\n    \"max_source_bytes\": 65536,\n    \"max_source_lines\": 1024,\n    \"blocks_per_function\": 40,\n    \"instructions_per_block\": 16,\n    \"typed_parameters_per_block\": 16,\n    \"physical_parameters_per_block\": 16,\n    \"actual_max_typed_parameters\": 15,\n    \"actual_max_physical_parameters\": 16\n  },\n  \"exact_cost\": {\n    \"nonzero_admitted_32\": \"57+54*ceil(nbits/32) instructions;15+5*ceil(nbits/32) blocks\",\n    \"nonzero_admitted_64\": \"57+107*ceil(nbits/64) instructions;15+10*ceil(nbits/64) blocks\",\n    \"zero\": \"11 instructions;3 blocks;0 loads;0 stores\",\n    \"refusal\": \"arena:6/2;nbits:14/4;offset of region j:31+5j instructions/7+2j blocks;prefix of region j:34+5j instructions/8+2j blocks, j=0..3\",\n    \"maximum_32\": {\n      \"instructions\": 55353,\n      \"blocks\": 5135,\n      \"loads\": 12288,\n      \"stores\": 4096\n    },\n    \"maximum_64\": {\n      \"instructions\": 54841,\n      \"blocks\": 5135,\n      \"loads\": 12288,\n      \"stores\": 4096\n    },\n    \"proof\": \"tests/fixtures/linux_bitmap_replace_v1/static-shape-cost.json\"\n  },\n  \"support_notes\": [\n    \"Linux functions return void; the bounded capture wrapper adds success0 and encodedEINVAL.\",\n    \"Byte-local bit.not/and/or use the existing same-width integer opcode contract, including u8. The source interpreter admits this existing subset explicitly; no compiler opcode or limit is changed.\",\n    \"Original VM instruction/block fuels65536/8192 and compiler typed/physical16 limits remain.\",\n    \"Original Cut source is the textual parent only. No prior execution qualifies this new tuple.\"\n  ],\n  \"qualification\": {\n    \"stage\": \"unexecuted_source_candidate\",\n    \"new_hia_compilations\": 0,\n    \"new_library_loads\": 0,\n    \"new_native_calls\": 0,\n    \"new_guest_boots\": 0\n  },\n  \"default_runtime_integrated\": false,\n  \"full_linux_acceptance\": \"HOLD\"\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_replace32_v1,native_linux_bitmap_replace64_v1)\nfn native_linux_bitmap_replace32_v1(start_a:mutbuf,start_dst_old:u64,start_new_mask:u64,start_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_a:mutbuf,start_dst_old:u64,start_new_mask:u64,start_nbits:u64)\n  start_v_len:usize = buffer.len(start_a)\n  start_v_cap:usize = const() {\"value\":16384}\n  start_v_ok:bool = compare.le(start_v_len,start_v_cap)\n  branch start_v_ok count(start_a,start_dst_old,start_new_mask,start_nbits,start_v_len) invalid()\nblock count(count_a:mutbuf,count_dst_old:u64,count_new_mask:u64,count_nbits:u64,count_len:usize)\n  count_v_mask:u64 = const() {\"value\":4294967295}\n  count_v_nbits:u64 = bit.and(count_nbits,count_v_mask)\n  count_v_zero:u64 = const() {\"value\":0}\n  count_v_empty:bool = compare.eq(count_v_nbits,count_v_zero)\n  branch count_v_empty success() bit_cap(count_a,count_dst_old,count_new_mask,count_v_nbits,count_len)\nblock bit_cap(bit_cap_a:mutbuf,bit_cap_dst_old:u64,bit_cap_new_mask:u64,bit_cap_nbits:u64,bit_cap_len:usize)\n  bit_cap_v_cap:u64 = const() {\"value\":32768}\n  bit_cap_v_ok:bool = compare.le(bit_cap_nbits,bit_cap_v_cap)\n  branch bit_cap_v_ok decode(bit_cap_a,bit_cap_dst_old,bit_cap_new_mask,bit_cap_nbits,bit_cap_len) invalid()\nblock decode(decode_a:mutbuf,decode_dst_old:u64,decode_new_mask:u64,decode_nbits:u64,decode_len:usize)\n  decode_v_mask:u64 = const() {\"value\":4294967295}\n  decode_v_shift:u64 = const() {\"value\":32}\n  decode_v_d:u64 = bit.and(decode_dst_old,decode_v_mask)\n  decode_v_o:u64 = int.shr.checked(decode_dst_old,decode_v_shift)\n  decode_v_n:u64 = bit.and(decode_new_mask,decode_v_mask)\n  decode_v_m:u64 = int.shr.checked(decode_new_mask,decode_v_shift)\n  decode_v_len:u64 = int.cast(decode_len) {\"mode\":\"wrap\"}\n  jump layout(decode_a,decode_v_d,decode_v_o,decode_v_n,decode_v_m,decode_nbits,decode_v_len)\nblock layout(layout_a:mutbuf,layout_d:u64,layout_o:u64,layout_n:u64,layout_m:u64,layout_nbits:u64,layout_len:u64)\n  layout_v_round:u64 = const() {\"value\":31}\n  layout_v_log:u64 = const() {\"value\":5}\n  layout_v_unit:u64 = const() {\"value\":4}\n  layout_v_rounded:u64 = int.add.wrap(layout_nbits,layout_v_round)\n  layout_v_words:u64 = int.shr.checked(layout_v_rounded,layout_v_log)\n  layout_v_extent:u64 = int.mul.wrap(layout_v_words,layout_v_unit)\n  jump dst_offset(layout_a,layout_d,layout_o,layout_n,layout_m,layout_v_extent,layout_len)\nblock dst_offset(dst_offset_a:mutbuf,dst_offset_d:u64,dst_offset_o:u64,dst_offset_n:u64,dst_offset_m:u64,dst_offset_extent:u64,dst_offset_len:u64)\n  dst_offset_v_ok:bool = compare.le(dst_offset_d,dst_offset_len)\n  branch dst_offset_v_ok dst_extent(dst_offset_a,dst_offset_d,dst_offset_o,dst_offset_n,dst_offset_m,dst_offset_extent,dst_offset_len) invalid()\nblock dst_extent(dst_extent_a:mutbuf,dst_extent_d:u64,dst_extent_o:u64,dst_extent_n:u64,dst_extent_m:u64,dst_extent_extent:u64,dst_extent_len:u64)\n  dst_extent_v_left:u64 = int.sub.wrap(dst_extent_len,dst_extent_d)\n  dst_extent_v_ok:bool = compare.le(dst_extent_extent,dst_extent_v_left)\n  branch dst_extent_v_ok old_offset(dst_extent_a,dst_extent_d,dst_extent_o,dst_extent_n,dst_extent_m,dst_extent_extent,dst_extent_len) invalid()\nblock old_offset(old_offset_a:mutbuf,old_offset_d:u64,old_offset_o:u64,old_offset_n:u64,old_offset_m:u64,old_offset_extent:u64,old_offset_len:u64)\n  old_offset_v_ok:bool = compare.le(old_offset_o,old_offset_len)\n  branch old_offset_v_ok old_extent(old_offset_a,old_offset_d,old_offset_o,old_offset_n,old_offset_m,old_offset_extent,old_offset_len) invalid()\nblock old_extent(old_extent_a:mutbuf,old_extent_d:u64,old_extent_o:u64,old_extent_n:u64,old_extent_m:u64,old_extent_extent:u64,old_extent_len:u64)\n  old_extent_v_left:u64 = int.sub.wrap(old_extent_len,old_extent_o)\n  old_extent_v_ok:bool = compare.le(old_extent_extent,old_extent_v_left)\n  branch old_extent_v_ok new_offset(old_extent_a,old_extent_d,old_extent_o,old_extent_n,old_extent_m,old_extent_extent,old_extent_len) invalid()\nblock new_offset(new_offset_a:mutbuf,new_offset_d:u64,new_offset_o:u64,new_offset_n:u64,new_offset_m:u64,new_offset_extent:u64,new_offset_len:u64)\n  new_offset_v_ok:bool = compare.le(new_offset_n,new_offset_len)\n  branch new_offset_v_ok new_extent(new_offset_a,new_offset_d,new_offset_o,new_offset_n,new_offset_m,new_offset_extent,new_offset_len) invalid()\nblock new_extent(new_extent_a:mutbuf,new_extent_d:u64,new_extent_o:u64,new_extent_n:u64,new_extent_m:u64,new_extent_extent:u64,new_extent_len:u64)\n  new_extent_v_left:u64 = int.sub.wrap(new_extent_len,new_extent_n)\n  new_extent_v_ok:bool = compare.le(new_extent_extent,new_extent_v_left)\n  branch new_extent_v_ok mask_offset(new_extent_a,new_extent_d,new_extent_o,new_extent_n,new_extent_m,new_extent_extent,new_extent_len) invalid()\nblock mask_offset(mask_offset_a:mutbuf,mask_offset_d:u64,mask_offset_o:u64,mask_offset_n:u64,mask_offset_m:u64,mask_offset_extent:u64,mask_offset_len:u64)\n  mask_offset_v_ok:bool = compare.le(mask_offset_m,mask_offset_len)\n  branch mask_offset_v_ok mask_extent(mask_offset_a,mask_offset_d,mask_offset_o,mask_offset_n,mask_offset_m,mask_offset_extent,mask_offset_len) invalid()\nblock mask_extent(mask_extent_a:mutbuf,mask_extent_d:u64,mask_extent_o:u64,mask_extent_n:u64,mask_extent_m:u64,mask_extent_extent:u64,mask_extent_len:u64)\n  mask_extent_v_left:u64 = int.sub.wrap(mask_extent_len,mask_extent_m)\n  mask_extent_v_ok:bool = compare.le(mask_extent_extent,mask_extent_v_left)\n  branch mask_extent_v_ok setup(mask_extent_a,mask_extent_d,mask_extent_o,mask_extent_n,mask_extent_m,mask_extent_extent,mask_extent_len) invalid()\nblock setup(setup_a:mutbuf,setup_d:u64,setup_o:u64,setup_n:u64,setup_m:u64,setup_extent:u64,setup_len:u64)\n  setup_v_d:usize = int.cast(setup_d) {\"mode\":\"wrap\"}\n  setup_v_o:usize = int.cast(setup_o) {\"mode\":\"wrap\"}\n  setup_v_n:usize = int.cast(setup_n) {\"mode\":\"wrap\"}\n  setup_v_m:usize = int.cast(setup_m) {\"mode\":\"wrap\"}\n  setup_v_end64:u64 = int.add.wrap(setup_d,setup_extent)\n  setup_v_end:usize = int.cast(setup_v_end64) {\"mode\":\"wrap\"}\n  setup_v_one:usize = const() {\"value\":1}\n  jump read0(setup_a,setup_v_d,setup_v_o,setup_v_n,setup_v_m,setup_v_end,setup_v_one)\nblock read0(read0_a:mutbuf,read0_d:usize,read0_o:usize,read0_n:usize,read0_m:usize,read0_end:usize,read0_one:usize)\n  read0_v_old:u8 = buffer.load(read0_a,read0_o)\n  read0_v_new:u8 = buffer.load(read0_a,read0_n)\n  read0_v_mask:u8 = buffer.load(read0_a,read0_m)\n  read0_v_inverse:u8 = bit.not(read0_v_mask)\n  read0_v_kept:u8 = bit.and(read0_v_old,read0_v_inverse)\n  read0_v_replaced:u8 = bit.and(read0_v_new,read0_v_mask)\n  read0_v_result:u8 = bit.or(read0_v_kept,read0_v_replaced)\n  read0_v_o:usize = int.add.wrap(read0_o,read0_one)\n  read0_v_n:usize = int.add.wrap(read0_n,read0_one)\n  read0_v_m:usize = int.add.wrap(read0_m,read0_one)\n  jump read1(read0_a,read0_d,read0_v_o,read0_v_n,read0_v_m,read0_end,read0_one,read0_v_result)\nblock read1(read1_a:mutbuf,read1_d:usize,read1_o:usize,read1_n:usize,read1_m:usize,read1_end:usize,read1_one:usize,read1_q0:u8)\n  read1_v_old:u8 = buffer.load(read1_a,read1_o)\n  read1_v_new:u8 = buffer.load(read1_a,read1_n)\n  read1_v_mask:u8 = buffer.load(read1_a,read1_m)\n  read1_v_inverse:u8 = bit.not(read1_v_mask)\n  read1_v_kept:u8 = bit.and(read1_v_old,read1_v_inverse)\n  read1_v_replaced:u8 = bit.and(read1_v_new,read1_v_mask)\n  read1_v_result:u8 = bit.or(read1_v_kept,read1_v_replaced)\n  read1_v_o:usize = int.add.wrap(read1_o,read1_one)\n  read1_v_n:usize = int.add.wrap(read1_n,read1_one)\n  read1_v_m:usize = int.add.wrap(read1_m,read1_one)\n  jump read2(read1_a,read1_d,read1_v_o,read1_v_n,read1_v_m,read1_end,read1_one,read1_q0,read1_v_result)\nblock read2(read2_a:mutbuf,read2_d:usize,read2_o:usize,read2_n:usize,read2_m:usize,read2_end:usize,read2_one:usize,read2_q0:u8,read2_q1:u8)\n  read2_v_old:u8 = buffer.load(read2_a,read2_o)\n  read2_v_new:u8 = buffer.load(read2_a,read2_n)\n  read2_v_mask:u8 = buffer.load(read2_a,read2_m)\n  read2_v_inverse:u8 = bit.not(read2_v_mask)\n  read2_v_kept:u8 = bit.and(read2_v_old,read2_v_inverse)\n  read2_v_replaced:u8 = bit.and(read2_v_new,read2_v_mask)\n  read2_v_result:u8 = bit.or(read2_v_kept,read2_v_replaced)\n  read2_v_o:usize = int.add.wrap(read2_o,read2_one)\n  read2_v_n:usize = int.add.wrap(read2_n,read2_one)\n  read2_v_m:usize = int.add.wrap(read2_m,read2_one)\n  jump read3(read2_a,read2_d,read2_v_o,read2_v_n,read2_v_m,read2_end,read2_one,read2_q0,read2_q1,read2_v_result)\nblock read3(read3_a:mutbuf,read3_d:usize,read3_o:usize,read3_n:usize,read3_m:usize,read3_end:usize,read3_one:usize,read3_q0:u8,read3_q1:u8,read3_q2:u8)\n  read3_v_old:u8 = buffer.load(read3_a,read3_o)\n  read3_v_new:u8 = buffer.load(read3_a,read3_n)\n  read3_v_mask:u8 = buffer.load(read3_a,read3_m)\n  read3_v_inverse:u8 = bit.not(read3_v_mask)\n  read3_v_kept:u8 = bit.and(read3_v_old,read3_v_inverse)\n  read3_v_replaced:u8 = bit.and(read3_v_new,read3_v_mask)\n  read3_v_result:u8 = bit.or(read3_v_kept,read3_v_replaced)\n  read3_v_o:usize = int.add.wrap(read3_o,read3_one)\n  read3_v_n:usize = int.add.wrap(read3_n,read3_one)\n  read3_v_m:usize = int.add.wrap(read3_m,read3_one)\n  jump write0(read3_a,read3_d,read3_v_o,read3_v_n,read3_v_m,read3_end,read3_one,read3_q0,read3_q1,read3_q2,read3_v_result)\nblock write0(write0_a:mutbuf,write0_d:usize,write0_o:usize,write0_n:usize,write0_m:usize,write0_end:usize,write0_one:usize,write0_q0:u8,write0_q1:u8,write0_q2:u8,write0_q3:u8)\n  _ = buffer.store(write0_a,write0_d,write0_q0)\n  write0_v_d0:usize = int.add.wrap(write0_d,write0_one)\n  _ = buffer.store(write0_a,write0_v_d0,write0_q1)\n  write0_v_d1:usize = int.add.wrap(write0_v_d0,write0_one)\n  _ = buffer.store(write0_a,write0_v_d1,write0_q2)\n  write0_v_d2:usize = int.add.wrap(write0_v_d1,write0_one)\n  _ = buffer.store(write0_a,write0_v_d2,write0_q3)\n  write0_v_d3:usize = int.add.wrap(write0_v_d2,write0_one)\n  write0_v_more:bool = compare.lt(write0_v_d3,write0_end)\n  branch write0_v_more read0(write0_a,write0_v_d3,write0_o,write0_n,write0_m,write0_end,write0_one) success()\nblock success()\n  success_v_zero:u64 = const() {\"value\":0}\n  ret(success_v_zero)\nblock invalid()\n  invalid_v_status:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_v_status)\nend\nfn native_linux_bitmap_replace64_v1(start_a:mutbuf,start_dst_old:u64,start_new_mask:u64,start_nbits:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_a:mutbuf,start_dst_old:u64,start_new_mask:u64,start_nbits:u64)\n  start_v_len:usize = buffer.len(start_a)\n  start_v_cap:usize = const() {\"value\":16384}\n  start_v_ok:bool = compare.le(start_v_len,start_v_cap)\n  branch start_v_ok count(start_a,start_dst_old,start_new_mask,start_nbits,start_v_len) invalid()\nblock count(count_a:mutbuf,count_dst_old:u64,count_new_mask:u64,count_nbits:u64,count_len:usize)\n  count_v_mask:u64 = const() {\"value\":4294967295}\n  count_v_nbits:u64 = bit.and(count_nbits,count_v_mask)\n  count_v_zero:u64 = const() {\"value\":0}\n  count_v_empty:bool = compare.eq(count_v_nbits,count_v_zero)\n  branch count_v_empty success() bit_cap(count_a,count_dst_old,count_new_mask,count_v_nbits,count_len)\nblock bit_cap(bit_cap_a:mutbuf,bit_cap_dst_old:u64,bit_cap_new_mask:u64,bit_cap_nbits:u64,bit_cap_len:usize)\n  bit_cap_v_cap:u64 = const() {\"value\":32768}\n  bit_cap_v_ok:bool = compare.le(bit_cap_nbits,bit_cap_v_cap)\n  branch bit_cap_v_ok decode(bit_cap_a,bit_cap_dst_old,bit_cap_new_mask,bit_cap_nbits,bit_cap_len) invalid()\nblock decode(decode_a:mutbuf,decode_dst_old:u64,decode_new_mask:u64,decode_nbits:u64,decode_len:usize)\n  decode_v_mask:u64 = const() {\"value\":4294967295}\n  decode_v_shift:u64 = const() {\"value\":32}\n  decode_v_d:u64 = bit.and(decode_dst_old,decode_v_mask)\n  decode_v_o:u64 = int.shr.checked(decode_dst_old,decode_v_shift)\n  decode_v_n:u64 = bit.and(decode_new_mask,decode_v_mask)\n  decode_v_m:u64 = int.shr.checked(decode_new_mask,decode_v_shift)\n  decode_v_len:u64 = int.cast(decode_len) {\"mode\":\"wrap\"}\n  jump layout(decode_a,decode_v_d,decode_v_o,decode_v_n,decode_v_m,decode_nbits,decode_v_len)\nblock layout(layout_a:mutbuf,layout_d:u64,layout_o:u64,layout_n:u64,layout_m:u64,layout_nbits:u64,layout_len:u64)\n  layout_v_round:u64 = const() {\"value\":63}\n  layout_v_log:u64 = const() {\"value\":6}\n  layout_v_unit:u64 = const() {\"value\":8}\n  layout_v_rounded:u64 = int.add.wrap(layout_nbits,layout_v_round)\n  layout_v_words:u64 = int.shr.checked(layout_v_rounded,layout_v_log)\n  layout_v_extent:u64 = int.mul.wrap(layout_v_words,layout_v_unit)\n  jump dst_offset(layout_a,layout_d,layout_o,layout_n,layout_m,layout_v_extent,layout_len)\nblock dst_offset(dst_offset_a:mutbuf,dst_offset_d:u64,dst_offset_o:u64,dst_offset_n:u64,dst_offset_m:u64,dst_offset_extent:u64,dst_offset_len:u64)\n  dst_offset_v_ok:bool = compare.le(dst_offset_d,dst_offset_len)\n  branch dst_offset_v_ok dst_extent(dst_offset_a,dst_offset_d,dst_offset_o,dst_offset_n,dst_offset_m,dst_offset_extent,dst_offset_len) invalid()\nblock dst_extent(dst_extent_a:mutbuf,dst_extent_d:u64,dst_extent_o:u64,dst_extent_n:u64,dst_extent_m:u64,dst_extent_extent:u64,dst_extent_len:u64)\n  dst_extent_v_left:u64 = int.sub.wrap(dst_extent_len,dst_extent_d)\n  dst_extent_v_ok:bool = compare.le(dst_extent_extent,dst_extent_v_left)\n  branch dst_extent_v_ok old_offset(dst_extent_a,dst_extent_d,dst_extent_o,dst_extent_n,dst_extent_m,dst_extent_extent,dst_extent_len) invalid()\nblock old_offset(old_offset_a:mutbuf,old_offset_d:u64,old_offset_o:u64,old_offset_n:u64,old_offset_m:u64,old_offset_extent:u64,old_offset_len:u64)\n  old_offset_v_ok:bool = compare.le(old_offset_o,old_offset_len)\n  branch old_offset_v_ok old_extent(old_offset_a,old_offset_d,old_offset_o,old_offset_n,old_offset_m,old_offset_extent,old_offset_len) invalid()\nblock old_extent(old_extent_a:mutbuf,old_extent_d:u64,old_extent_o:u64,old_extent_n:u64,old_extent_m:u64,old_extent_extent:u64,old_extent_len:u64)\n  old_extent_v_left:u64 = int.sub.wrap(old_extent_len,old_extent_o)\n  old_extent_v_ok:bool = compare.le(old_extent_extent,old_extent_v_left)\n  branch old_extent_v_ok new_offset(old_extent_a,old_extent_d,old_extent_o,old_extent_n,old_extent_m,old_extent_extent,old_extent_len) invalid()\nblock new_offset(new_offset_a:mutbuf,new_offset_d:u64,new_offset_o:u64,new_offset_n:u64,new_offset_m:u64,new_offset_extent:u64,new_offset_len:u64)\n  new_offset_v_ok:bool = compare.le(new_offset_n,new_offset_len)\n  branch new_offset_v_ok new_extent(new_offset_a,new_offset_d,new_offset_o,new_offset_n,new_offset_m,new_offset_extent,new_offset_len) invalid()\nblock new_extent(new_extent_a:mutbuf,new_extent_d:u64,new_extent_o:u64,new_extent_n:u64,new_extent_m:u64,new_extent_extent:u64,new_extent_len:u64)\n  new_extent_v_left:u64 = int.sub.wrap(new_extent_len,new_extent_n)\n  new_extent_v_ok:bool = compare.le(new_extent_extent,new_extent_v_left)\n  branch new_extent_v_ok mask_offset(new_extent_a,new_extent_d,new_extent_o,new_extent_n,new_extent_m,new_extent_extent,new_extent_len) invalid()\nblock mask_offset(mask_offset_a:mutbuf,mask_offset_d:u64,mask_offset_o:u64,mask_offset_n:u64,mask_offset_m:u64,mask_offset_extent:u64,mask_offset_len:u64)\n  mask_offset_v_ok:bool = compare.le(mask_offset_m,mask_offset_len)\n  branch mask_offset_v_ok mask_extent(mask_offset_a,mask_offset_d,mask_offset_o,mask_offset_n,mask_offset_m,mask_offset_extent,mask_offset_len) invalid()\nblock mask_extent(mask_extent_a:mutbuf,mask_extent_d:u64,mask_extent_o:u64,mask_extent_n:u64,mask_extent_m:u64,mask_extent_extent:u64,mask_extent_len:u64)\n  mask_extent_v_left:u64 = int.sub.wrap(mask_extent_len,mask_extent_m)\n  mask_extent_v_ok:bool = compare.le(mask_extent_extent,mask_extent_v_left)\n  branch mask_extent_v_ok setup(mask_extent_a,mask_extent_d,mask_extent_o,mask_extent_n,mask_extent_m,mask_extent_extent,mask_extent_len) invalid()\nblock setup(setup_a:mutbuf,setup_d:u64,setup_o:u64,setup_n:u64,setup_m:u64,setup_extent:u64,setup_len:u64)\n  setup_v_d:usize = int.cast(setup_d) {\"mode\":\"wrap\"}\n  setup_v_o:usize = int.cast(setup_o) {\"mode\":\"wrap\"}\n  setup_v_n:usize = int.cast(setup_n) {\"mode\":\"wrap\"}\n  setup_v_m:usize = int.cast(setup_m) {\"mode\":\"wrap\"}\n  setup_v_end64:u64 = int.add.wrap(setup_d,setup_extent)\n  setup_v_end:usize = int.cast(setup_v_end64) {\"mode\":\"wrap\"}\n  setup_v_one:usize = const() {\"value\":1}\n  jump read0(setup_a,setup_v_d,setup_v_o,setup_v_n,setup_v_m,setup_v_end,setup_v_one)\nblock read0(read0_a:mutbuf,read0_d:usize,read0_o:usize,read0_n:usize,read0_m:usize,read0_end:usize,read0_one:usize)\n  read0_v_old:u8 = buffer.load(read0_a,read0_o)\n  read0_v_new:u8 = buffer.load(read0_a,read0_n)\n  read0_v_mask:u8 = buffer.load(read0_a,read0_m)\n  read0_v_inverse:u8 = bit.not(read0_v_mask)\n  read0_v_kept:u8 = bit.and(read0_v_old,read0_v_inverse)\n  read0_v_replaced:u8 = bit.and(read0_v_new,read0_v_mask)\n  read0_v_result:u8 = bit.or(read0_v_kept,read0_v_replaced)\n  read0_v_o:usize = int.add.wrap(read0_o,read0_one)\n  read0_v_n:usize = int.add.wrap(read0_n,read0_one)\n  read0_v_m:usize = int.add.wrap(read0_m,read0_one)\n  jump read1(read0_a,read0_d,read0_v_o,read0_v_n,read0_v_m,read0_end,read0_one,read0_v_result)\nblock read1(read1_a:mutbuf,read1_d:usize,read1_o:usize,read1_n:usize,read1_m:usize,read1_end:usize,read1_one:usize,read1_q0:u8)\n  read1_v_old:u8 = buffer.load(read1_a,read1_o)\n  read1_v_new:u8 = buffer.load(read1_a,read1_n)\n  read1_v_mask:u8 = buffer.load(read1_a,read1_m)\n  read1_v_inverse:u8 = bit.not(read1_v_mask)\n  read1_v_kept:u8 = bit.and(read1_v_old,read1_v_inverse)\n  read1_v_replaced:u8 = bit.and(read1_v_new,read1_v_mask)\n  read1_v_result:u8 = bit.or(read1_v_kept,read1_v_replaced)\n  read1_v_o:usize = int.add.wrap(read1_o,read1_one)\n  read1_v_n:usize = int.add.wrap(read1_n,read1_one)\n  read1_v_m:usize = int.add.wrap(read1_m,read1_one)\n  jump read2(read1_a,read1_d,read1_v_o,read1_v_n,read1_v_m,read1_end,read1_one,read1_q0,read1_v_result)\nblock read2(read2_a:mutbuf,read2_d:usize,read2_o:usize,read2_n:usize,read2_m:usize,read2_end:usize,read2_one:usize,read2_q0:u8,read2_q1:u8)\n  read2_v_old:u8 = buffer.load(read2_a,read2_o)\n  read2_v_new:u8 = buffer.load(read2_a,read2_n)\n  read2_v_mask:u8 = buffer.load(read2_a,read2_m)\n  read2_v_inverse:u8 = bit.not(read2_v_mask)\n  read2_v_kept:u8 = bit.and(read2_v_old,read2_v_inverse)\n  read2_v_replaced:u8 = bit.and(read2_v_new,read2_v_mask)\n  read2_v_result:u8 = bit.or(read2_v_kept,read2_v_replaced)\n  read2_v_o:usize = int.add.wrap(read2_o,read2_one)\n  read2_v_n:usize = int.add.wrap(read2_n,read2_one)\n  read2_v_m:usize = int.add.wrap(read2_m,read2_one)\n  jump read3(read2_a,read2_d,read2_v_o,read2_v_n,read2_v_m,read2_end,read2_one,read2_q0,read2_q1,read2_v_result)\nblock read3(read3_a:mutbuf,read3_d:usize,read3_o:usize,read3_n:usize,read3_m:usize,read3_end:usize,read3_one:usize,read3_q0:u8,read3_q1:u8,read3_q2:u8)\n  read3_v_old:u8 = buffer.load(read3_a,read3_o)\n  read3_v_new:u8 = buffer.load(read3_a,read3_n)\n  read3_v_mask:u8 = buffer.load(read3_a,read3_m)\n  read3_v_inverse:u8 = bit.not(read3_v_mask)\n  read3_v_kept:u8 = bit.and(read3_v_old,read3_v_inverse)\n  read3_v_replaced:u8 = bit.and(read3_v_new,read3_v_mask)\n  read3_v_result:u8 = bit.or(read3_v_kept,read3_v_replaced)\n  read3_v_o:usize = int.add.wrap(read3_o,read3_one)\n  read3_v_n:usize = int.add.wrap(read3_n,read3_one)\n  read3_v_m:usize = int.add.wrap(read3_m,read3_one)\n  jump read4(read3_a,read3_d,read3_v_o,read3_v_n,read3_v_m,read3_end,read3_one,read3_q0,read3_q1,read3_q2,read3_v_result)\nblock read4(read4_a:mutbuf,read4_d:usize,read4_o:usize,read4_n:usize,read4_m:usize,read4_end:usize,read4_one:usize,read4_q0:u8,read4_q1:u8,read4_q2:u8,read4_q3:u8)\n  read4_v_old:u8 = buffer.load(read4_a,read4_o)\n  read4_v_new:u8 = buffer.load(read4_a,read4_n)\n  read4_v_mask:u8 = buffer.load(read4_a,read4_m)\n  read4_v_inverse:u8 = bit.not(read4_v_mask)\n  read4_v_kept:u8 = bit.and(read4_v_old,read4_v_inverse)\n  read4_v_replaced:u8 = bit.and(read4_v_new,read4_v_mask)\n  read4_v_result:u8 = bit.or(read4_v_kept,read4_v_replaced)\n  read4_v_o:usize = int.add.wrap(read4_o,read4_one)\n  read4_v_n:usize = int.add.wrap(read4_n,read4_one)\n  read4_v_m:usize = int.add.wrap(read4_m,read4_one)\n  jump read5(read4_a,read4_d,read4_v_o,read4_v_n,read4_v_m,read4_end,read4_one,read4_q0,read4_q1,read4_q2,read4_q3,read4_v_result)\nblock read5(read5_a:mutbuf,read5_d:usize,read5_o:usize,read5_n:usize,read5_m:usize,read5_end:usize,read5_one:usize,read5_q0:u8,read5_q1:u8,read5_q2:u8,read5_q3:u8,read5_q4:u8)\n  read5_v_old:u8 = buffer.load(read5_a,read5_o)\n  read5_v_new:u8 = buffer.load(read5_a,read5_n)\n  read5_v_mask:u8 = buffer.load(read5_a,read5_m)\n  read5_v_inverse:u8 = bit.not(read5_v_mask)\n  read5_v_kept:u8 = bit.and(read5_v_old,read5_v_inverse)\n  read5_v_replaced:u8 = bit.and(read5_v_new,read5_v_mask)\n  read5_v_result:u8 = bit.or(read5_v_kept,read5_v_replaced)\n  read5_v_o:usize = int.add.wrap(read5_o,read5_one)\n  read5_v_n:usize = int.add.wrap(read5_n,read5_one)\n  read5_v_m:usize = int.add.wrap(read5_m,read5_one)\n  jump read6(read5_a,read5_d,read5_v_o,read5_v_n,read5_v_m,read5_end,read5_one,read5_q0,read5_q1,read5_q2,read5_q3,read5_q4,read5_v_result)\nblock read6(read6_a:mutbuf,read6_d:usize,read6_o:usize,read6_n:usize,read6_m:usize,read6_end:usize,read6_one:usize,read6_q0:u8,read6_q1:u8,read6_q2:u8,read6_q3:u8,read6_q4:u8,read6_q5:u8)\n  read6_v_old:u8 = buffer.load(read6_a,read6_o)\n  read6_v_new:u8 = buffer.load(read6_a,read6_n)\n  read6_v_mask:u8 = buffer.load(read6_a,read6_m)\n  read6_v_inverse:u8 = bit.not(read6_v_mask)\n  read6_v_kept:u8 = bit.and(read6_v_old,read6_v_inverse)\n  read6_v_replaced:u8 = bit.and(read6_v_new,read6_v_mask)\n  read6_v_result:u8 = bit.or(read6_v_kept,read6_v_replaced)\n  read6_v_o:usize = int.add.wrap(read6_o,read6_one)\n  read6_v_n:usize = int.add.wrap(read6_n,read6_one)\n  read6_v_m:usize = int.add.wrap(read6_m,read6_one)\n  jump read7(read6_a,read6_d,read6_v_o,read6_v_n,read6_v_m,read6_end,read6_one,read6_q0,read6_q1,read6_q2,read6_q3,read6_q4,read6_q5,read6_v_result)\nblock read7(read7_a:mutbuf,read7_d:usize,read7_o:usize,read7_n:usize,read7_m:usize,read7_end:usize,read7_one:usize,read7_q0:u8,read7_q1:u8,read7_q2:u8,read7_q3:u8,read7_q4:u8,read7_q5:u8,read7_q6:u8)\n  read7_v_old:u8 = buffer.load(read7_a,read7_o)\n  read7_v_new:u8 = buffer.load(read7_a,read7_n)\n  read7_v_mask:u8 = buffer.load(read7_a,read7_m)\n  read7_v_inverse:u8 = bit.not(read7_v_mask)\n  read7_v_kept:u8 = bit.and(read7_v_old,read7_v_inverse)\n  read7_v_replaced:u8 = bit.and(read7_v_new,read7_v_mask)\n  read7_v_result:u8 = bit.or(read7_v_kept,read7_v_replaced)\n  read7_v_o:usize = int.add.wrap(read7_o,read7_one)\n  read7_v_n:usize = int.add.wrap(read7_n,read7_one)\n  read7_v_m:usize = int.add.wrap(read7_m,read7_one)\n  jump write0(read7_a,read7_d,read7_v_o,read7_v_n,read7_v_m,read7_end,read7_one,read7_q0,read7_q1,read7_q2,read7_q3,read7_q4,read7_q5,read7_q6,read7_v_result)\nblock write0(write0_a:mutbuf,write0_d:usize,write0_o:usize,write0_n:usize,write0_m:usize,write0_end:usize,write0_one:usize,write0_q0:u8,write0_q1:u8,write0_q2:u8,write0_q3:u8,write0_q4:u8,write0_q5:u8,write0_q6:u8,write0_q7:u8)\n  _ = buffer.store(write0_a,write0_d,write0_q0)\n  write0_v_d0:usize = int.add.wrap(write0_d,write0_one)\n  _ = buffer.store(write0_a,write0_v_d0,write0_q1)\n  write0_v_d1:usize = int.add.wrap(write0_v_d0,write0_one)\n  _ = buffer.store(write0_a,write0_v_d1,write0_q2)\n  write0_v_d2:usize = int.add.wrap(write0_v_d1,write0_one)\n  _ = buffer.store(write0_a,write0_v_d2,write0_q3)\n  write0_v_d3:usize = int.add.wrap(write0_v_d2,write0_one)\n  jump write4(write0_a,write0_v_d3,write0_o,write0_n,write0_m,write0_end,write0_one,write0_q4,write0_q5,write0_q6,write0_q7)\nblock write4(write4_a:mutbuf,write4_d:usize,write4_o:usize,write4_n:usize,write4_m:usize,write4_end:usize,write4_one:usize,write4_q4:u8,write4_q5:u8,write4_q6:u8,write4_q7:u8)\n  _ = buffer.store(write4_a,write4_d,write4_q4)\n  write4_v_d4:usize = int.add.wrap(write4_d,write4_one)\n  _ = buffer.store(write4_a,write4_v_d4,write4_q5)\n  write4_v_d5:usize = int.add.wrap(write4_v_d4,write4_one)\n  _ = buffer.store(write4_a,write4_v_d5,write4_q6)\n  write4_v_d6:usize = int.add.wrap(write4_v_d5,write4_one)\n  _ = buffer.store(write4_a,write4_v_d6,write4_q7)\n  write4_v_d7:usize = int.add.wrap(write4_v_d6,write4_one)\n  write4_v_more:bool = compare.lt(write4_v_d7,write4_end)\n  branch write4_v_more read0(write4_a,write4_v_d7,write4_o,write4_n,write4_m,write4_end,write4_one) success()\nblock success()\n  success_v_zero:u64 = const() {\"value\":0}\n  ret(success_v_zero)\nblock invalid()\n  invalid_v_status:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_v_status)\nend\n"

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
        require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-replace blocks")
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
                        require(raw_annotation is None and typ in ("u64", "u8") and types == (typ, typ), "same-width bit operation types")
                    elif op == "bit.not":
                        require(raw_annotation is None and typ in ("u64", "u8") and types == (typ,), "same-width unary complement type")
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
    require(counts == {"functions": 2, "blocks": 47, "instructions": 279},
            "complete bitmap-replace source counts")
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
            (15, 16, 11, 26), "exact compiler boundary census")
    compiler = json.loads(read_pin(next(row for row in PINS
        if row["path"].endswith("hia-link-disjoint-toolchain-lock.json"))))
    require(compiler["profile"] == contract["profile"] and not compiler["alloc_allowed_in_link_profile"],
            "original ordinary Disjoint profile")
    require(all(counts[key] <= compiler["link_payload_limits"][key]
                for key in ("functions", "blocks", "instructions")), "original payload limits")
    frozen_selfhost = read_pin(next(row for row in PINS
        if row["path"].endswith("/pinned-selfhost.hepta.txt")))
    require(identity(frozen_selfhost)["sha256"] == compiler["core_authoring_source_sha256"],
            "original locked compiler source bytes; no compiler execution")
    opcode_text = read_pin(next(row for row in PINS
        if row["path"].endswith("/pinned-hia-opcodes.py.txt"))).decode("utf-8")
    require('for s in ("i", "u") for n in (8, 16, 32, 64)' in opcode_text and
            'OpcodeSpec("bit." + operator, ("integer", "=0"), ("=0",)' in opcode_text and
            'OpcodeSpec("bit.not", ("integer",), ("=0",)' in opcode_text,
            "existing complete pinned same-width integer opcode contract")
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
