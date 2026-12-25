#!/usr/bin/env python3
"""Deterministic bounded Linux bitmap-pos-to-ord HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_pos_to_ord_v1.hepta"
ABI = "compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_pos_to_ord32_v1", "native_linux_bitmap_pos_to_ord64_v1")
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
MASK = (1 << 64) - 1
LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
SIGNATURES = {name: (("readbuf", "u64", "u64"), ("read", "trap"))
              for name in EXPORTS}
CORE_PATHS = (
    "src/linux_bitmap_pos_to_ord_v1.hepta",
    "compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json",
    "compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json",
    "tools/author_linux_bitmap_pos_to_ord_v1.py",
    "tests/linux_bitmap_pos_to_ord_v1_reference.py",
    "tests/linux_bitmap_pos_to_ord_v1_cases.py",
    "tests/linux_bitmap_pos_to_ord_v1_text.py",
    "tests/test_linux_bitmap_pos_to_ord_v1.py",
    "docs/native-linux-bitmap-pos-to-ord-v1.md",
    "tests/fixtures/linux_bitmap_pos_to_ord_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_pos_to_ord_v1/controls-whole-inverse.json",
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
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/cases-whole-inverse.json",
    "bytes": 11731,
    "sha256": "f2ef106aa679d194d53c466f0c35d7ad64b5373cc5e0dc9a1c5db6ececf87070",
    "git_blob": "641d7bd0945ab7c63c9f56daeeb57ef319474e3b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/hia-text-builder.js.txt",
    "bytes": 4242,
    "sha256": "c23e749456f4c52b65ee88e354ed263d383e6eb63cae119232b28b26d2199043",
    "git_blob": "130d43bbd5b6adee309c01d2591b87502b22b82b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/hia-whole-inverse.json",
    "bytes": 73033,
    "sha256": "e00ee15719f40c00545bb95283eeb41f1f75e02d041b2e4aa91d168717b1b9f7",
    "git_blob": "93a8786f7fe256bf16ed0ecc7b1e6a6da1e9cb73",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-goldens.py.txt",
    "bytes": 182149,
    "sha256": "7f982b99731864b4649127e68d3864757e7489b3a6420923c1b1cc1064d21430",
    "git_blob": "fcf471b45288e99848261c15cce2afbd4dba054f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-independent-proof.json",
    "bytes": 75547,
    "sha256": "636f924cd673f58fc9cf7699b04aaf25671b1ff6404776646342360f82c42621",
    "git_blob": "7bede6efe774c63601e7aaab6eb7bbdc5d5704c9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/mutation-static-proof.json",
    "bytes": 29948,
    "sha256": "c1120cb6dc76d953aaab477c93f9c1d679c7e271d80f536b88c37b337746d8d9",
    "git_blob": "478e5a2948be53f7d99e729619377b6935a24159",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-author.py.txt",
    "bytes": 115780,
    "sha256": "0d5d8026a4f7b2aefc61b76a7f1873134b36171cd2ea8c084b5f90de8ff35271",
    "git_blob": "b5e57b8aeb024b1a4195cb6d982bc09143fa449f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-cases.py.txt",
    "bytes": 6292,
    "sha256": "b57e7d1db20a9383adabbe85142a40cfe9f4e6b0e62fc4503c5502bf37380022",
    "git_blob": "d2eae33891c9255ee4179637a0d91c66464d0f64",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-controls.py.txt",
    "bytes": 53744,
    "sha256": "24ce3704378dfb3a1b43d11c4e4df5b1ff56953a8cbffd4a2f5825254fa043d0",
    "git_blob": "03d67d63931f5a05797d4d4c9420723a5ff4fcb1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-reference.py.txt",
    "bytes": 4404,
    "sha256": "1710b00f1ec78fb6a1c2eed7807801d7ea8fe1e968464c939346f42d1578fb63",
    "git_blob": "e10359f720a8d044118bdcaca36612778d20838f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-typed.py.txt",
    "bytes": 18447,
    "sha256": "9b0111805dc4e3f06f8e9454c19dc2c1792218082182fb08675256bbefc831ad",
    "git_blob": "998cacf64d6a908de2e87c04b81bcb6ddb0801c5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-predicates.hepta.txt",
    "bytes": 53433,
    "sha256": "58ec29388de7686e711344f451397fd19c478a37969250770bcbebfa9e53f1e4",
    "git_blob": "a6865a7734443644124991d39e1cc297070de9eb",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parser-refusals.json",
    "bytes": 9757,
    "sha256": "d8ac24b11cd5cbb5b34428c75f99098591a640246ee75fc356ad2dc395eecb44",
    "git_blob": "8a4b85e9993928fcbc461bf5bb129c41407025e0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/reference-whole-inverse.json",
    "bytes": 8112,
    "sha256": "7f76aa8da40176ccac9272b1d59c6ffdd084ef9e189751503cbdcb195564be80",
    "git_blob": "1315d15fe7b093123afd30c40cc709dbaa0a289e",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/resource-bound-proof.json",
    "bytes": 13942,
    "sha256": "b7c1f1167f62065df9be46511fa712c067db20f1e242fcf189c2a8d4acfe05cc",
    "git_blob": "42734354ea4d5613d3c6525737e3cd19e3591a63",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/semantic-mutants.json",
    "bytes": 46954,
    "sha256": "4c27168748cb1ea364a0a20a6302c24435951b0b4dd763d8bdc72457f540ba00",
    "git_blob": "b8bffde222cb270ba3ddca6d631f4659864d9110",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/static-source-shape.js.txt",
    "bytes": 5866,
    "sha256": "7cb03f6b9c7afbfc98a797feacfb6f85f467ad9e74d31706a26476cbfecdf1e3",
    "git_blob": "0e8359397d8c17bcfe64b3457aca79fa8add7efb",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/typed-whole-inverse.json",
    "bytes": 2659,
    "sha256": "4456be20c36ffaa6803003051475de45c78f5d152003daefc0c7596c463089c5",
    "git_blob": "796b4aec6c4b4470e142ee99644ed559550dde36",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/arch_hweight.h",
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/const_hweight.h",
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/generic-non-atomic.h",
    "bytes": 5310,
    "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80",
    "git_blob": "564a8c675d85898a601e889ab471880ef70c8068",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/hweight.h",
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
    "bytes": 4863,
    "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547",
    "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/lib/hweight.c",
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"schema\": \"heptakernel.native-linux-bitmap-pos-to-ord-v1-linux-source-lock.v1\",\n  \"repository\": \"gregkh/linux\",\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"selected_functions\": [\n    \"bitmap_pos_to_ord\"\n  ],\n  \"scope\": \"Exact pinned complete data files and semantic definition regions for a bounded resident readonly numeric projection. This is not a Kbuild translation-unit closure and does not execute Linux C, inline assembly, instrumentation, atomic/volatile synchronization, or a32-bit ABI.\",\n  \"files\": [\n    {\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/arch/x86/include/asm/bitops.h\",\n      \"bytes\": 11342,\n      \"sha256\": \"90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008\",\n      \"git_blob\": \"c2ce213f2b9bf66960fe9ad9884b312875389db2\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"bytes\": 321,\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/arch_hweight.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/arch_hweight.h\",\n      \"bytes\": 555,\n      \"sha256\": \"409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5\",\n      \"git_blob\": \"c2705e1d220d1567186ecfc219c075fbe1aa0ba4\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/const_hweight.h\",\n      \"bytes\": 1711,\n      \"sha256\": \"9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4\",\n      \"git_blob\": \"149faeeeeaf2cca1dbc62891c8314bf5ab07e416\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/generic-non-atomic.h\",\n      \"bytes\": 5310,\n      \"sha256\": \"2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80\",\n      \"git_blob\": \"564a8c675d85898a601e889ab471880ef70c8068\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/hweight.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/hweight.h\",\n      \"bytes\": 254,\n      \"sha256\": \"68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33\",\n      \"git_blob\": \"6bf1bba83589686c1e628be659bebbace97a77e3\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/instrumented-non-atomic.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/instrumented-non-atomic.h\",\n      \"bytes\": 4863,\n      \"sha256\": \"d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547\",\n      \"git_blob\": \"2b238b161a6206e6702a34523ee4043d7dd65d96\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitsperlong.h\",\n      \"bytes\": 1466,\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/int-ll64.h\",\n      \"bytes\": 863,\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/align.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/align.h\",\n      \"bytes\": 139,\n      \"sha256\": \"4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36\",\n      \"git_blob\": \"55debf105a5d610c592e5c53a4153018ea1ae2c6\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bitmap.h\",\n      \"bytes\": 31839,\n      \"sha256\": \"394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f\",\n      \"git_blob\": \"7df1573a409c3c4959d119c337672965e27d5102\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bitops.h\",\n      \"bytes\": 10494,\n      \"sha256\": \"fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209\",\n      \"git_blob\": \"657eab2725ceff50516fd807458620c5ea5a1b86\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bits.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bits.h\",\n      \"bytes\": 2901,\n      \"sha256\": \"6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c\",\n      \"git_blob\": \"b7509f15718e620d5508040e84c456c9ce96618f\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/const.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/const.h\",\n      \"bytes\": 100,\n      \"sha256\": \"17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf\",\n      \"git_blob\": \"81b8aae5a8559c9fabf0665c48d8e8659db4f239\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/errno.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/errno.h\",\n      \"bytes\": 1481,\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/string.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/string.h\",\n      \"bytes\": 19201,\n      \"sha256\": \"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\n      \"git_blob\": \"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/types.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/types.h\",\n      \"bytes\": 7039,\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"bytes\": 1107,\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/errno-base.h\",\n      \"bytes\": 1612,\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/errno.h\",\n      \"bytes\": 5826,\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"bytes\": 879,\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/types.h\",\n      \"bytes\": 248,\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/linux/bits.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/bits.h\",\n      \"bytes\": 459,\n      \"sha256\": \"384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8\",\n      \"git_blob\": \"a04afef9efca42f062e142fcb33f5d267512b1e5\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/linux/const.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/const.h\",\n      \"bytes\": 2185,\n      \"sha256\": \"806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855\",\n      \"git_blob\": \"565f309b9df8b158b8c5f91ccec25b55e957480d\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/linux/errno.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/errno.h\",\n      \"bytes\": 23,\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/linux/types.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/types.h\",\n      \"bytes\": 2035,\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/vdso/align.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/align.h\",\n      \"bytes\": 551,\n      \"sha256\": \"8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8\",\n      \"git_blob\": \"02dd8626b5c5aa59d2ee0b15799b6e9adb343f65\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/vdso/bits.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/bits.h\",\n      \"bytes\": 209,\n      \"sha256\": \"ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b\",\n      \"git_blob\": \"388b212088ea6a38383918d9d46b82321b11c3d3\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/vdso/const.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/const.h\",\n      \"bytes\": 196,\n      \"sha256\": \"063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490\",\n      \"git_blob\": \"94b385ad438d3c0e1f120c89a9147cdbac1166b3\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/lib/bitmap.c\",\n      \"bytes\": 27989,\n      \"sha256\": \"6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56\",\n      \"git_blob\": \"ed685127a1073b175f8a15352b59749b790dd8d4\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"lib/hweight.c\",\n      \"local_path\": \"tests/linux_reference/bitmap_pos_to_ord_locked/lib/hweight.c\",\n      \"bytes\": 1971,\n      \"sha256\": \"303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445\",\n      \"git_blob\": \"0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15\",\n      \"mode\": 420\n    }\n  ],\n  \"definitions\": [\n    {\n      \"name\": \"bitmap_pos_to_ord\",\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 476,\n      \"text\": \"static int bitmap_pos_to_ord(const unsigned long *buf, unsigned int pos, unsigned int nbits)\\n{\\n\\tif (pos >= nbits || !test_bit(pos, buf))\\n\\t\\treturn -1;\\n\\n\\treturn bitmap_weight(buf, pos);\\n}\",\n      \"bytes\": 185,\n      \"sha256\": \"6837d6e9f8203a86a190c0e546d6d9b19eb2b3983dfb5c881409d0adec131b33\",\n      \"git_blob\": \"e6e1be1e5898586d311b8082625493be5bbd3e2a\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"bitmap_weight\",\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"first_line\": 475,\n      \"text\": \"static __always_inline\\nunsigned int bitmap_weight(const unsigned long *src, unsigned int nbits)\\n{\\n\\tif (small_const_nbits(nbits))\\n\\t\\treturn hweight_long(*src & BITMAP_LAST_WORD_MASK(nbits));\\n\\treturn __bitmap_weight(src, nbits);\\n}\",\n      \"bytes\": 227,\n      \"sha256\": \"f71f5d6f5815e7522aa9ddd740d12c3a4bc26edd110081d4c199623deb20ac3a\",\n      \"git_blob\": \"9ba5aeaa1ec68ef71de1cde362a17aa701ac70ac\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__bitmap_weight\",\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 339,\n      \"text\": \"unsigned int __bitmap_weight(const unsigned long *bitmap, unsigned int bits)\\n{\\n\\treturn BITMAP_WEIGHT(bitmap[idx], bits);\\n}\",\n      \"bytes\": 122,\n      \"sha256\": \"e737fa8fd761641439703ca4bbc0bb2c08aab8adfcaf9fd9f63602413f1c781a\",\n      \"git_blob\": \"49ffe6da11bafb6f9f68e1e1e99724405bc950d7\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"BITMAP_WEIGHT\",\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 326,\n      \"text\": \"#define BITMAP_WEIGHT(FETCH, bits)\\t\\\\\\n({\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tunsigned int __bits = (bits), idx, w = 0;\\t\\t\\t\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tfor (idx = 0; idx < __bits / BITS_PER_LONG; idx++)\\t\\t\\t\\\\\\n\\t\\tw += hweight_long(FETCH);\\t\\t\\t\\t\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tif (__bits % BITS_PER_LONG)\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\tw += hweight_long((FETCH) & BITMAP_LAST_WORD_MASK(__bits));\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tw;\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n})\",\n      \"bytes\": 341,\n      \"sha256\": \"685a63ec5056049ff905a8bd7b719487f3a88ae4728f07e50aa298494d2cc1c1\",\n      \"git_blob\": \"1a41b2b766e65ac21e36f5ee68179bf33b8fd30d\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"BITMAP_LAST_WORD_MASK\",\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"first_line\": 237,\n      \"text\": \"#define BITMAP_LAST_WORD_MASK(nbits) (~0UL >> (-(nbits) & (BITS_PER_LONG - 1)))\",\n      \"bytes\": 79,\n      \"sha256\": \"9905d84ef9a836dd1784e2fdad45f975448d075f72f94ae6adcf4c8b20a5fec6\",\n      \"git_blob\": \"ee7bd96f2f0c79b33beded4b3efd5ee378ecfa18\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"small_const_nbits\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\",\n      \"first_line\": 44,\n      \"text\": \"#define small_const_nbits(nbits) \\\\\\n\\t(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)\",\n      \"bytes\": 108,\n      \"sha256\": \"5aff5f671fa5b005bbf3d5083353a30d88afb3625a421ac638de7dc7f1aed22c\",\n      \"git_blob\": \"cd967af01831a079c37762fc11ad079b74bed050\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"hweight_long\",\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"first_line\": 94,\n      \"text\": \"static __always_inline unsigned long hweight_long(unsigned long w)\\n{\\n\\treturn sizeof(w) == 4 ? hweight32(w) : hweight64((__u64)w);\\n}\",\n      \"bytes\": 131,\n      \"sha256\": \"8004720b68b1cccab7402544978d5bc462041f109359b9ce88a6617f07edd878\",\n      \"git_blob\": \"1ce0f1a010e818db676a7e2c1b4e003d014a5dd4\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__sw_hweight32\",\n      \"upstream_path\": \"lib/hweight.c\",\n      \"first_line\": 13,\n      \"text\": \"unsigned int __sw_hweight32(unsigned int w)\\n{\\n#ifdef CONFIG_ARCH_HAS_FAST_MULTIPLIER\\n\\tw -= (w >> 1) & 0x55555555;\\n\\tw =  (w & 0x33333333) + ((w >> 2) & 0x33333333);\\n\\tw =  (w + (w >> 4)) & 0x0f0f0f0f;\\n\\treturn (w * 0x01010101) >> 24;\\n#else\\n\\tunsigned int res = w - ((w >> 1) & 0x55555555);\\n\\tres = (res & 0x33333333) + ((res >> 2) & 0x33333333);\\n\\tres = (res + (res >> 4)) & 0x0F0F0F0F;\\n\\tres = res + (res >> 8);\\n\\treturn (res + (res >> 16)) & 0x000000FF;\\n#endif\\n}\",\n      \"bytes\": 456,\n      \"sha256\": \"33c7f347171b8718de68935a28d3522f1af0321876d6aa874f0b93b698b12ff4\",\n      \"git_blob\": \"701c3b74eba58d307bc9e1313fddab93651053ef\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__sw_hweight64\",\n      \"upstream_path\": \"lib/hweight.c\",\n      \"first_line\": 47,\n      \"text\": \"unsigned long __sw_hweight64(__u64 w)\\n{\\n#if BITS_PER_LONG == 32\\n\\treturn __sw_hweight32((unsigned int)(w >> 32)) +\\n\\t       __sw_hweight32((unsigned int)w);\\n#elif BITS_PER_LONG == 64\\n#ifdef CONFIG_ARCH_HAS_FAST_MULTIPLIER\\n\\tw -= (w >> 1) & 0x5555555555555555ul;\\n\\tw =  (w & 0x3333333333333333ul) + ((w >> 2) & 0x3333333333333333ul);\\n\\tw =  (w + (w >> 4)) & 0x0f0f0f0f0f0f0f0ful;\\n\\treturn (w * 0x0101010101010101ul) >> 56;\\n#else\\n\\t__u64 res = w - ((w >> 1) & 0x5555555555555555ul);\\n\\tres = (res & 0x3333333333333333ul) + ((res >> 2) & 0x3333333333333333ul);\\n\\tres = (res + (res >> 4)) & 0x0F0F0F0F0F0F0F0Ful;\\n\\tres = res + (res >> 8);\\n\\tres = res + (res >> 16);\\n\\treturn (res + (res >> 32)) & 0x00000000000000FFul;\\n#endif\\n#endif\\n}\",\n      \"bytes\": 717,\n      \"sha256\": \"94581b7ad0d50f72ed88317c2702e07105d2525d6310aba92fc8e4ece1b266a4\",\n      \"git_blob\": \"acf202456fb1ff28a6b6020e3b99be25c4bc1488\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__const_hweight8\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 8,\n      \"text\": \"#define __const_hweight8(w)\\t\\t\\\\\\n\\t((unsigned int)\\t\\t\\t\\\\\\n\\t ((!!((w) & (1ULL << 0))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 1))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 2))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 3))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 4))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 5))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 6))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 7)))))\",\n      \"bytes\": 297,\n      \"sha256\": \"0bf0a1e00607bc7add59003e45176ec8284b80f2033446a9acbf8217ca0dbd5e\",\n      \"git_blob\": \"1a5ef22ee99e9583b6765082c7e2058011662b3e\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__const_hweight16\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 19,\n      \"text\": \"#define __const_hweight16(w) (__const_hweight8(w)  + __const_hweight8((w)  >> 8 ))\",\n      \"bytes\": 82,\n      \"sha256\": \"a653a0f8da48688f86b66f7b99f7e1fa5b7c77951c55399a7ac3284e3304dc77\",\n      \"git_blob\": \"9f7c190c6ecaa607f3cdf754934b7a814e0c6261\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__const_hweight32\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 20,\n      \"text\": \"#define __const_hweight32(w) (__const_hweight16(w) + __const_hweight16((w) >> 16))\",\n      \"bytes\": 82,\n      \"sha256\": \"f1e46a518b138219b7b078538a2ed67d7d63b92dcfef4d010ba86d6ad71e301d\",\n      \"git_blob\": \"8f04ebb5891e14366e008ff63b87bbf0ccc65c78\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__const_hweight64\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 21,\n      \"text\": \"#define __const_hweight64(w) (__const_hweight32(w) + __const_hweight32((w) >> 32))\",\n      \"bytes\": 82,\n      \"sha256\": \"0d4fb2626c37053956ca4e7ae8202e455d76426e07e81aa475b84d11ce898630\",\n      \"git_blob\": \"cef7024c6e0409bef54d4b571d7ac8156a5ae8ec\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"hweight32\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 28,\n      \"text\": \"#define hweight32(w) (__builtin_constant_p(w) ? __const_hweight32(w) : __arch_hweight32(w))\",\n      \"bytes\": 91,\n      \"sha256\": \"b449bb5c794235288a59b19b84f085745d865e99843893b01dbfdecb99d82ce5\",\n      \"git_blob\": \"ce794c07bfc625891cd4c1df3ef60ed3a415d7d0\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"hweight64\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 29,\n      \"text\": \"#define hweight64(w) (__builtin_constant_p(w) ? __const_hweight64(w) : __arch_hweight64(w))\",\n      \"bytes\": 91,\n      \"sha256\": \"0dfef77b0a9e3f705cdcb6b6db449e3eaf81e011d2907829915de8b1b214f5bc\",\n      \"git_blob\": \"093431b53592caf2f962b5ecb74b09d36067eacb\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"BITS_PER_LONG_profiles\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\",\n      \"first_line\": 8,\n      \"text\": \"#ifdef CONFIG_64BIT\\n#define BITS_PER_LONG 64\\n#else\\n#define BITS_PER_LONG 32\\n#endif /* CONFIG_64BIT */\",\n      \"bytes\": 101,\n      \"sha256\": \"1b5a24e6aa8a2a1cef6485e145f77bd45d60700ebd282a29e65af480feda6ad1\",\n      \"git_blob\": \"eb2e2b9eacda0cd1d7148b56268292f9b8ca4e10\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"u32_and_u64_integer_typedefs\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\",\n      \"first_line\": 26,\n      \"text\": \"typedef __signed__ int __s32;\\ntypedef unsigned int __u32;\\n\\n#ifdef __GNUC__\\n__extension__ typedef __signed__ long long __s64;\\n__extension__ typedef unsigned long long __u64;\\n#else\\ntypedef __signed__ long long __s64;\\ntypedef unsigned long long __u64;\\n#endif\",\n      \"bytes\": 255,\n      \"sha256\": \"0ed200514fe3254d5c52b255c6b0761817e6b91dc36d25369f5f0a1d23d3612c\",\n      \"git_blob\": \"cd3deabb35cf4060bf20c9a53a10bb0beb0b8f93\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"bitop\",\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"first_line\": 42,\n      \"text\": \"#define bitop(op, nr, addr)\\t\\t\\t\\t\\t\\t\\\\\\n\\t((__builtin_constant_p(nr) &&\\t\\t\\t\\t\\t\\\\\\n\\t  __builtin_constant_p((uintptr_t)(addr) != (uintptr_t)NULL) &&\\t\\\\\\n\\t  (uintptr_t)(addr) != (uintptr_t)NULL &&\\t\\t\\t\\\\\\n\\t  __builtin_constant_p(*(const unsigned long *)(addr))) ?\\t\\\\\\n\\t const##op(nr, addr) : op(nr, addr))\",\n      \"bytes\": 284,\n      \"sha256\": \"231a45863d9d26fa66c3911a0b8c722108a26989e464b65126a5ebce97021233\",\n      \"git_blob\": \"889e99ed95e4823b5f248f58f1a17ebf6aad5d77\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"test_bit\",\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"first_line\": 60,\n      \"text\": \"#define test_bit(nr, addr)\\t\\tbitop(_test_bit, nr, addr)\",\n      \"bytes\": 54,\n      \"sha256\": \"dcc496cc35b6b2cb1dac10b4f5ef14a310ee3257e1c529f90facf8fd856b6539\",\n      \"git_blob\": \"49ba230dd973e3ae006001171fe88442d8c12abb\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"generic_test_bit\",\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\",\n      \"first_line\": 120,\n      \"text\": \"static __always_inline bool\\ngeneric_test_bit(unsigned long nr, const volatile unsigned long *addr)\\n{\\n\\t/*\\n\\t * Unlike the bitops with the '__' prefix above, this one *is* atomic,\\n\\t * so `volatile` must always stay here with no cast-aways. See\\n\\t * `Documentation/atomic_bitops.txt` for the details.\\n\\t */\\n\\treturn 1UL & (addr[BIT_WORD(nr)] >> (nr & (BITS_PER_LONG-1)));\\n}\",\n      \"bytes\": 366,\n      \"sha256\": \"833cbb1e8dcd5013b8cbee4f67038d763c095d23da1f4d6dded22979919829be\",\n      \"git_blob\": \"5de999147031f6c7d78e1f4b29f0a62a758efc1a\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"const_test_bit\",\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\",\n      \"first_line\": 165,\n      \"text\": \"static __always_inline bool\\nconst_test_bit(unsigned long nr, const volatile unsigned long *addr)\\n{\\n\\tconst unsigned long *p = (const unsigned long *)addr + BIT_WORD(nr);\\n\\tunsigned long mask = BIT_MASK(nr);\\n\\tunsigned long val = *p;\\n\\n\\treturn !!(val & mask);\\n}\",\n      \"bytes\": 256,\n      \"sha256\": \"df9f9a522c9f306381fb5c8a5257876bb09d897807c777bfd8051fceb66330eb\",\n      \"git_blob\": \"c57397eaa3a56badbd3477aae637d54d0649f79e\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"_test_bit\",\n      \"upstream_path\": \"include/asm-generic/bitops/instrumented-non-atomic.h\",\n      \"first_line\": 138,\n      \"text\": \"static __always_inline bool\\n_test_bit(unsigned long nr, const volatile unsigned long *addr)\\n{\\n\\tinstrument_atomic_read(addr + BIT_WORD(nr), sizeof(long));\\n\\treturn arch_test_bit(nr, addr);\\n}\",\n      \"bytes\": 188,\n      \"sha256\": \"8671becca1f71946310b6c09da504514dfcee54de955baea4bb3526172e73c97\",\n      \"git_blob\": \"e5ab53e443be334c83c6ab41a9bc66a4d27ce9be\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"constant_test_bit\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"first_line\": 199,\n      \"text\": \"static __always_inline bool constant_test_bit(long nr, const volatile unsigned long *addr)\\n{\\n\\treturn ((1UL << (nr & (BITS_PER_LONG-1))) &\\n\\t\\t(addr[nr >> _BITOPS_LONG_SHIFT])) != 0;\\n}\",\n      \"bytes\": 181,\n      \"sha256\": \"4c85cd1645086904b403b62b6dc8cb73030bd107e0105ac16355422d29dac14b\",\n      \"git_blob\": \"2042a1a1d4c3b9295a968060a13c8c66b5bdf76c\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"variable_test_bit\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"first_line\": 218,\n      \"text\": \"static __always_inline bool variable_test_bit(long nr, volatile const unsigned long *addr)\\n{\\n\\tbool oldbit;\\n\\n\\tasm volatile(__ASM_SIZE(bt) \\\" %2,%1\\\"\\n\\t\\t     : \\\"=@ccc\\\" (oldbit)\\n\\t\\t     : \\\"m\\\" (*(unsigned long *)addr), \\\"Ir\\\" (nr) : \\\"memory\\\");\\n\\n\\treturn oldbit;\\n}\",\n      \"bytes\": 252,\n      \"sha256\": \"0e7ddff9550ae63c25e1a688ca4dd589f38744012431345da1b2175f1660a8c1\",\n      \"git_blob\": \"33281475e29fd2abce79c826e5b6064f875d5797\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"arch_test_bit\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"first_line\": 229,\n      \"text\": \"static __always_inline bool\\narch_test_bit(unsigned long nr, const volatile unsigned long *addr)\\n{\\n\\treturn __builtin_constant_p(nr) ? constant_test_bit(nr, addr) :\\n\\t\\t\\t\\t\\t  variable_test_bit(nr, addr);\\n}\",\n      \"bytes\": 200,\n      \"sha256\": \"1f51af5c67b8be558e86531e78b3c77f807bc8e02fd64d6843f98e42bed5a8e7\",\n      \"git_blob\": \"6ae210027a3c26c752ff9ded9f2a1e0170f53927\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__arch_hweight32\",\n      \"upstream_path\": \"include/asm-generic/bitops/arch_hweight.h\",\n      \"first_line\": 7,\n      \"text\": \"static inline unsigned int __arch_hweight32(unsigned int w)\\n{\\n\\treturn __sw_hweight32(w);\\n}\",\n      \"bytes\": 90,\n      \"sha256\": \"ee9883d9130f40dd415aff8e4db96cefb3457c5ea7a57b91cb787e6bc850667c\",\n      \"git_blob\": \"2b9356c4cc2a04e4229d3cd9be3cf00c11c6c6f8\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__arch_hweight64\",\n      \"upstream_path\": \"include/asm-generic/bitops/arch_hweight.h\",\n      \"first_line\": 22,\n      \"text\": \"static inline unsigned long __arch_hweight64(__u64 w)\\n{\\n\\treturn __sw_hweight64(w);\\n}\",\n      \"bytes\": 84,\n      \"sha256\": \"ac83f28a470ca3ec7b967bd8ddcb86deb17b14e97f64a00fbd91c50d401a386c\",\n      \"git_blob\": \"c436c9a7f97611f0d6751daf8544ba3c4021c36e\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"parent-include-linux-bits.h-12\",\n      \"upstream_path\": \"include/linux/bits.h\",\n      \"first_line\": 12,\n      \"text\": \"#define BITS_PER_BYTE\\t\\t8\\n#define BITS_PER_TYPE(type)\\t(sizeof(type) * BITS_PER_BYTE)\\n\",\n      \"bytes\": 84,\n      \"sha256\": \"faa1bd46d03b67f2f0f9e95b7e291a807afa83abdfb10fd54ce8937b1b3636b7\",\n      \"git_blob\": \"53c8de7621ae7e87fd84222d91bb2ccbd71ae7fb\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"parent-include-uapi-asm-generic-errno-base.h-26\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\",\n      \"first_line\": 26,\n      \"text\": \"#define\\tEINVAL\\t\\t22\\t/* Invalid argument */\\n\",\n      \"bytes\": 42,\n      \"sha256\": \"c52371d89f5c699e8366b35f9874a0e84f750453c8234c05e8d3e103add3280b\",\n      \"git_blob\": \"2c5711a2e225ee13df46b874d4384d34ee6c7b3f\",\n      \"mode\": 420\n    }\n  ],\n  \"exact_source_notes\": [\n    \"The selected function is a static internal Linux helper, not an upstream exported symbol. The new HIA exports expose only its bounded numeric semantics.\",\n    \"The upstream unsigned int pos/nbits parameters normalize each preserved raw-u64 carrier to low32.\",\n    \"The upstream int -1 is sign-extended to the64-bit HIA return. Bounded-domain EINVAL(-22) has a distinct encoding.\",\n    \"pos>=nbits short-circuits without memory reads. A valid clear target reads only its complete profile word. A set target counts strictly lower bits.\",\n    \"Target reads use the entire32/64-bit little-endian word. Prefix rank reuses qualified32-bit SWAR lanes without counting target or trailing bits; full captured allocation is unchanged.\",\n    \"The byte-load implementation is a documented unaligned-safe numeric extension for stable resident memory, not a claim of atomicity or concurrent access compatibility.\"\n  ]\n}\n"
ABI_BYTES = "{\n  \"schema\": \"heptakernel.native-linux-bitmap-pos-to-ord-v1-abi.v1\",\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"source\": \"src/linux_bitmap_pos_to_ord_v1.hepta\",\n  \"source_identity\": {\n    \"bytes\": 16505,\n    \"git_blob\": \"22ec6f769fb7fde52af48134a8a2e99a0c2f2cd3\",\n    \"sha256\": \"179cd9771cb4d6240f4c239c066917216f408fa5ba57b7802be2ce77c1006f05\"\n  },\n  \"source_counts\": {\n    \"functions\": 2,\n    \"blocks\": 38,\n    \"instructions\": 250\n  },\n  \"export_count\": 2,\n  \"expected_metadata_bytes\": 672,\n  \"metadata_contract\": 1,\n  \"imports\": [],\n  \"import_count\": 0,\n  \"exports\": [\n    {\n      \"name\": \"native_linux_bitmap_pos_to_ord32_v1\",\n      \"operation\": \"bitmap_pos_to_ord\",\n      \"unsigned_long_bits\": 32,\n      \"unsigned_int_bits\": 32,\n      \"parameters\": [\n        \"data:readbuf\",\n        \"raw_pos:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"parameter_codes\": [\n        6,\n        1,\n        1\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"metadata_contract\": 1,\n      \"effects\": [\n        \"read\",\n        \"trap\"\n      ],\n      \"effect_mask\": 10,\n      \"scalar_register_words\": 4,\n      \"output_argument_index\": null,\n      \"normalization\": \"Preserve both original raw-u64 carriers; independently normalize pos and nbits to unsigned-int low32.\"\n    },\n    {\n      \"name\": \"native_linux_bitmap_pos_to_ord64_v1\",\n      \"operation\": \"bitmap_pos_to_ord\",\n      \"unsigned_long_bits\": 64,\n      \"unsigned_int_bits\": 32,\n      \"parameters\": [\n        \"data:readbuf\",\n        \"raw_pos:u64\",\n        \"raw_nbits:u64\"\n      ],\n      \"parameter_codes\": [\n        6,\n        1,\n        1\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"metadata_contract\": 1,\n      \"effects\": [\n        \"read\",\n        \"trap\"\n      ],\n      \"effect_mask\": 10,\n      \"scalar_register_words\": 4,\n      \"output_argument_index\": null,\n      \"normalization\": \"Preserve both original raw-u64 carriers; independently normalize pos and nbits to unsigned-int low32.\"\n    }\n  ],\n  \"linux_reference\": {\n    \"repository\": \"gregkh/linux\",\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json\",\n    \"function\": \"lib/bitmap.c:bitmap_pos_to_ord\",\n    \"upstream_linkage\": \"static internal helper\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json\",\n  \"input_domain\": \"One complete resident readonly little-endian byte capture, length0..4096. Two complete raw-u64 carriers normalize independently to low32. The declared numeric domain requires nbits<=32768. If pos>=nbits no byte is required or read; otherwise the entire target32/64-bit word must fit. No requirement is invented to allocate or read the unaccessed suffix up to nbits.\",\n  \"admission_order\": [\n    \"Require complete captured byte length<=4096 before access.\",\n    \"Normalize both raw scalar words low32, then require nbits<=32768.\",\n    \"If pos>=nbits, return sign-extended Linux int -1 without memory reads.\",\n    \"For an in-range position, require (floor(pos/W)+1)*(W/8)<=capture_length before any memory read.\",\n    \"Read exactly the complete target profile word. If the target bit is zero, return -1 without scanning the prefix.\",\n    \"If the target bit is one and pos==0, return0.\",\n    \"Otherwise count only bits0..pos-1 using the qualified32-bit SWAR arithmetic, masking the final lane. Preserve all original bytes and guards.\"\n  ],\n  \"output\": {\n    \"kind\": \"unsigned64 encoding of bounded Linux int\",\n    \"rank_min\": 0,\n    \"rank_max\": 32767,\n    \"not_set_signed_int\": -1,\n    \"not_set_return_u64\": \"18446744073709551615\",\n    \"domain_refusal_signed_errno\": -22,\n    \"domain_refusal_return_u64\": \"18446744073709551594\",\n    \"not_set_is_not_a_refusal\": true,\n    \"mutable_roots\": 0,\n    \"readonly_roots\": 1,\n    \"root_state\": \"Complete original input allocation and external guards remain byte-identical for every normal result and domain refusal.\"\n  },\n  \"byte_order\": \"little-endian\",\n  \"alignment\": \"All accesses are checked byte loads; offsets0..7 are observed as an unaligned-safe numeric extension. No claim of unaligned C pointer validity, atomicity or volatile synchronization.\",\n  \"preconditions\": [\n    \"One stable resident capture, no concurrent writer, device or faulting memory.\",\n    \"The single argument cannot encode multiple writable overlapping regions. Multiple readonly aliases to the same owner are admissible and observe unchanged bytes.\",\n    \"No allocation, ownership adoption, lease, default runtime, guest, privileged operation, kernel state or C runtime is modeled.\"\n  ],\n  \"source_interpreter_bounds\": {\n    \"active_frames\": 1,\n    \"instruction_fuel\": 65536,\n    \"block_fuel\": 8192,\n    \"max_source_bytes\": 65536,\n    \"max_source_lines\": 1024,\n    \"blocks_per_function\": 40,\n    \"instructions_per_block\": 16,\n    \"typed_parameters_per_block\": 16,\n    \"physical_parameters_per_block\": 16,\n    \"actual_max_typed_parameters\": 15,\n    \"actual_max_physical_parameters\": 16\n  },\n  \"exact_cost\": [\n    {\n      \"entry\": \"native_linux_bitmap_pos_to_ord32_v1\",\n      \"maximum\": {\n        \"blocks\": 4111,\n        \"instructions\": 46184,\n        \"loads\": 4100,\n        \"stores\": 0\n      },\n      \"maximum_witness\": {\n        \"captured_bytes\": 4096,\n        \"nbits\": 32768,\n        \"pos\": 32767,\n        \"target_bit\": 1\n      },\n      \"paths\": {\n        \"capture_cap\": {\n          \"blocks\": 2,\n          \"instructions\": 6,\n          \"loads\": 0\n        },\n        \"nbits_cap\": {\n          \"blocks\": 3,\n          \"instructions\": 12,\n          \"loads\": 0\n        },\n        \"pos_outside\": {\n          \"blocks\": 4,\n          \"instructions\": 14,\n          \"loads\": 0,\n          \"return\": \"18446744073709551615\"\n        },\n        \"pos_zero_set\": {\n          \"blocks\": 12,\n          \"instructions\": 78,\n          \"loads\": 4,\n          \"return\": \"0\"\n        },\n        \"short_target_word\": {\n          \"blocks\": 5,\n          \"instructions\": 23,\n          \"loads\": 0\n        },\n        \"target_clear\": {\n          \"blocks\": 11,\n          \"instructions\": 75,\n          \"loads\": 4,\n          \"return\": \"18446744073709551615\"\n        }\n      },\n      \"positive_pos_iterations\": \"ceil(pos / 32)\",\n      \"rank_nonzero\": {\n        \"IR_base\": 104,\n        \"IR_per_iteration\": 45,\n        \"blocks_base\": 15,\n        \"blocks_per_iteration\": 4,\n        \"loads_base\": 4,\n        \"loads_per_iteration\": 4\n      },\n      \"symbolic_invariants\": [\n        \"The target loop visits exactly unit consecutive bytes of the one target profile word; shift=8*i is at most56 before every checked shift.\",\n        \"Only a set target bit reaches rank_gate; pos=0 returns0 without the prefix loop.\",\n        \"For positive pos, k=ceil(pos/32) is in1..1024. The prefix loop advances by4 bytes and visits0..4*(k-1); mask_last is reached exactly once.\",\n        \"The last mask has1..32 low bits; it excludes the target bit and every higher bit. The donor SWAR arithmetic has no data-dependent control flow.\",\n        \"Each admitted rank access lies before or within the already checked complete target profile word. Neither target nor prefix execution stores or invokes another function.\"\n      ],\n      \"word_bytes\": 4\n    },\n    {\n      \"entry\": \"native_linux_bitmap_pos_to_ord64_v1\",\n      \"maximum\": {\n        \"blocks\": 4115,\n        \"instructions\": 46224,\n        \"loads\": 4104,\n        \"stores\": 0\n      },\n      \"maximum_witness\": {\n        \"captured_bytes\": 4096,\n        \"nbits\": 32768,\n        \"pos\": 32767,\n        \"target_bit\": 1\n      },\n      \"paths\": {\n        \"capture_cap\": {\n          \"blocks\": 2,\n          \"instructions\": 6,\n          \"loads\": 0\n        },\n        \"nbits_cap\": {\n          \"blocks\": 3,\n          \"instructions\": 12,\n          \"loads\": 0\n        },\n        \"pos_outside\": {\n          \"blocks\": 4,\n          \"instructions\": 14,\n          \"loads\": 0,\n          \"return\": \"18446744073709551615\"\n        },\n        \"pos_zero_set\": {\n          \"blocks\": 16,\n          \"instructions\": 118,\n          \"loads\": 8,\n          \"return\": \"0\"\n        },\n        \"short_target_word\": {\n          \"blocks\": 5,\n          \"instructions\": 23,\n          \"loads\": 0\n        },\n        \"target_clear\": {\n          \"blocks\": 15,\n          \"instructions\": 115,\n          \"loads\": 8,\n          \"return\": \"18446744073709551615\"\n        }\n      },\n      \"positive_pos_iterations\": \"ceil(pos / 32)\",\n      \"rank_nonzero\": {\n        \"IR_base\": 144,\n        \"IR_per_iteration\": 45,\n        \"blocks_base\": 19,\n        \"blocks_per_iteration\": 4,\n        \"loads_base\": 8,\n        \"loads_per_iteration\": 4\n      },\n      \"symbolic_invariants\": [\n        \"The target loop visits exactly unit consecutive bytes of the one target profile word; shift=8*i is at most56 before every checked shift.\",\n        \"Only a set target bit reaches rank_gate; pos=0 returns0 without the prefix loop.\",\n        \"For positive pos, k=ceil(pos/32) is in1..1024. The prefix loop advances by4 bytes and visits0..4*(k-1); mask_last is reached exactly once.\",\n        \"The last mask has1..32 low bits; it excludes the target bit and every higher bit. The donor SWAR arithmetic has no data-dependent control flow.\",\n        \"Each admitted rank access lies before or within the already checked complete target profile word. Neither target nor prefix execution stores or invokes another function.\"\n      ],\n      \"word_bytes\": 8\n    }\n  ],\n  \"qualification\": {\n    \"state\": \"UNEXECUTED\",\n    \"source_tests\": 0,\n    \"compiler_invocations\": 0,\n    \"native_calls\": 0,\n    \"guest_executions\": 0\n  }\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_pos_to_ord32_v1,native_linux_bitmap_pos_to_ord64_v1)\nfn native_linux_bitmap_pos_to_ord32_v1(data:readbuf,raw_pos:u64,raw_nbits:u64) -> (u64) effects(read,trap) entry(start)\nblock start(data:readbuf,raw_pos:u64,raw_nbits:u64)\n  st_length:usize = buffer.len(data)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid normalize(data,raw_pos,raw_nbits,st_length) invalid()\nblock normalize(no_data:readbuf,no_raw_pos:u64,no_raw_count:u64,no_length:usize)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_pos:u64 = bit.and(no_raw_pos,no_mask)\n  no_count:u64 = bit.and(no_raw_count,no_mask)\n  no_limit:u64 = const() {\"value\":32768}\n  no_valid:bool = compare.le(no_count,no_limit)\n  branch no_valid bounds(no_data,no_pos,no_count,no_length) invalid()\nblock bounds(bo_data:readbuf,bo_pos:u64,bo_count:u64,bo_length:usize)\n  bo_outside:bool = compare.ge(bo_pos,bo_count)\n  branch bo_outside return_not_set() target_extent(bo_data,bo_pos,bo_length)\nblock target_extent(te_data:readbuf,te_pos:u64,te_length:usize)\n  te_log_word:u64 = const() {\"value\":5}\n  te_word:u64 = int.shr.checked(te_pos,te_log_word)\n  te_log_bytes:u64 = const() {\"value\":2}\n  te_first:u64 = int.shl.checked(te_word,te_log_bytes)\n  te_unit:u64 = const() {\"value\":4}\n  te_end:u64 = int.add.wrap(te_first,te_unit)\n  te_length64:u64 = int.cast(te_length) {\"mode\":\"wrap\"}\n  te_enough:bool = compare.le(te_end,te_length64)\n  branch te_enough target_initialize(te_data,te_pos,te_first,te_end) invalid()\nblock target_initialize(ti_data:readbuf,ti_pos:u64,ti_first:u64,ti_end:u64)\n  ti_at:usize = int.cast(ti_first) {\"mode\":\"wrap\"}\n  ti_stop:usize = int.cast(ti_end) {\"mode\":\"wrap\"}\n  ti_zero:u64 = const() {\"value\":0}\n  ti_bitmask:u64 = const() {\"value\":31}\n  ti_bit:u64 = bit.and(ti_pos,ti_bitmask)\n  jump target_loop(ti_data,ti_pos,ti_at,ti_stop,ti_zero,ti_zero,ti_bit)\nblock target_loop(tl_data:readbuf,tl_pos:u64,tl_at:usize,tl_stop:usize,tl_shift:u64,tl_word:u64,tl_bit:u64)\n  tl_byte:u8 = buffer.load(tl_data,tl_at)\n  tl_wide:u64 = int.cast(tl_byte) {\"mode\":\"wrap\"}\n  tl_moved:u64 = int.shl.checked(tl_wide,tl_shift)\n  tl_merged:u64 = bit.or(tl_word,tl_moved)\n  tl_one:usize = const() {\"value\":1}\n  tl_next:usize = int.add.wrap(tl_at,tl_one)\n  tl_eight:u64 = const() {\"value\":8}\n  tl_next_shift:u64 = int.add.wrap(tl_shift,tl_eight)\n  tl_more:bool = compare.lt(tl_next,tl_stop)\n  branch tl_more target_loop(tl_data,tl_pos,tl_next,tl_stop,tl_next_shift,tl_merged,tl_bit) target_test(tl_data,tl_pos,tl_merged,tl_bit)\nblock target_test(tt_data:readbuf,tt_pos:u64,tt_word:u64,tt_bit:u64)\n  tt_shifted:u64 = int.shr.checked(tt_word,tt_bit)\n  tt_one:u64 = const() {\"value\":1}\n  tt_selected:u64 = bit.and(tt_shifted,tt_one)\n  tt_zero:u64 = const() {\"value\":0}\n  tt_set:bool = compare.ne(tt_selected,tt_zero)\n  branch tt_set rank_gate(tt_data,tt_pos) return_not_set()\nblock rank_gate(rg_data:readbuf,rg_pos:u64)\n  rg_zero:u64 = const() {\"value\":0}\n  rg_empty:bool = compare.eq(rg_pos,rg_zero)\n  branch rg_empty return_zero() initialize(rg_data,rg_pos)\nblock initialize(in_data:readbuf,in_count:u64)\n  in_one:u64 = const() {\"value\":1}\n  in_last:u64 = int.sub.wrap(in_count,in_one)\n  in_log_word:u64 = const() {\"value\":5}\n  in_last_word:u64 = int.shr.checked(in_last,in_log_word)\n  in_log_bytes:u64 = const() {\"value\":2}\n  in_last64:u64 = int.shl.checked(in_last_word,in_log_bytes)\n  in_last_at:usize = int.cast(in_last64) {\"mode\":\"wrap\"}\n  in_bits_mask:u64 = const() {\"value\":31}\n  in_remainder:u64 = bit.and(in_last,in_bits_mask)\n  in_last_bits:u64 = int.add.wrap(in_remainder,in_one)\n  in_upper:u64 = int.shl.checked(in_one,in_last_bits)\n  in_last_mask:u64 = int.sub.wrap(in_upper,in_one)\n  in_at:usize = const() {\"value\":0}\n  in_acc:u64 = const() {\"value\":0}\n  in_step:usize = const() {\"value\":4}\n  jump constants(in_data,in_at,in_last_at,in_last_mask,in_acc,in_step)\nblock constants(co_data:readbuf,co_at:usize,co_last_at:usize,co_last_mask:u64,co_acc:u64,co_step:usize)\n  co_m1:u64 = const() {\"value\":1431655765}\n  co_m2:u64 = const() {\"value\":858993459}\n  co_m4:u64 = const() {\"value\":252645135}\n  co_s1:u64 = const() {\"value\":1}\n  co_s2:u64 = const() {\"value\":2}\n  co_s4:u64 = const() {\"value\":4}\n  co_s8:u64 = const() {\"value\":8}\n  co_s16:u64 = const() {\"value\":16}\n  jump work_low(co_data,co_at,co_last_at,co_last_mask,co_acc,co_step,co_m1,co_m2,co_m4,co_s1,co_s2,co_s4,co_s8,co_s16)\nblock work_low(wl_data:readbuf,wl_at:usize,wl_last_at:usize,wl_last_mask:u64,wl_acc:u64,wl_step:usize,wl_m1:u64,wl_m2:u64,wl_m4:u64,wl_s1:u64,wl_s2:u64,wl_s4:u64,wl_s8:u64,wl_s16:u64)\n  wl_o1:usize = const() {\"value\":1}\n  wl_x0:u8 = buffer.load(wl_data,wl_at)\n  wl_v0:u64 = int.cast(wl_x0) {\"mode\":\"wrap\"}\n  wl_p1:usize = int.add.wrap(wl_at,wl_o1)\n  wl_x1:u8 = buffer.load(wl_data,wl_p1)\n  wl_v1:u64 = int.cast(wl_x1) {\"mode\":\"wrap\"}\n  wl_h1:u64 = int.shl.checked(wl_v1,wl_s8)\n  wl_value:u64 = bit.or(wl_v0,wl_h1)\n  jump work_high(wl_data,wl_at,wl_last_at,wl_last_mask,wl_acc,wl_step,wl_m1,wl_m2,wl_m4,wl_s1,wl_s2,wl_s4,wl_s8,wl_s16,wl_value)\nblock work_high(wh_data:readbuf,wh_at:usize,wh_last_at:usize,wh_last_mask:u64,wh_acc:u64,wh_step:usize,wh_m1:u64,wh_m2:u64,wh_m4:u64,wh_s1:u64,wh_s2:u64,wh_s4:u64,wh_s8:u64,wh_s16:u64,wh_value:u64)\n  wh_o2:usize = const() {\"value\":2}\n  wh_o3:usize = const() {\"value\":3}\n  wh_s24:u64 = const() {\"value\":24}\n  wh_p2:usize = int.add.wrap(wh_at,wh_o2)\n  wh_x2:u8 = buffer.load(wh_data,wh_p2)\n  wh_v2:u64 = int.cast(wh_x2) {\"mode\":\"wrap\"}\n  wh_h2:u64 = int.shl.checked(wh_v2,wh_s16)\n  wh_low24:u64 = bit.or(wh_value,wh_h2)\n  wh_p3:usize = int.add.wrap(wh_at,wh_o3)\n  wh_x3:u8 = buffer.load(wh_data,wh_p3)\n  wh_v3:u64 = int.cast(wh_x3) {\"mode\":\"wrap\"}\n  wh_h3:u64 = int.shl.checked(wh_v3,wh_s24)\n  wh_word:u64 = bit.or(wh_low24,wh_h3)\n  wh_last:bool = compare.eq(wh_at,wh_last_at)\n  branch wh_last mask_last(wh_data,wh_at,wh_last_at,wh_last_mask,wh_acc,wh_step,wh_m1,wh_m2,wh_m4,wh_s1,wh_s2,wh_s4,wh_s8,wh_s16,wh_word) popcount(wh_data,wh_at,wh_last_at,wh_last_mask,wh_acc,wh_step,wh_m1,wh_m2,wh_m4,wh_s1,wh_s2,wh_s4,wh_s8,wh_s16,wh_word)\nblock mask_last(ma_data:readbuf,ma_at:usize,ma_last_at:usize,ma_last_mask:u64,ma_acc:u64,ma_step:usize,ma_m1:u64,ma_m2:u64,ma_m4:u64,ma_s1:u64,ma_s2:u64,ma_s4:u64,ma_s8:u64,ma_s16:u64,ma_value:u64)\n  ma_masked:u64 = bit.and(ma_value,ma_last_mask)\n  jump popcount(ma_data,ma_at,ma_last_at,ma_last_mask,ma_acc,ma_step,ma_m1,ma_m2,ma_m4,ma_s1,ma_s2,ma_s4,ma_s8,ma_s16,ma_masked)\nblock popcount(pc_data:readbuf,pc_at:usize,pc_last_at:usize,pc_last_mask:u64,pc_acc:u64,pc_step:usize,pc_m1:u64,pc_m2:u64,pc_m4:u64,pc_s1:u64,pc_s2:u64,pc_s4:u64,pc_s8:u64,pc_s16:u64,pc_value:u64)\n  pc_a:u64 = int.shr.checked(pc_value,pc_s1)\n  pc_am:u64 = bit.and(pc_a,pc_m1)\n  pc_v1:u64 = int.sub.wrap(pc_value,pc_am)\n  pc_lo:u64 = bit.and(pc_v1,pc_m2)\n  pc_hi:u64 = int.shr.checked(pc_v1,pc_s2)\n  pc_hi_masked:u64 = bit.and(pc_hi,pc_m2)\n  pc_v2:u64 = int.add.wrap(pc_lo,pc_hi_masked)\n  pc_shift4:u64 = int.shr.checked(pc_v2,pc_s4)\n  pc_sum4:u64 = int.add.wrap(pc_v2,pc_shift4)\n  pc_v3:u64 = bit.and(pc_sum4,pc_m4)\n  pc_shift8:u64 = int.shr.checked(pc_v3,pc_s8)\n  pc_v4:u64 = int.add.wrap(pc_v3,pc_shift8)\n  pc_shift16:u64 = int.shr.checked(pc_v4,pc_s16)\n  pc_v5:u64 = int.add.wrap(pc_v4,pc_shift16)\n  jump accumulate(pc_data,pc_at,pc_last_at,pc_last_mask,pc_acc,pc_step,pc_m1,pc_m2,pc_m4,pc_s1,pc_s2,pc_s4,pc_s8,pc_s16,pc_v5)\nblock accumulate(ac_data:readbuf,ac_at:usize,ac_last_at:usize,ac_last_mask:u64,ac_acc:u64,ac_step:usize,ac_m1:u64,ac_m2:u64,ac_m4:u64,ac_s1:u64,ac_s2:u64,ac_s4:u64,ac_s8:u64,ac_s16:u64,ac_value:u64)\n  ac_mf:u64 = const() {\"value\":255}\n  ac_weight:u64 = bit.and(ac_value,ac_mf)\n  ac_sum:u64 = int.add.wrap(ac_acc,ac_weight)\n  ac_next:usize = int.add.wrap(ac_at,ac_step)\n  ac_more:bool = compare.le(ac_next,ac_last_at)\n  branch ac_more work_low(ac_data,ac_next,ac_last_at,ac_last_mask,ac_sum,ac_step,ac_m1,ac_m2,ac_m4,ac_s1,ac_s2,ac_s4,ac_s8,ac_s16) finish(ac_sum)\nblock finish(fi_acc:u64)\n  ret(fi_acc)\nblock return_zero()\n  r0_value:u64 = const() {\"value\":0}\n  ret(r0_value)\nblock invalid()\n  iv_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(iv_errno)\nblock return_not_set()\n  ns_value:u64 = const() {\"value\":18446744073709551615}\n  ret(ns_value)\nend\nfn native_linux_bitmap_pos_to_ord64_v1(data:readbuf,raw_pos:u64,raw_nbits:u64) -> (u64) effects(read,trap) entry(start)\nblock start(data:readbuf,raw_pos:u64,raw_nbits:u64)\n  st_length:usize = buffer.len(data)\n  st_cap:usize = const() {\"value\":4096}\n  st_valid:bool = compare.le(st_length,st_cap)\n  branch st_valid normalize(data,raw_pos,raw_nbits,st_length) invalid()\nblock normalize(no_data:readbuf,no_raw_pos:u64,no_raw_count:u64,no_length:usize)\n  no_mask:u64 = const() {\"value\":4294967295}\n  no_pos:u64 = bit.and(no_raw_pos,no_mask)\n  no_count:u64 = bit.and(no_raw_count,no_mask)\n  no_limit:u64 = const() {\"value\":32768}\n  no_valid:bool = compare.le(no_count,no_limit)\n  branch no_valid bounds(no_data,no_pos,no_count,no_length) invalid()\nblock bounds(bo_data:readbuf,bo_pos:u64,bo_count:u64,bo_length:usize)\n  bo_outside:bool = compare.ge(bo_pos,bo_count)\n  branch bo_outside return_not_set() target_extent(bo_data,bo_pos,bo_length)\nblock target_extent(te_data:readbuf,te_pos:u64,te_length:usize)\n  te_log_word:u64 = const() {\"value\":6}\n  te_word:u64 = int.shr.checked(te_pos,te_log_word)\n  te_log_bytes:u64 = const() {\"value\":3}\n  te_first:u64 = int.shl.checked(te_word,te_log_bytes)\n  te_unit:u64 = const() {\"value\":8}\n  te_end:u64 = int.add.wrap(te_first,te_unit)\n  te_length64:u64 = int.cast(te_length) {\"mode\":\"wrap\"}\n  te_enough:bool = compare.le(te_end,te_length64)\n  branch te_enough target_initialize(te_data,te_pos,te_first,te_end) invalid()\nblock target_initialize(ti_data:readbuf,ti_pos:u64,ti_first:u64,ti_end:u64)\n  ti_at:usize = int.cast(ti_first) {\"mode\":\"wrap\"}\n  ti_stop:usize = int.cast(ti_end) {\"mode\":\"wrap\"}\n  ti_zero:u64 = const() {\"value\":0}\n  ti_bitmask:u64 = const() {\"value\":63}\n  ti_bit:u64 = bit.and(ti_pos,ti_bitmask)\n  jump target_loop(ti_data,ti_pos,ti_at,ti_stop,ti_zero,ti_zero,ti_bit)\nblock target_loop(tl_data:readbuf,tl_pos:u64,tl_at:usize,tl_stop:usize,tl_shift:u64,tl_word:u64,tl_bit:u64)\n  tl_byte:u8 = buffer.load(tl_data,tl_at)\n  tl_wide:u64 = int.cast(tl_byte) {\"mode\":\"wrap\"}\n  tl_moved:u64 = int.shl.checked(tl_wide,tl_shift)\n  tl_merged:u64 = bit.or(tl_word,tl_moved)\n  tl_one:usize = const() {\"value\":1}\n  tl_next:usize = int.add.wrap(tl_at,tl_one)\n  tl_eight:u64 = const() {\"value\":8}\n  tl_next_shift:u64 = int.add.wrap(tl_shift,tl_eight)\n  tl_more:bool = compare.lt(tl_next,tl_stop)\n  branch tl_more target_loop(tl_data,tl_pos,tl_next,tl_stop,tl_next_shift,tl_merged,tl_bit) target_test(tl_data,tl_pos,tl_merged,tl_bit)\nblock target_test(tt_data:readbuf,tt_pos:u64,tt_word:u64,tt_bit:u64)\n  tt_shifted:u64 = int.shr.checked(tt_word,tt_bit)\n  tt_one:u64 = const() {\"value\":1}\n  tt_selected:u64 = bit.and(tt_shifted,tt_one)\n  tt_zero:u64 = const() {\"value\":0}\n  tt_set:bool = compare.ne(tt_selected,tt_zero)\n  branch tt_set rank_gate(tt_data,tt_pos) return_not_set()\nblock rank_gate(rg_data:readbuf,rg_pos:u64)\n  rg_zero:u64 = const() {\"value\":0}\n  rg_empty:bool = compare.eq(rg_pos,rg_zero)\n  branch rg_empty return_zero() initialize(rg_data,rg_pos)\nblock initialize(in_data:readbuf,in_count:u64)\n  in_one:u64 = const() {\"value\":1}\n  in_last:u64 = int.sub.wrap(in_count,in_one)\n  in_log_word:u64 = const() {\"value\":5}\n  in_last_word:u64 = int.shr.checked(in_last,in_log_word)\n  in_log_bytes:u64 = const() {\"value\":2}\n  in_last64:u64 = int.shl.checked(in_last_word,in_log_bytes)\n  in_last_at:usize = int.cast(in_last64) {\"mode\":\"wrap\"}\n  in_bits_mask:u64 = const() {\"value\":31}\n  in_remainder:u64 = bit.and(in_last,in_bits_mask)\n  in_last_bits:u64 = int.add.wrap(in_remainder,in_one)\n  in_upper:u64 = int.shl.checked(in_one,in_last_bits)\n  in_last_mask:u64 = int.sub.wrap(in_upper,in_one)\n  in_at:usize = const() {\"value\":0}\n  in_acc:u64 = const() {\"value\":0}\n  in_step:usize = const() {\"value\":4}\n  jump constants(in_data,in_at,in_last_at,in_last_mask,in_acc,in_step)\nblock constants(co_data:readbuf,co_at:usize,co_last_at:usize,co_last_mask:u64,co_acc:u64,co_step:usize)\n  co_m1:u64 = const() {\"value\":1431655765}\n  co_m2:u64 = const() {\"value\":858993459}\n  co_m4:u64 = const() {\"value\":252645135}\n  co_s1:u64 = const() {\"value\":1}\n  co_s2:u64 = const() {\"value\":2}\n  co_s4:u64 = const() {\"value\":4}\n  co_s8:u64 = const() {\"value\":8}\n  co_s16:u64 = const() {\"value\":16}\n  jump work_low(co_data,co_at,co_last_at,co_last_mask,co_acc,co_step,co_m1,co_m2,co_m4,co_s1,co_s2,co_s4,co_s8,co_s16)\nblock work_low(wl_data:readbuf,wl_at:usize,wl_last_at:usize,wl_last_mask:u64,wl_acc:u64,wl_step:usize,wl_m1:u64,wl_m2:u64,wl_m4:u64,wl_s1:u64,wl_s2:u64,wl_s4:u64,wl_s8:u64,wl_s16:u64)\n  wl_o1:usize = const() {\"value\":1}\n  wl_x0:u8 = buffer.load(wl_data,wl_at)\n  wl_v0:u64 = int.cast(wl_x0) {\"mode\":\"wrap\"}\n  wl_p1:usize = int.add.wrap(wl_at,wl_o1)\n  wl_x1:u8 = buffer.load(wl_data,wl_p1)\n  wl_v1:u64 = int.cast(wl_x1) {\"mode\":\"wrap\"}\n  wl_h1:u64 = int.shl.checked(wl_v1,wl_s8)\n  wl_value:u64 = bit.or(wl_v0,wl_h1)\n  jump work_high(wl_data,wl_at,wl_last_at,wl_last_mask,wl_acc,wl_step,wl_m1,wl_m2,wl_m4,wl_s1,wl_s2,wl_s4,wl_s8,wl_s16,wl_value)\nblock work_high(wh_data:readbuf,wh_at:usize,wh_last_at:usize,wh_last_mask:u64,wh_acc:u64,wh_step:usize,wh_m1:u64,wh_m2:u64,wh_m4:u64,wh_s1:u64,wh_s2:u64,wh_s4:u64,wh_s8:u64,wh_s16:u64,wh_value:u64)\n  wh_o2:usize = const() {\"value\":2}\n  wh_o3:usize = const() {\"value\":3}\n  wh_s24:u64 = const() {\"value\":24}\n  wh_p2:usize = int.add.wrap(wh_at,wh_o2)\n  wh_x2:u8 = buffer.load(wh_data,wh_p2)\n  wh_v2:u64 = int.cast(wh_x2) {\"mode\":\"wrap\"}\n  wh_h2:u64 = int.shl.checked(wh_v2,wh_s16)\n  wh_low24:u64 = bit.or(wh_value,wh_h2)\n  wh_p3:usize = int.add.wrap(wh_at,wh_o3)\n  wh_x3:u8 = buffer.load(wh_data,wh_p3)\n  wh_v3:u64 = int.cast(wh_x3) {\"mode\":\"wrap\"}\n  wh_h3:u64 = int.shl.checked(wh_v3,wh_s24)\n  wh_word:u64 = bit.or(wh_low24,wh_h3)\n  wh_last:bool = compare.eq(wh_at,wh_last_at)\n  branch wh_last mask_last(wh_data,wh_at,wh_last_at,wh_last_mask,wh_acc,wh_step,wh_m1,wh_m2,wh_m4,wh_s1,wh_s2,wh_s4,wh_s8,wh_s16,wh_word) popcount(wh_data,wh_at,wh_last_at,wh_last_mask,wh_acc,wh_step,wh_m1,wh_m2,wh_m4,wh_s1,wh_s2,wh_s4,wh_s8,wh_s16,wh_word)\nblock mask_last(ma_data:readbuf,ma_at:usize,ma_last_at:usize,ma_last_mask:u64,ma_acc:u64,ma_step:usize,ma_m1:u64,ma_m2:u64,ma_m4:u64,ma_s1:u64,ma_s2:u64,ma_s4:u64,ma_s8:u64,ma_s16:u64,ma_value:u64)\n  ma_masked:u64 = bit.and(ma_value,ma_last_mask)\n  jump popcount(ma_data,ma_at,ma_last_at,ma_last_mask,ma_acc,ma_step,ma_m1,ma_m2,ma_m4,ma_s1,ma_s2,ma_s4,ma_s8,ma_s16,ma_masked)\nblock popcount(pc_data:readbuf,pc_at:usize,pc_last_at:usize,pc_last_mask:u64,pc_acc:u64,pc_step:usize,pc_m1:u64,pc_m2:u64,pc_m4:u64,pc_s1:u64,pc_s2:u64,pc_s4:u64,pc_s8:u64,pc_s16:u64,pc_value:u64)\n  pc_a:u64 = int.shr.checked(pc_value,pc_s1)\n  pc_am:u64 = bit.and(pc_a,pc_m1)\n  pc_v1:u64 = int.sub.wrap(pc_value,pc_am)\n  pc_lo:u64 = bit.and(pc_v1,pc_m2)\n  pc_hi:u64 = int.shr.checked(pc_v1,pc_s2)\n  pc_hi_masked:u64 = bit.and(pc_hi,pc_m2)\n  pc_v2:u64 = int.add.wrap(pc_lo,pc_hi_masked)\n  pc_shift4:u64 = int.shr.checked(pc_v2,pc_s4)\n  pc_sum4:u64 = int.add.wrap(pc_v2,pc_shift4)\n  pc_v3:u64 = bit.and(pc_sum4,pc_m4)\n  pc_shift8:u64 = int.shr.checked(pc_v3,pc_s8)\n  pc_v4:u64 = int.add.wrap(pc_v3,pc_shift8)\n  pc_shift16:u64 = int.shr.checked(pc_v4,pc_s16)\n  pc_v5:u64 = int.add.wrap(pc_v4,pc_shift16)\n  jump accumulate(pc_data,pc_at,pc_last_at,pc_last_mask,pc_acc,pc_step,pc_m1,pc_m2,pc_m4,pc_s1,pc_s2,pc_s4,pc_s8,pc_s16,pc_v5)\nblock accumulate(ac_data:readbuf,ac_at:usize,ac_last_at:usize,ac_last_mask:u64,ac_acc:u64,ac_step:usize,ac_m1:u64,ac_m2:u64,ac_m4:u64,ac_s1:u64,ac_s2:u64,ac_s4:u64,ac_s8:u64,ac_s16:u64,ac_value:u64)\n  ac_mf:u64 = const() {\"value\":255}\n  ac_weight:u64 = bit.and(ac_value,ac_mf)\n  ac_sum:u64 = int.add.wrap(ac_acc,ac_weight)\n  ac_next:usize = int.add.wrap(ac_at,ac_step)\n  ac_more:bool = compare.le(ac_next,ac_last_at)\n  branch ac_more work_low(ac_data,ac_next,ac_last_at,ac_last_mask,ac_sum,ac_step,ac_m1,ac_m2,ac_m4,ac_s1,ac_s2,ac_s4,ac_s8,ac_s16) finish(ac_sum)\nblock finish(fi_acc:u64)\n  ret(fi_acc)\nblock return_zero()\n  r0_value:u64 = const() {\"value\":0}\n  ret(r0_value)\nblock invalid()\n  iv_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(iv_errno)\nblock return_not_set()\n  ns_value:u64 = const() {\"value\":18446744073709551615}\n  ret(ns_value)\nend\n"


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
        require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-pos-to-ord blocks")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        require(sum(2 if typ in ("readbuf", "mutbuf") else 1 for _, typ in function["parameters"]) <= 4, "four flattened words per function")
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
                        require(raw_annotation is None and typ == "u8" and types == ("readbuf", "usize"), "readonly byte load types")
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
    require(counts == {"functions": 2, "blocks": 38, "instructions": 250},
            "complete bitmap-pos-to-ord source counts")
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
            len(lock["files"]) == 31 and len(lock["definitions"]) == 29, "fixed Linux source closure")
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
            (15, 16, 16, 19), "exact compiler boundary census")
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
