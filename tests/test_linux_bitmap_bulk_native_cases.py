#!/usr/bin/env python3
"""Pure data and ABI controls for bounded bitmap zero/fill/copy adapters.

The original source20 suite and typed VM remain source data. Only the adapter,
original cases and original independent whole-buffer oracle are imported.
Exact named pure validators are extracted from frozen fixture ASTs. There is
no machine runner import, compiler, loader, ctypes allocation or native call.
"""
from __future__ import annotations
import ast
from collections import Counter
from copy import deepcopy
import hashlib
import json
import re
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import linux_bitmap_bulk_native_cases as adapter
import linux_bitmap_bulk_v1_cases as source_cases
import linux_bitmap_bulk_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_bulk_native_adapter/"
DOC = "docs/native-linux-bitmap-bulk-native-adapter.md"
MASK = (1 << 64) - 1
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
DOMAIN_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads(r'''[
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 7456,
    "git_blob": "899b65f3a784cf390933b8a623b82dc4a083b1f1",
    "mode": 420,
    "path": "compatibility/native-linux-bitmap-bulk-v1-abi.json",
    "sha256": "e8d8e0d1da5114617b6933f3fdd850bab23eaf65576979896defb62e81f29109"
  },
  {
    "bytes": 12608,
    "git_blob": "49ee0d6eac76d94ee62b4ef27b4f6bc51db06bf2",
    "mode": 420,
    "path": "compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json",
    "sha256": "789d5781e1e731b5f8a7c6089e0fd364a935264b4d4609f70da92f6ac29e49fd"
  },
  {
    "bytes": 7104,
    "git_blob": "d1dcb3a51fcf761b0fae21cbc92b59733734a54b",
    "mode": 420,
    "path": "docs/native-linux-bitmap-bulk-v1.md",
    "sha256": "cd6c8befe2ff9389c9a239d957d3aee9cd48a44d0e4235f6d48e0000bbe3e597"
  },
  {
    "bytes": 15021,
    "git_blob": "959e087657b6491a0e7150882a1cbdebf71d5f8d",
    "mode": 420,
    "path": "src/linux_bitmap_bulk_v1.hepta",
    "sha256": "2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6"
  },
  {
    "bytes": 80934,
    "git_blob": "1dc1da1dd1646145a152cbe8f6e99965c7aebef4",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_v1/author-parent.py.txt",
    "sha256": "8e1d93b2e17463bd38aa8bcf6dde7080df5c62db4c6cf580281c1c25deb02a87"
  },
  {
    "bytes": 134477,
    "git_blob": "dd68b3f90a51eca4ef1837fe3f7e9c0cffa240a0",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_v1/author-whole-inverse.json",
    "sha256": "8a3d596f582629d2f3c2ccd17820dc1d92740a872f302f9c3beb281d7e0cc686"
  },
  {
    "bytes": 61021,
    "git_blob": "88109d994ce763d4639d1d863c86dac6ee1b0cca",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_v1/controls-parent.py.txt",
    "sha256": "48c0290c0d0c3d0982d2e3299fe8b2086a612f1fa7a9adf44600b540fef6809b"
  },
  {
    "bytes": 126574,
    "git_blob": "232b381c9ea648568995b8a7cef16ff1c36a57d6",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_v1/controls-whole-inverse.json",
    "sha256": "90d7ee1a779950e1ffb24fcde39ce105cf25f08714ce5623afcb44530e39a920"
  },
  {
    "bytes": 18302,
    "git_blob": "f1ea06fe278a8747f9613818a48cf3a2d28cd2d4",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_v1/literal-goldens.py.txt",
    "sha256": "d4dfa2292b359df41e031227c141114aa36cd41e8901c59b6d98acb9cfa49d12"
  },
  {
    "bytes": 17701,
    "git_blob": "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_v1/typed-parent.py.txt",
    "sha256": "a100af28f87ccd15d043aada50c03d3a5bbf01ce9d77aecbcb2c718fd458b2d7"
  },
  {
    "bytes": 2478,
    "git_blob": "6bf202f99f399e88e2f4ccf1d0f394f714383b1c",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_v1/typed-whole-inverse.json",
    "sha256": "2e37b3b7724255c222a70e4f08973331514c5b84c090c173591639e7623cf163"
  },
  {
    "bytes": 2290,
    "git_blob": "a8da746bdcfefbdd34927f6990f6cc292f6412a9",
    "mode": 420,
    "path": "tests/linux_bitmap_bulk_v1_cases.py",
    "sha256": "148f6e64c3324af7dd49d9719c0d73599666eb9c9e106184583458041d6e8a92"
  },
  {
    "bytes": 2622,
    "git_blob": "efd1d948ac7859b844b2c38f49a0d4ffc07b108c",
    "mode": 420,
    "path": "tests/linux_bitmap_bulk_v1_reference.py",
    "sha256": "3bf074c00e70ab45a6793a7a6e9c10d2938cb0b702a9192ef62573f41dd5dc0d"
  },
  {
    "bytes": 17807,
    "git_blob": "dc7baba4645a73f4ca7b1292e07851a93d247920",
    "mode": 420,
    "path": "tests/linux_bitmap_bulk_v1_text.py",
    "sha256": "401c2049cfe9f8e40738464b2f1e68afcf82352c73210ac9b15b32ecfdd4ccd6"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 139,
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/align.h",
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
  },
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 19201,
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/string.h",
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 551,
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/vdso/align.h",
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
  },
  {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/include/vdso/const.h",
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  {
    "bytes": 18566,
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_bulk_locked/lib/string.c",
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
  },
  {
    "bytes": 60523,
    "git_blob": "5641104b77e05583f4c5221f62319a8420e68ba9",
    "mode": 420,
    "path": "tests/test_linux_bitmap_bulk_v1.py",
    "sha256": "9ea57fc0411ac0162a09be2eaefcc294fafea555cee1319f2235ce5981ef6f87"
  },
  {
    "bytes": 50798,
    "git_blob": "c54112699d072527c0ecd666cce18cb3e05406b6",
    "mode": 420,
    "path": "tools/author_linux_bitmap_bulk_v1.py",
    "sha256": "015421f02d8735325b870bcb955cba7c5117722f8ad8ef203949929ef1d2f1bf"
  },
  {
    "bytes": 13440,
    "git_blob": "25c289a2e7af55ee2b9a8b0a1164d51937b6a181",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_native_adapter/linux_find_bit_native_cases.py.txt",
    "sha256": "f4f7d03229d10e45082518ae52ce41123072e95897f7ba40088c09890e06edc4"
  },
  {
    "bytes": 70961,
    "git_blob": "902ba6b7a3c13461bd558801c8e5b4c78c3e951a",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_native_adapter/test_linux_find_bit_native_cases.py.txt",
    "sha256": "b0527f452446eead7bcaf5ba51b0a48310fd53a98dc03b4fe65a2e8b2edf1f63"
  },
  {
    "bytes": 56783,
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_native_adapter/linux_time64_native.shared27.py.txt",
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c"
  },
  {
    "bytes": 31673,
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_native_adapter/linux_time64_native_static.py.txt",
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07"
  },
  {
    "bytes": 57131,
    "git_blob": "2fca877a4ad116e574bb93e6120821f303c62d88",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_native_adapter/linux_time64_native.private.py.txt",
    "sha256": "e819c4a9b9aa1f5df3ee40652c6b6272f5edd6f7c34ee619baee322228b64798"
  },
  {
    "bytes": 29286,
    "git_blob": "ff4f68c55204e949a2a733ae4bd8dec77fa5a382",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_native_adapter/adapter-whole-inverse.json",
    "sha256": "76e9366803d025d59de20ef7e35ecab587a2cedb71a42a62356788c7a505f08e"
  },
  {
    "bytes": 3244,
    "git_blob": "a1f1cceb8cb9832adace6fecdf1c7f2058851215",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_bulk_native_adapter/private-runner-proposal.json",
    "sha256": "34457fae44b3a8b1122f0b56b50018b822d6afa4d1da6a86b420b0aa89ba8b5e"
  },
  {
    "bytes": 7530,
    "git_blob": "f548bcecaf5285017be24cfd0a5722b45a21c8f4",
    "mode": 420,
    "path": "docs/native-linux-bitmap-bulk-native-adapter.md",
    "sha256": "e33e66bbd6c6731a4325215f9bb296d119b6ca81fe8ba082c85ee23da9bd33d4"
  }
]
'''))
ORIGINAL_SOURCE_IDENTITIES = json.loads(r'''{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  "compatibility/native-linux-bitmap-bulk-v1-abi.json": {
    "bytes": 7456,
    "git_blob": "899b65f3a784cf390933b8a623b82dc4a083b1f1",
    "mode": 420,
    "sha256": "e8d8e0d1da5114617b6933f3fdd850bab23eaf65576979896defb62e81f29109"
  },
  "compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json": {
    "bytes": 12608,
    "git_blob": "49ee0d6eac76d94ee62b4ef27b4f6bc51db06bf2",
    "mode": 420,
    "sha256": "789d5781e1e731b5f8a7c6089e0fd364a935264b4d4609f70da92f6ac29e49fd"
  },
  "docs/native-linux-bitmap-bulk-v1.md": {
    "bytes": 7104,
    "git_blob": "d1dcb3a51fcf761b0fae21cbc92b59733734a54b",
    "mode": 420,
    "sha256": "cd6c8befe2ff9389c9a239d957d3aee9cd48a44d0e4235f6d48e0000bbe3e597"
  },
  "src/linux_bitmap_bulk_v1.hepta": {
    "bytes": 15021,
    "git_blob": "959e087657b6491a0e7150882a1cbdebf71d5f8d",
    "mode": 420,
    "sha256": "2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6"
  },
  "tests/fixtures/linux_bitmap_bulk_v1/author-parent.py.txt": {
    "bytes": 80934,
    "git_blob": "1dc1da1dd1646145a152cbe8f6e99965c7aebef4",
    "mode": 420,
    "sha256": "8e1d93b2e17463bd38aa8bcf6dde7080df5c62db4c6cf580281c1c25deb02a87"
  },
  "tests/fixtures/linux_bitmap_bulk_v1/author-whole-inverse.json": {
    "bytes": 134477,
    "git_blob": "dd68b3f90a51eca4ef1837fe3f7e9c0cffa240a0",
    "mode": 420,
    "sha256": "8a3d596f582629d2f3c2ccd17820dc1d92740a872f302f9c3beb281d7e0cc686"
  },
  "tests/fixtures/linux_bitmap_bulk_v1/controls-parent.py.txt": {
    "bytes": 61021,
    "git_blob": "88109d994ce763d4639d1d863c86dac6ee1b0cca",
    "mode": 420,
    "sha256": "48c0290c0d0c3d0982d2e3299fe8b2086a612f1fa7a9adf44600b540fef6809b"
  },
  "tests/fixtures/linux_bitmap_bulk_v1/controls-whole-inverse.json": {
    "bytes": 126574,
    "git_blob": "232b381c9ea648568995b8a7cef16ff1c36a57d6",
    "mode": 420,
    "sha256": "90d7ee1a779950e1ffb24fcde39ce105cf25f08714ce5623afcb44530e39a920"
  },
  "tests/fixtures/linux_bitmap_bulk_v1/literal-goldens.py.txt": {
    "bytes": 18302,
    "git_blob": "f1ea06fe278a8747f9613818a48cf3a2d28cd2d4",
    "mode": 420,
    "sha256": "d4dfa2292b359df41e031227c141114aa36cd41e8901c59b6d98acb9cfa49d12"
  },
  "tests/fixtures/linux_bitmap_bulk_v1/typed-parent.py.txt": {
    "bytes": 17701,
    "git_blob": "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0",
    "mode": 420,
    "sha256": "a100af28f87ccd15d043aada50c03d3a5bbf01ce9d77aecbcb2c718fd458b2d7"
  },
  "tests/fixtures/linux_bitmap_bulk_v1/typed-whole-inverse.json": {
    "bytes": 2478,
    "git_blob": "6bf202f99f399e88e2f4ccf1d0f394f714383b1c",
    "mode": 420,
    "sha256": "2e37b3b7724255c222a70e4f08973331514c5b84c090c173591639e7623cf163"
  },
  "tests/linux_bitmap_bulk_v1_cases.py": {
    "bytes": 2290,
    "git_blob": "a8da746bdcfefbdd34927f6990f6cc292f6412a9",
    "mode": 420,
    "sha256": "148f6e64c3324af7dd49d9719c0d73599666eb9c9e106184583458041d6e8a92"
  },
  "tests/linux_bitmap_bulk_v1_reference.py": {
    "bytes": 2622,
    "git_blob": "efd1d948ac7859b844b2c38f49a0d4ffc07b108c",
    "mode": 420,
    "sha256": "3bf074c00e70ab45a6793a7a6e9c10d2938cb0b702a9192ef62573f41dd5dc0d"
  },
  "tests/linux_bitmap_bulk_v1_text.py": {
    "bytes": 17807,
    "git_blob": "dc7baba4645a73f4ca7b1292e07851a93d247920",
    "mode": 420,
    "sha256": "401c2049cfe9f8e40738464b2f1e68afcf82352c73210ac9b15b32ecfdd4ccd6"
  },
  "tests/linux_reference/bitmap_bulk_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/linux/align.h": {
    "bytes": 139,
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/linux/bitmap.h": {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/linux/bitops.h": {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/linux/bits.h": {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/linux/const.h": {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/linux/errno.h": {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/linux/string.h": {
    "bytes": 19201,
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/linux/types.h": {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno-base.h": {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/errno.h": {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/uapi/asm-generic/types.h": {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/const.h": {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/errno.h": {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/vdso/align.h": {
    "bytes": 551,
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
  },
  "tests/linux_reference/bitmap_bulk_locked/include/vdso/const.h": {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  "tests/linux_reference/bitmap_bulk_locked/lib/string.c": {
    "bytes": 18566,
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
  },
  "tests/test_linux_bitmap_bulk_v1.py": {
    "bytes": 60523,
    "git_blob": "5641104b77e05583f4c5221f62319a8420e68ba9",
    "mode": 420,
    "sha256": "9ea57fc0411ac0162a09be2eaefcc294fafea555cee1319f2235ce5981ef6f87"
  },
  "tools/author_linux_bitmap_bulk_v1.py": {
    "bytes": 50798,
    "git_blob": "c54112699d072527c0ecd666cce18cb3e05406b6",
    "mode": 420,
    "sha256": "015421f02d8735325b870bcb955cba7c5117722f8ad8ef203949929ef1d2f1bf"
  }
}
''')
ORIGINAL_SOURCE_PATHS = tuple(sorted(ORIGINAL_SOURCE_IDENTITIES))
SOURCE_QUALIFICATION = json.loads(r'''{
  "actual_source_packet": "3f9e8c910c005f039c2a2452bad4d4824fd019ad",
  "complete_original_bindings": "81c72d20849c9df99c3f2ba444b56f70a1280d9d",
  "publication": "a03e8985452f817d838140bf0c161ebb03fd3dfb",
  "qualifies_this_adapter": false,
  "root_actual_review": "aed3a500c35df27a073ea64c3c259a2a71c583dc",
  "schema": "heptakernel.bitmap-bulk-original-source20-qualification.v1",
  "source_controls": 20,
  "source_inputs": 39,
  "status": "ACTUAL_SOURCE20_PASS",
  "tree": "cd32b7148a3f04ef0a5e77fc436afcfd84b9eebe"
}
''')
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_bulk_native_cases.py",
    "tests/test_linux_bitmap_bulk_native_cases.py",
    FIXTURES + "controls-whole-inverse.json",
]))


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha": git_blob(raw)}


def read_frozen(pin):
    relative = Path(pin["path"])
    assert not relative.is_absolute() and ".." not in relative.parts
    path = ROOT / relative
    assert path.resolve(strict=True) == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    after = path.lstat()
    for field in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"):
        assert getattr(before, field) == getattr(after, field)
    assert len(raw) == pin["bytes"] == before.st_size
    assert hashlib.sha256(raw).hexdigest() == pin["sha256"]
    assert git_blob(raw) == pin["git_blob"]
    assert stat.S_IMODE(before.st_mode) == pin["mode"]
    return raw


def assignment(text, name):
    found = [node.value for node in ast.parse(text).body
             if isinstance(node, ast.Assign) and any(
                 isinstance(target, ast.Name) and target.id == name
                 for target in node.targets)]
    assert len(found) == 1
    return found[0]


def literal(text, name):
    return ast.literal_eval(assignment(text, name))


def json_literal(text, name):
    node = assignment(text, name)
    assert isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    assert isinstance(node.func.value, ast.Name) and node.func.value.id == "json"
    assert node.func.attr == "loads" and len(node.args) == 1 and not node.keywords
    return json.loads(ast.literal_eval(node.args[0]))


def functions(text):
    return {node.name: ast.get_source_segment(text, node)
            for node in ast.parse(text).body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def apply_edits(text, edits, reverse=False):
    for edit in reversed(edits) if reverse else edits:
        offset = edit["position"]
        before, after = (edit["new"], edit["old"]) if reverse else (
            edit["old"], edit["new"])
        assert type(offset) is int and 0 <= offset <= len(text)
        assert text[offset:offset + len(before)] == before
        text = text[:offset] + after + text[offset + len(before):]
    return text


def typed_value(value):
    if type(value) is dict:
        return ("dict", tuple((key, typed_value(item))
                              for key, item in sorted(value.items())))
    if type(value) in (list, tuple):
        return (type(value).__name__, tuple(map(typed_value, value)))
    return (type(value).__name__, value)


def guard(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255
                 for offset in range(length))


def full_identity(raw):
    value = identity(raw)
    return {"bytes": value["bytes"], "sha256": value["sha256"],
            "git_blob": value["git_blob_sha"], "mode": 0o644}


def row(entry, initial, nbits, captured=None, label="independent"):
    operation = reference.ENTRIES[entry][1]
    arguments = (captured, initial, nbits) if operation == "copy" else (initial, nbits)
    return {"id": label, "entry": entry, "output_index": 1 if operation == "copy" else 0,
            "args": adapter.clone_args(arguments)}


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    roots = []
    for index in range(len(args) - 1):
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        before, after = bytes(args[index]), bytes(expected[index])
        roots.append({"index": index, "view_offset": 32 + alignment,
                      "length": len(before),
                      "before_hex": (prefix + before + suffix).hex(),
                      "after_hex": (prefix + after + suffix).hex()})
    return {"kind": "synthetic-adapter-data", "id": case["id"],
            "entry": case["entry"], "offset": alignment,
            "raw_nbits": args[-1],
            "captured_hex": args[0].hex() if case["output_index"] == 1 else None,
            "output_index": case["output_index"], "result": status,
            "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Check every complete root and exact JSON type, including equality aliases."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "raw_nbits",
                                "captured_hex", "output_index", "result", "roots",
                                "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    assert type(observation["raw_nbits"]) is int and 0 <= observation["raw_nbits"] <= MASK
    assert observation["raw_nbits"] == args[-1]
    assert type(observation["output_index"]) is int
    assert observation["output_index"] == case["output_index"]
    if case["output_index"] == 1:
        assert type(observation["captured_hex"]) is str
        assert observation["captured_hex"] == args[0].hex()
    else:
        assert observation["captured_hex"] is None
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    answer = reference.expected(case["entry"], *args)
    assert type(observation["result"]) is int and 0 <= observation["result"] <= MASK
    assert observation["result"] == answer["return"]
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == len(args) - 1
    for expected_index, root in enumerate(roots):
        assert type(root) is dict and set(root) == {
            "index", "view_offset", "length", "before_hex", "after_hex"}
        assert type(root["index"]) is int and root["index"] == expected_index
        assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
        before = bytes(args[expected_index])
        after = answer["output"] if expected_index == case["output_index"] else before
        assert type(root["length"]) is int and root["length"] == len(before)
        prefix, suffix = guard(expected_index, 0, 32 + alignment), guard(expected_index, 1, 32)
        assert type(root["before_hex"]) is str and type(root["after_hex"]) is str
        assert root["before_hex"] == (prefix + before + suffix).hex()
        assert root["after_hex"] == (prefix + after + suffix).hex()
    return answer["return"]


def pure_subset(text, names, namespace):
    """Compile only exact named top-level pure functions from pinned source data."""
    tree = ast.parse(text)
    selected = [node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in selected} == set(names) and len(selected) == len(names)
    assert all(not node.decorator_list for node in selected)
    module = ast.Module(body=selected, type_ignores=[])
    exec(compile(module, __file__, "exec"), namespace)
    return namespace


def native_observation(case, alignment):
    """Produce synthetic integer address tokens; no allocation or pointer exists."""
    answer = reference.expected(case["entry"], *case["args"])
    roots = []
    for index in range(len(case["args"]) - 1):
        before = bytes(case["args"][index])
        after = answer["output"] if index == case["output_index"] else before
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        allocation = 0x400000 + index * 0x40000
        roots.append({"index": index, "allocation_address": allocation,
                      "address": allocation + len(prefix),
                      "before_hex": (prefix + before + suffix).hex(),
                      "after_hex": (prefix + after + suffix).hex()})
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": answer["return"],
            "arguments": [{"word": value} if index == len(case["args"]) - 1
                          else {"hex": bytes(value).hex()}
                          for index, value in enumerate(case["args"])],
            "roots": roots}


def changed_at(original, path, value):
    changed = deepcopy(original)
    target = changed
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return changed


def native_mutations(baseline):
    """Real JSON-valued structural, type, guard and whole-root refusals."""
    changed = []
    def add(name, path, value):
        changed.append((name, changed_at(baseline, path, value)))

    changed.extend((("top-list", []), ("top-null", None)))
    for name, value in (("bool", False), ("float", 0.0), ("negative", -1),
                        ("above-u64", MASK + 1), ("string", "0"), ("null", None)):
        add("result-" + name, ("result",), value)
    for name, value in (("bool", True), ("float", 7.0), ("other", 6),
                        ("negative", -1), ("string", "7")):
        add("alignment-" + name, ("alignment",), value)
    add("id-type", ("id",), 0)
    add("id-value", ("id",), baseline["id"] + "/wrong")
    add("entry-type", ("entry",), 0)
    add("entry-value", ("entry",), baseline["entry"] + "_wrong")
    extra = deepcopy(baseline)
    extra["unexpected"] = 1
    changed.append(("top-extra-key", extra))
    missing = deepcopy(baseline)
    del missing["result"]
    changed.append(("top-missing-result", missing))
    for name, value in (("dict", {}), ("string", ""), ("null", None),
                        ("empty", []), ("short", baseline["arguments"][:-1])):
        add("arguments-" + name, ("arguments",), value)
    scalar = len(baseline["arguments"]) - 1
    word = baseline["arguments"][scalar]["word"]
    for name, value in (("bool", bool(word)), ("float", float(word)),
                        ("string", str(word)), ("negative", -1),
                        ("above-u64", MASK + 1), ("changed", word + 2),
                        ("high32-changed", word | (1 << 63)), ("null", None)):
        add("word-" + name, ("arguments", scalar, "word"), value)
    add("word-wrong-key", ("arguments", scalar), {"hex": str(word)})
    add("word-extra-key", ("arguments", scalar), {"word": word, "extra": 1})
    for name, value in (("dict", {}), ("string", ""), ("null", None), ("empty", [])):
        add("roots-" + name, ("roots",), value)
    for index, root in enumerate(baseline["roots"]):
        encoded = baseline["arguments"][index]["hex"]
        for name, value in (("non-string", 0), ("upper", encoded.upper()),
                            ("short", encoded[:-2]), ("long", encoded + "00")):
            add("argument-%d-%s" % (index, name), ("arguments", index, "hex"), value)
        add("argument-%d-wrong-key" % index, ("arguments", index), {"word": 0})
        for name, value in (("bool", bool(index)), ("float", float(index)),
                            ("string", str(index)), ("wrong", index + 3)):
            add("root-%d-index-%s" % (index, name), ("roots", index, "index"), value)
        for field in ("before_hex", "after_hex"):
            value = root[field]
            for name, replacement in (("type", 0), ("upper", value.upper()),
                                       ("short", value[:-2]), ("long", value + "00"),
                                       ("guard", "00" + value[2:])):
                add("root-%d-%s-%s" % (index, field, name),
                    ("roots", index, field), replacement)
        for field in ("allocation_address", "address"):
            value = root[field]
            for name, replacement in (("bool", True), ("float", float(value)),
                                       ("zero", 0), ("above-u64", MASK + 1),
                                       ("mismatch", value + 8)):
                add("root-%d-%s-%s" % (index, field, name),
                    ("roots", index, field), replacement)
        add("root-%d-list" % index, ("roots", index), [])
        malformed = deepcopy(root)
        malformed["extra"] = 0
        add("root-%d-extra-key" % index, ("roots", index), malformed)
        malformed = deepcopy(root)
        del malformed["before_hex"]
        add("root-%d-missing-key" % index, ("roots", index), malformed)
    if len(baseline["roots"]) == 2:
        add("roots-reversed", ("roots",), list(reversed(baseline["roots"])))
        overlap = deepcopy(baseline)
        overlap["roots"][1]["allocation_address"] = overlap["roots"][0]["allocation_address"]
        overlap["roots"][1]["address"] = overlap["roots"][0]["address"]
        changed.append(("roots-overlap", overlap))
    return changed


def synthetic_mutations(baseline):
    changed = [("top-list", []), ("top-null", None)]
    def add(name, path, value):
        changed.append((name, changed_at(baseline, path, value)))

    for field in ("kind", "id", "entry"):
        add(field + "-type", (field,), 0)
        add(field + "-value", (field,), baseline[field] + "/wrong")
    for name, value in (("bool", True), ("float", 7.0), ("negative", -1),
                        ("outside", 8), ("string", "7")):
        add("offset-" + name, ("offset",), value)
    word = baseline["raw_nbits"]
    for name, value in (("bool", bool(word)), ("float", float(word)),
                        ("string", str(word)), ("negative", -1),
                        ("above-u64", MASK + 1), ("changed", word + 2)):
        add("word-" + name, ("raw_nbits",), value)
    for field in ("result", "machine_calls"):
        for name, value in (("bool", False), ("float", 0.0), ("string", "0"),
                            ("wrong", 1)):
            add(field + "-" + name, (field,), value)
    output_index = baseline["output_index"]
    for name, value in (("bool", bool(output_index)), ("float", float(output_index)),
                        ("string", str(output_index)), ("wrong", output_index + 1)):
        add("output-index-" + name, ("output_index",), value)
    if baseline["captured_hex"] is None:
        for name, value in (("empty-string", ""), ("false", False), ("empty-list", [])):
            add("no-captured-" + name, ("captured_hex",), value)
    else:
        value = baseline["captured_hex"]
        for name, replacement in (("null", None), ("type", 0),
                                   ("upper", value.upper()), ("short", value[:-2])):
            add("captured-" + name, ("captured_hex",), replacement)
    for name, value in (("dict", {}), ("string", ""), ("null", None), ("empty", [])):
        add("roots-" + name, ("roots",), value)
    for index, root in enumerate(baseline["roots"]):
        for name, value in (("bool", bool(index)), ("float", float(index)),
                            ("string", str(index)), ("wrong", index + 3)):
            add("root-%d-index-%s" % (index, name), ("roots", index, "index"), value)
        for field in ("view_offset", "length"):
            value = root[field]
            for name, replacement in (("bool", True), ("float", float(value)),
                                       ("string", str(value)), ("wrong", value + 1)):
                add("root-%d-%s-%s" % (index, field, name), ("roots", index, field), replacement)
        for field in ("before_hex", "after_hex"):
            value = root[field]
            for name, replacement in (("type", 0), ("upper", value.upper()),
                                       ("short", value[:-2]), ("long", value + "00"),
                                       ("guard", "00" + value[2:])):
                add("root-%d-%s-%s" % (index, field, name), ("roots", index, field), replacement)
        add("root-%d-list" % index, ("roots", index), [])
        malformed = deepcopy(root)
        malformed["extra"] = 0
        add("root-%d-extra-key" % index, ("roots", index), malformed)
        malformed = deepcopy(root)
        del malformed["before_hex"]
        add("root-%d-missing-key" % index, ("roots", index), malformed)
    if len(baseline["roots"]) == 2:
        add("roots-reversed", ("roots",), list(reversed(baseline["roots"])))
    return changed


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        # Retain all original rows once; source20 and its typed VM are never imported.
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-bulk-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_bulk_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_bulk", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_and_six_operation_specific_abi_records(self):
        self.assertEqual(len(FROZEN_INPUTS), 47)
        self.assertEqual(len(ALL_INPUT_PATHS), 50)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 50)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (6, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 6, "blocks": 52, "instructions": 232})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        records = []
        for item in abi["exports"]:
            width, operation = reference.ENTRIES[item["name"]]
            copy_operation = operation == "copy"
            codes = [6, 7, 1] if copy_operation else [7, 1]
            words, effects, output_index = (5, 14, 1) if copy_operation else (3, 12, 0)
            self.assertEqual(item["parameter_codes"], codes)
            self.assertEqual((item["scalar_register_words"], item["result_code"],
                              item["effect_mask"], item["metadata_contract"]),
                             (words, 1, effects, 1))
            self.assertEqual((item["unsigned_long_bits"], item["unsigned_int_bits"],
                              item["operation"], item["output_argument_index"]),
                             (width, 32, operation, output_index))
            records.append([item["name"], 2, codes, 1, effects, words, 0, 1])
        self.assertEqual(abi["expected_metadata_bytes"], 1952)
        self.assertTrue(abi["output"]["dynamic_bytes"] and abi["output"]["in_place"])
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertEqual(abi["output"]["success_status"], 0)
        self.assertTrue(abi["failure_preserves_entire_output_root"])
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        original = ast.parse(self.raw["tests/test_linux_bitmap_bulk_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (6, 1952, 1))
        self.assertEqual(self.native["expected_records"](self.subject), records)
        for code in (False, 0, 5, 8):
            bad = deepcopy(abi)
            bad["exports"][0]["parameter_codes"][0] = code
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
        bad = deepcopy(abi)
        bad["exports"][2]["scalar_register_words"] = 6
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_all_original_fields_labels_duplicates_and_full_raw_words(self):
        self.assertEqual((len(self.original), len(self.cases)), (3006, 3006))
        self.assertEqual(source_cases.PLANNED_CASES, 3006)
        self.assertEqual(tuple(source_cases.ENTRIES), adapter.EXPORTS)
        per_entry, original_values, adapted_values = Counter(), Counter(), Counter()
        for original, case in zip(self.original, self.cases):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual(set(case), set(original) | {"id", "output_index", "origin", "args"})
            self.assertEqual((case["label"], case["id"], case["entry"]),
                             (original["label"], original["label"], original["entry"]))
            self.assertEqual(case["origin"], "original-bitmap-bulk-source-corpus")
            copy_operation = reference.ENTRIES[case["entry"]][1] == "copy"
            output_index = 1 if copy_operation else 0
            self.assertEqual(case["output_index"], output_index)
            self.assertIs(type(case["output_index"]), int)
            self.assertIs(type(case["args"]), tuple)
            self.assertIs(type(case["args"][output_index]), bytearray)
            self.assertIsNot(case["args"][output_index], original["arguments"][output_index])
            self.assertIsNot(case["args"][output_index], case["arguments"][output_index])
            for key in ("arguments", "args"):
                self.assertEqual(len(case[key]), len(original["arguments"]))
                self.assertEqual(case[key][-1], original["arguments"][-1])
                self.assertIs(type(case[key][-1]), int)
                for index in range(len(case[key]) - 1):
                    self.assertEqual(bytes(case[key][index]), bytes(original["arguments"][index]))
            before = tuple(bytes(value) for value in original["arguments"][:-1])
            after = tuple(bytes(value) for value in case["args"][:-1])
            original_values[(case["entry"], before, original["arguments"][-1])] += 1
            adapted_values[(case["entry"], after, case["args"][-1])] += 1
            per_entry[case["entry"]] += 1
        self.assertEqual(original_values, adapted_values)
        self.assertTrue(any(count > 1 for count in original_values.values()))
        self.assertEqual(len({case["id"] for case in self.cases}), 3006)
        self.assertEqual(per_entry, {name: 543 if "_copy" in name else 480
                                     for name in adapter.EXPORTS})
        aliases = [case for case in self.cases if case["args"][-1] > 0xffffffff]
        self.assertEqual(len(aliases), 378)
        self.assertEqual(tuple(case["id"] for case in self.cases),
                         tuple(original["label"] for original in self.original))

    def test_03_original_oracle_complete_buffers_and_independent_owned_output(self):
        for case in self.cases:
            with self.subTest(id=case["id"]):
                before = tuple(bytes(value) for value in case["args"][:-1])
                raw = case["args"][-1]
                answer = reference.expected(case["entry"], *case["args"])
                status, after = adapter.expected(case)
                self.assertEqual(status, answer["return"])
                self.assertIs(type(status), int)
                self.assertEqual(after[-1], raw)
                output_index = case["output_index"]
                self.assertEqual(bytes(after[output_index]), answer["output"])
                self.assertIsNot(after[output_index], case["args"][output_index])
                self.assertEqual(tuple(bytes(value) for value in case["args"][:-1]), before)
                for index in range(len(after) - 1):
                    if index != output_index or status == reference.EINVAL:
                        self.assertEqual(bytes(after[index]), before[index])
                if len(after[output_index]):
                    after[output_index][0] ^= 255
                    self.assertEqual(tuple(bytes(value) for value in case["args"][:-1]), before)

    def test_04_full_eight_offset_matrix_keeps_every_root_and_status(self):
        self.assertEqual(OBSERVATIONS, [])
        per_entry, statuses = Counter(), Counter()
        root_count = span = 0
        for case in self.cases:
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), observation["result"])
                self.assertEqual(observation["raw_nbits"], case["args"][-1])
                for root in observation["roots"]:
                    before = bytes.fromhex(root["before_hex"])
                    after = bytes.fromhex(root["after_hex"])
                    self.assertEqual(len(before), len(after))
                    span += len(before)
                root_count += len(observation["roots"])
                statuses[observation["result"]] += 1
                per_entry[case["entry"]] += 1
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 24048)
        self.assertEqual(root_count, 32736)
        self.assertEqual(span, 9666800)
        self.assertEqual(statuses, {0: 9616, reference.EINVAL: 14432})
        self.assertEqual(per_entry, {name: 4344 if "_copy" in name else 3840
                                     for name in adapter.EXPORTS})
        self.assertEqual([(value["id"], value["offset"]) for value in OBSERVATIONS],
                         [(case["id"], offset) for case in self.cases for offset in range(8)])

    def test_05_all_original_144_literals_at_every_alignment(self):
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        literals = literal(self.raw[
            "tests/fixtures/linux_bitmap_bulk_v1/literal-goldens.py.txt"].decode(), "LITERALS")
        self.assertEqual(len(literals), 144)
        self.assertEqual(len({item[0] for item in literals}), 144)
        self.assertEqual(Counter(item[1] for item in literals),
                         {name: 24 for name in adapter.EXPORTS})
        for name, entry, captured_hex, initial_hex, raw, status, expected_hex, required in literals:
            initial = bytes.fromhex(initial_hex)
            captured = None if captured_hex is None else bytes.fromhex(captured_hex)
            case = row(entry, initial, raw, captured, label=name)
            self.assertIs(type(raw), int)
            self.assertEqual(reference.expected(entry, *case["args"]),
                             {"return": status, "output": bytes.fromhex(expected_hex),
                              "required_bytes": required})
            actual, arguments = adapter.expected(case)
            self.assertEqual(actual, status)
            self.assertEqual(bytes(arguments[case["output_index"]]).hex(), expected_hex)
            self.assertEqual(arguments[-1], raw)
            if captured is not None:
                self.assertEqual(arguments[0], captured)
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                native = native_observation(case, alignment)
                self.native["validate_observation"](case, alignment, native, self.subject)
                GOLDEN_OBSERVATIONS.append({
                    "kind": "literal-whole-buffer-adapter-data", "name": name,
                    "literal": [name, entry, captured_hex, initial_hex, raw,
                                status, expected_hex, required],
                    "observation": observation, "machine_calls": 0})
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1152)

    def test_06_both_profiles_normalize_low32_without_losing_raw_argument(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            initial = b"\xab" * 4096
            captured = b"\xcd" * 4096 if operation == "copy" else None
            for low in (0, 1, width - 1, width, width + 1, 32768, 32769):
                low_case = row(entry, initial, low, captured)
                low_status, low_args = adapter.expected(low_case)
                for high in (1, 0x7fffffff, 0xffffffff):
                    raw = (high << 32) | low
                    case = row(entry, initial, raw, captured)
                    status, arguments = adapter.expected(case)
                    self.assertEqual(status, low_status)
                    self.assertEqual(tuple(bytes(value) for value in arguments[:-1]),
                                     tuple(bytes(value) for value in low_args[:-1]))
                    self.assertEqual(arguments[-1], raw)
                    self.assertEqual(self.native["encoded_arguments"](case["args"])[-1],
                                     {"word": raw})
        for operation in ("zero", "fill", "copy"):
            results = []
            for width in (32, 64):
                entry = "native_linux_bitmap_%s%d_v1" % (operation, width)
                case = row(entry, b"\xab" * 17, (1 << 63) | 1,
                           b"\xcd" * 17 if operation == "copy" else None)
                status, arguments = adapter.expected(case)
                self.assertEqual(status, 0)
                result = bytes(arguments[case["output_index"]])
                prefix = (b"\xcd" if operation == "copy" else
                          b"\xff" if operation == "fill" else b"\0") * (width // 8)
                self.assertEqual(result, prefix + b"\xab" * (17 - width // 8))
                results.append(result)
            self.assertNotEqual(results[0], results[1])

    def test_07_capture_caps_precede_empty_fast_path_and_full_extent_admission(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            copy_operation = operation == "copy"
            for raw in (0, 1 << 32, 0xffffffff00000000):
                for length in (0, 1, 4096):
                    case = row(entry, b"\xab" * length, raw, b"" if copy_operation else None)
                    status, arguments = adapter.expected(case)
                    self.assertEqual(status, 0)
                    self.assertEqual(bytes(arguments[case["output_index"]]), b"\xab" * length)
                    self.assertEqual(arguments[-1], raw)
                case = row(entry, b"\xab" * 4097, raw, b"" if copy_operation else None)
                status, arguments = adapter.expected(case)
                self.assertEqual(status, reference.EINVAL)
                self.assertEqual(bytes(arguments[case["output_index"]]), b"\xab" * 4097)
                if copy_operation:
                    case = row(entry, b"", raw, b"\xcd" * 4097)
                    status, arguments = adapter.expected(case)
                    self.assertEqual(status, reference.EINVAL)
                    self.assertEqual((bytes(arguments[0]), bytes(arguments[1])),
                                     (b"\xcd" * 4097, b""))
            for length, count, expected_status in (
                    (4096, 32768, 0), (4096, 32769, reference.EINVAL),
                    (4095, 32768, reference.EINVAL),
                    (width // 8 - 1, 1, reference.EINVAL)):
                case = row(entry, b"\xab" * length, count,
                           b"\xcd" * length if copy_operation else None)
                status, arguments = adapter.expected(case)
                self.assertEqual(status, expected_status)
                if status:
                    self.assertEqual(bytes(arguments[case["output_index"]]), b"\xab" * length)
                if copy_operation:
                    self.assertEqual(bytes(arguments[0]), b"\xcd" * length)
            if copy_operation:
                for source_length in (0, width // 8 - 1):
                    case = row(entry, b"\xab" * 17, 1, b"\xcd" * source_length)
                    status, arguments = adapter.expected(case)
                    self.assertEqual(status, reference.EINVAL)
                    self.assertEqual(bytes(arguments[1]), b"\xab" * 17)

    def test_08_complete_word_tail_bytes_change_and_entire_suffix_survives(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            initial = bytes((0xab + 37 * index) & 255 for index in range(33))
            captured = bytes((0xcd + 19 * index) & 255 for index in range(41))
            for count in (1, 7, width - 1, width, width + 1, width * 2 + 1):
                extent = ((count + width - 1) // width) * (width // 8)
                case = row(entry, initial, count, captured if operation == "copy" else None)
                status, arguments = adapter.expected(case)
                self.assertEqual(status, 0)
                complete = bytes(arguments[case["output_index"]])
                prefix = (captured[:extent] if operation == "copy" else
                          bytes((255 if operation == "fill" else 0,)) * extent)
                self.assertEqual(complete, prefix + initial[extent:])
                self.assertEqual(complete[extent:], initial[extent:])
                self.assertEqual(len(complete), len(initial))
                if operation == "copy":
                    self.assertEqual(arguments[0], captured)
                    self.assertIsNot(arguments[1], case["args"][1])
            case = row(entry, initial, 1, captured if operation == "copy" else None)
            status, arguments = adapter.expected(case)
            complete = bytes(arguments[case["output_index"]])
            self.assertEqual(status, 0)
            # These whole-word functions deliberately modify bytes beyond bit nbits.
            self.assertNotEqual(complete[1:width // 8], initial[1:width // 8])
            self.assertEqual(complete[width // 8:], initial[width // 8:])

    def test_09_exact_carriers_operation_arity_and_independent_buffer_ownership(self):
        class IntSubclass(int):
            pass
        class BufferSubclass(bytearray):
            pass
        for entry, (_, operation) in reference.ENTRIES.items():
            copy_operation = operation == "copy"
            initial = bytearray(b"\xab" * 17)
            captured = bytearray(b"\xcd" * 17)
            valid = (captured, initial, 1) if copy_operation else (initial, 1)
            first, second = adapter.clone_args(valid), adapter.clone_args(valid)
            output_index = 1 if copy_operation else 0
            self.assertIs(type(first[output_index]), bytearray)
            self.assertIsNot(first[output_index], second[output_index])
            self.assertIsNot(first[output_index], initial)
            first[output_index][0] ^= 255
            self.assertEqual(bytes(initial), b"\xab" * 17)
            self.assertEqual(bytes(second[output_index]), b"\xab" * 17)
            if copy_operation:
                self.assertIs(type(first[0]), bytes)
                self.assertEqual(first[0], b"\xcd" * 17)
            for invalid in (False, True, 0.0, 1.0, -1, MASK + 1, "1", b"1",
                            None, IntSubclass(1)):
                with self.subTest(entry=entry, word=type(invalid).__name__), self.assertRaises(ValueError):
                    adapter.clone_args(valid[:-1] + (invalid,))
            for invalid in ([], {}, "ab", 1, None, BufferSubclass(b"ab"),
                            memoryview(b"abcd")[::2],
                            memoryview(b"abcd").cast("B", shape=(2, 2)),
                            memoryview(b"abcd").cast("H")):
                changed = list(valid)
                changed[output_index] = invalid
                with self.assertRaises(ValueError):
                    adapter.clone_args(tuple(changed))
            for view in (b"\xab" * 17, bytearray(b"\xab" * 17), memoryview(b"\xab" * 17)):
                changed = list(valid)
                changed[output_index] = view
                self.assertEqual(bytes(adapter.clone_args(tuple(changed))[output_index]), b"\xab" * 17)
            case = row(entry, initial, 1, captured if copy_operation else None)
            for wrong in (False, float(output_index), str(output_index), output_index + 1, None):
                with self.assertRaises(ValueError):
                    adapter.expected({**case, "output_index": wrong})
            wrong_arity = (b"source", initial, 1) if not copy_operation else (initial, 1)
            with self.assertRaises(ValueError):
                adapter.expected({**case, "args": wrong_arity})
            for wrong_entry in (None, 0, True, "native_linux_unknown_v1"):
                with self.assertRaises(ValueError):
                    adapter.expected({**case, "entry": wrong_entry})
        for invalid in (None, [], (), (b"",), (b"", 1, b"", 1), "bad", {}):
            with self.assertRaises(ValueError):
                adapter.clone_args(invalid)
        original = self.original[0]
        malformed = [
            {**original, "label": ""}, {**original, "label": 0},
            {**original, "entry": "bad"}, {**original, "entry": False},
            {**original, "arguments": list(original["arguments"])},
            {**original, "extra": 0},
            {key: value for key, value in original.items() if key != "label"},
            {**original, "arguments": (b"x", bytearray(b"x"), 1)}]
        for changed in malformed:
            with mock.patch.object(source_cases, "selected_cases", return_value=iter((changed,))):
                with self.assertRaises(ValueError):
                    adapter.selected_cases()

    def test_10_malformed_oracle_records_cannot_publish_a_partial_or_changed_root(self):
        original_expected = reference.expected
        for entry, (width, operation) in reference.ENTRIES.items():
            case = row(entry, b"\xab" * 17, 1, b"\xcd" * 19 if operation == "copy" else None)
            output_index = case["output_index"]
            before = tuple(bytes(value) for value in case["args"][:-1])
            good = original_expected(entry, *case["args"])
            malformed = [
                None, (), {**good, "extra": 1},
                {key: value for key, value in good.items() if key != "output"},
                {**good, "return": False}, {**good, "return": 0.0},
                {**good, "return": -22}, {**good, "return": MASK + 1},
                {**good, "return": 1},
                {**good, "output": bytearray(good["output"])},
                {**good, "output": memoryview(good["output"])},
                {**good, "output": good["output"][:-1]},
                {**good, "output": good["output"] + b"x"},
                {**good, "required_bytes": False},
                {**good, "required_bytes": float(good["required_bytes"])},
                {**good, "required_bytes": good["required_bytes"] - 1},
                {**good, "required_bytes": good["required_bytes"] + 1},
                {**good, "required_bytes": None},
                {**good, "output": good["output"][:-1] + bytes([good["output"][-1] ^ 255])},
                {"return": reference.EINVAL, "output": b"\0" * 17, "required_bytes": None},
                {"return": reference.EINVAL, "output": before[output_index], "required_bytes": 0}]
            for changed in malformed:
                with mock.patch.object(reference, "expected", return_value=changed):
                    with self.assertRaises(ValueError):
                        adapter.expected(case)
                self.assertEqual(tuple(bytes(value) for value in case["args"][:-1]), before)
            invalid = row(entry, b"\xab" * 17, 32769,
                          b"\xcd" * 19 if operation == "copy" else None)
            forged = {"return": 0, "output": b"\xab" * 17, "required_bytes": 0}
            with mock.patch.object(reference, "expected", return_value=forged):
                with self.assertRaises(ValueError):
                    adapter.expected(invalid)
        self.assertIs(reference.expected, original_expected)

    def test_11_original_author_literals_and_unchanged_source_qualification_tuple(self):
        lock_path = "compatibility/native-linux-bitmap-bulk-v1-linux-source-lock.json"
        self.assertEqual(set(self.lock), {"commit", "definitions", "exact_source_notes",
                                         "files", "repository", "schema", "scope",
                                         "selected_functions"})
        self.assertEqual(self.lock["schema"], "heptakernel.native-linux-bitmap-bulk-source-lock.v1")
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-bulk-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_bulk_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.ENTRIES), adapter.EXPORTS)
        # Qualification references are data, never imports of source20 or its author.
        self.assertEqual(len(ORIGINAL_SOURCE_PATHS), 39)
        self.assertEqual(set(ORIGINAL_SOURCE_PATHS), set(ORIGINAL_SOURCE_IDENTITIES))
        current = {pin["path"]: pin for pin in FROZEN_INPUTS}
        for path in ORIGINAL_SOURCE_PATHS:
            self.assertEqual(current[path], {"path": path, **ORIGINAL_SOURCE_IDENTITIES[path]})
            self.assertEqual(read_frozen(current[path]), self.raw[path])
        self.assertEqual(SOURCE_QUALIFICATION["source_controls"], 20)
        self.assertEqual(SOURCE_QUALIFICATION["source_inputs"], 39)
        self.assertEqual(SOURCE_QUALIFICATION["publication"],
                         "a03e8985452f817d838140bf0c161ebb03fd3dfb")
        self.assertEqual(SOURCE_QUALIFICATION["root_actual_review"],
                         "aed3a500c35df27a073ea64c3c259a2a71c583dc")
        self.assertFalse(SOURCE_QUALIFICATION["qualifies_this_adapter"])

    def test_12_complete_twenty_eight_pins_and_twenty_two_linux_files(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 28)
        self.assertEqual(len({pin["path"] for pin in pins}), 28)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 22)
        self.assertEqual(len(self.lock["files"]), 22)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(set(item), {"bytes", "git_blob", "local_path", "mode",
                                         "sha256", "upstream_path"})
            upstream = Path(item["upstream_path"])
            self.assertFalse(upstream.is_absolute())
            self.assertNotIn("..", upstream.parts)
            self.assertEqual(item["local_path"],
                             "tests/linux_reference/bitmap_bulk_locked/" + item["upstream_path"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_bulk"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The bounded outer supplies TMPDIR within its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-bulk-pin-",
                                         dir=Path(tempfile.gettempdir()).resolve()) as directory:
            root = Path(directory).resolve()
            path, raw = root / "data.bin", b"complete-pinned-data\0"
            path.write_bytes(raw)
            path.chmod(0o644)
            pin = {"path": "data.bin", "bytes": len(raw),
                   "sha256": hashlib.sha256(raw).hexdigest(),
                   "git_blob": git_blob(raw), "mode": 0o644}
            self.assertEqual(adapter._checked_pin(root, pin), path)
            for field, value in (("bytes", len(raw) + 1), ("sha256", "0" * 64),
                                 ("git_blob", "0" * 40), ("mode", 0o600),
                                 ("path", str(path)), ("path", "../data.bin")):
                with self.subTest(field=field), self.assertRaises(AssertionError):
                    adapter._checked_pin(root, {**pin, field: value})
            with self.assertRaises(FileNotFoundError):
                adapter._checked_pin(root, {**pin, "path": "missing.bin"})
            path.write_bytes(b"x" + raw[1:])
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            path.write_bytes(raw)
            path.chmod(0o600)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            path.chmod(0o644)
            link = root / "link.bin"
            link.symlink_to(path)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, "path": "link.bin"})
            self.assertEqual(adapter._checked_pin(root, pin), path)

    def test_14_private_registration_full_ancestry_and_real_pure_validators(self):
        proposal = json.loads(self.fixture("private-runner-proposal.json"))
        parent = self.fixture("linux_time64_native.shared27.py.txt")
        candidate = self.private_source
        self.assertEqual(full_identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        self.assertEqual(apply_edits(parent, proposal["edits"]), candidate)
        self.assertEqual(full_identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 27)
        self.assertNotIn("bitmap_bulk", old_components)
        self.assertEqual(len(new_components), 28)
        self.assertEqual(new_components.pop("bitmap_bulk"), "linux_bitmap_bulk_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_bulk"),
                         ("linux_bitmap_bulk_native_cases", "linux_bitmap_bulk_native_cases"))
        self.assertEqual(new_corpus, old_corpus)
        old_functions, new_functions = functions(parent), functions(candidate)
        self.assertEqual(set(old_functions), set(new_functions))
        unchanged = set(old_functions) - {"source_paths", "campaign_alignments"}
        self.assertEqual(len(unchanged), 36)
        self.assertEqual(set(proposal["unchanged_functions"]), unchanged)
        for name in unchanged:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for source in (parent, candidate):
            tree = ast.parse(source)
            guards = [node for node in tree.body
                      if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
            self.assertEqual(len(guards), 1)
            if source == parent:
                old_guard = ast.get_source_segment(source, guards[0])
            else:
                self.assertEqual(ast.get_source_segment(source, guards[0]), old_guard)
        self.assertIn('if subject["name"] == "bitmap_bulk":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        count = 0
        for entry, (_, operation) in reference.ENTRIES.items():
            case = row(entry, b"\xab" * 17, 1, b"\xcd" * 19 if operation == "copy" else None)
            for alignment in range(8):
                observation = native_observation(case, alignment)
                total = self.native["validate_observation"](case, alignment, observation, self.subject)
                self.assertEqual(total, sum(64 + alignment + len(value)
                                            for value in case["args"][:-1]))
                self.assertEqual(observation["arguments"],
                                 self.native["encoded_arguments"](case["args"]))
                count += 1
        self.assertEqual(count, 48)

    def test_15_whole_synthetic_and_real_json_domain_refusals_for_both_root_shapes(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        for entry, (_, operation) in reference.ENTRIES.items():
            copy_operation = operation == "copy"
            case = row(entry, b"\xab" * 17, 1, b"\xcd" * 19 if copy_operation else None,
                       label="synthetic-refusals/" + entry)
            baseline = synthetic_observation(case, 7)
            self.assertEqual(check_synthetic(case, baseline), 0)
            mutants = synthetic_mutations(baseline)
            self.assertEqual(len(mutants), 90 if copy_operation else 63)
            self.assertEqual(len({name for name, _ in mutants}), len(mutants))
            for name, changed in mutants:
                self.assertNotEqual(typed_value(changed), typed_value(baseline))
                with self.subTest(entry=entry, name=name), self.assertRaises(AssertionError):
                    check_synthetic(case, changed)
                REFUSAL_OBSERVATIONS.append({
                    "name": name, "entry": entry, "kind": "synthetic-record-refusal",
                    "before": baseline, "mutation": changed, "machine_calls": 0})
            for raw in (0, 1):
                case = row(entry, b"\xab" * 17, raw, b"\xcd" * 19 if copy_operation else None,
                           label="json-refusals/%s/%d" % (entry, raw))
                baseline = native_observation(case, 7)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 104 if copy_operation else 70)
                self.assertEqual(len({name for name, _ in mutants}), len(mutants))
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, raw=raw, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 432)
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 976)

    def test_16_complete_parent_inverses_helpers_and_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_find_bit_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 8)
        self.assertEqual(full_identity(parent.encode()), proof["parent"]["identity"])
        self.assertEqual(full_identity(self.adapter_source.encode()), proof["candidate"]["identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_find_bit_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(full_identity(controls_parent.encode()), controls_proof["parent"]["identity"])
        self.assertEqual(full_identity(controls.encode()), controls_proof["candidate"]["identity"])
        self.assertEqual(len(controls_proof["edits"]), 3)
        self.assertEqual(apply_edits(controls_parent, controls_proof["edits"]), controls)
        self.assertEqual(apply_edits(controls, controls_proof["edits"], reverse=True), controls_parent)
        old_functions, new_functions = functions(controls_parent), functions(controls)
        self.assertEqual(len(controls_proof["unchanged_helpers"]), 12)
        for name in controls_proof["unchanged_helpers"]:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for source, expected in (
                (self.adapter_source, {"__future__", "hashlib", "json", "pathlib", "stat",
                                       "linux_bitmap_bulk_v1_cases", "linux_bitmap_bulk_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_bulk_native_cases", "linux_bitmap_bulk_v1_cases",
                            "linux_bitmap_bulk_v1_reference"})):
            imports = set()
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Import):
                    imports.update(item.name for item in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
            self.assertEqual(imports, expected)
        methods = [node.name for node in ast.walk(ast.parse(controls))
                   if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(methods), 16)
        self.assertEqual(len(set(methods)), 16)
        self.assertEqual(adapter.COMPONENT, "bitmap_bulk")
        self.assertEqual(adapter.EXPORTS, tuple(reference.ENTRIES))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("24,048", "3,006", "1,952", "28 author", "22 are",
                       "39 original", "BUILD/HOST/SAVED", "remain unexecuted"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
