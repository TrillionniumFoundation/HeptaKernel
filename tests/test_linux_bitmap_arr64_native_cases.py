#!/usr/bin/env python3
"""Pure data/ABI controls for bounded bitmap/arr64 ordinary adapters.

Original SOURCE20 and the typed VM remain source data. Only the adapter,
original cases and original whole-integer oracle are imported. Selected existing
pure validators are copied from pinned fixture ASTs; no complete machine
runner, compiler, loader, ctypes or native call is executed.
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
import linux_bitmap_arr64_native_cases as adapter
import linux_bitmap_arr64_v1_cases as source_cases
import linux_bitmap_arr64_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_arr64_native_adapter/"
DOC = "docs/native-linux-bitmap-arr64-native-adapter.md"
MASK = (1 << 64) - 1
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
DOMAIN_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-arr64-v1-abi.json",
    "bytes": 7577,
    "sha256": "8a94c18dccae6bf9afa94863db36ebccafcce7142eaf1b901408001682b423bc",
    "git_blob": "9bccc2d2aab1b41d7825f8d1bbc6a3b3a2f8b54f",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-arr64-v1-linux-source-lock.json",
    "bytes": 27410,
    "sha256": "3439b2d5f9ff4c687534e48fcc55673bfde5b1ba2fd5415e5ac532c8159a7237",
    "git_blob": "a8b0224cacb69433d1e8d8c8b593fe147bd3ed85",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-arr64-native-adapter.md",
    "bytes": 7251,
    "sha256": "b17c64300fe721ac69d878e50ddc4b2e0d13fdfd159ca2057547fcf9fd8bee08",
    "git_blob": "41e079cedcbd2e1da7f987bdd46fe8b97d566228",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-arr64-v1.md",
    "bytes": 11217,
    "sha256": "accae57cd569d883a5c0e2734b5f06371e3cef2c19d9a82cc7ddb8a4b7dd8c59",
    "git_blob": "37d5e64bbe8d129c24ce4e13590189cf798c1e06",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_arr64_v1.hepta",
    "bytes": 19074,
    "sha256": "79c1a627053330bde8b5ef5be1e07fbd11ed1c6404e1c78ae07e1fa0db53978c",
    "git_blob": "5575677e82e43b0204b3f213b1e43ffa78b24a51",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_native_adapter/adapter-whole-inverse.json",
    "bytes": 34187,
    "sha256": "3e889875ec09b8bdef1397d7916bdf7f182df842b9a91aecb5e4d2b5782896e4",
    "git_blob": "dbe87734820761cfd8e94fe29d2be28bd647c92a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_native_adapter/linux_bitmap_arr32_native_cases.py.txt",
    "bytes": 16569,
    "sha256": "9371655b4fa6c7239df87de58560286346eb2870d110542f9d6a5238937cbf5b",
    "git_blob": "90f96ea504dfd8173c36bdeade0334ea35a0f704",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_native_adapter/linux_time64_native.private.py.txt",
    "bytes": 57138,
    "sha256": "ccdd9011fc6430fc2c074a2654dc811f21a45d1241518ddb2af6c1852f5d3924",
    "git_blob": "9232dc0a7042f9963a8c7b5a3b6c32ca27962add",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_native_adapter/linux_time64_native.shared27.py.txt",
    "bytes": 56783,
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c",
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_native_adapter/private-runner-proposal.json",
    "bytes": 3774,
    "sha256": "3c677c7dcaec791ba7c37d18c8104d189bee082ccfb3bf912f29146655c059a6",
    "git_blob": "b71be9a0eed71cabab22e05205f70cc4be45e28e",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_native_adapter/test_linux_bitmap_arr32_native_cases.py.txt",
    "bytes": 82988,
    "sha256": "5d1fea98e4b67cad8494a7fa8f9b9fc1edff1f459305c39bd7a241abbca26f48",
    "git_blob": "f70c881edeee10635b53a10f5f0a98bad1b629f7",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/abi-parent.json.txt",
    "bytes": 6870,
    "sha256": "71356956df5a29de05c45000060c5325ec90a88b1f78b8bc8f0c91a28dae4e3b",
    "git_blob": "897c84f7529f609dcd1766ad2835686221e4b7e9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/abi-whole-inverse.json",
    "bytes": 16545,
    "sha256": "c74c5379b1dc89220392cbc4879830620b8a5f19bc99270282ef1e92b291ba29",
    "git_blob": "dc55545c5315e964ff66f095a6e1f77e04fabbae",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/author-parent.py.txt",
    "bytes": 64643,
    "sha256": "502eedee7453873bccedb01f5d3867b7a582964f69978741d58f951c66ea234f",
    "git_blob": "8b06a0ea2cfbbfe883d6f59dd266231d8f0b3a66",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/author-whole-inverse.json",
    "bytes": 142009,
    "sha256": "ccb984629a3d68d0a40a83e33d6bc02931e42e9120e49eb42b22d5bfa3454134",
    "git_blob": "57e79915cf012f43c78d2759ce3c18e0aace1d40",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/cases-parent.py.txt",
    "bytes": 2368,
    "sha256": "d07403d948d1a4625814c684ed36af25f00578bfc14521d5ec83f6815c869188",
    "git_blob": "14470fe4956b0a37f861687f158355596d5b971b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/cases-whole-inverse.json",
    "bytes": 1752,
    "sha256": "c52a81f6e378b1362ac137d9661a99fa3a34aadcee5cb46a2f7477e8cb3fbd8a",
    "git_blob": "00f25c6879f84fa814e06612977200b94c1e5f49",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/controls-parent.py.txt",
    "bytes": 219022,
    "sha256": "b0626cf886cbf51e6dd9a7ee7fa630028f0f693a6aa73f6427a016a9410076ee",
    "git_blob": "4aa07e13e14c0c8df9a57881f6e1d8f4d2dd7166",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/controls-whole-inverse.json",
    "bytes": 425920,
    "sha256": "637222f3e6fa4cc0d182438c01f0c8dd9a5137a159ce23bb4d06ed9005bc62d4",
    "git_blob": "c4075f9907abf9e0e585d1fbf9a881bbf0098389",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/doc-parent.md.txt",
    "bytes": 9758,
    "sha256": "07f56801e4540cade36f2ba51c1efbb9eb60af50260b30a9a637786451275fb3",
    "git_blob": "c374dab74e5fddfba973cc3101cd9f1b33d5de87",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/doc-whole-inverse.json",
    "bytes": 22147,
    "sha256": "79ee62fa8e1205c815a0c1e80e2e85de92883abd4404be3c10cac0f745a313ac",
    "git_blob": "ecddc2f37de3faf9f8e5f9ed548902eb7d7db92b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/hia-parent.hepta.txt",
    "bytes": 19074,
    "sha256": "308473021259b2ba8dc93bebb68417765c208d0a5a6ad983d51a1789059db9bf",
    "git_blob": "bed52b1611b08c985900c6ff634682eea5b43703",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/hia-whole-inverse.json",
    "bytes": 40680,
    "sha256": "c2cee123cb93c0c714dde335c79a361072d26389cc95d1d3fb2b23b992fe4be6",
    "git_blob": "449383b1cf98372d429a4eaf2b69bd42b93a1686",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/literal-goldens.py.txt",
    "bytes": 33641,
    "sha256": "aa0e4d05a1603ca50183d62a29e66a93db7e1407e5a1a21c5d5946b8011bc86e",
    "git_blob": "d38bd90bf426e6c3457724251f28f5e28bc0e858",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/lock-parent.json.txt",
    "bytes": 21707,
    "sha256": "609e652d1cd8fd1749e6225fa06abff5a9a3e5a12922f4cc8f7d1585b58fbcb9",
    "git_blob": "6a45bf760f309b644bda2377b123019ebcf7b89c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/lock-whole-inverse.json",
    "bytes": 53842,
    "sha256": "58c397a2b8e2f030364738a6f55d01a83e1d78a84b9e04026ec81a4815736f18",
    "git_blob": "2406683e8f5b1a5ce44d57307b18eb25c22c1093",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/reference-parent.py.txt",
    "bytes": 2818,
    "sha256": "1a7097f338cc7181fbdd41ccd2af215decedcd7cc5848443ef5dc821a70cb6a4",
    "git_blob": "d52109ab9c41596f243a2f301aa9dcebf0a4a885",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/reference-whole-inverse.json",
    "bytes": 5734,
    "sha256": "e0b45823b2e3baafdf5f324e557d8965c124ec0f417155e0f7ea5c3b00642c32",
    "git_blob": "8c521c015dcfe746fd17533af9c80de85a587dc6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/typed-parent.py.txt",
    "bytes": 17650,
    "sha256": "ed30784365d4d8bff435c0b384ba05ccd633a25d97a3cefcddf01a98e1b55f0b",
    "git_blob": "eef605bdb61ffdd34ef6cdcbb89b67aec68d5dc1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_arr64_v1/typed-whole-inverse.json",
    "bytes": 2400,
    "sha256": "a554ea9605850cfc6b6e009400ce2a156dce8ad025bd4ae13fab22b7710080e8",
    "git_blob": "66ea93915db5f0b9ad91e4edc0466862400580d3",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_arr64_v1_cases.py",
    "bytes": 2368,
    "sha256": "40aed01c63365aa358133edecc77cb7032b32da97947cc1b3e63f1b9d4f08143",
    "git_blob": "aafdad043e108630cfebc767ef98d41aae402002",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_arr64_v1_reference.py",
    "bytes": 2818,
    "sha256": "3b0b2209d3ccf6228adbc72035e4dc2215f2a7b16e21fd711621a8b64e49fe59",
    "git_blob": "6a0b7cbec0cb03f92c9f890689fb7ac2bc19f8f9",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_arr64_v1_text.py",
    "bytes": 17650,
    "sha256": "396fa5c4c8061ba1d8cb0cf43cf5100b617dd719791de5a710c5073e8127727a",
    "git_blob": "aa95c9b5a5b670ac6668f5672541f1517d5a53db",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/build_bug.h",
    "bytes": 3184,
    "sha256": "b07d5766598af42aa57e398e9ceb89ee8f73da6efac2b81192426ebf43f46ec9",
    "git_blob": "d3dc5dc5f916ff4ecc2db640b253d2e6cdccb373",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/compiler.h",
    "bytes": 13352,
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7",
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/limits.h",
    "bytes": 809,
    "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33",
    "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/math.h",
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/overflow.h",
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/include/vdso/limits.h",
    "bytes": 564,
    "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544",
    "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_arr64_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/test_linux_bitmap_arr64_v1.py",
    "bytes": 221554,
    "sha256": "8ff5240e535b7996b1b27f719dad7675398d312a21469285254acd8ef37854a2",
    "git_blob": "20ddaa6a8f5abdcc7534a9b2c8c4bdc140cd228d",
    "mode": 420
  },
  {
    "path": "tools/author_linux_bitmap_arr64_v1.py",
    "bytes": 73343,
    "sha256": "d776b9886cfc4739a97759e711d76c5cd936574c7f970dd66e09367a88e8ad16",
    "git_blob": "e7029ba5bbc1fe946730ef8ea54f37e4f62f195a",
    "mode": 420
  }
]'''))
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_arr64_native_cases.py",
    "tests/test_linux_bitmap_arr64_native_cases.py",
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


def row(entry, captured, nbits, output=b"\xcd" * 11, label="independent"):
    return {"id": label, "entry": entry, "output_index": 1,
            "args": adapter.clone_args((captured, output, nbits))}


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    roots = []
    for index in (0, 1):
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        before, after = bytes(args[index]), bytes(expected[index])
        roots.append({"index": index, "view_offset": 32 + alignment,
                      "length": len(before),
                      "before_hex": (prefix + before + suffix).hex(),
                      "after_hex": (prefix + after + suffix).hex()})
    return {"kind": "synthetic-adapter-data", "id": case["id"],
            "entry": case["entry"], "offset": alignment,
            "raw_nbits": args[2],
            "captured_hex": args[0].hex(), "output_index": 1,
            "result": status, "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Check both full roots and exact JSON types, including equality aliases."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset",
                                "raw_nbits", "captured_hex", "output_index",
                                "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    for field, index in (("raw_nbits", 2),):
        assert type(observation[field]) is int and 0 <= observation[field] <= MASK
        assert observation[field] == args[index]
    assert type(observation["captured_hex"]) is str
    assert observation["captured_hex"] == args[0].hex()
    assert type(observation["output_index"]) is int and observation["output_index"] == 1
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    answer = reference.expected(case["entry"], args[0], bytes(args[1]), args[2])
    assert type(observation["result"]) is int and observation["result"] == answer["return"]
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 2
    for expected_index, root in zip((0, 1), roots):
        assert type(root) is dict and set(root) == {
            "index", "view_offset", "length", "before_hex", "after_hex"}
        assert type(root["index"]) is int and root["index"] == expected_index
        assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
        before = bytes(args[expected_index])
        after = before if expected_index == 0 else answer["output"]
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
    answer = reference.expected(case["entry"], case["args"][0], bytes(case["args"][1]),
                                case["args"][2])
    roots = []
    for index in (0, 1):
        before = bytes(case["args"][index])
        after = before if index == 0 else answer["output"]
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        allocation = 0x400000 + index * 0x40000
        roots.append({"index": index, "allocation_address": allocation,
                      "address": allocation + len(prefix),
                      "before_hex": (prefix + before + suffix).hex(),
                      "after_hex": (prefix + after + suffix).hex()})
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": answer["return"],
            "arguments": [{"hex": bytes(value).hex()} if index in (0, 1)
                          else {"word": value} for index, value in enumerate(case["args"])],
            "roots": roots}


def changed_at(original, path, value):
    changed = deepcopy(original)
    target = changed
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return changed


def native_mutations(baseline):
    mutations = []
    mutations.append(("observation-list", []))
    mutations.append(("observation-null", None))
    mutations.append(("observation-extra", {**baseline, "extra": 0}))
    mutations.append(("observation-missing-roots", {key: value for key, value in baseline.items() if key != "roots"}))
    mutations.append(("id-int", changed_at(baseline, ("id",), 0)))
    mutations.append(("entry-int", changed_at(baseline, ("entry",), 0)))
    mutations.append(("id-value", changed_at(baseline, ("id",), "corrupt")))
    mutations.append(("entry-value", changed_at(baseline, ("entry",), "wrong_export")))
    mutations.append(("alignment-bool", changed_at(baseline, ("alignment",), False)))
    mutations.append(("alignment-float", changed_at(baseline, ("alignment",), float(baseline["alignment"]))))
    mutations.append(("alignment-negative", changed_at(baseline, ("alignment",), -1)))
    mutations.append(("alignment-range", changed_at(baseline, ("alignment",), 8)))
    mutations.append(("result-bool-zero", changed_at(baseline, ("result",), False)))
    mutations.append(("result-float", changed_at(baseline, ("result",), float(baseline["result"]))))
    mutations.append(("result-negative", changed_at(baseline, ("result",), -1)))
    mutations.append(("result-wide", changed_at(baseline, ("result",), 1 << 64)))
    mutations.append(("arguments-object", changed_at(baseline, ("arguments",), {})))
    mutations.append(("arguments-null", changed_at(baseline, ("arguments",), None)))
    mutations.append(("arguments-short", changed_at(baseline, ("arguments",), baseline["arguments"][:-1])))
    mutations.append(("arguments-long", changed_at(baseline, ("arguments",), baseline["arguments"] + [{}])))
    mutations.append(("word-2-bool", changed_at(baseline, ("arguments", 2, "word"), bool(baseline["arguments"][2]["word"]))))
    mutations.append(("word-2-float", changed_at(baseline, ("arguments", 2, "word"), float(baseline["arguments"][2]["word"]))))
    mutations.append(("word-2-negative", changed_at(baseline, ("arguments", 2, "word"), -1)))
    mutations.append(("word-2-wide", changed_at(baseline, ("arguments", 2, "word"), 1 << 64)))
    mutations.append(("word-2-extra", changed_at(baseline, ("arguments", 2), {**baseline["arguments"][2], "hex": ""})))
    mutations.append(("word-2-wrong-kind", changed_at(baseline, ("arguments", 2), {"hex": "00"})))
    mutations.append(("view-0-int", changed_at(baseline, ("arguments", 0, "hex"), 0)))
    mutations.append(("view-0-uppercase", changed_at(baseline, ("arguments", 0, "hex"), baseline["arguments"][0]["hex"].upper())))
    mutations.append(("view-0-short", changed_at(baseline, ("arguments", 0, "hex"), baseline["arguments"][0]["hex"][:-2])))
    mutations.append(("view-0-long", changed_at(baseline, ("arguments", 0, "hex"), baseline["arguments"][0]["hex"] + "00")))
    mutations.append(("view-0-wrong-kind", changed_at(baseline, ("arguments", 0), {"word": 0})))
    mutations.append(("view-1-int", changed_at(baseline, ("arguments", 1, "hex"), 0)))
    mutations.append(("view-1-uppercase", changed_at(baseline, ("arguments", 1, "hex"), baseline["arguments"][1]["hex"].upper())))
    mutations.append(("view-1-short", changed_at(baseline, ("arguments", 1, "hex"), baseline["arguments"][1]["hex"][:-2])))
    mutations.append(("view-1-long", changed_at(baseline, ("arguments", 1, "hex"), baseline["arguments"][1]["hex"] + "00")))
    mutations.append(("view-1-wrong-kind", changed_at(baseline, ("arguments", 1), {"word": 0})))
    mutations.append(("roots-object", changed_at(baseline, ("roots",), {})))
    mutations.append(("roots-string", changed_at(baseline, ("roots",), "")))
    mutations.append(("roots-null", changed_at(baseline, ("roots",), None)))
    mutations.append(("roots-empty", changed_at(baseline, ("roots",), [])))
    mutations.append(("roots-reverse", changed_at(baseline, ("roots",), list(reversed(baseline["roots"])))))
    mutations.append(("roots-duplicate", changed_at(baseline, ("roots",), [baseline["roots"][0], baseline["roots"][0]])))
    mutations.append(("root-0-object-list", changed_at(baseline, ("roots", 0), [])))
    mutations.append(("root-0-extra", changed_at(baseline, ("roots", 0), {**baseline["roots"][0], "extra": 0})))
    mutations.append(("root-0-index-bool", changed_at(baseline, ("roots", 0, "index"), bool(baseline["roots"][0]["index"]))))
    mutations.append(("root-0-index-float", changed_at(baseline, ("roots", 0, "index"), float(baseline["roots"][0]["index"]))))
    mutations.append(("root-0-index-negative", changed_at(baseline, ("roots", 0, "index"), -1)))
    mutations.append(("root-0-allocation_address-bool", changed_at(baseline, ("roots", 0, "allocation_address"), False)))
    mutations.append(("root-0-allocation_address-float", changed_at(baseline, ("roots", 0, "allocation_address"), float(baseline["roots"][0]["allocation_address"]))))
    mutations.append(("root-0-allocation_address-zero", changed_at(baseline, ("roots", 0, "allocation_address"), 0)))
    mutations.append(("root-0-address-bool", changed_at(baseline, ("roots", 0, "address"), False)))
    mutations.append(("root-0-address-float", changed_at(baseline, ("roots", 0, "address"), float(baseline["roots"][0]["address"]))))
    mutations.append(("root-0-address-offset", changed_at(baseline, ("roots", 0, "address"), baseline["roots"][0]["address"] + 1)))
    mutations.append(("root-0-before_hex-int", changed_at(baseline, ("roots", 0, "before_hex"), 0)))
    mutations.append(("root-0-after_hex-int", changed_at(baseline, ("roots", 0, "after_hex"), 0)))
    mutations.append(("root-0-before_hex-uppercase", changed_at(baseline, ("roots", 0, "before_hex"), baseline["roots"][0]["before_hex"].upper())))
    mutations.append(("root-0-after_hex-uppercase", changed_at(baseline, ("roots", 0, "after_hex"), baseline["roots"][0]["after_hex"].upper())))
    mutations.append(("root-0-before_hex-short", changed_at(baseline, ("roots", 0, "before_hex"), baseline["roots"][0]["before_hex"][:-2])))
    mutations.append(("root-0-after_hex-long", changed_at(baseline, ("roots", 0, "after_hex"), baseline["roots"][0]["after_hex"] + "00")))
    mutations.append(("root-1-object-list", changed_at(baseline, ("roots", 1), [])))
    mutations.append(("root-1-extra", changed_at(baseline, ("roots", 1), {**baseline["roots"][1], "extra": 0})))
    mutations.append(("root-1-index-bool", changed_at(baseline, ("roots", 1, "index"), bool(baseline["roots"][1]["index"]))))
    mutations.append(("root-1-index-float", changed_at(baseline, ("roots", 1, "index"), float(baseline["roots"][1]["index"]))))
    mutations.append(("root-1-index-negative", changed_at(baseline, ("roots", 1, "index"), -1)))
    mutations.append(("root-1-allocation_address-bool", changed_at(baseline, ("roots", 1, "allocation_address"), False)))
    mutations.append(("root-1-allocation_address-float", changed_at(baseline, ("roots", 1, "allocation_address"), float(baseline["roots"][1]["allocation_address"]))))
    mutations.append(("root-1-allocation_address-zero", changed_at(baseline, ("roots", 1, "allocation_address"), 0)))
    mutations.append(("root-1-address-bool", changed_at(baseline, ("roots", 1, "address"), False)))
    mutations.append(("root-1-address-float", changed_at(baseline, ("roots", 1, "address"), float(baseline["roots"][1]["address"]))))
    mutations.append(("root-1-address-offset", changed_at(baseline, ("roots", 1, "address"), baseline["roots"][1]["address"] + 1)))
    mutations.append(("root-1-before_hex-int", changed_at(baseline, ("roots", 1, "before_hex"), 0)))
    mutations.append(("root-1-after_hex-int", changed_at(baseline, ("roots", 1, "after_hex"), 0)))
    mutations.append(("root-1-before_hex-uppercase", changed_at(baseline, ("roots", 1, "before_hex"), baseline["roots"][1]["before_hex"].upper())))
    mutations.append(("root-1-after_hex-uppercase", changed_at(baseline, ("roots", 1, "after_hex"), baseline["roots"][1]["after_hex"].upper())))
    mutations.append(("root-1-before_hex-short", changed_at(baseline, ("roots", 1, "before_hex"), baseline["roots"][1]["before_hex"][:-2])))
    mutations.append(("root-1-after_hex-long", changed_at(baseline, ("roots", 1, "after_hex"), baseline["roots"][1]["after_hex"] + "00")))
    overlap = deepcopy(baseline)
    overlap["roots"][1]["allocation_address"] = overlap["roots"][0]["allocation_address"]
    overlap["roots"][1]["address"] = overlap["roots"][0]["address"]
    mutations.append(("overlapping-whole-allocations", overlap))
    overflow = deepcopy(baseline)
    overflow["roots"][1]["allocation_address"] = MASK - 39
    overflow["roots"][1]["address"] = MASK
    mutations.append(("allocation-span-overflows-u64", overflow))
    assert len(mutations) == 78
    return mutations


def synthetic_mutations(baseline):
    mutations = []
    mutations.append(("record-list", []))
    mutations.append(("record-extra", {**baseline, "extra": 0}))
    mutations.append(("kind-int", changed_at(baseline, ("kind",), 0)))
    mutations.append(("id-value", changed_at(baseline, ("id",), "corrupt")))
    mutations.append(("entry-value", changed_at(baseline, ("entry",), "wrong_export")))
    mutations.append(("offset-bool", changed_at(baseline, ("offset",), True)))
    mutations.append(("offset-float", changed_at(baseline, ("offset",), float(baseline["offset"]))))
    mutations.append(("offset-value", changed_at(baseline, ("offset",), 0)))
    mutations.append(("capture-int", changed_at(baseline, ("captured_hex",), 0)))
    mutations.append(("capture-short", changed_at(baseline, ("captured_hex",), baseline["captured_hex"][:-2])))
    mutations.append(("output-bool", changed_at(baseline, ("output_index",), True)))
    mutations.append(("output-float", changed_at(baseline, ("output_index",), 1.0)))
    mutations.append(("output-value", changed_at(baseline, ("output_index",), 2)))
    mutations.append(("result-bool", changed_at(baseline, ("result",), False)))
    mutations.append(("result-float", changed_at(baseline, ("result",), 0.0)))
    mutations.append(("result-negative", changed_at(baseline, ("result",), -22)))
    mutations.append(("result-wide", changed_at(baseline, ("result",), 1 << 64)))
    mutations.append(("calls-bool", changed_at(baseline, ("machine_calls",), False)))
    mutations.append(("calls-float", changed_at(baseline, ("machine_calls",), 0.0)))
    mutations.append(("calls-nonzero", changed_at(baseline, ("machine_calls",), 1)))
    mutations.append(("roots-object", changed_at(baseline, ("roots",), {})))
    mutations.append(("roots-string", changed_at(baseline, ("roots",), "")))
    mutations.append(("roots-short", changed_at(baseline, ("roots",), baseline["roots"][:-1])))
    mutations.append(("roots-reverse", changed_at(baseline, ("roots",), list(reversed(baseline["roots"])))))
    mutations.append(("raw_nbits-bool", changed_at(baseline, ("raw_nbits",), True)))
    mutations.append(("raw_nbits-float", changed_at(baseline, ("raw_nbits",), float(baseline["raw_nbits"]))))
    mutations.append(("raw_nbits-masked", changed_at(baseline, ("raw_nbits",), baseline["raw_nbits"] & 0xFFFFFFFF)))
    mutations.append(("raw_nbits-negative", changed_at(baseline, ("raw_nbits",), -1)))
    mutations.append(("raw_nbits-wide", changed_at(baseline, ("raw_nbits",), 1 << 64)))
    mutations.append(("root-0-object-list", changed_at(baseline, ("roots", 0), [])))
    mutations.append(("root-0-extra", changed_at(baseline, ("roots", 0), {**baseline["roots"][0], "extra": 0})))
    mutations.append(("root-0-index-bool", changed_at(baseline, ("roots", 0, "index"), bool(baseline["roots"][0]["index"]))))
    mutations.append(("root-0-index-float", changed_at(baseline, ("roots", 0, "index"), float(baseline["roots"][0]["index"]))))
    mutations.append(("root-0-index-wrong", changed_at(baseline, ("roots", 0, "index"), -1)))
    mutations.append(("root-0-view_offset-bool", changed_at(baseline, ("roots", 0, "view_offset"), True)))
    mutations.append(("root-0-view_offset-float", changed_at(baseline, ("roots", 0, "view_offset"), float(baseline["roots"][0]["view_offset"]))))
    mutations.append(("root-0-view_offset-wrong", changed_at(baseline, ("roots", 0, "view_offset"), 38)))
    mutations.append(("root-0-length-bool", changed_at(baseline, ("roots", 0, "length"), True)))
    mutations.append(("root-0-length-float", changed_at(baseline, ("roots", 0, "length"), float(baseline["roots"][0]["length"]))))
    mutations.append(("root-0-length-wrong", changed_at(baseline, ("roots", 0, "length"), -1)))
    mutations.append(("root-0-before_hex-int", changed_at(baseline, ("roots", 0, "before_hex"), 0)))
    mutations.append(("root-0-after_hex-int", changed_at(baseline, ("roots", 0, "after_hex"), 0)))
    mutations.append(("root-0-before_hex-short", changed_at(baseline, ("roots", 0, "before_hex"), baseline["roots"][0]["before_hex"][:-2])))
    mutations.append(("root-0-after_hex-long", changed_at(baseline, ("roots", 0, "after_hex"), baseline["roots"][0]["after_hex"] + "00")))
    mutations.append(("root-1-object-list", changed_at(baseline, ("roots", 1), [])))
    mutations.append(("root-1-extra", changed_at(baseline, ("roots", 1), {**baseline["roots"][1], "extra": 0})))
    mutations.append(("root-1-index-bool", changed_at(baseline, ("roots", 1, "index"), bool(baseline["roots"][1]["index"]))))
    mutations.append(("root-1-index-float", changed_at(baseline, ("roots", 1, "index"), float(baseline["roots"][1]["index"]))))
    mutations.append(("root-1-index-wrong", changed_at(baseline, ("roots", 1, "index"), -1)))
    mutations.append(("root-1-view_offset-bool", changed_at(baseline, ("roots", 1, "view_offset"), True)))
    mutations.append(("root-1-view_offset-float", changed_at(baseline, ("roots", 1, "view_offset"), float(baseline["roots"][1]["view_offset"]))))
    mutations.append(("root-1-view_offset-wrong", changed_at(baseline, ("roots", 1, "view_offset"), 38)))
    mutations.append(("root-1-length-bool", changed_at(baseline, ("roots", 1, "length"), True)))
    mutations.append(("root-1-length-float", changed_at(baseline, ("roots", 1, "length"), float(baseline["roots"][1]["length"]))))
    mutations.append(("root-1-length-wrong", changed_at(baseline, ("roots", 1, "length"), -1)))
    mutations.append(("root-1-before_hex-int", changed_at(baseline, ("roots", 1, "before_hex"), 0)))
    mutations.append(("root-1-after_hex-int", changed_at(baseline, ("roots", 1, "after_hex"), 0)))
    mutations.append(("root-1-before_hex-short", changed_at(baseline, ("roots", 1, "before_hex"), baseline["roots"][1]["before_hex"][:-2])))
    mutations.append(("root-1-after_hex-long", changed_at(baseline, ("roots", 1, "after_hex"), baseline["roots"][1]["after_hex"] + "00")))
    for index in (0, 1):
        for field, offset in (("before_hex", 0), ("after_hex", 39), ("after_hex", -1)):
            changed = deepcopy(baseline)
            complete = bytearray.fromhex(changed["roots"][index][field])
            complete[offset] ^= 1
            changed["roots"][index][field] = complete.hex()
            mutations.append((f"root-{index}-{field}-byte-{offset}", changed))
    assert len(mutations) == 65
    return mutations


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        # Original SOURCE20 remains data; only cases, oracle and adapter are imported.
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-arr64-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-arr64-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_arr64_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_arr64", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_exact_five_word_abi_and_compiler_caps(self):
        self.assertEqual(len(FROZEN_INPUTS), 66)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 69)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (4, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 4, "blocks": 48, "instructions": 278})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        for entry in abi["exports"]:
            self.assertEqual(entry["parameter_codes"], [6, 7, 1])
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (5, 1, 14, 1))
            width, direction = reference.ENTRIES[entry["name"]]
            self.assertEqual((entry["unsigned_long_bits"], entry["operation"]),
                             (width, direction + "_arr64"))
            self.assertEqual((entry["unsigned_int_bits"], entry["output_argument_index"]), (32, 1))
            self.assertEqual((entry["input_extent"], entry["output_extent"]),
                             (("ceil(nbits/64)*8", "ceil(nbits/W)*(W/8)") if direction == "from"
                              else ("ceil(nbits/W)*(W/8)", "ceil(nbits/64)*8")))
        self.assertEqual(abi["expected_metadata_bytes"], 1312)
        self.assertIs(abi["output"]["dynamic_bytes"], True)
        self.assertEqual(abi["output"]["output_argument_index"], 1)
        self.assertIn("Source/output roots are disjoint; overlap semantics are not modeled.",
                      abi["preconditions"])
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertIs(abi["failure_preserves_entire_output_root"], True)
        self.assertEqual((reference.MAX_CAPTURE_BYTES, reference.MAX_BITS), (4096, 32768))
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        self.assertEqual((abi["source_interpreter_bounds"]["instruction_fuel"],
                          abi["source_interpreter_bounds"]["block_fuel"]), (65536, 8192))
        self.assertEqual(abi["compiler_list_limits"], {
            "actual_max_physical": 9, "actual_max_typed": 7,
            "fixed_compiler_source_git_blob": "23502affa36632f440ba2b7fa624c87863a9b0b6",
            "physical_jump_arguments": 16, "physical_parameters": 16,
            "typed_jump_arguments": 16, "typed_parameters": 16})
        self.assertEqual((abi["exact_cost"]["max_instructions32"],
                          abi["exact_cost"]["max_instructions64"],
                          abi["exact_cost"]["max_blocks"]), (20536, 20531, 4104))
        original = ast.parse(self.raw["tests/test_linux_bitmap_arr64_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (4, 1312, 1))
        self.assertEqual(self.native["expected_records"](self.subject), [
            [name, 2, [6, 7, 1], 1, 14, 5, 0, 1] for name in adapter.EXPORTS])
        # Text-only typed signatures; this does not run the original parser or VM.
        hia = self.raw[abi["source"]].decode()
        block_rows, edge_rows = [], []
        for function in hia.split("\nfn ")[1:]:
            symbols = dict(re.findall(
                r"\b([A-Za-z_]\w*):(readbuf|mutbuf|usize|u64|u8|bool)\b", function))
            blocks = {}
            for name, parameters in re.findall(r"^block (\w+)\(([^)]*)\)$", function, re.M):
                parameters = parameters.split(",") if parameters else []
                types = [parameter.rsplit(":", 1)[1] for parameter in parameters]
                blocks[name] = types
                block_rows.append((len(types), sum(2 if value in ("readbuf", "mutbuf")
                                                    else 1 for value in types)))
            for line in function.splitlines():
                if not line.lstrip().startswith(("branch ", "jump ")):
                    continue
                for target, arguments in re.findall(r"\b(\w+)\(([^()]*)\)", line):
                    args = arguments.split(",") if arguments else []
                    types = [symbols[arg] for arg in args]
                    self.assertEqual(types, blocks[target])
                    edge_rows.append((len(types), sum(2 if value in ("readbuf", "mutbuf")
                                                       else 1 for value in types)))
        self.assertEqual(len(block_rows), 48)
        self.assertEqual(len(edge_rows), 80)
        for rows in (block_rows, edge_rows):
            self.assertEqual((max(count for count, _ in rows),
                              max(words for _, words in rows)), (7, 9))
            self.assertTrue(all(count <= 16 and words <= 16 for count, words in rows))
        for code in (False, 0, 5, 8):
            bad = deepcopy(abi)
            bad["exports"][0]["parameter_codes"][0] = code
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
        bad = deepcopy(abi)
        bad["exports"][0]["scalar_register_words"] = 6
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_all_original_fields_full_count_carrier_and_order(self):
        self.assertEqual(len(self.original), 2784)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 2784)
        for original, case in zip(self.original, self.cases):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual({key: case[key] for key in original}, original)
            self.assertEqual(case["id"], original["label"])
            self.assertEqual(case["entry"], original["entry"])
            self.assertEqual(case["origin"], "original-bitmap-arr64-source-corpus")
            self.assertIs(type(case["output_index"]), int)
            self.assertEqual(case["output_index"], 1)
            self.assertEqual(case["args"], original["arguments"])
            self.assertIs(type(case["args"][0]), bytes)
            self.assertIs(type(case["args"][1]), bytearray)
            self.assertIs(type(case["args"][2]), int)
            self.assertEqual(len(case["args"]), 3)
            self.assertIsNot(case["arguments"][1], case["args"][1])
            self.assertIsNot(original["arguments"][1], case["args"][1])
        self.assertEqual(Counter(case["entry"] for case in self.cases),
                         {name: 696 for name in adapter.EXPORTS})
        self.assertTrue(any(case["args"][2] > (1 << 32) for case in self.cases))
        for index in (0, 1):
            for length in (0, 4096, 4097):
                self.assertTrue(any(len(case["args"][index]) == length for case in self.cases))

    def test_03_original_oracle_full_result_and_independent_ownership(self):
        for original, case in zip(self.original, self.cases):
            before = deepcopy(case)
            args = original["arguments"]
            expected = reference.expected(original["entry"], args[0], bytes(args[1]), args[2])
            got, roots = adapter.expected(case)
            self.assertIs(type(got), int)
            self.assertEqual(got, expected["return"])
            self.assertEqual(roots, (args[0], bytearray(expected["output"]), args[2]))
            self.assertIsNot(roots[1], case["args"][1])
            self.assertEqual(case, before)
            if got == reference.EINVAL:
                self.assertEqual(bytes(roots[1]), bytes(args[1]))

    def test_04_full_eight_offset_synthetic_matrix(self):
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(OBSERVATIONS, [])
        statuses, exports, span = Counter(), Counter(), 0
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                exports[case["entry"]] += 1
                span += sum(len(bytes.fromhex(root["after_hex"])) for root in observation["roots"])
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 22272)
        self.assertEqual(statuses, {0: 8128, reference.EINVAL: 14144})
        self.assertEqual(exports, {entry: 5568 for entry in adapter.EXPORTS})
        self.assertEqual(span, 15928352)
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))

    def test_05_all_original_nine_field_literals_with_both_extents(self):
        source = self.raw["tests/fixtures/linux_bitmap_arr64_v1/literal-goldens.py.txt"].decode()
        facts = literal(source, "LITERALS")
        self.assertIs(type(facts), tuple)
        self.assertEqual(len(facts), 128)
        self.assertEqual(len({(fact[1], fact[0]) for fact in facts}), 128)
        self.assertEqual(Counter(fact[1] for fact in facts), {entry: 32 for entry in adapter.EXPORTS})
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        refusals = 0
        refusal_entries, refusal_kinds = Counter(), Counter()
        for fact in facts:
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 9)
            label, entry, captured_hex, initial_hex, count, status, expected_hex, input_required, required = fact
            self.assertTrue(all(type(value) is str for value in
                                (label, entry, captured_hex, initial_hex, expected_hex)))
            self.assertTrue(all(type(value) is int for value in (count, status)))
            self.assertTrue(required is None or type(required) is int)
            self.assertTrue(input_required is None or type(input_required) is int)
            captured, initial, final = map(bytes.fromhex, (captured_hex, initial_hex, expected_hex))
            # Independent per-bit reconstruction of every complete literal dictionary.
            width, direction = reference.ENTRIES[entry]
            normalized = count & 0xFFFFFFFF
            array_extent = ((normalized + 63) // 64) * 8
            bitmap_extent = ((normalized + width - 1) // width) * (width // 8)
            source_extent, destination_extent = ((array_extent, bitmap_extent)
                if direction == "from" else (bitmap_extent, array_extent))
            admitted = (len(initial) <= 4096 and len(captured) <= 4096 and
                        (normalized == 0 or
                         (normalized <= 32768 and destination_extent <= len(initial) and
                          source_extent <= len(captured))))
            if admitted:
                independent = bytearray(initial)
                independent[:destination_extent] = bytes(destination_extent)
                for bit in range(normalized):
                    if captured[bit // 8] & (1 << (bit % 8)):
                        independent[bit // 8] |= 1 << (bit % 8)
                self.assertEqual((status, final, input_required, required),
                                 (0, bytes(independent), source_extent, destination_extent))
            else:
                self.assertEqual((status, final, input_required, required),
                                 (reference.EINVAL, initial, None, None))
            case = row(entry, captured, count, initial, label="literal/" + entry + "/" + label)
            expected = reference.expected(entry, captured, initial, count)
            self.assertEqual(expected, {"return": status, "output": final,
                                        "required_bytes": required,
                                        "input_required_bytes": input_required})
            got, roots = adapter.expected(case)
            self.assertEqual((got, bytes(roots[1])), (status, final))
            self.assertEqual(roots[0], captured)
            self.assertEqual(roots[2], count)
            if status == reference.EINVAL:
                refusals += 1
                refusal_entries[entry] += 1
                refusal_kinds["bounded-count" if normalized > 32768 else "short-buffer"] += 1
                self.assertIsNone(required)
                self.assertIsNone(input_required)
                self.assertEqual(final, initial)
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(refusals, 28)
        self.assertEqual(refusal_entries, dict(zip(adapter.EXPORTS, (6, 6, 8, 8))))
        self.assertEqual(refusal_kinds, {"short-buffer": 20, "bounded-count": 8})
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_06_low32_aliases_keep_the_complete_raw_u64_carrier(self):
        for entry, (width, direction) in reference.ENTRIES.items():
            captured = bytes((37 * index + 0x91) & 255 for index in range(64))
            initial = b"\xcd" * 67
            for count in (0, 1, 31, 32, 33, 63, 64, 65, 127):
                baseline = adapter.expected(row(entry, captured, count, initial))
                for high in (1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                    raw_count = count | high
                    case = row(entry, captured, raw_count, initial)
                    result, roots = adapter.expected(case)
                    self.assertEqual((result, bytes(roots[1])),
                                     (baseline[0], bytes(baseline[1][1])))
                    self.assertEqual(roots[0], captured)
                    self.assertEqual(roots[2], raw_count)
                    observation = native_observation(case, 7)
                    self.native["validate_observation"](case, 7, observation, self.subject)
                    changed = changed_at(observation, ("arguments", 2, "word"), count)
                    self.assertNotEqual(typed_value(changed), typed_value(observation))
                    with self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, changed, self.subject)
            for high in (1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                empty = row(entry, b"", high, initial)
                self.assertEqual(adapter.expected(empty), (0, empty["args"]))
            bad_count = row(entry, captured, MASK, initial)
            self.assertEqual(adapter.expected(bad_count), (reference.EINVAL, bad_count["args"]))

    def test_07_distinct_full_extents_zero_caps_and_independent_bit_copy(self):
        for entry, (width, direction) in reference.ENTRIES.items():
            for captured, count, initial in (
                    (b"", 0, b""), (b"", 1 << 63, b"\xcd" * 11),
                    (bytes(4096), 0xFFFFFFFF00000000, bytes(4096))):
                case = row(entry, captured, count, initial)
                self.assertEqual(adapter.expected(case), (0, case["args"]))
                self.assertEqual(check_synthetic(case, synthetic_observation(case, 0)), 0)
            for captured, initial in ((bytes(4097), b""), (b"", bytes(4097))):
                case = row(entry, captured, 0, initial)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            input_one, output_one = ((8, width // 8) if direction == "from" else (width // 8, 8))
            for length in range(input_one):
                case = row(entry, b"\xff" * length, 1, b"\xcd" * output_one)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            for length in range(output_one):
                case = row(entry, b"\xff" * input_one, 1, b"\xcd" * length)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            captured, initial = b"\xff" * input_one, b"\xcd" * (output_one + 3)
            case = row(entry, captured, 1, initial)
            result, roots = adapter.expected(case)
            self.assertEqual((result, bytes(roots[1])),
                             (0, b"\x01" + bytes(output_one - 1) + initial[output_one:]))
            self.assertEqual(roots[0], captured)
            for count in (1, 7, 31, 32, 33, 63, 64, 65, 127, 128, 129):
                array_extent = ((count + 63) // 64) * 8
                bitmap_extent = ((count + width - 1) // width) * (width // 8)
                input_extent, output_extent = ((array_extent, bitmap_extent)
                    if direction == "from" else (bitmap_extent, array_extent))
                captured = bytes((37 * index + 0x91) & 255 for index in range(input_extent + 3))
                initial = b"\xcd" * (output_extent + 5)
                # This per-bit oracle is independent of the frozen whole-integer model.
                # The complete destination starts at zero, including all padding bits.
                expected = bytearray(output_extent)
                for bit in range(count):
                    if captured[bit // 8] & (1 << (bit % 8)):
                        expected[bit // 8] |= 1 << (bit % 8)
                case = row(entry, captured, count, initial)
                result, roots = adapter.expected(case)
                self.assertEqual((result, bytes(roots[1])),
                                 (0, bytes(expected) + initial[output_extent:]))
                self.assertEqual(roots[0], captured)
                answer = reference.expected(entry, captured, initial, count)
                self.assertEqual((answer["input_required_bytes"], answer["required_bytes"]),
                                 (input_extent, output_extent))
                self.assertEqual(check_synthetic(case, synthetic_observation(case, 7)), 0)
                for source_length, output_length in (
                        (input_extent - 1, output_extent), (input_extent, output_extent - 1),
                        (input_extent, output_extent), (input_extent + 1, output_extent + 1)):
                    candidate = row(entry, captured[:source_length], count, initial[:output_length])
                    status, complete = adapter.expected(candidate)
                    if source_length < input_extent or output_length < output_extent:
                        self.assertEqual((status, complete), (reference.EINVAL, candidate["args"]))
                    else:
                        self.assertEqual(status, 0)
                        self.assertEqual(bytes(complete[1])[output_extent:],
                                         bytes(candidate["args"][1])[output_extent:])
            maximum = row(entry, b"\x80" * 4096, 32768, b"\xcd" * 4096)
            result, roots = adapter.expected(maximum)
            self.assertEqual((result, bytes(roots[1])), (0, b"\x80" * 4096))
            too_many = row(entry, b"\xff" * 4096, 32769, b"\xcd" * 4096)
            self.assertEqual(adapter.expected(too_many), (reference.EINVAL, too_many["args"]))

    def test_08_every_refused_shape_keeps_both_complete_roots(self):
        for entry, (width, direction) in reference.ENTRIES.items():
            input_one, output_one = ((8, width // 8) if direction == "from" else (width // 8, 8))
            invalid = (
                (b"\xab" * (input_one - 1), 1, b"\xcd" * output_one),
                (b"\xab" * input_one, 1, b"\xcd" * (output_one - 1)),
                (b"\xab" * input_one, MASK, b"\xcd" * (output_one + 3)),
                (b"\xab" * input_one, 32769, b"\xcd" * (output_one + 3)),
                (b"\xab" * 4097, 0, b"\xcd" * (output_one + 3)),
                (b"", 0, b"\xcd" * 4097),
                (b"", 1, b""),
            )
            for captured, count, initial in invalid:
                case = row(entry, captured, count, initial)
                before = deepcopy(case)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
                self.assertEqual(case, before)
                observation = synthetic_observation(case, 1)
                self.assertEqual(check_synthetic(case, observation), reference.EINVAL)
                self.assertTrue(all(root["before_hex"] == root["after_hex"]
                                    for root in observation["roots"]))

    def test_09_clone_ownership_and_strict_count_carrier(self):
        shared = bytearray(b"\x10abcdefg")
        args = (memoryview(shared), memoryview(shared), (1 << 63) | 1)
        cloned, before = adapter.clone_args(args), bytes(shared)
        self.assertEqual(cloned, (before, bytearray(before), args[2]))
        shared[:] = b"x" * len(shared)
        self.assertEqual(cloned[0], before)
        self.assertEqual(bytes(cloned[1]), before)
        cloned[1][0] ^= 1
        self.assertEqual(cloned[0], before)
        for bad in (False, True, -1, 1 << 64, 0.0, 1.0, "8", None):
            with self.subTest(value=repr(bad)), self.assertRaises(ValueError):
                adapter.clone_args((bytes(4), bytes(8), bad))
        invalid_views = ("bytes", [1, 2], 3, None,
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            for index in (0, 1):
                args = [bytes(4), bytes(8), 1]
                args[index] = bad
                with self.subTest(index=index, kind=type(bad).__name__), self.assertRaises(ValueError):
                    adapter.clone_args(args)
        for args in (None, (), (b"", b""), (b"", b"", 8, 0),
                     {0: b"", 1: b"", 2: 8}):
            with self.assertRaises(ValueError):
                adapter.clone_args(args)
        self.assertEqual(adapter.clone_args((bytes(4097), b"", MASK)),
                         (bytes(4097), bytearray(), MASK))

    def test_10_malformed_oracle_records_cannot_publish(self):
        entry = adapter.EXPORTS[0]
        good = row(entry, b"\x81" + bytes(7), 1, b"\xcd" * 7)
        for replacement in (None, (), {"entry": "other", "output_index": 1, "args": good["args"]},
                            {**good, "entry": 0}, {**good, "entry": []},
                            {**good, "output_index": True}, {**good, "output_index": 1.0},
                            {**good, "output_index": 2}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        complete = b"\x01\0\0\0" + b"\xcd" * 3
        valid = {"return": 0, "output": complete, "required_bytes": 4, "input_required_bytes": 8}
        invalid = [None, (), {"return": 0}, {**valid, "extra": 0},
                   {key: value for key, value in valid.items() if key != "input_required_bytes"}]
        invalid += [{**valid, "return": value} for value in (False, 0.0, -22, 1 << 64, 1, 2)]
        invalid += [{**valid, "output": value} for value in (
            bytearray(complete), complete[:-1], complete + b"\0",
            complete[:4] + b"\0" * 3, b"\x81\0\0\0" + b"\xcd" * 3)]
        for field, wanted in (("required_bytes", 4), ("input_required_bytes", 8)):
            invalid += [{**valid, field: value}
                        for value in (False, float(wanted), -1, 0, 12, None)]
        invalid += [{"return": reference.EINVAL, "output": complete,
                     "required_bytes": None, "input_required_bytes": None},
                    {"return": reference.EINVAL, "output": b"\xcd" * 7,
                     "required_bytes": 0, "input_required_bytes": None},
                    {"return": reference.EINVAL, "output": b"\xcd" * 7,
                     "required_bytes": None, "input_required_bytes": None}]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "expected", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(good, before)
        too_short = row(entry, b"\xab", 1, b"\xcd" * 7)
        with mock.patch.object(reference, "expected", return_value=valid):
            with self.assertRaises(ValueError):
                adapter.expected(too_short)
        for entry, (width, direction) in reference.ENTRIES.items():
            input_one, output_one = ((8, width // 8) if direction == "from" else (width // 8, 8))
            case = row(entry, b"\xab" * input_one, 1, b"\xcd" * (output_one + 3))
            answer = reference.expected(entry, case["args"][0], bytes(case["args"][1]), case["args"][2])
            wrong = b"\x81" + bytes(output_one - 1) + b"\xcd" * 3
            with mock.patch.object(reference, "expected", return_value={**answer, "output": wrong}):
                with self.assertRaises(ValueError):
                    adapter.expected(case)
            if input_one != output_one:
                swapped = {**answer, "required_bytes": input_one, "input_required_bytes": output_one}
                with mock.patch.object(reference, "expected", return_value=swapped):
                    with self.assertRaises(ValueError):
                        adapter.expected(case)
            refused = row(entry, b"", 1, b"\xcd" * (output_one + 3))
            failure = reference.expected(entry, b"", bytes(refused["args"][1]), 1)
            for altered in ({**failure, "required_bytes": 0}, {**failure, "input_required_bytes": 0},
                            {**failure, "output": b"\0" * (output_one + 3)}):
                with mock.patch.object(reference, "expected", return_value=altered):
                    with self.assertRaises(ValueError):
                        adapter.expected(refused)
            empty = row(entry, b"", 1 << 63, b"\xcd" * 3)
            zero = {"return": 0, "output": b"\xcd" * 3, "required_bytes": 0, "input_required_bytes": 0}
            for altered in (
                    {**zero, "return": 1}, {**zero, "output": b"\0" * 3},
                    {**zero, "required_bytes": output_one},
                    {**zero, "input_required_bytes": input_one},
                    {**zero, "required_bytes": False}, {**zero, "input_required_bytes": 0.0}):
                with mock.patch.object(reference, "expected", return_value=altered):
                    with self.assertRaises(ValueError):
                        adapter.expected(empty)
        with mock.patch.object(reference, "expected", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(good, before)

    def test_11_original_author_literals_and_exact_linux_lock_unchanged(self):
        lock_path = "compatibility/native-linux-bitmap-arr64-v1-linux-source-lock.json"
        self.assertEqual(set(self.lock), {"commit", "definitions", "exact_source_notes", "files",
                                         "repository", "schema", "scope", "selected_functions"})
        self.assertEqual(self.lock["repository"], "https://github.com/gregkh/linux")
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-arr64-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_arr64_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.ENTRIES), adapter.EXPORTS)

    def test_12_complete_forty_pins_and_twenty_nine_linux_files(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 40)
        self.assertEqual(len({pin["path"] for pin in pins}), 40)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 29)
        self.assertEqual(len(self.lock["files"]), 29)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(set(item), {"bytes", "sha256", "git_blob", "mode",
                                         "local_path", "upstream_path"})
            self.assertEqual(item["local_path"],
                             "tests/linux_reference/bitmap_arr64_locked/" + item["upstream_path"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        self.assertEqual(len(self.lock["definitions"]), 32)
        for definition in self.lock["definitions"]:
            self.assertEqual(set(definition), {"bytes", "first_line", "git_blob", "mode",
                                               "sha256", "text", "upstream_path"})
            self.assertIs(type(definition["first_line"]), int)
            self.assertGreater(definition["first_line"], 0)
            raw = definition["text"].encode()
            self.assertEqual(len(raw), definition["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), definition["sha256"])
            self.assertEqual(git_blob(raw), definition["git_blob"])
            self.assertEqual(definition["mode"], 420)
            complete = self.raw["tests/linux_reference/bitmap_arr64_locked/" +
                                definition["upstream_path"]].decode()
            offset = sum(len(line) for line in complete.splitlines(keepends=True)[
                         :definition["first_line"] - 1])
            self.assertEqual(complete[offset:offset + len(definition["text"])], definition["text"])
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_arr64"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The bounded outer supplies TMPDIR within its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-arr64-pin-",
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
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        self.assertEqual(apply_edits(parent, proposal["edits"]), candidate)
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 27)
        self.assertNotIn("bitmap_arr64", old_components)
        self.assertEqual(new_components.pop("bitmap_arr64"), "linux_bitmap_arr64_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_arr64"),
                         ("linux_bitmap_arr64_native_cases", "linux_bitmap_arr64_native_cases"))
        self.assertEqual(new_corpus, old_corpus)
        old_functions, new_functions = functions(parent), functions(candidate)
        self.assertEqual(set(old_functions), set(new_functions))
        unchanged = set(old_functions) - {"source_paths", "campaign_alignments"}
        self.assertEqual(len(unchanged), 36)
        self.assertEqual(set(proposal["unchanged_functions"]), unchanged)
        for name in unchanged:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for text in (parent, candidate):
            tree = ast.parse(text)
            guard_nodes = [node for node in tree.body
                           if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
            self.assertEqual(len(guard_nodes), 1)
            if text == parent:
                old_guard = ast.get_source_segment(text, guard_nodes[0])
            else:
                self.assertEqual(ast.get_source_segment(text, guard_nodes[0]), old_guard)
        self.assertIn('if subject["name"] == "bitmap_arr64":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        count = 0
        for entry, (width, direction) in reference.ENTRIES.items():
            case = row(entry, b"\xab" * 16, 1, b"\xcd" * 11)
            for alignment in range(8):
                observation = native_observation(case, alignment)
                total = self.native["validate_observation"](case, alignment, observation, self.subject)
                self.assertEqual(total, sum(64 + alignment + len(case["args"][index])
                                            for index in (0, 1)))
                self.assertEqual(observation["arguments"],
                                 self.native["encoded_arguments"](case["args"]))
                count += 1
        self.assertEqual(count, 32)

    def test_15_synthetic_and_current_generic_json_refusals(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        case = row(adapter.EXPORTS[0], b"\xab" * 16, (1 << 63) | 1)
        baseline = synthetic_observation(case, 7)
        self.assertEqual(check_synthetic(case, baseline), 0)
        mutants = synthetic_mutations(baseline)
        self.assertEqual(len(mutants), 65)
        for name, changed in mutants:
            self.assertNotEqual(typed_value(changed), typed_value(baseline))
            with self.subTest(name=name), self.assertRaises(AssertionError):
                check_synthetic(case, changed)
            REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                         "before": baseline, "mutation": changed,
                                         "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 65)
        for entry in adapter.EXPORTS:
            for count in (0, 1):
                case = row(entry, b"\xab" * 16, count, b"\xcd" * 11,
                           label=f"json-types/{entry}/{count}")
                baseline = native_observation(case, 7)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 78)
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, count=count, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 624)

    def test_16_complete_adapter_and_controls_inverses_and_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_bitmap_arr32_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 7)
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_bitmap_arr32_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(len(controls_proof["edits"]), 6)
        self.assertEqual(len(controls_proof["unchanged_helpers"]), 12)
        self.assertEqual(identity(controls_parent.encode()), controls_proof["parent_identity"])
        self.assertEqual(identity(controls.encode()), controls_proof["current_identity"])
        self.assertEqual(apply_edits(controls_parent, controls_proof["edits"]), controls)
        self.assertEqual(apply_edits(controls, controls_proof["edits"], reverse=True), controls_parent)
        old_functions, new_functions = functions(controls_parent), functions(controls)
        for name in controls_proof["unchanged_helpers"]:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for text, expected in (
                (self.adapter_source, {"__future__", "hashlib", "json", "pathlib", "stat",
                                       "linux_bitmap_arr64_v1_cases", "linux_bitmap_arr64_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_arr64_native_cases", "linux_bitmap_arr64_v1_cases",
                            "linux_bitmap_arr64_v1_reference"})):
            imports = set()
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    imports.update(item.name for item in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
            self.assertEqual(imports, expected)
        own_tree = ast.parse(controls)
        own_methods = [node.name for node in ast.walk(own_tree)
                       if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(own_methods), 16)
        self.assertEqual(len(set(own_methods)), 16)
        self.assertEqual(adapter.COMPONENT, "bitmap_arr64")
        self.assertEqual(adapter.EXPORTS, tuple(reference.ENTRIES))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("22,272", "2,784", "1,312", "40 author", "29 are",
                       "BUILD/HOST/SAVED", "remain unexecuted", "69-file"):
            self.assertIn(phrase, doc)

if __name__ == "__main__":
    unittest.main()
