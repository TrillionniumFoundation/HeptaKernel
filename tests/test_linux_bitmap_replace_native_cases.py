#!/usr/bin/env python3
"""Pure data/ABI controls for the bounded one-arena bitmap-replace ordinary adapter.

The complete SOURCE20/typed VM stay immutable source data. Only this adapter,
the original corpus and the independent original reference are imported.
Named existing pure validators are copied from fixed ASTs; no compiler,
loader, ctypes, source VM, machine allocation or native call is executed.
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
import linux_bitmap_replace_native_cases as adapter
import linux_bitmap_replace_v1_cases as source_cases
import linux_bitmap_replace_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_replace_native_adapter/"
DOC = "docs/native-linux-bitmap-replace-native-adapter.md"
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
    "path": "compatibility/native-linux-bitmap-replace-v1-abi.json",
    "bytes": 6844,
    "sha256": "3fb8ee061efd9add1d28cd21672374e9f7bf7221aa1ab1e55ac599c7cba45ed2",
    "git_blob": "4be926513ce02d93d26c6af709579346b62bac72",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json",
    "bytes": 14542,
    "sha256": "8e9f4a795f82dec3bfdaef5f789522cebbd0426b915d2bb716823f8e3e30cc17",
    "git_blob": "6e5a226c08698a17bb9b1807d564dc183d3ef93e",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-replace-native-adapter.md",
    "bytes": 5824,
    "sha256": "f5fb7307245a7985e0012ab4416a2bcd172fb31ce29559549e65979cd3a7f9f8",
    "git_blob": "2fdee996933ea09c1378517307a63f8d63768afa",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-replace-v1.md",
    "bytes": 11608,
    "sha256": "c70b8fe54d8c0b2e0c7a517a3548ad146171457dec1a427afc5796c2f730137a",
    "git_blob": "9db74da0a12b4da118fa8e739384eea79225e9cc",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_replace_v1.hepta",
    "bytes": 24574,
    "sha256": "c20b50cbf8027a48bcfe6097a41cb3ac63b4b7a8c9d77a172cf5592997038120",
    "git_blob": "e3fa80f234e1491eb87803385f0aa121d4a7d5a9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_native_adapter/adapter-whole-inverse.json",
    "bytes": 33610,
    "sha256": "9afbc3019c70abad4ee289443e72f36381623e37c699e6881d1cf0e50041e558",
    "git_blob": "305630a86afd0b614cbc77807b42069266b15b60",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_native_adapter/linux_bitmap_cut_native_cases.py.txt",
    "bytes": 14771,
    "sha256": "a6d181a561b0e34240480170c63a37bdc33d327a2d76898b1d6dea11df237bb7",
    "git_blob": "fc66908038c8c499a84a84dacabbdd454c33d3b9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_native_adapter/linux_time64_native.private.py.txt",
    "bytes": 57152,
    "sha256": "27cb615645d1ea207c0fa03f41f63d7d094c6cb2b8774d36c379029cdc250c4a",
    "git_blob": "e133b46a981f991e7be644e0f950374f3d6d2eb8",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_native_adapter/linux_time64_native.shared27.py.txt",
    "bytes": 56783,
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c",
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_native_adapter/private-runner-proposal.json",
    "bytes": 6747,
    "sha256": "5b46e9aff4b0dea086d298c9a84f7fcc3b09f493e0b0fa266acc8d61519d461b",
    "git_blob": "18d8203bb9cb158df8aac7e8f936fc796adfc884",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_native_adapter/test_linux_bitmap_cut_native_cases.py.txt",
    "bytes": 76868,
    "sha256": "d6c43b110fd4820572a6d0a92c481f5aee3ead23d02506e5e921661114001542",
    "git_blob": "d75e5df7723da393fcb647588a8a2c34a38ac919",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/author-whole-inverse.json",
    "bytes": 200640,
    "sha256": "2e4c6b8dc3da3fd383b5a9c95d569e2c4432b326c7189a72ca2607e445bc5623",
    "git_blob": "a3d947826a5e34e83e6e82da20ed9dc82bd20f85",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_replace_v1/controls-whole-inverse.json",
    "bytes": 110696,
    "sha256": "8dd2e1359f5a3af8443cbbff757468f283ed7c5d03f3db8ac2ad6c1f2d2f4075",
    "git_blob": "8b77c83cceb71cea863f32c4989ab65f25e1664b",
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
    "path": "tests/linux_bitmap_replace_v1_cases.py",
    "bytes": 4560,
    "sha256": "20fea15258665ecd8e4af83039c0dc6bec06ab5eb0561c46e66fafd17bc718f5",
    "git_blob": "26081541586b10ec4ba24c3fb32dea1fcab597ea",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_replace_v1_reference.py",
    "bytes": 3589,
    "sha256": "1346fd7b3258af4d543d95f52ef2907fc59d1b1d5cbca84f1c59244fe83f8311",
    "git_blob": "64eb724306bd79fe76623bdab03bf434ca9d52e0",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_replace_v1_text.py",
    "bytes": 18669,
    "sha256": "20db8cc1afadcb6b8217edd54f70cb0bf6ce535475ee711143c0a510f7f2ddcc",
    "git_blob": "76d3c4f72a41ad52e4b5af2cdd8402fb6040bab8",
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
  },
  {
    "path": "tests/test_linux_bitmap_replace_v1.py",
    "bytes": 57597,
    "sha256": "0754c31a26ad4cc8782681bed53653d3f148cdca365022ccf984410b8bfe9e8c",
    "git_blob": "f5151cfaba8cade3cb21a3a72d2536fa5a746506",
    "mode": 420
  },
  {
    "path": "tools/author_linux_bitmap_replace_v1.py",
    "bytes": 79034,
    "sha256": "9b96e5e1cd70e6eb2769a62f621742e65075e24cd425abb6d6323389fc81c21d",
    "git_blob": "38f554dbd17481166e55a6d3c2f39da5d6a3b728",
    "mode": 420
  }
]'''))
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_replace_native_cases.py",
    "tests/test_linux_bitmap_replace_native_cases.py",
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


def changed_at(original, path, value):
    changed = deepcopy(original)
    target = changed
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return changed


def row(entry, arena, packed_dst_old, packed_new_mask, nbits, label="independent"):
    return {"id": label, "entry": entry, "output_index": 0,
            "args": adapter.clone_args((arena, packed_dst_old, packed_new_mask, nbits))}


def bit_expected(entry, initial, packed_dst_old, packed_new_mask, raw_nbits):
    """Independent bit-selection model with a complete per-word read barrier."""
    width = 32 if entry == "native_linux_bitmap_replace32_v1" else 64
    assert entry in ("native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1")
    before = bytes(initial)
    count = raw_nbits % (1 << 32)
    if len(before) > 16384:
        return reference.EINVAL, before
    if count == 0:
        return 0, before
    if count > 32768:
        return reference.EINVAL, before
    unit = width // 8
    extent = ((count + width - 1) // width) * unit
    destination, old = packed_dst_old % (1 << 32), packed_dst_old // (1 << 32)
    new, mask = packed_new_mask % (1 << 32), packed_new_mask // (1 << 32)
    for offset in (destination, old, new, mask):
        if offset > len(before) or extent > len(before) - offset:
            return reference.EINVAL, before
    result = bytearray(before)
    for relative in range(0, extent, unit):
        pending = []
        for index in range(unit):
            value = 0
            for bit in range(8):
                wanted = new if (result[mask + relative + index] >> bit) & 1 else old
                value += ((result[wanted + relative + index] >> bit) & 1) * (1 << bit)
            pending.append(value)
        # All RHS bits of this word are fixed before any byte is stored.
        for index, value in enumerate(pending):
            result[destination + relative + index] = value
    return 0, bytes(result)


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    before, after = bytes(args[0]), bytes(expected[0])
    root = {"index": 0, "view_offset": 32 + alignment, "length": len(before),
            "before_hex": (prefix + before + suffix).hex(),
            "after_hex": (prefix + after + suffix).hex()}
    return {"kind": "synthetic-adapter-data", "id": case["id"],
            "entry": case["entry"], "offset": alignment,
            "packed_dst_old": args[1], "packed_new_mask": args[2],
            "raw_nbits": args[3], "arena_hex": before.hex(), "output_index": 0,
            "result": status, "roots": [root], "machine_calls": 0}


def check_synthetic(case, observation):
    """Check every arena/guard byte and exact raw-word/container JSON types."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "packed_dst_old",
                                "packed_new_mask", "raw_nbits", "arena_hex",
                                "output_index", "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    for field, index in (("packed_dst_old", 1), ("packed_new_mask", 2), ("raw_nbits", 3)):
        assert type(observation[field]) is int and 0 <= observation[field] <= MASK
        assert observation[field] == args[index]
    assert type(observation["arena_hex"]) is str
    assert observation["arena_hex"] == bytes(args[0]).hex()
    assert type(observation["output_index"]) is int and observation["output_index"] == 0
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    status, after = reference.expected(case["entry"], args[0], *args[1:])
    assert type(observation["result"]) is int and observation["result"] == status
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 1
    root = roots[0]
    assert type(root) is dict and set(root) == {
        "index", "view_offset", "length", "before_hex", "after_hex"}
    assert type(root["index"]) is int and root["index"] == 0
    assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
    before = bytes(args[0])
    assert type(root["length"]) is int and root["length"] == len(before)
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    assert type(root["before_hex"]) is str and type(root["after_hex"]) is str
    assert root["before_hex"] == (prefix + before + suffix).hex()
    assert root["after_hex"] == (prefix + after + suffix).hex()
    return status


def native_observation(case, alignment):
    """Synthetic address tokens for data validation; no allocation or native call."""
    status, after = reference.expected(case["entry"], case["args"][0], *case["args"][1:])
    before = bytes(case["args"][0])
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    allocation = 0x400000
    root = {"index": 0, "allocation_address": allocation,
            "address": allocation + len(prefix),
            "before_hex": (prefix + before + suffix).hex(),
            "after_hex": (prefix + after + suffix).hex()}
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": status,
            "arguments": [{"hex": before.hex()}] + [{"word": word} for word in case["args"][1:]],
            "roots": [root]}


def synthetic_mutations(baseline):
    mutations = [("record-list", []), ("record-null", None),
                 ("record-extra", {**baseline, "extra": 0}),
                 ("record-missing-roots", {k: v for k, v in baseline.items() if k != "roots"})]
    changes = [
        ("kind-int", ("kind",), 0), ("id-int", ("id",), 0),
        ("id-value", ("id",), "corrupt"), ("entry-int", ("entry",), 0),
        ("entry-value", ("entry",), "wrong_export"),
        ("offset-bool", ("offset",), True),
        ("offset-float", ("offset",), float(baseline["offset"])),
        ("offset-negative", ("offset",), -1), ("offset-range", ("offset",), 8),
        ("offset-value", ("offset",), 0)]
    for field in ("packed_dst_old", "packed_new_mask", "raw_nbits"):
        for suffix, value in (("bool", bool(baseline[field])),
                              ("float", float(baseline[field])),
                              ("masked", baseline[field] & 0xFFFFFFFF),
                              ("negative", -1), ("wide", 1 << 64)):
            changes.append((field + "-" + suffix, (field,), value))
    for suffix, value in (("int", 0), ("uppercase", baseline["arena_hex"].upper()),
                          ("short", baseline["arena_hex"][:-2]),
                          ("long", baseline["arena_hex"] + "00")):
        changes.append(("arena-" + suffix, ("arena_hex",), value))
    for suffix, value in (("bool", False), ("float", 0.0), ("value", 1)):
        changes.append(("output-" + suffix, ("output_index",), value))
    for suffix, value in (("bool", False), ("float", 0.0), ("negative", -1),
                          ("wide", 1 << 64), ("value", 1)):
        changes.append(("result-" + suffix, ("result",), value))
    for suffix, value in (("bool", False), ("float", 0.0), ("nonzero", 1)):
        changes.append(("calls-" + suffix, ("machine_calls",), value))
    for suffix, value in (("object", {}), ("string", ""), ("null", None),
                          ("empty", []), ("long", baseline["roots"] * 2)):
        changes.append(("roots-" + suffix, ("roots",), value))
    root = baseline["roots"][0]
    changes.extend([
        ("root-list", ("roots", 0), []),
        ("root-extra", ("roots", 0), {**root, "extra": 0}),
        ("root-missing-after", ("roots", 0), {k: v for k, v in root.items() if k != "after_hex"})])
    for field, wrong in (("index", 1), ("view_offset", 38), ("length", root["length"] + 1)):
        for suffix, value in (("bool", bool(root[field])), ("float", float(root[field])),
                              ("value", wrong)):
            changes.append((field + "-" + suffix, ("roots", 0, field), value))
    for field in ("before_hex", "after_hex"):
        for suffix, value in (("int", 0), ("uppercase", root[field].upper()),
                              ("short", root[field][:-2]), ("long", root[field] + "00")):
            changes.append((field + "-" + suffix, ("roots", 0, field), value))
    changes.append(("before-hex-whitespace", ("roots", 0, "before_hex"), " " + root["before_hex"]))
    mutations.extend((name, changed_at(baseline, path, value)) for name, path, value in changes)
    for field, offset in (("before_hex", 0), ("after_hex", 0),
                          ("after_hex", root["view_offset"]),
                          ("after_hex", root["view_offset"] + root["length"] - 1),
                          ("after_hex", -1)):
        changed = deepcopy(baseline)
        complete = bytearray.fromhex(changed["roots"][0][field])
        complete[offset] ^= 1
        changed["roots"][0][field] = complete.hex()
        mutations.append((f"{field}-byte-{offset}", changed))
    assert len(mutations) == 75
    return mutations


def native_mutations(baseline):
    mutations = [("observation-list", []), ("observation-null", None),
                 ("observation-extra", {**baseline, "extra": 0}),
                 ("observation-missing-roots", {k: v for k, v in baseline.items() if k != "roots"})]
    changes = [
        ("id-int", ("id",), 0), ("entry-int", ("entry",), 0),
        ("id-value", ("id",), "corrupt"), ("entry-value", ("entry",), "wrong_export")]
    for suffix, value in (("bool", False), ("float", float(baseline["alignment"])),
                          ("negative", -1), ("range", 8)):
        changes.append(("alignment-" + suffix, ("alignment",), value))
    for suffix, value in (("bool", False), ("float", float(baseline["result"])),
                          ("negative", -1), ("wide", 1 << 64), ("value", 1)):
        changes.append(("result-" + suffix, ("result",), value))
    for suffix, value in (("object", {}), ("null", None),
                          ("short", baseline["arguments"][:-1]),
                          ("long", baseline["arguments"] + [{}])):
        changes.append(("arguments-" + suffix, ("arguments",), value))
    for index in (1, 2, 3):
        word = baseline["arguments"][index]["word"]
        for suffix, value in (("bool", bool(word)), ("float", float(word)),
                              ("negative", -1), ("wide", 1 << 64)):
            changes.append((f"word-{index}-{suffix}", ("arguments", index, "word"), value))
        changes.extend([
            (f"word-{index}-extra", ("arguments", index),
             {**baseline["arguments"][index], "hex": ""}),
            (f"word-{index}-wrong-kind", ("arguments", index), {"hex": "00"})])
    raw_hex = baseline["arguments"][0]["hex"]
    for suffix, value in (("int", 0), ("uppercase", raw_hex.upper()),
                          ("short", raw_hex[:-2]), ("long", raw_hex + "00")):
        changes.append(("view-" + suffix, ("arguments", 0, "hex"), value))
    changes.extend([
        ("view-wrong-kind", ("arguments", 0), {"word": 0}),
        ("view-extra", ("arguments", 0), {**baseline["arguments"][0], "extra": 0})])
    for suffix, value in (("object", {}), ("string", ""), ("null", None),
                          ("empty", []), ("long", baseline["roots"] * 2)):
        changes.append(("roots-" + suffix, ("roots",), value))
    root = baseline["roots"][0]
    changes.extend([
        ("root-list", ("roots", 0), []),
        ("root-extra", ("roots", 0), {**root, "extra": 0}),
        ("root-missing-address", ("roots", 0), {k: v for k, v in root.items() if k != "address"})])
    for suffix, value in (("bool", False), ("float", 0.0), ("negative", -1), ("value", 1)):
        changes.append(("index-" + suffix, ("roots", 0, "index"), value))
    for suffix, value in (("bool", False), ("float", float(root["allocation_address"])),
                          ("zero", 0), ("negative", -1), ("wide", 1 << 64)):
        changes.append(("allocation-" + suffix, ("roots", 0, "allocation_address"), value))
    for suffix, value in (("bool", False), ("float", float(root["address"])),
                          ("value", root["address"] + 1)):
        changes.append(("address-" + suffix, ("roots", 0, "address"), value))
    for field in ("before_hex", "after_hex"):
        for suffix, value in (("int", 0), ("uppercase", root[field].upper()),
                              ("short", root[field][:-2]), ("long", root[field] + "00")):
            changes.append((field + "-" + suffix, ("roots", 0, field), value))
    mutations.extend((name, changed_at(baseline, path, value)) for name, path, value in changes)
    overflow = deepcopy(baseline)
    overflow["roots"][0]["allocation_address"] = MASK - 39
    overflow["roots"][0]["address"] = MASK
    mutations.append(("complete-allocation-overflows-u64", overflow))
    for field, offset in (("before_hex", 0), ("after_hex", 0),
                          ("after_hex", 39), ("after_hex", -1)):
        changed = deepcopy(baseline)
        complete = bytearray.fromhex(changed["roots"][0][field])
        complete[offset] ^= 1
        changed["roots"][0][field] = complete.hex()
        mutations.append((f"{field}-byte-{offset}", changed))
    assert len(mutations) == 78
    return mutations


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-replace-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_replace_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_replace", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_exact_source53_five_word_single_arena_abi_and_fixed_caps(self):
        self.assertEqual(len(FROZEN_INPUTS), 61)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 64)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (2, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 2, "blocks": 47, "instructions": 279})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        for entry in abi["exports"]:
            self.assertEqual(entry["parameter_codes"], [7, 1, 1, 1])
            self.assertEqual(entry["effects"], ["read", "write", "trap"])
            self.assertEqual(entry["parameters"], ["arena:mutbuf", "packed_dst_old:u64",
                                                  "packed_new_mask:u64", "raw_nbits:u64"])
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (5, 1, 14, 1))
            self.assertEqual((entry["unsigned_long_bits"], entry["unsigned_int_bits"],
                              entry["output_argument_index"]),
                             (reference.WIDTHS[entry["name"]], 32, 0))
        self.assertEqual(abi["input_domain"], {"arena_bytes_max": 16384,
                         "logical_prefix_bytes_max": 4096, "nbits_low32_max": 32768,
                         "roots": 1, "full_capture": True})
        self.assertEqual(abi["exact_cost"]["maximum_32"],
                         {"instructions": 55353, "blocks": 5135, "loads": 12288, "stores": 4096})
        self.assertEqual(abi["exact_cost"]["maximum_64"],
                         {"instructions": 54841, "blocks": 5135, "loads": 12288, "stores": 4096})
        self.assertEqual(abi["expected_metadata_bytes"], 672)
        self.assertIs(abi["output"]["dynamic_bytes"], True)
        self.assertIs(abi["output"]["in_place"], True)
        self.assertEqual(abi["output"]["roots"], 1)
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertIs(abi["failure_preserves_entire_output_root"], True)
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        bounds = abi["source_interpreter_bounds"]
        self.assertEqual((bounds["instruction_fuel"], bounds["block_fuel"],
                          bounds["blocks_per_function"]), (65536, 8192, 40))
        self.assertEqual((bounds["typed_parameters_per_block"],
                          bounds["physical_parameters_per_block"]), (16, 16))
        self.assertEqual((bounds["actual_max_typed_parameters"],
                          bounds["actual_max_physical_parameters"]), (15, 16))
        source = self.raw[abi["source"]]
        self.assertEqual(abi["source_identity"], {
            "bytes": len(source), "sha256": hashlib.sha256(source).hexdigest(),
            "git_blob": git_blob(source)})
        self.assertLessEqual(len(source), 65536)
        self.assertLessEqual(len(source.splitlines()), 1024)
        # Complete lexical block/edge lists check the fixed compiler's two caps.
        blocks, edges, types, function = {}, [], {}, None
        for line in source.decode().splitlines():
            if line.startswith("fn "):
                function = line.split("(", 1)[0][3:]
            elif line.startswith("block "):
                match = re.fullmatch(r"block ([A-Za-z_]\w*)\(([^()]*)\)", line)
                self.assertIsNotNone(match)
                pairs = [part.split(":") for part in match[2].split(",") if part]
                self.assertTrue(all(len(pair) == 2 for pair in pairs))
                types = dict(pairs)
                self.assertEqual(len(types), len(pairs))
                self.assertLessEqual(len(pairs), 16)
                self.assertLessEqual(sum(2 if kind in ("readbuf", "mutbuf") else 1
                                         for _, kind in pairs), 16)
                blocks[(function, match[1])] = tuple(kind for _, kind in pairs)
            elif line.startswith("  "):
                stripped = line.strip()
                if " = " in stripped:
                    target, instruction = stripped.split(" = ", 1)
                    if target == "_":
                        store = re.fullmatch(r"buffer.store\(([^()]*)\)", instruction)
                        self.assertIsNotNone(store)
                        names = store[1].split(",")
                        self.assertTrue(all(name in types for name in names))
                        self.assertEqual(tuple(types[name] for name in names),
                                         ("mutbuf", "usize", "u8"))
                    else:
                        name, kind = target.split(":")
                        self.assertNotIn(name, types)
                        types[name] = kind
                if stripped.startswith(("jump ", "branch ")):
                    for destination, arguments in re.findall(r"([A-Za-z_]\w*)\(([^()]*)\)", stripped):
                        names = tuple(value for value in arguments.split(",") if value)
                        self.assertTrue(all(name in types for name in names))
                        kinds = tuple(types[name] for name in names)
                        self.assertLessEqual(len(kinds), 16)
                        self.assertLessEqual(sum(2 if kind in ("readbuf", "mutbuf") else 1
                                                 for kind in kinds), 16)
                        edges.append(((function, destination), kinds))
        self.assertEqual(len(blocks), 47)
        self.assertEqual(Counter(name for name, _ in blocks),
                         Counter({adapter.EXPORTS[0]: 21, adapter.EXPORTS[1]: 26}))
        for destination, kinds in edges:
            self.assertEqual(kinds, blocks[destination])
        original = ast.parse(self.raw["tests/test_linux_bitmap_replace_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (2, 672, 1))
        self.assertEqual(self.native["expected_records"](self.subject), [
            [name, 2, [7, 1, 1, 1], 1, 14, 5, 0, 1] for name in adapter.EXPORTS])
        for code in (False, 0, 5, 8):
            bad = deepcopy(abi)
            bad["exports"][0]["parameter_codes"][0] = code
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
        bad = deepcopy(abi)
        bad["exports"][0]["scalar_register_words"] = 6
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_original_order_duplicates_packed_offsets_and_all_raw_words(self):
        self.assertEqual(len(self.original), 3328)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 3328)
        labels = Counter(case["label"] for case in self.cases)
        self.assertEqual(len(labels), 3328)
        self.assertTrue(all(count == 1 for count in labels.values()))
        for ordinal, (original, case) in enumerate(zip(self.original, self.cases)):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual({key: case[key] for key in original}, original)
            self.assertEqual(case["id"], "%06d/%s" % (ordinal, original["label"]))
            self.assertIs(type(case["source_ordinal"]), int)
            self.assertEqual(case["source_ordinal"], ordinal)
            self.assertEqual(case["origin"], "original-bitmap-replace-source-corpus")
            self.assertIs(type(case["output_index"]), int)
            self.assertEqual(case["output_index"], 0)
            self.assertEqual(case["args"], original["arguments"])
            self.assertIs(type(case["args"][0]), bytearray)
            self.assertTrue(all(type(value) is int for value in case["args"][1:]))
            self.assertIsNot(case["arguments"][0], case["args"][0])
            self.assertIsNot(original["arguments"][0], case["args"][0])
            self.assertIsNot(original["arguments"][0], case["arguments"][0])
            for packed in case["args"][1:3]:
                low, high = packed & 0xFFFFFFFF, packed >> 32
                self.assertEqual(low | (high << 32), packed)
        self.assertEqual(Counter(case["entry"] for case in self.cases),
                         Counter({name: 1664 for name in adapter.EXPORTS}))
        for index in (1, 2, 3):
            self.assertTrue(any(case["args"][index] > (1 << 32) for case in self.cases))
        for length in (0, 1, 3, 4, 7, 8, 15, 16, 31, 32, 64, 80, 96, 128, 4096, 4097, 16384, 16385):
            self.assertTrue(any(len(case["args"][0]) == length for case in self.cases))

    def test_03_independent_per_bit_complete_arena_oracle_and_clone_ownership(self):
        statuses = Counter()
        for original, case in zip(self.original, self.cases):
            before = deepcopy(case)
            args = original["arguments"]
            expected = reference.expected(original["entry"], args[0], *args[1:])
            self.assertEqual(bit_expected(original["entry"], args[0], *args[1:]), expected)
            got, roots = adapter.expected(case)
            self.assertIs(type(got), int)
            self.assertEqual((got, bytes(roots[0])), expected)
            self.assertEqual(roots[1:], args[1:])
            self.assertIsNot(roots[0], case["args"][0])
            self.assertEqual(case, before)
            if got:
                self.assertEqual(bytes(roots[0]), bytes(args[0]))
            statuses[(case["entry"], got)] += 1
        self.assertEqual(statuses, Counter({
            (adapter.EXPORTS[0], 0): 1482, (adapter.EXPORTS[0], reference.EINVAL): 182,
            (adapter.EXPORTS[1], 0): 1447, (adapter.EXPORTS[1], reference.EINVAL): 217}))

    def test_04_complete_eight_offset_one_root_capture_matrix(self):
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(OBSERVATIONS, [])
        statuses, exports, full_span = Counter(), Counter(), 0
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                exports[case["entry"]] += 1
                full_span += len(bytes.fromhex(observation["roots"][0]["before_hex"]))
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 26624)
        self.assertEqual(statuses, Counter({0: 23432, reference.EINVAL: 3192}))
        self.assertEqual(exports, Counter({name: 13312 for name in adapter.EXPORTS}))
        self.assertEqual(full_span, 4582880)
        self.assertEqual(full_span * 2, 9165760)
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))
        self.assertTrue(all(len(item["roots"]) == 1 for item in OBSERVATIONS))

    def test_05_all128_original_nine_field_complete_arena_literals(self):
        source = self.raw["tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt"].decode()
        facts = literal(source, "GOLDENS")
        self.assertIs(type(facts), tuple)
        self.assertEqual(len(facts), 128)
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        statuses, unique = Counter(), set()
        for index, fact in enumerate(facts):
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 9)
            entry, label, initial_hex, pdo, pnm, nbits, status, extent, expected_hex = fact
            self.assertTrue(all(type(value) is str for value in
                                (entry, label, initial_hex, expected_hex)))
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK
                                for value in (pdo, pnm, nbits, status)))
            self.assertTrue(extent is None or type(extent) is int and extent >= 0)
            self.assertNotIn((entry, label), unique)
            unique.add((entry, label))
            initial, final = bytes.fromhex(initial_hex), bytes.fromhex(expected_hex)
            self.assertEqual((initial.hex(), final.hex()), (initial_hex, expected_hex))
            self.assertEqual(len(initial), len(final))
            case = row(entry, initial, pdo, pnm, nbits, label=f"golden/{index}/{label}")
            layout = reference.layout(entry, len(initial), pdo, pnm, nbits)
            self.assertEqual(extent, layout["required_bytes"] if layout["admitted"] else None)
            self.assertEqual(reference.expected(entry, initial, pdo, pnm, nbits), (status, final))
            self.assertEqual(bit_expected(entry, initial, pdo, pnm, nbits), (status, final))
            got, roots = adapter.expected(case)
            self.assertEqual((got, bytes(roots[0])), (status, final))
            statuses[status] += 1
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(statuses, Counter({0: 108, reference.EINVAL: 20}))
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_06_low32_count_and_all_four_packed_offset_halves(self):
        highs = (1 << 32, 1 << 63, 0xFFFFFFFF00000000)
        for entry in adapter.EXPORTS:
            initial = bytes((index * 17 + 83) & 255 for index in range(128))
            pdo, pnm = 3 | (9 << 32), 33 | (65 << 32)
            low = row(entry, initial, pdo, pnm, reference.WIDTHS[entry] + 1)
            status, low_args = adapter.expected(low)
            self.assertEqual(status, 0)
            for high in highs:
                case = row(entry, initial, pdo, pnm, low["args"][3] | high)
                before = deepcopy(case)
                got, args = adapter.expected(case)
                self.assertEqual((got, bytes(args[0])), (0, bytes(low_args[0])))
                self.assertEqual(args[1:], case["args"][1:])
                self.assertEqual(case, before)
                self.assertEqual(check_synthetic(case, synthetic_observation(case, 7)), 0)
                observation = native_observation(case, 7)
                self.native["validate_observation"](case, 7, observation, self.subject)
                changed = changed_at(observation, ("arguments", 3, "word"),
                                     case["args"][3] & 0xFFFFFFFF)
                self.assertNotEqual(typed_value(changed), typed_value(observation))
                with self.assertRaises(AssertionError):
                    self.native["validate_observation"](case, 7, changed, self.subject)
            for offsets in ((0, 0, 0, 0), (0, 1, 2, 3), (3, 2, 1, 0),
                            (0, 16, 32, 64), (0xFFFFFFFF, 0, 0, 0),
                            (0, 0xFFFFFFFF, 0, 0), (0, 0, 0xFFFFFFFF, 0),
                            (0, 0, 0, 0xFFFFFFFF), (0xFFFFFFFF,) * 4):
                destination, old, new, mask = offsets
                pdo, pnm = reference.pack_offsets(destination, old), reference.pack_offsets(new, mask)
                self.assertEqual(reference.unpack_offsets(pdo), (destination, old))
                self.assertEqual(reference.unpack_offsets(pnm), (new, mask))
                case = row(entry, initial, pdo, pnm, 1)
                self.assertEqual((adapter.expected(case)[0], bytes(adapter.expected(case)[1][0])),
                                 bit_expected(entry, initial, pdo, pnm, 1))
                observation = native_observation(case, 7)
                self.native["validate_observation"](case, 7, observation, self.subject)
                for index in (1, 2):
                    if case["args"][index] >> 32:
                        changed = changed_at(observation, ("arguments", index, "word"),
                                             case["args"][index] & 0xFFFFFFFF)
                        with self.assertRaises(AssertionError):
                            self.native["validate_observation"](case, 7, changed, self.subject)
        for value in (False, 1.0, -1, 1 << 32, None):
            for index in (0, 1):
                parts = [0, 0]
                parts[index] = value
                with self.assertRaises(ValueError):
                    reference.pack_offsets(*parts)

    def test_07_complete_word_rhs_overlap_feedback_and_unmasked_padding(self):
        for entry in adapter.EXPORTS:
            width = reference.WIDTHS[entry]
            unit = width // 8
            initial = bytes((index * 73 + 17) & 255 for index in range(96))
            for offsets in ((0, 0, 0, 0), (24, 23, 25, 22), (24, 25, 23, 26),
                            (0, 24, 48, 72), (48, 0, 24, 72)):
                destination, old, new, mask = offsets
                pdo, pnm = reference.pack_offsets(destination, old), reference.pack_offsets(new, mask)
                for count in (0, 1, width - 1, width, width + 1, 2 * width + 1):
                    case = row(entry, initial, pdo, pnm, count)
                    status, args = adapter.expected(case)
                    self.assertEqual(status, 0)
                    self.assertEqual((status, bytes(args[0])),
                                     bit_expected(entry, initial, pdo, pnm, count))
                    self.assertEqual(args[1:], (pdo, pnm, count))
                    extent = ((count + width - 1) // width) * unit
                    self.assertTrue(all(args[0][index] == initial[index]
                                        for index in range(len(initial))
                                        if not destination <= index < destination + extent))
            # Exact source aliases reduce the operation to copying current words.
            # Word 1 reads the update made by word 0; byte writes within word 0 do not.
            initial = bytes(range(3 * unit + 2))
            pdo, pnm, count = 1, 0, width + 1
            case = row(entry, initial, pdo, pnm, count)
            status, args = adapter.expected(case)
            self.assertEqual(status, 0)
            self.assertEqual((status, bytes(args[0])), bit_expected(entry, initial, pdo, pnm, count))
            global_snapshot = bytearray(initial)
            global_snapshot[1:1 + 2 * unit] = initial[:2 * unit]
            immediate_bytes = bytearray(initial)
            for index in range(2 * unit):
                immediate_bytes[1 + index] = immediate_bytes[index]
            self.assertNotEqual(bytes(args[0]), bytes(global_snapshot))
            self.assertNotEqual(bytes(args[0]), bytes(immediate_bytes))
            self.assertEqual(bytes(args[0][1:1 + unit]), initial[:unit])
            self.assertEqual(args[0][1 + unit], initial[unit - 1])
            # Logical nbits=1 still processes every padded bit of the last word.
            initial = bytes(unit) + bytes(unit) + b"\xff" * (2 * unit)
            pdo, pnm = unit << 32, 2 * unit | (3 * unit << 32)
            case = row(entry, initial, pdo, pnm, 1)
            status, args = adapter.expected(case)
            self.assertEqual((status, bytes(args[0][:unit])), (0, b"\xff" * unit))
            self.assertEqual(bytes(args[0][unit:]), initial[unit:])
            for length in (0, 3, 4096, 16384):
                initial = bytes(length)
                for raw in (0, 1 << 32, 0xFFFFFFFF00000000):
                    case = row(entry, initial, MASK, MASK, raw)
                    self.assertEqual(adapter.expected(case), (0, case["args"]))
                    self.assertEqual(bit_expected(entry, initial, MASK, MASK, raw), (0, initial))
            case = row(entry, bytes(16385), MASK, MASK, 0)
            self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))

    def test_08_complete_refused_arena_and_all_guards_never_change(self):
        refused = 0
        reasons = Counter()
        for case in self.cases:
            facts = reference.layout(case["entry"], len(case["args"][0]), *case["args"][1:])
            if facts["admitted"]:
                continue
            refused += 1
            reasons[facts["reason"]] += 1
            before = deepcopy(case)
            self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            self.assertEqual(case, before)
            for alignment in (0, 7):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), reference.EINVAL)
                self.assertEqual(observation["roots"][0]["before_hex"],
                                 observation["roots"][0]["after_hex"])
                native = native_observation(case, alignment)
                total = self.native["validate_observation"](case, alignment, native, self.subject)
                self.assertEqual(total, 64 + alignment + len(case["args"][0]))
                self.assertEqual(native["roots"][0]["before_hex"], native["roots"][0]["after_hex"])
        self.assertEqual(refused, 399)
        self.assertEqual(reasons, Counter({
            "arena-cap": 2, "nbits-cap": 14, "destination-offset": 112, "destination-prefix": 202,
            "old-offset": 8, "old-prefix": 29, "new-offset": 5, "new-prefix": 14,
            "mask-offset": 2, "mask-prefix": 11}))
        for entry in adapter.EXPORTS:
            for count in (0, MASK, 1 << 32):
                case = row(entry, bytes(16385), MASK, MASK, count)
                self.assertEqual(reference.layout(entry, 16385, MASK, MASK, count)["reason"],
                                 "arena-cap")
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))

    def test_09_clone_ownership_and_exact_four_argument_carriers(self):
        shared = bytearray(b"\xababcdefg")
        args = (memoryview(shared), (3 << 32) | 1, (5 << 32) | 2, (1 << 63) | 7)
        cloned, before = adapter.clone_args(args), bytes(shared)
        self.assertEqual(cloned, (bytearray(before), *args[1:]))
        shared[:] = b"x" * len(shared)
        self.assertEqual(bytes(cloned[0]), before)
        cloned[0][0] ^= 1
        self.assertEqual(bytes(shared), b"x" * len(shared))
        for bad in (False, True, -1, 1 << 64, 0.0, 1.0, "8", None):
            for index in (1, 2, 3):
                arguments = [bytes(16), 0, 0, 7]
                arguments[index] = bad
                with self.subTest(index=index, value=repr(bad)), self.assertRaises(ValueError):
                    adapter.clone_args(arguments)
        invalid_views = ("bytes", [1, 2], 3, None,
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            with self.subTest(kind=type(bad).__name__), self.assertRaises(ValueError):
                adapter.clone_args((bad, 0, 0, 0))
        for arguments in (None, (), (b"", 0), (b"", 0, 1), (b"", 0, 1, 2, 3),
                          {0: b"", 1: 0, 2: 1, 3: 2}):
            with self.assertRaises(ValueError):
                adapter.clone_args(arguments)
        self.assertEqual(adapter.clone_args((bytes(16385), MASK, MASK, MASK)),
                         (bytearray(16385), MASK, MASK, MASK))
        valid = {"label": "strict-original", "entry": adapter.EXPORTS[0],
                 "arguments": (bytearray(8), 0, 0, 1)}
        invalid = [None, [], {**valid, "extra": 0}, {**valid, "label": ""},
                   {**valid, "label": 0}, {**valid, "entry": 0},
                   {**valid, "entry": "missing"}, {**valid, "arguments": list(valid["arguments"])}]
        for original in invalid:
            with mock.patch.object(source_cases, "selected_cases", return_value=iter((original,))):
                with self.assertRaises(ValueError):
                    adapter.selected_cases()
        with mock.patch.object(source_cases, "selected_cases", return_value=iter((valid, valid))):
            rows = adapter.selected_cases()
            self.assertEqual([case["label"] for case in rows], ["strict-original"] * 2)
            self.assertEqual([case["id"] for case in rows],
                             ["000000/strict-original", "000001/strict-original"])
            self.assertEqual(rows[0]["args"], rows[1]["args"])
            self.assertIsNot(rows[0]["args"][0], rows[1]["args"][0])

    def test_10_malformed_tuple_oracle_cannot_publish_or_retype_output(self):
        entry = adapter.EXPORTS[0]
        good = row(entry, bytes(8) + b"\xff" * 8, 4 << 32, 8 | (12 << 32), 1)
        for replacement in (None, (), {"entry": "other", "output_index": 0, "args": good["args"]},
                            {**good, "entry": 0}, {**good, "entry": []},
                            {**good, "output_index": False}, {**good, "output_index": 0.0},
                            {**good, "output_index": 1}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        final = b"\xff" * 4 + bytes(4) + b"\xff" * 8
        self.assertEqual(reference.expected(entry, good["args"][0], *good["args"][1:]), (0, final))
        invalid = [None, (), (0,), (0, final, 0), [0, final], {"return": 0, "output": final}]
        invalid += [(value, final) for value in (False, 0.0, -22, 1 << 64, 1)]
        invalid += [(0, value) for value in
                    (bytearray(final), final[:-1], final + b"\0", None, final.hex())]
        invalid += [(reference.EINVAL, final)]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "expected", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(good, before)
        large = row(entry, bytes(16385), 0, 0, 0)
        with mock.patch.object(reference, "expected", return_value=(0, bytes(16385))):
            with self.assertRaises(ValueError):
                adapter.expected(large)
        self.assertEqual(large["args"][0], bytearray(16385))
        with mock.patch.object(reference, "expected", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(good, before)

    def test_11_complete_original_author_literals_and_actual_flat_lock(self):
        lock_path = "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"
        self.assertEqual(set(self.lock), {"schema", "repository", "commit", "selected_functions",
                                          "scope", "files", "definitions", "exact_source_notes"})
        self.assertEqual(self.lock["repository"], self.abi["linux_reference"]["repository"])
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-replace-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_replace_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.EXPORTS), adapter.EXPORTS)
        self.assertEqual(source_cases.WIDTHS, (32, 64))

    def test_12_all42_original_pins_and23_six_field_linux_rows(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 42)
        self.assertEqual(len({pin["path"] for pin in pins}), 42)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 23)
        self.assertEqual(len(self.lock["files"]), 23)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(set(item), {"bytes", "sha256", "git_blob", "mode",
                                         "local_path", "upstream_path"})
            self.assertEqual("tests/linux_reference/bitmap_replace_locked/" + item["upstream_path"],
                             item["local_path"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        definitions = self.lock["definitions"]
        self.assertEqual(len(definitions), 12)
        for item in definitions:
            self.assertEqual(set(item), {"upstream_path", "first_line", "text",
                                         "bytes", "sha256", "git_blob", "mode"})
            self.assertIs(type(item["first_line"]), int)
            self.assertGreaterEqual(item["first_line"], 1)
            parent = self.raw["tests/linux_reference/bitmap_replace_locked/" + item["upstream_path"]]
            definition = item["text"].encode()
            offset = len(b"".join(parent.splitlines(keepends=True)[:item["first_line"] - 1]))
            self.assertEqual(parent[offset:offset + len(definition)], definition)
            self.assertEqual((len(definition), hashlib.sha256(definition).hexdigest(), git_blob(definition)),
                             (item["bytes"], item["sha256"], item["git_blob"]))
            self.assertEqual(item["mode"], 0o644)
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_replace"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The source auditor supplies TMPDIR inside its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-replace-pin-",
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

    def test_14_four_private_edits_whole_helpers_and_strict_one_root_validator(self):
        proposal = json.loads(self.fixture("private-runner-proposal.json"))
        parent = self.fixture("linux_time64_native.shared27.py.txt")
        candidate = self.private_source
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        self.assertTrue(all(set(edit) == {"label", "position", "old", "new"}
                            for edit in proposal["edits"]))
        self.assertEqual(apply_edits(parent, proposal["edits"]), candidate)
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 27)
        self.assertNotIn("bitmap_replace", old_components)
        self.assertEqual(new_components.pop("bitmap_replace"), "linux_bitmap_replace_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_replace"),
                         ("linux_bitmap_replace_native_cases", "linux_bitmap_replace_native_cases"))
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
            guard_nodes = [node for node in tree.body
                           if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
            self.assertEqual(len(guard_nodes), 1)
            if source == parent:
                old_guard = ast.get_source_segment(source, guard_nodes[0])
            else:
                self.assertEqual(ast.get_source_segment(source, guard_nodes[0]), old_guard)
        self.assertIn('if subject["name"] == "bitmap_replace":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        donor = apply_edits(parent, proposal["donor_shared_parent_edits"])
        self.assertEqual(identity(donor.encode()), proposal["donor_identity"])
        self.assertEqual(proposal["donor_git"], "68c9fd969757a58eb657c40eae95c78b3522846b")
        self.assertEqual(apply_edits(donor, proposal["donor_shared_parent_edits"], reverse=True), parent)
        self.assertEqual(len(proposal["donor_to_candidate_edits"]), 4)
        self.assertTrue(all(set(edit) == {"label", "position", "old", "new"}
                            for edit in proposal["donor_to_candidate_edits"]))
        self.assertEqual(apply_edits(donor, proposal["donor_to_candidate_edits"]), candidate)
        self.assertEqual(apply_edits(candidate, proposal["donor_to_candidate_edits"], reverse=True), donor)
        donor_functions = functions(donor)
        for name in unchanged:
            self.assertEqual(donor_functions[name], new_functions[name], name)
        checked = 0
        for entry in adapter.EXPORTS:
            unit = reference.WIDTHS[entry] // 8
            for case in (row(entry, b"\xab" + bytes([85]) * 63, 1 | (9 << 32), 17 | (33 << 32), 17),
                         row(entry, bytes(unit), unit, 0, 1),
                         row(entry, b"", MASK, MASK, 0)):
                for alignment in range(8):
                    observation = native_observation(case, alignment)
                    total = self.native["validate_observation"](case, alignment, observation, self.subject)
                    self.assertEqual(total, 64 + alignment + len(case["args"][0]))
                    self.assertEqual(len(observation["roots"]), 1)
                    self.assertEqual(observation["arguments"],
                                     self.native["encoded_arguments"](case["args"]))
                    checked += 1
        self.assertEqual(checked, 48)

    def test_15_seventyfive_synthetic_and312_current_strict_json_refusal_witnesses(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        case = row(adapter.EXPORTS[0], b"\xab" + bytes(range(1, 64)),
                   (9 << 32) | 1, (25 << 32) | 17, (1 << 63) | 9)
        baseline = synthetic_observation(case, 7)
        self.assertEqual(check_synthetic(case, baseline), 0)
        mutants = synthetic_mutations(baseline)
        self.assertEqual(len(mutants), 75)
        self.assertEqual(len({name for name, _ in mutants}), 75)
        for name, changed in mutants:
            self.assertNotEqual(typed_value(changed), typed_value(baseline))
            with self.subTest(name=name), self.assertRaises(AssertionError):
                check_synthetic(case, changed)
            REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                         "before": baseline, "mutation": changed,
                                         "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 75)
        for entry in adapter.EXPORTS:
            width = reference.WIDTHS[entry]
            initial = b"\xab" + bytes((index * 17 + 83) & 255 for index in range(63))
            for refused in (False, True):
                pdo = (9 << 32) | (0xFFFFFFFF if refused else 1)
                case = row(entry, initial, pdo, (25 << 32) | 17,
                           (1 << 63) | (width + 1), label=f"json-types/{entry}/{int(refused)}")
                baseline = native_observation(case, 7)
                self.assertEqual(baseline["result"], reference.EINVAL if refused else 0)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 78)
                self.assertEqual(len({name for name, _ in mutants}), 78)
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, refused=refused, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 312)

    def test_16_complete_parent_inverses_and_four_module_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_bitmap_cut_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 8)
        self.assertTrue(all(set(edit) == {"label", "position", "old", "new", "count"}
                            and type(edit["count"]) is int and edit["count"] == 1
                            for edit in proof["edits"]))
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_bitmap_cut_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(len(controls_proof["edits"]), 3)
        self.assertTrue(all(set(edit) == {"label", "position", "old", "new"}
                            for edit in controls_proof["edits"]))
        self.assertEqual(identity(controls_parent.encode()), controls_proof["parent_identity"])
        self.assertEqual(identity(controls.encode()), controls_proof["current_identity"])
        self.assertEqual(apply_edits(controls_parent, controls_proof["edits"]), controls)
        self.assertEqual(apply_edits(controls, controls_proof["edits"], reverse=True), controls_parent)
        old_functions, new_functions = functions(controls_parent), functions(controls)
        self.assertEqual(len(controls_proof["unchanged_helpers"]), 12)
        for name in controls_proof["unchanged_helpers"]:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for source, expected in (
                (self.adapter_source, {"__future__", "hashlib", "json", "pathlib", "stat",
                                       "linux_bitmap_replace_v1_cases", "linux_bitmap_replace_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_replace_native_cases", "linux_bitmap_replace_v1_cases",
                            "linux_bitmap_replace_v1_reference"})):
            imports = set()
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Import):
                    imports.update(item.name for item in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
            self.assertEqual(imports, expected)
        own_methods = [node.name for node in ast.walk(ast.parse(controls))
                       if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(own_methods), 16)
        self.assertEqual(len(set(own_methods)), 16)
        self.assertEqual(adapter.COMPONENT, "bitmap_replace")
        self.assertEqual(adapter.EXPORTS, tuple(reference.EXPORTS))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("26,624", "3,328", "672", "42 author", "23 are",
                       "BUILD/HOST/SAVED", "remain unexecuted", "78 JSON",
                       "ordinal", "overlap", "source53"):
            self.assertIn(phrase, doc)



if __name__ == "__main__":
    unittest.main()
