#!/usr/bin/env python3
"""Pure data/ABI controls for readonly captured bitmap predicates adapters.

Original SOURCE20 and the typed VM remain source data. Only the adapter,
original cases and independent integer-set oracle are imported. Selected
existing pure validators are copied from pinned fixture ASTs; no complete
machine runner, compiler, loader, ctypes or native call is executed.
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
import linux_bitmap_predicates_native_cases as adapter
import linux_bitmap_predicates_v1_cases as source_cases
import linux_bitmap_predicates_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_predicates_native_adapter/"
DOC = "docs/native-linux-bitmap-predicates-native-adapter.md"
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
    "path": "compatibility/native-linux-bitmap-predicates-v1-abi.json",
    "bytes": 13035,
    "sha256": "d64031b2061d674fe0b0be2167864c0e3efc023196d85e3953ec0f8ad7dc6718",
    "git_blob": "65d3cebe41c4be2b864d6a9df445cc34166c890b",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-predicates-v1-linux-source-lock.json",
    "bytes": 39147,
    "sha256": "de91727f1511430eb93a3bd2ce682c100e75527103a35fcaefb6fffeee3e0ab1",
    "git_blob": "d6e1f493c661da96fb467503305c83d42d99fb63",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-predicates-native-adapter.md",
    "bytes": 7677,
    "sha256": "55e772d231e81c0c8a9538334a8fbf427737afd42ab942aabdb52fafe6594f20",
    "git_blob": "4f7eb7c7d0ef6993d9a4bf707b95b288ad6f274b",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-predicates-v1.md",
    "bytes": 11777,
    "sha256": "f74fed1dc0e0029725f5795099b7516dd3f198360a53e8b1ac63d443ffd01e54",
    "git_blob": "cee79e953fffbf99c95d20045b32ee01792ac757",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_predicates_v1.hepta",
    "bytes": 53433,
    "sha256": "58ec29388de7686e711344f451397fd19c478a37969250770bcbebfa9e53f1e4",
    "git_blob": "a6865a7734443644124991d39e1cc297070de9eb",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_native_adapter/adapter-whole-inverse.json",
    "bytes": 36274,
    "sha256": "6f29c76887646c9d5e96eed571c086eb0994a5fca7fd9a37da6b674d251fa880",
    "git_blob": "6e8e736d89e8150a1ee5ba1de221125b4111fc37",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_native_adapter/linux_bitmap_binary_native_cases.py.txt",
    "bytes": 14549,
    "sha256": "2bc22ac6b91fbe0cf9d30c015ac3b440414aa429e55c796b811aee6df72794ca",
    "git_blob": "f737677b613b773b8442a2d9be74fecec99db619",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_native_adapter/linux_time64_native.private.py.txt",
    "bytes": 57173,
    "sha256": "b15d01a88497ab9a1635b65c84dd6422d4a32a0bae4cbbacfe909b73ef095637",
    "git_blob": "6073c697fa5b8ef906c631c9c759b65eb8dfceca",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_native_adapter/linux_time64_native.shared27.py.txt",
    "bytes": 56783,
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c",
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_native_adapter/private-runner-proposal.json",
    "bytes": 4215,
    "sha256": "ea16a2b4a25d1592c6a72c005202321273bbec36706e173f9529703cf586eaef",
    "git_blob": "c0503cb2ce324046ed48911e5570535cc5a29009",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_native_adapter/test_linux_bitmap_binary_native_cases.py.txt",
    "bytes": 74452,
    "sha256": "e8c953b58841d7c0260586c57f6d065d3d0e543dd355046b5938909d2978ef0c",
    "git_blob": "e5d2cb67cb15ed3a312c63958370149b8b9c9df9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/author-parent.py.txt",
    "bytes": 85014,
    "sha256": "5541a34ed9ab4cdd4b982cc811913aa1f9de3eadf07e1c2b9bc28d229e88e538",
    "git_blob": "9a953426202de5dd42d70bc81c23d2c70e5470f2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/author-whole-inverse.json",
    "bytes": 230601,
    "sha256": "68273c359441d168680441ef2bd53cf663a6990c0bc1a72a7647a9659c3eb593",
    "git_blob": "9f8c1229730f20d5ae9884dd43ad76ede697d088",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/controls-parent.py.txt",
    "bytes": 73921,
    "sha256": "b7d7ea01e2c31884c558c4e535e4aa18d213d6410cd44114be1662a5a03d530b",
    "git_blob": "7d1c77b05bf7abc67cab887f115eb78d33a169b5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/controls-whole-inverse.json",
    "bytes": 149724,
    "sha256": "ea146bec4a63b8e055af7ee689d60cb2ad383b5619242bb3394baae33cb1b9b5",
    "git_blob": "d384a0c09a73fb8233b2539a9794b04803bab7a7",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/hia-whole-inverse.json",
    "bytes": 100137,
    "sha256": "8c9e749dac87a8e3ae1d1bfe09f4fe1ef83149617aef339db5cb5ce8b03b8c34",
    "git_blob": "012e79f1d546e0659abef420603fe753548efdd2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/linux_bitmap_binary_v1_reference.py.txt",
    "bytes": 3232,
    "sha256": "a840c248ecc877e8824e7dfdc202e9d9f3c32454f31de1d7fbc29d2d243f2fed",
    "git_blob": "552254532a1f8c33cda9d21915f7bed0baef0dff",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/linux_bitmap_binary_v1_text.py.txt",
    "bytes": 17784,
    "sha256": "e0aec5eda1237c19599bd9e5e9201ef430f143193168d8ce0f588fd1278ca025",
    "git_blob": "83c3298df4c313bfda4f940f7abff7b4bd7ce8ed",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/linux_bitmap_binary_v1.hepta.txt",
    "bytes": 42815,
    "sha256": "130aa0048abd2aa161d24998441feb54f35ef612a1506480789cccc5f2d8a957",
    "git_blob": "c3db34ad33b255859bdc6a0b0d041a1c9001fab8",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/literal-goldens.py.txt",
    "bytes": 314446,
    "sha256": "9db5c8ea01ceda7dd843ae8bd0c44696b18dd4ce560250d91bcbe567973d0f95",
    "git_blob": "0bbc774fbaf546de70a19f5ae8f82eed630e7520",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/reference-whole-inverse.json",
    "bytes": 6892,
    "sha256": "50425cbf5106878e27a4da2f0cbcbe2c82c89905d1a45247a9936e37d1a72eb1",
    "git_blob": "208354a77d4384aebdde084a3aac78dac39f9cc5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_predicates_v1/typed-text-whole-inverse.json",
    "bytes": 3464,
    "sha256": "0071cf83e64f2b2394023c05393d23e7a5ac4dc20f559d87e4a2d53e2282bd56",
    "git_blob": "714bbfdf1fb9641a18907b99a53dc5c1800b24cf",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_predicates_v1_cases.py",
    "bytes": 5077,
    "sha256": "9723295078f60b32b18c6397353777d00cc2b04c034e8487a0c611a0deb2213f",
    "git_blob": "0c5d71af160afdba4d5e43f39786b0c04d183ab0",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_predicates_v1_reference.py",
    "bytes": 3426,
    "sha256": "4285b86102471dc7aeebd173f7cf261df5db94864e069913490e3e580941c5a8",
    "git_blob": "0a4159b79972b634041dcec99ab0b01b76cd6295",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_predicates_v1_text.py",
    "bytes": 18190,
    "sha256": "33247cef20c90cb626288cb36aa6d41feb9d62eba0f362e0d9e934a34592522f",
    "git_blob": "ad51b8070654e192749b5a2f582e0a02e8f7f053",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/arch_hweight.h",
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/const_hweight.h",
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/ffz.h",
    "bytes": 325,
    "sha256": "2670e993fa25298639d89f63921d0ae7e8bcb1094a4e2ffb7460187f648cc839",
    "git_blob": "0d010085fdecf824398353aa3116a6cf9556e921",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitops/hweight.h",
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/find.h",
    "bytes": 21149,
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571",
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/overflow.h",
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/lib/find_bit.c",
    "bytes": 8363,
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5",
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/lib/hweight.c",
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_predicates_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/test_linux_bitmap_predicates_v1.py",
    "bytes": 67689,
    "sha256": "59e5cfcc2ea69f0c7f41f8c350dd5f07c02d300a7e2a180d7918e5bcda409046",
    "git_blob": "7152f38f7c114943e00f84a7b0ef7e0335febd01",
    "mode": 420
  },
  {
    "path": "tools/author_linux_bitmap_predicates_v1.py",
    "bytes": 131394,
    "sha256": "ac397aa1e3ccc95313692968a4f07d92e0e19ecb3d38b8b0edcb4a33db62c2f8",
    "git_blob": "860aacc0d2ee4303fdb17e1bab515850ba4b03f3",
    "mode": 420
  }
]'''))
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_predicates_native_cases.py",
    "tests/test_linux_bitmap_predicates_native_cases.py",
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


def row(entry, data, nbits, right=None, label="independent"):
    arguments = (data, nbits) if right is None else (data, nbits, right)
    return {"id": label, "entry": entry, "output_index": None,
            "args": adapter.clone_args(arguments)}


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    roots = [{"index": 0, "view_offset": 32 + alignment, "length": len(args[0]),
              "before_hex": (prefix + args[0] + suffix).hex(),
              "after_hex": (prefix + expected[0] + suffix).hex()}]
    return {"kind": "synthetic-adapter-data", "id": case["id"],
            "entry": case["entry"], "offset": alignment,
            "raw_nbits": args[1], "raw_right_offset": args[2] if len(args) == 3 else None,
            "captured_hex": args[0].hex(), "output_index": None,
            "result": status, "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Check the full readonly root and exact JSON types, including None."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "raw_nbits",
                                "raw_right_offset", "captured_hex", "output_index",
                                "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    assert type(observation["raw_nbits"]) is int and 0 <= observation["raw_nbits"] <= MASK
    assert observation["raw_nbits"] == args[1]
    if len(args) == 3:
        assert type(observation["raw_right_offset"]) is int
        assert 0 <= observation["raw_right_offset"] <= MASK
        assert observation["raw_right_offset"] == args[2]
    else:
        assert observation["raw_right_offset"] is None
    assert type(observation["captured_hex"]) is str
    assert observation["captured_hex"] == args[0].hex()
    assert observation["output_index"] is None
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    answer = reference.expected(case["entry"], *args)
    assert type(observation["result"]) is int and observation["result"] == answer["return"]
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 1
    root = roots[0]
    assert type(root) is dict and set(root) == {
        "index", "view_offset", "length", "before_hex", "after_hex"}
    assert type(root["index"]) is int and root["index"] == 0
    assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
    assert type(root["length"]) is int and root["length"] == len(args[0])
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    assert type(root["before_hex"]) is str and type(root["after_hex"]) is str
    assert root["before_hex"] == (prefix + args[0] + suffix).hex()
    assert root["after_hex"] == (prefix + answer["input"] + suffix).hex()
    assert root["before_hex"] == root["after_hex"]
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
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    allocation = 0x400000
    roots = [{"index": 0, "allocation_address": allocation,
              "address": allocation + len(prefix),
              "before_hex": (prefix + case["args"][0] + suffix).hex(),
              "after_hex": (prefix + answer["input"] + suffix).hex()}]
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": answer["return"],
            "arguments": [{"hex": value.hex()} if index == 0 else {"word": value}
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
    mutations.append(("word-1-bool", changed_at(baseline, ("arguments", 1, "word"), bool(baseline["arguments"][1]["word"]))))
    mutations.append(("word-1-float", changed_at(baseline, ("arguments", 1, "word"), float(baseline["arguments"][1]["word"]))))
    mutations.append(("word-1-negative", changed_at(baseline, ("arguments", 1, "word"), -1)))
    mutations.append(("word-1-wide", changed_at(baseline, ("arguments", 1, "word"), 1 << 64)))
    mutations.append(("word-1-extra", changed_at(baseline, ("arguments", 1), {**baseline["arguments"][1], "hex": ""})))
    mutations.append(("word-1-wrong-kind", changed_at(baseline, ("arguments", 1), {"hex": "00"})))
    if len(baseline["arguments"]) == 3:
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
    mutations.append(("roots-object", changed_at(baseline, ("roots",), {})))
    mutations.append(("roots-string", changed_at(baseline, ("roots",), "")))
    mutations.append(("roots-null", changed_at(baseline, ("roots",), None)))
    mutations.append(("roots-empty", changed_at(baseline, ("roots",), [])))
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
    overflow = deepcopy(baseline)
    overflow["roots"][0]["allocation_address"] = MASK - 39
    overflow["roots"][0]["address"] = MASK
    mutations.append(("allocation-span-overflows-u64", overflow))
    assert len(mutations) == (60 if len(baseline["arguments"]) == 3 else 54)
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
    mutations.append(("output-bool", changed_at(baseline, ("output_index",), False)))
    mutations.append(("output-float", changed_at(baseline, ("output_index",), 3.0)))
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
    mutations.append(("roots-duplicate", changed_at(baseline, ("roots",), [baseline["roots"][0], baseline["roots"][0]])))
    mutations.append(("raw_nbits-bool", changed_at(baseline, ("raw_nbits",), True)))
    mutations.append(("raw_nbits-float", changed_at(baseline, ("raw_nbits",), float(baseline["raw_nbits"]))))
    mutations.append(("raw_nbits-masked", changed_at(baseline, ("raw_nbits",), baseline["raw_nbits"] & 0xFFFFFFFF)))
    mutations.append(("raw_nbits-negative", changed_at(baseline, ("raw_nbits",), -1)))
    mutations.append(("raw_nbits-wide", changed_at(baseline, ("raw_nbits",), 1 << 64)))
    if baseline["raw_right_offset"] is None:
        for name, value in (("bool", False), ("float", 0.0), ("word", 0),
                            ("negative", -1), ("wide", 1 << 64)):
            mutations.append(("raw_right_offset-" + name,
                              changed_at(baseline, ("raw_right_offset",), value)))
    else:
        mutations.append(("raw_right_offset-bool", changed_at(baseline, ("raw_right_offset",), True)))
        mutations.append(("raw_right_offset-float", changed_at(baseline, ("raw_right_offset",), float(baseline["raw_right_offset"]))))
        mutations.append(("raw_right_offset-masked", changed_at(baseline, ("raw_right_offset",), baseline["raw_right_offset"] & 0xFFFFFFFF)))
        mutations.append(("raw_right_offset-negative", changed_at(baseline, ("raw_right_offset",), -1)))
        mutations.append(("raw_right_offset-wide", changed_at(baseline, ("raw_right_offset",), 1 << 64)))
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
    for index in (0,):
        for field, offset in (("before_hex", 0), ("after_hex", 39), ("after_hex", -1)):
            changed = deepcopy(baseline)
            complete = bytearray.fromhex(changed["roots"][index][field])
            complete[offset] ^= 1
            changed["roots"][index][field] = complete.hex()
            mutations.append((f"root-{index}-{field}-byte-{offset}", changed))
    assert len(mutations) == 52
    return mutations


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        # Original SOURCE20 remains data; only cases, oracle and adapter are imported.
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-predicates-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-predicates-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_predicates_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_predicates", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_and_mixed_readonly_abi(self):
        self.assertEqual(len(FROZEN_INPUTS), 65)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 68)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (12, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 12, "blocks": 154, "instructions": 844})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        records = []
        for entry in abi["exports"]:
            width, operation = reference.ENTRIES[entry["name"]]
            paired = operation in ("equal", "intersects", "subset")
            codes, words = ([6, 1, 1], 4) if paired else ([6, 1], 3)
            self.assertEqual(entry["parameter_codes"], codes)
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (words, 1, 10, 1))
            self.assertEqual((entry["unsigned_int_bits"], entry["unsigned_long_bits"],
                              entry["operation"]), (32, width, operation))
            self.assertEqual(entry["zero_count_result"],
                             int(operation in ("empty", "full", "equal", "subset")))
            records.append([entry["name"], 2, codes, 1, 10, words, 0, 1])
        self.assertEqual(abi["expected_metadata_bytes"], 3872)
        self.assertEqual((abi["output"]["kind"], abi["output"]["mutable_roots"],
                          abi["output"]["rootspan_bytes"]), ("scalar_only", 0, 0))
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertIs(abi["output"]["input_entire_root_unchanged_on_all_paths"], True)
        self.assertEqual((abi["input"]["unary_capture_max_bytes"], abi["input"]["pair_capture_max_bytes"],
                          abi["input"]["logical_bitmap_max_bytes"], abi["input"]["max_nbits"]),
                         (4096, 8192, 4096, 32768))
        self.assertIs(abi["input"]["right_source_slice_may_overlap_left"], True)
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        self.assertEqual((abi["source_interpreter_bounds"]["instruction_fuel"],
                          abi["source_interpreter_bounds"]["block_fuel"]), (65536, 8192))
        # Independent text-only admission for the fixed compiler's two16-entry lists.
        hia_text = self.raw[abi["source"]].decode("ascii")
        block_typed, block_physical, edge_arguments = [], [], []
        for line in hia_text.splitlines():
            if line.startswith("block "):
                match = re.fullmatch(r"block [a-z][a-z_0-9]*\(([^()]*)\)", line)
                self.assertIsNotNone(match)
                parameters = [] if not match[1] else [item.split(":") for item in match[1].split(",")]
                self.assertTrue(all(len(item) == 2 for item in parameters))
                block_typed.append(len(parameters))
                block_physical.append(sum(2 if kind in ("readbuf", "mutbuf") else 1
                                          for _, kind in parameters))
                self.assertLessEqual(block_typed[-1], 16)
                self.assertLessEqual(block_physical[-1], 16)
            elif line.startswith(("  jump ", "  branch ")):
                targets = re.findall(r"[a-z][a-z_0-9]*\(([^()]*)\)", line)
                self.assertEqual(len(targets), 2 if line.startswith("  branch ") else 1)
                for arguments in targets:
                    edge_arguments.append(0 if not arguments else len(arguments.split(",")))
                    self.assertLessEqual(edge_arguments[-1], 16)
        self.assertEqual((len(block_typed), len(edge_arguments)), (154, 216))
        self.assertEqual((max(block_typed), max(block_physical)), (15, 16))
        for width in (32, 64):
            bound = abi["static_bounds"]["native_linux_bitmap_weight%d_v1" % width]
            self.assertEqual((bound["instructions"], bound["blocks"]), (46126, 4103))
            self.assertEqual(bound["instruction_formula"], "46 + 45 * ceil(n / 32)")
        original = ast.parse(self.raw["tests/test_linux_bitmap_predicates_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (12, 3872, 1))
        self.assertEqual(self.native["expected_records"](self.subject), records)
        for code in (False, 0, 5, 8):
            bad = deepcopy(abi)
            bad["exports"][0]["parameter_codes"][0] = code
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
        bad = deepcopy(abi)
        bad["exports"][0]["scalar_register_words"] = 4
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_all_original_fields_full_words_order_and_arity(self):
        self.assertEqual(len(self.original), 11316)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 11316)
        expected_counts = {name: (1021 if operation in ("equal", "intersects", "subset") else 865)
                           for name, (width, operation) in reference.ENTRIES.items()}
        self.assertEqual(Counter(case["entry"] for case in self.cases), expected_counts)
        for original, case in zip(self.original, self.cases):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual(typed_value({key: case[key] for key in original}), typed_value(original))
            self.assertEqual(case["id"], original["label"])
            self.assertEqual(case["entry"], original["entry"])
            self.assertEqual(case["origin"], "original-bitmap-predicates-source-corpus")
            self.assertIsNone(case["output_index"])
            args = original["arguments"]
            self.assertEqual(case["args"], (bytes(args[0]),) + args[1:])
            self.assertIs(type(case["args"][0]), bytes)
            self.assertIs(type(case["arguments"][0]), bytearray)
            self.assertIsNot(case["arguments"][0], args[0])
            for value in case["args"][1:]:
                self.assertIs(type(value), int)
            paired = reference.ENTRIES[case["entry"]][1] in ("equal", "intersects", "subset")
            self.assertEqual(len(case["args"]), 3 if paired else 2)
        self.assertTrue(any(case["args"][1] > (1 << 32) for case in self.cases))
        self.assertTrue(any(len(case["args"]) == 3 and case["args"][2] > (1 << 32)
                            for case in self.cases))
        for length in (0, 4096, 4097, 8192, 8193):
            self.assertTrue(any(len(case["args"][0]) == length for case in self.cases))

    def test_03_original_oracle_result_and_entire_input_preservation(self):
        for original, case in zip(self.original, self.cases):
            before = deepcopy(case)
            args = original["arguments"]
            expected = reference.expected(original["entry"], *args)
            result, observed = adapter.expected(case)
            self.assertIs(type(result), int)
            self.assertEqual(result, expected["return"])
            self.assertEqual(observed, (bytes(args[0]),) + args[1:])
            self.assertIs(type(observed[0]), bytes)
            self.assertEqual(expected["input"], bytes(args[0]))
            self.assertEqual(typed_value(case), typed_value(before))
            self.assertIsNone(case["output_index"])
        original = {"label": "owned", "entry": adapter.EXPORTS[0],
                    "arguments": (bytearray(b"\0" * 4), 1)}
        with mock.patch.object(source_cases, "selected_cases", return_value=iter((original,))):
            owned = adapter.selected_cases()[0]
        original["arguments"][0][0] = 255
        self.assertEqual(owned["args"][0], bytes(4))
        self.assertEqual(owned["arguments"][0], bytearray(4))
        owned["arguments"][0][0] = 1
        self.assertEqual(owned["args"][0], bytes(4))

    def test_04_full_eight_offset_one_root_synthetic_matrix(self):
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(OBSERVATIONS, [])
        statuses, exports = Counter(), Counter()
        total = 0
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                exports[case["entry"]] += 1
                self.assertEqual(len(observation["roots"]), 1)
                self.assertEqual(observation["roots"][0]["before_hex"],
                                 observation["roots"][0]["after_hex"])
                total += 64 + alignment + len(case["args"][0])
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 90528)
        self.assertEqual(sum(statuses.values()), 90528)
        self.assertEqual(statuses[reference.EINVAL], 16992)
        self.assertEqual(sum(n for result, n in statuses.items() if result != reference.EINVAL), 73536)
        self.assertTrue({0, 1, reference.EINVAL}.issubset(statuses))
        self.assertTrue(any(1 < result <= 32768 for result in statuses))
        self.assertEqual(exports, {name: (8168 if operation in ("equal", "intersects", "subset") else 6920)
                                   for name, (width, operation) in reference.ENTRIES.items()})
        self.assertEqual(total, 31872712)
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))

    def test_05_all_original_seven_field_goldens(self):
        source = self.raw["tests/fixtures/linux_bitmap_predicates_v1/literal-goldens.py.txt"].decode()
        facts = literal(source, "GOLDENS")
        self.assertIs(type(facts), tuple)
        self.assertEqual(len(facts), 192)
        self.assertEqual(len({(fact[0], fact[6]) for fact in facts}), 192)
        self.assertEqual(Counter(fact[0] for fact in facts), {entry: 16 for entry in adapter.EXPORTS})
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for fact in facts:
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 7)
            entry, capture_hex, count, right, status, required, label = fact
            self.assertTrue(all(type(value) is str for value in (entry, capture_hex, label)))
            self.assertTrue(all(type(value) is int for value in (count, status)))
            self.assertTrue(right is None or type(right) is int)
            self.assertTrue(required is None or type(required) is int)
            data = bytes.fromhex(capture_hex)
            case = row(entry, data, count, right, label="literal/" + entry + "/" + label)
            expected = reference.expected(entry, *case["args"])
            self.assertEqual((expected["return"], expected["input"], expected["required_bytes"]),
                             (status, data, required))
            self.assertEqual(adapter.expected(case), (status, case["args"]))
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1536)

    def test_06_count_low32_aliases_and_full_u64_right_offset(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            paired = operation in ("equal", "intersects", "subset")
            unit = width // 8
            data = b"\xab" * (2 * unit if paired else unit)
            low = row(entry, data, 1, unit if paired else None)
            baseline = adapter.expected(low)[0]
            for high in (1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                alias = row(entry, data, high | 1, unit if paired else None)
                result, values = adapter.expected(alias)
                self.assertEqual(result, baseline)
                self.assertEqual(values, alias["args"])
                tests = [alias]
                if paired:
                    wide_right = row(entry, data, 1, high | unit)
                    self.assertEqual(adapter.expected(wide_right), (reference.EINVAL, wide_right["args"]))
                    tests.append(wide_right)
                empty = row(entry, b"", high, MASK if paired else None)
                zero = int(operation in ("empty", "full", "equal", "subset"))
                self.assertEqual(adapter.expected(empty), (zero, empty["args"]))
                tests.append(empty)
                for case in tests:
                    observation = native_observation(case, 7)
                    self.native["validate_observation"](case, 7, observation, self.subject)
                    for index in range(1, len(case["args"])):
                        if case["args"][index] > 0xFFFFFFFF:
                            changed = changed_at(observation, ("arguments", index, "word"),
                                                 case["args"][index] & 0xFFFFFFFF)
                            self.assertNotEqual(typed_value(changed), typed_value(observation))
                            with self.assertRaises(AssertionError):
                                self.native["validate_observation"](case, 7, changed, self.subject)

    def test_07_cap_first_zero_extent_alias_tail_and_maximum(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            paired = operation in ("equal", "intersects", "subset")
            unit, cap = width // 8, 8192 if paired else 4096
            zero = int(operation in ("empty", "full", "equal", "subset"))
            for data, count in ((b"", 0), (b"", 1 << 63),
                                (bytes(cap), 0xFFFFFFFF00000000)):
                case = row(entry, data, count, MASK if paired else None)
                self.assertEqual(adapter.expected(case), (zero, case["args"]))
                self.assertEqual(check_synthetic(case, synthetic_observation(case, 0)), zero)
            oversized = row(entry, bytes(cap + 1), 0, MASK if paired else None)
            self.assertEqual(adapter.expected(oversized), (reference.EINVAL, oversized["args"]))
            for length in range(unit):
                case = row(entry, b"\xff" * length, 1, 0 if paired else None)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            if paired:
                for right in (0, 1):
                    case = row(entry, b"\xff" * (unit + right), 1, right)
                    self.assertEqual(adapter.expected(case), (1, case["args"]))
            left = b"\x80" + bytes(unit - 1)
            other = b"\xff" * unit if operation == "intersects" else bytes(unit)
            data = left + other if paired else left
            case = row(entry, data, 1, unit if paired else None)
            expected_tail = {"empty": 1, "full": 0, "equal": 1,
                             "intersects": 0, "subset": 1, "weight": 0}[operation]
            self.assertEqual(adapter.expected(case), (expected_tail, case["args"]))
            left = b"\x81" + bytes(unit - 1)
            data = left + other if paired else left
            case = row(entry, data, 1, unit if paired else None)
            expected_low = {"empty": 0, "full": 1, "equal": 0,
                            "intersects": 1, "subset": 0, "weight": 1}[operation]
            self.assertEqual(adapter.expected(case), (expected_low, case["args"]))
            for length in (2 * unit - 1, 2 * unit, 2 * unit + 1):
                case = row(entry, b"\xff" * length, width + 1, 0 if paired else None)
                expected = reference.EINVAL if length < 2 * unit else (
                    width + 1 if operation == "weight" else int(operation != "empty"))
                self.assertEqual(adapter.expected(case), (expected, case["args"]))
            case = row(entry, b"\xff" * cap, 32768, 4096 if paired else None)
            expected = 32768 if operation == "weight" else int(operation != "empty")
            self.assertEqual(adapter.expected(case), (expected, case["args"]))
            too_many = row(entry, b"\xff" * cap, 32769, 4096 if paired else None)
            self.assertEqual(adapter.expected(too_many), (reference.EINVAL, too_many["args"]))

    def test_08_every_refused_shape_retains_complete_readonly_root(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            paired = operation in ("equal", "intersects", "subset")
            unit, cap = width // 8, 8192 if paired else 4096
            invalid = [
                (b"\xab" * (unit - 1), 1, 0 if paired else None),
                (b"", 1, 0 if paired else None),
                (b"\xab" * unit, width + 1, 0 if paired else None),
                (b"\xab" * unit, 32769, 0 if paired else None),
                (b"\xab" * (cap + 1), 0, MASK if paired else None),
            ]
            if paired:
                invalid += [(b"\xab" * (2 * unit), 1, unit + 1),
                            (b"\xab" * (2 * unit), 1, MASK)]
            for data, count, right in invalid:
                case = row(entry, data, count, right)
                before = deepcopy(case)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
                self.assertEqual(typed_value(case), typed_value(before))
                observation = synthetic_observation(case, 1)
                self.assertEqual(check_synthetic(case, observation), reference.EINVAL)
                self.assertEqual(observation["roots"][0]["before_hex"],
                                 observation["roots"][0]["after_hex"])
                self.assertIsNone(observation["output_index"])

    def test_09_owned_capture_exact_word_types_and_entry_arity(self):
        shared = bytearray(b"\x10abcdefg")
        for args in ((memoryview(shared), (1 << 63) | 8),
                     (memoryview(shared), (1 << 63) | 8, (1 << 63) | 1)):
            before = bytes(shared)
            cloned = adapter.clone_args(args)
            self.assertEqual(cloned, (before,) + args[1:])
            self.assertIs(type(cloned[0]), bytes)
            shared[:] = b"x" * len(shared)
            self.assertEqual(cloned[0], before)
        for bad in (False, True, -1, 1 << 64, 0.0, 1.0, "8", None):
            for arity in (2, 3):
                for index in range(1, arity):
                    args = [bytes(8), 1] + ([0] if arity == 3 else [])
                    args[index] = bad
                    with self.subTest(arity=arity, index=index, value=repr(bad)):
                        with self.assertRaises(ValueError):
                            adapter.clone_args(args)
        invalid_views = ("bytes", [1, 2], 3, None,
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            for arity in (2, 3):
                args = [bad, 1] + ([0] if arity == 3 else [])
                with self.subTest(arity=arity, kind=type(bad).__name__), self.assertRaises(ValueError):
                    adapter.clone_args(args)
        for args in (None, (), (b"",), (b"", 8, 0, 0),
                     {0: b"", 1: 8}):
            with self.assertRaises(ValueError):
                adapter.clone_args(args)
        self.assertEqual(adapter.clone_args((bytes(8193), MASK, MASK)),
                         (bytes(8193), MASK, MASK))
        for entry, (width, operation) in reference.ENTRIES.items():
            paired = operation in ("equal", "intersects", "subset")
            invalid = (bytes(8), 1) if paired else (bytes(8), 1, 0)
            case = {"id": "wrong-arity", "entry": entry, "output_index": None, "args": invalid}
            with self.assertRaises(ValueError):
                adapter.expected(case)

    def test_10_malformed_oracle_record_types_shapes_and_domains(self):
        entry = adapter.EXPORTS[0]
        good = row(entry, bytes(4), 1)
        for replacement in (None, (), {"entry": "other", "output_index": None, "args": good["args"]},
                            {**good, "entry": 0}, {**good, "entry": []},
                            {**good, "output_index": False}, {**good, "output_index": 0.0},
                            {**good, "output_index": 0},
                            {key: value for key, value in good.items() if key != "output_index"}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        valid = {"return": 1, "input": bytes(4), "required_bytes": 4}
        invalid = [None, (), {"return": 1}, {**valid, "extra": 0}]
        invalid += [{**valid, "return": value}
                    for value in (False, 1.0, -22, 1 << 64, 2, reference.EINVAL)]
        invalid += [{**valid, "input": value}
                    for value in (bytearray(4), bytes(3), bytes(5), b"\x01\0\0\0")]
        invalid += [{**valid, "required_bytes": value}
                    for value in (False, 4.0, -1, 0, 8, None)]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "expected", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(typed_value(good), typed_value(before))
        for entry, (width, operation) in reference.ENTRIES.items():
            paired = operation in ("equal", "intersects", "subset")
            empty = row(entry, b"\xcd" * 3, 1 << 63, MASK if paired else None)
            zero = int(operation in ("empty", "full", "equal", "subset"))
            for answer in (
                    {"return": 1 - zero, "input": b"\xcd" * 3, "required_bytes": 0},
                    {"return": zero, "input": bytes(3), "required_bytes": 0},
                    {"return": zero, "input": b"\xcd" * 3, "required_bytes": width // 8}):
                with mock.patch.object(reference, "expected", return_value=answer):
                    with self.assertRaises(ValueError):
                        adapter.expected(empty)
            short = row(entry, b"", 1, 0 if paired else None)
            for answer in (
                    {"return": 0, "input": b"", "required_bytes": None},
                    {"return": reference.EINVAL, "input": b"", "required_bytes": 0}):
                with mock.patch.object(reference, "expected", return_value=answer):
                    with self.assertRaises(ValueError):
                        adapter.expected(short)
            if operation == "weight":
                case = row(entry, bytes(width // 8), 1)
                answer = {"return": 2, "input": case["args"][0], "required_bytes": width // 8}
                with mock.patch.object(reference, "expected", return_value=answer):
                    with self.assertRaises(ValueError):
                        adapter.expected(case)
        with mock.patch.object(reference, "expected", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(typed_value(good), typed_value(before))

    def test_11_original_author_and_actual_flat_linux_lock(self):
        lock_path = "compatibility/native-linux-bitmap-predicates-v1-linux-source-lock.json"
        self.assertEqual(set(self.lock), {"schema", "repository", "commit", "scope",
                                         "files", "definitions", "selected_functions",
                                         "numeric_profiles", "exact_source_notes"})
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-predicates-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_predicates_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(item[0] for item in source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.ENTRIES), adapter.EXPORTS)
        for entry, width, operation, paired in source_cases.ENTRIES:
            self.assertEqual(reference.ENTRIES[entry], (width, operation))
            self.assertIs(type(paired), bool)
            self.assertEqual(paired, operation in ("equal", "intersects", "subset"))

    def test_12_all_forty_three_pins_thirty_six_files_and_definitions(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 43)
        self.assertEqual(len({pin["path"] for pin in pins}), 43)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 36)
        self.assertEqual(len(self.lock["files"]), 36)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(set(item), {"bytes", "sha256", "git_blob", "mode",
                                         "local_path", "upstream_path", "repository", "commit"})
            self.assertEqual(item["repository"], self.lock["repository"])
            self.assertEqual(item["commit"], self.lock["commit"])
            self.assertEqual(item["local_path"],
                             "tests/linux_reference/bitmap_predicates_locked/" + item["upstream_path"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        self.assertEqual(len(self.lock["definitions"]), 34)
        by_upstream = {item["upstream_path"]: item for item in self.lock["files"]}
        for definition in self.lock["definitions"]:
            self.assertEqual(set(definition), {"name", "upstream_path", "start_line", "end_line",
                                               "kind", "bytes", "sha256", "git_blob", "text"})
            complete = self.raw[by_upstream[definition["upstream_path"]]["local_path"]].decode()
            text = definition["text"]
            self.assertEqual(complete.count(text), 1)
            lines = complete.splitlines()
            self.assertEqual("\n".join(lines[definition["start_line"] - 1:definition["end_line"]]), text)
            self.assertEqual((len(text.encode()), hashlib.sha256(text.encode()).hexdigest(),
                              git_blob(text.encode())),
                             (definition["bytes"], definition["sha256"], definition["git_blob"]))
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_predicates"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The bounded outer supplies TMPDIR within its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-predicates-pin-",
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

    def test_14_private_registration_whole_ancestry_and_strict_observer(self):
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
        self.assertNotIn("bitmap_predicates", old_components)
        self.assertEqual(new_components.pop("bitmap_predicates"), "linux_bitmap_predicates_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_predicates"),
                         ("linux_bitmap_predicates_native_cases", "linux_bitmap_predicates_native_cases"))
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
        self.assertIn('if subject["name"] == "bitmap_predicates":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        count = 0
        for entry, (width, operation) in reference.ENTRIES.items():
            paired = operation in ("equal", "intersects", "subset")
            case = row(entry, b"\xab" * 16, 1, 1 if paired else None)
            for alignment in range(8):
                observation = native_observation(case, alignment)
                total = self.native["validate_observation"](case, alignment, observation, self.subject)
                self.assertEqual(total, 64 + alignment + len(case["args"][0]))
                self.assertEqual(observation["arguments"], self.native["encoded_arguments"](case["args"]))
                self.assertEqual(observation["roots"][0]["before_hex"],
                                 observation["roots"][0]["after_hex"])
                count += 1
        self.assertEqual(count, 96)

    def test_15_synthetic_and_current_generic_json_refusals(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        for entry in ("native_linux_bitmap_empty32_v1", "native_linux_bitmap_equal32_v1"):
            paired = reference.ENTRIES[entry][1] == "equal"
            case = row(entry, b"\xab" * 16, 1 << 63, ((1 << 63) | 1) if paired else None)
            baseline = synthetic_observation(case, 7)
            self.assertEqual(check_synthetic(case, baseline), 1)
            mutants = synthetic_mutations(baseline)
            self.assertEqual(len(mutants), 52)
            self.assertEqual(len({name for name, _ in mutants}), 52)
            for name, changed in mutants:
                self.assertNotEqual(typed_value(changed), typed_value(baseline))
                with self.subTest(entry=entry, name=name), self.assertRaises(AssertionError):
                    check_synthetic(case, changed)
                REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                             "before": baseline, "mutation": changed,
                                             "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 104)
        for entry, (width, operation) in reference.ENTRIES.items():
            paired = operation in ("equal", "intersects", "subset")
            for word in (0, 1):
                case = row(entry, b"\xab" * 16, word, word if paired else None,
                           label=f"json-types/{entry}/{word}")
                baseline = native_observation(case, 7)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 60 if paired else 54)
                self.assertEqual(len({name for name, _ in mutants}), len(mutants))
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    # Actual JSON values, including bool and integral float aliases.
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, word=word, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 1368)

    def test_16_complete_inverses_and_source_only_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_bitmap_binary_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 7)
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_bitmap_binary_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(len(controls_proof["edits"]), 5)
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
                                       "linux_bitmap_predicates_v1_cases", "linux_bitmap_predicates_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_predicates_native_cases", "linux_bitmap_predicates_v1_cases",
                            "linux_bitmap_predicates_v1_reference"})):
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
        self.assertEqual(adapter.COMPONENT, "bitmap_predicates")
        self.assertEqual(adapter.EXPORTS, tuple(reference.ENTRIES))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("90,528", "11,316", "3,872", "43 author", "36 are",
                       "BUILD/HOST/SAVED", "remain unexecuted"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
