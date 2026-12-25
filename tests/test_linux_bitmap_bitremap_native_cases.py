#!/usr/bin/env python3
"""Pure data/ABI controls for two-root bitmap_bitremap adapters.

The original SOURCE20 and typed VM remain source data. Only the adapter,
original cases and independent integer oracle are imported. Exact named pure
validators are copied from pinned ASTs; no complete machine runner, compiler,
loader, ctypes or native call is executed.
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
import linux_bitmap_bitremap_native_cases as adapter
import linux_bitmap_bitremap_v1_cases as source_cases
import linux_bitmap_bitremap_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_bitremap_native_adapter/"
DOC = "docs/native-linux-bitmap-bitremap-native-adapter.md"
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
    "path": "compatibility/native-linux-bitmap-bitremap-v1-abi.json",
    "bytes": 10566,
    "sha256": "02f6585cf7878a675f3d519f8d2c97b15f842db4938a82429c0849aacd3fff60",
    "git_blob": "8105e7ba4998ffc246b42864872664f8cc0f02cf",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-bitremap-v1-linux-source-lock.json",
    "bytes": 37444,
    "sha256": "06b3dd638ee63398a448a73c559945bdea192b127bfc3c4c26a2b679924acf00",
    "git_blob": "0a9e88b054646e1ae04109ce77e855221331e518",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-bitremap-native-adapter.md",
    "bytes": 6735,
    "sha256": "c0e27979cc49754b24f704959736c7f35782335d1eec1ec10e7ad4c9bc1d5128",
    "git_blob": "d5e29d32f9d6148ac7605869d0e3f3331345c12a",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-bitremap-v1.md",
    "bytes": 7124,
    "sha256": "1159c068d0a44d93e14c0383033c8844a339205e935cc6c377d09bdfb772b930",
    "git_blob": "b7ce8ddd56bf61c5098aa367f4e58d89c87aabd1",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_bitremap_v1.hepta",
    "bytes": 42603,
    "sha256": "0b6e544acaac6ce0b7820bb8547b7e9cdb94404a99aeaf362ea45a50edcee15c",
    "git_blob": "97c7f33d5b6df8f2e46531efe08050c7aa4de4a9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_native_adapter/adapter-whole-inverse.json",
    "bytes": 46892,
    "sha256": "00b29320f5bad870353964f30d2573ed55ab15104c70f37fd01bae00c45c01cf",
    "git_blob": "410036c86fcc9c39e4ec61bc583a7287a61966bb",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_native_adapter/linux_bitmap_predicates_native_cases.py.txt",
    "bytes": 18335,
    "sha256": "90260513f98d8b94ded52d847d2ce318d38617c13f2f4dbd302b2380b91fe26f",
    "git_blob": "c05f641fdfd2623b79b3797e72779a967ba4b2e7",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_native_adapter/linux_time64_native.private.py.txt",
    "bytes": 57159,
    "sha256": "56e2c746cfefd2a15bacada3f8ab05e3db02a94c8562d5bfc96da857d0695433",
    "git_blob": "dfdcf28162bd3b30872e1d61eb98e692979f6c3b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_native_adapter/linux_time64_native.shared27.py.txt",
    "bytes": 56783,
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c",
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_native_adapter/private-runner-proposal.json",
    "bytes": 68231,
    "sha256": "34622cd0916259a1c5b0b76a453604e598796a615d0475d2989a2fc78796ce32",
    "git_blob": "5a1ebca3c0f79260301460504076808cf84640df",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_native_adapter/test_linux_bitmap_predicates_native_cases.py.txt",
    "bytes": 81023,
    "sha256": "fd2fbab18acf276446c960d9f3b6c527098f7594f79bf14fa77290e5608a094b",
    "git_blob": "1d2bc094960e0edbd61a84583222b059268b32c6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/abi-whole-inverse.json",
    "bytes": 22440,
    "sha256": "3a7858bc283e58bae5f801f1b41a442bac447bcf80ef4cc8c730bf91d90f44b6",
    "git_blob": "19e22486c6077924e45f4caa5d6bda203e20c27c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/author-whole-inverse.json",
    "bytes": 235154,
    "sha256": "3fe82b00fd13a985908fe594b06a4895b4e5c04978e05eabd3305d46626810b4",
    "git_blob": "fdc2f1d7a40a83432db36f8329f72a86ff52f31d",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/cases-whole-inverse.json",
    "bytes": 11398,
    "sha256": "089b7409ae33a3ba835de0f37ae052081e1581de23b3a6772da34c1e6f777f8c",
    "git_blob": "133eb08d53ab798bc3ffc98b54e213a8952ff171",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/controls-whole-inverse.json",
    "bytes": 131066,
    "sha256": "ebe7370d5bb3a0eeb0ff8ac3f407543314e0b4e2f934c925adc0c5193ce60d59",
    "git_blob": "dce9182f03bd57eeb450164820eed52e26394cfd",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/hia-whole-inverse.json",
    "bytes": 61376,
    "sha256": "4906ea5fd9c24cd62a70946d2b2d21f7f5adfa90a6b254a34623d1ad48a62b12",
    "git_blob": "61eb01e70c45ddfe346ecc0891e860b8927fcedb",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/linux-lock-whole-inverse.json",
    "bytes": 71766,
    "sha256": "956a7e577bbbfec49580d1c5106b1de9a5012ca0813d490bfa4b646c4d1a6985",
    "git_blob": "205755c951a589c5a84b9310c8636a83f6cc4611",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/literal-goldens.py.txt",
    "bytes": 330136,
    "sha256": "b268afba438aed7ceb4c5ba32c30f0137745e7bf7cfe664bcb6a4159c4f132c5",
    "git_blob": "d640d8a6d8a07f1e47bf1156d18f9e8349213aa5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-abi.json.txt",
    "bytes": 9553,
    "sha256": "849ef2277a7aaa1549b79225586efce1c87001137991e5b98b6c71398c6d0b94",
    "git_blob": "cf2d08e46285258b069f076312b386dae8c83610",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-author.py.txt",
    "bytes": 90271,
    "sha256": "88d5cafd2da870f9da3b9e75de8f63006a86f905ea2e08d74d831f82e47596ce",
    "git_blob": "1d7a7d7f9a94034c2f8769b9dffe43988b681155",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-cases.py.txt",
    "bytes": 4266,
    "sha256": "ddd86c9e950a5b76a4d1d601ace002ee9332913765c4627aec17a68c5772014a",
    "git_blob": "f189350daa5b3142bf278c106b6c6bd605d6a6e9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-controls.py.txt",
    "bytes": 50941,
    "sha256": "eacbe6f80987623700124bf7dccb8d9a767cc9b218c674e556820418762fca18",
    "git_blob": "e5fb211d873bb59956ceeded6eba4a275cd532d2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-lock.json.txt",
    "bytes": 27924,
    "sha256": "3b9c27f05f0977f43039dfc3887ef0e5c49280089b5acdf08759fe52ba47ce05",
    "git_blob": "3c99a38b028218696a1d77d52c13df127049df43",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-reference.py.txt",
    "bytes": 2582,
    "sha256": "6e7c9b19754ed2f21ac2f72718b55044908fa6c9356cf35153de3b158f5eb18b",
    "git_blob": "73dba7947b89a503ecf13abe3e5f41135d6afaa0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-typed.py.txt",
    "bytes": 18480,
    "sha256": "737ea50bb6cbdcff48d08923301b72765338754246922f773ee79e8dab40e57f",
    "git_blob": "3c1e63ab92f0d6337a95943014f613ebd1302ee8",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos.hepta.txt",
    "bytes": 16505,
    "sha256": "179cd9771cb4d6240f4c239c066917216f408fa5ba57b7802be2ce77c1006f05",
    "git_blob": "22ec6f769fb7fde52af48134a8a2e99a0c2f2cd3",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parser-refusals.json",
    "bytes": 25461,
    "sha256": "6a971b530e95990955a7e73122348ad688b9bbc33bb354d4a48dc90d11ec9499",
    "git_blob": "39050aafbfcad3191e7c71cb5c784d436cdc53e5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/reference-whole-inverse.json",
    "bytes": 8361,
    "sha256": "d667725f6237bc075a0f7e9ae95e10114c2492ddfb3523b9a6a81612685dd300",
    "git_blob": "d6774b151f587a57357bce62efff0050bc9c00e6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/semantic-mutants.json",
    "bytes": 103050,
    "sha256": "9f34d7850b34b0c4e414dd069bb4c938c9cdcb075444d993ff2c6b73991722d5",
    "git_blob": "4c552eebce039e2ce446d997f18a56cc8d6064f8",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/static-cost-proof.json",
    "bytes": 37511,
    "sha256": "3b577e392640d93fe738cb9b3b26402148eb3c6532155e53c86e7947b2beb582",
    "git_blob": "a8e492ffb5123b0eb80bc35e49690fe565ad80ab",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/typed-whole-inverse.json",
    "bytes": 7794,
    "sha256": "c018d40d191a368111d61dc1833a569228576316a4a7364dfbeb634327567622",
    "git_blob": "f2faea363b80ca4199ef8467779edf62ff687e37",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_bitremap_v1_cases.py",
    "bytes": 6021,
    "sha256": "b63c66c570f8bbc331ab275531b0b57f5d79ba481fc480213c34d6cc08fba52a",
    "git_blob": "e28ed00ec0d052f22b3bc5618b6bd34aef4df22e",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_bitremap_v1_reference.py",
    "bytes": 4763,
    "sha256": "55d54df466f5d92239273414c247b33cb863c2c462e1ea167c85dd5617a33de2",
    "git_blob": "da0b71aa1258bc6b77e9cad248e8c844bacdf23a",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_bitremap_v1_text.py",
    "bytes": 20115,
    "sha256": "c15a8b85dd05437a6e3b3a3322c7d70bd04d9a90db522e2eb626b0bd76f2133d",
    "git_blob": "69594ff0edf8e608d8db38b747daa23295feff18",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/arch_hweight.h",
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/const_hweight.h",
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/generic-non-atomic.h",
    "bytes": 5310,
    "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80",
    "git_blob": "564a8c675d85898a601e889ab471880ef70c8068",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/hweight.h",
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
    "bytes": 4863,
    "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547",
    "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/find.h",
    "bytes": 21149,
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571",
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/lib/find_bit.c",
    "bytes": 8363,
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5",
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/lib/hweight.c",
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420
  },
  {
    "path": "tests/test_linux_bitmap_bitremap_v1.py",
    "bytes": 72684,
    "sha256": "85f00722e96951017b8f8f8f7cc1c9bd60e1e30995cb870ba28ede96473231ad",
    "git_blob": "6f3ad9d9bd760650d7a6231e0fbeb1ae9400d793",
    "mode": 420
  },
  {
    "path": "tools/author_linux_bitmap_bitremap_v1.py",
    "bytes": 130545,
    "sha256": "0e47991df10831b3a5d6bd356d76efffd6c2b101f1b239bdcb58d46ffea9c724",
    "git_blob": "7da4cd256aa08b3cfb83fabd995133d35ab439f8",
    "mode": 420
  }
]'''))
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_bitremap_native_cases.py",
    "tests/test_linux_bitmap_bitremap_native_cases.py",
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


def row(entry, old, new, oldbit, bits, label="independent"):
    return {"id": label, "entry": entry, "output_index": None,
            "args": adapter.clone_args((old, new, oldbit, bits))}


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    facts = adapter.domain(case)
    roots = []
    for index in (0, 1):
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        roots.append({"index": index, "view_offset": 32 + alignment, "length": len(args[index]),
                      "before_hex": (prefix + args[index] + suffix).hex(),
                      "after_hex": (prefix + expected[index] + suffix).hex()})
    return {"kind": "synthetic-adapter-data", "id": case["id"], "entry": case["entry"],
            "offset": alignment, "raw_oldbit": args[2], "raw_bits": args[3],
            "old_captured_hex": args[0].hex(), "new_captured_hex": args[1].hex(),
            "output_index": None, "admitted": facts["admitted"], "reason": facts["reason"],
            "new_required_bytes": facts["new_required_bytes"],
            "old_target_required_bytes": facts["old_target_required_bytes"],
            "result": status, "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Check both whole roots, exact raw words and separate admission evidence."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "raw_oldbit", "raw_bits",
                                "old_captured_hex", "new_captured_hex", "output_index",
                                "admitted", "reason", "new_required_bytes",
                                "old_target_required_bytes", "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    for name, expected in (("raw_oldbit", args[2]), ("raw_bits", args[3])):
        assert type(observation[name]) is int and 0 <= observation[name] <= MASK
        assert observation[name] == expected
    for name, expected in (("old_captured_hex", args[0].hex()),
                           ("new_captured_hex", args[1].hex())):
        assert type(observation[name]) is str and observation[name] == expected
    assert observation["output_index"] is None
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    answer = reference.details(case["entry"], *args)
    assert type(observation["admitted"]) is bool
    assert observation["admitted"] is answer["admitted"]
    assert type(observation["reason"]) is type(answer["reason"])
    assert observation["reason"] == answer["reason"]
    for name in ("new_required_bytes", "old_target_required_bytes"):
        assert type(observation[name]) is int and observation[name] == answer[name]
    assert type(observation["result"]) is int and observation["result"] == answer["return"]
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 2
    for index, root in enumerate(roots):
        assert type(root) is dict and set(root) == {
            "index", "view_offset", "length", "before_hex", "after_hex"}
        assert type(root["index"]) is int and root["index"] == index
        assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
        assert type(root["length"]) is int and root["length"] == len(args[index])
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        assert type(root["before_hex"]) is str and type(root["after_hex"]) is str
        assert root["before_hex"] == (prefix + args[index] + suffix).hex()
        assert root["after_hex"] == (prefix + answer[("old_after", "new_after")[index]] + suffix).hex()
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
    """Synthetic disjoint integer tokens only; no allocation or pointer exists."""
    answer = reference.expected(case["entry"], *case["args"])
    roots = []
    for index in (0, 1):
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        allocation = 0x400000 + index * 0x10000
        roots.append({"index": index, "allocation_address": allocation,
                      "address": allocation + len(prefix),
                      "before_hex": (prefix + case["args"][index] + suffix).hex(),
                      "after_hex": (prefix + answer[index + 1] + suffix).hex()})
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": answer[0],
            "arguments": [{"hex": value.hex()} if index < 2 else {"word": value}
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
    def add(name, path, value):
        mutations.append((name, changed_at(baseline, path, value)))
    mutations.extend((("observation-list", []), ("observation-null", None),
                      ("observation-extra", {**baseline, "extra": 0}),
                      ("observation-missing-roots", {key: value for key, value in baseline.items() if key != "roots"})))
    for name in ("id", "entry"):
        add(name + "-int", (name,), 0)
        add(name + "-value", (name,), "corrupt")
    for name, value in (("bool", False), ("float", float(baseline["alignment"])),
                         ("negative", -1), ("range", 8), ("null", None)):
        add("alignment-" + name, ("alignment",), value)
    for name, value in (("bool", False), ("float", float(baseline["result"])),
                         ("negative", -1), ("wide", 1 << 64), ("null", None)):
        add("result-" + name, ("result",), value)
    for name, value in (("object", {}), ("null", None),
                         ("short", baseline["arguments"][:-1]),
                         ("long", baseline["arguments"] + [{}])):
        add("arguments-" + name, ("arguments",), value)
    for index in (2, 3):
        word = baseline["arguments"][index]["word"]
        for name, value in (("bool", bool(word)), ("float", float(word)),
                             ("negative", -1), ("wide", 1 << 64), ("null", None),
                             ("value", word ^ 1)):
            add(f"word-{index}-{name}", ("arguments", index, "word"), value)
        add(f"word-{index}-wrong-kind", ("arguments", index), {"hex": "00"})
        add(f"word-{index}-extra", ("arguments", index),
            {**baseline["arguments"][index], "hex": ""})
    for index in (0, 1):
        data = baseline["arguments"][index]["hex"]
        for name, value in (("int", 0), ("null", None), ("uppercase", data.upper()),
                             ("short", data[:-2]), ("long", data + "00")):
            add(f"view-{index}-{name}", ("arguments", index, "hex"), value)
        add(f"view-{index}-wrong-kind", ("arguments", index), {"word": 0})
        add(f"view-{index}-extra", ("arguments", index),
            {**baseline["arguments"][index], "word": 0})
    for name, value in (("object", {}), ("string", ""), ("null", None), ("empty", []),
                         ("short", baseline["roots"][:-1]),
                         ("reversed", list(reversed(baseline["roots"]))),
                         ("duplicate", [baseline["roots"][0], baseline["roots"][0]])):
        add("roots-" + name, ("roots",), value)
    for index in (0, 1):
        root = baseline["roots"][index]
        add(f"root-{index}-object-list", ("roots", index), [])
        add(f"root-{index}-extra", ("roots", index), {**root, "extra": 0})
        for name, value in (("bool", bool(index)), ("float", float(index)),
                             ("negative", -1), ("wrong", 1 - index)):
            add(f"root-{index}-index-{name}", ("roots", index, "index"), value)
        for name, value in (("bool", False), ("float", float(root["allocation_address"])),
                             ("zero", 0), ("negative", -1), ("wide", 1 << 64)):
            add(f"root-{index}-allocation-{name}", ("roots", index, "allocation_address"), value)
        for name, value in (("bool", False), ("float", float(root["address"])),
                             ("offset", root["address"] + 1)):
            add(f"root-{index}-address-{name}", ("roots", index, "address"), value)
        for field in ("before_hex", "after_hex"):
            for name, value in (("int", 0), ("float", 0.0),
                                 ("uppercase", root[field].upper()),
                                 ("short", root[field][:-2]), ("long", root[field] + "00")):
                add(f"root-{index}-{field}-{name}", ("roots", index, field), value)
        for field, offset in (("before_hex", 0), ("after_hex", 39), ("after_hex", -1)):
            changed = deepcopy(baseline)
            complete = bytearray.fromhex(changed["roots"][index][field])
            complete[offset] ^= 1
            changed["roots"][index][field] = complete.hex()
            mutations.append((f"root-{index}-{field}-byte-{offset}", changed))
    overflow = deepcopy(baseline)
    overflow["roots"][0]["allocation_address"] = MASK - 39
    overflow["roots"][0]["address"] = MASK
    mutations.append(("allocation-span-overflows-u64", overflow))
    overlap = deepcopy(baseline)
    overlap["roots"][1]["allocation_address"] = overlap["roots"][0]["allocation_address"]
    overlap["roots"][1]["address"] = overlap["roots"][0]["address"]
    mutations.append(("distinct-native-allocations-must-not-overlap", overlap))
    assert len(mutations) == 115
    return mutations


def synthetic_mutations(baseline):
    mutations = []
    def add(name, path, value):
        mutations.append((name, changed_at(baseline, path, value)))
    mutations.extend((("record-list", []), ("record-null", None),
                      ("record-extra", {**baseline, "extra": 0}),
                      ("record-missing-roots", {key: value for key, value in baseline.items() if key != "roots"})))
    for key in ("kind", "id", "entry"):
        add(key + "-int", (key,), 0)
        add(key + "-value", (key,), "corrupt")
    for name, value in (("bool", True), ("float", float(baseline["offset"])),
                         ("range", 8), ("negative", -1), ("value", 0)):
        add("offset-" + name, ("offset",), value)
    for name, value in (("bool", False), ("float", 0.0), ("value", 0)):
        add("output-" + name, ("output_index",), value)
    for name, value in (("bool", False), ("float", float(baseline["result"])),
                         ("negative", -1), ("wide", 1 << 64), ("null", None)):
        add("result-" + name, ("result",), value)
    for name, value in (("bool", False), ("float", 0.0), ("nonzero", 1), ("null", None)):
        add("calls-" + name, ("machine_calls",), value)
    for name, value in (("int", 1), ("float", 1.0), ("null", None),
                         ("wrong", not baseline["admitted"])):
        add("admitted-" + name, ("admitted",), value)
    for name, value in (("int", 0), ("bool", False), ("float", 0.0), ("value", "changed")):
        add("reason-" + name, ("reason",), value)
    for key in ("new_required_bytes", "old_target_required_bytes"):
        for name, value in (("bool", True), ("float", float(baseline[key])),
                             ("negative", -1), ("wrong", baseline[key] + 1)):
            add(key + "-" + name, (key,), value)
    for key in ("raw_oldbit", "raw_bits"):
        for name, value in (("bool", True), ("float", float(baseline[key])),
                             ("negative", -1), ("wide", 1 << 64),
                             ("masked", baseline[key] & 0xFFFFFFFF)):
            add(key + "-" + name, (key,), value)
    for key in ("old_captured_hex", "new_captured_hex"):
        for name, value in (("int", 0), ("null", None), ("uppercase", baseline[key].upper()),
                             ("short", baseline[key][:-2]), ("long", baseline[key] + "00")):
            add(key + "-" + name, (key,), value)
    for name, value in (("object", {}), ("null", None), ("string", ""),
                         ("short", baseline["roots"][:-1]),
                         ("reversed", list(reversed(baseline["roots"]))),
                         ("duplicate", [baseline["roots"][0], baseline["roots"][0]])):
        add("roots-" + name, ("roots",), value)
    for index in (0, 1):
        root = baseline["roots"][index]
        add(f"root-{index}-object-list", ("roots", index), [])
        add(f"root-{index}-extra", ("roots", index), {**root, "extra": 0})
        for name, value in (("bool", bool(index)), ("float", float(index)), ("wrong", 1 - index)):
            add(f"root-{index}-index-{name}", ("roots", index, "index"), value)
        for name, value in (("bool", True), ("float", float(root["view_offset"])), ("wrong", 38)):
            add(f"root-{index}-view-offset-{name}", ("roots", index, "view_offset"), value)
        for name, value in (("bool", True), ("float", float(root["length"])), ("wrong", -1)):
            add(f"root-{index}-length-{name}", ("roots", index, "length"), value)
        for field in ("before_hex", "after_hex"):
            for name, value in (("int", 0), ("float", 0.0), ("uppercase", root[field].upper()),
                                 ("short", root[field][:-2]), ("long", root[field] + "00")):
                add(f"root-{index}-{field}-{name}", ("roots", index, field), value)
        for field, offset in (("before_hex", 0), ("after_hex", 39), ("after_hex", -1)):
            changed = deepcopy(baseline)
            complete = bytearray.fromhex(changed["roots"][index][field])
            complete[offset] ^= 1
            changed["roots"][index][field] = complete.hex()
            mutations.append((f"root-{index}-{field}-byte-{offset}", changed))
    assert len(mutations) == 117
    return mutations


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-bitremap-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-bitremap-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_bitremap_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_bitremap", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_two_readonly_roots_and_fixed_resource_bounds(self):
        self.assertEqual(len(FROZEN_INPUTS), 73)
        self.assertEqual(len(ALL_INPUT_PATHS), 76)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 76)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (2, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 7, "blocks": 73, "instructions": 456})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        records = []
        for entry in abi["exports"]:
            width = reference.WIDTHS[entry["name"]]
            self.assertEqual(entry["parameter_codes"], [6, 6, 1, 1])
            self.assertEqual(entry["parameters"],
                             ["old:readbuf", "new:readbuf", "raw_oldbit:u64", "raw_bits:u64"])
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (6, 1, 10, 1))
            self.assertEqual((entry["c_int_bits"], entry["unsigned_long_bits"],
                              entry["operation"]), (32, width, "bitmap_bitremap"))
            self.assertIsNone(entry["output_argument_index"])
            self.assertEqual(entry["effects"], ["read", "trap"])
            records.append([entry["name"], 2, [6, 6, 1, 1], 1, 10, 6, 0, 1])
        self.assertEqual(abi["expected_metadata_bytes"], 672)
        self.assertEqual((abi["output"]["mutable_roots"], abi["output"]["readonly_roots"]), (0, 2))
        self.assertEqual(abi["output"]["domain_refusal_return_u64"], str(reference.EINVAL))
        self.assertEqual(abi["output"]["domain_refusal_signed_errno"], -22)
        self.assertIs(abi["output"]["identity_minus22_is_admitted"], True)
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        bounds = abi["source_interpreter_bounds"]
        self.assertEqual((bounds["instruction_fuel"], bounds["block_fuel"],
                          bounds["active_frames"]), (65536, 8192, 4))
        self.assertEqual((bounds["typed_parameters_per_block"], bounds["physical_parameters_per_block"],
                          bounds["instructions_per_block"], bounds["blocks_per_function"]), (16, 16, 16, 40))
        hia_text = self.raw[abi["source"]].decode("ascii")
        self.assertNotIn("buffer.store(", hia_text)
        self.assertNotIn("effects(write", hia_text)
        self.assertLessEqual(len(hia_text.encode()), bounds["max_source_bytes"])
        self.assertLessEqual(len(hia_text.splitlines()), bounds["max_source_lines"])
        block_typed, block_physical, edge_arguments, block_instructions = [], [], [], []
        instructions = 0
        functions_seen = []
        for line in hia_text.splitlines():
            if line.startswith("fn "):
                functions_seen.append(line.split("(", 1)[0][3:])
            elif line.startswith("block "):
                match = re.fullmatch(r"block [a-z][a-z_0-9]*\(([^()]*)\)", line)
                self.assertIsNotNone(match)
                parameters = [] if not match[1] else [item.split(":") for item in match[1].split(",")]
                self.assertTrue(all(len(item) == 2 for item in parameters))
                block_typed.append(len(parameters))
                block_physical.append(sum(2 if kind in ("readbuf", "mutbuf") else 1
                                          for _, kind in parameters))
                block_instructions.append(0)
                self.assertLessEqual(block_typed[-1], 16)
                self.assertLessEqual(block_physical[-1], 16)
            elif line.startswith("  "):
                instructions += 1
                block_instructions[-1] += 1
                if line.startswith(("  jump ", "  branch ")):
                    targets = re.findall(r"[a-z][a-z_0-9]*\(([^()]*)\)", line)
                    self.assertEqual(len(targets), 2 if line.startswith("  branch ") else 1)
                    for arguments in targets:
                        edge_arguments.append(0 if not arguments else len(arguments.split(",")))
                        self.assertLessEqual(edge_arguments[-1], 16)
        self.assertEqual((len(functions_seen), len(block_typed), instructions,
                          len(edge_arguments)), (7, 73, 456, 96))
        self.assertEqual((max(block_typed), max(block_physical)), (14, 16))
        self.assertLessEqual(max(block_instructions), 16)
        costs = abi["exact_static_cost"]
        self.assertEqual(len(costs["attaining_metric_witnesses"]), 6)
        for width, limits in ((32, (64878, 4651, 8324)), (64, (64910, 4655, 8328))):
            measured = costs["independent_metric_upper_bounds"][str(width)]
            self.assertEqual(tuple(measured[key]["value"] for key in ("instructions", "blocks", "loads")),
                             limits)
            self.assertLessEqual(limits[0], 65536)
            self.assertLessEqual(limits[1], 8192)
        proof_raw = self.raw["tests/fixtures/linux_bitmap_bitremap_v1/static-cost-proof.json"]
        self.assertEqual((len(proof_raw), hashlib.sha256(proof_raw).hexdigest(), git_blob(proof_raw)),
                         tuple(costs["proof"][key] for key in ("bytes", "sha256", "git_blob")))
        original = ast.parse(self.raw["tests/test_linux_bitmap_bitremap_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (2, 672, 1))
        self.assertEqual(self.native["expected_records"](self.subject), records)
        for code in (False, 0, 5, 8):
            bad = deepcopy(abi)
            bad["exports"][0]["parameter_codes"][0] = code
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
        bad = deepcopy(abi)
        bad["exports"][0]["scalar_register_words"] = 5
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_original_order_duplicate_labels_and_exact_four_arguments(self):
        self.assertEqual(len(self.original), 4554)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 4554)
        self.assertEqual(Counter(case["entry"] for case in self.cases),
                         {name: 2277 for name in adapter.EXPORTS})
        self.assertEqual(len({case["label"] for case in self.cases}), 4548)
        duplicates = Counter(case["label"] for case in self.cases)
        self.assertEqual(sorted(value for value in duplicates.values() if value > 1), [4, 4])
        for ordinal, (original, case) in enumerate(zip(self.original, self.cases)):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual(typed_value({key: case[key] for key in original}), typed_value(original))
            self.assertEqual(case["id"], "%05d/%s" % (ordinal, original["label"]))
            self.assertEqual(case["ordinal"], ordinal)
            self.assertEqual(case["origin"], "original-bitmap-bitremap-source-corpus")
            self.assertIsNone(case["output_index"])
            self.assertEqual(case["args"], original["arguments"])
            self.assertIs(type(case["args"]), tuple)
            self.assertEqual(len(case["args"]), 4)
            self.assertTrue(all(type(value) is bytes for value in case["args"][:2]))
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK for value in case["args"][2:]))
        self.assertEqual(sum(case["args"][2] > 0xffffffff for case in self.cases), 562)
        self.assertEqual(sum(case["args"][3] > 0xffffffff for case in self.cases), 564)
        for index in (0, 1):
            for length in (0, 1, 4, 8, 16, 4096, 4097):
                self.assertTrue(any(len(case["args"][index]) == length for case in self.cases))

    def test_03_original_oracle_and_owned_complete_capture_preservation(self):
        for original, case in zip(self.original, self.cases):
            before = typed_value(case)
            expected = reference.expected(original["entry"], *original["arguments"])
            result, observed = adapter.expected(case)
            self.assertIs(type(result), int)
            self.assertEqual((result, observed[0], observed[1]), expected)
            self.assertEqual(observed, original["arguments"])
            self.assertEqual(typed_value(case), before)
            self.assertIsNone(case["output_index"])
        left, right = bytearray(b"\xab" * 16), bytearray(b"\xcd" * 16)
        owned = adapter.clone_args((memoryview(left), memoryview(right), MASK, 1 << 63))
        left[0], right[-1] = 0, 1
        self.assertEqual(owned, (b"\xab" * 16, b"\xcd" * 16, MASK, 1 << 63))
        for length in (0, 4096, 4097, 8193):
            raw = b"\xa5" * length
            self.assertEqual(adapter.clone_args((raw, raw, 0, 0))[:2], (raw, raw))
        shared = b"\x55" * 16
        self.assertEqual(adapter.clone_args((shared, shared, 3, 128))[:2], (shared, shared))

    def test_04_all_original_cases_eight_offsets_and_two_whole_roots(self):
        self.assertEqual(OBSERVATIONS, [])
        counts, reasons = Counter(), Counter()
        bytes_compared = 0
        admitted_minus22 = 0
        for alignment in range(8):
            for case in self.cases:
                before = typed_value(case)
                observation = synthetic_observation(case, alignment)
                check_synthetic(case, observation)
                self.assertEqual(typed_value(case), before)
                self.assertEqual(observation["roots"][0]["index"], 0)
                self.assertEqual(observation["roots"][1]["index"], 1)
                counts[(case["entry"], observation["admitted"])] += 1
                if not observation["admitted"]:
                    reasons[(case["entry"], observation["reason"])] += 1
                if observation["admitted"] and observation["result"] == reference.EINVAL:
                    admitted_minus22 += 1
                bytes_compared += sum(len(root["before_hex"]) // 2 for root in observation["roots"])
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 36432)
        self.assertEqual(bytes_compared, 24935296)
        self.assertEqual(sum(len(row["roots"]) for row in OBSERVATIONS), 72864)
        self.assertEqual(admitted_minus22, 80)
        for entry, admitted, refused in zip(adapter.EXPORTS, (1430, 1202), (847, 1075)):
            self.assertEqual((counts[(entry, True)], counts[(entry, False)]), (admitted * 8, refused * 8))
        self.assertEqual(sum(count for (entry, admitted), count in counts.items() if admitted), 21056)
        self.assertEqual(sum(count for (entry, admitted), count in counts.items() if not admitted), 15376)
        self.assertEqual({name for entry, name in reasons}, {
            "old-capture-cap", "new-capture-cap", "bits-domain", "new-extent", "old-target-extent"})

    def test_05_all_literal_facts_eleven_fields_and_eight_offsets(self):
        goldens = literal(self.raw["tests/fixtures/linux_bitmap_bitremap_v1/literal-goldens.py.txt"].decode(),
                          "GOLDENS")
        self.assertEqual(len(goldens), 128)
        self.assertEqual(Counter(item[0] for item in goldens), {name: 64 for name in adapter.EXPORTS})
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for ordinal, golden in enumerate(goldens):
            self.assertIs(type(golden), tuple)
            self.assertEqual(len(golden), 11)
            entry, label, old_hex, new_hex, raw_pos, raw_bits, result, admitted, reason, new_extent, old_extent = golden
            self.assertTrue(all(type(value) is str for value in (entry, label, old_hex, new_hex)))
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK
                                for value in (raw_pos, raw_bits, result)))
            self.assertIs(type(admitted), bool)
            self.assertTrue(reason is None or type(reason) is str)
            self.assertTrue(all(type(value) is int and value >= 0 for value in (new_extent, old_extent)))
            old, new = bytes.fromhex(old_hex), bytes.fromhex(new_hex)
            self.assertEqual((old.hex(), new.hex()), (old_hex, new_hex))
            case = row(entry, old, new, raw_pos, raw_bits, label="%03d/%s" % (ordinal, label))
            facts = reference.details(entry, *case["args"])
            self.assertEqual((facts["return"], facts["admitted"], facts["reason"],
                              facts["new_required_bytes"], facts["old_target_required_bytes"]),
                             (result, admitted, reason, new_extent, old_extent))
            self.assertEqual(adapter.domain(case)["admitted"], admitted)
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), result)
                self.assertIs(observation["admitted"], admitted)
                self.assertEqual(observation["reason"], reason)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_06_high_raw_words_signed_low32_and_admitted_minus22(self):
        highs = (0, 1 << 32, 1 << 63, 0xffffffff00000000)
        for entry in adapter.EXPORTS:
            for pos in (0, 1, 7, 31, 63, 0xffffffff, 1 << 31, 0xffffffea):
                signed = pos if pos < (1 << 31) else pos - (1 << 32)
                for bits in (0, 1, 32, 64, 128):
                    low = row(entry, b"\xff" * 16, b"\xff" * 16, pos, bits)
                    low_result = adapter.expected(low)[0]
                    self.assertEqual(low_result, (pos if pos < bits else signed) & MASK)
                    for high in highs:
                        case = row(entry, b"\xff" * 16, b"\xff" * 16, high | pos, high | bits)
                        result, arguments = adapter.expected(case)
                        self.assertEqual(result, low_result)
                        self.assertEqual(arguments[2:], (high | pos, high | bits))
                        facts = adapter.domain(case)
                        self.assertEqual((facts["oldbit_low32"], facts["oldbit_signed32"],
                                          facts["bits_low32"], facts["bits_signed32"]),
                                         (pos, signed, bits, bits))
                        self.assertIs(facts["admitted"], True)
            admitted = row(entry, b"", b"", 0xffffffea, 0)
            refused = row(entry, b"x" * 4097, b"", 0xffffffea, 0)
            self.assertEqual(adapter.expected(admitted)[0], reference.EINVAL)
            self.assertEqual(adapter.expected(refused)[0], reference.EINVAL)
            self.assertIs(adapter.domain(admitted)["admitted"], True)
            self.assertIsNone(adapter.domain(admitted)["reason"])
            self.assertIs(adapter.domain(refused)["admitted"], False)
            self.assertEqual(adapter.domain(refused)["reason"], "old-capture-cap")
            for invalid in (32769, 0x80000000, 0xffffffff, MASK):
                case = row(entry, b"\xff" * 4096, b"\xff" * 4096, 0, invalid)
                self.assertEqual(adapter.expected(case)[0], reference.EINVAL)
                self.assertEqual(adapter.domain(case)["reason"], "bits-domain")

    def test_07_weight_before_old_target_rank_zero_tail_and_prefix_extent(self):
        for entry in adapter.EXPORTS:
            unit = reference.WIDTHS[entry] // 8
            phase2 = ("weight-new", "position-old")
            for old, new, pos, bits, reason in (
                    (b"x" * 4097, b"y" * 4097, 0, 0, "old-capture-cap"),
                    (b"", b"y" * 4097, 0, 0, "new-capture-cap"),
                    (b"", b"", 0xffffffff, 1, "new-extent"),
                    (b"", b"\0" * unit, 0, 1, "old-target-extent"),
                    (b"", b"\xff" * unit, 0, 1, "old-target-extent")):
                case = row(entry, old, new, pos, bits)
                facts = reference.details(entry, *case["args"])
                self.assertEqual(adapter.domain(case)["reason"], reason)
                self.assertEqual(adapter.expected(case)[0], reference.EINVAL)
                if reason == "old-target-extent":
                    self.assertEqual(facts["semantic_phases"], phase2)
                    self.assertEqual(facts["weight_new"], int(bool(new[0])))
                    self.assertIsNone(facts["rank_old"])
                else:
                    self.assertEqual(facts["semantic_phases"], ())
            for pos in (0, 0xffffffea, 0x80000000, MASK):
                case = row(entry, b"", b"", pos, 0)
                facts = reference.details(entry, *case["args"])
                self.assertIs(facts["admitted"], True)
                self.assertEqual((facts["weight_new"], facts["rank_old"]), (0, -1))
                self.assertEqual((facts["new_required_bytes"], facts["old_target_required_bytes"]), (0, 0))
                self.assertEqual(facts["semantic_phases"], phase2)
                self.assertEqual(adapter.expected(case)[0], facts["identity_u64"])
            # Weight zero does not skip the old target or the strict prefix rank.
            case = row(entry, b"\xff" * 4096, b"\0" * 4096, 32766, 32767)
            facts = reference.details(entry, *case["args"])
            self.assertEqual((facts["weight_new"], facts["rank_old"], facts["return"]), (0, 32766, 32766))
            self.assertEqual(facts["semantic_phases"], phase2 + ("rank-old-prefix",))
            self.assertEqual(adapter.expected(case)[0], 32766)
            unset = row(entry, b"\0" * 4096, b"\xff" * 4096, 32766, 32767)
            facts = reference.details(entry, *unset["args"])
            self.assertEqual((facts["weight_new"], facts["rank_old"], facts["return"]),
                             (32767, -1, 32766))
            self.assertEqual(facts["semantic_phases"], phase2)
            self.assertEqual(adapter.expected(unset)[0], 32766)
            # New padded high bits never enter weight or nth selection.
            padded = (1 << 47).to_bytes(8, "little")
            case = row(entry, b"\xff" * 8, padded, 32, 33)
            facts = reference.details(entry, *case["args"])
            self.assertEqual((facts["weight_new"], facts["rank_old"], facts["return"]), (0, 32, 32))
            mapped = row(entry, b"\xff" * 8, ((1 << 47) | (1 << 2)).to_bytes(8, "little"), 32, 33)
            facts = reference.details(entry, *mapped["args"])
            self.assertEqual((facts["weight_new"], facts["rank_old"], facts["selected_ordinal"],
                              facts["selected_bit"], facts["return"]), (1, 32, 0, 2, 2))
            self.assertEqual(adapter.expected(mapped)[0], 2)
            # The unused old suffix is not an extent obligation.
            prefix_only = row(entry, b"\xff" * unit, b"\xff" * 4096, 1, 32768)
            self.assertEqual(adapter.expected(prefix_only)[0], 1)
            self.assertEqual((adapter.domain(prefix_only)["old_target_required_bytes"],
                              adapter.domain(prefix_only)["new_required_bytes"]), (unit, 4096))
            # Readonly value aliases are preserved without claiming native address alias execution.
            owner = bytearray(range(32))
            old_view, new_view = memoryview(owner)[0:16], memoryview(owner)[8:24]
            case = row(entry, old_view, new_view, 7, 128)
            before = bytes(owner)
            adapter.expected(case)
            self.assertEqual(bytes(owner), before)
            self.assertEqual(case["args"][:2], (before[0:16], before[8:24]))

    def test_08_all_refusals_retain_both_whole_allocations_and_reason(self):
        refused, phases = Counter(), Counter()
        total_payload = 0
        for case in self.cases:
            facts = adapter.domain(case)
            if facts["admitted"]:
                continue
            refused[case["entry"]] += 1
            original = reference.details(case["entry"], *case["args"])
            phases[original["semantic_phases"]] += 1
            self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            observed = synthetic_observation(case, 7)
            self.assertEqual(check_synthetic(case, observed), reference.EINVAL)
            self.assertFalse(observed["admitted"])
            self.assertEqual(observed["reason"], original["reason"])
            for index in (0, 1):
                complete = bytes.fromhex(observed["roots"][index]["before_hex"])
                self.assertEqual(complete[39:-32], case["args"][index])
                self.assertEqual(complete.hex(), observed["roots"][index]["after_hex"])
                total_payload += len(case["args"][index])
        self.assertEqual(refused, dict(zip(adapter.EXPORTS, (847, 1075))))
        self.assertEqual(sum(refused.values()), 1922)
        self.assertEqual(set(phases), {(), ("weight-new", "position-old")})
        self.assertGreater(total_payload, 0)
        for entry in adapter.EXPORTS:
            case = row(entry, b"\xab" * 8193, b"\xcd" * 8193, 0, 0)
            observation = synthetic_observation(case, 7)
            self.assertEqual(check_synthetic(case, observation), reference.EINVAL)
            self.assertEqual([root["length"] for root in observation["roots"]], [8193, 8193])
            self.assertEqual([len(root["before_hex"]) // 2 for root in observation["roots"]], [8264, 8264])

    def test_09_exact_argument_types_and_malformed_original_rows(self):
        base = (b"\xab" * 16, b"\xcd" * 16, 5, 16)
        for index in (2, 3):
            for value in (False, True, 0.0, 1.0, None, -1, 1 << 64, "1"):
                bad = list(base)
                bad[index] = value
                with self.assertRaises(ValueError):
                    adapter.clone_args(bad)
        for bad in (None, {}, "bad", (), base[:-1], base + (0,), iter(base)):
            with self.assertRaises(ValueError):
                adapter.clone_args(bad)
        for index in (0, 1):
            for value in (None, False, 0, [], {}, "", memoryview(b"\0" * 8)[::2],
                          memoryview(bytearray(8)).cast("I")):
                bad = list(base)
                bad[index] = value
                with self.assertRaises(ValueError):
                    adapter.clone_args(bad)
        original = {"label": "exact", "entry": adapter.EXPORTS[0], "arguments": base}
        for bad in (
                [], None, {**original, "extra": 1},
                {key: value for key, value in original.items() if key != "label"},
                {**original, "label": ""}, {**original, "label": 1},
                {**original, "entry": 1}, {**original, "entry": "unknown"},
                {**original, "arguments": list(base)},
                {**original, "arguments": (bytearray(base[0]),) + base[1:]},
                {**original, "arguments": (base[0], memoryview(base[1])) + base[2:]},
                {**original, "arguments": base[:-1]}):
            with mock.patch.object(source_cases, "selected_cases", return_value=iter((bad,))):
                with self.assertRaises(ValueError):
                    adapter.selected_cases()
        for bad in (None, {}, {**row(adapter.EXPORTS[0], *base), "entry": "unknown"},
                    {**row(adapter.EXPORTS[0], *base), "output_index": 0}):
            with self.assertRaises(ValueError):
                adapter.expected(bad)

    def test_10_malformed_oracle_records_are_rejected_without_scalar_shortcuts(self):
        for entry in adapter.EXPORTS:
            unit = reference.WIDTHS[entry] // 8
            examples = (
                row(entry, b"x" * 4097, b"", 0, 0),
                row(entry, b"", b"\0" * unit, 0, 1),
                row(entry, b"", b"", 0xffffffea, 0),
                row(entry, b"\0" * unit, b"\xff" * unit, 0, 1),
                row(entry, b"\xff" * 8, b"\0" * 8, 5, 16),
                row(entry, b"\xff" * 8, b"\xff" * 8, 5, 16))
            for case in examples:
                answer = reference.details(entry, *case["args"])
                self.assertEqual(adapter.expected(case)[0], answer["return"])
                mutations = [None, [], {**answer, "extra": 0},
                             {key: value for key, value in answer.items() if key != "return"}]
                for value in (False, 1.0, None, -1, 1 << 64):
                    mutations.append({**answer, "return": value})
                for field in ("old_after", "new_after"):
                    mutations.append({**answer, field: bytearray(answer[field])})
                    mutations.append({**answer, field: answer[field] + b"x"})
                for field in ("weight_new", "rank_old", "selected_ordinal", "selected_bit"):
                    mutations.append({**answer, field: False})
                    mutations.append({**answer, field: 1.0})
                mutations.extend(({**answer, "semantic_phases": list(answer["semantic_phases"])},
                                  {**answer, "semantic_phases": ("wrong",)}))
                for field, value in adapter.domain(case).items():
                    replacement = (not value if type(value) is bool else
                                   value + 1 if type(value) is int else
                                   "wrong" if value is None or type(value) is str else None)
                    mutations.append({**answer, field: replacement})
                if answer["preflight_admitted"]:
                    mutations.append({**answer, "weight_new": -1})
                    mutations.append({**answer, "weight_new": answer["bits_low32"] + 1})
                if answer["admitted"]:
                    mutations.append({**answer, "return": (answer["return"] + 1) & MASK})
                for mutation in mutations:
                    self.assertNotEqual(typed_value(mutation), typed_value(answer))
                    with mock.patch.object(adapter.source_reference, "details", return_value=mutation):
                        with self.assertRaises(ValueError):
                            adapter.expected(case)

    def test_11_original_author_and_flat_linux_lock_literal_bindings(self):
        lock_path = "compatibility/native-linux-bitmap-bitremap-v1-linux-source-lock.json"
        self.assertEqual(set(self.lock), {"schema", "repository", "commit", "scope",
                                         "files", "definitions", "selected_functions",
                                         "exact_source_notes"})
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-bitremap-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_bitremap_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(source_cases.ENTRIES, adapter.EXPORTS)
        self.assertEqual(reference.EXPORTS, adapter.EXPORTS)
        self.assertEqual(source_cases.WIDTHS, (32, 64))
        self.assertEqual(reference.WIDTHS, dict(zip(adapter.EXPORTS, (32, 64))))
        self.assertEqual(source_cases.PLANNED_CASES, 4554)
        selected = {item["name"]: item for item in self.lock["definitions"]}
        bitremap = selected["bitmap_bitremap"]["text"]
        self.assertLess(bitremap.index("bitmap_weight(new, bits)"),
                        bitremap.index("bitmap_pos_to_ord(old, oldbit, bits)"))
        self.assertIn("if (n < 0 || w == 0)", bitremap)
        self.assertIn("return oldbit;", bitremap)
        self.assertIn("return find_nth_bit(new, bits, n % w);", bitremap)

    def test_12_all_fifty_four_pins_thirty_five_files_and_forty_three_definitions(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 54)
        self.assertEqual(len({pin["path"] for pin in pins}), 54)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 35)
        self.assertEqual(len(self.lock["files"]), 35)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(set(item), {"bytes", "sha256", "git_blob", "mode",
                                         "local_path", "upstream_path"})
            self.assertEqual(item["local_path"],
                             "tests/linux_reference/bitmap_bitremap_locked/" + item["upstream_path"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        self.assertEqual(len(self.lock["definitions"]), 43)
        by_upstream = {item["upstream_path"]: item for item in self.lock["files"]}
        for definition in self.lock["definitions"]:
            self.assertEqual(set(definition), {"name", "upstream_path", "first_line", "text",
                                               "bytes", "sha256", "git_blob", "mode"})
            complete = self.raw[by_upstream[definition["upstream_path"]]["local_path"]].decode()
            text = definition["text"]
            self.assertEqual(complete.count(text), 1)
            offset = sum(len(line) for line in complete.splitlines(keepends=True)[:definition["first_line"] - 1])
            self.assertEqual(complete[offset:offset + len(text)], text)
            self.assertEqual((len(text.encode()), hashlib.sha256(text.encode()).hexdigest(),
                              git_blob(text.encode())),
                             (definition["bytes"], definition["sha256"], definition["git_blob"]))
            self.assertEqual(definition["mode"], 0o644)
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_bitremap"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The bounded outer supplies TMPDIR within its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-bitremap-pin-",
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

    def test_14_private_registration_whole_ancestry_and_two_root_strict_observer(self):
        proposal = json.loads(self.fixture("private-runner-proposal.json"))
        parent = self.fixture("linux_time64_native.shared27.py.txt")
        candidate = self.private_source
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        self.assertEqual(apply_edits(parent, proposal["edits"]), candidate)
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        qualified = proposal["qualified_private_parent"]
        qualified_source = qualified["complete_source"]
        self.assertEqual(identity(qualified_source.encode()), qualified["identity"])
        self.assertEqual(qualified["identity"]["git_blob_sha"], "6073c697fa5b8ef906c631c9c759b65eb8dfceca")
        self.assertEqual(qualified["actual_native_root_final"], "fbe1fb5a5487a596db57702d9f442903b2a3193d")
        self.assertEqual(len(qualified["edits_to_candidate"]), 4)
        self.assertEqual(apply_edits(qualified_source, qualified["edits_to_candidate"]), candidate)
        self.assertEqual(apply_edits(candidate, qualified["edits_to_candidate"], reverse=True), qualified_source)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 27)
        self.assertNotIn("bitmap_bitremap", old_components)
        self.assertEqual(new_components.pop("bitmap_bitremap"), "linux_bitmap_bitremap_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_bitremap"),
                         ("linux_bitmap_bitremap_native_cases", "linux_bitmap_bitremap_native_cases"))
        self.assertEqual(new_corpus, old_corpus)
        old_functions, new_functions = functions(parent), functions(candidate)
        self.assertEqual(set(old_functions), set(new_functions))
        unchanged = set(old_functions) - {"source_paths", "campaign_alignments"}
        self.assertEqual(len(unchanged), 36)
        self.assertEqual(set(proposal["unchanged_functions"]), unchanged)
        for name in unchanged:
            self.assertEqual(new_functions[name], old_functions[name], name)
            self.assertEqual(new_functions[name], functions(qualified_source)[name], name)
        for text in (parent, qualified_source, candidate):
            guard_nodes = [node for node in ast.parse(text).body
                           if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
            self.assertEqual(len(guard_nodes), 1)
            if text == parent:
                old_guard = ast.get_source_segment(text, guard_nodes[0])
            else:
                self.assertEqual(ast.get_source_segment(text, guard_nodes[0]), old_guard)
        self.assertIn('if subject["name"] == "bitmap_bitremap":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        count = 0
        for entry in adapter.EXPORTS:
            case = row(entry, b"\xab" * 16, b"\xcd" * 16, 5, 16)
            for alignment in range(8):
                observation = native_observation(case, alignment)
                total = self.native["validate_observation"](case, alignment, observation, self.subject)
                self.assertEqual(total, 2 * (64 + alignment) + 32)
                self.assertEqual(observation["arguments"], self.native["encoded_arguments"](case["args"]))
                self.assertEqual(len(observation["roots"]), 2)
                for root in observation["roots"]:
                    self.assertEqual(root["before_hex"], root["after_hex"])
                count += 1
        self.assertEqual(count, 16)

    def test_15_synthetic_and_current_generic_json_refusals(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        for entry in adapter.EXPORTS:
            case = row(entry, b"\xab" * 16, b"\xcd" * 16, (1 << 63) | 5, (1 << 63) | 16)
            baseline = synthetic_observation(case, 7)
            self.assertEqual(check_synthetic(case, baseline), reference.expected(entry, *case["args"])[0])
            mutants = synthetic_mutations(baseline)
            self.assertEqual(len(mutants), 117)
            self.assertEqual(len({name for name, _ in mutants}), 117)
            for name, changed in mutants:
                self.assertNotEqual(typed_value(changed), typed_value(baseline))
                with self.subTest(entry=entry, name=name), self.assertRaises(AssertionError):
                    check_synthetic(case, changed)
                REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                             "before": baseline, "mutation": changed,
                                             "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 234)
        for entry in adapter.EXPORTS:
            for word in (0, 1):
                case = row(entry, b"\xab" * 16, b"\xcd" * 16, word, word,
                           label=f"json-types/{entry}/{word}")
                baseline = native_observation(case, 7)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 115)
                self.assertEqual(len({name for name, _ in mutants}), 115)
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, word=word, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 460)

    def test_16_complete_inverses_and_source_only_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_bitmap_predicates_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 6)
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_bitmap_predicates_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(len(controls_proof["edits"]), 3)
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
                                       "linux_bitmap_bitremap_v1_cases", "linux_bitmap_bitremap_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_bitremap_native_cases", "linux_bitmap_bitremap_v1_cases",
                            "linux_bitmap_bitremap_v1_reference"})):
            imports = set()
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    imports.update(item.name for item in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
            self.assertEqual(imports, expected)
        own_methods = [node.name for node in ast.walk(ast.parse(controls))
                       if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(own_methods), 16)
        self.assertEqual(len(set(own_methods)), 16)
        self.assertEqual(adapter.COMPONENT, "bitmap_bitremap")
        self.assertEqual(adapter.EXPORTS, reference.EXPORTS)
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("36,432", "4,554", "672", "54 author", "35 Linux",
                       "36 machine functions", "BUILD/HOST/SAVED", "remain unexecuted",
                       "admitted", "address alias", "1 GiB"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
