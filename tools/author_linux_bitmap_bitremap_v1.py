#!/usr/bin/env python3
"""Deterministic bounded Linux bitmap-bitremap HIA and ABI author; no machine execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_bitremap_v1.hepta"
ABI = "compatibility/native-linux-bitmap-bitremap-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-bitremap-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_bitremap32_v1", "native_linux_bitmap_bitremap64_v1")
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
MASK = (1 << 64) - 1
LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
SIGNATURES = {
    EXPORTS[0]: (("readbuf", "readbuf", "u64", "u64"), ("read", "trap")),
    EXPORTS[1]: (("readbuf", "readbuf", "u64", "u64"), ("read", "trap")),
    "bitmap_bitremap_count": (("readbuf", "usize", "usize", "u64"), ("read", "trap")),
    "bitmap_bitremap_pack": (("readbuf", "usize", "u64"), ("read", "trap")),
    "bitmap_bitremap_rank": (("readbuf", "u64", "u64", "u64"), ("read", "trap")),
    "bitmap_bitremap_select": (("readbuf", "usize", "u64", "u64", "u64"), ("read", "trap")),
    "bitmap_bitremap_engine": (("readbuf", "readbuf", "u64", "u64", "u64"), ("read", "trap")),
}
CORE_PATHS = (
    "src/linux_bitmap_bitremap_v1.hepta",
    "compatibility/native-linux-bitmap-bitremap-v1-abi.json",
    "compatibility/native-linux-bitmap-bitremap-v1-linux-source-lock.json",
    "tools/author_linux_bitmap_bitremap_v1.py",
    "tests/linux_bitmap_bitremap_v1_reference.py",
    "tests/linux_bitmap_bitremap_v1_cases.py",
    "tests/linux_bitmap_bitremap_v1_text.py",
    "tests/test_linux_bitmap_bitremap_v1.py",
    "docs/native-linux-bitmap-bitremap-v1.md",
    "tests/fixtures/linux_bitmap_bitremap_v1/author-whole-inverse.json",
    "tests/fixtures/linux_bitmap_bitremap_v1/controls-whole-inverse.json",
)
PINS = json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "mode": 420,
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/abi-whole-inverse.json",
    "mode": 420,
    "bytes": 22440,
    "sha256": "3a7858bc283e58bae5f801f1b41a442bac447bcf80ef4cc8c730bf91d90f44b6",
    "git_blob": "19e22486c6077924e45f4caa5d6bda203e20c27c"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/cases-whole-inverse.json",
    "mode": 420,
    "bytes": 11398,
    "sha256": "089b7409ae33a3ba835de0f37ae052081e1581de23b3a6772da34c1e6f777f8c",
    "git_blob": "133eb08d53ab798bc3ffc98b54e213a8952ff171"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/hia-whole-inverse.json",
    "mode": 420,
    "bytes": 61376,
    "sha256": "4906ea5fd9c24cd62a70946d2b2d21f7f5adfa90a6b254a34623d1ad48a62b12",
    "git_blob": "61eb01e70c45ddfe346ecc0891e860b8927fcedb"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/linux-lock-whole-inverse.json",
    "mode": 420,
    "bytes": 71766,
    "sha256": "956a7e577bbbfec49580d1c5106b1de9a5012ca0813d490bfa4b646c4d1a6985",
    "git_blob": "205755c951a589c5a84b9310c8636a83f6cc4611"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/literal-goldens.py.txt",
    "mode": 420,
    "bytes": 330136,
    "sha256": "b268afba438aed7ceb4c5ba32c30f0137745e7bf7cfe664bcb6a4159c4f132c5",
    "git_blob": "d640d8a6d8a07f1e47bf1156d18f9e8349213aa5"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-abi.json.txt",
    "mode": 420,
    "bytes": 9553,
    "sha256": "849ef2277a7aaa1549b79225586efce1c87001137991e5b98b6c71398c6d0b94",
    "git_blob": "cf2d08e46285258b069f076312b386dae8c83610"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-author.py.txt",
    "mode": 420,
    "bytes": 90271,
    "sha256": "88d5cafd2da870f9da3b9e75de8f63006a86f905ea2e08d74d831f82e47596ce",
    "git_blob": "1d7a7d7f9a94034c2f8769b9dffe43988b681155"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-cases.py.txt",
    "mode": 420,
    "bytes": 4266,
    "sha256": "ddd86c9e950a5b76a4d1d601ace002ee9332913765c4627aec17a68c5772014a",
    "git_blob": "f189350daa5b3142bf278c106b6c6bd605d6a6e9"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-controls.py.txt",
    "mode": 420,
    "bytes": 50941,
    "sha256": "eacbe6f80987623700124bf7dccb8d9a767cc9b218c674e556820418762fca18",
    "git_blob": "e5fb211d873bb59956ceeded6eba4a275cd532d2"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-lock.json.txt",
    "mode": 420,
    "bytes": 27924,
    "sha256": "3b9c27f05f0977f43039dfc3887ef0e5c49280089b5acdf08759fe52ba47ce05",
    "git_blob": "3c99a38b028218696a1d77d52c13df127049df43"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-reference.py.txt",
    "mode": 420,
    "bytes": 2582,
    "sha256": "6e7c9b19754ed2f21ac2f72718b55044908fa6c9356cf35153de3b158f5eb18b",
    "git_blob": "73dba7947b89a503ecf13abe3e5f41135d6afaa0"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos-typed.py.txt",
    "mode": 420,
    "bytes": 18480,
    "sha256": "737ea50bb6cbdcff48d08923301b72765338754246922f773ee79e8dab40e57f",
    "git_blob": "3c1e63ab92f0d6337a95943014f613ebd1302ee8"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parent-pos.hepta.txt",
    "mode": 420,
    "bytes": 16505,
    "sha256": "179cd9771cb4d6240f4c239c066917216f408fa5ba57b7802be2ce77c1006f05",
    "git_blob": "22ec6f769fb7fde52af48134a8a2e99a0c2f2cd3"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/parser-refusals.json",
    "mode": 420,
    "bytes": 25461,
    "sha256": "6a971b530e95990955a7e73122348ad688b9bbc33bb354d4a48dc90d11ec9499",
    "git_blob": "39050aafbfcad3191e7c71cb5c784d436cdc53e5"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/reference-whole-inverse.json",
    "mode": 420,
    "bytes": 8361,
    "sha256": "d667725f6237bc075a0f7e9ae95e10114c2492ddfb3523b9a6a81612685dd300",
    "git_blob": "d6774b151f587a57357bce62efff0050bc9c00e6"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/semantic-mutants.json",
    "mode": 420,
    "bytes": 103050,
    "sha256": "9f34d7850b34b0c4e414dd069bb4c938c9cdcb075444d993ff2c6b73991722d5",
    "git_blob": "4c552eebce039e2ce446d997f18a56cc8d6064f8"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/static-cost-proof.json",
    "mode": 420,
    "bytes": 37511,
    "sha256": "3b577e392640d93fe738cb9b3b26402148eb3c6532155e53c86e7947b2beb582",
    "git_blob": "a8e492ffb5123b0eb80bc35e49690fe565ad80ab"
  },
  {
    "path": "tests/fixtures/linux_bitmap_bitremap_v1/typed-whole-inverse.json",
    "mode": 420,
    "bytes": 7794,
    "sha256": "c018d40d191a368111d61dc1833a569228576316a4a7364dfbeb634327567622",
    "git_blob": "f2faea363b80ca4199ef8467779edf62ff687e37"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/arch/x86/include/asm/bitops.h",
    "mode": 420,
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "mode": 420,
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/__ffs.h",
    "mode": 420,
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/arch_hweight.h",
    "mode": 420,
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/const_hweight.h",
    "mode": 420,
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/generic-non-atomic.h",
    "mode": 420,
    "bytes": 5310,
    "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80",
    "git_blob": "564a8c675d85898a601e889ab471880ef70c8068"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/hweight.h",
    "mode": 420,
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
    "mode": 420,
    "bytes": 4863,
    "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547",
    "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitsperlong.h",
    "mode": 420,
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/int-ll64.h",
    "mode": 420,
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/align.h",
    "mode": 420,
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/bitmap.h",
    "mode": 420,
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/bitops.h",
    "mode": 420,
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/bits.h",
    "mode": 420,
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/const.h",
    "mode": 420,
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/errno.h",
    "mode": 420,
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/find.h",
    "mode": 420,
    "bytes": 21149,
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571",
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/minmax.h",
    "mode": 420,
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/string.h",
    "mode": 420,
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/linux/types.h",
    "mode": 420,
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/bitsperlong.h",
    "mode": 420,
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/errno-base.h",
    "mode": 420,
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/errno.h",
    "mode": 420,
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/int-ll64.h",
    "mode": 420,
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/types.h",
    "mode": 420,
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/bits.h",
    "mode": 420,
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/const.h",
    "mode": 420,
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/errno.h",
    "mode": 420,
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/types.h",
    "mode": 420,
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/vdso/align.h",
    "mode": 420,
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/vdso/bits.h",
    "mode": 420,
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/include/vdso/const.h",
    "mode": 420,
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/lib/bitmap.c",
    "mode": 420,
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/lib/find_bit.c",
    "mode": 420,
    "bytes": 8363,
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5",
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49"
  },
  {
    "path": "tests/linux_reference/bitmap_bitremap_locked/lib/hweight.c",
    "mode": 420,
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15"
  }
]''')
LINUX_LOCK_BYTES = "{\n  \"schema\": \"heptakernel.native-linux-bitmap-bitremap-v1-linux-source-lock.v1\",\n  \"repository\": \"gregkh/linux\",\n  \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n  \"selected_functions\": [\n    \"bitmap_bitremap\"\n  ],\n  \"scope\": \"Complete immutable upstream data files and exact definition regions for a stable little-endian bounded value projection. These documentary semantic dependencies are not a Kbuild or preprocessor translation-unit closure; Linux C, assembly, instrumentation and concurrent accesses are not executed.\",\n  \"files\": [\n    {\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/arch/x86/include/asm/bitops.h\",\n      \"bytes\": 11342,\n      \"sha256\": \"90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008\",\n      \"git_blob\": \"c2ce213f2b9bf66960fe9ad9884b312875389db2\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"bytes\": 321,\n      \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n      \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/__ffs.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/__ffs.h\",\n      \"bytes\": 895,\n      \"sha256\": \"1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939\",\n      \"git_blob\": \"3a899c626fdc35d98a0aa3026a5196e87fdef6f6\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/arch_hweight.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/arch_hweight.h\",\n      \"bytes\": 555,\n      \"sha256\": \"409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5\",\n      \"git_blob\": \"c2705e1d220d1567186ecfc219c075fbe1aa0ba4\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/const_hweight.h\",\n      \"bytes\": 1711,\n      \"sha256\": \"9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4\",\n      \"git_blob\": \"149faeeeeaf2cca1dbc62891c8314bf5ab07e416\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/generic-non-atomic.h\",\n      \"bytes\": 5310,\n      \"sha256\": \"2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80\",\n      \"git_blob\": \"564a8c675d85898a601e889ab471880ef70c8068\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/hweight.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/hweight.h\",\n      \"bytes\": 254,\n      \"sha256\": \"68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33\",\n      \"git_blob\": \"6bf1bba83589686c1e628be659bebbace97a77e3\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitops/instrumented-non-atomic.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitops/instrumented-non-atomic.h\",\n      \"bytes\": 4863,\n      \"sha256\": \"d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547\",\n      \"git_blob\": \"2b238b161a6206e6702a34523ee4043d7dd65d96\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/bitsperlong.h\",\n      \"bytes\": 1466,\n      \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n      \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/asm-generic/int-ll64.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/asm-generic/int-ll64.h\",\n      \"bytes\": 863,\n      \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n      \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/align.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/align.h\",\n      \"bytes\": 139,\n      \"sha256\": \"4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36\",\n      \"git_blob\": \"55debf105a5d610c592e5c53a4153018ea1ae2c6\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/bitmap.h\",\n      \"bytes\": 31839,\n      \"sha256\": \"394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f\",\n      \"git_blob\": \"7df1573a409c3c4959d119c337672965e27d5102\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/bitops.h\",\n      \"bytes\": 10494,\n      \"sha256\": \"fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209\",\n      \"git_blob\": \"657eab2725ceff50516fd807458620c5ea5a1b86\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/bits.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/bits.h\",\n      \"bytes\": 2901,\n      \"sha256\": \"6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c\",\n      \"git_blob\": \"b7509f15718e620d5508040e84c456c9ce96618f\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/const.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/const.h\",\n      \"bytes\": 100,\n      \"sha256\": \"17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf\",\n      \"git_blob\": \"81b8aae5a8559c9fabf0665c48d8e8659db4f239\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/errno.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/errno.h\",\n      \"bytes\": 1481,\n      \"sha256\": \"e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6\",\n      \"git_blob\": \"8b0c754bab02562b28ac7e7a539c7652764cdbb7\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/find.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/find.h\",\n      \"bytes\": 21149,\n      \"sha256\": \"2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571\",\n      \"git_blob\": \"a129f8205fb6c6698db29195b841f353462b73d3\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/minmax.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/minmax.h\",\n      \"bytes\": 10206,\n      \"sha256\": \"1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9\",\n      \"git_blob\": \"a0158db54a04117d2ce8a72f22dafc4df8299c3a\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/string.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/string.h\",\n      \"bytes\": 19201,\n      \"sha256\": \"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\n      \"git_blob\": \"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/linux/types.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/linux/types.h\",\n      \"bytes\": 7039,\n      \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n      \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/bitsperlong.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"bytes\": 1107,\n      \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n      \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/errno-base.h\",\n      \"bytes\": 1612,\n      \"sha256\": \"2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c\",\n      \"git_blob\": \"9653140bff92dd2ee5a261a66dfe6c5687c3e956\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/errno.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/errno.h\",\n      \"bytes\": 5826,\n      \"sha256\": \"66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be\",\n      \"git_blob\": \"bd78e69e0a43f190dffb9870e9cc68d5391f2b8d\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"bytes\": 879,\n      \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n      \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/asm-generic/types.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/asm-generic/types.h\",\n      \"bytes\": 248,\n      \"sha256\": \"e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35\",\n      \"git_blob\": \"7ad4dd01b8bf06ea32de159e04ab96bf2396dec0\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/linux/bits.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/bits.h\",\n      \"bytes\": 459,\n      \"sha256\": \"384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8\",\n      \"git_blob\": \"a04afef9efca42f062e142fcb33f5d267512b1e5\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/linux/const.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/const.h\",\n      \"bytes\": 2185,\n      \"sha256\": \"806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855\",\n      \"git_blob\": \"565f309b9df8b158b8c5f91ccec25b55e957480d\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/linux/errno.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/errno.h\",\n      \"bytes\": 23,\n      \"sha256\": \"a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261\",\n      \"git_blob\": \"70f2bd34e3354bc551ae6d0481f752c642ad6a40\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/uapi/linux/types.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/uapi/linux/types.h\",\n      \"bytes\": 2035,\n      \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n      \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/vdso/align.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/vdso/align.h\",\n      \"bytes\": 551,\n      \"sha256\": \"8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8\",\n      \"git_blob\": \"02dd8626b5c5aa59d2ee0b15799b6e9adb343f65\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/vdso/bits.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/vdso/bits.h\",\n      \"bytes\": 209,\n      \"sha256\": \"ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b\",\n      \"git_blob\": \"388b212088ea6a38383918d9d46b82321b11c3d3\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"include/vdso/const.h\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/include/vdso/const.h\",\n      \"bytes\": 196,\n      \"sha256\": \"063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490\",\n      \"git_blob\": \"94b385ad438d3c0e1f120c89a9147cdbac1166b3\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/lib/bitmap.c\",\n      \"bytes\": 27989,\n      \"sha256\": \"6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56\",\n      \"git_blob\": \"ed685127a1073b175f8a15352b59749b790dd8d4\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"lib/find_bit.c\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/lib/find_bit.c\",\n      \"bytes\": 8363,\n      \"sha256\": \"791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5\",\n      \"git_blob\": \"5ac52dfce73006660710a6fea5c761745b41ca49\",\n      \"mode\": 420\n    },\n    {\n      \"upstream_path\": \"lib/hweight.c\",\n      \"local_path\": \"tests/linux_reference/bitmap_bitremap_locked/lib/hweight.c\",\n      \"bytes\": 1971,\n      \"sha256\": \"303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445\",\n      \"git_blob\": \"0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15\",\n      \"mode\": 420\n    }\n  ],\n  \"definitions\": [\n    {\n      \"name\": \"bitmap_pos_to_ord\",\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 476,\n      \"text\": \"static int bitmap_pos_to_ord(const unsigned long *buf, unsigned int pos, unsigned int nbits)\\n{\\n\\tif (pos >= nbits || !test_bit(pos, buf))\\n\\t\\treturn -1;\\n\\n\\treturn bitmap_weight(buf, pos);\\n}\",\n      \"bytes\": 185,\n      \"sha256\": \"6837d6e9f8203a86a190c0e546d6d9b19eb2b3983dfb5c881409d0adec131b33\",\n      \"git_blob\": \"e6e1be1e5898586d311b8082625493be5bbd3e2a\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"bitmap_weight\",\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"first_line\": 475,\n      \"text\": \"static __always_inline\\nunsigned int bitmap_weight(const unsigned long *src, unsigned int nbits)\\n{\\n\\tif (small_const_nbits(nbits))\\n\\t\\treturn hweight_long(*src & BITMAP_LAST_WORD_MASK(nbits));\\n\\treturn __bitmap_weight(src, nbits);\\n}\",\n      \"bytes\": 227,\n      \"sha256\": \"f71f5d6f5815e7522aa9ddd740d12c3a4bc26edd110081d4c199623deb20ac3a\",\n      \"git_blob\": \"9ba5aeaa1ec68ef71de1cde362a17aa701ac70ac\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__bitmap_weight\",\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 339,\n      \"text\": \"unsigned int __bitmap_weight(const unsigned long *bitmap, unsigned int bits)\\n{\\n\\treturn BITMAP_WEIGHT(bitmap[idx], bits);\\n}\",\n      \"bytes\": 122,\n      \"sha256\": \"e737fa8fd761641439703ca4bbc0bb2c08aab8adfcaf9fd9f63602413f1c781a\",\n      \"git_blob\": \"49ffe6da11bafb6f9f68e1e1e99724405bc950d7\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"BITMAP_WEIGHT\",\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 326,\n      \"text\": \"#define BITMAP_WEIGHT(FETCH, bits)\\t\\\\\\n({\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tunsigned int __bits = (bits), idx, w = 0;\\t\\t\\t\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tfor (idx = 0; idx < __bits / BITS_PER_LONG; idx++)\\t\\t\\t\\\\\\n\\t\\tw += hweight_long(FETCH);\\t\\t\\t\\t\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tif (__bits % BITS_PER_LONG)\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\tw += hweight_long((FETCH) & BITMAP_LAST_WORD_MASK(__bits));\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tw;\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n})\",\n      \"bytes\": 341,\n      \"sha256\": \"685a63ec5056049ff905a8bd7b719487f3a88ae4728f07e50aa298494d2cc1c1\",\n      \"git_blob\": \"1a41b2b766e65ac21e36f5ee68179bf33b8fd30d\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"BITMAP_LAST_WORD_MASK\",\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"first_line\": 237,\n      \"text\": \"#define BITMAP_LAST_WORD_MASK(nbits) (~0UL >> (-(nbits) & (BITS_PER_LONG - 1)))\",\n      \"bytes\": 79,\n      \"sha256\": \"9905d84ef9a836dd1784e2fdad45f975448d075f72f94ae6adcf4c8b20a5fec6\",\n      \"git_blob\": \"ee7bd96f2f0c79b33beded4b3efd5ee378ecfa18\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"small_const_nbits\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\",\n      \"first_line\": 44,\n      \"text\": \"#define small_const_nbits(nbits) \\\\\\n\\t(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)\",\n      \"bytes\": 108,\n      \"sha256\": \"5aff5f671fa5b005bbf3d5083353a30d88afb3625a421ac638de7dc7f1aed22c\",\n      \"git_blob\": \"cd967af01831a079c37762fc11ad079b74bed050\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"hweight_long\",\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"first_line\": 94,\n      \"text\": \"static __always_inline unsigned long hweight_long(unsigned long w)\\n{\\n\\treturn sizeof(w) == 4 ? hweight32(w) : hweight64((__u64)w);\\n}\",\n      \"bytes\": 131,\n      \"sha256\": \"8004720b68b1cccab7402544978d5bc462041f109359b9ce88a6617f07edd878\",\n      \"git_blob\": \"1ce0f1a010e818db676a7e2c1b4e003d014a5dd4\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__sw_hweight32\",\n      \"upstream_path\": \"lib/hweight.c\",\n      \"first_line\": 13,\n      \"text\": \"unsigned int __sw_hweight32(unsigned int w)\\n{\\n#ifdef CONFIG_ARCH_HAS_FAST_MULTIPLIER\\n\\tw -= (w >> 1) & 0x55555555;\\n\\tw =  (w & 0x33333333) + ((w >> 2) & 0x33333333);\\n\\tw =  (w + (w >> 4)) & 0x0f0f0f0f;\\n\\treturn (w * 0x01010101) >> 24;\\n#else\\n\\tunsigned int res = w - ((w >> 1) & 0x55555555);\\n\\tres = (res & 0x33333333) + ((res >> 2) & 0x33333333);\\n\\tres = (res + (res >> 4)) & 0x0F0F0F0F;\\n\\tres = res + (res >> 8);\\n\\treturn (res + (res >> 16)) & 0x000000FF;\\n#endif\\n}\",\n      \"bytes\": 456,\n      \"sha256\": \"33c7f347171b8718de68935a28d3522f1af0321876d6aa874f0b93b698b12ff4\",\n      \"git_blob\": \"701c3b74eba58d307bc9e1313fddab93651053ef\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__sw_hweight64\",\n      \"upstream_path\": \"lib/hweight.c\",\n      \"first_line\": 47,\n      \"text\": \"unsigned long __sw_hweight64(__u64 w)\\n{\\n#if BITS_PER_LONG == 32\\n\\treturn __sw_hweight32((unsigned int)(w >> 32)) +\\n\\t       __sw_hweight32((unsigned int)w);\\n#elif BITS_PER_LONG == 64\\n#ifdef CONFIG_ARCH_HAS_FAST_MULTIPLIER\\n\\tw -= (w >> 1) & 0x5555555555555555ul;\\n\\tw =  (w & 0x3333333333333333ul) + ((w >> 2) & 0x3333333333333333ul);\\n\\tw =  (w + (w >> 4)) & 0x0f0f0f0f0f0f0f0ful;\\n\\treturn (w * 0x0101010101010101ul) >> 56;\\n#else\\n\\t__u64 res = w - ((w >> 1) & 0x5555555555555555ul);\\n\\tres = (res & 0x3333333333333333ul) + ((res >> 2) & 0x3333333333333333ul);\\n\\tres = (res + (res >> 4)) & 0x0F0F0F0F0F0F0F0Ful;\\n\\tres = res + (res >> 8);\\n\\tres = res + (res >> 16);\\n\\treturn (res + (res >> 32)) & 0x00000000000000FFul;\\n#endif\\n#endif\\n}\",\n      \"bytes\": 717,\n      \"sha256\": \"94581b7ad0d50f72ed88317c2702e07105d2525d6310aba92fc8e4ece1b266a4\",\n      \"git_blob\": \"acf202456fb1ff28a6b6020e3b99be25c4bc1488\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__const_hweight8\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 8,\n      \"text\": \"#define __const_hweight8(w)\\t\\t\\\\\\n\\t((unsigned int)\\t\\t\\t\\\\\\n\\t ((!!((w) & (1ULL << 0))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 1))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 2))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 3))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 4))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 5))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 6))) +\\t\\\\\\n\\t  (!!((w) & (1ULL << 7)))))\",\n      \"bytes\": 297,\n      \"sha256\": \"0bf0a1e00607bc7add59003e45176ec8284b80f2033446a9acbf8217ca0dbd5e\",\n      \"git_blob\": \"1a5ef22ee99e9583b6765082c7e2058011662b3e\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__const_hweight16\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 19,\n      \"text\": \"#define __const_hweight16(w) (__const_hweight8(w)  + __const_hweight8((w)  >> 8 ))\",\n      \"bytes\": 82,\n      \"sha256\": \"a653a0f8da48688f86b66f7b99f7e1fa5b7c77951c55399a7ac3284e3304dc77\",\n      \"git_blob\": \"9f7c190c6ecaa607f3cdf754934b7a814e0c6261\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__const_hweight32\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 20,\n      \"text\": \"#define __const_hweight32(w) (__const_hweight16(w) + __const_hweight16((w) >> 16))\",\n      \"bytes\": 82,\n      \"sha256\": \"f1e46a518b138219b7b078538a2ed67d7d63b92dcfef4d010ba86d6ad71e301d\",\n      \"git_blob\": \"8f04ebb5891e14366e008ff63b87bbf0ccc65c78\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__const_hweight64\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 21,\n      \"text\": \"#define __const_hweight64(w) (__const_hweight32(w) + __const_hweight32((w) >> 32))\",\n      \"bytes\": 82,\n      \"sha256\": \"0d4fb2626c37053956ca4e7ae8202e455d76426e07e81aa475b84d11ce898630\",\n      \"git_blob\": \"cef7024c6e0409bef54d4b571d7ac8156a5ae8ec\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"hweight32\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 28,\n      \"text\": \"#define hweight32(w) (__builtin_constant_p(w) ? __const_hweight32(w) : __arch_hweight32(w))\",\n      \"bytes\": 91,\n      \"sha256\": \"b449bb5c794235288a59b19b84f085745d865e99843893b01dbfdecb99d82ce5\",\n      \"git_blob\": \"ce794c07bfc625891cd4c1df3ef60ed3a415d7d0\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"hweight64\",\n      \"upstream_path\": \"include/asm-generic/bitops/const_hweight.h\",\n      \"first_line\": 29,\n      \"text\": \"#define hweight64(w) (__builtin_constant_p(w) ? __const_hweight64(w) : __arch_hweight64(w))\",\n      \"bytes\": 91,\n      \"sha256\": \"0dfef77b0a9e3f705cdcb6b6db449e3eaf81e011d2907829915de8b1b214f5bc\",\n      \"git_blob\": \"093431b53592caf2f962b5ecb74b09d36067eacb\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"BITS_PER_LONG_profiles\",\n      \"upstream_path\": \"include/asm-generic/bitsperlong.h\",\n      \"first_line\": 8,\n      \"text\": \"#ifdef CONFIG_64BIT\\n#define BITS_PER_LONG 64\\n#else\\n#define BITS_PER_LONG 32\\n#endif /* CONFIG_64BIT */\",\n      \"bytes\": 101,\n      \"sha256\": \"1b5a24e6aa8a2a1cef6485e145f77bd45d60700ebd282a29e65af480feda6ad1\",\n      \"git_blob\": \"eb2e2b9eacda0cd1d7148b56268292f9b8ca4e10\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"u32_and_u64_integer_typedefs\",\n      \"upstream_path\": \"include/uapi/asm-generic/int-ll64.h\",\n      \"first_line\": 26,\n      \"text\": \"typedef __signed__ int __s32;\\ntypedef unsigned int __u32;\\n\\n#ifdef __GNUC__\\n__extension__ typedef __signed__ long long __s64;\\n__extension__ typedef unsigned long long __u64;\\n#else\\ntypedef __signed__ long long __s64;\\ntypedef unsigned long long __u64;\\n#endif\",\n      \"bytes\": 255,\n      \"sha256\": \"0ed200514fe3254d5c52b255c6b0761817e6b91dc36d25369f5f0a1d23d3612c\",\n      \"git_blob\": \"cd3deabb35cf4060bf20c9a53a10bb0beb0b8f93\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"bitop\",\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"first_line\": 42,\n      \"text\": \"#define bitop(op, nr, addr)\\t\\t\\t\\t\\t\\t\\\\\\n\\t((__builtin_constant_p(nr) &&\\t\\t\\t\\t\\t\\\\\\n\\t  __builtin_constant_p((uintptr_t)(addr) != (uintptr_t)NULL) &&\\t\\\\\\n\\t  (uintptr_t)(addr) != (uintptr_t)NULL &&\\t\\t\\t\\\\\\n\\t  __builtin_constant_p(*(const unsigned long *)(addr))) ?\\t\\\\\\n\\t const##op(nr, addr) : op(nr, addr))\",\n      \"bytes\": 284,\n      \"sha256\": \"231a45863d9d26fa66c3911a0b8c722108a26989e464b65126a5ebce97021233\",\n      \"git_blob\": \"889e99ed95e4823b5f248f58f1a17ebf6aad5d77\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"test_bit\",\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"first_line\": 60,\n      \"text\": \"#define test_bit(nr, addr)\\t\\tbitop(_test_bit, nr, addr)\",\n      \"bytes\": 54,\n      \"sha256\": \"dcc496cc35b6b2cb1dac10b4f5ef14a310ee3257e1c529f90facf8fd856b6539\",\n      \"git_blob\": \"49ba230dd973e3ae006001171fe88442d8c12abb\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"generic_test_bit\",\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\",\n      \"first_line\": 120,\n      \"text\": \"static __always_inline bool\\ngeneric_test_bit(unsigned long nr, const volatile unsigned long *addr)\\n{\\n\\t/*\\n\\t * Unlike the bitops with the '__' prefix above, this one *is* atomic,\\n\\t * so `volatile` must always stay here with no cast-aways. See\\n\\t * `Documentation/atomic_bitops.txt` for the details.\\n\\t */\\n\\treturn 1UL & (addr[BIT_WORD(nr)] >> (nr & (BITS_PER_LONG-1)));\\n}\",\n      \"bytes\": 366,\n      \"sha256\": \"833cbb1e8dcd5013b8cbee4f67038d763c095d23da1f4d6dded22979919829be\",\n      \"git_blob\": \"5de999147031f6c7d78e1f4b29f0a62a758efc1a\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"const_test_bit\",\n      \"upstream_path\": \"include/asm-generic/bitops/generic-non-atomic.h\",\n      \"first_line\": 165,\n      \"text\": \"static __always_inline bool\\nconst_test_bit(unsigned long nr, const volatile unsigned long *addr)\\n{\\n\\tconst unsigned long *p = (const unsigned long *)addr + BIT_WORD(nr);\\n\\tunsigned long mask = BIT_MASK(nr);\\n\\tunsigned long val = *p;\\n\\n\\treturn !!(val & mask);\\n}\",\n      \"bytes\": 256,\n      \"sha256\": \"df9f9a522c9f306381fb5c8a5257876bb09d897807c777bfd8051fceb66330eb\",\n      \"git_blob\": \"c57397eaa3a56badbd3477aae637d54d0649f79e\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"_test_bit\",\n      \"upstream_path\": \"include/asm-generic/bitops/instrumented-non-atomic.h\",\n      \"first_line\": 138,\n      \"text\": \"static __always_inline bool\\n_test_bit(unsigned long nr, const volatile unsigned long *addr)\\n{\\n\\tinstrument_atomic_read(addr + BIT_WORD(nr), sizeof(long));\\n\\treturn arch_test_bit(nr, addr);\\n}\",\n      \"bytes\": 188,\n      \"sha256\": \"8671becca1f71946310b6c09da504514dfcee54de955baea4bb3526172e73c97\",\n      \"git_blob\": \"e5ab53e443be334c83c6ab41a9bc66a4d27ce9be\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"constant_test_bit\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"first_line\": 199,\n      \"text\": \"static __always_inline bool constant_test_bit(long nr, const volatile unsigned long *addr)\\n{\\n\\treturn ((1UL << (nr & (BITS_PER_LONG-1))) &\\n\\t\\t(addr[nr >> _BITOPS_LONG_SHIFT])) != 0;\\n}\",\n      \"bytes\": 181,\n      \"sha256\": \"4c85cd1645086904b403b62b6dc8cb73030bd107e0105ac16355422d29dac14b\",\n      \"git_blob\": \"2042a1a1d4c3b9295a968060a13c8c66b5bdf76c\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"variable_test_bit\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"first_line\": 218,\n      \"text\": \"static __always_inline bool variable_test_bit(long nr, volatile const unsigned long *addr)\\n{\\n\\tbool oldbit;\\n\\n\\tasm volatile(__ASM_SIZE(bt) \\\" %2,%1\\\"\\n\\t\\t     : \\\"=@ccc\\\" (oldbit)\\n\\t\\t     : \\\"m\\\" (*(unsigned long *)addr), \\\"Ir\\\" (nr) : \\\"memory\\\");\\n\\n\\treturn oldbit;\\n}\",\n      \"bytes\": 252,\n      \"sha256\": \"0e7ddff9550ae63c25e1a688ca4dd589f38744012431345da1b2175f1660a8c1\",\n      \"git_blob\": \"33281475e29fd2abce79c826e5b6064f875d5797\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"arch_test_bit\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"first_line\": 229,\n      \"text\": \"static __always_inline bool\\narch_test_bit(unsigned long nr, const volatile unsigned long *addr)\\n{\\n\\treturn __builtin_constant_p(nr) ? constant_test_bit(nr, addr) :\\n\\t\\t\\t\\t\\t  variable_test_bit(nr, addr);\\n}\",\n      \"bytes\": 200,\n      \"sha256\": \"1f51af5c67b8be558e86531e78b3c77f807bc8e02fd64d6843f98e42bed5a8e7\",\n      \"git_blob\": \"6ae210027a3c26c752ff9ded9f2a1e0170f53927\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__arch_hweight32\",\n      \"upstream_path\": \"include/asm-generic/bitops/arch_hweight.h\",\n      \"first_line\": 7,\n      \"text\": \"static inline unsigned int __arch_hweight32(unsigned int w)\\n{\\n\\treturn __sw_hweight32(w);\\n}\",\n      \"bytes\": 90,\n      \"sha256\": \"ee9883d9130f40dd415aff8e4db96cefb3457c5ea7a57b91cb787e6bc850667c\",\n      \"git_blob\": \"2b9356c4cc2a04e4229d3cd9be3cf00c11c6c6f8\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__arch_hweight64\",\n      \"upstream_path\": \"include/asm-generic/bitops/arch_hweight.h\",\n      \"first_line\": 22,\n      \"text\": \"static inline unsigned long __arch_hweight64(__u64 w)\\n{\\n\\treturn __sw_hweight64(w);\\n}\",\n      \"bytes\": 84,\n      \"sha256\": \"ac83f28a470ca3ec7b967bd8ddcb86deb17b14e97f64a00fbd91c50d401a386c\",\n      \"git_blob\": \"c436c9a7f97611f0d6751daf8544ba3c4021c36e\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"parent-include-linux-bits.h-12\",\n      \"upstream_path\": \"include/linux/bits.h\",\n      \"first_line\": 12,\n      \"text\": \"#define BITS_PER_BYTE\\t\\t8\\n#define BITS_PER_TYPE(type)\\t(sizeof(type) * BITS_PER_BYTE)\\n\",\n      \"bytes\": 84,\n      \"sha256\": \"faa1bd46d03b67f2f0f9e95b7e291a807afa83abdfb10fd54ce8937b1b3636b7\",\n      \"git_blob\": \"53c8de7621ae7e87fd84222d91bb2ccbd71ae7fb\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"parent-include-uapi-asm-generic-errno-base.h-26\",\n      \"upstream_path\": \"include/uapi/asm-generic/errno-base.h\",\n      \"first_line\": 26,\n      \"text\": \"#define\\tEINVAL\\t\\t22\\t/* Invalid argument */\\n\",\n      \"bytes\": 42,\n      \"sha256\": \"c52371d89f5c699e8366b35f9874a0e84f750453c8234c05e8d3e103add3280b\",\n      \"git_blob\": \"2c5711a2e225ee13df46b874d4384d34ee6c7b3f\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"bitmap_bitremap\",\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 564,\n      \"text\": \"int bitmap_bitremap(int oldbit, const unsigned long *old,\\n\\t\\t\\t\\tconst unsigned long *new, int bits)\\n{\\n\\tint w = bitmap_weight(new, bits);\\n\\tint n = bitmap_pos_to_ord(old, oldbit, bits);\\n\\tif (n < 0 || w == 0)\\n\\t\\treturn oldbit;\\n\\telse\\n\\t\\treturn find_nth_bit(new, bits, n % w);\\n}\",\n      \"bytes\": 269,\n      \"sha256\": \"c40a503938ee9495e1a072beeed19be6f017cee841467c8a9756d348594bde88\",\n      \"git_blob\": \"456280d9c2809e590db2718f6145e4ff79417c33\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"bitmap_bitremap_export\",\n      \"upstream_path\": \"lib/bitmap.c\",\n      \"first_line\": 574,\n      \"text\": \"EXPORT_SYMBOL(bitmap_bitremap);\",\n      \"bytes\": 31,\n      \"sha256\": \"222e9515e7db9c80311fcdebc505e094ba2ca24c55c20bc69c92555f78745ad0\",\n      \"git_blob\": \"fdd3a8bcd9df66264cd0a8d0db3d52cd677a3328\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"bitmap_bitremap_declaration\",\n      \"upstream_path\": \"include/linux/bitmap.h\",\n      \"first_line\": 229,\n      \"text\": \"int bitmap_bitremap(int oldbit,\\n\\t\\tconst unsigned long *old, const unsigned long *new, int bits);\",\n      \"bytes\": 96,\n      \"sha256\": \"f4050d9768e310aa538bca5be73bbfc7ab3b8a9f713055d3a222ec7edb9fcebb\",\n      \"git_blob\": \"4b4607040d10766631a6b1cd5b7e4a082ea3bfb5\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"find_nth_bit\",\n      \"upstream_path\": \"include/linux/find.h\",\n      \"first_line\": 229,\n      \"text\": \"static __always_inline\\nunsigned long find_nth_bit(const unsigned long *addr, unsigned long size, unsigned long n)\\n{\\n\\tif (n >= size)\\n\\t\\treturn size;\\n\\n\\tif (small_const_nbits(size)) {\\n\\t\\tunsigned long val =  *addr & GENMASK(size - 1, 0);\\n\\n\\t\\treturn val ? fns(val, n) : size;\\n\\t}\\n\\n\\treturn __find_nth_bit(addr, size, n);\\n}\",\n      \"bytes\": 313,\n      \"sha256\": \"5e0040345d1d7ad6cab8cc8988573d86659568a521644fb78bce63623614278c\",\n      \"git_blob\": \"bf717fed97b1067a6ea1545351520267aa37223b\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"FIND_NTH_BIT\",\n      \"upstream_path\": \"lib/find_bit.c\",\n      \"first_line\": 72,\n      \"text\": \"#define FIND_NTH_BIT(FETCH, size, num)\\t\\t\\t\\t\\t\\t\\\\\\n({\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tunsigned long sz = (size), nr = (num), idx, w, tmp = 0;\\t\\t\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tfor (idx = 0; (idx + 1) * BITS_PER_LONG <= sz; idx++) {\\t\\t\\t\\\\\\n\\t\\tif (idx * BITS_PER_LONG + nr >= sz)\\t\\t\\t\\t\\\\\\n\\t\\t\\tgoto out;\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\ttmp = (FETCH);\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\tw = hweight_long(tmp);\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\tif (w > nr)\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\t\\tgoto found;\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\tnr -= w;\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\t}\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tif (sz % BITS_PER_LONG)\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\t\\ttmp = (FETCH) & BITMAP_LAST_WORD_MASK(sz);\\t\\t\\t\\\\\\nfound:\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tsz = idx * BITS_PER_LONG + fns(tmp, nr);\\t\\t\\t\\t\\\\\\nout:\\t\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n\\tsz;\\t\\t\\t\\t\\t\\t\\t\\t\\t\\\\\\n})\",\n      \"bytes\": 606,\n      \"sha256\": \"728a258bfcb2e91bd51501c11ec81a0c2ec7849a25d9497dfa4647aab989d06b\",\n      \"git_blob\": \"e3925f318bd12c616f887777f315a4b86c613fed\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"__find_nth_bit\",\n      \"upstream_path\": \"lib/find_bit.c\",\n      \"first_line\": 162,\n      \"text\": \"unsigned long __find_nth_bit(const unsigned long *addr, unsigned long size, unsigned long n)\\n{\\n\\treturn FIND_NTH_BIT(addr[idx], size, n);\\n}\",\n      \"bytes\": 138,\n      \"sha256\": \"d6ac7685f35f923e6b3127bf76911e547c0ebf0c8f6ea823a4ad697c44b3de31\",\n      \"git_blob\": \"3dceb1edcfa44b18a3c73769fc79f93d3b8a5815\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"fns\",\n      \"upstream_path\": \"include/linux/bitops.h\",\n      \"first_line\": 292,\n      \"text\": \"static inline unsigned int fns(unsigned long word, unsigned int n)\\n{\\n\\twhile (word && n--)\\n\\t\\tword &= word - 1;\\n\\n\\treturn word ? __ffs(word) : BITS_PER_LONG;\\n}\",\n      \"bytes\": 156,\n      \"sha256\": \"998ae52985611ed9cd771e52b71ef3520036912abb6121bc6232328371c92e42\",\n      \"git_blob\": \"69331e9266a554e1f4ef1c886c43eccc7d7b2564\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"variable__ffs\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"first_line\": 243,\n      \"text\": \"static __always_inline __attribute_const__ unsigned long variable__ffs(unsigned long word)\\n{\\n\\tasm(\\\"tzcnt %1,%0\\\"\\n\\t\\t: \\\"=r\\\" (word)\\n\\t\\t: ASM_INPUT_RM (word));\\n\\treturn word;\\n}\",\n      \"bytes\": 169,\n      \"sha256\": \"5f1a3a94f07227a6704b82d32d9032d2c9f3b6edf99f59468f4e8a3ce453c7e1\",\n      \"git_blob\": \"ad23f59f15984f2137bd6146e747ae741661d4aa\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"arch___ffs\",\n      \"upstream_path\": \"arch/x86/include/asm/bitops.h\",\n      \"first_line\": 257,\n      \"text\": \"#define __ffs(word)\\t\\t\\t\\t\\\\\\n\\t(__builtin_constant_p(word) ?\\t\\t\\\\\\n\\t (unsigned long)__builtin_ctzl(word) :\\t\\\\\\n\\t variable__ffs(word))\",\n      \"bytes\": 123,\n      \"sha256\": \"83330d250a6649ae6464bbae486787e1d0ca2e71e25521a28412f5e52b172985\",\n      \"git_blob\": \"6f423c89ce0f76316f018391abcdcce78d212d4b\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"generic___ffs\",\n      \"upstream_path\": \"include/asm-generic/bitops/__ffs.h\",\n      \"first_line\": 13,\n      \"text\": \"static __always_inline __attribute_const__ unsigned int generic___ffs(unsigned long word)\\n{\\n\\tunsigned int num = 0;\\n\\n#if BITS_PER_LONG == 64\\n\\tif ((word & 0xffffffff) == 0) {\\n\\t\\tnum += 32;\\n\\t\\tword >>= 32;\\n\\t}\\n#endif\\n\\tif ((word & 0xffff) == 0) {\\n\\t\\tnum += 16;\\n\\t\\tword >>= 16;\\n\\t}\\n\\tif ((word & 0xff) == 0) {\\n\\t\\tnum += 8;\\n\\t\\tword >>= 8;\\n\\t}\\n\\tif ((word & 0xf) == 0) {\\n\\t\\tnum += 4;\\n\\t\\tword >>= 4;\\n\\t}\\n\\tif ((word & 0x3) == 0) {\\n\\t\\tnum += 2;\\n\\t\\tword >>= 2;\\n\\t}\\n\\tif ((word & 0x1) == 0)\\n\\t\\tnum += 1;\\n\\treturn num;\\n}\",\n      \"bytes\": 487,\n      \"sha256\": \"31db352549a5b6c82fe8f5b9ddf2802c69e9338ecdf1e9e4990d67f8666eef41\",\n      \"git_blob\": \"97a1d752fd3ce6dbf534f2a7298325293d693f8c\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"generic___ffs_alias\",\n      \"upstream_path\": \"include/asm-generic/bitops/__ffs.h\",\n      \"first_line\": 44,\n      \"text\": \"#ifndef __HAVE_ARCH___FFS\\n#define __ffs(word) generic___ffs(word)\\n#endif\",\n      \"bytes\": 72,\n      \"sha256\": \"95925fbb9b3c1a7ac054a9a6c949e246780277dcce986d3c419dda2bbf0e5e98\",\n      \"git_blob\": \"28f4fd8ddcc673fe50d2527a7e60adff032114ed\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"GENMASK_INPUT_CHECK\",\n      \"upstream_path\": \"include/linux/bits.h\",\n      \"first_line\": 34,\n      \"text\": \"#define GENMASK_INPUT_CHECK(h, l) BUILD_BUG_ON_ZERO(const_true((l) > (h)))\",\n      \"bytes\": 74,\n      \"sha256\": \"c564386d0c8d40f0211f137af0655b82847ee4161d64777349072fb8942f733f\",\n      \"git_blob\": \"4549a7f810e0b15ccb9b7b137f659b180c62d047\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"GENMASK_TYPE\",\n      \"upstream_path\": \"include/linux/bits.h\",\n      \"first_line\": 46,\n      \"text\": \"#define GENMASK_TYPE(t, h, l)\\t\\t\\t\\t\\t\\\\\\n\\t((t)(GENMASK_INPUT_CHECK(h, l) +\\t\\t\\t\\\\\\n\\t     (type_max(t) << (l) &\\t\\t\\t\\t\\\\\\n\\t      type_max(t) >> (BITS_PER_TYPE(t) - 1 - (h)))))\",\n      \"bytes\": 160,\n      \"sha256\": \"d51d692e52c0a00213101f47b2cf9efa9d0fa29ad9930d3db111541e5d5a8884\",\n      \"git_blob\": \"a72875055dc4c07398a4ec8f092bdda91fcc3384\",\n      \"mode\": 420\n    },\n    {\n      \"name\": \"GENMASK\",\n      \"upstream_path\": \"include/linux/bits.h\",\n      \"first_line\": 51,\n      \"text\": \"#define GENMASK(h, l)\\t\\tGENMASK_TYPE(unsigned long, h, l)\",\n      \"bytes\": 56,\n      \"sha256\": \"e676a1a517801ba83a9853335dfb2cacaba45c83102afcab395b7ca1ed81e149\",\n      \"git_blob\": \"54f99c92c9d341d3bda1f0294f2cf0ceb161f697\",\n      \"mode\": 420\n    }\n  ],\n  \"exact_source_notes\": [\n    \"Both scalar C arguments and the return are int. Each raw carrier is an exact u64, normalized by low32; identity returns sign-extend signed32 to u64.\",\n    \"Count admits signed bits in [0,32768]. Negative signed counts and larger counts reject. Negative oldbit is admitted and returns its sign-extended identity after the new weight phase.\",\n    \"New weight precedes the complete old position-to-ordinal phase. Weight zero cannot skip old extent validation, target load, or a set-bit prefix rank.\",\n    \"Zero bits performs no data loads and returns normalized signed oldbit. Both complete capture caps precede this path.\",\n    \"Two complete stable readonly captures, including duplicate values and permitted readonly aliases, retain every byte. Neither buffer is written. Cap4096 each; little-endian captured value model, not concurrent C pointer execution.\",\n    \"New capture must contain ceil(bits/W)*(W/8) bytes before weight. Old capture only needs its full target W-bit word when low32(oldbit)<bits; no old suffix extent is demanded.\",\n    \"New weight and nth selection mask logical tail. Old prefix rank excludes the target bit.\",\n    \"For n>=0 and w>0, n%w is a valid set-bit ordinal in stable new data. The general >=size failure of find_nth_bit is unreachable here.\",\n    \"Admitted identity oldbit=-22 and refusal EINVAL share an encoded return; explicit admission and reason evidence distinguish them.\",\n    \"bitmap_ord_to_pos is absent and is not a dependency.\"\n  ]\n}\n"
ABI_BYTES = "{\n  \"schema\": \"heptakernel.native-linux-bitmap-bitremap-v1-abi.v1\",\n  \"profile\": \"hepta.hia.program.disjoint.v1\",\n  \"source\": \"src/linux_bitmap_bitremap_v1.hepta\",\n  \"source_identity\": {\n    \"bytes\": 42603,\n    \"git_blob\": \"97c7f33d5b6df8f2e46531efe08050c7aa4de4a9\",\n    \"sha256\": \"0b6e544acaac6ce0b7820bb8547b7e9cdb94404a99aeaf362ea45a50edcee15c\"\n  },\n  \"source_counts\": {\n    \"functions\": 7,\n    \"blocks\": 73,\n    \"instructions\": 456\n  },\n  \"export_count\": 2,\n  \"expected_metadata_bytes\": 672,\n  \"metadata_contract\": 1,\n  \"imports\": [],\n  \"import_count\": 0,\n  \"exports\": [\n    {\n      \"name\": \"native_linux_bitmap_bitremap32_v1\",\n      \"operation\": \"bitmap_bitremap\",\n      \"unsigned_long_bits\": 32,\n      \"c_int_bits\": 32,\n      \"parameters\": [\n        \"old:readbuf\",\n        \"new:readbuf\",\n        \"raw_oldbit:u64\",\n        \"raw_bits:u64\"\n      ],\n      \"parameter_codes\": [\n        6,\n        6,\n        1,\n        1\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"metadata_contract\": 1,\n      \"effects\": [\n        \"read\",\n        \"trap\"\n      ],\n      \"effect_mask\": 10,\n      \"scalar_register_words\": 6,\n      \"output_argument_index\": null,\n      \"normalization\": \"Preserve both complete raw-u64 carriers; independently apply C int low32, with identity result sign extension.\"\n    },\n    {\n      \"name\": \"native_linux_bitmap_bitremap64_v1\",\n      \"operation\": \"bitmap_bitremap\",\n      \"unsigned_long_bits\": 64,\n      \"c_int_bits\": 32,\n      \"parameters\": [\n        \"old:readbuf\",\n        \"new:readbuf\",\n        \"raw_oldbit:u64\",\n        \"raw_bits:u64\"\n      ],\n      \"parameter_codes\": [\n        6,\n        6,\n        1,\n        1\n      ],\n      \"result\": \"u64\",\n      \"result_code\": 1,\n      \"metadata_contract\": 1,\n      \"effects\": [\n        \"read\",\n        \"trap\"\n      ],\n      \"effect_mask\": 10,\n      \"scalar_register_words\": 6,\n      \"output_argument_index\": null,\n      \"normalization\": \"Preserve both complete raw-u64 carriers; independently apply C int low32, with identity result sign extension.\"\n    }\n  ],\n  \"linux_reference\": {\n    \"repository\": \"gregkh/linux\",\n    \"commit\": \"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\n    \"lock\": \"compatibility/native-linux-bitmap-bitremap-v1-linux-source-lock.json\",\n    \"function\": \"lib/bitmap.c:bitmap_bitremap\",\n    \"upstream_linkage\": \"int return and EXPORT_SYMBOL(bitmap_bitremap)\"\n  },\n  \"linux_source_lock\": \"compatibility/native-linux-bitmap-bitremap-v1-linux-source-lock.json\",\n  \"input_domain\": [\n    \"Both scalar C arguments and the return are int. Each raw carrier is an exact u64, normalized by low32; identity returns sign-extend signed32 to u64.\",\n    \"Count admits signed bits in [0,32768]. Negative signed counts and larger counts reject. Negative oldbit is admitted and returns its sign-extended identity after the new weight phase.\",\n    \"New weight precedes the complete old position-to-ordinal phase. Weight zero cannot skip old extent validation, target load, or a set-bit prefix rank.\",\n    \"Zero bits performs no data loads and returns normalized signed oldbit. Both complete capture caps precede this path.\",\n    \"Two complete stable readonly captures, including duplicate values and permitted readonly aliases, retain every byte. Neither buffer is written. Cap4096 each; little-endian captured value model, not concurrent C pointer execution.\",\n    \"New capture must contain ceil(bits/W)*(W/8) bytes before weight. Old capture only needs its full target W-bit word when low32(oldbit)<bits; no old suffix extent is demanded.\",\n    \"New weight and nth selection mask logical tail. Old prefix rank excludes the target bit.\",\n    \"For n>=0 and w>0, n%w is a valid set-bit ordinal in stable new data. The general >=size failure of find_nth_bit is unreachable here.\",\n    \"Admitted identity oldbit=-22 and refusal EINVAL share an encoded return; explicit admission and reason evidence distinguish them.\",\n    \"bitmap_ord_to_pos is absent and is not a dependency.\"\n  ],\n  \"admission_order\": [\n    \"old complete capture<=4096\",\n    \"new complete capture<=4096\",\n    \"normalize signed C int count low32 and admit0..32768\",\n    \"zero bits returns normalized oldbit identity with no data access\",\n    \"new complete profile-word extent before weight loads\",\n    \"complete all new logical weight loads and scalar summaries\",\n    \"old position outside or negative returns identity after new weight\",\n    \"old full target word extent before old target loads\",\n    \"unset old target returns identity\",\n    \"set old target always completes strict prefix rank, including when new weight zero\",\n    \"w zero returns identity; otherwise checked positive-weight remainder and bounded selected128-byte rescan\"\n  ],\n  \"output\": {\n    \"kind\": \"u64 encoding of signed C int return or EINVAL\",\n    \"identity_range_signed32\": [\n      -2147483648,\n      2147483647\n    ],\n    \"mapped_bit_range\": [\n      0,\n      32767\n    ],\n    \"domain_refusal_signed_errno\": -22,\n    \"domain_refusal_return_u64\": \"18446744073709551594\",\n    \"identity_minus22_is_admitted\": true,\n    \"mutable_roots\": 0,\n    \"readonly_roots\": 2,\n    \"root_state\": \"Both complete captures and all external guards remain unchanged on success and refusal.\"\n  },\n  \"byte_order\": \"little-endian\",\n  \"alias_contract\": \"Two stable readonly roots may duplicate or alias each other. Checked byte loads provide an unaligned-safe numeric value mapping. No unaligned C pointer, atomic or volatile compatibility is claimed.\",\n  \"source_interpreter_bounds\": {\n    \"active_frames\": 4,\n    \"instruction_fuel\": 65536,\n    \"block_fuel\": 8192,\n    \"max_source_bytes\": 65536,\n    \"max_source_lines\": 1024,\n    \"blocks_per_function\": 40,\n    \"instructions_per_block\": 16,\n    \"typed_parameters_per_block\": 16,\n    \"physical_parameters_per_block\": 16,\n    \"actual_max_typed_parameters\": 14,\n    \"actual_max_physical_parameters\": 16\n  },\n  \"exact_static_cost\": {\n    \"proof\": {\n      \"bytes\": 37511,\n      \"sha256\": \"3b577e392640d93fe738cb9b3b26402148eb3c6532155e53c86e7947b2beb582\",\n      \"git_blob\": \"a8e492ffb5123b0eb80bc35e49690fe565ad80ab\",\n      \"mode\": 420\n    },\n    \"independent_metric_upper_bounds\": {\n      \"32\": {\n        \"instructions\": {\n          \"value\": 64878,\n          \"bits\": 32767,\n          \"oldbit\": 32761,\n          \"selected_bit\": 32766\n        },\n        \"blocks\": {\n          \"value\": 4651,\n          \"bits\": 32761,\n          \"oldbit\": 32760,\n          \"selected_bit\": 28671\n        },\n        \"loads\": {\n          \"value\": 8324,\n          \"bits\": 32762,\n          \"oldbit\": 32761,\n          \"selected_bit\": 1016\n        }\n      },\n      \"64\": {\n        \"instructions\": {\n          \"value\": 64910,\n          \"bits\": 32767,\n          \"oldbit\": 32761,\n          \"selected_bit\": 32766\n        },\n        \"blocks\": {\n          \"value\": 4655,\n          \"bits\": 32761,\n          \"oldbit\": 32760,\n          \"selected_bit\": 28671\n        },\n        \"loads\": {\n          \"value\": 8328,\n          \"bits\": 32762,\n          \"oldbit\": 32761,\n          \"selected_bit\": 1016\n        }\n      }\n    },\n    \"attaining_metric_witnesses\": [\n      {\n        \"word_bits\": 32,\n        \"metric\": \"instructions\",\n        \"instructions\": 64878,\n        \"blocks\": 4650,\n        \"loads\": 8324,\n        \"bits\": 32767,\n        \"oldbit\": 32766,\n        \"selected_bit\": 32766,\n        \"old_capture\": {\n          \"bytes\": 4096,\n          \"formula\": \"((1 << selected_bit) - 1) | (1 << oldbit)\",\n          \"encoding\": \"little-endian zero padded full4096\"\n        },\n        \"new_capture\": {\n          \"bytes\": 4096,\n          \"pattern\": \"ff\"\n        },\n        \"weight_new\": 32767,\n        \"rank_old\": 32766\n      },\n      {\n        \"word_bits\": 32,\n        \"metric\": \"blocks\",\n        \"instructions\": 64858,\n        \"blocks\": 4651,\n        \"loads\": 8323,\n        \"bits\": 32761,\n        \"oldbit\": 32760,\n        \"selected_bit\": 28671,\n        \"old_capture\": {\n          \"bytes\": 4096,\n          \"formula\": \"((1 << selected_bit) - 1) | (1 << oldbit)\",\n          \"encoding\": \"little-endian zero padded full4096\"\n        },\n        \"new_capture\": {\n          \"bytes\": 4096,\n          \"pattern\": \"ff\"\n        },\n        \"weight_new\": 32761,\n        \"rank_old\": 28671\n      },\n      {\n        \"word_bits\": 32,\n        \"metric\": \"loads\",\n        \"instructions\": 64744,\n        \"blocks\": 4614,\n        \"loads\": 8324,\n        \"bits\": 32762,\n        \"oldbit\": 32761,\n        \"selected_bit\": 1016,\n        \"old_capture\": {\n          \"bytes\": 4096,\n          \"formula\": \"((1 << selected_bit) - 1) | (1 << oldbit)\",\n          \"encoding\": \"little-endian zero padded full4096\"\n        },\n        \"new_capture\": {\n          \"bytes\": 4096,\n          \"pattern\": \"ff\"\n        },\n        \"weight_new\": 32762,\n        \"rank_old\": 1016\n      },\n      {\n        \"word_bits\": 64,\n        \"metric\": \"instructions\",\n        \"instructions\": 64910,\n        \"blocks\": 4654,\n        \"loads\": 8328,\n        \"bits\": 32767,\n        \"oldbit\": 32766,\n        \"selected_bit\": 32766,\n        \"old_capture\": {\n          \"bytes\": 4096,\n          \"formula\": \"((1 << selected_bit) - 1) | (1 << oldbit)\",\n          \"encoding\": \"little-endian zero padded full4096\"\n        },\n        \"new_capture\": {\n          \"bytes\": 4096,\n          \"pattern\": \"ff\"\n        },\n        \"weight_new\": 32767,\n        \"rank_old\": 32766\n      },\n      {\n        \"word_bits\": 64,\n        \"metric\": \"blocks\",\n        \"instructions\": 64890,\n        \"blocks\": 4655,\n        \"loads\": 8327,\n        \"bits\": 32761,\n        \"oldbit\": 32760,\n        \"selected_bit\": 28671,\n        \"old_capture\": {\n          \"bytes\": 4096,\n          \"formula\": \"((1 << selected_bit) - 1) | (1 << oldbit)\",\n          \"encoding\": \"little-endian zero padded full4096\"\n        },\n        \"new_capture\": {\n          \"bytes\": 4096,\n          \"pattern\": \"ff\"\n        },\n        \"weight_new\": 32761,\n        \"rank_old\": 28671\n      },\n      {\n        \"word_bits\": 64,\n        \"metric\": \"loads\",\n        \"instructions\": 64776,\n        \"blocks\": 4618,\n        \"loads\": 8328,\n        \"bits\": 32762,\n        \"oldbit\": 32761,\n        \"selected_bit\": 1016,\n        \"old_capture\": {\n          \"bytes\": 4096,\n          \"formula\": \"((1 << selected_bit) - 1) | (1 << oldbit)\",\n          \"encoding\": \"little-endian zero padded full4096\"\n        },\n        \"new_capture\": {\n          \"bytes\": 4096,\n          \"pattern\": \"ff\"\n        },\n        \"weight_new\": 32762,\n        \"rank_old\": 1016\n      }\n    ]\n  },\n  \"qualification\": {\n    \"state\": \"UNEXECUTED\",\n    \"source_tests\": 0,\n    \"compiler_invocations\": 0,\n    \"native_calls\": 0,\n    \"guest_executions\": 0\n  }\n}\n"
PUBLIC_SOURCE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_bitmap_bitremap32_v1,native_linux_bitmap_bitremap64_v1)\nfn native_linux_bitmap_bitremap32_v1(start_old:readbuf,start_new:readbuf,start_raw_pos:u64,start_raw_bits:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_old:readbuf,start_new:readbuf,start_raw_pos:u64,start_raw_bits:u64)\n  start_log:u64 = const() {\"value\":5}\n  start_value:u64 = call(start_old,start_new,start_raw_pos,start_raw_bits,start_log) {\"function\":\"bitmap_bitremap_engine\"}\n  ret(start_value)\nend\nfn native_linux_bitmap_bitremap64_v1(start_old:readbuf,start_new:readbuf,start_raw_pos:u64,start_raw_bits:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_old:readbuf,start_new:readbuf,start_raw_pos:u64,start_raw_bits:u64)\n  start_log:u64 = const() {\"value\":6}\n  start_value:u64 = call(start_old,start_new,start_raw_pos,start_raw_bits,start_log) {\"function\":\"bitmap_bitremap_engine\"}\n  ret(start_value)\nend\nfn bitmap_bitremap_count(start_data:readbuf,start_begin:usize,start_ceiling:usize,start_bits:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_data:readbuf,start_begin:usize,start_ceiling:usize,start_bits:u64)\n  start_three:u64 = const() {\"value\":3}\n  start_ceil64:u64 = int.cast(start_ceiling) {\"mode\":\"wrap\"}\n  start_cap:u64 = int.shl.checked(start_ceil64,start_three)\n  start_smaller:bool = compare.lt(start_bits,start_cap)\n  branch start_smaller bounds(start_data,start_begin,start_bits) bounds(start_data,start_begin,start_cap)\nblock bounds(bounds_data:readbuf,bounds_begin:usize,bounds_bits:u64)\n  bounds_three:u64 = const() {\"value\":3}\n  bounds_begin64:u64 = int.cast(bounds_begin) {\"mode\":\"wrap\"}\n  bounds_beginbit:u64 = int.shl.checked(bounds_begin64,bounds_three)\n  bounds_empty:bool = compare.ge(bounds_beginbit,bounds_bits)\n  branch bounds_empty empty() initialize(bounds_data,bounds_begin,bounds_bits)\nblock initialize(initialize_data:readbuf,initialize_begin:usize,initialize_bits:u64)\n  initialize_mul:u64 = const() {\"value\":35185445863425}\n  initialize_mask:u64 = const() {\"value\":76861433640456465}\n  initialize_mod:u64 = const() {\"value\":15}\n  initialize_one:usize = const() {\"value\":1}\n  initialize_step:usize = const() {\"value\":16}\n  initialize_three:u64 = const() {\"value\":3}\n  initialize_seven:u64 = const() {\"value\":7}\n  initialize_tail:u64 = bit.and(initialize_bits,initialize_seven)\n  initialize_end64:u64 = int.shr.checked(initialize_bits,initialize_three)\n  initialize_end:usize = int.cast(initialize_end64) {\"mode\":\"wrap\"}\n  initialize_sum:u64 = const() {\"value\":0}\n  initialize_next_end:usize = int.add.wrap(initialize_begin,initialize_step)\n  initialize_fast:bool = compare.le(initialize_next_end,initialize_end)\n  branch initialize_fast fast0(initialize_data,initialize_begin,initialize_next_end,initialize_end,initialize_sum,initialize_mul,initialize_mask,initialize_mod,initialize_one,initialize_step,initialize_tail) remainder_gate(initialize_data,initialize_begin,initialize_end,initialize_sum,initialize_mul,initialize_mask,initialize_mod,initialize_one,initialize_tail)\nblock fast0(fast0_data:readbuf,fast0_at:usize,fast0_next_end:usize,fast0_end:usize,fast0_sum:u64,fast0_mul:u64,fast0_mask:u64,fast0_mod:u64,fast0_one:usize,fast0_step:usize,fast0_tail:u64)\n  fast0_b0:u8 = buffer.load(fast0_data,fast0_at)\n  fast0_v0:u64 = int.cast(fast0_b0) {\"mode\":\"wrap\"}\n  fast0_p0:u64 = int.mul.wrap(fast0_v0,fast0_mul)\n  fast0_m0:u64 = bit.and(fast0_p0,fast0_mask)\n  fast0_n0:u64 = int.rem.checked(fast0_m0,fast0_mod)\n  fast0_s0:u64 = int.add.wrap(fast0_sum,fast0_n0)\n  fast0_i1:usize = int.add.wrap(fast0_at,fast0_one)\n  fast0_b1:u8 = buffer.load(fast0_data,fast0_i1)\n  fast0_v1:u64 = int.cast(fast0_b1) {\"mode\":\"wrap\"}\n  fast0_p1:u64 = int.mul.wrap(fast0_v1,fast0_mul)\n  fast0_m1:u64 = bit.and(fast0_p1,fast0_mask)\n  fast0_n1:u64 = int.rem.checked(fast0_m1,fast0_mod)\n  fast0_s1:u64 = int.add.wrap(fast0_s0,fast0_n1)\n  fast0_i2:usize = int.add.wrap(fast0_i1,fast0_one)\n  jump fast1(fast0_data,fast0_i2,fast0_next_end,fast0_end,fast0_s1,fast0_mul,fast0_mask,fast0_mod,fast0_one,fast0_step,fast0_tail)\nblock fast1(fast1_data:readbuf,fast1_at:usize,fast1_next_end:usize,fast1_end:usize,fast1_sum:u64,fast1_mul:u64,fast1_mask:u64,fast1_mod:u64,fast1_one:usize,fast1_step:usize,fast1_tail:u64)\n  fast1_b0:u8 = buffer.load(fast1_data,fast1_at)\n  fast1_v0:u64 = int.cast(fast1_b0) {\"mode\":\"wrap\"}\n  fast1_p0:u64 = int.mul.wrap(fast1_v0,fast1_mul)\n  fast1_m0:u64 = bit.and(fast1_p0,fast1_mask)\n  fast1_n0:u64 = int.rem.checked(fast1_m0,fast1_mod)\n  fast1_s0:u64 = int.add.wrap(fast1_sum,fast1_n0)\n  fast1_i1:usize = int.add.wrap(fast1_at,fast1_one)\n  fast1_b1:u8 = buffer.load(fast1_data,fast1_i1)\n  fast1_v1:u64 = int.cast(fast1_b1) {\"mode\":\"wrap\"}\n  fast1_p1:u64 = int.mul.wrap(fast1_v1,fast1_mul)\n  fast1_m1:u64 = bit.and(fast1_p1,fast1_mask)\n  fast1_n1:u64 = int.rem.checked(fast1_m1,fast1_mod)\n  fast1_s1:u64 = int.add.wrap(fast1_s0,fast1_n1)\n  fast1_i2:usize = int.add.wrap(fast1_i1,fast1_one)\n  jump fast2(fast1_data,fast1_i2,fast1_next_end,fast1_end,fast1_s1,fast1_mul,fast1_mask,fast1_mod,fast1_one,fast1_step,fast1_tail)\nblock fast2(fast2_data:readbuf,fast2_at:usize,fast2_next_end:usize,fast2_end:usize,fast2_sum:u64,fast2_mul:u64,fast2_mask:u64,fast2_mod:u64,fast2_one:usize,fast2_step:usize,fast2_tail:u64)\n  fast2_b0:u8 = buffer.load(fast2_data,fast2_at)\n  fast2_v0:u64 = int.cast(fast2_b0) {\"mode\":\"wrap\"}\n  fast2_p0:u64 = int.mul.wrap(fast2_v0,fast2_mul)\n  fast2_m0:u64 = bit.and(fast2_p0,fast2_mask)\n  fast2_n0:u64 = int.rem.checked(fast2_m0,fast2_mod)\n  fast2_s0:u64 = int.add.wrap(fast2_sum,fast2_n0)\n  fast2_i1:usize = int.add.wrap(fast2_at,fast2_one)\n  fast2_b1:u8 = buffer.load(fast2_data,fast2_i1)\n  fast2_v1:u64 = int.cast(fast2_b1) {\"mode\":\"wrap\"}\n  fast2_p1:u64 = int.mul.wrap(fast2_v1,fast2_mul)\n  fast2_m1:u64 = bit.and(fast2_p1,fast2_mask)\n  fast2_n1:u64 = int.rem.checked(fast2_m1,fast2_mod)\n  fast2_s1:u64 = int.add.wrap(fast2_s0,fast2_n1)\n  fast2_i2:usize = int.add.wrap(fast2_i1,fast2_one)\n  jump fast3(fast2_data,fast2_i2,fast2_next_end,fast2_end,fast2_s1,fast2_mul,fast2_mask,fast2_mod,fast2_one,fast2_step,fast2_tail)\nblock fast3(fast3_data:readbuf,fast3_at:usize,fast3_next_end:usize,fast3_end:usize,fast3_sum:u64,fast3_mul:u64,fast3_mask:u64,fast3_mod:u64,fast3_one:usize,fast3_step:usize,fast3_tail:u64)\n  fast3_b0:u8 = buffer.load(fast3_data,fast3_at)\n  fast3_v0:u64 = int.cast(fast3_b0) {\"mode\":\"wrap\"}\n  fast3_p0:u64 = int.mul.wrap(fast3_v0,fast3_mul)\n  fast3_m0:u64 = bit.and(fast3_p0,fast3_mask)\n  fast3_n0:u64 = int.rem.checked(fast3_m0,fast3_mod)\n  fast3_s0:u64 = int.add.wrap(fast3_sum,fast3_n0)\n  fast3_i1:usize = int.add.wrap(fast3_at,fast3_one)\n  fast3_b1:u8 = buffer.load(fast3_data,fast3_i1)\n  fast3_v1:u64 = int.cast(fast3_b1) {\"mode\":\"wrap\"}\n  fast3_p1:u64 = int.mul.wrap(fast3_v1,fast3_mul)\n  fast3_m1:u64 = bit.and(fast3_p1,fast3_mask)\n  fast3_n1:u64 = int.rem.checked(fast3_m1,fast3_mod)\n  fast3_s1:u64 = int.add.wrap(fast3_s0,fast3_n1)\n  fast3_i2:usize = int.add.wrap(fast3_i1,fast3_one)\n  jump fast4(fast3_data,fast3_i2,fast3_next_end,fast3_end,fast3_s1,fast3_mul,fast3_mask,fast3_mod,fast3_one,fast3_step,fast3_tail)\nblock fast4(fast4_data:readbuf,fast4_at:usize,fast4_next_end:usize,fast4_end:usize,fast4_sum:u64,fast4_mul:u64,fast4_mask:u64,fast4_mod:u64,fast4_one:usize,fast4_step:usize,fast4_tail:u64)\n  fast4_b0:u8 = buffer.load(fast4_data,fast4_at)\n  fast4_v0:u64 = int.cast(fast4_b0) {\"mode\":\"wrap\"}\n  fast4_p0:u64 = int.mul.wrap(fast4_v0,fast4_mul)\n  fast4_m0:u64 = bit.and(fast4_p0,fast4_mask)\n  fast4_n0:u64 = int.rem.checked(fast4_m0,fast4_mod)\n  fast4_s0:u64 = int.add.wrap(fast4_sum,fast4_n0)\n  fast4_i1:usize = int.add.wrap(fast4_at,fast4_one)\n  fast4_b1:u8 = buffer.load(fast4_data,fast4_i1)\n  fast4_v1:u64 = int.cast(fast4_b1) {\"mode\":\"wrap\"}\n  fast4_p1:u64 = int.mul.wrap(fast4_v1,fast4_mul)\n  fast4_m1:u64 = bit.and(fast4_p1,fast4_mask)\n  fast4_n1:u64 = int.rem.checked(fast4_m1,fast4_mod)\n  fast4_s1:u64 = int.add.wrap(fast4_s0,fast4_n1)\n  fast4_i2:usize = int.add.wrap(fast4_i1,fast4_one)\n  jump fast5(fast4_data,fast4_i2,fast4_next_end,fast4_end,fast4_s1,fast4_mul,fast4_mask,fast4_mod,fast4_one,fast4_step,fast4_tail)\nblock fast5(fast5_data:readbuf,fast5_at:usize,fast5_next_end:usize,fast5_end:usize,fast5_sum:u64,fast5_mul:u64,fast5_mask:u64,fast5_mod:u64,fast5_one:usize,fast5_step:usize,fast5_tail:u64)\n  fast5_b0:u8 = buffer.load(fast5_data,fast5_at)\n  fast5_v0:u64 = int.cast(fast5_b0) {\"mode\":\"wrap\"}\n  fast5_p0:u64 = int.mul.wrap(fast5_v0,fast5_mul)\n  fast5_m0:u64 = bit.and(fast5_p0,fast5_mask)\n  fast5_n0:u64 = int.rem.checked(fast5_m0,fast5_mod)\n  fast5_s0:u64 = int.add.wrap(fast5_sum,fast5_n0)\n  fast5_i1:usize = int.add.wrap(fast5_at,fast5_one)\n  fast5_b1:u8 = buffer.load(fast5_data,fast5_i1)\n  fast5_v1:u64 = int.cast(fast5_b1) {\"mode\":\"wrap\"}\n  fast5_p1:u64 = int.mul.wrap(fast5_v1,fast5_mul)\n  fast5_m1:u64 = bit.and(fast5_p1,fast5_mask)\n  fast5_n1:u64 = int.rem.checked(fast5_m1,fast5_mod)\n  fast5_s1:u64 = int.add.wrap(fast5_s0,fast5_n1)\n  fast5_i2:usize = int.add.wrap(fast5_i1,fast5_one)\n  jump fast6(fast5_data,fast5_i2,fast5_next_end,fast5_end,fast5_s1,fast5_mul,fast5_mask,fast5_mod,fast5_one,fast5_step,fast5_tail)\nblock fast6(fast6_data:readbuf,fast6_at:usize,fast6_next_end:usize,fast6_end:usize,fast6_sum:u64,fast6_mul:u64,fast6_mask:u64,fast6_mod:u64,fast6_one:usize,fast6_step:usize,fast6_tail:u64)\n  fast6_b0:u8 = buffer.load(fast6_data,fast6_at)\n  fast6_v0:u64 = int.cast(fast6_b0) {\"mode\":\"wrap\"}\n  fast6_p0:u64 = int.mul.wrap(fast6_v0,fast6_mul)\n  fast6_m0:u64 = bit.and(fast6_p0,fast6_mask)\n  fast6_n0:u64 = int.rem.checked(fast6_m0,fast6_mod)\n  fast6_s0:u64 = int.add.wrap(fast6_sum,fast6_n0)\n  fast6_i1:usize = int.add.wrap(fast6_at,fast6_one)\n  fast6_b1:u8 = buffer.load(fast6_data,fast6_i1)\n  fast6_v1:u64 = int.cast(fast6_b1) {\"mode\":\"wrap\"}\n  fast6_p1:u64 = int.mul.wrap(fast6_v1,fast6_mul)\n  fast6_m1:u64 = bit.and(fast6_p1,fast6_mask)\n  fast6_n1:u64 = int.rem.checked(fast6_m1,fast6_mod)\n  fast6_s1:u64 = int.add.wrap(fast6_s0,fast6_n1)\n  fast6_i2:usize = int.add.wrap(fast6_i1,fast6_one)\n  jump fast7(fast6_data,fast6_i2,fast6_next_end,fast6_end,fast6_s1,fast6_mul,fast6_mask,fast6_mod,fast6_one,fast6_step,fast6_tail)\nblock fast7(fast7_data:readbuf,fast7_at:usize,fast7_next_end:usize,fast7_end:usize,fast7_sum:u64,fast7_mul:u64,fast7_mask:u64,fast7_mod:u64,fast7_one:usize,fast7_step:usize,fast7_tail:u64)\n  fast7_b0:u8 = buffer.load(fast7_data,fast7_at)\n  fast7_v0:u64 = int.cast(fast7_b0) {\"mode\":\"wrap\"}\n  fast7_p0:u64 = int.mul.wrap(fast7_v0,fast7_mul)\n  fast7_m0:u64 = bit.and(fast7_p0,fast7_mask)\n  fast7_n0:u64 = int.rem.checked(fast7_m0,fast7_mod)\n  fast7_s0:u64 = int.add.wrap(fast7_sum,fast7_n0)\n  fast7_i1:usize = int.add.wrap(fast7_at,fast7_one)\n  fast7_b1:u8 = buffer.load(fast7_data,fast7_i1)\n  fast7_v1:u64 = int.cast(fast7_b1) {\"mode\":\"wrap\"}\n  fast7_p1:u64 = int.mul.wrap(fast7_v1,fast7_mul)\n  fast7_m1:u64 = bit.and(fast7_p1,fast7_mask)\n  fast7_n1:u64 = int.rem.checked(fast7_m1,fast7_mod)\n  fast7_s1:u64 = int.add.wrap(fast7_s0,fast7_n1)\n  fast7_following:usize = int.add.wrap(fast7_next_end,fast7_step)\n  fast7_more:bool = compare.le(fast7_following,fast7_end)\n  branch fast7_more fast0(fast7_data,fast7_next_end,fast7_following,fast7_end,fast7_s1,fast7_mul,fast7_mask,fast7_mod,fast7_one,fast7_step,fast7_tail) remainder_gate(fast7_data,fast7_next_end,fast7_end,fast7_s1,fast7_mul,fast7_mask,fast7_mod,fast7_one,fast7_tail)\nblock remainder_gate(remainder_gate_data:readbuf,remainder_gate_at:usize,remainder_gate_end:usize,remainder_gate_sum:u64,remainder_gate_mul:u64,remainder_gate_mask:u64,remainder_gate_mod:u64,remainder_gate_one:usize,remainder_gate_tail:u64)\n  remainder_gate_more:bool = compare.lt(remainder_gate_at,remainder_gate_end)\n  branch remainder_gate_more remainder(remainder_gate_data,remainder_gate_at,remainder_gate_end,remainder_gate_sum,remainder_gate_mul,remainder_gate_mask,remainder_gate_mod,remainder_gate_one,remainder_gate_tail) tail_gate(remainder_gate_data,remainder_gate_end,remainder_gate_sum,remainder_gate_mul,remainder_gate_mask,remainder_gate_mod,remainder_gate_tail)\nblock remainder(remainder_data:readbuf,remainder_at:usize,remainder_end:usize,remainder_sum:u64,remainder_mul:u64,remainder_mask:u64,remainder_mod:u64,remainder_one:usize,remainder_tail:u64)\n  remainder_byte:u8 = buffer.load(remainder_data,remainder_at)\n  remainder_v:u64 = int.cast(remainder_byte) {\"mode\":\"wrap\"}\n  remainder_p:u64 = int.mul.wrap(remainder_v,remainder_mul)\n  remainder_m:u64 = bit.and(remainder_p,remainder_mask)\n  remainder_n:u64 = int.rem.checked(remainder_m,remainder_mod)\n  remainder_total:u64 = int.add.wrap(remainder_sum,remainder_n)\n  remainder_next:usize = int.add.wrap(remainder_at,remainder_one)\n  remainder_more:bool = compare.lt(remainder_next,remainder_end)\n  branch remainder_more remainder(remainder_data,remainder_next,remainder_end,remainder_total,remainder_mul,remainder_mask,remainder_mod,remainder_one,remainder_tail) tail_gate(remainder_data,remainder_end,remainder_total,remainder_mul,remainder_mask,remainder_mod,remainder_tail)\nblock tail_gate(tail_gate_data:readbuf,tail_gate_end:usize,tail_gate_sum:u64,tail_gate_mul:u64,tail_gate_mask:u64,tail_gate_mod:u64,tail_gate_tail:u64)\n  tail_gate_zero:u64 = const() {\"value\":0}\n  tail_gate_partial:bool = compare.ne(tail_gate_tail,tail_gate_zero)\n  branch tail_gate_partial tail(tail_gate_data,tail_gate_end,tail_gate_sum,tail_gate_mul,tail_gate_mask,tail_gate_mod,tail_gate_tail) finish(tail_gate_sum)\nblock tail(tail_data:readbuf,tail_end:usize,tail_sum:u64,tail_mul:u64,tail_mask:u64,tail_mod:u64,tail_tail:u64)\n  tail_byte:u8 = buffer.load(tail_data,tail_end)\n  tail_v:u64 = int.cast(tail_byte) {\"mode\":\"wrap\"}\n  tail_one:u64 = const() {\"value\":1}\n  tail_limit:u64 = int.shl.checked(tail_one,tail_tail)\n  tail_valid_mask:u64 = int.sub.wrap(tail_limit,tail_one)\n  tail_valid:u64 = bit.and(tail_v,tail_valid_mask)\n  tail_product:u64 = int.mul.wrap(tail_valid,tail_mul)\n  tail_selected:u64 = bit.and(tail_product,tail_mask)\n  tail_n:u64 = int.rem.checked(tail_selected,tail_mod)\n  tail_total:u64 = int.add.wrap(tail_sum,tail_n)\n  ret(tail_total)\nblock finish(finish_sum:u64)\n  ret(finish_sum)\nblock empty()\n  empty_zero:u64 = const() {\"value\":0}\n  ret(empty_zero)\nend\nfn bitmap_bitremap_pack(start_data:readbuf,start_begin:usize,start_bits:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_data:readbuf,start_begin:usize,start_bits:u64)\n  start_step:usize = const() {\"value\":128}\n  start_end0:usize = int.add.wrap(start_begin,start_step)\n  start_c0:u64 = call(start_data,start_begin,start_end0,start_bits) {\"function\":\"bitmap_bitremap_count\"}\n  start_end1:usize = int.add.wrap(start_end0,start_step)\n  start_c1:u64 = call(start_data,start_end0,start_end1,start_bits) {\"function\":\"bitmap_bitremap_count\"}\n  start_end2:usize = int.add.wrap(start_end1,start_step)\n  start_c2:u64 = call(start_data,start_end1,start_end2,start_bits) {\"function\":\"bitmap_bitremap_count\"}\n  start_end3:usize = int.add.wrap(start_end2,start_step)\n  start_c3:u64 = call(start_data,start_end2,start_end3,start_bits) {\"function\":\"bitmap_bitremap_count\"}\n  start_s13:u64 = const() {\"value\":13}\n  start_s26:u64 = const() {\"value\":26}\n  start_s39:u64 = const() {\"value\":39}\n  start_p1:u64 = int.shl.checked(start_c1,start_s13)\n  start_p2:u64 = int.shl.checked(start_c2,start_s26)\n  start_p3:u64 = int.shl.checked(start_c3,start_s39)\n  jump finish(start_c0,start_p1,start_p2,start_p3)\nblock finish(finish_c0:u64,finish_p1:u64,finish_p2:u64,finish_p3:u64)\n  finish_x1:u64 = bit.or(finish_c0,finish_p1)\n  finish_x2:u64 = bit.or(finish_x1,finish_p2)\n  finish_x3:u64 = bit.or(finish_x2,finish_p3)\n  ret(finish_x3)\nend\nfn bitmap_bitremap_rank(start_data:readbuf,start_pos:u64,start_bits:u64,start_log:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_data:readbuf,start_pos:u64,start_bits:u64,start_log:u64)\n  start_outside:bool = compare.ge(start_pos,start_bits)\n  branch start_outside not_set() extent(start_data,start_pos,start_log)\nblock extent(extent_data:readbuf,extent_pos:u64,extent_log:u64)\n  extent_three:u64 = const() {\"value\":3}\n  extent_one:u64 = const() {\"value\":1}\n  extent_logbytes:u64 = int.sub.wrap(extent_log,extent_three)\n  extent_word_index:u64 = int.shr.checked(extent_pos,extent_log)\n  extent_first:u64 = int.shl.checked(extent_word_index,extent_logbytes)\n  extent_unit:u64 = int.shl.checked(extent_one,extent_logbytes)\n  extent_end:u64 = int.add.wrap(extent_first,extent_unit)\n  extent_length:usize = buffer.len(extent_data)\n  extent_length64:u64 = int.cast(extent_length) {\"mode\":\"wrap\"}\n  extent_enough:bool = compare.le(extent_end,extent_length64)\n  branch extent_enough initialize(extent_data,extent_pos,extent_log,extent_first,extent_end) invalid()\nblock initialize(initialize_data:readbuf,initialize_pos:u64,initialize_log:u64,initialize_first:u64,initialize_end64:u64)\n  initialize_at:usize = int.cast(initialize_first) {\"mode\":\"wrap\"}\n  initialize_end:usize = int.cast(initialize_end64) {\"mode\":\"wrap\"}\n  initialize_zero:u64 = const() {\"value\":0}\n  initialize_one64:u64 = const() {\"value\":1}\n  initialize_one:usize = const() {\"value\":1}\n  initialize_eight:u64 = const() {\"value\":8}\n  initialize_width:u64 = int.shl.checked(initialize_one64,initialize_log)\n  initialize_mask:u64 = int.sub.wrap(initialize_width,initialize_one64)\n  initialize_bit:u64 = bit.and(initialize_pos,initialize_mask)\n  jump target(initialize_data,initialize_pos,initialize_at,initialize_end,initialize_zero,initialize_zero,initialize_bit,initialize_one,initialize_eight)\nblock target(target_data:readbuf,target_pos:u64,target_at:usize,target_end:usize,target_shift:u64,target_word:u64,target_bit:u64,target_one:usize,target_eight:u64)\n  target_byte:u8 = buffer.load(target_data,target_at)\n  target_wide:u64 = int.cast(target_byte) {\"mode\":\"wrap\"}\n  target_moved:u64 = int.shl.checked(target_wide,target_shift)\n  target_merged:u64 = bit.or(target_word,target_moved)\n  target_next:usize = int.add.wrap(target_at,target_one)\n  target_next_shift:u64 = int.add.wrap(target_shift,target_eight)\n  target_more:bool = compare.lt(target_next,target_end)\n  branch target_more target(target_data,target_pos,target_next,target_end,target_next_shift,target_merged,target_bit,target_one,target_eight) test(target_data,target_pos,target_merged,target_bit)\nblock test(test_data:readbuf,test_pos:u64,test_word:u64,test_bit:u64)\n  test_moved:u64 = int.shr.checked(test_word,test_bit)\n  test_one:u64 = const() {\"value\":1}\n  test_selected:u64 = bit.and(test_moved,test_one)\n  test_zero:u64 = const() {\"value\":0}\n  test_set:bool = compare.ne(test_selected,test_zero)\n  branch test_set prefix(test_data,test_pos) not_set()\nblock prefix(prefix_data:readbuf,prefix_pos:u64)\n  prefix_zero:usize = const() {\"value\":0}\n  prefix_end:usize = const() {\"value\":4096}\n  prefix_rank:u64 = call(prefix_data,prefix_zero,prefix_end,prefix_pos) {\"function\":\"bitmap_bitremap_count\"}\n  ret(prefix_rank)\nblock not_set()\n  not_set_value:u64 = const() {\"value\":18446744073709551615}\n  ret(not_set_value)\nblock invalid()\n  invalid_value:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_value)\nend\nfn bitmap_bitremap_select(start_data:readbuf,start_begin:usize,start_packed:u64,start_rank:u64,start_bits:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_data:readbuf,start_begin:usize,start_packed:u64,start_rank:u64,start_bits:u64)\n  start_mask:u64 = const() {\"value\":8191}\n  start_shift:u64 = const() {\"value\":13}\n  start_step:usize = const() {\"value\":128}\n  jump group(start_data,start_begin,start_packed,start_rank,start_bits,start_mask,start_shift,start_step)\nblock group(group_data:readbuf,group_begin:usize,group_packed:u64,group_rank:u64,group_bits:u64,group_mask:u64,group_shift:u64,group_step:usize)\n  group_weight:u64 = bit.and(group_packed,group_mask)\n  group_chosen:bool = compare.lt(group_rank,group_weight)\n  group_next_rank:u64 = int.sub.wrap(group_rank,group_weight)\n  group_next_pack:u64 = int.shr.checked(group_packed,group_shift)\n  group_next_begin:usize = int.add.wrap(group_begin,group_step)\n  branch group_chosen extent(group_data,group_begin,group_next_begin,group_rank,group_bits) group(group_data,group_next_begin,group_next_pack,group_next_rank,group_bits,group_mask,group_shift,group_step)\nblock extent(extent_data:readbuf,extent_begin:usize,extent_group_end:usize,extent_rank:u64,extent_bits:u64)\n  extent_three:u64 = const() {\"value\":3}\n  extent_full64:u64 = int.shr.checked(extent_bits,extent_three)\n  extent_full:usize = int.cast(extent_full64) {\"mode\":\"wrap\"}\n  extent_partial_group:bool = compare.lt(extent_full,extent_group_end)\n  branch extent_partial_group initialize(extent_data,extent_begin,extent_full,extent_rank,extent_bits) initialize(extent_data,extent_begin,extent_group_end,extent_rank,extent_bits)\nblock initialize(initialize_data:readbuf,initialize_begin:usize,initialize_end:usize,initialize_rank:u64,initialize_bits:u64)\n  initialize_mul:u64 = const() {\"value\":35185445863425}\n  initialize_mask:u64 = const() {\"value\":76861433640456465}\n  initialize_mod:u64 = const() {\"value\":15}\n  initialize_one:usize = const() {\"value\":1}\n  initialize_full:bool = compare.lt(initialize_begin,initialize_end)\n  branch initialize_full byte(initialize_data,initialize_begin,initialize_end,initialize_rank,initialize_bits,initialize_mul,initialize_mask,initialize_mod,initialize_one) partial_guard(initialize_data,initialize_end,initialize_rank,initialize_bits,initialize_mul,initialize_mask,initialize_mod)\nblock byte(byte_data:readbuf,byte_at:usize,byte_end:usize,byte_rank:u64,byte_bits:u64,byte_mul:u64,byte_mask:u64,byte_mod:u64,byte_one:usize)\n  byte_loaded:u8 = buffer.load(byte_data,byte_at)\n  byte_value:u64 = int.cast(byte_loaded) {\"mode\":\"wrap\"}\n  byte_product:u64 = int.mul.wrap(byte_value,byte_mul)\n  byte_masked:u64 = bit.and(byte_product,byte_mask)\n  byte_weight:u64 = int.rem.checked(byte_masked,byte_mod)\n  byte_chosen:bool = compare.lt(byte_rank,byte_weight)\n  branch byte_chosen bit_initialize(byte_value,byte_at,byte_rank) advance(byte_data,byte_at,byte_end,byte_rank,byte_bits,byte_mul,byte_mask,byte_mod,byte_one,byte_weight)\nblock advance(advance_data:readbuf,advance_at:usize,advance_end:usize,advance_rank:u64,advance_bits:u64,advance_mul:u64,advance_mask:u64,advance_mod:u64,advance_one:usize,advance_weight:u64)\n  advance_remaining:u64 = int.sub.wrap(advance_rank,advance_weight)\n  advance_next:usize = int.add.wrap(advance_at,advance_one)\n  advance_more:bool = compare.lt(advance_next,advance_end)\n  branch advance_more byte(advance_data,advance_next,advance_end,advance_remaining,advance_bits,advance_mul,advance_mask,advance_mod,advance_one) partial_guard(advance_data,advance_end,advance_remaining,advance_bits,advance_mul,advance_mask,advance_mod)\nblock partial_guard(partial_guard_data:readbuf,partial_guard_end:usize,partial_guard_rank:u64,partial_guard_bits:u64,partial_guard_mul:u64,partial_guard_mask:u64,partial_guard_mod:u64)\n  partial_guard_three:u64 = const() {\"value\":3}\n  partial_guard_full64:u64 = int.shr.checked(partial_guard_bits,partial_guard_three)\n  partial_guard_full:usize = int.cast(partial_guard_full64) {\"mode\":\"wrap\"}\n  partial_guard_at_tail:bool = compare.eq(partial_guard_end,partial_guard_full)\n  branch partial_guard_at_tail partial_bits(partial_guard_data,partial_guard_end,partial_guard_rank,partial_guard_bits,partial_guard_mul,partial_guard_mask,partial_guard_mod) invalid()\nblock partial_bits(partial_bits_data:readbuf,partial_bits_end:usize,partial_bits_rank:u64,partial_bits_bits:u64,partial_bits_mul:u64,partial_bits_mask:u64,partial_bits_mod:u64)\n  partial_bits_seven:u64 = const() {\"value\":7}\n  partial_bits_tail:u64 = bit.and(partial_bits_bits,partial_bits_seven)\n  partial_bits_zero:u64 = const() {\"value\":0}\n  partial_bits_nonzero:bool = compare.ne(partial_bits_tail,partial_bits_zero)\n  branch partial_bits_nonzero partial(partial_bits_data,partial_bits_end,partial_bits_rank,partial_bits_tail,partial_bits_mul,partial_bits_mask,partial_bits_mod) invalid()\nblock partial(partial_data:readbuf,partial_end:usize,partial_rank:u64,partial_tail:u64,partial_mul:u64,partial_mask:u64,partial_mod:u64)\n  partial_loaded:u8 = buffer.load(partial_data,partial_end)\n  partial_wide:u64 = int.cast(partial_loaded) {\"mode\":\"wrap\"}\n  partial_one:u64 = const() {\"value\":1}\n  partial_limit:u64 = int.shl.checked(partial_one,partial_tail)\n  partial_valid_mask:u64 = int.sub.wrap(partial_limit,partial_one)\n  partial_value:u64 = bit.and(partial_wide,partial_valid_mask)\n  partial_product:u64 = int.mul.wrap(partial_value,partial_mul)\n  partial_masked:u64 = bit.and(partial_product,partial_mask)\n  partial_weight:u64 = int.rem.checked(partial_masked,partial_mod)\n  partial_chosen:bool = compare.lt(partial_rank,partial_weight)\n  branch partial_chosen bit_initialize(partial_value,partial_end,partial_rank) invalid()\nblock bit_initialize(bit_initialize_value:u64,bit_initialize_at:usize,bit_initialize_rank:u64)\n  bit_initialize_bit:u64 = const() {\"value\":0}\n  bit_initialize_one:u64 = const() {\"value\":1}\n  bit_initialize_zero:u64 = const() {\"value\":0}\n  jump bit_loop(bit_initialize_value,bit_initialize_at,bit_initialize_rank,bit_initialize_bit,bit_initialize_one,bit_initialize_zero)\nblock bit_loop(bit_loop_value:u64,bit_loop_at:usize,bit_loop_rank:u64,bit_loop_bit:u64,bit_loop_one:u64,bit_loop_zero:u64)\n  bit_loop_lsb:u64 = bit.and(bit_loop_value,bit_loop_one)\n  bit_loop_set:bool = compare.ne(bit_loop_lsb,bit_loop_zero)\n  branch bit_loop_set bit_rank(bit_loop_value,bit_loop_at,bit_loop_rank,bit_loop_bit,bit_loop_one,bit_loop_zero) bit_advance(bit_loop_value,bit_loop_at,bit_loop_rank,bit_loop_bit,bit_loop_one,bit_loop_zero)\nblock bit_rank(bit_rank_value:u64,bit_rank_at:usize,bit_rank_rank:u64,bit_rank_bit:u64,bit_rank_one:u64,bit_rank_zero:u64)\n  bit_rank_chosen:bool = compare.eq(bit_rank_rank,bit_rank_zero)\n  branch bit_rank_chosen position(bit_rank_at,bit_rank_bit) bit_decrement(bit_rank_value,bit_rank_at,bit_rank_rank,bit_rank_bit,bit_rank_one,bit_rank_zero)\nblock bit_decrement(bit_decrement_value:u64,bit_decrement_at:usize,bit_decrement_rank:u64,bit_decrement_bit:u64,bit_decrement_one:u64,bit_decrement_zero:u64)\n  bit_decrement_remaining:u64 = int.sub.wrap(bit_decrement_rank,bit_decrement_one)\n  jump bit_advance(bit_decrement_value,bit_decrement_at,bit_decrement_remaining,bit_decrement_bit,bit_decrement_one,bit_decrement_zero)\nblock bit_advance(bit_advance_value:u64,bit_advance_at:usize,bit_advance_rank:u64,bit_advance_bit:u64,bit_advance_one:u64,bit_advance_zero:u64)\n  bit_advance_next_value:u64 = int.shr.checked(bit_advance_value,bit_advance_one)\n  bit_advance_next_bit:u64 = int.add.wrap(bit_advance_bit,bit_advance_one)\n  jump bit_loop(bit_advance_next_value,bit_advance_at,bit_advance_rank,bit_advance_next_bit,bit_advance_one,bit_advance_zero)\nblock position(position_at:usize,position_bit:u64)\n  position_at64:u64 = int.cast(position_at) {\"mode\":\"wrap\"}\n  position_three:u64 = const() {\"value\":3}\n  position_first_bit:u64 = int.shl.checked(position_at64,position_three)\n  position_result:u64 = int.add.wrap(position_first_bit,position_bit)\n  ret(position_result)\nblock invalid()\n  invalid_value:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_value)\nend\nfn bitmap_bitremap_engine(start_old:readbuf,start_new:readbuf,start_raw_pos:u64,start_raw_bits:u64,start_log:u64) -> (u64) effects(read,trap) entry(start)\nblock start(start_old:readbuf,start_new:readbuf,start_raw_pos:u64,start_raw_bits:u64,start_log:u64)\n  start_length:usize = buffer.len(start_old)\n  start_cap:usize = const() {\"value\":4096}\n  start_valid:bool = compare.le(start_length,start_cap)\n  branch start_valid new_cap(start_old,start_new,start_raw_pos,start_raw_bits,start_log) invalid()\nblock new_cap(new_cap_old:readbuf,new_cap_new:readbuf,new_cap_raw_pos:u64,new_cap_raw_bits:u64,new_cap_log:u64)\n  new_cap_length:usize = buffer.len(new_cap_new)\n  new_cap_cap:usize = const() {\"value\":4096}\n  new_cap_valid:bool = compare.le(new_cap_length,new_cap_cap)\n  branch new_cap_valid normalize(new_cap_old,new_cap_new,new_cap_raw_pos,new_cap_raw_bits,new_cap_log,new_cap_length) invalid()\nblock normalize(normalize_old:readbuf,normalize_new:readbuf,normalize_raw_pos:u64,normalize_raw_bits:u64,normalize_log:u64,normalize_new_length:usize)\n  normalize_mask:u64 = const() {\"value\":4294967295}\n  normalize_pos:u64 = bit.and(normalize_raw_pos,normalize_mask)\n  normalize_bits:u64 = bit.and(normalize_raw_bits,normalize_mask)\n  normalize_limit:u64 = const() {\"value\":32768}\n  normalize_valid:bool = compare.le(normalize_bits,normalize_limit)\n  branch normalize_valid zero_check(normalize_old,normalize_new,normalize_pos,normalize_bits,normalize_log,normalize_new_length) invalid()\nblock zero_check(zero_check_old:readbuf,zero_check_new:readbuf,zero_check_pos:u64,zero_check_bits:u64,zero_check_log:u64,zero_check_new_length:usize)\n  zero_check_zero:u64 = const() {\"value\":0}\n  zero_check_empty:bool = compare.eq(zero_check_bits,zero_check_zero)\n  branch zero_check_empty identity(zero_check_pos) new_extent(zero_check_old,zero_check_new,zero_check_pos,zero_check_bits,zero_check_log,zero_check_new_length)\nblock new_extent(new_extent_old:readbuf,new_extent_new:readbuf,new_extent_pos:u64,new_extent_bits:u64,new_extent_log:u64,new_extent_new_length:usize)\n  new_extent_one:u64 = const() {\"value\":1}\n  new_extent_width:u64 = int.shl.checked(new_extent_one,new_extent_log)\n  new_extent_width_mask:u64 = int.sub.wrap(new_extent_width,new_extent_one)\n  new_extent_rounded:u64 = int.add.wrap(new_extent_bits,new_extent_width_mask)\n  new_extent_words:u64 = int.shr.checked(new_extent_rounded,new_extent_log)\n  new_extent_three:u64 = const() {\"value\":3}\n  new_extent_log_bytes:u64 = int.sub.wrap(new_extent_log,new_extent_three)\n  new_extent_extent:u64 = int.shl.checked(new_extent_words,new_extent_log_bytes)\n  new_extent_length64:u64 = int.cast(new_extent_new_length) {\"mode\":\"wrap\"}\n  new_extent_enough:bool = compare.le(new_extent_extent,new_extent_length64)\n  branch new_extent_enough summaries0(new_extent_old,new_extent_new,new_extent_pos,new_extent_bits,new_extent_log) invalid()\nblock summaries0(summaries0_old:readbuf,summaries0_new:readbuf,summaries0_pos:u64,summaries0_bits:u64,summaries0_log:u64)\n  summaries0_at0:usize = const() {\"value\":0}\n  summaries0_p0:u64 = call(summaries0_new,summaries0_at0,summaries0_bits) {\"function\":\"bitmap_bitremap_pack\"}\n  summaries0_at1:usize = const() {\"value\":512}\n  summaries0_p1:u64 = call(summaries0_new,summaries0_at1,summaries0_bits) {\"function\":\"bitmap_bitremap_pack\"}\n  jump summaries1(summaries0_old,summaries0_new,summaries0_pos,summaries0_bits,summaries0_log,summaries0_p0,summaries0_p1)\nblock summaries1(summaries1_old:readbuf,summaries1_new:readbuf,summaries1_pos:u64,summaries1_bits:u64,summaries1_log:u64,summaries1_p0:u64,summaries1_p1:u64)\n  summaries1_at0:usize = const() {\"value\":1024}\n  summaries1_p2:u64 = call(summaries1_new,summaries1_at0,summaries1_bits) {\"function\":\"bitmap_bitremap_pack\"}\n  summaries1_at1:usize = const() {\"value\":1536}\n  summaries1_p3:u64 = call(summaries1_new,summaries1_at1,summaries1_bits) {\"function\":\"bitmap_bitremap_pack\"}\n  jump summaries2(summaries1_old,summaries1_new,summaries1_pos,summaries1_bits,summaries1_log,summaries1_p0,summaries1_p1,summaries1_p2,summaries1_p3)\nblock summaries2(summaries2_old:readbuf,summaries2_new:readbuf,summaries2_pos:u64,summaries2_bits:u64,summaries2_log:u64,summaries2_p0:u64,summaries2_p1:u64,summaries2_p2:u64,summaries2_p3:u64)\n  summaries2_at0:usize = const() {\"value\":2048}\n  summaries2_p4:u64 = call(summaries2_new,summaries2_at0,summaries2_bits) {\"function\":\"bitmap_bitremap_pack\"}\n  summaries2_at1:usize = const() {\"value\":2560}\n  summaries2_p5:u64 = call(summaries2_new,summaries2_at1,summaries2_bits) {\"function\":\"bitmap_bitremap_pack\"}\n  jump summaries3(summaries2_old,summaries2_new,summaries2_pos,summaries2_bits,summaries2_log,summaries2_p0,summaries2_p1,summaries2_p2,summaries2_p3,summaries2_p4,summaries2_p5)\nblock summaries3(summaries3_old:readbuf,summaries3_new:readbuf,summaries3_pos:u64,summaries3_bits:u64,summaries3_log:u64,summaries3_p0:u64,summaries3_p1:u64,summaries3_p2:u64,summaries3_p3:u64,summaries3_p4:u64,summaries3_p5:u64)\n  summaries3_at0:usize = const() {\"value\":3072}\n  summaries3_p6:u64 = call(summaries3_new,summaries3_at0,summaries3_bits) {\"function\":\"bitmap_bitremap_pack\"}\n  summaries3_at1:usize = const() {\"value\":3584}\n  summaries3_p7:u64 = call(summaries3_new,summaries3_at1,summaries3_bits) {\"function\":\"bitmap_bitremap_pack\"}\n  jump weight0(summaries3_old,summaries3_new,summaries3_pos,summaries3_bits,summaries3_log,summaries3_p0,summaries3_p1,summaries3_p2,summaries3_p3,summaries3_p4,summaries3_p5,summaries3_p6,summaries3_p7)\nblock weight0(weight0_old:readbuf,weight0_new:readbuf,weight0_pos:u64,weight0_bits:u64,weight0_log:u64,weight0_p0:u64,weight0_p1:u64,weight0_p2:u64,weight0_p3:u64,weight0_p4:u64,weight0_p5:u64,weight0_p6:u64,weight0_p7:u64)\n  weight0_mod:u64 = const() {\"value\":8191}\n  weight0_w0:u64 = int.rem.checked(weight0_p0,weight0_mod)\n  weight0_w1:u64 = int.rem.checked(weight0_p1,weight0_mod)\n  weight0_w2:u64 = int.rem.checked(weight0_p2,weight0_mod)\n  weight0_w3:u64 = int.rem.checked(weight0_p3,weight0_mod)\n  weight0_s1:u64 = int.add.wrap(weight0_w0,weight0_w1)\n  weight0_s2:u64 = int.add.wrap(weight0_s1,weight0_w2)\n  weight0_s3:u64 = int.add.wrap(weight0_s2,weight0_w3)\n  jump weight1(weight0_old,weight0_new,weight0_pos,weight0_bits,weight0_log,weight0_p0,weight0_p1,weight0_p2,weight0_p3,weight0_p4,weight0_p5,weight0_p6,weight0_p7,weight0_s3)\nblock weight1(weight1_old:readbuf,weight1_new:readbuf,weight1_pos:u64,weight1_bits:u64,weight1_log:u64,weight1_p0:u64,weight1_p1:u64,weight1_p2:u64,weight1_p3:u64,weight1_p4:u64,weight1_p5:u64,weight1_p6:u64,weight1_p7:u64,weight1_sum:u64)\n  weight1_mod:u64 = const() {\"value\":8191}\n  weight1_w4:u64 = int.rem.checked(weight1_p4,weight1_mod)\n  weight1_s4:u64 = int.add.wrap(weight1_sum,weight1_w4)\n  weight1_w5:u64 = int.rem.checked(weight1_p5,weight1_mod)\n  weight1_s5:u64 = int.add.wrap(weight1_s4,weight1_w5)\n  weight1_w6:u64 = int.rem.checked(weight1_p6,weight1_mod)\n  weight1_s6:u64 = int.add.wrap(weight1_s5,weight1_w6)\n  weight1_w7:u64 = int.rem.checked(weight1_p7,weight1_mod)\n  weight1_s7:u64 = int.add.wrap(weight1_s6,weight1_w7)\n  jump rank(weight1_old,weight1_new,weight1_pos,weight1_bits,weight1_log,weight1_p0,weight1_p1,weight1_p2,weight1_p3,weight1_p4,weight1_p5,weight1_p6,weight1_p7,weight1_s7)\nblock rank(rank_old:readbuf,rank_new:readbuf,rank_pos:u64,rank_bits:u64,rank_log:u64,rank_p0:u64,rank_p1:u64,rank_p2:u64,rank_p3:u64,rank_p4:u64,rank_p5:u64,rank_p6:u64,rank_p7:u64,rank_weight:u64)\n  rank_n:u64 = call(rank_old,rank_pos,rank_bits,rank_log) {\"function\":\"bitmap_bitremap_rank\"}\n  rank_error:u64 = const() {\"value\":18446744073709551594}\n  rank_refused:bool = compare.eq(rank_n,rank_error)\n  branch rank_refused invalid() identity_test(rank_new,rank_pos,rank_bits,rank_p0,rank_p1,rank_p2,rank_p3,rank_p4,rank_p5,rank_p6,rank_p7,rank_weight,rank_n)\nblock identity_test(identity_test_new:readbuf,identity_test_pos:u64,identity_test_bits:u64,identity_test_p0:u64,identity_test_p1:u64,identity_test_p2:u64,identity_test_p3:u64,identity_test_p4:u64,identity_test_p5:u64,identity_test_p6:u64,identity_test_p7:u64,identity_test_weight:u64,identity_test_n:u64)\n  identity_test_not_set:u64 = const() {\"value\":18446744073709551615}\n  identity_test_absent:bool = compare.eq(identity_test_n,identity_test_not_set)\n  branch identity_test_absent identity(identity_test_pos) weight_test(identity_test_new,identity_test_pos,identity_test_bits,identity_test_p0,identity_test_p1,identity_test_p2,identity_test_p3,identity_test_p4,identity_test_p5,identity_test_p6,identity_test_p7,identity_test_weight,identity_test_n)\nblock weight_test(weight_test_new:readbuf,weight_test_pos:u64,weight_test_bits:u64,weight_test_p0:u64,weight_test_p1:u64,weight_test_p2:u64,weight_test_p3:u64,weight_test_p4:u64,weight_test_p5:u64,weight_test_p6:u64,weight_test_p7:u64,weight_test_weight:u64,weight_test_n:u64)\n  weight_test_zero:u64 = const() {\"value\":0}\n  weight_test_empty:bool = compare.eq(weight_test_weight,weight_test_zero)\n  branch weight_test_empty identity(weight_test_pos) ordinal(weight_test_new,weight_test_bits,weight_test_p0,weight_test_p1,weight_test_p2,weight_test_p3,weight_test_p4,weight_test_p5,weight_test_p6,weight_test_p7,weight_test_weight,weight_test_n)\nblock ordinal(ordinal_new:readbuf,ordinal_bits:u64,ordinal_p0:u64,ordinal_p1:u64,ordinal_p2:u64,ordinal_p3:u64,ordinal_p4:u64,ordinal_p5:u64,ordinal_p6:u64,ordinal_p7:u64,ordinal_weight:u64,ordinal_n:u64)\n  ordinal_rank:u64 = int.rem.checked(ordinal_n,ordinal_weight)\n  jump locate0(ordinal_new,ordinal_bits,ordinal_p0,ordinal_p1,ordinal_p2,ordinal_p3,ordinal_p4,ordinal_p5,ordinal_p6,ordinal_p7,ordinal_rank)\nblock locate0(locate0_new:readbuf,locate0_bits:u64,locate0_p0:u64,locate0_p1:u64,locate0_p2:u64,locate0_p3:u64,locate0_p4:u64,locate0_p5:u64,locate0_p6:u64,locate0_p7:u64,locate0_rank:u64)\n  locate0_mod:u64 = const() {\"value\":8191}\n  locate0_weight:u64 = int.rem.checked(locate0_p0,locate0_mod)\n  locate0_chosen:bool = compare.lt(locate0_rank,locate0_weight)\n  locate0_remaining:u64 = int.sub.wrap(locate0_rank,locate0_weight)\n  locate0_begin:usize = const() {\"value\":0}\n  branch locate0_chosen selected(locate0_new,locate0_begin,locate0_p0,locate0_rank,locate0_bits) locate1(locate0_new,locate0_bits,locate0_p1,locate0_p2,locate0_p3,locate0_p4,locate0_p5,locate0_p6,locate0_p7,locate0_remaining)\nblock locate1(locate1_new:readbuf,locate1_bits:u64,locate1_p1:u64,locate1_p2:u64,locate1_p3:u64,locate1_p4:u64,locate1_p5:u64,locate1_p6:u64,locate1_p7:u64,locate1_rank:u64)\n  locate1_mod:u64 = const() {\"value\":8191}\n  locate1_weight:u64 = int.rem.checked(locate1_p1,locate1_mod)\n  locate1_chosen:bool = compare.lt(locate1_rank,locate1_weight)\n  locate1_remaining:u64 = int.sub.wrap(locate1_rank,locate1_weight)\n  locate1_begin:usize = const() {\"value\":512}\n  branch locate1_chosen selected(locate1_new,locate1_begin,locate1_p1,locate1_rank,locate1_bits) locate2(locate1_new,locate1_bits,locate1_p2,locate1_p3,locate1_p4,locate1_p5,locate1_p6,locate1_p7,locate1_remaining)\nblock locate2(locate2_new:readbuf,locate2_bits:u64,locate2_p2:u64,locate2_p3:u64,locate2_p4:u64,locate2_p5:u64,locate2_p6:u64,locate2_p7:u64,locate2_rank:u64)\n  locate2_mod:u64 = const() {\"value\":8191}\n  locate2_weight:u64 = int.rem.checked(locate2_p2,locate2_mod)\n  locate2_chosen:bool = compare.lt(locate2_rank,locate2_weight)\n  locate2_remaining:u64 = int.sub.wrap(locate2_rank,locate2_weight)\n  locate2_begin:usize = const() {\"value\":1024}\n  branch locate2_chosen selected(locate2_new,locate2_begin,locate2_p2,locate2_rank,locate2_bits) locate3(locate2_new,locate2_bits,locate2_p3,locate2_p4,locate2_p5,locate2_p6,locate2_p7,locate2_remaining)\nblock locate3(locate3_new:readbuf,locate3_bits:u64,locate3_p3:u64,locate3_p4:u64,locate3_p5:u64,locate3_p6:u64,locate3_p7:u64,locate3_rank:u64)\n  locate3_mod:u64 = const() {\"value\":8191}\n  locate3_weight:u64 = int.rem.checked(locate3_p3,locate3_mod)\n  locate3_chosen:bool = compare.lt(locate3_rank,locate3_weight)\n  locate3_remaining:u64 = int.sub.wrap(locate3_rank,locate3_weight)\n  locate3_begin:usize = const() {\"value\":1536}\n  branch locate3_chosen selected(locate3_new,locate3_begin,locate3_p3,locate3_rank,locate3_bits) locate4(locate3_new,locate3_bits,locate3_p4,locate3_p5,locate3_p6,locate3_p7,locate3_remaining)\nblock locate4(locate4_new:readbuf,locate4_bits:u64,locate4_p4:u64,locate4_p5:u64,locate4_p6:u64,locate4_p7:u64,locate4_rank:u64)\n  locate4_mod:u64 = const() {\"value\":8191}\n  locate4_weight:u64 = int.rem.checked(locate4_p4,locate4_mod)\n  locate4_chosen:bool = compare.lt(locate4_rank,locate4_weight)\n  locate4_remaining:u64 = int.sub.wrap(locate4_rank,locate4_weight)\n  locate4_begin:usize = const() {\"value\":2048}\n  branch locate4_chosen selected(locate4_new,locate4_begin,locate4_p4,locate4_rank,locate4_bits) locate5(locate4_new,locate4_bits,locate4_p5,locate4_p6,locate4_p7,locate4_remaining)\nblock locate5(locate5_new:readbuf,locate5_bits:u64,locate5_p5:u64,locate5_p6:u64,locate5_p7:u64,locate5_rank:u64)\n  locate5_mod:u64 = const() {\"value\":8191}\n  locate5_weight:u64 = int.rem.checked(locate5_p5,locate5_mod)\n  locate5_chosen:bool = compare.lt(locate5_rank,locate5_weight)\n  locate5_remaining:u64 = int.sub.wrap(locate5_rank,locate5_weight)\n  locate5_begin:usize = const() {\"value\":2560}\n  branch locate5_chosen selected(locate5_new,locate5_begin,locate5_p5,locate5_rank,locate5_bits) locate6(locate5_new,locate5_bits,locate5_p6,locate5_p7,locate5_remaining)\nblock locate6(locate6_new:readbuf,locate6_bits:u64,locate6_p6:u64,locate6_p7:u64,locate6_rank:u64)\n  locate6_mod:u64 = const() {\"value\":8191}\n  locate6_weight:u64 = int.rem.checked(locate6_p6,locate6_mod)\n  locate6_chosen:bool = compare.lt(locate6_rank,locate6_weight)\n  locate6_remaining:u64 = int.sub.wrap(locate6_rank,locate6_weight)\n  locate6_begin:usize = const() {\"value\":3072}\n  branch locate6_chosen selected(locate6_new,locate6_begin,locate6_p6,locate6_rank,locate6_bits) locate7(locate6_new,locate6_bits,locate6_p7,locate6_remaining)\nblock locate7(locate7_new:readbuf,locate7_bits:u64,locate7_p7:u64,locate7_rank:u64)\n  locate7_mod:u64 = const() {\"value\":8191}\n  locate7_weight:u64 = int.rem.checked(locate7_p7,locate7_mod)\n  locate7_chosen:bool = compare.lt(locate7_rank,locate7_weight)\n  locate7_remaining:u64 = int.sub.wrap(locate7_rank,locate7_weight)\n  locate7_begin:usize = const() {\"value\":3584}\n  branch locate7_chosen selected(locate7_new,locate7_begin,locate7_p7,locate7_rank,locate7_bits) invalid()\nblock selected(selected_new:readbuf,selected_begin:usize,selected_packed:u64,selected_rank:u64,selected_bits:u64)\n  selected_result:u64 = call(selected_new,selected_begin,selected_packed,selected_rank,selected_bits) {\"function\":\"bitmap_bitremap_select\"}\n  ret(selected_result)\nblock identity(identity_pos:u64)\n  identity_sign:u64 = const() {\"value\":2147483648}\n  identity_negative:bool = compare.ge(identity_pos,identity_sign)\n  branch identity_negative negative(identity_pos) positive(identity_pos)\nblock negative(negative_pos:u64)\n  negative_high:u64 = const() {\"value\":18446744069414584320}\n  negative_value:u64 = bit.or(negative_pos,negative_high)\n  ret(negative_value)\nblock positive(positive_pos:u64)\n  ret(positive_pos)\nblock invalid()\n  invalid_value:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_value)\nend\n"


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
    require(function is None and tuple(functions) == tuple(SIGNATURES), "complete exact public/private functions")
    calls = {name: set() for name in functions}
    for function in functions.values():
        definitions = set()
        blocks = function["blocks"]
        require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-bitremap blocks")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        require(sum(2 if typ in ("readbuf", "mutbuf") else 1 for _, typ in function["parameters"]) <= 7, "bounded public/helper argument words")
        if function["name"] in EXPORTS:
            require(sum(2 if typ == "readbuf" else 1 for _, typ in function["parameters"]) == 6, "six flattened public words")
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
                    elif op in ("int.shl.checked", "int.shr.checked", "int.rem.checked"):
                        require(raw_annotation is None and typ == "u64" and types == ("u64", "u64"), "checked integer types")
                        require("trap" in function["effects"], "checked integer effect")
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
    require(calls == {
        EXPORTS[0]: {"bitmap_bitremap_engine"}, EXPORTS[1]: {"bitmap_bitremap_engine"},
        "bitmap_bitremap_count": set(), "bitmap_bitremap_pack": {"bitmap_bitremap_count"},
        "bitmap_bitremap_rank": {"bitmap_bitremap_count"}, "bitmap_bitremap_select": set(),
        "bitmap_bitremap_engine": {"bitmap_bitremap_pack", "bitmap_bitremap_rank", "bitmap_bitremap_select"},
    }, "exact acyclic four-frame helper graph")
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
    require(counts == {"functions": 7, "blocks": 73, "instructions": 456},
            "complete bitmap-bitremap source counts")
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
            len(lock["files"]) == 35 and len(lock["definitions"]) == 43, "fixed Linux source closure")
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
            (14, 16, 16, 28), "exact compiler boundary census")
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
