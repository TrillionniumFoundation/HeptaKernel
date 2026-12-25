#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Frozen WeightAnd source manifest and static byte/shape checks; no execution."""
import hashlib
import json
from pathlib import Path
import re
import stat

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_bitmap_weight_and_v1.hepta"
ABI = "compatibility/native-linux-bitmap-weight-and-v1-abi.json"
LINUX_LOCK = "compatibility/native-linux-bitmap-weight-and-v1-linux-source-lock.json"
EXPORTS = ("native_linux_bitmap_weight_and32_v1", "native_linux_bitmap_weight_and64_v1")
CORE_PATHS = (
    "tools/author_linux_bitmap_weight_and_v1.py",
    "tests/test_linux_bitmap_weight_and_v1.py",
    "tests/fixtures/linux_bitmap_weight_and_v1/source-qualification-whole-inverse.json",
)
# Self/control/proof bytes are pinned by the frozen external selection, avoiding
# a hash cycle. Their full bytes remain in source_paths and both snapshots.
PINS = [
  {
    "path": "compatibility/native-linux-bitmap-weight-and-v1-abi.json",
    "bytes": 6094,
    "sha256": "5fff1d4c1c9332b020ef003839b8267ed69e0949cad8a1a3987642096ea7dfb8",
    "git_blob": "075d893b26fbe400942d5490053c62340d55541e",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-weight-and-v1-linux-source-lock.json",
    "bytes": 28269,
    "sha256": "57777418b721bf33b8f3e9080c36d21279eee9c3fd77a36c390191bb6e964543",
    "git_blob": "60adaf3dd0beb76473c7fa3d1fad7a92db281df1",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-weight-and-v1.md",
    "bytes": 5083,
    "sha256": "42d34571b3e43184092dfb3013056c8c8d041f0d7457d5284863fd227b1e37d4",
    "git_blob": "3c8c2ac347592ff2544e85babec4ff88370fb272",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_weight_and_v1.hepta",
    "bytes": 19535,
    "sha256": "9606b9ff5c1a46e12f59bc975a2bc36a3fb3038dbf07f71a55a05aeeb5aa4186",
    "git_blob": "036f864cdab1583a20dc0907764779a711ac2af1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/abi-whole-inverse.json",
    "bytes": 65677,
    "sha256": "2e8872a4d5b2003ceb398fe7a21b069ee9dffe26e6d4c0471f592070e086704e",
    "git_blob": "693d22b7c54489c24778f53f1090d2a52b5011e9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/donor-regions.json",
    "bytes": 19667,
    "sha256": "da3dfe2294014574ab2468803cecb459a68a9c3e78a70db5f1d2d4b7739894a7",
    "git_blob": "2aeec00f5e63a0fbc65118ad78e95c32fde2c137",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/hia-builder.js.txt",
    "bytes": 7973,
    "sha256": "695df093d07cf5d8d74af252e136a59b6734d9fa1f1b7c65a8bc3e2834963621",
    "git_blob": "780be415626d47a5bd6a9bc4846475fbd98a0708",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/hia-whole-inverse.json",
    "bytes": 83896,
    "sha256": "9de3b279585d37d04bb74ac5a7931cc3b51b4ac999684d987dcf4af98ff64d46",
    "git_blob": "150cfd4d7111494e29352caeb89686de1b5b0d24",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/linux-lock-whole-inverse.json",
    "bytes": 220459,
    "sha256": "06734671514530bd64952d637c134e6600933a76bcc82ec044c879f0dbc40af7",
    "git_blob": "6bbdf008ea78450c8c148f36a2034445b8e91310",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/metadata-builder.js.txt",
    "bytes": 9513,
    "sha256": "fece38176daf4e9f375cd745f437b4ae0bb744203de61404bf2ecc02ebf40416",
    "git_blob": "f98bcc5fa0ea2e935d3a16e9e3d3654dcf50baff",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-abi.json",
    "bytes": 13035,
    "sha256": "d64031b2061d674fe0b0be2167864c0e3efc023196d85e3953ec0f8ad7dc6718",
    "git_blob": "65d3cebe41c4be2b864d6a9df445cc34166c890b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-cases.py.txt",
    "bytes": 5077,
    "sha256": "9723295078f60b32b18c6397353777d00cc2b04c034e8487a0c611a0deb2213f",
    "git_blob": "0c5d71af160afdba4d5e43f39786b0c04d183ab0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-linux-source-lock.json",
    "bytes": 39147,
    "sha256": "de91727f1511430eb93a3bd2ce682c100e75527103a35fcaefb6fffeee3e0ab1",
    "git_blob": "d6e1f493c661da96fb467503305c83d42d99fb63",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-predicates.hepta.txt",
    "bytes": 53433,
    "sha256": "58ec29388de7686e711344f451397fd19c478a37969250770bcbebfa9e53f1e4",
    "git_blob": "a6865a7734443644124991d39e1cc297070de9eb",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-reference.py.txt",
    "bytes": 3426,
    "sha256": "4285b86102471dc7aeebd173f7cf261df5db94864e069913490e3e580941c5a8",
    "git_blob": "0a4159b79972b634041dcec99ab0b01b76cd6295",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/semantic-controls.json",
    "bytes": 181519,
    "sha256": "2d076d22122855f5b093afefb9ff449361dfe63d27bfd706b2eff16a1a941ee5",
    "git_blob": "89e3cce36f37d10556b7bd503b1203bdc3c12acd",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/semantic-corpus.json",
    "bytes": 215219,
    "sha256": "89a6d656bb5541747dec8435e5a79c406fae83f7163ddcb219a248aeb2fa4f6d",
    "git_blob": "65b4ea0a9c00ec8b0a6b4a63c1e333b834dd9571",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/semantic-tools.js.txt",
    "bytes": 14010,
    "sha256": "d372116d1670d79919793a036e7cd93666c9f02669b43ae6489db11ab50762ae",
    "git_blob": "2bfb6ad3273377f951796ad32df852d803400597",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/static-cost-checker.js.txt",
    "bytes": 8898,
    "sha256": "56ba1a11111e2bb3acff854de3b579fabb40fe45551097644ecffc571d35691f",
    "git_blob": "081bbe9711e8e65ab06d1a72836eae4ba0c06ad6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/static-cost.json",
    "bytes": 11695,
    "sha256": "4360db3945f1a054a90a4bf241c96f17b34f586f9a04071d85159c104abe16a5",
    "git_blob": "35a4603b4dff18482744e70e98f93569eebb07f8",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/static-structure-checker.js.txt",
    "bytes": 6471,
    "sha256": "6ead09271132b832e13d8011c86a691cab010460b57d663e9469a4e0c6accecf",
    "git_blob": "69f61d1d9e74f97cc669f2eb4b72ca6720d4391b",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_weight_and_v1_cases.py",
    "bytes": 4639,
    "sha256": "e03f391db6ea382f4b58d0371216e3bb1e03fe8ac456d299ea013fe9e3073a88",
    "git_blob": "f1dc28156931a1e4b0913470f0507dcb6e8afa94",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_weight_and_v1_reference.py",
    "bytes": 2150,
    "sha256": "a9e9e42d84867dbc44f912a9e5cbcfc91d1995fa080158a9070404bcd84b0688",
    "git_blob": "a05a35d9c8c3e7e570f85bf12f0f35d4fa57dfa5",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_weight_and_v1_text.py",
    "bytes": 17743,
    "sha256": "7262dd46545591d726bf6f08c6d47c1a36a3ebe41f5aa12ad1ba64707b17f45f",
    "git_blob": "72e52ab44fb7678f12730371aac90e0e4dea698d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/arch_hweight.h",
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/const_hweight.h",
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/ffz.h",
    "bytes": 325,
    "sha256": "2670e993fa25298639d89f63921d0ae7e8bcb1094a4e2ffb7460187f648cc839",
    "git_blob": "0d010085fdecf824398353aa3116a6cf9556e921",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/hweight.h",
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/find.h",
    "bytes": 21149,
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571",
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/overflow.h",
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/lib/find_bit.c",
    "bytes": 8363,
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5",
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/lib/hweight.c",
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_weight_and_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  }
]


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


def lexical_counts(source):
    text = source.decode("ascii")
    require(text.endswith("\n") and "\n\n" not in text, "exact HIA line grammar")
    functions = {}
    active = None
    for line in text.splitlines():
        if line.startswith("fn "):
            require(active is None, "closed function")
            active = re.fullmatch(r"fn ([A-Za-z_][A-Za-z_0-9]*)\(.*", line).group(1)
            require(active not in functions, "unique function")
            functions[active] = set()
        elif line == "end":
            require(active is not None, "matched end")
            active = None
        elif line.startswith("block "):
            require(active is not None, "block belongs to function")
            fields = line[line.index("(") + 1:-1]
            names = [item.split(":")[0] for item in fields.split(",")] if fields else []
            require(len(names) <= 16, "fixed compiler block parameter limit")
            require(sum(2 if item.split(":")[1] in ("readbuf", "mutbuf") else 1
                        for item in fields.split(",") if item) <= 16,
                    "candidate physical block-word limit")
            require(len(names) == len(set(names)), "unique block names")
            require(functions[active].isdisjoint(names), "function-wide block SSA")
            functions[active].update(names)
        else:
            if line.startswith(("  jump ", "  branch ")):
                for fields in re.findall(r"[A-Za-z_][A-Za-z_0-9]*\(([^()]*)\)", line):
                    require((len(fields.split(",")) if fields else 0) <= 16,
                            "fixed compiler edge argument limit")
            match = re.match(r"  ([A-Za-z_][A-Za-z_0-9]*):(?:u64|usize|u8|bool) = ", line)
            if match:
                require(active is not None and match.group(1) not in functions[active],
                        "function-wide instruction SSA")
                functions[active].add(match.group(1))
    require(active is None and tuple(functions) == EXPORTS, "exact two-function scope")
    counts = {"functions": len(functions),
              "blocks": sum(line.startswith("block ") for line in text.splitlines()),
              "instructions": sum(line.startswith("  ") for line in text.splitlines())}
    require(counts == {"functions": 2, "blocks": 38, "instructions": 278},
            "complete source counts")
    return counts


def check():
    for row in PINS:
        read_pin(row)
    data = (ROOT / SOURCE).read_bytes()
    counts = lexical_counts(data)
    contract = json.loads((ROOT / ABI).read_bytes())
    require(contract["source_identity"] == identity(data), "HIA identity in ABI")
    require(contract["source_counts"] == counts, "ABI source counts")
    require(contract["profile"] == "hepta.hia.program.disjoint.v1" and
            contract["imports"] == [] and contract["export_count"] == 2,
            "unchanged ordinary Disjoint profile and two exports")
    require(tuple(row["name"] for row in contract["exports"]) == EXPORTS and
            all(row["parameter_codes"] == [6, 1, 1] and row["scalar_register_words"] == 4 and
                row["effect_mask"] == 10 and row["output_argument_index"] is None
                for row in contract["exports"]), "readonly exact ABI")
    bounds = contract["source_interpreter_bounds"]
    require(bounds["instruction_fuel"] == 65536 and bounds["block_fuel"] == 8192 and
            bounds["typed_parameters_per_block"] == 16 and
            bounds["physical_parameters_per_block"] == 16, "unchanged original budgets")
    lock = json.loads((ROOT / LINUX_LOCK).read_bytes())
    require(lock["repository"] == "gregkh/linux" and
            lock["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d" and
            lock["selected_functions"] == ["bitmap_weight_and", "__bitmap_weight_and"] and
            len(lock["files"]) == 36 and len(lock["definitions"]) == 16,
            "complete original Linux semantic closure")
    require(len(PINS) == 60 and len(source_paths()) == 63, "exact qualification source closure")
    return {"status": "PASS", "source": identity(data), "counts": counts,
            "function_wide_ssa_unique": True, "pinned_data_files": len(PINS),
            "source_inputs": len(source_paths()), "compiler_invocations": 0,
            "decoder_invocations": 0, "gate_calls": 0,
            "native_loads": 0, "native_calls": 0, "guest_executions": 0}
