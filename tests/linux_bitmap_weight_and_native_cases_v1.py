"""Data adapter for the frozen readonly Linux bitmap_weight_and profiles.

Preserve all 220 source rows, full raw words and complete captured roots.
Source provenance and ordinary native execution are qualified separately.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_weight_and_v1_cases as source_cases
import linux_bitmap_weight_and_v1_reference as source_reference

COMPONENT = "bitmap_weight_and"
EXPORTS = tuple(source_reference.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "bytes": 6094,
    "git_blob": "075d893b26fbe400942d5490053c62340d55541e",
    "mode": 420,
    "path": "compatibility/native-linux-bitmap-weight-and-v1-abi.json",
    "sha256": "5fff1d4c1c9332b020ef003839b8267ed69e0949cad8a1a3987642096ea7dfb8"
  },
  {
    "bytes": 28269,
    "git_blob": "60adaf3dd0beb76473c7fa3d1fad7a92db281df1",
    "mode": 420,
    "path": "compatibility/native-linux-bitmap-weight-and-v1-linux-source-lock.json",
    "sha256": "57777418b721bf33b8f3e9080c36d21279eee9c3fd77a36c390191bb6e964543"
  },
  {
    "bytes": 5083,
    "git_blob": "3c8c2ac347592ff2544e85babec4ff88370fb272",
    "mode": 420,
    "path": "docs/native-linux-bitmap-weight-and-v1.md",
    "sha256": "42d34571b3e43184092dfb3013056c8c8d041f0d7457d5284863fd227b1e37d4"
  },
  {
    "bytes": 19535,
    "git_blob": "036f864cdab1583a20dc0907764779a711ac2af1",
    "mode": 420,
    "path": "src/linux_bitmap_weight_and_v1.hepta",
    "sha256": "9606b9ff5c1a46e12f59bc975a2bc36a3fb3038dbf07f71a55a05aeeb5aa4186"
  },
  {
    "bytes": 65677,
    "git_blob": "693d22b7c54489c24778f53f1090d2a52b5011e9",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/abi-whole-inverse.json",
    "sha256": "2e8872a4d5b2003ceb398fe7a21b069ee9dffe26e6d4c0471f592070e086704e"
  },
  {
    "bytes": 19667,
    "git_blob": "2aeec00f5e63a0fbc65118ad78e95c32fde2c137",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/donor-regions.json",
    "sha256": "da3dfe2294014574ab2468803cecb459a68a9c3e78a70db5f1d2d4b7739894a7"
  },
  {
    "bytes": 7973,
    "git_blob": "780be415626d47a5bd6a9bc4846475fbd98a0708",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/hia-builder.js.txt",
    "sha256": "695df093d07cf5d8d74af252e136a59b6734d9fa1f1b7c65a8bc3e2834963621"
  },
  {
    "bytes": 83896,
    "git_blob": "150cfd4d7111494e29352caeb89686de1b5b0d24",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/hia-whole-inverse.json",
    "sha256": "9de3b279585d37d04bb74ac5a7931cc3b51b4ac999684d987dcf4af98ff64d46"
  },
  {
    "bytes": 220459,
    "git_blob": "6bbdf008ea78450c8c148f36a2034445b8e91310",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/linux-lock-whole-inverse.json",
    "sha256": "06734671514530bd64952d637c134e6600933a76bcc82ec044c879f0dbc40af7"
  },
  {
    "bytes": 9513,
    "git_blob": "f98bcc5fa0ea2e935d3a16e9e3d3654dcf50baff",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/metadata-builder.js.txt",
    "sha256": "fece38176daf4e9f375cd745f437b4ae0bb744203de61404bf2ecc02ebf40416"
  },
  {
    "bytes": 13035,
    "git_blob": "65d3cebe41c4be2b864d6a9df445cc34166c890b",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-abi.json",
    "sha256": "d64031b2061d674fe0b0be2167864c0e3efc023196d85e3953ec0f8ad7dc6718"
  },
  {
    "bytes": 5077,
    "git_blob": "0c5d71af160afdba4d5e43f39786b0c04d183ab0",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-cases.py.txt",
    "sha256": "9723295078f60b32b18c6397353777d00cc2b04c034e8487a0c611a0deb2213f"
  },
  {
    "bytes": 39147,
    "git_blob": "d6e1f493c661da96fb467503305c83d42d99fb63",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-linux-source-lock.json",
    "sha256": "de91727f1511430eb93a3bd2ce682c100e75527103a35fcaefb6fffeee3e0ab1"
  },
  {
    "bytes": 53433,
    "git_blob": "a6865a7734443644124991d39e1cc297070de9eb",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-predicates.hepta.txt",
    "sha256": "58ec29388de7686e711344f451397fd19c478a37969250770bcbebfa9e53f1e4"
  },
  {
    "bytes": 3426,
    "git_blob": "0a4159b79972b634041dcec99ab0b01b76cd6295",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/parent-reference.py.txt",
    "sha256": "4285b86102471dc7aeebd173f7cf261df5db94864e069913490e3e580941c5a8"
  },
  {
    "bytes": 181519,
    "git_blob": "89e3cce36f37d10556b7bd503b1203bdc3c12acd",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/semantic-controls.json",
    "sha256": "2d076d22122855f5b093afefb9ff449361dfe63d27bfd706b2eff16a1a941ee5"
  },
  {
    "bytes": 215219,
    "git_blob": "65b4ea0a9c00ec8b0a6b4a63c1e333b834dd9571",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/semantic-corpus.json",
    "sha256": "89a6d656bb5541747dec8435e5a79c406fae83f7163ddcb219a248aeb2fa4f6d"
  },
  {
    "bytes": 14010,
    "git_blob": "2bfb6ad3273377f951796ad32df852d803400597",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/semantic-tools.js.txt",
    "sha256": "d372116d1670d79919793a036e7cd93666c9f02669b43ae6489db11ab50762ae"
  },
  {
    "bytes": 627746,
    "git_blob": "2a9b1598568d211cd6719218caf02b8d12344d2b",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/source-qualification-whole-inverse.json",
    "sha256": "9176d224ae709c606f3e1110f3515ea40a7e540581e32f416f78c0afd67fdd15"
  },
  {
    "bytes": 8898,
    "git_blob": "081bbe9711e8e65ab06d1a72836eae4ba0c06ad6",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/static-cost-checker.js.txt",
    "sha256": "56ba1a11111e2bb3acff854de3b579fabb40fe45551097644ecffc571d35691f"
  },
  {
    "bytes": 11695,
    "git_blob": "35a4603b4dff18482744e70e98f93569eebb07f8",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/static-cost.json",
    "sha256": "4360db3945f1a054a90a4bf241c96f17b34f586f9a04071d85159c104abe16a5"
  },
  {
    "bytes": 6471,
    "git_blob": "69f61d1d9e74f97cc669f2eb4b72ca6720d4391b",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_weight_and_v1/static-structure-checker.js.txt",
    "sha256": "6ead09271132b832e13d8011c86a691cab010460b57d663e9469a4e0c6accecf"
  },
  {
    "bytes": 4639,
    "git_blob": "f1dc28156931a1e4b0913470f0507dcb6e8afa94",
    "mode": 420,
    "path": "tests/linux_bitmap_weight_and_v1_cases.py",
    "sha256": "e03f391db6ea382f4b58d0371216e3bb1e03fe8ac456d299ea013fe9e3073a88"
  },
  {
    "bytes": 2150,
    "git_blob": "a05a35d9c8c3e7e570f85bf12f0f35d4fa57dfa5",
    "mode": 420,
    "path": "tests/linux_bitmap_weight_and_v1_reference.py",
    "sha256": "a9e9e42d84867dbc44f912a9e5cbcfc91d1995fa080158a9070404bcd84b0688"
  },
  {
    "bytes": 17743,
    "git_blob": "72e52ab44fb7678f12730371aac90e0e4dea698d",
    "mode": 420,
    "path": "tests/linux_bitmap_weight_and_v1_text.py",
    "sha256": "7262dd46545591d726bf6f08c6d47c1a36a3ebe41f5aa12ad1ba64707b17f45f"
  },
  {
    "bytes": 11342,
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/arch/x86/include/asm/bitops.h",
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 895,
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/__ffs.h",
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939"
  },
  {
    "bytes": 555,
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/arch_hweight.h",
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5"
  },
  {
    "bytes": 1711,
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/const_hweight.h",
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4"
  },
  {
    "bytes": 325,
    "git_blob": "0d010085fdecf824398353aa3116a6cf9556e921",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/ffz.h",
    "sha256": "2670e993fa25298639d89f63921d0ae7e8bcb1094a4e2ffb7460187f648cc839"
  },
  {
    "bytes": 254,
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitops/hweight.h",
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 139,
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/align.h",
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
  },
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 21149,
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/find.h",
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571"
  },
  {
    "bytes": 10206,
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/minmax.h",
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9"
  },
  {
    "bytes": 20051,
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/overflow.h",
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
  },
  {
    "bytes": 19201,
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/string.h",
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 459,
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/linux/bits.h",
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 551,
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/vdso/align.h",
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
  },
  {
    "bytes": 209,
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/vdso/bits.h",
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b"
  },
  {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/include/vdso/const.h",
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  {
    "bytes": 27989,
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/lib/bitmap.c",
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
  },
  {
    "bytes": 8363,
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/lib/find_bit.c",
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5"
  },
  {
    "bytes": 1971,
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/lib/hweight.c",
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445"
  },
  {
    "bytes": 18566,
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_weight_and_locked/lib/string.c",
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
  },
  {
    "bytes": 61708,
    "git_blob": "685a56cb085ac1b330e193c4175213d6c185077d",
    "mode": 420,
    "path": "tests/test_linux_bitmap_weight_and_v1.py",
    "sha256": "44ad664f5dc4f9acf200a942099f96c6bec697ca045cf1c1aafdb55439516e8a"
  },
  {
    "bytes": 22369,
    "git_blob": "055d6dc95fd6f32c5fcf453111462aa1d0000ef2",
    "mode": 420,
    "path": "tools/author_linux_bitmap_weight_and_v1.py",
    "sha256": "8017d11fd2ab5e9274a844da3cbd6512d961b422b7e42d3d613abb6c09b489b8"
  }
]'''))

def clone_args(args):
    """Own the complete readonly view; retain both original raw u64 words."""
    if type(args) not in (tuple, list) or len(args) != 3:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:]):
        raise ValueError("raw u64 count or right-offset word")
    if type(args[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte view")
    view = memoryview(args[0])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    # Oversized and short captured views remain original source refusal cases.
    return (bytes(view),) + tuple(args[1:])

def selected_cases():
    """Retain every original field, label, order, byte and full raw scalar."""
    rows = []
    for original in source_cases.selected_cases():
        if type(original) is not dict or set(original) != {"label", "entry", "arguments"}:
            raise ValueError("complete original corpus fields required")
        if type(original["label"]) is not str or not original["label"]:
            raise ValueError("original nonempty label")
        if type(original["entry"]) is not str or original["entry"] not in EXPORTS:
            raise ValueError("original public export")
        if type(original["arguments"]) is not tuple:
            raise ValueError("original argument tuple")
        width, operation = source_reference.ENTRIES[original["entry"]]
        arity = 3
        if len(original["arguments"]) != arity or type(original["arguments"][0]) is not bytearray:
            raise ValueError("original readonly corpus arity and buffer")
        args = clone_args(original["arguments"])
        row = dict(original)
        row["arguments"] = (bytearray(args[0]),) + args[1:]
        row.update(id=original["label"], output_index=None,
                   origin="original-bitmap-weight-and-source-corpus", args=args)
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Use the frozen integer-intersection oracle and retain the complete root."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or "output_index" not in case or
            case["output_index"] is not None):
        raise ValueError("entry/output contract")
    width, operation = source_reference.ENTRIES[case["entry"]]
    paired = True
    args = clone_args(case.get("args"))
    if len(args) != (3 if paired else 2):
        raise ValueError("entry-specific argument count")
    data, count = args[0], args[1] & 0xFFFFFFFF
    right = args[2] if paired else 0
    answer = source_reference.expected(case["entry"], *args)
    if type(answer) is not dict or set(answer) != {"return", "input", "required_bytes"}:
        raise ValueError("complete oracle record")
    status, complete, required = answer["return"], answer["input"], answer["required_bytes"]
    if type(status) is not int or not 0 <= status <= (1 << 64) - 1:
        raise ValueError("complete raw scalar result")
    if type(complete) is not bytes or complete != data:
        raise ValueError("oracle must retain the complete readonly root")
    cap = 8192 if paired else 4096
    wanted = ((count + width - 1) // width) * (width // 8)
    admitted = len(data) <= cap
    if count:
        admitted = admitted and count <= 32768 and wanted <= len(data)
        if paired:
            admitted = admitted and right <= len(data) and wanted <= len(data) - right
    if not admitted:
        if status != source_reference.EINVAL or required is not None:
            raise ValueError("invalid captured profile must return exact refusal")
        return status, args
    if type(required) is not int or required != wanted:
        raise ValueError("exact successful complete-word extent")
    if count == 0:
        if status != 0:
            raise ValueError("weight-and zero-count identity")
    elif status > count:
        raise ValueError("intersection population exceeds logical bit count")
    return status, args

def _checked_pin(root, pin):
    relative = Path(pin["path"])
    assert not relative.is_absolute() and ".." not in relative.parts
    path = root / relative
    assert path.resolve(strict=True) == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    raw = path.read_bytes()
    after = path.lstat()
    for field in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"):
        assert getattr(before, field) == getattr(after, field)
    assert len(raw) == before.st_size == pin["bytes"]
    assert hashlib.sha256(raw).hexdigest() == pin["sha256"]
    git = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    assert git == pin["git_blob"]
    assert stat.S_IMODE(before.st_mode) == pin["mode"]
    return path

def author_data_paths(root, *, component):
    """Return all 63 exact frozen original WeightAnd source inputs.

    Other components return before root conversion or file IO. The source
    corpus, literal facts, original ABI and all 36 Linux files remain exact.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 63
    return paths


def integration_data_paths(root):
    """Bind the independently versioned adapter/runner derivation evidence."""
    import author_linux_bitmap_weight_and_native_v1 as provenance
    return provenance.source_paths(Path(root))
