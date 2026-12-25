"""Data adapter for immutable Linux bitmap_bitremap profiles.

Each case retains two complete readonly captures, all original fields,
original duplicate labels and ordinal IDs, and both exact raw u64 words.
Stable readonly aliases are a source contract; native allocations are distinct. There is no mutable output, compiler, loader, pointer or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_bitremap_v1_cases as source_cases
import linux_bitmap_bitremap_v1_reference as source_reference

COMPONENT = "bitmap_bitremap"
EXPORTS = tuple(source_reference.EXPORTS)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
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
]'''))

def clone_args(args):
    """Own both complete readonly captures and retain both exact raw-u64 words."""
    if type(args) not in (tuple, list) or len(args) != 4:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[2:]):
        raise ValueError("two exact raw u64 words")
    captured = []
    for value in args[:2]:
        if type(value) not in (bytes, bytearray, memoryview):
            raise ValueError("byte view")
        view = memoryview(value)
        if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
            raise ValueError("contiguous bytes")
        # Oversized and short refusals keep every original captured byte.
        captured.append(bytes(view))
    return tuple(captured) + tuple(args[2:])

def selected_cases():
    """Keep original fields/order/duplicates; ordinal IDs are separately unique."""
    rows = []
    for ordinal, original in enumerate(source_cases.selected_cases()):
        if type(original) is not dict or set(original) != {"label", "entry", "arguments"}:
            raise ValueError("complete original corpus fields required")
        if type(original["label"]) is not str or not original["label"]:
            raise ValueError("original nonempty label")
        if type(original["entry"]) is not str or original["entry"] not in EXPORTS:
            raise ValueError("original public export")
        if (type(original["arguments"]) is not tuple or len(original["arguments"]) != 4 or
                any(type(value) is not bytes for value in original["arguments"][:2])):
            raise ValueError("original two readonly captures and two words")
        args = clone_args(original["arguments"])
        row = dict(original)
        row["arguments"] = args
        row.update(id="%05d/%s" % (ordinal, original["label"]), ordinal=ordinal,
                   output_index=None, origin="original-bitmap-bitremap-source-corpus",
                   args=args)
        rows.append(row)
    return tuple(rows)

def domain(case):
    """Classify the bounded capture independently of the returned numeric word."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or "output_index" not in case or
            case["output_index"] is not None):
        raise ValueError("entry/output contract")
    old, new, raw_pos, raw_bits = clone_args(case.get("args"))
    width = source_reference.WIDTHS[case["entry"]]
    pos, count = raw_pos & 0xFFFFFFFF, raw_bits & 0xFFFFFFFF
    signed_pos = pos if pos < (1 << 31) else pos - (1 << 32)
    signed_count = count if count < (1 << 31) else count - (1 << 32)
    new_extent = ((count + width - 1) // width) * (width // 8)
    old_extent = ((pos // width) + 1) * (width // 8) if pos < count else 0
    reason = None
    for rejected, name in ((len(old) > 4096, "old-capture-cap"),
                           (len(new) > 4096, "new-capture-cap"),
                           (not 0 <= signed_count <= 32768, "bits-domain"),
                           (new_extent > len(new), "new-extent")):
        if rejected:
            reason = name
            break
    preflight_reason = reason
    if reason is None and pos < count and old_extent > len(old):
        reason = "old-target-extent"
    return {"word_bits": width, "old_length": len(old), "new_length": len(new),
            "oldbit_low32": pos, "oldbit_signed32": signed_pos,
            "bits_low32": count, "bits_signed32": signed_count,
            "identity_u64": signed_pos & ((1 << 64) - 1),
            "new_required_bytes": new_extent, "old_target_required_bytes": old_extent,
            "preflight_admitted": preflight_reason is None,
            "preflight_reason": preflight_reason,
            "admitted": reason is None, "reason": reason}

def expected(case):
    """Route the original integer oracle and retain both entire readonly roots."""
    args = clone_args(case.get("args") if type(case) is dict else None)
    facts = domain(case)
    answer = source_reference.details(case["entry"], *args)
    keys = set(facts) | {"return", "old_after", "new_after", "weight_new",
                        "rank_old", "selected_ordinal", "selected_bit", "semantic_phases"}
    if type(answer) is not dict or set(answer) != keys:
        raise ValueError("complete oracle record")
    for name, wanted in facts.items():
        if type(answer[name]) is not type(wanted) or answer[name] != wanted:
            raise ValueError("exact oracle domain fact " + name)
    status = answer["return"]
    if type(status) is not int or not 0 <= status <= (1 << 64) - 1:
        raise ValueError("complete raw scalar result")
    if (type(answer["old_after"]) is not bytes or answer["old_after"] != args[0] or
            type(answer["new_after"]) is not bytes or answer["new_after"] != args[1]):
        raise ValueError("oracle retains both complete readonly captures")
    for name in ("weight_new", "rank_old", "selected_ordinal", "selected_bit"):
        if answer[name] is not None and type(answer[name]) is not int:
            raise ValueError("exact optional oracle integer " + name)
    if (type(answer["semantic_phases"]) is not tuple or
            any(type(value) is not str for value in answer["semantic_phases"])):
        raise ValueError("exact semantic phase tuple")
    if not facts["preflight_admitted"]:
        if (status != source_reference.EINVAL or answer["semantic_phases"] != () or
                any(answer[name] is not None for name in
                    ("weight_new", "rank_old", "selected_ordinal", "selected_bit"))):
            raise ValueError("preflight refusal record")
        return status, args
    count, pos = facts["bits_low32"], facts["oldbit_low32"]
    weight = answer["weight_new"]
    if type(weight) is not int or not 0 <= weight <= count:
        raise ValueError("logical new population")
    first_phases = ("weight-new", "position-old")
    if not facts["admitted"]:
        if (status != source_reference.EINVAL or answer["semantic_phases"] != first_phases or
                any(answer[name] is not None for name in
                    ("rank_old", "selected_ordinal", "selected_bit"))):
            raise ValueError("old-target refusal follows complete new weight")
        return status, args
    rank = answer["rank_old"]
    outside_or_unset = pos >= count or not ((args[0][pos // 8] >> (pos % 8)) & 1)
    if outside_or_unset:
        if rank != -1 or type(rank) is not int or answer["semantic_phases"] != first_phases:
            raise ValueError("outside or unset old identity")
    elif (type(rank) is not int or not 0 <= rank <= pos or
          answer["semantic_phases"] != first_phases + ("rank-old-prefix",) +
          (() if weight == 0 else ("select-new",))):
        raise ValueError("set target completes rank before selection")
    if outside_or_unset or weight == 0:
        if (status != facts["identity_u64"] or answer["selected_ordinal"] is not None or
                answer["selected_bit"] is not None):
            raise ValueError("signed oldbit identity including admitted minus22")
    else:
        if (answer["selected_ordinal"] != rank % weight or
                answer["selected_bit"] != status or not 0 <= status < count or
                not ((args[1][status // 8] >> (status % 8)) & 1)):
            raise ValueError("selected logical new bit")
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
    """Return exactly this component's 54 pinned source-data inputs.

    Other components return before root conversion or file IO. Thirty-five
    complete Linux files overlap locked_linux_paths; nineteen other pins retain
    the fixed profile, full parent sources and original literal data.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 54
    return paths

