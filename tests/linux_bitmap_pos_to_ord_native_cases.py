"""Data adapter for readonly Linux bitmap_pos_to_ord numeric profiles.

Each case retains the complete original byte capture and both raw u64 words.
Only positions strictly before a set target contribute to rank. Capture/count
admission precedes the outside-position and clear-target short circuits.
There is no mutable output, compiler, loader, pointer or native call.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_pos_to_ord_v1_cases as source_cases
import linux_bitmap_pos_to_ord_v1_reference as source_reference

COMPONENT = "bitmap_pos_to_ord"
EXPORTS = tuple(source_reference.EXPORTS)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/author-whole-inverse.json",
    "bytes": 186228,
    "sha256": "9b507df0496b026dd793e7c77db318a87441c4e810c4761830ebac6811a84527",
    "git_blob": "a5361cbb5876f107aa0a4fdaa3ea1a808fd58b2e",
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
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/controls-whole-inverse.json",
    "bytes": 110594,
    "sha256": "5f3e1dfec585cfc11297b50aa18ebb1e75ec3c91fcf3bfbca23d51dc9672ef97",
    "git_blob": "ef11ececb169af0215ec77cf1f430980f71d5f6e",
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
]'''))


def clone_args(args):
    """Own the complete readonly view; preserve both exact raw u64 carriers."""
    if type(args) not in (tuple, list) or len(args) != 3:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:]):
        raise ValueError("raw u64 pos or nbits word")
    if type(args[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte view")
    view = memoryview(args[0])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    # Oversized and short captured views remain original source refusal cases.
    return (bytes(view),) + tuple(args[1:])

def selected_cases():
    """Retain every original field, label, duplicate, order, byte and raw word."""
    rows = []
    for ordinal, original in enumerate(source_cases.selected_cases()):
        if type(original) is not dict or set(original) != {"label", "entry", "arguments"}:
            raise ValueError("complete original corpus fields required")
        if type(original["label"]) is not str or not original["label"]:
            raise ValueError("original nonempty label")
        if type(original["entry"]) is not str or original["entry"] not in EXPORTS:
            raise ValueError("original public export")
        if type(original["arguments"]) is not tuple:
            raise ValueError("original argument tuple")
        if len(original["arguments"]) != 3 or type(original["arguments"][0]) is not bytes:
            raise ValueError("original readonly corpus arity and buffer")
        args = clone_args(original["arguments"])
        row = dict(original)
        row["arguments"] = args
        row.update(id="%06d/%s" % (ordinal, original["label"]),
                   source_ordinal=ordinal, output_index=None,
                   origin="original-bitmap-pos-to-ord-source-corpus", args=args)
        rows.append(row)
    return tuple(rows)

def expected(case):
    """Use the original oracle and independently enforce its complete contract."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or "output_index" not in case or
            case["output_index"] is not None):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    data, raw_pos, raw_nbits = args
    pos, nbits = raw_pos & 0xFFFFFFFF, raw_nbits & 0xFFFFFFFF
    width = source_reference.WIDTHS[case["entry"]]
    answer = source_reference.expected(case["entry"], *args)
    if type(answer) is not tuple or len(answer) != 2:
        raise ValueError("complete oracle pair")
    status, complete = answer
    if type(status) is not int or not 0 <= status <= (1 << 64) - 1:
        raise ValueError("complete raw scalar result")
    if type(complete) is not bytes or complete != data:
        raise ValueError("oracle must retain the complete readonly root")
    if len(data) > 4096 or nbits > 32768:
        wanted_status = source_reference.EINVAL
    elif pos >= nbits:
        wanted_status = source_reference.NOT_SET
    elif (pos // width + 1) * (width // 8) > len(data):
        wanted_status = source_reference.EINVAL
    elif not ((data[pos // 8] >> (pos % 8)) & 1):
        wanted_status = source_reference.NOT_SET
    else:
        wanted_status = (int.from_bytes(data, "little") & ((1 << pos) - 1)).bit_count()
    if status != wanted_status:
        raise ValueError("exact admission, not-set and strictly-before rank contract")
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
    """Return exactly this component's 52 complete pinned source-data inputs.

    Other components return before root conversion or file IO. Thirty-one
    complete Linux files overlap locked_linux_paths; the other21 retain the
    fixed toolchain profile and all twenty original source-proof fixtures.
    """
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 52
    return paths

