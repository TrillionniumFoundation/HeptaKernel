"""Data-only native adapter for the frozen Linux bitmap_onto source corpus.

A single complete mutable arena retains all three offsets and live overlap.
The unchanged word oracle supplies complete before/after bytes; this module
contains no compiler, machine code, native loader, pointer or source VM.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import linux_bitmap_onto_v1_cases as source_cases
import linux_bitmap_onto_v1_reference as source_reference

COMPONENT = "bitmap_onto"
EXPORTS = tuple(name for name, width in source_cases.ENTRIES)
WIDTHS = dict(source_cases.ENTRIES)
PLANNED_ALIGNMENTS = (0, 1, 2, 3, 4, 5, 6, 7)
SOURCE_CASES = 3984
LITERAL_CASES = 128
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_onto_native_v1"
LITERAL_PATH = "tests/fixtures/linux_bitmap_onto_v1/literal-goldens.json"
AUTHOR_DATA_PINS = tuple(json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-onto-v1-abi.json",
    "bytes": 6881,
    "sha256": "674617bf41b9077fba44480b4eae0cd6c9458e81c117fe395ea46b1704d08905",
    "git_blob": "874bead4d62b8544bb981fc4f4fbf3522c10a9bf",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-onto-v1-linux-source-lock.json",
    "bytes": 41173,
    "sha256": "30874443613c91a8451d27afa6826e70b28af674c97263e363147a9c8c58bb12",
    "git_blob": "15cf1cfe1635800ad93a13b27a2424b83c355d6c",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-onto-v1.md",
    "bytes": 7548,
    "sha256": "426dc2bee55bdcf478577898ce0e0ba2625ea7e1217ed6a0aee16c79823cc7e6",
    "git_blob": "2cb6a1d34f9fdd2cfceb60f9278cc365fbbb236e",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_onto_v1.hepta",
    "bytes": 16266,
    "sha256": "caabed13868bc84f45e820334ea89fd85e468bec590450dfd3c33fee95f349c4",
    "git_blob": "f3eddbc1e782c42f0f5b6c829c954507850d9ff7",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/blocked-baseline-cost.json",
    "bytes": 1890,
    "sha256": "16ba60983fb1284cec3e070f2df65d71732ab8c0568b25b63729fc1f4a0db45b",
    "git_blob": "22c6032d7709c08e851a20ab0f15b015e31e470b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/case-census.json",
    "bytes": 535,
    "sha256": "bb3c51dfb137e7e58ebd1d681d524b8fd392f24021caafcb772c37bd4032de5a",
    "git_blob": "63d86dfb9ea1b14da6715c6c39f07c42be3e85c6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/case-generator.js.txt",
    "bytes": 3253,
    "sha256": "e6b82538724077149f0b79c5b896e77d9328b0af556ac47348bd0551e6066ed7",
    "git_blob": "cb5d401d091a9f3374a17305bb51e54382d15990",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/case-plan.json",
    "bytes": 1284,
    "sha256": "3dbe75d5e3a85721445f076e0eb16ac07714b4e86d5aacddbf509b6fa7643c4e",
    "git_blob": "870554fbba9655c35cd81a139cb8246ece8750d0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/cases-whole-inverse.json",
    "bytes": 10898,
    "sha256": "4ba855024dbc9cd0e25fefb9c093a5e9639f1053986a9f58d134e6c4ff137bd0",
    "git_blob": "e2a00301923a06eb8893b5c8d4d4dec82c96a985",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/control-plan.json",
    "bytes": 2333,
    "sha256": "d3e2fdf8033c781c0d6f723fd2de80888d1f07d5ee7bebb4df1f3763a668e931",
    "git_blob": "eb265b107423fa0e082c3ac50b3085ac6c55be34",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/controls-whole-inverse.json",
    "bytes": 92509,
    "sha256": "eb11cbc415b6eb50fdc3d005080ab1d3bfaf1cdc33d20e5a2fd894d4ef2af509",
    "git_blob": "806a13d8e41b287ad44e966b662d4488a6dc8b4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/hia-builder.js.txt",
    "bytes": 9801,
    "sha256": "435e13c15adaf0e17329399ccfbf94223b6d7237dd00a7d2931ee211f66c4e5e",
    "git_blob": "702982e50decbf8e79a4196b61c96cdae922e69c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/hia-whole-inverse.json",
    "bytes": 22666,
    "sha256": "f13bce3517edc352d561517572c05691b6b3db78d0a89a096ff82fde1c74b0a7",
    "git_blob": "3bb6c2f99235bc2d348e2f2052f175b89c670c91",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/literal-goldens.json",
    "bytes": 590365,
    "sha256": "36e95090192d324eaba3d6174778f279d323430982d75d43e5833ec739f5dcef",
    "git_blob": "754111e7b8d2ba32cf449c6bbfacaf10baeef526",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/literal-input-generator.js.txt",
    "bytes": 2080,
    "sha256": "7e7467fdf817a5449ebbf90a398aa9c1125f79262347dc605c412cd9f550d134",
    "git_blob": "45ef0aaa03470a7fd6c3de9693519be1b824f4be",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/live-byte-lemma.json",
    "bytes": 13894,
    "sha256": "e95d1c954cb64df964cb2fc30c13286be2422aaaa9f0b31967da18e39de9d19c",
    "git_blob": "a9b1bc55b3add9e035ed2af687fb1ce647818c9b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/original-value-contract.json",
    "bytes": 4760,
    "sha256": "5a557c62aa74e79c56297ad2426c94e5f02428adcbcff821b730055437261644",
    "git_blob": "16ec0b4256f563cb15cdd1495ace3314ea9a6a51",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/parent-baseline-generator.js.txt",
    "bytes": 8521,
    "sha256": "6729ceb4c971b15a96221796bba19801759e55a854c7baf72d739d767b789bb8",
    "git_blob": "729342f8c993c1eaf1df3c5dde9dfca012175804",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/parent-baseline.hepta.txt",
    "bytes": 13338,
    "sha256": "2d0a09c35172e7b4d4032e5618c0de89f92c3be0fdf48b6401d43f887b2078c8",
    "git_blob": "0b34146658418d10f790a5de1be46b70d25deb10",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/parent-fold-cases.py.txt",
    "bytes": 4529,
    "sha256": "eb43bff0e700df83c208c273f1969bbe685d1ea10f29c702dc7ce83520a31e0f",
    "git_blob": "43dd2293c30231aed47200e0671a7ed8889a9cd5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/parent-fold-controls.py.txt",
    "bytes": 33574,
    "sha256": "9e6a93ae0b8451c19a51325e8fb3d761829b0436b25670e4b9c4e9cabaf15ab2",
    "git_blob": "f05161abb087534b66706ba0817e0a04c5f379be",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/parent-fold-reference.py.txt",
    "bytes": 2703,
    "sha256": "5b57cf1c7ad9ad6d285f0c70c3a0dc0ca264778c460c2270ad6e707a4e8e29ad",
    "git_blob": "11aa2797fb7846d1b68fc35763434aca5800520f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/parent-fold-typed-vm.py.txt",
    "bytes": 21661,
    "sha256": "24046d5ef0cc37715239da055698ef61b1a085600697dc269bd47832c7a3d1d0",
    "git_blob": "5c0667b25b842a9671194a3b5f02e12b752b9833",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/parser-refusals.json",
    "bytes": 17998,
    "sha256": "5b7b8b0ca634ee25cfde40a60f80f17b212a33e13fa958e14c4dc95a5b19c44b",
    "git_blob": "b7e18853a85366265d88a09b3de8e1723d0e24e9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/pinned-hia-opcodes.py.txt",
    "bytes": 20723,
    "sha256": "05d09dad1057b9a929389ac80de1fddf533652e63160434ace41818c22f0289b",
    "git_blob": "eb2d086258503e6e4e9b5aa16ccb059eebe1d4b3",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/reference-whole-inverse.json",
    "bytes": 6140,
    "sha256": "760e078137d7a410d86a4430f0e3044ad86a3729c2d84344cf0eebebb4fce335",
    "git_blob": "5459b0bcd8c0889050c21f4403fb7442ec2031ce",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/semantic-mutant-generator.js.txt",
    "bytes": 4451,
    "sha256": "71bb2124f01aaedbba777783bfd40259c4d999d07cb434d09f312ab77e3711fb",
    "git_blob": "0f04bddfab828007e28951f04d7b0392471884fd",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/semantic-mutants.json",
    "bytes": 197971,
    "sha256": "ba034f8efc78f03a7703740417630bcb73113bfb8abcbf7fbc7238f6e97ab4fb",
    "git_blob": "cb382fefab309538b1dbe7a26b3750910102c77f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/source-correctness-budget.json",
    "bytes": 1357,
    "sha256": "485286d0bb9ef2a4191d2597ed231413961084fe0637272ffba4da2ed6cb55ea",
    "git_blob": "2fc25185c429ad2f50a5c27d02b4dadfa1522e24",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/static-cost-checker.js.txt",
    "bytes": 5271,
    "sha256": "82b96f6e6a3a3321549b4a3a6ad7fc04b5701d8608464a78a4aee84a3086721c",
    "git_blob": "8cc16a78f1caf4224d1659cfdac2259ca78dc3db",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/static-cost.json",
    "bytes": 16000,
    "sha256": "64a3d0898eecded0c6c22ead531e1a45a438e247741c998925d6366ba09e6bb8",
    "git_blob": "501097ae4a141be735e88915f1c37130b5d5f257",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/static-structure-checker.js.txt",
    "bytes": 6072,
    "sha256": "f41b5a8249fec02e3d7ddda155c2738a7d2626e30dfc97fc6660664b402aa91d",
    "git_blob": "6226d3cc97954552a8fd6aea1273978ddcd40bb0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/typed-vm-whole-inverse.json",
    "bytes": 46348,
    "sha256": "858d314f8c8de5888576678f56e9f3cd891a5c674542076914922d4674e40e5a",
    "git_blob": "52c05273e294f1aa96996d79acb4e28ba957e185",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_onto_v1/word-live-model.js.txt",
    "bytes": 2276,
    "sha256": "9be0907d20cc39bd86f8e6b35631fc05b141a48a1cf1eabb3f5d37747734293e",
    "git_blob": "686d36b037f54e1a04c8e6785abb278a8270bcb5",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_onto_v1_cases.py",
    "bytes": 5367,
    "sha256": "b4476b002417ca426b15985abd8b3a7fdb2548e2ba7119b3532e6db2e7df5b86",
    "git_blob": "6696f9a51151cb8418741cbb0f8ca3cc323df94b",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_onto_v1_reference.py",
    "bytes": 2627,
    "sha256": "979be11eebd995962ba0652c4718171f7642c93e91247e4ce87aaba97555555c",
    "git_blob": "311c1ea0d06486251f388d9061e6d7a2a92cf5e9",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_onto_v1_typed_vm.py",
    "bytes": 23804,
    "sha256": "fc9e23433646c4a7b198f9bef48fb466d55b702562b4b34e284a78f2bca48ad5",
    "git_blob": "08b78fe782b717aed88dfa754871adc09fb6b853",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/arch_hweight.h",
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/const_hweight.h",
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/ffz.h",
    "bytes": 325,
    "sha256": "2670e993fa25298639d89f63921d0ae7e8bcb1094a4e2ffb7460187f648cc839",
    "git_blob": "0d010085fdecf824398353aa3116a6cf9556e921",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/generic-non-atomic.h",
    "bytes": 5310,
    "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80",
    "git_blob": "564a8c675d85898a601e889ab471880ef70c8068",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/hweight.h",
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/instrumented-atomic.h",
    "bytes": 3054,
    "sha256": "402f373f077d388f87a83220b0ce3e2ec969dfe842c5511cd212b82874352345",
    "git_blob": "c010d54275e4a0694855dba047c487cb7d237e6b",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
    "bytes": 4863,
    "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547",
    "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/find.h",
    "bytes": 21149,
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571",
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/overflow.h",
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/lib/find_bit.c",
    "bytes": 8363,
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5",
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/lib/hweight.c",
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_onto_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/test_linux_bitmap_onto_v1.py",
    "bytes": 53687,
    "sha256": "fe6d1e61c7868db26b13fa98d023efcd40fb6ad0dbbea25df32968076f2ebb1f",
    "git_blob": "202a11214363c757f903d88f582c635b79edc432",
    "mode": 420
  }
]'''))
EXTRA_SOURCE_PATHS = (
    FIXTURES + "/frozen-source78.json",
    FIXTURES + "/source-derivation.json",
    FIXTURES + "/parent-cut-adapter.py.txt",
    FIXTURES + "/parent-bitremap-runner.py.txt",
    "tests/test_linux_bitmap_onto_native_cases_v1.py",
    "tools/author_linux_bitmap_onto_native_v1.py",
    "tools/linux_bitmap_onto_native_v1.mk",
    "docs/native-linux-bitmap-onto-execution-v1.md",
)

def clone_args(args):
    """Own the complete mutable arena and preserve four unsigned64 carriers."""
    if type(args) not in (tuple, list) or len(args) != 5:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0 <= value <= (1 << 64) - 1
           for value in args[1:5]):
        raise ValueError("complete raw unsigned64 offset/count word")
    if type(args[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("byte view")
    view = memoryview(args[0])
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    return (bytearray(view), args[1], args[2], args[3], args[4])


def _decimal(value):
    if type(value) is not str:
        raise ValueError("literal decimal word")
    word = int(value)
    if str(word) != value or not 0 <= word < 1 << 64:
        raise ValueError("canonical complete unsigned64 literal")
    return word


def literal_rows():
    pin = next(row for row in AUTHOR_DATA_PINS if row["path"] == LITERAL_PATH)
    path = _checked_pin(ROOT, pin)
    data = json.loads(path.read_bytes())
    if data["profile_observations"] != LITERAL_CASES or data["tuple_count"] != 64:
        raise ValueError("complete original literal inventory")
    if len(data["rows"]) != LITERAL_CASES:
        raise ValueError("complete original literal rows")
    return data["rows"]


def _literal_arguments(row):
    if type(row) is not dict or set(row) != {
            "arena_hex", "dst", "entry", "expected", "label",
            "orig", "raw_nbits", "relative", "word_bits"}:
        raise ValueError("complete literal fields")
    if type(row["arena_hex"]) is not str:
        raise ValueError("literal arena encoding")
    data = bytes.fromhex(row["arena_hex"])
    if data.hex() != row["arena_hex"]:
        raise ValueError("canonical complete arena")
    if (type(row["entry"]) is not str or row["entry"] not in EXPORTS or
            type(row["word_bits"]) is not int or WIDTHS[row["entry"]] != row["word_bits"] or
            type(row["label"]) is not str or not row["label"]):
        raise ValueError("literal export/profile/label")
    return clone_args((data,) + tuple(_decimal(row[key]) for key in
                                     ("dst", "orig", "relative", "raw_nbits")))


def selected_cases():
    """Preserve all 3,984 source rows and append all 128 frozen literal rows."""
    rows = []
    for ordinal, original in enumerate(source_cases.selected_cases()):
        if type(original) is not dict or set(original) != {"label", "entry", "arguments"}:
            raise ValueError("complete original corpus fields")
        if type(original["label"]) is not str or not original["label"]:
            raise ValueError("original nonempty label")
        if type(original["entry"]) is not str or original["entry"] not in EXPORTS:
            raise ValueError("original public export")
        if type(original["arguments"]) is not tuple:
            raise ValueError("original argument tuple")
        row = dict(original)
        row["arguments"] = clone_args(original["arguments"])
        row.update(id="source/%06d/%s" % (ordinal, original["label"]), output_index=0,
                   origin="original-bitmap-onto-source-corpus", source_ordinal=ordinal,
                   args=clone_args(original["arguments"]))
        rows.append(row)
    if len(rows) != SOURCE_CASES:
        raise ValueError("complete original source corpus")
    for ordinal, literal in enumerate(literal_rows()):
        args = _literal_arguments(literal)
        rows.append(dict(id="literal/%06d/%s" % (ordinal, literal["label"]),
                         label=literal["label"], entry=literal["entry"],
                         output_index=0, source_ordinal=ordinal,
                         origin="original-bitmap-onto-literal-golden",
                         literal=literal, arguments=clone_args(args), args=clone_args(args)))
    return tuple(rows)


def expected(case):
    """Validate the unchanged live-word oracle's full raw status and arena."""
    if (type(case) is not dict or type(case.get("entry")) is not str or
            case["entry"] not in EXPORTS or type(case.get("output_index")) is not int or
            case["output_index"] != 0):
        raise ValueError("entry/output contract")
    args = clone_args(case.get("args"))
    before = bytes(args[0])
    answer = source_reference.onto_reference(before, *args[1:], WIDTHS[case["entry"]])
    if type(answer) is not dict or set(answer) != {
            "return", "after_hex", "path", "nbits", "extent", "visits"}:
        raise ValueError("complete live-word oracle record")
    status = answer["return"]
    if type(status) is not int or status not in (0, source_reference.EINVAL):
        raise ValueError("complete raw status word")
    if type(answer["after_hex"]) is not str:
        raise ValueError("complete oracle arena encoding")
    complete = bytes.fromhex(answer["after_hex"])
    if complete.hex() != answer["after_hex"] or len(complete) != len(before):
        raise ValueError("complete canonical oracle arena")
    count = args[4] & 0xffffffff
    if type(answer["nbits"]) is not int or answer["nbits"] != count:
        raise ValueError("oracle low32 count")
    if type(answer["visits"]) is not int or not 0 <= answer["visits"] <= min(count, 32768):
        raise ValueError("bounded live visit ordinal")
    if type(answer["path"]) is not str:
        raise ValueError("oracle admission path")
    if status != 0:
        if complete != before or answer["path"] not in (
                "capture", "count", "destination", "original", "relative"):
            raise ValueError("refusal cannot change the arena")
        if answer["extent"] is not None or answer["visits"] != 0:
            raise ValueError("refusal cannot publish an admitted extent")
    else:
        if len(before) > 16384:
            raise ValueError("successful arena exceeds capture bound")
        if answer["path"] in ("exact-alias", "zero-count"):
            if complete != before or answer["extent"] is not None or answer["visits"] != 0:
                raise ValueError("early success preserves the full arena")
            if answer["path"] == "exact-alias" and args[1] != args[2]:
                raise ValueError("exact alias before all count and offset checks")
            if answer["path"] == "zero-count" and (args[1] == args[2] or count != 0):
                raise ValueError("zero count after exact alias")
        elif answer["path"] == "onto":
            width = WIDTHS[case["entry"]]
            extent = ((count + width - 1) // width) * (width // 8)
            if not 1 <= count <= 32768 or args[1] == args[2]:
                raise ValueError("admitted positive distinct destination")
            if type(answer["extent"]) is not int or answer["extent"] != extent:
                raise ValueError("complete padded destination extent")
            if any(offset > len(before) or extent > len(before) - offset for offset in args[1:4]):
                raise ValueError("full unsigned64 admitted prefixes")
            start, stop = args[1], args[1] + extent
            if complete[:start] != before[:start] or complete[stop:] != before[stop:]:
                raise ValueError("only the admitted destination may change")
            if int.from_bytes(complete[start:stop], "little") >> count:
                raise ValueError("complete zeroed padding")
        else:
            raise ValueError("unknown successful oracle path")
    if case.get("origin") == "original-bitmap-onto-literal-golden":
        literal = case["literal"]
        if _literal_arguments(literal) != clone_args(case["args"]) or literal["entry"] != case["entry"]:
            raise ValueError("literal arguments changed")
        encoded = dict(answer, **{"return": str(answer["return"]), "nbits": str(answer["nbits"])})
        if encoded != literal["expected"]:
            raise ValueError("independent frozen literal disagrees with live-word oracle")
    args[0][:] = complete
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
    """Bind all 78 original sources plus complete native derivation inputs."""
    if component != COMPONENT:
        return set()
    root = Path(root)
    assert root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
    paths = {_checked_pin(root, pin) for pin in AUTHOR_DATA_PINS}
    assert len(paths) == len(AUTHOR_DATA_PINS) == 78
    for relative in EXTRA_SOURCE_PATHS:
        path = root / relative
        assert path.resolve(strict=True) == path and not path.is_symlink()
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644
        paths.add(path)
    assert len(paths) == 78 + len(EXTRA_SOURCE_PATHS)
    return paths
