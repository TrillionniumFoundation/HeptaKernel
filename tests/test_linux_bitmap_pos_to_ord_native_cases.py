#!/usr/bin/env python3
"""Pure data/ABI controls for readonly captured bitmap_pos_to_ord adapters.

Original SOURCE20 and the typed VM remain source data. Only the adapter,
original cases and independent whole-integer oracle are imported. Selected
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
import linux_bitmap_pos_to_ord_native_cases as adapter
import linux_bitmap_pos_to_ord_v1_cases as source_cases
import linux_bitmap_pos_to_ord_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/"
DOC = "docs/native-linux-bitmap-pos-to-ord-native-adapter.md"
MASK = (1 << 64) - 1
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
DOMAIN_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads(r'''[
  {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  {
    "bytes": 9553,
    "git_blob": "cf2d08e46285258b069f076312b386dae8c83610",
    "mode": 420,
    "path": "compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json",
    "sha256": "849ef2277a7aaa1549b79225586efce1c87001137991e5b98b6c71398c6d0b94"
  },
  {
    "bytes": 27924,
    "git_blob": "3c99a38b028218696a1d77d52c13df127049df43",
    "mode": 420,
    "path": "compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json",
    "sha256": "3b9c27f05f0977f43039dfc3887ef0e5c49280089b5acdf08759fe52ba47ce05"
  },
  {
    "bytes": 8262,
    "git_blob": "b55fbf02dbc48f8fd04a051723c0b79eeff8312f",
    "mode": 420,
    "path": "docs/native-linux-bitmap-pos-to-ord-native-adapter.md",
    "sha256": "bd6523c4f31c021989b835f83fa57a62f2978f03e2130be2392af0341582f204"
  },
  {
    "bytes": 3864,
    "git_blob": "3111ccad7142ab2416c0f7b21bfae0c92088bd61",
    "mode": 420,
    "path": "docs/native-linux-bitmap-pos-to-ord-v1.md",
    "sha256": "10f0599f39f3a61bba57120d7043c3d25dbaefc340ddb7f14e85ddbe6999704f"
  },
  {
    "bytes": 16505,
    "git_blob": "22ec6f769fb7fde52af48134a8a2e99a0c2f2cd3",
    "mode": 420,
    "path": "src/linux_bitmap_pos_to_ord_v1.hepta",
    "sha256": "179cd9771cb4d6240f4c239c066917216f408fa5ba57b7802be2ce77c1006f05"
  },
  {
    "bytes": 46262,
    "git_blob": "49e18922c71f1d62179b985d3cb8a0209ac23971",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/adapter-whole-inverse.json",
    "sha256": "0952d6ef14d7f28d20fb8ead3f840c56c847148ee052bf1fc486fb3ad55e0993"
  },
  {
    "bytes": 18335,
    "git_blob": "c05f641fdfd2623b79b3797e72779a967ba4b2e7",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/linux_bitmap_predicates_native_cases.py.txt",
    "sha256": "90260513f98d8b94ded52d847d2ce318d38617c13f2f4dbd302b2380b91fe26f"
  },
  {
    "bytes": 57173,
    "git_blob": "d85cb36b714c136c6017231480d8cf731207b8ea",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/linux_time64_native.private.py.txt",
    "sha256": "a70d3019f6476333df6d453807a8d3515fa0749b7d7a09b4c96dd7176e2789f4"
  },
  {
    "bytes": 56783,
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/linux_time64_native.shared27.py.txt",
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c"
  },
  {
    "bytes": 31673,
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/linux_time64_native_static.py.txt",
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07"
  },
  {
    "bytes": 4215,
    "git_blob": "1f8967a849cb63f728e5c356bda5a2b4eeae4935",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/private-runner-proposal.json",
    "sha256": "a9bf2819dc5d7df96a96075baef0042d35fbde01c215e86c5c169e1840d17e1f"
  },
  {
    "bytes": 81023,
    "git_blob": "1d2bc094960e0edbd61a84583222b059268b32c6",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/test_linux_bitmap_predicates_native_cases.py.txt",
    "sha256": "fd2fbab18acf276446c960d9f3b6c527098f7594f79bf14fa77290e5608a094b"
  },
  {
    "bytes": 186228,
    "git_blob": "a5361cbb5876f107aa0a4fdaa3ea1a808fd58b2e",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/author-whole-inverse.json",
    "sha256": "9b507df0496b026dd793e7c77db318a87441c4e810c4761830ebac6811a84527"
  },
  {
    "bytes": 11731,
    "git_blob": "641d7bd0945ab7c63c9f56daeeb57ef319474e3b",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/cases-whole-inverse.json",
    "sha256": "f2ef106aa679d194d53c466f0c35d7ad64b5373cc5e0dc9a1c5db6ececf87070"
  },
  {
    "bytes": 110594,
    "git_blob": "ef11ececb169af0215ec77cf1f430980f71d5f6e",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/controls-whole-inverse.json",
    "sha256": "5f3e1dfec585cfc11297b50aa18ebb1e75ec3c91fcf3bfbca23d51dc9672ef97"
  },
  {
    "bytes": 4242,
    "git_blob": "130d43bbd5b6adee309c01d2591b87502b22b82b",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/hia-text-builder.js.txt",
    "sha256": "c23e749456f4c52b65ee88e354ed263d383e6eb63cae119232b28b26d2199043"
  },
  {
    "bytes": 73033,
    "git_blob": "93a8786f7fe256bf16ed0ecc7b1e6a6da1e9cb73",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/hia-whole-inverse.json",
    "sha256": "e00ee15719f40c00545bb95283eeb41f1f75e02d041b2e4aa91d168717b1b9f7"
  },
  {
    "bytes": 182149,
    "git_blob": "fcf471b45288e99848261c15cce2afbd4dba054f",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-goldens.py.txt",
    "sha256": "7f982b99731864b4649127e68d3864757e7489b3a6420923c1b1cc1064d21430"
  },
  {
    "bytes": 75547,
    "git_blob": "7bede6efe774c63601e7aaab6eb7bbdc5d5704c9",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-independent-proof.json",
    "sha256": "636f924cd673f58fc9cf7699b04aaf25671b1ff6404776646342360f82c42621"
  },
  {
    "bytes": 29948,
    "git_blob": "478e5a2948be53f7d99e729619377b6935a24159",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/mutation-static-proof.json",
    "sha256": "c1120cb6dc76d953aaab477c93f9c1d679c7e271d80f536b88c37b337746d8d9"
  },
  {
    "bytes": 115780,
    "git_blob": "b5e57b8aeb024b1a4195cb6d982bc09143fa449f",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-author.py.txt",
    "sha256": "0d5d8026a4f7b2aefc61b76a7f1873134b36171cd2ea8c084b5f90de8ff35271"
  },
  {
    "bytes": 6292,
    "git_blob": "d2eae33891c9255ee4179637a0d91c66464d0f64",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-cases.py.txt",
    "sha256": "b57e7d1db20a9383adabbe85142a40cfe9f4e6b0e62fc4503c5502bf37380022"
  },
  {
    "bytes": 53744,
    "git_blob": "03d67d63931f5a05797d4d4c9420723a5ff4fcb1",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-controls.py.txt",
    "sha256": "24ce3704378dfb3a1b43d11c4e4df5b1ff56953a8cbffd4a2f5825254fa043d0"
  },
  {
    "bytes": 4404,
    "git_blob": "e10359f720a8d044118bdcaca36612778d20838f",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-reference.py.txt",
    "sha256": "1710b00f1ec78fb6a1c2eed7807801d7ea8fe1e968464c939346f42d1578fb63"
  },
  {
    "bytes": 18447,
    "git_blob": "998cacf64d6a908de2e87c04b81bcb6ddb0801c5",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-cut-typed.py.txt",
    "sha256": "9b0111805dc4e3f06f8e9454c19dc2c1792218082182fb08675256bbefc831ad"
  },
  {
    "bytes": 53433,
    "git_blob": "a6865a7734443644124991d39e1cc297070de9eb",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parent-predicates.hepta.txt",
    "sha256": "58ec29388de7686e711344f451397fd19c478a37969250770bcbebfa9e53f1e4"
  },
  {
    "bytes": 9757,
    "git_blob": "8a4b85e9993928fcbc461bf5bb129c41407025e0",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/parser-refusals.json",
    "sha256": "d8ac24b11cd5cbb5b34428c75f99098591a640246ee75fc356ad2dc395eecb44"
  },
  {
    "bytes": 8112,
    "git_blob": "1315d15fe7b093123afd30c40cc709dbaa0a289e",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/reference-whole-inverse.json",
    "sha256": "7f76aa8da40176ccac9272b1d59c6ffdd084ef9e189751503cbdcb195564be80"
  },
  {
    "bytes": 13942,
    "git_blob": "42734354ea4d5613d3c6525737e3cd19e3591a63",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/resource-bound-proof.json",
    "sha256": "b7c1f1167f62065df9be46511fa712c067db20f1e242fcf189c2a8d4acfe05cc"
  },
  {
    "bytes": 46954,
    "git_blob": "b8bffde222cb270ba3ddca6d631f4659864d9110",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/semantic-mutants.json",
    "sha256": "4c27168748cb1ea364a0a20a6302c24435951b0b4dd763d8bdc72457f540ba00"
  },
  {
    "bytes": 5866,
    "git_blob": "0e8359397d8c17bcfe64b3457aca79fa8add7efb",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/static-source-shape.js.txt",
    "sha256": "7cb03f6b9c7afbfc98a797feacfb6f85f467ad9e74d31706a26476cbfecdf1e3"
  },
  {
    "bytes": 2659,
    "git_blob": "796b4aec6c4b4470e142ee99644ed559550dde36",
    "mode": 420,
    "path": "tests/fixtures/linux_bitmap_pos_to_ord_v1/typed-whole-inverse.json",
    "sha256": "4456be20c36ffaa6803003051475de45c78f5d152003daefc0c7596c463089c5"
  },
  {
    "bytes": 4266,
    "git_blob": "f189350daa5b3142bf278c106b6c6bd605d6a6e9",
    "mode": 420,
    "path": "tests/linux_bitmap_pos_to_ord_v1_cases.py",
    "sha256": "ddd86c9e950a5b76a4d1d601ace002ee9332913765c4627aec17a68c5772014a"
  },
  {
    "bytes": 2582,
    "git_blob": "73dba7947b89a503ecf13abe3e5f41135d6afaa0",
    "mode": 420,
    "path": "tests/linux_bitmap_pos_to_ord_v1_reference.py",
    "sha256": "6e7c9b19754ed2f21ac2f72718b55044908fa6c9356cf35153de3b158f5eb18b"
  },
  {
    "bytes": 18480,
    "git_blob": "3c1e63ab92f0d6337a95943014f613ebd1302ee8",
    "mode": 420,
    "path": "tests/linux_bitmap_pos_to_ord_v1_text.py",
    "sha256": "737ea50bb6cbdcff48d08923301b72765338754246922f773ee79e8dab40e57f"
  },
  {
    "bytes": 11342,
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/arch/x86/include/asm/bitops.h",
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008"
  },
  {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "bytes": 555,
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/arch_hweight.h",
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5"
  },
  {
    "bytes": 1711,
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/const_hweight.h",
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4"
  },
  {
    "bytes": 5310,
    "git_blob": "564a8c675d85898a601e889ab471880ef70c8068",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/generic-non-atomic.h",
    "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80"
  },
  {
    "bytes": 254,
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/hweight.h",
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33"
  },
  {
    "bytes": 4863,
    "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
    "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547"
  },
  {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/bitsperlong.h",
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/asm-generic/int-ll64.h",
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  {
    "bytes": 139,
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/align.h",
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
  },
  {
    "bytes": 31839,
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bitmap.h",
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
  },
  {
    "bytes": 10494,
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bitops.h",
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
  },
  {
    "bytes": 2901,
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/bits.h",
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
  },
  {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/const.h",
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  {
    "bytes": 1481,
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/errno.h",
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
  },
  {
    "bytes": 19201,
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/string.h",
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
  },
  {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/linux/types.h",
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/bitsperlong.h",
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "bytes": 1612,
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/errno-base.h",
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
  },
  {
    "bytes": 5826,
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/errno.h",
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
  },
  {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/int-ll64.h",
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  {
    "bytes": 248,
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/asm-generic/types.h",
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
  },
  {
    "bytes": 459,
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/bits.h",
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8"
  },
  {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/const.h",
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  {
    "bytes": 23,
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/errno.h",
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
  },
  {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/uapi/linux/types.h",
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  {
    "bytes": 551,
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/align.h",
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
  },
  {
    "bytes": 209,
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/bits.h",
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b"
  },
  {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/include/vdso/const.h",
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  {
    "bytes": 27989,
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/lib/bitmap.c",
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
  },
  {
    "bytes": 1971,
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420,
    "path": "tests/linux_reference/bitmap_pos_to_ord_locked/lib/hweight.c",
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445"
  },
  {
    "bytes": 50941,
    "git_blob": "e5fb211d873bb59956ceeded6eba4a275cd532d2",
    "mode": 420,
    "path": "tests/test_linux_bitmap_pos_to_ord_v1.py",
    "sha256": "eacbe6f80987623700124bf7dccb8d9a767cc9b218c674e556820418762fca18"
  },
  {
    "bytes": 90271,
    "git_blob": "1d7a7d7f9a94034c2f8769b9dffe43988b681155",
    "mode": 420,
    "path": "tools/author_linux_bitmap_pos_to_ord_v1.py",
    "sha256": "88d5cafd2da870f9da3b9e75de8f63006a86f905ea2e08d74d831f82e47596ce"
  }
]'''))

ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_pos_to_ord_native_cases.py",
    "tests/test_linux_bitmap_pos_to_ord_native_cases.py",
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


def row(entry, data, raw_pos, raw_nbits, label="independent"):
    return {"id": label, "entry": entry, "output_index": None,
            "args": adapter.clone_args((data, raw_pos, raw_nbits))}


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
            "raw_pos": args[1], "raw_nbits": args[2],
            "captured_hex": args[0].hex(), "output_index": None,
            "result": status, "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Check the complete readonly root and exact types of both raw words."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "raw_pos",
                                "raw_nbits", "captured_hex", "output_index",
                                "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    for field, value in (("raw_pos", args[1]), ("raw_nbits", args[2])):
        assert type(observation[field]) is int and 0 <= observation[field] <= MASK
        assert observation[field] == value
    assert type(observation["captured_hex"]) is str
    assert observation["captured_hex"] == args[0].hex()
    assert observation["output_index"] is None
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    answer = reference.expected(case["entry"], *args)
    assert type(observation["result"]) is int and observation["result"] == answer[0]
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
    assert root["after_hex"] == (prefix + answer[1] + suffix).hex()
    assert root["before_hex"] == root["after_hex"]
    return answer[0]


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
              "after_hex": (prefix + answer[1] + suffix).hex()}]
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": answer[0],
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
    mutations.append(("raw_pos-bool", changed_at(baseline, ("raw_pos",), True)))
    mutations.append(("raw_pos-float", changed_at(baseline, ("raw_pos",), float(baseline["raw_pos"]))))
    mutations.append(("raw_pos-masked", changed_at(baseline, ("raw_pos",), baseline["raw_pos"] & 0xFFFFFFFF)))
    mutations.append(("raw_pos-negative", changed_at(baseline, ("raw_pos",), -1)))
    mutations.append(("raw_pos-wide", changed_at(baseline, ("raw_pos",), 1 << 64)))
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
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_pos_to_ord_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_pos_to_ord", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_and_four_word_readonly_abi(self):
        self.assertEqual(len(FROZEN_INPUTS), 69)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 72)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (2, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 2, "blocks": 38, "instructions": 250})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        records = []
        for entry in abi["exports"]:
            width = reference.WIDTHS[entry["name"]]
            self.assertEqual(entry["parameter_codes"], [6, 1, 1])
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (4, 1, 10, 1))
            self.assertEqual((entry["unsigned_int_bits"], entry["unsigned_long_bits"],
                              entry["operation"]), (32, width, "bitmap_pos_to_ord"))
            self.assertIsNone(entry["output_argument_index"])
            records.append([entry["name"], 2, [6, 1, 1], 1, 10, 4, 0, 1])
        self.assertEqual(abi["expected_metadata_bytes"], 672)
        self.assertEqual((abi["output"]["mutable_roots"], abi["output"]["readonly_roots"]), (0, 1))
        self.assertEqual((abi["output"]["rank_min"], abi["output"]["rank_max"]), (0, 32767))
        self.assertEqual(abi["output"]["not_set_return_u64"], str(reference.NOT_SET))
        self.assertEqual(abi["output"]["domain_refusal_return_u64"], str(reference.EINVAL))
        self.assertIs(abi["output"]["not_set_is_not_a_refusal"], True)
        self.assertEqual((reference.CAPTURE_CAP, reference.BIT_CAP), (4096, 32768))
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        bounds = abi["source_interpreter_bounds"]
        self.assertEqual((bounds["instruction_fuel"], bounds["block_fuel"]), (65536, 8192))
        self.assertEqual((bounds["blocks_per_function"], bounds["instructions_per_block"]), (40, 16))
        self.assertEqual((bounds["typed_parameters_per_block"], bounds["physical_parameters_per_block"]),
                         (16, 16))
        # Text-only admission against the unchanged fixed compiler's two16-entry lists.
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
        self.assertEqual((len(block_typed), len(edge_arguments)), (38, 48))
        self.assertEqual((max(block_typed), max(block_physical), max(edge_arguments)), (15, 16, 15))
        for cost, width, blocks, instructions, loads in zip(
                abi["exact_cost"], (32, 64), (4111, 4115), (46184, 46224), (4100, 4104)):
            self.assertEqual(cost["entry"], "native_linux_bitmap_pos_to_ord%d_v1" % width)
            self.assertEqual(cost["maximum"],
                             {"blocks": blocks, "instructions": instructions, "loads": loads, "stores": 0})
            for name in ("capture_cap", "nbits_cap", "pos_outside", "short_target_word"):
                self.assertEqual(cost["paths"][name]["loads"], 0)
            self.assertLess(cost["maximum"]["instructions"], bounds["instruction_fuel"])
            self.assertLess(cost["maximum"]["blocks"], bounds["block_fuel"])
        original = ast.parse(self.raw["tests/test_linux_bitmap_pos_to_ord_v1.py"])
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
        bad["exports"][0]["scalar_register_words"] = 3
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_original_order_duplicate_labels_ordinals_and_raw_words(self):
        self.assertEqual(len(self.original), 5316)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 5316)
        labels = Counter(original["label"] for original in self.original)
        self.assertEqual(len(labels), 5310)
        duplicate_labels = {label: count for label, count in labels.items() if count > 1}
        self.assertEqual(duplicate_labels, {
            entry + "/intentional-identical-duplicate": 4 for entry in adapter.EXPORTS})
        self.assertEqual(sum(count - 1 for count in duplicate_labels.values()), 6)
        self.assertEqual(Counter(case["entry"] for case in self.cases),
                         {entry: 2658 for entry in adapter.EXPORTS})
        self.assertEqual(sum(len(case["args"][0]) for case in self.cases), 1090986)
        self.assertTrue({0, 4096, 4097}.issubset({len(case["args"][0]) for case in self.cases}))
        for ordinal, (original, case) in enumerate(zip(self.original, self.cases)):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual(set(case), set(original) | {
                "id", "source_ordinal", "output_index", "origin", "args"})
            self.assertEqual(typed_value({key: case[key] for key in original}), typed_value(original))
            self.assertEqual(case["source_ordinal"], ordinal)
            self.assertIs(type(case["source_ordinal"]), int)
            self.assertEqual(case["id"], "%06d/%s" % (ordinal, original["label"]))
            self.assertEqual(case["origin"], "original-bitmap-pos-to-ord-source-corpus")
            self.assertIsNone(case["output_index"])
            self.assertIs(type(original["arguments"]), tuple)
            self.assertIs(type(original["arguments"][0]), bytes)
            self.assertIs(type(case["args"]), tuple)
            self.assertIs(type(case["args"][0]), bytes)
            self.assertEqual(len(case["args"]), 3)
            self.assertEqual(typed_value(case["arguments"]), typed_value(case["args"]))
            for value, preserved in zip(original["arguments"][1:], case["args"][1:]):
                self.assertIs(type(preserved), int)
                self.assertEqual(value, preserved)
                self.assertTrue(0 <= preserved <= MASK)
        for entry in adapter.EXPORTS:
            rows = [case for case in self.cases
                    if case["label"] == entry + "/intentional-identical-duplicate"]
            self.assertEqual(len(rows), 4)
            self.assertEqual(len({case["id"] for case in rows}), 4)
            self.assertEqual(len({case["source_ordinal"] for case in rows}), 4)
            self.assertEqual(rows[1]["source_ordinal"], rows[0]["source_ordinal"] + 1)
            self.assertNotEqual(rows[0]["id"], rows[1]["id"])
            self.assertEqual(typed_value(rows[0]["args"]), typed_value(rows[1]["args"]))
            self.assertEqual(rows[0]["args"], (bytes([255]) * 16, 31, 128))
            high = [case for case in self.cases if case["entry"] == entry
                    and any(value > 0xFFFFFFFF for value in case["args"][1:])]
            self.assertEqual(len(high), 288)

    def test_03_original_oracle_and_entire_readonly_input_preservation(self):
        for case in self.cases:
            before = deepcopy(case)
            original_answer = reference.expected(case["entry"], *case["arguments"])
            self.assertIs(type(original_answer), tuple)
            self.assertEqual(len(original_answer), 2)
            result, after = adapter.expected(case)
            self.assertIs(type(result), int)
            self.assertEqual(result, original_answer[0])
            self.assertEqual(after, case["args"])
            self.assertIs(type(after[0]), bytes)
            self.assertEqual(after[0], original_answer[1])
            self.assertEqual(after[0], case["arguments"][0])
            self.assertEqual(typed_value(case), typed_value(before))
        source = bytearray(b"\xff\x80\x21\x76\x54\x32\x10\xef")
        saved = bytes(source)
        for view in (source, memoryview(source)):
            cloned = adapter.clone_args((view, (1 << 63) | 1, (1 << 63) | 2))
            self.assertEqual(cloned, (saved, (1 << 63) | 1, (1 << 63) | 2))
            self.assertIs(type(cloned[0]), bytes)
            source[:] = b"x" * len(source)
            self.assertEqual(cloned[0], saved)
            source[:] = saved

    def test_04_complete_eight_offset_single_readonly_root_matrix(self):
        self.assertEqual(OBSERVATIONS, [])
        results = Counter()
        entries = Counter()
        total_root_bytes = 0
        for case in self.cases:
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                result = check_synthetic(case, observation)
                results["refused" if result == reference.EINVAL else
                        "not-set" if result == reference.NOT_SET else "rank"] += 1
                entries[case["entry"]] += 1
                total_root_bytes += len(bytes.fromhex(observation["roots"][0]["before_hex"]))
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 42528)
        self.assertEqual(entries, {entry: 21264 for entry in adapter.EXPORTS})
        self.assertEqual(results, {"refused": 11856, "not-set": 21728, "rank": 8944})
        self.assertEqual(total_root_bytes, 11598528)
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))

    def test_05_all_original_six_field_literals_in_exact_order(self):
        text = self.raw["tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-goldens.py.txt"].decode()
        goldens = literal(text, "GOLDENS")
        self.assertIs(type(goldens), tuple)
        self.assertEqual(len(goldens), 128)
        self.assertEqual(Counter(item[0] for item in goldens), {entry: 64 for entry in adapter.EXPORTS})
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for ordinal, item in enumerate(goldens):
            self.assertIs(type(item), tuple)
            self.assertEqual(len(item), 6)
            entry, captured_hex, raw_pos, raw_nbits, wanted, after_hex = item
            self.assertIs(type(entry), str)
            self.assertIs(type(captured_hex), str)
            self.assertIs(type(after_hex), str)
            for word in (raw_pos, raw_nbits, wanted):
                self.assertIs(type(word), int)
                self.assertTrue(0 <= word <= MASK)
            captured = bytes.fromhex(captured_hex)
            self.assertEqual(captured.hex(), captured_hex)
            self.assertEqual(after_hex, captured_hex)
            case = row(entry, captured, raw_pos, raw_nbits, label="literal/%03d" % ordinal)
            self.assertEqual(adapter.expected(case), (wanted, case["args"]))
            self.assertEqual(reference.expected(entry, captured, raw_pos, raw_nbits),
                             (wanted, bytes.fromhex(after_hex)))
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), wanted)
                GOLDEN_OBSERVATIONS.append({
                    "ordinal": ordinal, "original": item, "observation": observation,
                    "machine_calls": 0})
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)
        self.assertEqual([item["original"] for item in GOLDEN_OBSERVATIONS[::8]], list(goldens))
        self.assertEqual([item["ordinal"] for item in GOLDEN_OBSERVATIONS[::8]], list(range(128)))

    def test_06_independent_low32_aliases_retain_both_full_u64_words(self):
        for entry in adapter.EXPORTS:
            unit = reference.WIDTHS[entry] // 8
            data = b"\xff" * unit
            baseline = row(entry, data, 1, 2)
            self.assertEqual(adapter.expected(baseline)[0], 1)
            for high in (1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                aliases = [row(entry, data, high | 1, 2),
                           row(entry, data, 1, high | 2),
                           row(entry, data, high | 1, high | 2)]
                for case in aliases:
                    self.assertEqual(adapter.expected(case), (1, case["args"]))
                aliases += [row(entry, b"", high | 1, high | 1),
                            row(entry, b"", 0, high),
                            row(entry, b"", MASK, high | 1)]
                for case in aliases[3:]:
                    self.assertEqual(adapter.expected(case), (reference.NOT_SET, case["args"]))
                for case in aliases:
                    observation = native_observation(case, 7)
                    self.native["validate_observation"](case, 7, observation, self.subject)
                    for index in (1, 2):
                        if case["args"][index] > 0xFFFFFFFF:
                            changed = changed_at(observation, ("arguments", index, "word"),
                                                 case["args"][index] & 0xFFFFFFFF)
                            self.assertNotEqual(typed_value(changed), typed_value(observation))
                            with self.assertRaises(AssertionError):
                                self.native["validate_observation"](case, 7, changed, self.subject)

    def test_07_cap_first_outside_zero_reads_target_extent_and_strict_rank(self):
        for entry in adapter.EXPORTS:
            width = reference.WIDTHS[entry]
            unit = width // 8
            for data, pos, count in ((b"", 0, 0), (b"", 1, 1),
                                     (b"", MASK, 32768), (b"", (1 << 63) | 1, 1),
                                     (bytes(4096), 0, 0xFFFFFFFF00000000)):
                case = row(entry, data, pos, count)
                self.assertEqual(adapter.expected(case), (reference.NOT_SET, case["args"]))
                facts = reference.layout(entry, len(data), pos, count)
                self.assertEqual((facts["path"], facts["required_bytes"]), ("pos-outside", 0))
            for data, pos, count, reason in (
                    (bytes(4097), 0, 0, "capture-cap"),
                    (bytes(4097), MASK, 32769, "capture-cap"),
                    (b"", MASK, 32769, "nbits-cap"),
                    (bytes(unit), 0, 0xFFFFFFFF00008001, "nbits-cap")):
                case = row(entry, data, pos, count)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
                facts = reference.layout(entry, len(data), pos, count)
                self.assertEqual((facts["reason"], facts["required_bytes"]), (reason, 0))
            for length in range(unit):
                case = row(entry, b"\xff" * length, 0, 1)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
                self.assertEqual(reference.layout(entry, length, 0, 1)["required_bytes"], unit)
            # An unaccessed suffix up to nbits is not a required allocation.
            prefix_only = row(entry, b"\xff" * unit, 1, 32768)
            self.assertEqual(adapter.expected(prefix_only), (1, prefix_only["args"]))
            clear = row(entry, bytes(unit), 0, 32768)
            self.assertEqual(adapter.expected(clear), (reference.NOT_SET, clear["args"]))
            for pos in (0, 1, 7, width - 1, width, width + 1, 32767):
                length = (pos // width + 1) * unit
                one = (1 << pos).to_bytes(length, "little")
                prefix = ((1 << (pos + 1)) - 1).to_bytes(length, "little")
                for data, wanted in ((one, 0), (prefix, pos)):
                    case = row(entry, data, pos, pos + 1)
                    self.assertEqual(adapter.expected(case), (wanted, case["args"]))
                without_target = ((1 << pos) - 1).to_bytes(length, "little")
                case = row(entry, without_target, pos, pos + 1)
                self.assertEqual(adapter.expected(case), (reference.NOT_SET, case["args"]))
            maximum = row(entry, b"\xff" * 4096, 32767, 32768)
            self.assertEqual(adapter.expected(maximum), (32767, maximum["args"]))
            tail = row(entry, b"\xff" * 4096, 1, 2)
            self.assertEqual(adapter.expected(tail), (1, tail["args"]))
            halfword = row(entry, b"\xff" * 4, 31, 32)
            wanted = 31 if width == 32 else reference.EINVAL
            self.assertEqual(adapter.expected(halfword), (wanted, halfword["args"]))
            outside = row(entry, b"\xff" * 4, 32, 32)
            self.assertEqual(adapter.expected(outside), (reference.NOT_SET, outside["args"]))

    def test_08_every_original_refusal_preserves_the_complete_readonly_root(self):
        reasons = Counter()
        count = 0
        for case in self.cases:
            facts = reference.layout(case["entry"], len(case["args"][0]), *case["args"][1:])
            if facts["admitted"]:
                continue
            before = deepcopy(case)
            self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            self.assertEqual(typed_value(case), typed_value(before))
            observation = synthetic_observation(case, 1)
            self.assertEqual(check_synthetic(case, observation), reference.EINVAL)
            self.assertEqual(observation["roots"][0]["before_hex"],
                             observation["roots"][0]["after_hex"])
            self.assertIsNone(observation["output_index"])
            self.assertEqual(observation["captured_hex"], case["args"][0].hex())
            reasons[facts["reason"]] += 1
            count += 1
        self.assertEqual(count, 1482)
        self.assertEqual(set(reasons), {"capture-cap", "nbits-cap", "target-word-extent"})

    def test_09_owned_alias_views_exact_u64_types_and_three_argument_shape(self):
        shared = bytearray(b"\x10abcdefg")
        saved = bytes(shared)
        views = (shared, memoryview(shared), memoryview(shared)[0:8])
        clones = [adapter.clone_args((view, (1 << 63) | 1, (1 << 63) | 8)) for view in views]
        shared[:] = b"x" * len(shared)
        for cloned in clones:
            self.assertEqual(cloned, (saved, (1 << 63) | 1, (1 << 63) | 8))
            self.assertIs(type(cloned[0]), bytes)
        for bad in (False, True, -1, 1 << 64, 0.0, 1.0, "8", None):
            for index in (1, 2):
                args = [bytes(8), 1, 2]
                args[index] = bad
                with self.subTest(index=index, value=repr(bad)), self.assertRaises(ValueError):
                    adapter.clone_args(args)
        invalid_views = ("bytes", [1, 2], 3, None,
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            with self.subTest(kind=type(bad).__name__), self.assertRaises(ValueError):
                adapter.clone_args((bad, 1, 2))
        for args in (None, (), (b"",), (b"", 8), (b"", 8, 0, 0),
                     {0: b"", 1: 8, 2: 0}):
            with self.assertRaises(ValueError):
                adapter.clone_args(args)
        self.assertEqual(adapter.clone_args((bytes(4097), MASK, MASK)),
                         (bytes(4097), MASK, MASK))
        for entry in adapter.EXPORTS:
            for invalid in ((bytes(8), 1), (bytes(8), 1, 2, 3)):
                case = {"id": "wrong-arity", "entry": entry, "output_index": None, "args": invalid}
                with self.assertRaises(ValueError):
                    adapter.expected(case)
        original = self.original[0]
        invalid_rows = [None, (), {**original, "extra": 0},
                        {key: value for key, value in original.items() if key != "label"},
                        {**original, "label": ""}, {**original, "label": 1},
                        {**original, "entry": []}, {**original, "entry": "missing"},
                        {**original, "arguments": list(original["arguments"])},
                        {**original, "arguments": (bytearray(8), 0, 0)},
                        {**original, "arguments": (b"", 0)},
                        {**original, "arguments": (b"", False, 0)},
                        {**original, "arguments": (b"", 0, 1.0)}]
        for invalid in invalid_rows:
            with mock.patch.object(source_cases, "selected_cases", return_value=(invalid,)):
                with self.assertRaises(ValueError):
                    adapter.selected_cases()
        self.assertEqual(typed_value(self.original[0]), typed_value(original))

    def test_10_malformed_oracle_pair_types_shapes_and_exact_semantics(self):
        entry = adapter.EXPORTS[0]
        good = row(entry, b"\xff" * 4, 1, 2)
        for replacement in (None, (), {"entry": "other", "output_index": None, "args": good["args"]},
                            {**good, "entry": 0}, {**good, "entry": []},
                            {**good, "output_index": False}, {**good, "output_index": 0.0},
                            {**good, "output_index": 0},
                            {key: value for key, value in good.items() if key != "output_index"}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        data = good["args"][0]
        invalid = [None, (), [1, data], {"return": 1, "input": data},
                   (1,), (1, data, 0)]
        invalid += [(value, data) for value in
                    (False, True, 1.0, -22, 1 << 64, 0, 2, reference.NOT_SET, reference.EINVAL)]
        invalid += [(1, value) for value in
                    (bytearray(data), memoryview(data), data[:-1], data + b"\0", b"\x01" + data[1:])]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "expected", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(typed_value(good), typed_value(before))
        for entry in adapter.EXPORTS:
            unit = reference.WIDTHS[entry] // 8
            cases = [row(entry, b"", 0, 0),
                     row(entry, b"", MASK, 1),
                     row(entry, b"", 0, 1),
                     row(entry, bytes(unit), 0, 32768),
                     row(entry, b"\xff" * unit, 1, 32768),
                     row(entry, bytes(4097), 0, 0),
                     row(entry, b"", MASK, 32769)]
            for case in cases:
                wanted = reference.expected(case["entry"], *case["args"])[0]
                wrong = 0 if wanted != 0 else 1
                for answer in ((wrong, case["args"][0]),
                               (wanted, case["args"][0] + b"\0")):
                    with mock.patch.object(reference, "expected", return_value=answer):
                        with self.assertRaises(ValueError):
                            adapter.expected(case)
        with mock.patch.object(reference, "expected", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(typed_value(good), typed_value(before))

    def test_11_original_author_and_actual_flat_linux_lock(self):
        lock_path = "compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json"
        self.assertEqual(set(self.lock), {"schema", "repository", "commit", "scope",
                                         "files", "definitions", "selected_functions",
                                         "exact_source_notes"})
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_pos_to_ord_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.EXPORTS), adapter.EXPORTS)
        self.assertEqual(source_cases.WIDTHS, (32, 64))
        self.assertEqual(reference.WIDTHS, dict(zip(adapter.EXPORTS, (32, 64))))
        self.assertEqual(source_cases.PLANNED_CASES, 5316)

    def test_12_fifty_two_author_pins_thirty_one_files_and_twenty_nine_regions(self):
        author_pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(len(author_pins), 50)
        pins = adapter.AUTHOR_DATA_PINS
        self.assertEqual(len(pins), 52)
        self.assertEqual(len({pin["path"] for pin in pins}), 52)
        self.assertEqual([pin["path"] for pin in pins], sorted(pin["path"] for pin in pins))
        by_path = {pin["path"]: pin for pin in pins}
        for pin in author_pins:
            self.assertEqual(pin, by_path[pin["path"]])
        original_paths = {pin["path"] for pin in author_pins}
        self.assertEqual([pin for pin in pins if pin["path"] in original_paths], list(author_pins))
        self.assertEqual(set(by_path) - {pin["path"] for pin in author_pins}, {
            "tests/fixtures/linux_bitmap_pos_to_ord_v1/author-whole-inverse.json",
            "tests/fixtures/linux_bitmap_pos_to_ord_v1/controls-whole-inverse.json"})
        self.assertEqual(sum(path.startswith("tests/fixtures/linux_bitmap_pos_to_ord_v1/")
                             for path in by_path), 20)
        linux = {path: pin for path, pin in by_path.items() if path.startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 31)
        self.assertEqual(len(self.lock["files"]), 31)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(set(item), {"bytes", "sha256", "git_blob", "mode",
                                         "local_path", "upstream_path"})
            self.assertEqual(item["local_path"],
                             "tests/linux_reference/bitmap_pos_to_ord_locked/" + item["upstream_path"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        self.assertEqual(len(self.lock["definitions"]), 29)
        by_upstream = {item["upstream_path"]: item for item in self.lock["files"]}
        for definition in self.lock["definitions"]:
            self.assertEqual(set(definition), {"name", "upstream_path", "first_line",
                                               "text", "bytes", "sha256", "git_blob", "mode"})
            complete = self.raw[by_upstream[definition["upstream_path"]]["local_path"]].decode()
            text = definition["text"]
            self.assertEqual(complete.count(text), 1)
            lines = complete.splitlines(keepends=True)
            first = definition["first_line"] - 1
            offset = sum(len(line) for line in lines[:first])
            self.assertEqual(complete[offset:offset + len(text)], text)
            self.assertEqual((len(text.encode()), hashlib.sha256(text.encode()).hexdigest(),
                              git_blob(text.encode()), definition["mode"]),
                             (definition["bytes"], definition["sha256"], definition["git_blob"], 0o644))
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_pos_to_ord"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The bounded outer supplies TMPDIR within its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-pos-to-ord-pin-",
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

    def test_14_private_registration_whole_ancestry_and_unchanged_strict_observer(self):
        proposal = json.loads(self.fixture("private-runner-proposal.json"))
        parent = self.fixture("linux_time64_native.shared27.py.txt")
        candidate = self.private_source
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        self.assertEqual(apply_edits(parent, proposal["edits"]), candidate)
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        for edit in proposal["edits"]:
            self.assertEqual(set(edit), {"count", "label", "position", "old", "new", "state_before"})
            self.assertEqual(edit["count"], 1)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 27)
        self.assertNotIn("bitmap_pos_to_ord", old_components)
        self.assertEqual(new_components.pop("bitmap_pos_to_ord"), "linux_bitmap_pos_to_ord_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_pos_to_ord"),
                         ("linux_bitmap_pos_to_ord_native_cases", "linux_bitmap_pos_to_ord_native_cases"))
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
        self.assertIn('if subject["name"] == "bitmap_pos_to_ord":', new_functions["source_paths"])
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
            case = row(entry, b"\xab" * 16, 1, 2)
            for alignment in range(8):
                observation = native_observation(case, alignment)
                total = self.native["validate_observation"](case, alignment, observation, self.subject)
                self.assertEqual(total, 64 + alignment + len(case["args"][0]))
                self.assertEqual(observation["arguments"], self.native["encoded_arguments"](case["args"]))
                self.assertEqual(observation["roots"][0]["before_hex"],
                                 observation["roots"][0]["after_hex"])
                count += 1
        self.assertEqual(count, 16)

    def test_15_synthetic_and_current_generic_json_type_refusals(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        for entry in adapter.EXPORTS:
            case = row(entry, b"\xab" * 16, 1 << 63, 1 << 63)
            baseline = synthetic_observation(case, 7)
            self.assertEqual(check_synthetic(case, baseline), reference.NOT_SET)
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
        for entry in adapter.EXPORTS:
            # Both raw words have zero/one witnesses; result zero and one also
            # have equality-alias witnesses for bool and integral JSON float.
            for pos, nbits in ((0, 0), (1, 1), (0, 1), (1, 2)):
                case = row(entry, b"\xab" * 16, pos, nbits,
                           label=f"json-types/{entry}/{pos}/{nbits}")
                baseline = native_observation(case, 7)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 60)
                self.assertEqual(len({name for name, _ in mutants}), 60)
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, pos=pos, nbits=nbits, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 480)

    def test_16_complete_parent_inverses_and_source_only_import_boundary(self):
        def full_identity(text):
            value = identity(text.encode())
            return {"bytes": value["bytes"], "sha256": value["sha256"],
                    "git_blob": value["git_blob_sha"], "mode": 0o644}
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_bitmap_predicates_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 10)
        self.assertEqual(full_identity(parent), proof["parent_identity"])
        self.assertEqual(full_identity(self.adapter_source), proof["candidate_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        state = parent
        for edit in proof["edits"]:
            self.assertEqual(full_identity(state), edit["state_before"])
            self.assertEqual(len(state[:edit["position"]].encode()), edit["byte_position"])
            state = apply_edits(state, [edit])
            self.assertEqual(full_identity(state), edit["state_after"])
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_bitmap_predicates_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(len(controls_proof["edits"]), 23)
        self.assertEqual(len(controls_proof["unchanged_helpers"]), 13)
        self.assertEqual(full_identity(controls_parent), controls_proof["parent_identity"])
        self.assertEqual(full_identity(controls), controls_proof["candidate_identity"])
        self.assertEqual(apply_edits(controls_parent, controls_proof["edits"]), controls)
        self.assertEqual(apply_edits(controls, controls_proof["edits"], reverse=True), controls_parent)
        state = controls_parent
        for edit in controls_proof["edits"]:
            self.assertEqual(full_identity(state), edit["state_before"])
            self.assertEqual(len(state[:edit["position"]].encode()), edit["byte_position"])
            state = apply_edits(state, [edit])
            self.assertEqual(full_identity(state), edit["state_after"])
        old_functions, new_functions = functions(controls_parent), functions(controls)
        for name in controls_proof["unchanged_helpers"]:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for text, expected in (
                (self.adapter_source, {"__future__", "hashlib", "json", "pathlib", "stat",
                                       "linux_bitmap_pos_to_ord_v1_cases", "linux_bitmap_pos_to_ord_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_pos_to_ord_native_cases", "linux_bitmap_pos_to_ord_v1_cases",
                            "linux_bitmap_pos_to_ord_v1_reference"})):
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
        self.assertEqual(adapter.COMPONENT, "bitmap_pos_to_ord")
        self.assertEqual(adapter.EXPORTS, tuple(reference.EXPORTS))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("42,528", "5,316", "672", "52 author", "31 complete",
                       "BUILD/HOST/SAVED", "remain unexecuted"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
