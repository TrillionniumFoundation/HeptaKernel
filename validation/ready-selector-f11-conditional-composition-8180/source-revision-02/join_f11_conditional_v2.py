#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""New saved-data composition for fixed f11, with explicit normal ISA premises.
No input source or earlier checker is imported, compiled, evaluated or called.
This joins conditional saved relations; it is not a CPU emulator or hardware test.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import struct
import sys
import time
import traceback
from decimal import Decimal

BASE = Path("/tmp/heptakernel-8180-f11-composition-k-01")
OUTPUT = BASE / "data-02"
MAX_INPUT = 4 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_REPORT = 2 * 1024 * 1024
FIXED = json.loads(r'''{
  "observer": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/observer.data",
    "bytes": 20603,
    "sha256": "ccf95ac925b5b5eb41e90e042e17a2babce59970350ab3747780a478e91157eb",
    "git_blob": "f87aab4b9f74418a9e454ba0918089e3ce235335"
  },
  "baseline": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/baseline.data",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1"
  },
  "disassembly": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/disassembly.data",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/source.data",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "stack": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/stack.data",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/decoder.data",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/decoder_source.data",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/decoder_execution.data",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/decoder_stdout.data",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  "decoder_stderr": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/decoder_stderr.data",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder_launch": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/decoder_launch.data",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  "checker": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/checker.data",
    "bytes": 67486,
    "sha256": "8d9d06ed40a1ebd85445ff5f90c86a36c6b8723802d8b3e03c2508e73d8196e5",
    "git_blob": "a1531e972ab0fa6f0988d27d7d0bdbf05bc0114e"
  },
  "proof": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/proof.data",
    "bytes": 3625689,
    "sha256": "9d42000d22bed4373a7e809fa532bb8c16dee02e5c9374f7b453b7c6395b9a6b",
    "git_blob": "f6cceff6c0b0b3e297f76bd9ae3822159711224e"
  },
  "original": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/original.data",
    "bytes": 27552,
    "sha256": "cfcf47e4f4df16359520c551a57566af07ed0ffc6a1c590f0566b6e8f6669937",
    "git_blob": "080627bf5be6805b490a1a72c47d03c50933f48d"
  },
  "recipe": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/recipe.data",
    "bytes": 6439,
    "sha256": "1d9475297b6455c4c36de34326aca468fafb9586bcf5c292bc9553b0c6a3d4c3",
    "git_blob": "bdb01835a3820caac8ae4884da12adb243fbac22"
  },
  "stdout": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/stdout.data",
    "bytes": 486,
    "sha256": "eaef0aacdf9eb59811c125846fd573dd969672ebcff8b2d2e564db94b9f9c055",
    "git_blob": "f3085ed854160672a846a996422d63615ab6eb55"
  },
  "stderr": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/stderr.data",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "reader": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/reader.data",
    "bytes": 242701,
    "sha256": "7ca138dbf686b87c4f161d4bdd21d94bb010032f5a4e79c0eb98805ca891fee6",
    "git_blob": "dcf12569314f69da0500882a4284efc3a69fff17"
  },
  "reader_original": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/reader_original.data",
    "bytes": 18142,
    "sha256": "fba4bd598c08046ee3c0ec547fce4292180042133fbb3b6434bc96c658fa762a",
    "git_blob": "91397c17f0ef85160e5bddf67b1e272ed2422583"
  },
  "reader_source": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/reader_source.data",
    "bytes": 63109,
    "sha256": "b5cd72c46fd97977a42d2fcc159404f599250309403986f4daf073ee237059bb",
    "git_blob": "6dedcd053bfd0a76656f73c3eb76678517f6d291"
  },
  "reader_recipe": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/reader_recipe.data",
    "bytes": 9706,
    "sha256": "0d5d834fa2962f5043e34d4e26dab8ff79e1b206c727d5204cb28d4626f1d552",
    "git_blob": "b1a125c096c3ffe3429ba04954d8a18d761bd3af"
  },
  "shifts": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/shifts.data",
    "bytes": 156900,
    "sha256": "b4032e0a5d747b21825d636dd8ec4f6ce840de3787f87f5a92b7fd6450c3f22d",
    "git_blob": "2b5f2ab51a68f5eac4239deb4aab90c659a733b3"
  },
  "shifts_original": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/shifts_original.data",
    "bytes": 219130,
    "sha256": "aac9f47534249f7a0a4f6dc57f90d23e9f53a56e2f19971c31861034211a64b5",
    "git_blob": "ec550b5a4eb6a078d66971d719db53026749c75e"
  },
  "shifts_source": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/shifts_source.data",
    "bytes": 30647,
    "sha256": "f8b342b2ca0215831031f3cdcaa701d2679b3b8ab4bf92c8c439cf63642e82b7",
    "git_blob": "952283572dd39a9e8de41e77e3bf30293f842392"
  },
  "shifts_recipe": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/shifts_recipe.data",
    "bytes": 8588,
    "sha256": "62bc4900db8ea931848bb5190a1c65937c0d0066e2f3e78122d6e04775d2c71c",
    "git_blob": "4d2833b189393af682be21472ac92feb7e19b379"
  },
  "tail": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/tail.data",
    "bytes": 135565,
    "sha256": "361a1720894c52fa9d1eaee1e3a5e59152d3ce83c2466a63c3f0874fd31faeb0",
    "git_blob": "6b86824e7fa81d94af3c7648bdb3c0b69a7abbfa"
  },
  "tail_original": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/tail_original.data",
    "bytes": 5612,
    "sha256": "1a9cfc28d82d104fe701fe9bcf30160d1cef20ce0f4367ab3d7e4426d2a353f2",
    "git_blob": "0ac84c1e832abfae15b8f643092b86fdb6759569"
  },
  "tail_source": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/tail_source.data",
    "bytes": 60483,
    "sha256": "34aaa65324737bb67f2ac9fe080d92a982489b9e5900630254ec69c881b74d8f",
    "git_blob": "1cfa62de15ff0940d2bc277b7ce5b9c59689e625"
  },
  "tail_recipe": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/tail_recipe.data",
    "bytes": 8867,
    "sha256": "dc72207afa518fabc6bf4c8ac2779dd5eff8290c1cc9fbd37c22fd04fe49baa7",
    "git_blob": "faed1170517df7eeeacccbeacdebe1465977aa07"
  },
  "tail_interface": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/tail_interface.data",
    "bytes": 14821,
    "sha256": "ac756bb9b77acf1a557bcd1ab864dc9415de6baa8c8577ab638a11a675b2439e",
    "git_blob": "d40f3cb36507a26d538b9958bd4636af69bb1911"
  },
  "primitive": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/primitive.data",
    "bytes": 8815,
    "sha256": "e084de60c2762414d8f5165bb5aa3b29bfd09af58ade17b8830e1635575a1dcf",
    "git_blob": "522a4eeb8b7ab77b69f53dd2760ffa20f61b7c65"
  },
  "flags": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/flags.data",
    "bytes": 431519,
    "sha256": "fce5680ba072d25e1fff16d59969ebeabddc2541be4e478f95b8c7bd7b54420d",
    "git_blob": "8bf0cd9dbf53a626ad70973cf3d527f12a661db0"
  },
  "flags_original": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/flags_original.data",
    "bytes": 21187,
    "sha256": "e05aa5b52da60ecd96343e105456ffa52b520a3d4e53c0bd135dfb263fdd2a76",
    "git_blob": "ed618754c20a7a717007dd353ebf04a0ccf9e1d0"
  },
  "flags_source": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/flags_source.data",
    "bytes": 39098,
    "sha256": "8d744e2805d371b2f6e863b7a947b88fd400d85133a04af975f47057cea5f830",
    "git_blob": "6118ffa9f7062842333d5415e585ad342abad82f"
  },
  "flags_observer": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/flags_observer.data",
    "bytes": 10226,
    "sha256": "76f8ba5c07d7939528c3baab0c52a01dd9549c19d15a9a569a634fb9a15a7549",
    "git_blob": "34bd86a3cbf45a10251f9d0391896c986ad3c803"
  },
  "flags_recipe": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/flags_recipe.data",
    "bytes": 6063,
    "sha256": "47568a811ee97f581f36a79a3eb7cab37fde02f4eb2418a1f9010834d7ffdee2",
    "git_blob": "1c66699053508b9425a89147c7a616aef67ebcc6"
  },
  "paper": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/paper.data",
    "bytes": 5800,
    "sha256": "82ad9e54f0a0bae4dc3238ecc56651f384ae1979fe3d5f1282baa7393fe961be",
    "git_blob": "381b1f768ada8385f34c94ab25eb6d4112c42a9c"
  },
  "tail_peer": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/tail_peer.data",
    "bytes": 14147,
    "sha256": "9d43f0fbe91d0e6945f7bd0b1279cc6af00fccfa62969133e8ff6b5a6d861c24",
    "git_blob": "1a56bee3dc5a2e08dea0ab1d076c96b5ce6d3697"
  },
  "tail_peer_original": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/tail_peer_original.data",
    "bytes": 9905,
    "sha256": "9472e67a438f3973db4b7aeb61beb3a677104291bf38f3b11b198a7b637b2edc",
    "git_blob": "b37d9d147db0c03660528fe5081cf99ed03e4b22"
  },
  "tail_peer_source": {
    "path": "/tmp/heptakernel-8180-f11-composition-k-01/inputs/tail_peer_source.data",
    "bytes": 23227,
    "sha256": "74a1703de0be942931e3e0e6d0b0425ab7b046bbf4b78d22962f76e754360e24",
    "git_blob": "fd20eb04485761c13cda0560aa77c1ed17582ee5"
  }
}''')
ORIGINAL_FIXED = json.loads(r'''{
  "observer": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/observe-f11-pre-atomic.mjs",
    "bytes": 20603,
    "sha256": "ccf95ac925b5b5eb41e90e042e17a2babce59970350ab3747780a478e91157eb",
    "git_blob": "f87aab4b9f74418a9e454ba0918089e3ce235335"
  },
  "baseline": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/c225-decoder-source.py.txt",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1"
  },
  "disassembly": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/disassembly.stdout",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "stack": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-delta-report.json",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/f11-decoded-report.json",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode_ready_f11.py.txt",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/original-execution.json",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stdout",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  "decoder_stderr": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder_launch": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/frozen-launch.json",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  "checker": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/prove-f11-pre-atomic.mjs",
    "bytes": 67486,
    "sha256": "8d9d06ed40a1ebd85445ff5f90c86a36c6b8723802d8b3e03c2508e73d8196e5",
    "git_blob": "a1531e972ab0fa6f0988d27d7d0bdbf05bc0114e"
  },
  "proof": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/data-01/f11-pre-atomic-proof-result.json",
    "bytes": 3625689,
    "sha256": "9d42000d22bed4373a7e809fa532bb8c16dee02e5c9374f7b453b7c6395b9a6b",
    "git_blob": "f6cceff6c0b0b3e297f76bd9ae3822159711224e"
  },
  "original": {
    "path": "/tmp/heptakernel-8180-f11-saved-review-k-01/inputs/proof-original.json",
    "bytes": 27552,
    "sha256": "cfcf47e4f4df16359520c551a57566af07ed0ffc6a1c590f0566b6e8f6669937",
    "git_blob": "080627bf5be6805b490a1a72c47d03c50933f48d"
  },
  "recipe": {
    "path": "/tmp/heptakernel-8180-f11-saved-review-k-01/inputs/proof-recipe.json",
    "bytes": 6439,
    "sha256": "1d9475297b6455c4c36de34326aca468fafb9586bcf5c292bc9553b0c6a3d4c3",
    "git_blob": "bdb01835a3820caac8ae4884da12adb243fbac22"
  },
  "stdout": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/proof-01.stdout",
    "bytes": 486,
    "sha256": "eaef0aacdf9eb59811c125846fd573dd969672ebcff8b2d2e564db94b9f9c055",
    "git_blob": "f3085ed854160672a846a996422d63615ab6eb55"
  },
  "stderr": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/proof-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  }
}''')
FUNC = {"bytes": 2657, "sha256": "e8cb5fddaf3fdf816d36e7bcbd86e8aba6b782443b133f4fb1d54e193309a808",
        "git_blob": "8bba145527f2972924150e4f396132d20e67c4b9"}
TEXT = {"bytes": 72470, "sha256": "2bea995cee94411d7fb02a07daa43da954ec30b99412e752f554cc485d16875a",
        "git_blob": "3bf25e67735e57fbac127926dce096fd47d888be"}
FRAGMENT = {"bytes": 1919, "sha256": "23bd392902baed5b883f7a2aa84a5eceaaedfaf07efda19ec08ea581d430c8ae",
            "git_blob": "718253bff54b6e6c2c86ab7cad76ffe5ea3b00d0"}
BLOCKS = {"start": (18175, 18869), "decode": (18869, 19524),
          "compensate": (19524, 19816), "invalid": (19922, 19962)}

STATUS = "SAVED_CONDITIONAL_F11_COMPOSITION_JOIN_PASS"

class Refusal(Exception):
    pass

def need(ok, reason):
    if not ok:
        raise Refusal(reason)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def tri(row):
    need(isinstance(row, dict), "identity is an object")
    out = {k: row[k] for k in ("bytes", "sha256", "git_blob")}
    need(type(out["bytes"]) is int and out["bytes"] >= 0, "identity exact byte count")
    need(re.fullmatch(r"[0-9a-f]{64}", out["sha256"]) is not None, "identity SHA256")
    need(re.fullmatch(r"[0-9a-f]{40}", out["git_blob"]) is not None, "identity Git")
    return out

def duplicate_free(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, "duplicate JSON key: " + k)
        out[k] = v
    return out

def integer(token):
    need(len(token) <= 256, "bounded exact integer token")
    return int(token)

def parse(raw, metadata=False):
    need(type(raw) is bytes and len(raw) <= MAX_INPUT, "bounded JSON raw bytes")
    def fractional(token):
        need(metadata and len(token) <= 128, "fractional token outside execution metadata")
        value = Decimal(token)
        need(value.is_finite(), "finite metadata decimal")
        return value
    def nonfinite(token):
        raise Refusal("nonfinite JSON token " + token)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=duplicate_free,
                      parse_int=integer, parse_float=fractional, parse_constant=nonfinite)

def dump(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")

def data_id(value):
    return identity(dump(value))

def stat_data(s):
    return {"dev": str(s.st_dev), "ino": str(s.st_ino), "size": str(s.st_size),
            "mode": str(s.st_mode), "mtime_ns": str(s.st_mtime_ns), "ctime_ns": str(s.st_ctime_ns)}

def plain_parents(path):
    need(path.is_absolute() and ".." not in path.parts, "absolute fixed path")
    for parent in reversed(path.parents):
        s = parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode), "non-symlink ancestry")

def read_whole(path, expected):
    path = Path(path)
    plain_parents(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600, "0600 regular input")
    need(before.st_size == expected["bytes"] <= MAX_INPUT, "fixed bounded whole input size")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stat_data(opened) == stat_data(before), "open/lstat same input")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(65536, expected["bytes"] + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            need(total <= expected["bytes"], "input did not grow")
        raw = b"".join(chunks)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    need(stat_data(before) == stat_data(after) == stat_data(path.lstat()), "stable complete input read")
    need(identity(raw) == tri(expected), "complete input identity: " + path.name)
    return raw, {"path": str(path), **identity(raw), "stat": stat_data(after)}

def write_new(path, raw):
    need(len(raw) <= MAX_REPORT, "bounded output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        pos = 0
        while pos < len(raw):
            n = os.write(fd, raw[pos:])
            need(n > 0, "output write makes progress")
            pos += n
        os.fsync(fd)
    finally:
        os.close(fd)
    current, _ = read_whole(path, identity(raw))
    need(current == raw, "complete output readback")
    return identity(raw)

def ptr(region, offset=0):
    return {"k": "ptr", "region": region, "offset": offset}

def var(name, bits=64):
    return {"k": "var", "name": name, "b": bits}

def eq_const(value, n):
    return value == {"k": "const", "v": str(n), "b": n.bit_length()}

def edge_pairs(rows):
    need(isinstance(rows, list), "edge list")
    result = []
    for row in rows:
        need(type(row["from"]) is int and (type(row["to"]) is int or row["to"] in ("return", "#UD", "pre_LOCK_boundary")), "edge exact integer/terminal")
        result.append((row["from"], row["to"]))
    need(len(result) == len(set(result)), "unique edge pair list")
    return set(result)

def decoder_edge_pairs(rows):
    """Normalize only the three frozen decoder RET endpoint spellings."""
    need(isinstance(rows, list), "decoder edge list")
    mapped, returns = [], set()
    for row in rows:
        need(type(row["from"]) is int, "decoder edge origin exact integer")
        need(row["to"] != "return", "decoder must retain its original RET spelling")
        if row["to"] == "return_to_caller":
            need(set(row) == {"from","to","kind","coverage","target_decoded_here","return_address_and_CET_validity_proved"},
                 "complete frozen decoder RET record fields")
            need(row["from"] in (19921,19961,20001) and row["from"] not in returns
                 and row["kind"] == "return" and row["coverage"] == "architectural_return_boundary"
                 and row["target_decoded_here"] is False
                 and row["return_address_and_CET_validity_proved"] is False,
                 "exact original RET boundary and retained normal-return/CET limitations")
            returns.add(row["from"])
            mapped.append({**row,"to":"return"})
        else:
            mapped.append(row)
    need(returns == {19921,19961,20001}, "all three original decoder RET records")
    return edge_pairs(mapped)

def original_binding(raw, proof, decoder):
    ex, recipe = parse(raw["original"], True), parse(raw["recipe"], True)
    need(ex["schema"] == "heptakernel.ready-f11-pre-atomic-original-execution.v1"
         and ex["status"] == "UNIQUE_FIRST_DATA_PROOF_ORIGINAL_EXIT_ZERO", "original schema/status")
    for role in ("checker", "observer", "recipe"):
        need(tri(ex[role]) == tri(FIXED[role]), "original whole " + role)
    need(ex["invocation"] == recipe["invocation"], "exact original frozen launch")
    terminal = ex["original_terminal"]
    need(terminal["chunk_id"] == "95fb61" and type(terminal["exit_code"]) is int and terminal["exit_code"] == 0
         and terminal["output"] == "", "unique original external terminal")
    need(ex["original_initial"] == terminal and ex["initial_and_terminal_same_tool_return"] is True
         and ex["session"] is None and ex["unique_new_f11_proof_invocations"] == 1, "single synchronous original call")
    for role in ("stdout", "stderr"):
        need(tri(ex[role]) == tri(FIXED[role]) and ex[role]["text"].encode("utf-8") == raw[role], "complete original stream " + role)
    need(raw["stderr"] == b"" and ex["failure_marker_absent_after_terminal"] is True
         and ex["complete_postreads_equal"] is True, "original terminal/custody success")
    need(tri(ex["report"]) == tri(FIXED["proof"]), "complete original proof result")
    summary = parse(raw["stdout"])
    need(summary["status"] == proof["status"] == "CONDITIONAL_FIXED_F11_PRE_ATOMIC_REFINEMENT_PASS"
         and tri(summary["output"]) == tri(FIXED["proof"]), "original stdout/result")
    for key, value in {"full_instructions":334, "selected_records":307, "transferred_instructions":306,
                       "transferred_bytes":1768, "atomic_boundary_offset":19811, "HIA_blocks":4,
                       "CFG_edges":316, "negative_controls":3, "target_execution":0}.items():
        need(type(summary[key]) is int and summary[key] == value, "original stdout integer " + key)
    need(summary["atomic_transferred"] is False and summary["complete_postreads_equal"] is True, "original stdout cut")
    roles = set(ORIGINAL_FIXED) - {"proof", "original", "recipe", "stdout", "stderr"}
    old, receipts = ex["complete_input_and_self_receipts"], proof["observer"]["inputs"]
    need(set(old) == set(receipts) == ((roles - {"observer"}) | {"self"}), "exact thirteen original roles")
    for oldrole, item in receipts.items():
        role = "observer" if oldrole == "self" else oldrole
        need(item == old[oldrole] and tri(item) == tri(FIXED[role])
             and item["path"] == ORIGINAL_FIXED[role]["path"] and item["complete_postread_equal"] is True,
             "complete original receipt and postread: " + role)
    need(ex["prepared_input_file_count"] == 13, "original thirteen receipts")
    observer = proof["observer"]
    need(observer["schema"] == "heptakernel.ready-f11-pre-atomic-proof-observation.v1", "observer schema")
    for key in ("all_whole_inputs_and_used_instruction_bytes_bound", "complete_raw_graph_partition_bound",
                "selected_decoded_edges_match_preinstruction_cut", "complete_postreads_equal",
                "requires_successful_original_process_terminal", "complete_prior_stdout_and_stderr_bound"):
        need(observer[key] is True, "original observer relation " + key)
    need(observer["full_raw_CFG_edge_count"] == 344, "original full graph count")
    need(tri(observer["text_identity"]) == TEXT and tri(observer["complete_function_identity"]) == FRAGMENT
         and tri(observer["complete_source_function_identity"]) == FUNC, "whole source/text binding")
    dex = parse(raw["decoder_execution"], True)
    need(dex["original_terminal"]["chunk_id"] == "2198e4" and dex["original_terminal"]["exit_code"] == 0
         and dex["original_terminal"]["output"] == "" and dex["successful_original_exit"] is True
         and dex["failure_marker_absent_after_terminal"] is True and dex["new_decoder_invocations"] == 1,
         "prior original decoder external completion")
    need(tri(dex["source"]) == tri(FIXED["decoder_source"]) and tri(dex["report"]) == tri(FIXED["decoder"])
         and dex["frozen_launch_git_blob"] == FIXED["decoder_launch"]["git_blob"], "prior whole producer binding")
    dlaunch = parse(raw["decoder_launch"], True)
    need(dex["launch"]["cmd"] == dlaunch["command"], "complete prior launch command")
    for role in ("stdout", "stderr"):
        need(tri(dex[role]) == tri(FIXED["decoder_" + role])
             and dex[role]["text"].encode() == raw["decoder_" + role], "prior complete stream " + role)
    ds = parse(raw["decoder_stdout"])
    need(raw["decoder_stderr"] == b"" and tri(ds["report"]) == tri(FIXED["decoder"])
         and ds["status"] == decoder["status"] and ds["postreads_equal"] is True, "prior decoder stdout/result")
    chain = observer["original_record"]["decoder"]
    need(chain["chunk_id"] == "2198e4" and chain["exit_code"] == 0, "observer decoder terminal")
    for field, role in (("record","decoder_execution"),("source","decoder_source"),("result","decoder"),("frozen_launch","decoder_launch")):
        need(tri(chain[field]) == tri(FIXED[role]), "observer prior chain " + field)
    return {"original_chunk": "95fb61", "prior_decoder_chunk": "2198e4", "complete_original_roles": 13,
            "complete_original_streams_bound": True, "current_reads_do_not_recreate_producer": True}

def source_join(raw, proof):
    module = raw["source"].decode("ascii")
    definitions = list(re.finditer(r"^fn (f[0-9]+)\([^\n]*\n.*?^end\n", module, re.M | re.S))
    need(len(definitions) == 32 and len({m.group(1) for m in definitions}) == 32, "whole source unique functions")
    matched = [m for m in definitions if m.group(1) == "f11"]
    need(len(matched) == 1, "one complete source f11")
    m = matched[0]
    fn = m.group(0)
    need(m.start() == 22640 and identity(fn.encode("ascii")) == FUNC, "complete source f11 bytes and offset")
    need(fn.splitlines()[0] == "fn f11(slot:u64,before:u64,count:u64,depart:u64,chosen:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)", "fixed public declaration")
    blocks, slots, active = {}, [], None
    for line in fn.splitlines()[1:-1]:
        label = re.fullmatch(r"block ([a-z_]+)\(([^)]*)\)", line)
        if label:
            name, text = label.groups()
            need(name not in blocks, "unique source block")
            params = [] if not text else [item.split(":") for item in text.split(",")]
            need(all(len(p) == 2 and p[1] in ("u64","bool","u32") for p in params), "typed source block parameters")
            blocks[name] = {"parameters": [{"name":n,"type":t} for n,t in params], "operations": [], "terminator": None}
            for n,t in params:
                slots.append({"name":n,"type":t,"low":-32-16*len(slots)})
            active = blocks[name]
            continue
        need(active is not None, "source body within block")
        assignment = re.fullmatch(r"  ([A-Za-z_]\w*):(u64|u32|bool) = ([\w.]+)\(([^)]*)\)(?: (.*))?", line)
        ignored = re.fullmatch(r"  _ = ([\w.]+)\(([^)]*)\)", line)
        if assignment:
            n,t,op,args,attrs = assignment.groups()
            slots.append({"name":n,"type":t,"low":-32-16*len(slots)})
            active["operations"].append({"name":n,"type":t,"op":op,"args":[] if not args else args.split(","),"attributes":attrs,"raw":line})
        elif ignored:
            op,args = ignored.groups()
            active["operations"].append({"name":None,"type":None,"op":op,"args":[] if not args else args.split(","),"attributes":None,"raw":line})
        else:
            branch = re.fullmatch(r"  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)", line)
            ret = re.fullmatch(r"  ret\((\w+)\)", line)
            need(active["terminator"] is None and (branch or ret), "complete source statement/terminator inventory")
            if ret:
                active["terminator"] = {"kind":"ret","value":ret.group(1)}
            else:
                value, yes, ya, no, na = branch.groups()
                active["terminator"] = {"kind":"branch","value":value,
                    "yes":{"target":yes,"args":[] if not ya else ya.split(",")},
                    "no":{"target":no,"args":[] if not na else na.split(",")}}
    need(list(blocks) == ["start","decode","compensate","success","invalid","stale"]
         and len(slots) == 70 and len({v["name"] for v in slots}) == 70, "all six blocks and seventy source SSA slots")
    slotmap = {v["name"]:v for v in slots}
    need([slotmap[n]["low"] for n in ("addr","afterword","rollbackword")] == [-816,-1040,-1056], "source-derived boundary slots")
    layout = proof["layout"]
    expected_values = [{"kind":"value",**v,"high":v["low"]+8} for v in slots]
    need(layout["frame_bytes"] == 1712 and layout["ranges"][:70] == expected_values, "every source SSA slot agrees with saved layout")
    expected_extra = [{"kind":"saved_output","low":-8,"high":0}]
    expected_extra += [{"kind":"scratch","low":-1712+16*i,"high":-1704+16*i} for i in range(5)]
    need(layout["ranges"][70:] == expected_extra and layout["saved_BP"] == {"low":0,"high":8}
         and layout["return_address"] == {"low":8,"high":16}, "complete frame/control layout")
    allranges = layout["ranges"] + [dict(kind="saved_BP",low=0,high=8),dict(kind="RET",low=8,high=16)]
    for i,a in enumerate(allranges):
        need(-1712 <= a["low"] < a["high"] <= 16 and a["high"]-a["low"] == 8 and a["low"]%8 == 0, "bounded qword cell")
        for b in allranges[:i]:
            need(a["high"] <= b["low"] or b["high"] <= a["low"], "distinct named cells are disjoint")
    need(layout["unnamed_gap"] == {"low":-16,"high":-8,"used_as_a_source_value":False}, "unnamed gap remains unmodeled")
    need([b["name"] for b in proof["blocks"]] == list(BLOCKS), "four saved selected source blocks")
    selected_ops = {}
    for b in proof["blocks"]:
        original = blocks[b["name"]]
        ops = original["operations"]
        term = original["terminator"]
        if b["name"] == "compensate":
            need(len(ops) == 13 and ops[11]["op"] == "x86.atomic.cmpxchg64"
                 and ops[11]["args"] == ["addr","afterword","rollbackword"], "sole exact source LOCK cut")
            ops = ops[:11]
            term = {"kind":"atomic_boundary","operation":"x86.atomic.cmpxchg64","args":["addr","afterword","rollbackword"]}
        need(len(b["source_operations"]) == len(ops), "complete selected source operations")
        for saved, actual in zip(b["source_operations"],ops):
            for key in ("name","type","op","args","attributes","raw"):
                need(saved[key] == actual[key], "literal source operation " + b["name"] + "." + str(actual["name"]))
            need(saved["attrs"] == actual["attributes"], "retained attribute bytes")
            if actual["op"] == "const":
                literal = parse(actual["attributes"].encode("ascii"))
                need(type(literal["value"]) is int and 0 <= literal["value"] < 1<<64
                     and saved["value"] == str(literal["value"]), "exact constant integer")
        need(b["source_terminator"] == term, "literal source terminator or explicit cut")
        need(b["typed_parameters"] == [{"name":v["name"],"type":v["type"],"slot":slotmap[v["name"]]["low"]} for v in original["parameters"]], "complete typed block parameters")
        selected_ops[b["name"]] = ops
    allops = [op for b in blocks.values() for op in b["operations"]]
    need(sum(op["op"].endswith(".checked") for op in allops) == 6 and
         sum(op["op"] == "x86.atomic.cmpxchg64" for op in allops) == 1 and
         sum(op["op"] == "x86.fence.mfence" for op in allops) == 1 and
         all(op["op"] != "call" for op in allops), "source six shifts, one atomic, one fence, no call")
    source = raw["checker"].decode("ascii")
    match = re.search(r"^const PRECONDITIONS=(\[.*?\]);$", source, re.M | re.S)
    need(match is not None and parse(match.group(1).encode("ascii")) == proof["preconditions"]
         and len(proof["preconditions"]) == 11, "all eleven original preconditions retained verbatim")
    return blocks, slotmap, {"whole_source":tri(FIXED["source"]),"function":FUNC,"function_byte_offset":22640,
            "source_blocks":6,"selected_blocks":4,"SSA_slots":70,"slot_table":slots,
            "selected_source_operation_count":sum(len(x) for x in selected_ops.values()),
            "original_preconditions":proof["preconditions"],"unnamed_padding_initialized":False}

def selected(at):
    return 18083 <= at < 19816 or 19922 <= at < 19962

def raw_successors(row):
    at, end = row["text_offset"], row["next_offset"]
    raw = bytes.fromhex(row["raw_hex"])
    mnemonic, control = row["mnemonic"], row["control"]
    need(control["call_fallthrough_requires_normal_return"] is False, "no f11 CALL edge")
    if raw == b"\xc3":
        need(mnemonic == "ret" and control["kind"] == "return"
             and control["fallthrough"] is None and control["target"] is None, "raw RET control")
        return ["return"]
    if raw == b"\x0f\x0b":
        need(mnemonic == "ud2" and control["kind"] == "trap"
             and control["trap"] == "#UD" and control["fallthrough"] is None, "raw UD2 control")
        return ["#UD"]
    if raw[:1] == b"\xe9":
        need(len(raw) == 5 and mnemonic == "jmp", "raw relative JMP")
        target = end + int.from_bytes(raw[1:], "little", signed=True)
        need(control["kind"] == "direct_jump" and control["target"] == target and control["fallthrough"] is None, "raw JMP target")
        return [target]
    if raw[:2] in (b"\x0f\x84",b"\x0f\x82"):
        need(len(raw) == 6, "raw near conditional length")
        code, disp = raw[1], raw[2:]
        need(mnemonic == ("je" if code == 0x84 else "jb"), "raw near conditional kind")
    elif raw[:1] in (b"\x74",b"\x72"):
        need(len(raw) == 2, "raw short conditional length")
        code, disp = raw[0], raw[1:]
        need(mnemonic == ("je" if code == 0x74 else "jb"), "raw short conditional kind")
    else:
        need(mnemonic in ("push","mov","movabs","movzbl","lea","sub","add","and","or","xor","cmp",
                         "test","sete","setne","setb","setbe","shl","shr","leave","cmpxchg","mfence"),
             "fixed non-control opcode family only")
        need(control["kind"] == "fallthrough" and control["fallthrough"] == end
             and control["target"] is None and control["trap"] is None, "normal completion fallthrough")
        return [end]
    target = end + int.from_bytes(disp,"little",signed=True)
    need(control["kind"] == "conditional_branch" and control["target"] == target
         and control["fallthrough"] == end, "raw relative conditional targets")
    return [target,end]

def raw_graph_join(raw, proof, decoder):
    whole = raw["object"]
    need(whole[:7] == b"\x7fELF\x02\x01\x01" and len(whole) == 73120, "fixed ELF64 little endian data framing")
    text = whole[64:64+72470]
    need(identity(text) == TEXT and identity(text[18083:20002]) == FRAGMENT, "whole .text and complete f11 fragment")
    need(decoder["schema"] == "heptakernel.ready-selector-f11-full-data-decode.v1"
         and decoder["status"] == "FIXED_F11_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"
         and decoder["complete_postreads_equal"] is True, "original decoder result status")
    need(tri(decoder["inputs"]["object"]) == tri(FIXED["object"])
         and tri(decoder["inputs"]["source"]) == tri(FIXED["source"])
         and tri(decoder["method"]) == tri(FIXED["decoder_source"]), "decoder input and method identities")
    need(tri(decoder["text_section"]) == TEXT and decoder["text_section"]["file_offset"] == 64, "fixed data text interval")
    rows = decoder["instructions"]
    need(len(rows) == decoder["instruction_count"] == 334, "complete 334 saved raw rows")
    index, successors, edges, at = {}, {}, set(), 18083
    for row in rows:
        n = row["size"]
        need(type(n) is int and 1 <= n <= 15 and row["text_offset"] == at
             and row["next_offset"] == at+n and row["function"] == "f11", "continuous raw row framing")
        need(re.fullmatch(r"(?:[0-9a-f]{2})+",row["raw_hex"]) is not None
             and len(row["raw_hex"]) == 2*n and bytes.fromhex(row["raw_hex"]) == text[at:at+n], "each complete raw instruction from fixed object")
        need(row["mnemonic"] != "call", "complete f11 has no call")
        index[at] = row
        successors[at] = raw_successors(row)
        edges.update((at,target) for target in successors[at])
        at += n
    need(at == 20002 and len(edges) == 344 and edges == decoder_edge_pairs(decoder["graph"]["edges"]), "every complete raw CFG edge")
    for a,b in edges:
        need(type(b) is not int or b in index, "full f11 graph normal edges land on whole instructions")
    chosen = {a for a in index if selected(a)}
    outside = set(index)-chosen
    need(len(chosen) == 307 and sum(index[a]["size"] for a in chosen) == 1773
         and len(outside) == 27 and sum(index[a]["size"] for a in outside) == 146, "complete selected/postatomic partition")
    cut = {(a,"pre_LOCK_boundary" if a == 19811 else b) for a,b in edges if a in chosen}
    need(len(cut) == 316 and cut == edge_pairs(proof["complete_selected_CFG_edges"]), "all 316 saved preinstruction cut edges")
    need(proof["control"]["selected_instruction_offsets"] == sorted(chosen)
         and proof["control"]["excluded_post_atomic_instruction_offsets"] == sorted(outside), "saved complete partition")
    for a,b in cut:
        need(type(b) is not int or b in chosen, "no selected escape except explicit cut/terminal")
    need(not any(type(b) is int and b in chosen for a,b in edges if a in outside), "postatomic code cannot enter selected scope")
    prologue = {a for a in chosen if a < 18175}
    preds = {a:[] for a in index}
    for a,b in edges:
        if type(b) is int: preds[b].append(a)
    need(preds[18083] == [] and all(preds[a] == [p] for p,a in zip(sorted(prologue),sorted(prologue)[1:]+[18175])), "straight prologue only incoming route")
    for a,b in cut:
        if type(b) is not int or b < 18175:
            continue
        sa = next((name for name,(lo,hi) in BLOCKS.items() if lo <= a < hi), None)
        sb = next((name for name,(lo,hi) in BLOCKS.items() if lo <= b < hi), None)
        need(sa == sb or b in [lo for lo,_ in BLOCKS.values()], "cross-block edges land only at declared entry")
    lock = index[19811]
    need(lock["raw_hex"] == "f0480fb10a" and lock["size"] == 5 and lock["mnemonic"] == "cmpxchg"
         and lock["encoding"]["legacy_prefixes"] == ["f0"], "exact untransferred LOCK")
    need(proof["boundary_instructions"] == [{"offset":19811,"bytes":5,"raw_hex":"f0480fb10a","status":"DECODED_BUT_NOT_TRANSFERRED"}], "explicit preinstruction boundary")
    need(proof["control"]["atomic_preinstruction_cut"] == {"from":19811,"next_encoding":19816,"transfer_of_instruction":False}, "saved cut semantics")
    shifts = decoder["graph"]["checked_shifts"]
    need(len(shifts) == 6 and len({x["UD2"] for x in shifts}) == 6, "six saved guard/trap sites")
    for item in shifts:
        cmpat, jbat, trap, shift = [item[k] for k in ("CMP","JB","UD2","shift")]
        need(index[cmpat]["raw_hex"] == "4883f940" and index[jbat]["raw_hex"] == "7202"
             and index[trap]["raw_hex"] == "0f0b" and successors[jbat] == [shift,trap]
             and successors[cmpat] == [jbat] and index[shift]["mnemonic"] == item["operation"],
             "each raw checked-shift guard/control interval")
    need({a for a,r in index.items() if r["mnemonic"] == "ud2"} == {x["UD2"] for x in shifts}|{19795}, "six source traps plus alignment trap")
    return index, successors, cut, {"whole_object":tri(FIXED["object"]),"whole_text":TEXT,"complete_fragment":FRAGMENT,
            "full_instructions":334,"full_bytes":1919,"full_edges":344,
            "selected_instructions":307,"selected_bytes":1773,"transferred_instructions":306,"transferred_bytes":1768,
            "untransferred_LOCK":19811,"excluded_postatomic_instructions":27,"excluded_postatomic_bytes":146,
            "selected_edges":[{"from":a,"to":b} for a,b in sorted(cut,key=lambda x:(x[0],str(x[1])))],
            "six_raw_checked_shift_sites":shifts,"normal_fallthrough_requires_normal_instruction_completion":True,
            "ELF_load_admission":False}


def substitute_saved(value, bindings, budget, depth=0):
    # Structural replacement of saved variables only. No operation evaluation.
    budget[0] += 1
    need(budget[0] <= 20000 and depth <= 128, "bounded saved structural substitution")
    if isinstance(value, list):
        return [substitute_saved(v,bindings,budget,depth+1) for v in value]
    if isinstance(value, dict):
        if value.get("k") == "var":
            need(value["name"] in bindings, "every local boundary variable has saved entry binding")
            return bindings[value["name"]]
        return {k:substitute_saved(v,bindings,budget,depth+1) for k,v in value.items()}
    need(value is None or type(value) in (str,int,bool), "exact saved expression leaf")
    return value

def entry_and_scope_join(proof, trace_result):
    expected_numbers = {"full_decoded_instruction_count":334,"full_function_bytes":1919,
        "selected_instruction_count":307,"selected_bytes":1773,"transferred_instruction_count":306,
        "transferred_bytes":1768,"HIA_blocks":4,"full_source_blocks":6,"source_statement_count":51,"CFG_edge_count":316}
    for key,value in expected_numbers.items():
        need(type(proof[key]) is int and proof[key] == value, "saved proof integer " + key)
    for key in ("all_selected_source_assignments_and_parallel_edges_equal",
                "all_entry_to_atomic_return_or_source_trap_relations_equal","no_source_or_machine_CALL",
                "persistent_expected_word_and_saved_control_bound","atomic_address_expected_desired_registers_equal_source_arguments",
                "alignment_rejection_excluded_by_derived_source_guard","all_selected_instruction_bytes_and_edges_accounted",
                "checked_shift_traps_matched"):
        need(proof[key] is True, "saved original asserted relation " + key)
    for key in ("target_pointer_mapping_or_permission_assumed_from_numeric_guard","all_source_traps_unreachable_claimed",
                "undefined_or_forgotten_flags_observed","atomic_memory_or_fence_effects_qualified"):
        need(proof[key] is False, "preserve original limitation " + key)
    need(proof["callee_contract"] is None and proof["normal_return_values_before_atomic"] == ["65"]
         and proof["post_atomic_return_values_not_qualified"] == ["0","66"], "no hidden callee/postatomic qualification")
    need(all(type(n) is int and n == 0 for n in proof["scope"].values()), "original scope counters zero")
    activation = proof["complete_activation_memory"]
    need(activation["function_locals"] == [-1712,0] and activation["saved_BP"] == [0,8]
         and activation["incoming_return"] == [8,16] and activation["nested_activations"] == []
         and activation["covered_span"] == [-1712,16], "complete activation includes incoming RET")
    paths = proof["entry_relation"]["entry_to_terminal_paths"]
    need(len(paths) == 6 and [x["kind"] for x in paths].count("ret") == 2
         and [x["kind"] for x in paths].count("trap") == 3 and [x["kind"] for x in paths].count("atomic_boundary") == 1,
         "retain two invalid returns, three conditional source traps and one event route")
    byname = {b["name"]:b for b in proof["blocks"]}
    records, entry_boundary = [], None
    for ti, path in enumerate(paths):
        route = path["route"]
        need(route[0] == "start" and len(route) == len(set(route)) == len(path["relations"])
             and route[-1] == path["source_block"] and path["source_and_machine_equal"] is True, "acyclic saved entry route")
        need(path["callee_calls"] == 0, "entry route has no call")
        for name, relation in zip(route,path["relations"]):
            b = byname[name]
            need(relation["block"] == name, "entry relation block order")
            si,mi = relation["source_path"],relation["machine_path"]
            need(any(m["source_path"]==si and m["machine_path"]==mi for m in b["all_matches"]), "entry route cites matched local path")
            template = b["machine_paths"][mi]["assigned"]
            inst = relation["instantiated_assignments"]
            need(len(inst) == len(template) and [(x["name"],x["offset"]) for x in inst] == [(x["name"],x["offset"]) for x in template],
                 "saved entry assignments retain all local source slots")
            expected = {"f11."+name+"."+p["name"] for p in b["typed_parameters"]}
            need(set(relation["parameter_bindings"]) == expected, "complete local parameter bindings")
        if path["kind"] == "ret":
            need(eq_const(path["source_value"],65) and path["machine_result_qword"] == path["source_value"]
                 and path["atomic_operations"] == path["fence_operations"] == 0
                 and path["original_RBP_RSP_and_return_address_restored"] is True, "two normal invalid-65 routes only")
        elif path["kind"] == "trap":
            need(path["machine_trap_offset"] in (18996,19062,19094) and path["atomic_operations"] == 0
                 and path["exception_handler_effects_outside_model"] is True, "conditional count/depart/chosen trap paths remain explicit")
        else:
            need(path["offset"] == 19811 and path["source_operation"] == "x86.atomic.cmpxchg64"
                 and path["atomic_operations_transferred"] == 0 and path["target_memory_accessed"] is False
                 and path["mapping_or_permission_established"] is False and path["entry_address_is_unchanged"] is True,
                 "entry event remains a preinstruction boundary")
            last = path["relations"][-1]
            local = byname["compensate"]["machine_paths"][last["machine_path"]]
            need(local["kind"] == "atomic_boundary", "entry route ends in actual local event path")
            binding, budget = last["parameter_bindings"], [0]
            args = substitute_saved(local["args"],binding,budget)
            need(args == path["source_arguments"] == [path["machine_argument_registers"][r] for r in ("RDX","RAX","RCX")], "structural entry substitution for three boundary arguments")
            saved_local = local["trace"][-1]["atomic_preinstruction_boundary"]["preserved_frame_and_control"]
            lifted = substitute_saved(saved_local,binding,budget)
            need(lifted == path["preserved_frame_and_control"], "entire persistent frame/control snapshot survives entry substitution")
            assigned = substitute_saved(local["assigned"],binding,budget)
            need(assigned == last["instantiated_assignments"], "compensate assignments including E/D survive entry substitution")
            need(args[0] == var("f11.entry.slot"), "target address remains exact source entry slot")
            for label,value in trace_result["boundary"]["trace_state"].items():
                need(saved_local[label] == value, "entry event references independently checked local saved-state chain")
            entry_boundary = {"offset":19811,"route":route,"argument_registers":path["machine_argument_registers"],
                              "source_arguments":args,"preserved_frame_and_control":lifted,
                              "saved_alignment_derivation":path["alignment_guard_derived"],
                              "structural_substitution_nodes":budget[0],"condition_identity":data_id(path["condition"])}
        records.append({"path":ti,"kind":path["kind"],"route":route,"whole_saved_path_identity":data_id(path),
                        **({"trap":path["machine_trap_offset"]} if path["kind"]=="trap" else {})})
    need(entry_boundary is not None, "one entry pre-LOCK boundary")
    controls = proof["semantic_negative_controls"]
    need([(c["name"],c["offset"],c["status"]) for c in controls] == [
        ("replace_remove_XOR_with_OR",19538,"REFUSED"),
        ("load_bitmap_instead_of_atomic_address",19783,"REFUSED"),
        ("load_desired_word_instead_of_expected_word",19797,"REFUSED")], "original controls recorded, not rerun")
    return {"entry_path_records":records,"entry_boundary":entry_boundary,"complete_activation":activation,
            "original_semantic_controls_observed_not_repeated":3,
            "conditional_shift_traps_retained":3,"all_source_traps_proved_unreachable_by_this_reader":False,
            "saved_entry_assignment_and_boundary_substitution_checked":True,
            "original_symbolic_expression_semantics_reexecuted":False}

def metadata_safe(value):
    if isinstance(value, Decimal):
        return {"uninterpreted_metadata_decimal":str(value)}
    if isinstance(value, list):
        return [metadata_safe(x) for x in value]
    if isinstance(value, dict):
        return {k:metadata_safe(v) for k,v in value.items()}
    return value

def one(items, predicate, reason):
    found = [x for x in items if predicate(x)]
    need(len(found) == 1, reason)
    return found[0]

def terminal(ex, chunk):
    t = ex["original_terminal"]
    need(t["chunk_id"] == chunk and type(t["exit_code"]) is int and t["exit_code"] == 0
         and t["output"] == "", "fixed successful original terminal " + chunk)
    need(ex["original_initial"] == t, "same synchronous original terminal " + chunk)
    return metadata_safe(t)

def complete_stream(ex, field, text_field):
    record = ex[field]
    text = record[text_field]
    need(type(text) is str and identity(text.encode("utf-8")) == tri(record), "complete original stream " + field)
    if field == "stderr":
        need(text == "", "empty complete original stderr")
    return text

def identity_rows(items, expected, reason):
    need(isinstance(items,list) and len(items) == len(expected), reason + " count")
    indexed = {}
    for item in items:
        need(type(item["path"]) is str and item["path"] not in indexed, reason + " unique path")
        indexed[item["path"]] = item
    need(set(indexed) == {x["path"] for x in expected}, reason + " complete paths")
    for e in expected:
        need(tri(indexed[e["path"]]) == tri(e), reason + " complete identity")
    return indexed

def whole_saved_origins(raw, proof, decoder, reader, shifts, tail, flags, tail_peer):
    origin = original_binding(raw,proof,decoder)
    reader_ex = parse(raw["reader_original"],True)
    reader_recipe = parse(raw["reader_recipe"],True)
    need(reader_ex["schema"] == "heptakernel.f11-saved-review-v2-original-execution.v1"
         and reader_ex["status"] == "UNIQUE_FIRST_V2_SAVED_DATA_READER_EXIT_ZERO", "reader actual schema")
    tr = terminal(reader_ex,"65ac59")
    need(reader_ex["unique_new_v2_reader_calls"] == 1 and reader_ex["old_failed_reader_repeated"] is False
         and reader_ex["old_author_or_decoder_calls"] == reader_ex["target_execution"] == 0,
         "unique new reader with retained original failure")
    need(tri(reader_ex["method"]) == tri(FIXED["reader_source"])
         and tri(reader_ex["recipe"]) == tri(FIXED["reader_recipe"])
         and reader_ex["invocation"] == reader_recipe["invocation"], "whole reader source/recipe")
    rs = parse(complete_stream(reader_ex,"stdout","raw").encode())
    complete_stream(reader_ex,"stderr","raw")
    need(reader_ex["failure_marker_absent_after_terminal"] is True
         and reader_ex["output_directory_names"] == ["saved-data-review.json"], "reader original complete result custody")
    need(tri(reader_ex["report"]) == tri(FIXED["reader"]) == tri(rs["result"])
         and rs["status"] == reader["status"] == "SAVED_F11_PRE_ATOMIC_INDEPENDENT_DATA_JOIN_PASS",
         "whole reader report and stdout")
    need(reader["complete_postreads_equal"] is True and reader_ex["complete_nineteen_postreads_equal"] is True
         and rs["whole_postreads"] == 19, "all original reader postreads")
    receipts = reader["input_and_method_receipts"]
    need(set(receipts) == set(ORIGINAL_FIXED)|{"new_method"}, "nineteen reader roles")
    for role,item in receipts.items():
        need(item["equal"] is True and item["before"] == item["after"], "reader complete before/after")
        expected = FIXED["reader_source"] if role == "new_method" else FIXED[role]
        need(tri(item["before"]) == tri(expected), "reader whole original input binding")
    need(tri(reader["new_method"]) == tri(FIXED["reader_source"])
         and reader["originals"] == origin, "reader and direct original custody join")
    need(reader["scope"]["author_proof_calls"] == reader["scope"]["decoder_calls"] == 0
         and reader["scope"]["independent_instruction_semantics_engine"] is False
         and reader["scope"]["new_hardware_or_atomic_qualification"] is False, "reader scope retained")

    sx = parse(raw["shifts_original"],True)
    sq = parse(raw["shifts_recipe"],True)
    need(sx["schema"] == "heptakernel.f11-six-shift-original-execution.v1"
         and sx["status"] == "UNIQUE_FIRST_SAVED_DATA_JOIN_EXIT_ZERO", "shift actual schema")
    ts = terminal(sx,"d02776")
    need(sx["unique_new_join_invocations"] == 1 and sx["old_author_decoder_target_calls"] == 0
         and sx["session"] is None, "unique saved shift join")
    need(tri(sx["method"]) == tri(FIXED["shifts_source"])
         and tri(sx["recipe"]) == tri(FIXED["shifts_recipe"])
         and sx["invocation"] == sq["invocation"], "whole shift source/recipe")
    ss = parse(complete_stream(sx,"stdout","complete_text").encode())
    complete_stream(sx,"stderr","complete_text")
    need(sx["failure_marker_absent_after_terminal"] is True
         and sx["output_names"] == ["shift-alignment-join.json"], "shift complete successful custody")
    need(tri(sx["report"]) == tri(FIXED["shifts"]) == tri(ss["report"])
         and shifts["status"] == ss["status"] == "F11_SIX_SHIFT_AND_ALIGNMENT_EXCLUSIONS_JOINED_UNDER_UNCHANGED_PREMISES",
         "whole shift result")
    need(shifts["complete_twenty_postreads_equal"] is sx["complete_twenty_postreads_equal"] is True,
         "shift whole afterread status")
    need(shifts["whole_input_and_method_receipts"] == sx["whole_input_and_method_receipts"],
         "shift report/original complete receipts")
    sexpect = [dict(path=sq["method"]["path"],**tri(FIXED["shifts_source"]))] + list(sq["inputs"].values())
    identity_rows(shifts["whole_input_and_method_receipts"],sexpect,"twenty original shift postreads")
    need(len(sq["inputs"]) == 19 and sq["input_bytes"] == 5943843, "whole original shift inputs")
    rolemap = {"self":"observer","proof_execution":"original","proof_recipe":"recipe","proof_stdout":"stdout","proof_stderr":"stderr"}
    for oldrole,item in sq["inputs"].items():
        role = rolemap.get(oldrole,oldrole)
        need(tri(item) == tri(FIXED[role]), "shift fixed data role " + role)
    need(shifts["all_nineteen_fixed_inputs"] == {k:tri(v) for k,v in sq["inputs"].items()}, "entire saved shift input table")

    tx = parse(raw["tail_original"],True)
    tq = parse(raw["tail_recipe"],True)
    need(tx["schema"] == "heptakernel.f11-post-cas-tail-original-execution.v1"
         and tx["status"] == "NEW_TAIL_ORIGINAL_EXIT_ZERO", "tail actual schema")
    tt = terminal(tx,"2dfbdd")
    need(tx["unique_new_tail_invocations"] == 1 and tx["failure_marker_absent"] is True
         and tx["output_directory_names"] == ["post-cas-tail-report.json"]
         and tx["complete_source_and_input_postreads_equal"] is True, "original successful tail custody")
    need(tri(tx["method"]) == tri(FIXED["tail_source"])
         and tri(tx["recipe"]) == tri(FIXED["tail_recipe"]), "whole tail author source/recipe")
    need(tx["invocation"] == {**tq["exec_options"],"cmd":tq["command"]}, "exact original tail launch")
    st = parse(complete_stream(tx,"stdout","complete_text").encode())
    complete_stream(tx,"stderr","complete_text")
    need(tri(tx["report"]) == tri(FIXED["tail"]) == tri(st["report"])
         and st["status"] == tail["status"] == "CONDITIONAL_POST_CAS_TAIL_RELATION_PASS", "whole original tail result")
    need(tail["complete_input_and_source_postreads_equal"] is True and st["complete_postreads_equal"] is True,
         "tail original whole postreads")
    need(tri(tail["method"]) == tri(FIXED["tail_source"]), "actual tail method")
    tailmap={"execution":"decoder_execution","primitive":"tail_interface","stdout":"decoder_stdout","stderr":"decoder_stderr"}
    for role,item in tail["inputs"].items():
        need(tri(item) == tri(FIXED[tailmap.get(role,role)]), "whole tail input " + role)
    need(set(tail["inputs"]) == {"source","object","decoder","execution","stdout","stderr","primitive","decoder_source","decoder_launch"},
         "nine complete tail inputs")

    px = parse(raw["tail_peer_original"],True)
    need(px["schema"] == "heptakernel.f11-tail-independent-review-original-executions.v1"
         and px["status"] == "NEW_REVISION_SAVED_DATA_REVIEW_EXIT_ZERO_WITH_PRIOR_FAILURE_PRESERVED",
         "tail independent review original schema")
    pv=px["reviewer_v2"]
    tp=terminal(pv,"5b4ddc")
    need(pv["unique_invocations"] == 1 and pv["output_names"] == ["saved-data-review.json"]
         and px["reviewer_v1"]["original_terminal"]["chunk_id"] == "3bfed2"
         and px["reviewer_v1"]["original_terminal"]["exit_code"] == 1
         and px["reviewer_v1"]["reruns"] == 0, "retained independent tail first failure")
    need(tri(px["author_original_unchanged"]) == tri(FIXED["tail_original"])
         and tri(pv["source"]) == tri(FIXED["tail_peer_source"])
         and tri(pv["result"]) == tri(FIXED["tail_peer"]), "whole independent tail reviewer")
    sp=parse(complete_stream(pv,"stdout","complete_text").encode())
    complete_stream(pv,"stderr","complete_text")
    need(sp["status"] == tail_peer["status"] == "COMPLETE_SAVED_TAIL_DATA_RELATIONS_AGREE"
         and tri(sp["report"]) == tri(FIXED["tail_peer"])
         and tail_peer["all_16_inputs_and_reviewer_postreads_equal"] is True
         and tail_peer["original_tail_terminal"] == "2dfbdd", "independent saved tail actual join")
    need(tail_peer["scope"]["author_method_calls"] == 0 and tail_peer["scope"]["target_execution"] is False,
         "independent tail saved-data scope")

    fx=parse(raw["flags_original"],True)
    fq=parse(raw["flags_recipe"],True)
    need(fx["schema"] == "heptakernel.ready-f11-CF-ZF-flags-original-execution.v1"
         and fx["status"] == "UNIQUE_FIRST_DATA_ANALYSIS_ORIGINAL_EXIT_ZERO", "flags original schema")
    tf=terminal(fx,"f8827f")
    need(fx["unique_new_flags_invocations"] == 1 and fx["session"] is None
         and fx["failure_marker_absent_after_terminal"] is True and fx["complete_postreads_equal"] is True,
         "unique successful flags original")
    need(tri(fx["checker"]) == tri(FIXED["flags_source"])
         and tri(fx["observer"]) == tri(FIXED["flags_observer"])
         and tri(fx["recipe"]) == tri(FIXED["flags_recipe"])
         and fx["invocation"] == {**fq["exec_options"],"cmd":fq["command"]}, "whole flags checker/observer/recipe")
    sf=parse(complete_stream(fx,"stdout","text").encode())
    complete_stream(fx,"stderr","text")
    need(tri(fx["report"]) == tri(FIXED["flags"]) == tri(sf["report"])
         and sf["status"] == flags["status"] == "ALL_COMPLETE_F11_CF_ZF_READS_MUST_DEFINED"
         and sf["passed"] is flags["passed"] is True, "flags complete stdout/result")
    need(flags["observer"]["whole_postreads_equal"] is True and len(flags["observer"]["whole_postreads"]) == 8
         and flags["observer"]["whole_postreads"] == fx["complete_postreads"], "eight complete original flags postreads")
    need(tri(flags["observer"]["identity"]) == tri(FIXED["flags_observer"])
         and tri(flags["observer"]["checker"]) == tri(FIXED["flags_source"]), "actual flags source binding")
    return {"preproof":origin,"saved_pre_reader":tr,"six_shift_and_alignment":ts,"tail_author":tt,
            "tail_independent_reader":tp,"complete_flags":tf,
            "complete_original_terminals_and_streams_bound":True,"old_methods_called":0,
            "author_result_custody_is_saved_evidence_not_host_attestation":True}

def full_graph_partition(proof,reader,tail,flags,index,successors,cut):
    complete={(a,b) for a,targets in successors.items() for b in targets}
    need(len(complete)==344 and len(index)==334, "complete fixed raw graph")
    rows=tail["instructions"]
    need(len(rows)==tail["instruction_count"]==27 and tail["selected_bytes"]==146
         and tail["intervals"]==[[19816,19922],[19962,20002]], "exact post-event tail intervals")
    offsets=[r["text_offset"] for r in rows]
    expected=[a for a in index if 19816<=a<19922 or 19962<=a<20002]
    need(offsets==expected and all(r==index[r["text_offset"]] for r in rows),
         "every complete saved tail raw/operand/flags/control record")
    tail_edges=edge_pairs(tail["complete_CFG_edges"])
    need(tail_edges==edge_pairs(tail["conditional_relation"]["complete_CFG_edges"])
         and len(tail_edges)==tail["CFG_edge_count"]==28, "complete tail graph")
    need(tail_edges=={e for e in complete if e[0] in set(offsets)}, "tail edges exactly match full raw graph")
    marker=(19811,"pre_LOCK_boundary")
    bridge=(19811,19816)
    need(marker in cut and bridge in complete and marker not in complete, "exact pre-LOCK cut and normal-event bridge")
    recomposed=(cut-{marker})|{bridge}|tail_edges
    need(recomposed==complete and not ((cut-{marker}) & tail_edges), "every full edge reconstituted, no hidden or double-covered edge")
    selected_offsets={a for a,b in cut}
    need(selected_offsets.isdisjoint(offsets) and selected_offsets|set(offsets)==set(index), "full raw instruction partition")
    need(len(selected_offsets)==307 and len(selected_offsets-{19811})==306
         and sum(index[a]["size"] for a in selected_offsets-{19811})==1768,
         "306 transferred pre-rows plus one written-contract-only event")
    need(index[19811]["raw_hex"]=="f0480fb10a" and index[19811]["size"]==5,
         "exact unexecuted primitive encoding")
    need(reader["raw_graph"]["selected_edges"]==proof["complete_selected_CFG_edges"] or
         edge_pairs(reader["raw_graph"]["selected_edges"])==cut, "independent saved pre-reader graph")
    f=flags["function"]
    need(f["name"]=="f11" and f["interval"]==[18083,20002] and f["instruction_count"]==334,
         "same complete flags interval")
    need(f["raw_hex"]=="".join(index[a]["raw_hex"] for a in sorted(index)),
         "whole flags analysis raw fragment")
    normalized=[]
    seen_returns=set()
    for e in f["all_reconstructed_edges"]:
        need(set(e)=={"from","to","kind","normal_internal"} and type(e["from"]) is int,
             "complete saved flags edge schema")
        target=e["to"]
        if target=="return_to_caller":
            need(e["from"] in (19921,19961,20001) and e["from"] not in seen_returns
                 and e["kind"]=="return" and e["normal_internal"] is False,
                 "same three conditional normal RET boundaries")
            seen_returns.add(e["from"]);target="return"
        elif target=="#UD":
            need(e["kind"]=="trap" and e["normal_internal"] is False, "flags UD2 endpoint")
        else:
            need(type(target) is int and e["normal_internal"] is True, "flags internal edge")
        normalized.append({"from":e["from"],"to":target})
    need(seen_returns=={19921,19961,20001} and edge_pairs(normalized)==complete,
         "all flags graph edges join exact object bytes")
    states=f["states"]
    need(len(states)==334 and [x["offset"] for x in states]==sorted(index), "all saved flags instruction states")
    pred={a:[] for a in index}
    for a,b in complete:
        if type(b) is int:pred[b].append(a)
    for s in states:
        a=s["offset"]
        need(s["raw_hex"]==index[a]["raw_hex"] and s["size"]==index[a]["size"]
             and s["mnemonic"]==index[a]["mnemonic"], "flags state whole raw row")
        need(sorted(s["predecessors"])==sorted(pred[a])
             and sorted(s["successors"])==sorted(b for b in successors[a] if type(b) is int),
             "all saved flags state predecessor/successor edges")
    rowledger=[]
    for a in sorted(index):
        role="normal_primitive_written_contract_only" if a==19811 else "post_event_tail" if a in set(offsets) else "pre_event_relation"
        rowledger.append({"offset":a,"bytes":index[a]["size"],"raw_hex":index[a]["raw_hex"],"phase":role})
    edges=[{"from":a,"to":b} for a,b in sorted(complete,key=lambda x:(x[0],str(x[1])))]
    return {"instruction_count":334,"complete_bytes":1919,"CFG_edges":344,
            "pre_transferred":{"instructions":306,"bytes":1768,"includes_invalid_65_return":True},
            "untransferred_primitive":{"offset":19811,"bytes":5,"normal_next":19816,"target_execution":False},
            "tail":{"instructions":27,"bytes":146,"CFG_edges":28},"cut_marker_replaced_by_conditional_normal_event_edge":True,
            "full_instruction_partition":rowledger,"complete_CFG_edges":edges,
            "every_edge_accounted_for":True,"normal_completion_and_original_entry_premises_not_discharged":True}

def flags_saved_join(proof,reader,tail,flags,index):
    f=flags["function"]
    need(flags["schema"]=="heptakernel.ready-f11-CF-ZF-flags-reaching-definitions.v1"
         and flags["passed"] is True and f["failures"]==[]
         and f["every_fixed_point_equation_checked"] is True, "complete conditional flags result")
    need(f["entry"]==18083 and f["entry_tracked_flags_unknown"] == {
             "CF":["f11:entry:CF:UNKNOWN_ENTRY:entry"], "ZF":["f11:entry:ZF:UNKNOWN_ENTRY:entry"]}
         and f["states"][0]["incoming_origins"] == f["entry_tracked_flags_unknown"]
         and f["states"][0]["incoming_must_defined"] == {"CF":False,"ZF":False}
         and f["tracked_flags"]==["CF","ZF"] and f["untracked_flags"]==["PF","AF","SF","OF"],
         "flags entry and explicit tracking boundary")
    expect_counts={"instructions":334,"function_bytes":1919,"all_CFG_edges":344,
                   "normal_internal_edges":334,"RET_endpoints":3,"UD2_endpoints":7,
                   "consumer_sites":23,"CF_ZF_read_pairs":25,"consumer_failures":0,
                   "shifts":6,"CAS_normal_fallthroughs":1,"finite_refusal_controls":7}
    need(flags["counts"]==expect_counts,"saved complete flags counts")
    consumers={}
    for c in f["consumers"]:
        key=(c["offset"],c["flag"])
        need(key not in consumers and c["status"]=="MUST_DEFINED" and c["must_defined"] is True
             and c["backward_search_equals_forward"] is True, "every saved independent flag consumer")
        need(key[0] in index and key[1] in index[key[0]]["flags"]["read"], "consumer belongs to exact raw instruction")
        need(c["origins"] and all(x["is_defined"] is True and x["flag"]==key[1] for x in c["origins"]),
             "all reaching origins defined")
        need(sorted(set(x["writer_offset"] for x in c["origins"]))==c["exact_writer_offsets"],
             "all exact reaching writer offsets retained")
        consumers[key]=c
    need(len(consumers)==25 and len({a for a,b in consumers})==23, "unique complete flags consumer domain")
    pre_rows=[]
    for block in proof["blocks"]:
        for pi,path in enumerate(block["machine_paths"]):
            current={}
            for event in path["trace"]:
                a=event["offset"]
                for r in event["flags_read"]:
                    need(r["flag"] in current and current[r["flag"]]==(r["writer"],r["value"]),
                         "preproof actual saved flag value/writer chain")
                    pre_rows.append({"function":"f11","block":block["name"],"path":pi,"instruction":a,
                                     "flag":r["flag"],"writer":r["writer"],"value":r["value"]})
                if "flags_written" in event:
                    need(event["flags_source"]==a,"preproof saved flag writer offset")
                    for flag in ("CF","ZF"):
                        if flag in event["flags_written"]:current[flag]=(a,event["flags_written"][flag])
                if "flags_forget" in event:
                    need(event["op"] in ("shl","shr") and event["flags_forget"]["CF"] is True
                         and event["flags_forget"]["ZF"] is True, "preserved conservative shift forget")
                    current={}
    need(pre_rows==proof["flags_read_relations"]==reader["saved_path_relations"]["flag_reads"]
         and len(pre_rows)==59, "all fifty-nine saved preproof path reads")
    tail_rows=[]
    for route in tail["conditional_relation"]["routes"]:
        current={}
        for event in route["trace"]:
            a=event["offset"]
            need(event["raw_hex"]==index[a]["raw_hex"],"tail flag trace exact raw instruction")
            for r in event["flags_read"]:
                need(r["flag"] in current and current[r["flag"]]==(r["writer"],r["value"]),
                     "tail fresh post-event flag writer/value chain")
                tail_rows.append({"function":"f11","partition":route["partition"],"instruction":a,
                                  "flag":r["flag"],"writer":r["writer"],"value":r["value"]})
            for flag in ("CF","ZF"):
                if flag in event["flags_written"]:current[flag]=(a,event["flags_written"][flag])
    need(len(tail_rows)==4 and {(r["instruction"],r["writer"]) for r in tail_rows}=={(19840,19837),(19863,19860)},
         "two fresh ZF sites in both tail partitions")
    joins=[]
    for phase,rows in (("pre",pre_rows),("tail",tail_rows)):
        for r in rows:
            key=(r["instruction"],r["flag"])
            need(key in consumers and consumers[key]["exact_writer_offsets"]==[r["writer"]],
                 "saved path flag use equals independently reaching unique writer")
            writer=index[r["writer"]]
            need(r["flag"] in writer["flags"]["defined"] or r["flag"] in writer["flags"]["constant"],
                 "flag writer supported by exact raw annotation")
            joins.append({"phase":phase,**r,"origin_tokens":[x["token"] for x in consumers[key]["origins"]],
                          "forward_backward_origins_equal":True,"all_origins_defined":True})
    need({(r["instruction"],r["flag"]) for r in pre_rows+tail_rows}==set(consumers),
         "every complete-function CF/ZF consumer joined, not only totals")
    cas=f["CAS_boundaries"]
    need(len(cas)==1 and cas[0]["offset"]==19811 and cas[0]["normal_fallthrough"]==19816
         and cas[0]["all_six_arithmetic_flags_assumed"]=="UNKNOWN"
         and cas[0]["atomic_effects_or_normal_completion_proved"] is False,
         "normal primitive kills every arithmetic flag in conservative saved analysis")
    catalog={x["token"]:x for x in f["origin_catalog"]}
    for flag in ("CF","ZF"):
        expected="f11:19811:"+flag+":UNKNOWN_CAS_FALLTHROUGH:normal_completion"
        need(cas[0]["outgoing"][flag]==[expected] and catalog[expected]["kind"]=="UNKNOWN_CAS_FALLTHROUGH"
             and catalog[expected]["is_defined"] is False and catalog[expected]["writer_offset"]==19811,
             "no incoming CAS flag survives into the tail")
    need(tail["conditional_relation"]["CAS_flags_consumed"] is False
         and all(v=="UNKNOWN" for v in tail["conditional_relation"]["CAS_flags_at_entry"].values()),
         "tail proves no dependence on CAS flags")
    return {"path_read_count":63,"pre_path_reads":59,"tail_path_reads":4,"unique_site_flag_pairs":25,
            "unique_sites":23,"complete_writer_and_saved_value_joins":joins,
            "normal_CAS_flags_forgotten":cas[0],"flag_values_not_proved_by_reaching_definition_analysis":True,
            "original_normal_flow_premises":flags["normal_flow_premises"],
            "author_flags_or_proof_functions_called":0}

def positive_saved_atoms(conditions):
    need(isinstance(conditions,list) and 0<len(conditions)<=32, "bounded saved condition conjunction")
    out=[]
    def walk(value,depth):
        need(depth<=96 and len(out)<=4096, "bounded saved condition data")
        if isinstance(value,dict) and value.get("k")=="bool_and":
            need(set(value)=={"k","a","b"} and value["b"]==1 and len(value["a"])==2,
                 "exact saved positive conjunction node")
            for child in value["a"]:walk(child,depth+1)
        else:
            out.append(value)
    for c in conditions:walk(c,0)
    return out

def saved_shift_alignment_join(raw,proof,reader,shifts,decoder,index,slotmap):
    need(shifts["schema"]=="heptakernel.f11-six-shift-and-alignment-saved-join.v1"
         and shifts["unchanged_eleven_preproof_preconditions"]==proof["preconditions"],
         "same eleven original shift-join premises")
    need(tri(shifts["function"])==FUNC and type(shifts["source_SSA_slots"]) is int
         and shifts["source_SSA_slots"]==70 and len(slotmap)==70,
         "same full source function and seventy slots")
    paper=parse(raw["paper"])
    need(tri(paper["function"])==FUNC and paper["function"]["offset"]==22640,
         "fixed written shift note is about this whole source")
    specs=[("decode","g","shift",18934,18938,18940,18942,[32,32]),
           ("decode","upper","n",18990,18994,18996,18998,[1,32]),
           ("decode","depbit","dep",19056,19060,19062,19064,[0,31]),
           ("decode","selbit","sel",19088,19092,19094,19096,[0,31]),
           ("compensate","afterhigh","sh",19685,19689,19691,19693,[32,32]),
           ("compensate","rollbackhigh","sh",19717,19721,19723,19725,[32,32])]
    need(len(shifts["six_local_guard_joins"])==len(paper["six_checked_shifts"])==6,
         "six complete saved local shift relations")
    byblock={b["name"]:b for b in proof["blocks"]}
    joined=[]
    for spec,j,p in zip(specs,shifts["six_local_guard_joins"],paper["six_checked_shifts"]):
        block,name,count,cmpat,jbat,trap,shift,bounds=spec
        need((j["block"],j["result"],j["CMP"],j["JB"],j["UD2"],j["shift"],j["range"])
             ==(block,name,cmpat,jbat,trap,shift,bounds), "exact saved guard site table")
        need((p["block"],p["result"],p["range"])==(block,name,bounds),
             "fixed written and actual per-site range")
        b=byblock[block]
        operation=one(b["source_operations"],lambda o:o["name"]==name,"one saved checked source operation")
        need(operation==j["source_operation"] and operation["args"][1]==count
             and operation["op"] in ("int.shl.checked","int.shr.checked"),
             "whole actual source operation and count")
        need(j["count_cell"]==slotmap[count]["low"] and j["result_cell"]==slotmap[name]["low"],
             "source-derived whole count/result slots")
        rawats=[cmpat-7,cmpat,jbat,trap,shift,shift+3]
        need(j["complete_raw_rows"]==[index[a] for a in rawats], "every saved guard raw/operand record")
        need(index[cmpat-7]["raw_hex"]=="488b8d"+slotmap[count]["low"].to_bytes(4,"little",signed=True).hex()
             and index[cmpat]["raw_hex"]=="4883f940" and index[jbat]["raw_hex"]=="7202"
             and index[trap]["raw_hex"]=="0f0b"
             and index[jbat]["control"]["target"]==shift and index[jbat]["control"]["fallthrough"]==trap,
             "full RCX load and exact unsigned 64 comparison before CL use")
        si,mi=j["source_path"],j["machine_path"]
        need(type(si) is int and type(mi) is int and 0<=si<len(b["source_paths"])
             and 0<=mi<len(b["machine_paths"]), "saved local path indices")
        sp,mp=b["source_paths"][si],b["machine_paths"][mi]
        need(sp["kind"]==mp["kind"]=="trap" and sp["source_shift"]==name
             and sp["condition"]==mp["condition"]==j["local_trap_condition"]
             and sp["assigned"]==mp["assigned"] and mp["trace"][-1]["offset"]==trap,
             "complete source trap and original instruction path")
        need(any(x["source_path"]==si and x["machine_path"]==mi
                 and x["all_assignment_values_equal"] is True
                 and x["all_edge_arguments_return_or_atomic_arguments_equal"] is True for x in b["all_matches"]),
             "selected actual source/machine path equality")
        observations=[]
        for pi,path in enumerate(b["machine_paths"]):
            ts={t["offset"]:t for t in path["trace"]}
            need(len(ts)==len(path["trace"]), "unique saved local trace offset")
            if cmpat not in ts:continue
            load,comparison,jump=[ts[a] for a in (cmpat-7,cmpat,jbat)]
            need(load["register_writes"]==[{"register":"rcx","operand_width":64,"value":j["full_RCX"]}]
                 and load["memory_reads"]==[{"address":ptr("frame",slotmap[count]["low"]),"width":64,"value":j["full_RCX"]}],
                 "actual saved full-width count from source slot")
            need(comparison["flags_source"]==cmpat and jump["flags_read"]==
                 [{"flag":"CF","value":comparison["flags_written"]["CF"],"writer":cmpat}],
                 "every saved guard consumes fresh comparison CF")
            if shift in ts:
                need(ts[shift]["checked_count_lemma"]["full_count"]==j["full_RCX"]
                     and ts[shift]["checked_count_lemma"]["guard"]==comparison["flags_written"]["CF"],
                     "normal shift full count guard, not masked-count inference")
            observations.append({"machine_path":pi,"CF_writer":cmpat,"CF_consumer":jbat,"normal_shift_reached":shift in ts})
        need(observations==j["saved_guard_paths"], "all saved guard trace observations, not one witness")
        joined.append({"block":block,"result":name,"CMP":cmpat,"JB":jbat,"UD2":trap,"shift":shift,
                       "full_count":j["full_RCX"],"source_count_cell":j["count_cell"],"range":bounds,
                       "saved_guard_paths":observations,"whole_local_join":data_id(j)})
    paths=proof["entry_relation"]["entry_to_terminal_paths"]
    traps=[p for p in paths if p["kind"]=="trap"]
    need(len(traps)==len(shifts["three_variable_entry_exclusions"])==3, "exact three entry trap exclusions")
    variable_joins=[]
    for v in shifts["three_variable_entry_exclusions"]:
        path=one(traps,lambda p:p["machine_trap_offset"]==v["UD2"],"one preserved entry shift trap")
        j=one(shifts["six_local_guard_joins"],lambda q:q["UD2"]==v["UD2"],"one local shift exclusion join")
        need(v["source_shift"]==path["source_shift"] and v["route"]==path["route"]
             and v["complete_entry_condition"]==path["condition"]
             and v["last_parameter_bindings"]==path["relations"][-1]["parameter_bindings"]
             and v["range"]==j["range"] and v["unreachable_under_original_premises"] is True,
             "complete saved variable exclusion and original entry route")
        budget=[0]
        need(substitute_saved(j["full_RCX"],v["last_parameter_bindings"],budget)==v["entry_count"],
             "only structural full-count phi substitution")
        atoms=positive_saved_atoms(path["condition"])
        need(len(v["entry_range_facts"])==4 and all(fact in atoms for fact in v["entry_range_facts"]),
             "all saved positive u64 count/index facts really occur in entry condition")
        bad={"k":"not","a":[{"k":"lt","a":[v["entry_count"],{"k":"const","v":"64","b":7}],"b":1}],"b":1}
        need(bad in atoms and path["atomic_operations"]==path["callee_calls"]==0
             and path["source_and_machine_equal"] is True, "saved exact bad-count predicate and no prior event")
        lo,hi=v["range"]
        need(type(lo) is int and type(hi) is int and 0<=lo<=hi<64,
             "exact finite stated range excludes the full-count trap")
        variable_joins.append({"UD2":v["UD2"],"source_shift":v["source_shift"],"range":[lo,hi],
            "whole_entry_path":data_id(path),"whole_actual_exclusion":data_id(v),
            "entry_count":v["entry_count"],"positive_facts":v["entry_range_facts"],
            "integer_argument":v["integer_argument"],"source_trap_instruction_kept_in_raw_graph":True})
    excluded=proof["entry_relation"]["constant_excluded_paths"]
    need(shifts["three_constant_excluded_instances"]==excluded and len(excluded)==3
         and all(x["kind"]=="trap" and len(x["condition"])==1 and eq_const(x["condition"][0],0) for x in excluded),
         "all original constant-false path instances remain explicit")
    for name in ("g","afterhigh","rollbackhigh"):
        j=one(shifts["six_local_guard_joins"],lambda x:x["result"]==name,"one constant shift")
        need(eq_const(j["full_RCX"],32) and len(j["local_trap_condition"])>=1
             and any(eq_const(c,0) for c in j["local_trap_condition"]), "constant32 source guard remains false-trap")
    align=shifts["separate_alignment"]
    event=one(paths,lambda p:p["kind"]=="atomic_boundary","one event entry route")
    need(align["UD2"]==19795 and align["actual_raw_rows"]==[index[a] for a in (19783,19790,19793,19795)]
         and align["not_a_source_checked_shift"] is True
         and align["physical_mapping_access_authority_alias_or_memory_type_proved"] is False,
         "separate raw alignment, not a seventh source shift or mapping proof")
    need(index[19783]["raw_hex"]=="488b95d0fcffff" and index[19790]["raw_hex"]=="f6c207"
         and index[19793]["raw_hex"]=="7402" and index[19793]["control"]["target"]==19797,
         "fixed low8 alignment guard")
    invariant=one(proof["entry_relation"]["derived_block_invariants"],lambda x:x["block"]=="compensate","one saved derived block invariant")
    need(align["original_derived_invariant"]==invariant
         and len(invariant["proofs"])==1 and len(invariant["extra_architectural_paths"])==1,
         "whole saved derived alignment invariant")
    ap=invariant["proofs"][0];d=ap["derivation"];route=d["route"]
    need(d==event["alignment_guard_derived"],"same complete per-entry alignment derivation")
    need(type(route) is list and route and type(route[0]) is int and 0<=route[0]<len(event["condition"])
         and d["rule"]=="positive_conjunct" and event["condition"][route[0]]==d["condition"],
         "alignment route begins with exact condition-array index")
    leaf=d["condition"]
    for k in route[1:]:
        need(type(k) is int and k in (0,1) and leaf["k"]=="bool_and" and len(leaf["a"])==2,
             "alignment positive conjunction route")
        leaf=leaf["a"][k]
    need(leaf==d["derived"]==ap["entry_expression"]==align["entry_mask_equality"]
         and ap["local"]==align["local_mask_equality"] and align["full_address"]==var("f11.entry.slot"),
         "actual low-three-bit condition and exact source entry address")
    budget=[0]
    need(substitute_saved(ap["local"],event["relations"][-1]["parameter_bindings"],budget)==leaf,
         "source address phi carries local alignment to entry")
    observations=[]
    b=byblock["compensate"]
    for pi,path in enumerate(b["machine_paths"]):
        ts={t["offset"]:t for t in path["trace"]}
        if 19790 not in ts:continue
        need(ts[19790]["low8_alignment_lemma"]["full_address"]==var("f11.compensate.addr")
             and ts[19790]["flags_source"]==19790
             and ts[19790]["flags_written"]["ZF"]==ap["local"]
             and ts[19793]["flags_read"]==[{"flag":"ZF","value":ap["local"],"writer":19790}],
             "every saved alignment path fresh ZF and whole address")
        observations.append({"machine_path":pi,"kind":path["kind"],"test":19790,"branch":19793,"ZF":ap["local"]})
    need(observations==align["saved_flag_paths"] and len(observations)==2,
         "both raw alignment outcomes retained in saved data")
    need(invariant["extra_architectural_paths"][0]["condition"]==[{"k":"const","v":"0","b":0}]
         and invariant["extra_architectural_paths"]==b["extra_architectural_paths"],
         "alignment rejection excluded only under exact entry predicate")
    need(shifts["scope"]["saved_data_join_only"] is True and shifts["scope"]["author_proof_calls"]==0
         and shifts["scope"]["old_decoder_calls"]==0 and shifts["scope"]["target_calls"]==0
         and shifts["scope"]["physical_mapping_or_alias_qualified"] is False
         and shifts["scope"]["full_caller_or_kernel_qualified"] is False, "saved shift scope is limited")
    return {"six_complete_local_guard_joins":joined,"three_variable_entry_exclusions":variable_joins,
            "three_constant_excluded_instances":excluded,"separate_alignment":align,
            "unchanged_eleven_original_premises":proof["preconditions"],
            "all_seven_raw_UD2_sites_still_present":True,
            "conditional_exclusion_uses_saved_proof_and_integer_ranges_not_new_CPU_execution":True,
            "numeric_alignment_does_not_supply_mapping_or_physical_separation":True}

def ordinary_write_footprint(proof,tail,index,reader):
    """Join complete saved writes with raw destination kinds; execute no opcode."""
    paths=[("pre","prologue",0,proof["entry"]["trace"])]
    for b in proof["blocks"]:
        for pi,p in enumerate(b["machine_paths"]):paths.append(("pre",b["name"],pi,p["trace"]))
    for pi,p in enumerate(tail["conditional_relation"]["routes"]):paths.append(("tail",p["source_block"],pi,p["trace"]))
    offsets=set();write_sites=set();records=[];per_path=[]
    for phase,block,pi,trace in paths:
        ordinary_writes=[]
        for ev in trace:
            a=ev["offset"];row=index[a];offsets.add(a)
            if a==19811:
                need(phase=="pre" and ev["memory_writes"]==[]
                     and ev["atomic_preinstruction_boundary"]["target_memory_read_or_written"] is False,
                     "pre-record does not execute or write the shared target")
                continue
            need(row["mnemonic"]!="cmpxchg", "only one atomic instruction is excluded from ordinary writes")
            if phase=="pre":
                need(ev["end"]==row["next_offset"], "saved pre-trace entire raw instruction bound")
            else:
                need(ev["raw_hex"]==row["raw_hex"], "saved tail write entire raw instruction bound")
            dest=[o for o in row["operands"] if o["kind"]=="memory" and "write" in o["access"]]
            if row["mnemonic"]=="push":
                need(a==18083 and row["raw_hex"]=="55" and dest==[], "one explicit implicit-stack write")
                expected_count=1
            else:
                need(len(dest)<=1 and all(o["access"]=="write" and o["width"]==64 for o in dest),
                     "ordinary memory writes are only complete qword destinations")
                expected_count=len(dest)
                if dest:need(row["mnemonic"]=="mov", "only ordinary MOV writes outside entry PUSH")
            need(len(ev["memory_writes"])==expected_count, "every raw ordinary destination accounted by saved trace")
            for w in ev["memory_writes"]:
                if phase=="pre":
                    need(w["width"]==64 and set(w["address"])=={"k","region","offset"}
                         and w["address"]["k"]=="ptr", "whole saved pre-write address")
                    region=w["address"]["region"];low=w["address"]["offset"]
                    value=w["value"]
                else:
                    need(w["bytes"]==8, "whole saved tail-write size")
                    region="frame" if w["region"]=="private_activation" else "output" if w["region"]=="external_result" else w["region"]
                    low=w["offset"] if region=="frame" else 0
                    value=w["value"]
                need(type(low) is int and low%8==0 and region in ("frame","output"), "ordinary write limited to private frame or declared result")
                if region=="frame":
                    need(-1712<=low and low+8<=8, "ordinary frame writes exclude incoming RET")
                    if a==18083:
                        need(low==0 and value==ptr("caller_bp"), "entry PUSH saves caller BP only")
                    else:
                        need(dest and dest[0]["base"]=="rbp" and dest[0]["index"] is None
                             and dest[0]["displacement"]==low, "raw ordinary destination is exact fixed frame cell")
                    if low>=0:need(a==18083 and low==0, "no later write to saved control qwords")
                else:
                    need(low==0 and a in (19913,19953,19993) and dest
                         and dest[0]["base"]=="rdx" and dest[0]["index"] is None and dest[0]["displacement"]==0,
                         "only whole declared external output qword")
                    if phase=="tail":
                        need(w["pointer"]==["symbolic_pointer","saved_output"]
                             and w["physical_nonaliasing_is_explicit_premise"] is True,
                             "tail output uses the preserved declared pointer")
                rec={"phase":phase,"block":block,"path":pi,"instruction":a,
                     "raw_hex":row["raw_hex"],"abstract_region":region,"half_open":[low,low+8],"value":value}
                records.append(rec);ordinary_writes.append(rec);write_sites.add(a)
        per_path.append({"phase":phase,"block":block,"path":pi,"trace_identity":data_id(trace),
                         "ordinary_writes":len(ordinary_writes),
                         "output_writes":sum(x["abstract_region"]=="output" for x in ordinary_writes)})
    need(offsets==set(index), "every full-function raw instruction is represented by saved paths")
    encoded_sites={a for a,r in index.items() if a!=19811 and
                   (r["mnemonic"]=="push" or any(o["kind"]=="memory" and "write" in o["access"] for o in r["operands"]))}
    need(write_sites==encoded_sites, "complete raw ordinary write-site inventory")
    need(reader["scope"]["original_symbolic_semantic_result_accepted_under_its_exact_preconditions"] is True,
         "write addresses rely on bound original symbolic relations under all premises")
    return {"whole_function_instructions_covered":334,"ordinary_raw_write_sites":sorted(write_sites),
            "all_saved_path_write_records":records,"per_path":per_path,
            "ordinary_write_regions":["private f11 activation [-1712,8) including entry saved BP","declared external output qword [out,out+8)"],
            "incoming_RET_qword_is_never_written_by_ordinary_code":True,
            "unique_shared_write":{"instruction":19811,"bytes":8,
                "source":"separate written normal LOCK premise only","q_equal_e":"write d","q_not_equal_e":"write q",
                "executed_or_physically_validated_here":False},
            "no_additional_ordinary_memory_write_site_in_the_fixed_decoded_function":True,
            "physical_region_separation_and_no_extra_asynchronous_or_callee_writes_remain_premises":True,
            "enclosing_f10_state_preserved_only_outside_the_declared_result_and_child_frame_under_explicit_nonaliasing":True}

def boundary_primitive_tail_join(raw,proof,reader,tail,tail_peer,index,blocks,slotmap):
    entry=entry_and_scope_join(proof,reader["saved_path_relations"])
    need(entry==reader["entry_relation"], "whole independent saved entry/control relation joined again as data")
    event=one(proof["entry_relation"]["entry_to_terminal_paths"],lambda p:p["kind"]=="atomic_boundary","one source event route")
    b=entry["entry_boundary"];saved=b["preserved_frame_and_control"]
    a,e,d=b["source_arguments"]
    need(a==var("f11.entry.slot") and b["argument_registers"]=={"RDX":a,"RAX":e,"RCX":d}
         and event["algebra"]["expected"]==e and event["algebra"]["desired"]==d,
         "exact source address/expected/desired at the event")
    need(saved["RBP"]==ptr("frame") and saved["RSP"]==ptr("frame",-1712),
         "full parent activation at pre-LOCK")
    expected_cells={"address_cell":(-816,a),"expected_cell":(-1040,e),"desired_cell":(-1056,d),
                    "saved_output_pointer":(-8,ptr("output")),"saved_RBP":(0,ptr("caller_bp")),
                    "incoming_return_address":(8,ptr("return_ip"))}
    for key,(off,value) in expected_cells.items():
        need(saved[key]=={"address":ptr("frame",off),"value":value}, "whole persistent boundary cell "+key)
    need(saved["no_external_output_write"] is True and saved["no_prospective_atomic_target_access"] is True,
         "pre-event relation has no shared access or output write")
    declarations=[{"name":v["name"],"type":v["type"],"offset":v["low"]} for v in slotmap.values()]
    need(tail["source"]["declarations"]==declarations and tri(tail["source"]["whole_function"])==FUNC
         and tri(tail["source"]["whole_module"])==tri(FIXED["source"])
         and identity(tail["source"]["full_function_text"].encode("ascii"))==FUNC,
         "full tail source and every source-derived slot")
    for name,off in {"addr":-816,"afterword":-1040,"rollbackword":-1056,"seen":-1072,"match":-1088,
                     "ok":-1104,"bad":-1120,"retry":-1136}.items():
        need(slotmap[name]["low"]==off, "fixed source tail/boundary cell "+name)
    contract=parse(raw["tail_interface"]);paper=parse(raw["primitive"])
    need(contract["schema"]=="heptakernel.f11-normal-atomic-fence-tail-interface.v1"
         and paper["schema"]=="heptakernel.f12-normal-atomic-fence-contract.v1"
         and contract["status"]=="SOURCE_ONLY_CONDITIONAL_TAIL_INTERFACE_NOT_RUN"
         and paper["status"]=="CONDITIONAL_NORMAL_PRIMITIVE_CONTRACT_DRAFT",
         "written ISA assumptions remain written historical records")
    need(contract["derivation"]["f12_normal_primitive_contract"]==FIXED["primitive"]["git_blob"]
         and contract["normal_cmpxchg64"]==paper["normal_cmpxchg64"]
         and contract["normal_mfence"]==paper["normal_mfence"] and contract["cell"]==paper["cell"],
         "only complete normal primitive/fence assumptions shared, not f12 geometry or runtime")
    fx=contract["fixed_evidence"]
    for key,role in (("whole_hia_source","source"),("whole_object","object"),("decoder_report","decoder"),
                     ("decoder_source","decoder_source"),("decoder_original_execution","decoder_execution"),
                     ("decoder_stdout","decoder_stdout"),("decoder_stderr","decoder_stderr")):
        need(tri(fx[key])==tri(FIXED[role]), "whole f11 written interface input "+key)
    need(tri(fx["f11_function"])==FUNC and fx["function_source_offset"]==22640
         and fx["function_text_interval"]==[18083,20002]
         and fx["cmpxchg_bytes"]=={"text_offset":19811,"raw_hex":"f0480fb10a","normal_fallthrough":19816},
         "interface fixed f11 normal-event boundary")
    normal=contract["normal_cmpxchg64"]
    need(normal["encoding"]=="f0 48 0f b1 0a" and normal["prestate"]=={"RDX":"a","RAX":"e","RCX":"d"}
         and normal["cases"]==[
             {"when":"q==e","destination_write":"d","RAX":"q (equal to e)","ZF":1},
             {"when":"q!=e","destination_write":"q","RAX":"q","ZF":0}],
         "written normal full-u64 event cases, not execution")
    ep=tail["explicit_premises"];te=contract["tail_entry"]
    need(ep["entry_text_offset"]==te["text_offset"]==19816 and ep["frame_allocation_bytes"]==1712
         and ep["complete_activation_half_open"]==contract["environment"]["f11_stack"]["complete_activation_half_open"]==[-1712,16],
         "f11 complete activation, not inherited f12 stack size")
    need(te["RAX"]=="q" and te["RBP"]=="P" and te["RSP"]=="P-1712"
         and te["arithmetic_flags"]=={f:"UNKNOWN" for f in ("CF","PF","AF","ZF","SF","OF")},
         "conditional normal event bridge supplies q and forgets all flags")
    need([(x["offset"],x["bytes"]) for x in te["private_qwords"]]==[(-1040,8),(-8,8),(0,8),(8,8)]
         and [(x["offset"],x["bytes"]) for x in ep["private_qwords"]]==[(-1040,8),(-8,8),(0,8),(8,8)],
         "expected word and every required saved control are explicitly preserved")
    need(tail["original_data_evidence"]["complete_contract_environment_preserved"]==contract["environment"]
         and tail["original_data_evidence"]["normal_fence_limits_preserved"]==contract["normal_mfence"]
         and tri(tail["original_data_evidence"]["primitive_contract"])==tri(FIXED["tail_interface"])
         and tail["original_data_evidence"]["preceding_LOCK_record_bound_not_transferred"]==index[19811],
         "complete actual tail environment and exact untransferred primitive")
    need(tail["original_data_evidence"]["no_pre_LOCK_proof_is_adopted"] is True
         and tail["scope"]["pre_LOCK_value_relation_adopted"] is False,
         "historical tail has no retroactive preproof claim")
    need(tail_peer["source_declarations"]==70 and tail_peer["raw_instructions"]==27
         and tail_peer["raw_bytes"]==146 and tail_peer["edges"]==28,
         "independently saved actual tail relation covers the same complete source/data")
    primitive_bridge={"classification":"conditional composition using a separately fixed written ISA assumption",
        "instruction":19811,"raw_hex":"f0480fb10a","normal_next":19816,
        "pre":{"RDX":a,"RAX":e,"RCX":d,"RBP":saved["RBP"],"RSP":saved["RSP"],
               "persistent_frame_and_controls":saved},
        "symbol_binding":{"a":a,"e":e,"d":d,"q":"arbitrary u64 old value at this particular normal event"},
        "post":{"RAX":["variable64","q"],"RBP":"P","RSP":"P-1712",
                "expected_at_minus_1040":"e under the same explicit structural binding",
                "saved_out_minus_8_saved_BP_0_incoming_RET_8":"unchanged only under physical nonaliasing and private noninterference",
                "arithmetic_flags":{f:"UNKNOWN" for f in ("CF","PF","AF","ZF","SF","OF")}},
        "normal_cases":normal["cases"],"normal_primitive_contract":normal,
        "f11_explicit_environment":contract["environment"],
        "physical_conditions_are_not_discharged_by_saved_bytes":True,"hardware_or_target_execution":False}
    return entry,primitive_bridge,contract

def saved_tail_returns(proof,tail,contract,index,successors,blocks):
    rel=tail["conditional_relation"]
    need(rel["domain"]=="All q,e in unsigned 64-bit bit patterns; two complementary equality classes."
         and rel["partition_exhaustiveness"]=="q=e or q!=e; no numeric sample representatives are used.",
         "unrestricted u64 equality partition")
    st=rel["source_tail"]
    need(st["primitive_line"]==blocks["compensate"]["operations"][11]["raw"]
         and st["comparison_line"]==blocks["compensate"]["operations"][12]["raw"]
         and st["source_Q_instantiated_only_under_normal_primitive_premise"]=="q",
         "same source Q/event result and source equality")
    need(blocks["compensate"]["terminator"]=={"kind":"branch","value":"match",
          "yes":{"target":"success","args":[]},"no":{"target":"stale","args":[]}},
         "complete source event-result branch")
    need(rel["CAS_flags_consumed"] is False and rel["CAS_flags_at_entry"]==
         {f:"UNKNOWN" for f in ("AF","CF","OF","PF","SF","ZF")}, "no source branch uses inherited event flags")
    source_return_expect=[("q == e","success",0,[19879],19921,-1104,19892,19913),
                          ("q != e","stale",66,[],20001,-1136,19972,19993)]
    need(len(rel["routes"])==2 and len(contract["f11_composition"]["expected_tail_routes"])==2,
         "both complementary event-result classes")
    seen=set();joined=[]
    for route,spec,written in zip(rel["routes"],source_return_expect,contract["f11_composition"]["expected_tail_routes"]):
        partition,block,n,fences,ret,result_slot,result_store,output_store=spec
        need((route["partition"],route["source_block"],route["source_return_constant"],route["normal_fences"])
             ==(partition,block,n,fences), "fixed actual tail route")
        need(written["normal_return"]==n and written["required_fences"]==fences
             and written["RET"]==ret and written["source_result_slot"]==result_slot,
             "same written conditional tail route")
        operations=blocks[block]["operations"]
        constants=[op for op in operations if op["op"]=="const"]
        need(len(constants)==1 and parse(constants[0]["attributes"].encode())=={"value":n}
             and blocks[block]["terminator"]=={"kind":"ret","value":constants[0]["name"]},
             "source full return constant")
        need(sum(op["op"]=="x86.fence.mfence" for op in operations)==len(fences),
             "source retains the exact fence route")
        trace=route["trace"]
        need(trace[0]["offset"]==19816 and trace[-1]["offset"]==ret
             and type(route["instructions_on_path"]) is int and route["instructions_on_path"]==len(trace),
             "whole saved tail trace endpoints")
        for i,step in enumerate(trace):
            a=step["offset"];seen.add(a)
            need(step["raw_hex"]==index[a]["raw_hex"] and step["op"]==index[a]["mnemonic"],
                 "each saved tail path uses the exact complete raw instruction")
            next_at=trace[i+1]["offset"] if i+1<len(trace) else "return"
            need(next_at in successors[a] and step["next"]==next_at, "every actual tail path edge is in full raw graph")
        ts={x["offset"]:x for x in trace}
        need(ts[19816]["memory_writes"]==[{"region":"private_activation","offset":-1072,"bytes":8,"value":["variable64","q"]}],
             "normal event old value saved as source seen")
        need(ts[19830]["memory_reads"]==[{"region":"private_activation","offset":-1040,"bytes":8,
              "value":["variable64","e"],"writer":"preserved_postprimitive_premise"}],
             "tail comparison reloads the same preserved expected word")
        need(ts[19840]["flags_read"]==[{"flag":"ZF","value":["eq64",["variable64","q"],["variable64","e"]],"writer":19837}]
             and ts[19863]["flags_read"]==[{"flag":"ZF","value":["not",["eq64",["variable64","q"],["variable64","e"]]],"writer":19860}],
             "both tail branches use freshly defined equality/test flags")
        need(ts[19846]["memory_writes"]==[{"region":"private_activation","offset":-1088,"bytes":8,
              "value":["boolean_word",64,["eq64",["variable64","q"],["variable64","e"]]]}],
             "SETE plus MOVZX normalized complete 64-bit boolean")
        need(route["returned"]=={"caller_BP":["variable64","saved_caller_BP"],
             "post_RET_RSP":["frame_address","P",16],"ret_offset":ret,"return_pc":["variable64","saved_return_PC"]},
             "normal LEAVE and RET restore both saved controls and full stack pointer")
        output={"region":"external_result","offset":output_store,"bytes":8,"value":["constant",64,n],
                "pointer":["symbolic_pointer","saved_output"],"physical_nonaliasing_is_explicit_premise":True}
        need(route["output_write"]==output and ts[output_store]["memory_writes"]==[output]
             and ts[result_store]["memory_writes"]==[
               {"region":"private_activation","offset":result_slot,"bytes":8,"value":["constant",64,n]}],
             "whole declared qword result is written exactly on the corresponding return route")
        for off,value in ((-8,["symbolic_pointer","saved_output"]),(0,["variable64","saved_caller_BP"]),(8,["variable64","saved_return_PC"])):
            reads=[w for ev in trace for w in ev["memory_reads"] if w["offset"]==off]
            need(len(reads)==1 and reads[0]["bytes"]==8 and reads[0]["value"]==value,
                 "every saved output/control qword is completely read on each normal return")
        need(route["no_shared_value_at_return_is_inferred"] is True
             and route["no_return_is_asserted_if_fence_or_epilogue_fails"] is True,
             "normal-return and shared-history limitations retained")
        if fences:
            need(ts[19879]["raw_hex"]=="0faef0" and ts[19879]["normal_MFENCE_completion_is_a_premise"] is True
                 and ts[19879]["physical_ordering_or_shared_value_at_return_proved"] is False,
                 "success returns zero only after normal retained MFENCE")
        else:
            need(all(step["op"]!="mfence" for step in trace), "stale route contains no fence")
        joined.append({"partition":partition,"source_block":block,"normal_return":n,
                       "normal_fences_required":fences,"normal_RET":ret,"full_saved_trace_identity":data_id(trace),
                       "output_write":output,"restored_controls":route["returned"],
                       "shared_cell_at_return":"unconstrained; q denotes only the normal event",
                       "if_any_later_instruction_faults":"no normal return or automatic rollback claimed"})
    need(seen==set(rel["complete_instruction_coverage"])
         =={r["text_offset"] for r in tail["instructions"]}, "all twenty-seven tail instructions represented")
    invalid=[]
    for path in proof["entry_relation"]["entry_to_terminal_paths"]:
        if path["kind"]!="ret":continue
        need(eq_const(path["source_value"],65) and path["source_value"]==path["machine_result_qword"]
             and path["atomic_operations"]==path["fence_operations"]==0
             and path["original_RBP_RSP_and_return_address_restored"] is True, "invalid65 stays wholly before event")
        invalid.append({"route":path["route"],"entry_condition":path["condition"],
                        "normal_return":65,"original_saved_path_identity":data_id(path),
                        "atomic_events":0,"source_fences":0})
    need(len(invalid)==2, "two separately bound invalid return routes")
    return {"invalid_65_paths":invalid,"normal_event_tail_paths":joined,
            "event_value_domain":"all 2^64 old-value bit patterns; partitioned symbolically by equality with e",
            "no_event_q_is_equated_to_function_entry_memory_or_before_argument":True,
            "ordinary_return_set_under_all_stated_normal_and_noninterference_premises":[0,65,66],
            "no_guarantee_of_termination_or_normal_completion_without_the_premises":True}

def require_complete_premises(given,original):
    need(type(given) is list and len(given)==11 and given==original,
         "all eleven original sufficient premises must remain verbatim and ordered")

def require_bridge_frame(saved,a,e,d):
    need(saved["RBP"]==ptr("frame") and saved["RSP"]==ptr("frame",-1712), "complete live f11 frame")
    table={"address_cell":(-816,a),"expected_cell":(-1040,e),"desired_cell":(-1056,d),
           "saved_output_pointer":(-8,ptr("output")),"saved_RBP":(0,ptr("caller_bp")),
           "incoming_return_address":(8,ptr("return_ip"))}
    for key,(off,value) in table.items():
        need(saved[key]=={"address":ptr("frame",off),"value":value},
             "exact whole preserved boundary cell "+key)
    need(saved["no_external_output_write"] is True and saved["no_prospective_atomic_target_access"] is True,
         "event is a preinstruction boundary")

def new_saved_data_refusals(proof,reader,tail,flags,index,successors,cut):
    checks=[]
    event=one(proof["entry_relation"]["entry_to_terminal_paths"],lambda p:p["kind"]=="atomic_boundary","one control event")
    a,e,d=event["source_arguments"]
    def reject(name,fn):
        try:fn()
        except Refusal as exc:checks.append({"name":name,"status":"REJECT","reason":str(exc)})
        else:raise Refusal("new saved-data negative control accepted: "+name)
    state=parse(dump(event["preserved_frame_and_control"]))
    state["expected_cell"]["address"]["offset"]=-1056
    reject("replace preserved expected cell with desired cell",lambda:require_bridge_frame(state,a,e,d))
    state=parse(dump(event["preserved_frame_and_control"]))
    state["incoming_return_address"]["address"]["offset"]=0
    reject("collapse incoming RET onto saved BP",lambda:require_bridge_frame(state,a,e,d))
    reject("omit original strong noninterference premise",
           lambda:require_complete_premises(proof["preconditions"][:5]+proof["preconditions"][6:],proof["preconditions"]))
    bad_tail=parse(dump(tail))
    bad_tail["instructions"]=[x for x in bad_tail["instructions"] if x["text_offset"]!=19879]
    reject("omit retained success MFENCE from full raw partition",
           lambda:full_graph_partition(proof,reader,bad_tail,flags,index,successors,cut))
    bad_flags=parse(dump(flags))
    c=one(bad_flags["function"]["consumers"],lambda x:x["offset"]==19840 and x["flag"]=="ZF","one postevent consumer")
    c["exact_writer_offsets"]=[19811]
    reject("claim postevent SETE reads CAS flags",
           lambda:flags_saved_join(proof,reader,tail,bad_flags,index))
    need(len(checks)==5 and all(x["status"]=="REJECT" for x in checks), "all five finite saved-data refusals")
    return {"count":5,"cases":checks,"scope":"Mutated saved JSON relations only; no original producer, target, flags solver or instruction engine is called."}

def compose_saved_data(raw):
    proof=parse(raw["proof"])
    decoder=parse(raw["decoder"])
    reader=parse(raw["reader"])
    shifts=parse(raw["shifts"])
    tail=parse(raw["tail"])
    flags=parse(raw["flags"])
    tail_peer=parse(raw["tail_peer"])
    origins=whole_saved_origins(raw,proof,decoder,reader,shifts,tail,flags,tail_peer)
    blocks,slots,source=source_join(raw,proof)
    require_complete_premises(reader["source"]["original_preconditions"],proof["preconditions"])
    index,successors,cut,raw_join=raw_graph_join(raw,proof,decoder)
    complete=full_graph_partition(proof,reader,tail,flags,index,successors,cut)
    flag_join=flags_saved_join(proof,reader,tail,flags,index)
    shift_join=saved_shift_alignment_join(raw,proof,reader,shifts,decoder,index,slots)
    entry,bridge,contract=boundary_primitive_tail_join(raw,proof,reader,tail,tail_peer,index,blocks,slots)
    event=entry["entry_boundary"]
    require_bridge_frame(event["preserved_frame_and_control"],*event["source_arguments"])
    footprint=ordinary_write_footprint(proof,tail,index,reader)
    returns=saved_tail_returns(proof,tail,contract,index,successors,blocks)
    controls=new_saved_data_refusals(proof,reader,tail,flags,index,successors,cut)
    parent={
      "classification":"Additional enclosing-caller obligation; not discharged by this f11 saved-data composition.",
      "if_enclosing_f10_RBP_is_P":"At its call, parent RSP=P-1808; ordinary CALL and f11 PUSH give f11 RBP=P-1824.",
      "conditional_f11_activation_translation":{"f11_relative":[-1712,16],"f10_relative":[-3536,-1808]},
      "entire_live_f10_parent_half_open":[-1808,16],
      "required_physical_nonaliasing":[
        "S is physically disjoint from the entire live f10 parent [-1808,16), including unrelated locals, saved output pointer, saved BP and incoming RET.",
        "S is also physically disjoint from the complete child activation, code, outer argument/result regions and all other proof-owned private cells.",
        "The child's ordinary writes are confined to its activation and the one declared output qword. The enclosing caller must bind that qword to its admitted result region and allow exactly that result write.",
        "The complete parent and all unmodified argument/output/code regions remain stable except for the explicitly admitted result write; no unmodeled callee or asynchronous writes occur.",
        "Different virtual addresses or nonoverlapping numerical offsets alone establish no physical isolation."
      ],
      "caller_entry_argument_values_or_callsite_machine_relation_adopted":False,
      "full_f10_refinement_or_runtime_admission":False}
    return {"schema":"heptakernel.f11-complete-conditional-saved-composition.v1",
      "status":STATUS,"evidence_level":"Whole saved-data identities, structural relations and an explicit written normal-ISA assumption; no new CPU or hardware validation.",
      "all_fixed_inputs":{k:tri(v) for k,v in FIXED.items()},
      "bound_original_results":origins,"complete_source":source,"raw_data_join":raw_join,
      "complete_function_partition":complete,"entry_to_preinstruction":entry,
      "six_shift_and_separate_alignment_join":shift_join,"complete_CF_ZF_saved_join":flag_join,
      "normal_primitive_bridge":bridge,"ordinary_write_footprint":footprint,"normal_return_composition":returns,
      "unchanged_original_eleven_preconditions":proof["preconditions"],
      "tail_original_explicit_premises":tail["explicit_premises"],
      "full_f11_normal_environment":contract["environment"],
      "original_strong_noninterference_not_weakened_by_permissive_primitive_history":True,
      "interpretation_of_combined_premises":"All original eleven premises remain a conjunction with the tail/normal-primitive premises. The primitive's ability to describe other histories does not remove the original restrictions on interference.",
      "additional_enclosing_f10_obligation":parent,
      "written_primitive_history_preserved":{"paper":tri(FIXED["primitive"]),
        "paper_status":parse(raw["primitive"])["status"],"f11_interface":tri(FIXED["tail_interface"]),
        "f11_interface_status":contract["status"],"historical_source_only_fields_not_rewritten":True},
      "new_metadata_refusals":controls,
      "scope":{"new_saved_data_composition_only":True,"earlier_proof_decoder_flags_or_reader_invocations":0,
        "old_semantic_controls_reexecuted":0,"compiler_calls":0,"target_CPU_or_emulator_calls":0,
        "object_loads":0,"guest_calls":0,"ref_updates":0,
        "physical_mappings_permissions_memory_types_or_nonaliasing_qualified":False,
        "hardware_atomicity_or_fence_ordering_observed":False,"unconditional_f11_correctness":False,
        "f10_full_caller_or_scheduler_qualified":False,"whole_Linux_qualified":False},
      "remaining_obligations":[
        "Actual satisfaction of every original and added normal-access, noninterference, physical separation, code/lifetime and control premise.",
        "Independent source and actual-data review of this new composition; a successful process alone does not prove its implementation.",
        "Enclosing f10 argument/call/result and complete parent-frame preservation under the additional stated contract.",
        "Faults, IRQ/preemption, reentrancy, CET shadow-stack, transactional execution, full SMP protocol behavior and runtime admission remain outside scope.",
        "No fixed shared-cell value at return, lock ownership until return, automatic rollback, termination, scheduling or full-kernel claim follows."
      ],
      "requires_successful_external_terminal_complete_streams_and_no_failure_marker":True}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-sha256",required=True)
    args=parser.parse_args()
    before={};after={};raw={};first_error=None;failure_detail=None;result=None;created=False
    started=time.monotonic_ns()
    try:
        need(sys.implementation.name=="cpython" and sys.platform=="linux" and __debug__,
             "CPython Linux unoptimized data checker")
        need(sys.flags.isolated==1 and sys.flags.ignore_environment==1 and sys.flags.no_site==1
             and sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0,
             "isolated -I -S -B exact entry flags")
        need(re.fullmatch(r"[0-9a-f]{64}",args.self_sha256) is not None, "explicit complete method SHA256")
        resource.setrlimit(resource.RLIMIT_AS,(1536*1024*1024,1536*1024*1024))
        resource.setrlimit(resource.RLIMIT_CPU,(45,45))
        resource.setrlimit(resource.RLIMIT_FSIZE,(8*1024*1024,8*1024*1024))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
        os.umask(0o077)
        selfpath=BASE/"join_f11_conditional_v2.py"
        need(Path(__file__).absolute()==selfpath, "fixed new method path")
        plain_parents(selfpath)
        initial=selfpath.lstat()
        need(stat.S_ISREG(initial.st_mode) and stat.S_IMODE(initial.st_mode)==0o600
             and 0<initial.st_size<256*1024, "bounded fixed source file")
        fd=os.open(selfpath,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            need(stat_data(os.fstat(fd))==stat_data(initial),"opened self is the checked source")
            parts=[];total=0
            while True:
                chunk=os.read(fd,min(65536,256*1024+1-total))
                if not chunk:break
                total+=len(chunk);need(total<=256*1024,"bounded whole source read");parts.append(chunk)
            selfraw=b"".join(parts)
            need(stat_data(os.fstat(fd))==stat_data(initial),"stable source descriptor")
        finally:
            os.close(fd)
        selfid=identity(selfraw)
        need(selfid["sha256"]==args.self_sha256 and stat_data(initial)==stat_data(selfpath.lstat()),
             "whole self SHA and initial stable read")
        selfraw,before["new_method"]=read_whole(selfpath,selfid)
        need(sum(p["bytes"] for p in FIXED.values())+len(selfraw)<=MAX_TOTAL and len(FIXED)==41,
             "bounded aggregate complete input set")
        for role,pin in FIXED.items():
            raw[role],before[role]=read_whole(pin["path"],pin)
        need(not OUTPUT.exists() and not OUTPUT.is_symlink(), "exclusive new output directory")
        OUTPUT.mkdir(mode=0o700);created=True
        need(stat.S_IMODE(OUTPUT.lstat().st_mode)==0o700 and list(OUTPUT.iterdir())==[],
             "fresh private output directory")
        result=compose_saved_data(raw)
    except BaseException as exc:
        first_error={"type":type(exc).__name__,"message":str(exc)}
        failure_detail=traceback.format_exc()
    try:
        for role,item in before.items():
            path=item["path"];expected=tri(item)
            try:
                _,readback=read_whole(path,expected)
                need(readback==item,"whole input stat/bytes changed after data check: "+role)
                after[role]={"equal":True,"before":item,"after":readback}
            except BaseException as exc:
                after[role]={"equal":False,"before":item,"type":type(exc).__name__,"message":str(exc)}
                if first_error is None:
                    first_error={"type":type(exc).__name__,"message":str(exc)}
                    failure_detail=traceback.format_exc()
        complete=len(before)==len(after)==42 and all(x["equal"] is True for x in after.values())
        if first_error is None:
            need(complete and result is not None,"all forty-one inputs plus method complete postreads")
            result["new_method"]=tri(before["new_method"])
            result["complete_postreads_equal"]=True
            result["whole_input_and_method_receipts"]=after
            result["elapsed_ns"]=time.monotonic_ns()-started
            report_raw=dump(result)
            rid=write_new(OUTPUT/"f11-composition.json",report_raw)
            need(set(p.name for p in OUTPUT.iterdir())=={"f11-composition.json"}, "only whole composition report in success output")
            summary={"schema":"heptakernel.f11-conditional-composition-summary.v1","status":STATUS,
                "report":rid,"original_preproof":"95fb61","original_shift_join":"d02776",
                "original_tail":"2dfbdd","original_tail_independent_reader":"5b4ddc",
                "original_flags":"f8827f","original_saved_pre_reader":"65ac59",
                "instructions":334,"bytes":1919,"CFG_edges":344,"pre_transferred":306,
                "written_primitive_only":1,"tail_instructions":27,"invalid_routes":2,
                "normal_event_routes":1,"tail_equality_partitions":2,
                "CF_ZF_path_reads":63,"CF_ZF_site_flag_pairs":25,
                "new_refusal_controls":5,"whole_postreads":42,"complete_postreads_equal":True,
                "old_author_or_decoder_calls":0,"target_execution":0}
            sys.stdout.buffer.write(dump(summary));sys.stdout.buffer.flush()
            return 0
    except BaseException as exc:
        if first_error is None:
            first_error={"type":type(exc).__name__,"message":str(exc)}
            failure_detail=traceback.format_exc()
    failure={"schema":"heptakernel.f11-conditional-composition-failure.v1","status":"FAIL",
             "first_error":first_error,"complete_error":failure_detail,"before":before,"after":after,
             "expected_whole_postreads":42,"actually_started_whole_reads":len(before),
             "all_expected_postreads_completed_equal":len(after)==42 and all(x["equal"] for x in after.values()),
             "missing_or_unreached_roles":sorted((set(FIXED)|{"new_method"})-set(before)),
             "success_report_if_present_is_invalid":True,"old_author_decoder_target_calls":0}
    if created:
        try:write_new(OUTPUT/"failure.json",dump(failure))
        except BaseException as exc:
            failure["failure_marker_write_error"]={"type":type(exc).__name__,"message":str(exc)}
    sys.stderr.buffer.write(dump(failure));sys.stderr.buffer.flush()
    return 1

if __name__=="__main__":
    raise SystemExit(main())
