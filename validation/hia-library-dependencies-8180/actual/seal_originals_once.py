#!/usr/bin/python3.13
"""Preserve already observed ordinary dependency outputs; never run a subject."""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import stat
import sys
import tarfile
import traceback

ROOT = Path("/tmp/heptakernel-hia-library-dependencies-8180-01")
CAPTURE = Path("/tmp/heptakernel-hia-library-dependencies-actual-custody-8180-01")
EXPECTED = json.loads(r'''[
  {
    "relative_path": "exact-execution-request.json",
    "bytes": 7195,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "f5db88a7affdbdf3e9ec728f4abc8c47c08dcdad1e253323069b72a6ab9c066e",
    "git_blob": "b378379c715695b5c84f2ccf58e9503e1def9e14"
  },
  {
    "relative_path": "fixture-objects.json",
    "bytes": 22353,
    "mode": 384,
    "allocated_bytes": 24576,
    "sha256": "13a7f6511647cb0034bde521d0e2de823b054709b57de172cef97df97f2c38db",
    "git_blob": "43f605fbc4ae0b0d008b276a2aaf55f52aec9afd"
  },
  {
    "relative_path": "fixture-output-01/report.json",
    "bytes": 13978,
    "mode": 420,
    "allocated_bytes": 16384,
    "sha256": "f4949884c7fc9c42782953c50310c55d10e539ebcfd37859368355eac87d5396",
    "git_blob": "cf05f17ce4fede3b791b0bf4697494770b00637f"
  },
  {
    "relative_path": "fixture_once.py",
    "bytes": 23804,
    "mode": 384,
    "allocated_bytes": 24576,
    "sha256": "5ad71fa434f169d8554509398139ed33e1456b85698c38517caa8fb0eb96f2d5",
    "git_blob": "2d5bd0de1684e3db94516813f909dbc1f5351f82"
  },
  {
    "relative_path": "legacy-manifest.json",
    "bytes": 13321,
    "mode": 384,
    "allocated_bytes": 16384,
    "sha256": "662ec5f3fc8a9ce381331ce5c000a04b7985c2fe34e4891b2b060e45d448c59d",
    "git_blob": "a69a294c10793c59bdd63e6cbf0e22ba8abe9053"
  },
  {
    "relative_path": "ordinary-output-01/bitrev/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitrev/compile-1.stdout",
    "bytes": 4456,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "91a96084eb7ba4c85d85566344b44632f5567190421cc0725ec803603d26ba7f",
    "git_blob": "fc42def1b39910329950cc059416bdd0f36a6733"
  },
  {
    "relative_path": "ordinary-output-01/bitrev/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitrev/compile-2.stdout",
    "bytes": 4456,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "91a96084eb7ba4c85d85566344b44632f5567190421cc0725ec803603d26ba7f",
    "git_blob": "fc42def1b39910329950cc059416bdd0f36a6733"
  },
  {
    "relative_path": "ordinary-output-01/bitrev/source.hepta.in",
    "bytes": 4089,
    "mode": 256,
    "allocated_bytes": 4096,
    "sha256": "74eb78bf9c5b007357608e3d8815212ff6f5c52fc54e9a2a88227522fb472e38",
    "git_blob": "8a0fc3ca2e3424d8fa436c41dce4eac5625d166e"
  },
  {
    "relative_path": "ordinary-output-01/compiler",
    "bytes": 810457,
    "mode": 320,
    "allocated_bytes": 811008,
    "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
    "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f"
  },
  {
    "relative_path": "ordinary-output-01/crc32/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/crc32/compile-1.stdout",
    "bytes": 6560,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "819eb3c0d663a8ef9814a70fa8821d9097d5e27dc09f576f59a9c58237455c6a",
    "git_blob": "10c698d1537477db66e40cae7cbe7c9128d14536"
  },
  {
    "relative_path": "ordinary-output-01/crc32/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/crc32/compile-2.stdout",
    "bytes": 6560,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "819eb3c0d663a8ef9814a70fa8821d9097d5e27dc09f576f59a9c58237455c6a",
    "git_blob": "10c698d1537477db66e40cae7cbe7c9128d14536"
  },
  {
    "relative_path": "ordinary-output-01/crc32/source.hepta.in",
    "bytes": 5377,
    "mode": 256,
    "allocated_bytes": 8192,
    "sha256": "3443d5c27a9be9cc9849014817e30c4b67a2f444fcdf210f0df612209a710879",
    "git_blob": "903b326501883a108d1eceaa1b0b2057e3a6cd65"
  },
  {
    "relative_path": "ordinary-output-01/ether-crc/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/ether-crc/compile-1.stdout",
    "bytes": 2696,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "61fa8904a952b2541eb609ef9aac619eed5b16c9b4a32e38f75c02ca5abe886e",
    "git_blob": "5eac2363de12ea75dd65c4893cae4f6029013f83"
  },
  {
    "relative_path": "ordinary-output-01/ether-crc/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/ether-crc/compile-2.stdout",
    "bytes": 2696,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "61fa8904a952b2541eb609ef9aac619eed5b16c9b4a32e38f75c02ca5abe886e",
    "git_blob": "5eac2363de12ea75dd65c4893cae4f6029013f83"
  },
  {
    "relative_path": "ordinary-output-01/ether-crc/source.hepta.in",
    "bytes": 773,
    "mode": 256,
    "allocated_bytes": 4096,
    "sha256": "d761527356891974b4b438f43e0b0139f8a154263b89ba964211003b10eb6c4b",
    "git_blob": "f29cd2a3390b317ab1687897eb4db1b1b507eaea"
  },
  {
    "relative_path": "ordinary-output-01/manifest.json",
    "bytes": 16096,
    "mode": 384,
    "allocated_bytes": 16384,
    "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
    "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
  },
  {
    "relative_path": "ordinary-output-01/objects/bitrev.o",
    "bytes": 4456,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "91a96084eb7ba4c85d85566344b44632f5567190421cc0725ec803603d26ba7f",
    "git_blob": "fc42def1b39910329950cc059416bdd0f36a6733"
  },
  {
    "relative_path": "ordinary-output-01/objects/crc32.o",
    "bytes": 6560,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "819eb3c0d663a8ef9814a70fa8821d9097d5e27dc09f576f59a9c58237455c6a",
    "git_blob": "10c698d1537477db66e40cae7cbe7c9128d14536"
  },
  {
    "relative_path": "ordinary-output-01/objects/ether-crc.o",
    "bytes": 2696,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "61fa8904a952b2541eb609ef9aac619eed5b16c9b4a32e38f75c02ca5abe886e",
    "git_blob": "5eac2363de12ea75dd65c4893cae4f6029013f83"
  },
  {
    "relative_path": "ordinary-output-01/report.json",
    "bytes": 19399,
    "mode": 384,
    "allocated_bytes": 20480,
    "sha256": "c907f7d8763f45947f6ec7cd5a06ac5df66b271c1721b7d5a5378bf54d534c35",
    "git_blob": "de3f1dabf7a1a7ea0e96f1879b004b7288582c49"
  },
  {
    "relative_path": "preflight_inputs.py",
    "bytes": 16979,
    "mode": 384,
    "allocated_bytes": 20480,
    "sha256": "6a0dd4493e5e6b0c873947ea2949517c374faa10f0daf578dfdacdda0ad80228",
    "git_blob": "12205ad7d4a66c67415dd6495f56622c504ba5c7"
  },
  {
    "relative_path": "repo/compatibility/hia-library-components.json",
    "bytes": 16096,
    "mode": 384,
    "allocated_bytes": 16384,
    "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
    "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
  },
  {
    "relative_path": "repo/docs/build.md",
    "bytes": 62812,
    "mode": 384,
    "allocated_bytes": 65536,
    "sha256": "254f8e15558512c285a93da34fe0f483e68dcd60f8edf43ad6bd2d86b2be6891",
    "git_blob": "66295a0124293f5ad0a51fdea4bc2e369f636b9d"
  },
  {
    "relative_path": "repo/src/linux_bitmap_and_inplace_words.hepta.in",
    "bytes": 7942,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "404ab526651838d5350e7ec1a7bc42299d4d5f766a03b7e4e56d98eac5d266ad",
    "git_blob": "e462609f2e8eadbbfe43dd5d2a59b08f13d60e8e"
  },
  {
    "relative_path": "repo/src/linux_bitrev.hepta.in",
    "bytes": 4089,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "74eb78bf9c5b007357608e3d8815212ff6f5c52fc54e9a2a88227522fb472e38",
    "git_blob": "8a0fc3ca2e3424d8fa436c41dce4eac5625d166e"
  },
  {
    "relative_path": "repo/src/linux_crc16.hepta.in",
    "bytes": 2509,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "64cb0525ace238d031a77b7ffda2900d8bd359d19ad4aa749f36d483452da6d2",
    "git_blob": "43628d89bd87cff7e8ffb2952f02c82c25840e01"
  },
  {
    "relative_path": "repo/src/linux_crc32.hepta.in",
    "bytes": 5377,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "3443d5c27a9be9cc9849014817e30c4b67a2f444fcdf210f0df612209a710879",
    "git_blob": "903b326501883a108d1eceaa1b0b2057e3a6cd65"
  },
  {
    "relative_path": "repo/src/linux_ether_crc.hepta.in",
    "bytes": 773,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "d761527356891974b4b438f43e0b0139f8a154263b89ba964211003b10eb6c4b",
    "git_blob": "f29cd2a3390b317ab1687897eb4db1b1b507eaea"
  },
  {
    "relative_path": "repo/src/linux_gcd.hepta.in",
    "bytes": 3669,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "c0b059d785cfc1add296372b3e4ea7bf28b380e701576074171e82559e2e547c",
    "git_blob": "9836c7fd0bf6ccd48cb4071b5365da450f847d87"
  },
  {
    "relative_path": "repo/src/linux_int_sqrt.hepta.in",
    "bytes": 2877,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "fc43747fd637802644ba1d558110195a57a8bc4801dc27dce0d0cc7f554af14b",
    "git_blob": "83a2b8935219c06c846d42b9895727f15c524522"
  },
  {
    "relative_path": "repo/src/linux_lcm.hepta.in",
    "bytes": 5039,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "3f45fa31bf11c277c1c39d67d811ab6b35689524c227b0299c4b2fcb87cfb8d2",
    "git_blob": "d610dd8ee249b2b5f518012256dddf6c44e82e13"
  },
  {
    "relative_path": "repo/src/linux_rational_best_approximation.hepta.in",
    "bytes": 6658,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "54d853cbf0d334c9647e181126ba62e9f6e2857c3a0808753837fe08cdd9ab07",
    "git_blob": "86e4e0be560bbb6692822db58837d0d1b20593d2"
  },
  {
    "relative_path": "repo/src/linux_sw_hweight.hepta.in",
    "bytes": 4691,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "051651e84a067ef546295e07ef6b11ef98ecd778b3b02fa86ce9abff9398f5df",
    "git_blob": "2fc055f0af984da347679e5cfc4051e595670785"
  },
  {
    "relative_path": "repo/tools/build_hia_libraries.py",
    "bytes": 33005,
    "mode": 384,
    "allocated_bytes": 36864,
    "sha256": "1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3",
    "git_blob": "f05bf5a2bccbce061ad0dbe4134c93f652534123"
  },
  {
    "relative_path": "repo/tools/hia_libraries.mk",
    "bytes": 868,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "08bce92724757a4d33957533f49191ed37601a2547e5656ec7f427cff7c58580",
    "git_blob": "e32278b6006bb5805ef80b2fb36bc47e80df30c9"
  },
  {
    "relative_path": "restored-preflight-report.json",
    "bytes": 13048,
    "mode": 384,
    "allocated_bytes": 16384,
    "sha256": "1aac31edb478acd9090baafb0eaa2b8f121c31ea2be6a2b022f7f3681708eaef",
    "git_blob": "b40484a9e042074f1bd3df03dc3715bbe2a728c9"
  },
  {
    "relative_path": "source-inputs.json",
    "bytes": 7441,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "811dfe3177201e441b850a72c8336a1c270f82b298feb0651d4e63417ccfd366",
    "git_blob": "1f668aff56b2b77aaf4de4a3695ba62ed6113151"
  },
  {
    "relative_path": "source-ready.json",
    "bytes": 10673,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "e5199ce17242fcb237b251ad453958efd85bd6e15a4380a1c77f3f3ccea31b78",
    "git_blob": "571d6767db01caea37899ad56150fb169669d92c"
  },
  {
    "relative_path": "source-stage-start.json",
    "bytes": 5201,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "4b95e3ef6d4acff6056bae7c4d6a81ddbb43aaab1122987f27a9317f35f927c9",
    "git_blob": "cc6bc90baac542671f2e416e7cf225960b9acd50"
  }
]''')
OLD_INPUT_PATHS = json.loads(r'''[
  "exact-execution-request.json",
  "fixture-objects.json",
  "fixture_once.py",
  "legacy-manifest.json",
  "preflight_inputs.py",
  "repo/compatibility/hia-library-components.json",
  "repo/docs/build.md",
  "repo/src/linux_bitmap_and_inplace_words.hepta.in",
  "repo/src/linux_bitrev.hepta.in",
  "repo/src/linux_crc16.hepta.in",
  "repo/src/linux_crc32.hepta.in",
  "repo/src/linux_ether_crc.hepta.in",
  "repo/src/linux_gcd.hepta.in",
  "repo/src/linux_int_sqrt.hepta.in",
  "repo/src/linux_lcm.hepta.in",
  "repo/src/linux_rational_best_approximation.hepta.in",
  "repo/src/linux_sw_hweight.hepta.in",
  "repo/tools/build_hia_libraries.py",
  "repo/tools/hia_libraries.mk",
  "restored-preflight-report.json",
  "source-inputs.json",
  "source-ready.json",
  "source-stage-start.json"
]''')
EXPECTED_TOOLS = json.loads(r'''[
  {
    "allocated_bytes": 6836224,
    "bytes": 6832784,
    "git_blob": "ee8afb83ea219b70c13b3ac69c4df11498b05fea",
    "mode": 493,
    "path": "/usr/bin/python3.13",
    "requested_path": "/usr/bin/python3.13",
    "role": "python",
    "sha256": "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9"
  },
  {
    "allocated_bytes": 278528,
    "bytes": 278448,
    "git_blob": "01f9a02f178d5c322576bbeb14f27d1ac7e978aa",
    "mode": 493,
    "path": "/usr/bin/make",
    "requested_path": "/usr/bin/make",
    "role": "make",
    "sha256": "8a229baf64671988cfb5af43ba3070c6ce7214cf32bcf96155115559d1466fa7"
  },
  {
    "allocated_bytes": 1298432,
    "bytes": 1298416,
    "git_blob": "f486ce392509734fbb14849290d2e397c380ff54",
    "mode": 493,
    "path": "/usr/bin/bash",
    "requested_path": "/usr/bin/bash",
    "role": "bash",
    "sha256": "223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f"
  },
  {
    "allocated_bytes": 131072,
    "bytes": 129736,
    "git_blob": "965067be6aaf758adf88a3ff5539f41b25770579",
    "mode": 493,
    "path": "/usr/bin/dash",
    "requested_path": "/bin/sh",
    "role": "make_shell",
    "sha256": "a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7"
  },
  {
    "allocated_bytes": 811008,
    "bytes": 810457,
    "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f",
    "mode": 384,
    "path": "/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary/compiler",
    "requested_path": "/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary/compiler",
    "role": "original_compiler",
    "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
  }
]''')
ROOT_EXECUTION_TEXT = r'''{
  "schema": "heptakernel.hia-library-dependency-root-original-execution.v1",
  "root_admission": {
    "chunk_id": "3d9ee6",
    "wall_time_seconds": 0.000030686,
    "exit_code": 0,
    "original_token_count": 56,
    "output": "{\"all_complete_bytes_and_modes_equal\": true, \"available_bytes\": 2741161984, \"candidate_calls\": 0, \"files\": 23, \"fresh_outputs\": true, \"required_bytes\": 121999360, \"status\": \"ROOT_CURRENT_INPUT_ADMISSION_PASS\", \"tools\": 5}\n"
  },
  "fixture": {
    "chunk_id": "a6b934",
    "wall_time_seconds": 0.027052591,
    "exit_code": 0,
    "original_token_count": 54,
    "output": "{\"Popen_attempts\": 0, \"actual_HIA_compiler_calls\": 0, \"actual_cases\": 53, \"actual_subprocess_calls\": 0, \"report\": \"/tmp/heptakernel-hia-library-dependencies-8180-01/fixture-output-01/report.json\", \"status\": \"PASS\"}\n"
  },
  "ordinary_build": {
    "chunk_id": "cd7057",
    "wall_time_seconds": 0.158877395,
    "exit_code": 0,
    "original_token_count": 296,
    "output": "/usr/bin/python3.13 -I -S -B tools/build_hia_libraries.py \\\n\t--compiler \"$HIA_LIBRARY_COMPILER\" \\\n\t--compiler-sha256 \"$HIA_LIBRARY_COMPILER_SHA256\" \\\n\t--output \"$HIA_LIBRARY_OUTPUT\" \\\n\t--components \"$HIA_LIBRARY_COMPONENTS\"\n{\"compiler_attempts\": 6, \"compiler_calls\": 6, \"guest_entries\": 0, \"native_entries\": 0, \"objects\": [{\"bytes\": 6560, \"git_blob\": \"10c698d1537477db66e40cae7cbe7c9128d14536\", \"path\": \"/tmp/heptakernel-hia-library-dependencies-8180-01/ordinary-output-01/objects/crc32.o\", \"sha256\": \"819eb3c0d663a8ef9814a70fa8821d9097d5e27dc09f576f59a9c58237455c6a\"}, {\"bytes\": 4456, \"git_blob\": \"fc42def1b39910329950cc059416bdd0f36a6733\", \"path\": \"/tmp/heptakernel-hia-library-dependencies-8180-01/ordinary-output-01/objects/bitrev.o\", \"sha256\": \"91a96084eb7ba4c85d85566344b44632f5567190421cc0725ec803603d26ba7f\"}, {\"bytes\": 2696, \"git_blob\": \"5eac2363de12ea75dd65c4893cae4f6029013f83\", \"path\": \"/tmp/heptakernel-hia-library-dependencies-8180-01/ordinary-output-01/objects/ether-crc.o\", \"sha256\": \"61fa8904a952b2541eb609ef9aac619eed5b16c9b4a32e38f75c02ca5abe886e\"}], \"report\": \"/tmp/heptakernel-hia-library-dependencies-8180-01/ordinary-output-01/report.json\", \"status\": \"PASS\"}\n"
  },
  "root_result": {
    "status": "SIX_COMPILER_CLOSURE_AND_53_DATA_CASES_PASS",
    "fixture": {
      "status": "ACTUAL_53_CASES_ACCEPTED",
      "accepted": 12,
      "rejected": 41,
      "Popen_attempts": 0,
      "report": {
        "bytes": 13978,
        "sha256": "f4949884c7fc9c42782953c50310c55d10e539ebcfd37859368355eac87d5396",
        "git_blob": "cf05f17ce4fede3b791b0bf4697494770b00637f"
      },
      "original_chunk": "a6b934"
    },
    "build_report": {
      "bytes": 19399,
      "sha256": "c907f7d8763f45947f6ec7cd5a06ac5df66b271c1721b7d5a5378bf54d534c35",
      "git_blob": "de3f1dabf7a1a7ea0e96f1879b004b7288582c49"
    },
    "requested": [
      "ether-crc"
    ],
    "resolved": [
      "crc32",
      "bitrev",
      "ether-crc"
    ],
    "compiler_calls": 6,
    "object_bytes": 13712,
    "text_bytes": 7780,
    "metadata_bytes": 3296,
    "objects": [
      {
        "id": "crc32",
        "object": {
          "bytes": 6560,
          "git_blob": "10c698d1537477db66e40cae7cbe7c9128d14536",
          "path": "/tmp/heptakernel-hia-library-dependencies-8180-01/ordinary-output-01/objects/crc32.o",
          "sha256": "819eb3c0d663a8ef9814a70fa8821d9097d5e27dc09f576f59a9c58237455c6a"
        }
      },
      {
        "id": "bitrev",
        "object": {
          "bytes": 4456,
          "git_blob": "fc42def1b39910329950cc059416bdd0f36a6733",
          "path": "/tmp/heptakernel-hia-library-dependencies-8180-01/ordinary-output-01/objects/bitrev.o",
          "sha256": "91a96084eb7ba4c85d85566344b44632f5567190421cc0725ec803603d26ba7f"
        }
      },
      {
        "id": "ether-crc",
        "object": {
          "bytes": 2696,
          "git_blob": "5eac2363de12ea75dd65c4893cae4f6029013f83",
          "path": "/tmp/heptakernel-hia-library-dependencies-8180-01/ordinary-output-01/objects/ether-crc.o",
          "sha256": "61fa8904a952b2541eb609ef9aac619eed5b16c9b4a32e38f75c02ca5abe886e"
        }
      }
    ],
    "all_original_inputs_and_retained_outputs_unchanged": true,
    "GCC_calls": 0,
    "native_entries": 0,
    "guest_entries": 0
  },
  "replays": 0
}
'''
MAX_FILE = 8 * 1024 * 1024
MAX_TAR = 4 * 1024 * 1024
PART_CHARS = 49152
RESERVE = 10 * 1024 * 1024
ORIGINAL_CONSERVATIVE_CAPACITY = 121999360
REPORT_RESERVE = 262144
PHASE = "not-started"
CAPTURE_CREATED = False

def need(ok, reason):
    if not ok:
        raise AssertionError(reason)

def identity(data):
    return {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest(),
    }

def stable_stat(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
            s.st_mtime_ns, s.st_ctime_ns, s.st_blocks)

def read_regular(path, maximum=MAX_FILE):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode), "not a regular file: " + str(path))
    need(before.st_size <= maximum, "file exceeds cap: " + str(path))
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    after = path.lstat()
    need(len(data) == before.st_size and stable_stat(before) == stable_stat(after),
         "file changed while read: " + str(path))
    return data, {
        "path": str(path), **identity(data), "mode": stat.S_IMODE(before.st_mode),
        "allocated_bytes": before.st_blocks * 512, "device": before.st_dev,
        "inode": before.st_ino, "mtime_ns": before.st_mtime_ns,
        "ctime_ns": before.st_ctime_ns, "links": before.st_nlink,
    }

def snapshot(root):
    need(root.is_absolute(), "absolute root required")
    files, directories, payloads = [], [], {}
    def visit(directory):
        s = directory.lstat()
        need(stat.S_ISDIR(s.st_mode), "not a real directory: " + str(directory))
        directories.append({
            "relative_path": directory.relative_to(root).as_posix(),
            "path": str(directory), "mode": stat.S_IMODE(s.st_mode),
            "allocated_bytes": s.st_blocks * 512, "device": s.st_dev,
            "inode": s.st_ino, "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns,
        })
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            p = Path(entry.path)
            t = p.lstat()
            if stat.S_ISDIR(t.st_mode):
                visit(p)
            else:
                data, row = read_regular(p)
                rel = p.relative_to(root).as_posix()
                need(rel not in payloads, "duplicate path")
                row["relative_path"] = rel
                files.append(row)
                payloads[rel] = data
    visit(root)
    files.sort(key=lambda r: r["relative_path"])
    directories.sort(key=lambda r: r["relative_path"])
    return {"files": files, "directories": directories}, payloads

def match_expected(actual):
    got = {r["relative_path"]: r for r in actual["files"]}
    need(set(got) == {r["relative_path"] for r in EXPECTED}, "changed task file set")
    for wanted in EXPECTED:
        row = got[wanted["relative_path"]]
        for key in ("bytes", "sha256", "git_blob", "mode", "allocated_bytes"):
            need(row[key] == wanted[key], "input/output identity changed: " + wanted["relative_path"] + ":" + key)
    need(len(got) == 45 and len(OLD_INPUT_PATHS) == 23, "fixed inventory counts")
    need(set(OLD_INPUT_PATHS).issubset(got), "old input absent")

def read_tools():
    got = []
    for wanted in EXPECTED_TOOLS:
        requested = Path(wanted["requested_path"])
        need(str(requested.resolve(strict=True)) == wanted["path"], "tool resolution changed")
        _, row = read_regular(Path(wanted["path"]))
        for key in ("bytes", "sha256", "git_blob", "mode", "allocated_bytes"):
            need(row[key] == wanted[key], "tool identity changed: " + wanted["role"] + ":" + key)
        row["role"] = wanted["role"]
        row["requested_path"] = wanted["requested_path"]
        got.append(row)
    need(len(got) == 5, "five tools required")
    return got

def write_new(path, data):
    need(not path.exists() and not path.is_symlink(), "existing capture output: " + str(path))
    with path.open("xb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    saved, row = read_regular(path)
    need(saved == data, "capture output complete readback mismatch")
    row["relative_path"] = path.relative_to(CAPTURE).as_posix()
    return row

def encode_json(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def physical(root):
    snap, _ = snapshot(root)
    return {
        "regular_files": len(snap["files"]), "directories": len(snap["directories"]),
        "logical_file_bytes": sum(r["bytes"] for r in snap["files"]),
        "allocated_file_bytes": sum(r["allocated_bytes"] for r in snap["files"]),
        "allocated_directory_bytes": sum(r["allocated_bytes"] for r in snap["directories"]),
    }

def alarm_expired(signum, frame):
    raise TimeoutError("data-only capture exceeded 90 seconds")

def main():
    global PHASE, CAPTURE_CREATED
    signal.signal(signal.SIGALRM, alarm_expired)
    signal.alarm(90)
    need(sys.executable == "/usr/bin/python3.13", "unexpected interpreter")
    os.mkdir(CAPTURE, 0o700)
    CAPTURE_CREATED = True
    PHASE = "read-frozen-inputs-and-tools"
    before, payloads = snapshot(ROOT)
    match_expected(before)
    tools_before = read_tools()
    need(ROOT_EXECUTION_TEXT.encode("utf-8").endswith(b"\n"), "root receipt newline")
    need(identity(ROOT_EXECUTION_TEXT.encode("utf-8"))["git_blob"] ==
         "c48bb93e261ae417f25a44085f9a4b321263ed73", "root original execution identity")
    root_receipt = write_new(CAPTURE / "root-original-execution.json",
                             ROOT_EXECUTION_TEXT.encode("utf-8"))
    allocated = sum(r["allocated_bytes"] for r in before["files"] + before["directories"])
    space = os.statvfs(CAPTURE)
    available = space.f_bavail * space.f_frsize
    conservative = max(ORIGINAL_CONSERVATIVE_CAPACITY,
                       allocated + 6 * MAX_TAR + 1024 * 1024 + REPORT_RESERVE + RESERVE)
    need(available >= conservative and space.f_favail >= 128, "physical capacity or inode admission failed")
    budget = {
        "observed_task_logical_bytes": sum(r["bytes"] for r in before["files"]),
        "observed_task_allocated_bytes": allocated,
        "original_conservative_capacity_bytes": ORIGINAL_CONSERVATIVE_CAPACITY,
        "maximum_tar_bytes": MAX_TAR, "six_archive_copy_bound_bytes": 6 * MAX_TAR,
        "report_reserved_bytes": REPORT_RESERVE, "extra_reserve_bytes": RESERVE,
        "required_available_bytes": conservative, "available_before_bytes": available,
        "free_inodes_before": space.f_favail,
        "scope": "Capacity admission for this fresh data-only capture; no quota or hermetic toolchain claim.",
    }
    write_new(CAPTURE / "before-inventory.json", encode_json(before))
    PHASE = "build-archive-from-complete-saved-bytes"
    tar_buffer = io.BytesIO()
    archived_directories = [r for r in before["directories"] if r["relative_path"] != "."]
    with tarfile.open(fileobj=tar_buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for row in archived_directories:
            info = tarfile.TarInfo(row["relative_path"])
            info.type = tarfile.DIRTYPE
            info.mode = row["mode"]
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = row["mtime_ns"] // 1000000000
            archive.addfile(info)
        for row in before["files"]:
            data = payloads[row["relative_path"]]
            info = tarfile.TarInfo(row["relative_path"])
            info.mode = row["mode"]
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.size = len(data)
            info.mtime = row["mtime_ns"] // 1000000000
            archive.addfile(info, io.BytesIO(data))
    tar_bytes = tar_buffer.getvalue()
    need(len(tar_bytes) <= MAX_TAR, "tar cap exceeded")
    gzip_bytes = gzip.compress(tar_bytes, compresslevel=9, mtime=0)
    need(gzip.decompress(gzip_bytes) == tar_bytes, "complete gzip round trip")
    base64_bytes = base64.b64encode(gzip_bytes) + b"\n"
    need(base64.b64decode(base64_bytes[:-1], validate=True) == gzip_bytes, "canonical base64 round trip")
    PHASE = "verify-all-archive-members-without-extraction"
    expected_members = {r["relative_path"]: ("directory", r) for r in archived_directories}
    expected_members.update({r["relative_path"]: ("file", r) for r in before["files"]})
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
        for member in archive:
            need(member.name in expected_members and member.name not in seen, "unexpected/duplicate tar member")
            seen.add(member.name)
            kind, wanted = expected_members[member.name]
            need(member.mode == wanted["mode"] and member.uid == member.gid == 0,
                 "tar mode/ownership encoding mismatch")
            need(member.uname == member.gname == "", "tar owner-name encoding mismatch")
            need(member.mtime == wanted["mtime_ns"] // 1000000000, "tar timestamp encoding mismatch")
            if kind == "directory":
                need(member.isdir() and member.size == 0, "tar directory encoding mismatch")
            else:
                need(member.isfile() and member.size == wanted["bytes"], "tar regular encoding mismatch")
                with archive.extractfile(member) as stream:
                    data = stream.read()
                need(data == payloads[member.name], "tar member whole-byte mismatch")
    need(seen == set(expected_members), "missing tar member")
    tar_row = write_new(CAPTURE / "originals.tar", tar_bytes)
    gzip_row = write_new(CAPTURE / "originals.tar.gz", gzip_bytes)
    b64_row = write_new(CAPTURE / "originals.tar.gz.b64", base64_bytes)
    os.mkdir(CAPTURE / "parts", 0o700)
    parts = []
    for index, start in enumerate(range(0, len(base64_bytes), PART_CHARS), 1):
        parts.append(write_new(CAPTURE / "parts" / ("part-%03d.b64" % index),
                               base64_bytes[start:start + PART_CHARS]))
    need(b"".join((CAPTURE / r["relative_path"]).read_bytes() for r in parts) == base64_bytes,
         "part concatenation mismatch")
    PHASE = "full-post-custody"
    after, after_payloads = snapshot(ROOT)
    match_expected(after)
    need(after == before, "task physical metadata changed during capture")
    need(after_payloads == payloads, "task bytes changed during capture")
    tools_after = read_tools()
    need(tools_after == tools_before, "primary tool bytes/modes/physical identities changed during capture")
    physical_before_report = physical(CAPTURE)
    after_space = os.statvfs(CAPTURE)
    need(after_space.f_bavail * after_space.f_frsize >= RESERVE + REPORT_RESERVE,
         "post-capture reserve absent")
    report = {
        "schema": "hia-library-dependency-actual-custody-v1",
        "status": "COMPLETE_SAVED_BYTE_ARCHIVE_AND_POST_IDENTITY_PASS",
        "task_root": str(ROOT), "capture_root": str(CAPTURE),
        "runtime": {"executable": sys.executable, "python_version": sys.version},
        "source_ready": "571d6767db01caea37899ad56150fb169669d92c",
        "restored_preflight_ready": "edbf9990645caa2cc139eb1af47d569a37d6e92a",
        "light_actual_ready": "c5c1ff81e8afef580c33c56952ada36a97ed833c",
        "root_original_execution": root_receipt,
        "original_input_count": 23, "original_input_paths": OLD_INPUT_PATHS,
        "all_original_23_inputs_and_all_22_new_files_match_frozen_light_read": True,
        "before": before, "after": after, "all_task_bytes_and_modes_unchanged": True,
        "tools_before": tools_before, "tools_after": tools_after,
        "all_five_primary_tools_match_original_preflight": True,
        "all_five_primary_tools_unchanged_during_capture": True,
        "archive": {
            "format": "USTAR, then gzip level 9 mtime 0, canonical Base64 with one LF",
            "source_root_directory_mode": next(r["mode"] for r in before["directories"] if r["relative_path"] == "."),
            "source_regular_files": 45, "archived_directories": len(archived_directories),
            "member_count": len(seen), "all_member_bytes_and_modes_verified_without_extraction": True,
            "ownership_encoding": "uid/gid 0 and empty names are deterministic transport fields, not a claim about original ownership",
            "timestamps": "original mtime integer seconds in USTAR; full observed ns retained in before/after inventories",
            "excluded": "Only the source root directory itself (mode separately recorded); the sibling capture directory is outside source root.",
            "tar": tar_row, "gzip": gzip_row, "base64": b64_row,
            "base64_part_count": len(parts), "base64_parts": parts,
        },
        "physical_budget": budget, "capture_physical_before_report": physical_before_report,
        "available_after_archive_bytes": after_space.f_bavail * after_space.f_frsize,
        "candidate_Python_executions_in_capture": 0, "HIA_compiler_calls_in_capture": 0,
        "GCC_calls_in_capture": 0, "linker_calls_in_capture": 0,
        "native_entries_in_capture": 0, "guest_entries_in_capture": 0,
        "subject_replays": 0,
    }
    report_bytes = encode_json(report)
    need(len(report_bytes) <= REPORT_RESERVE, "capture report reserve exceeded")
    report_row = write_new(CAPTURE / "report.json", report_bytes)
    final_inventory, _ = snapshot(CAPTURE)
    final_physical = physical(CAPTURE)
    final_space = os.statvfs(CAPTURE)
    need(final_space.f_bavail * final_space.f_frsize >= RESERVE, "final reserve absent")
    PHASE = "complete"
    signal.alarm(0)
    print(json.dumps({
        "status": report["status"], "report": report_row,
        "source_regular_files": 45, "archived_directories": len(archived_directories),
        "archive_members": len(seen), "five_tools_post_pass": True,
        "capture_files": final_inventory["files"], "capture_physical": final_physical,
        "final_available_bytes": final_space.f_bavail * final_space.f_frsize,
        "reserved_bytes": RESERVE, "candidate_calls": 0, "subject_replays": 0,
    }, sort_keys=True))

try:
    main()
except BaseException as error:
    record = {
        "status": "CAPTURE_FAIL_RETAINED", "phase": PHASE,
        "exception_type": type(error).__name__, "exception": str(error),
        "traceback": traceback.format_exc(), "candidate_calls": 0, "subject_replays": 0,
    }
    if CAPTURE_CREATED:
        try:
            write_new(CAPTURE / "first-failure.json", encode_json(record))
        except BaseException:
            pass
    print(json.dumps(record, sort_keys=True))
    raise
