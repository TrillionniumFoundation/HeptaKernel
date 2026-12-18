#!/usr/bin/python3.13
"""Preserve already observed selected scalar outputs; never run a subject."""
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

ROOT = Path("/tmp/heptakernel-hia-scalar-three-8180-01")
CAPTURE = Path("/tmp/heptakernel-hia-scalar-three-actual-custody-8180-01")
EXPECTED = json.loads(r'''[
  {
    "relative_path": "baseline/generic-only-components.json",
    "bytes": 2584,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "4aeb2dbfe9fef4558e7656bd3a06ebad4ed693ba0528632f7f071b7b4a790113",
    "git_blob": "63eb73eda9482971dfdf41d4fbb8ce8306006430"
  },
  {
    "relative_path": "current-execution-request.json",
    "bytes": 10567,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "38323477b3385701cee1fd7bdfcaef4cc796aa876b9154666ed65826b4480938",
    "git_blob": "9dd27060d8985e236862bf9545926d4217f65690"
  },
  {
    "relative_path": "fixture-output-01/report.json",
    "bytes": 9752,
    "mode": 420,
    "allocated_bytes": 12288,
    "sha256": "88439c0291ff874492704d69717884dcad88b4cf5a2c33094a4b12f5fb9c9aed",
    "git_blob": "c9eb4f111be255857cf2b19e4528a205811e6d3d"
  },
  {
    "relative_path": "fixture_once.py",
    "bytes": 18914,
    "mode": 384,
    "allocated_bytes": 20480,
    "sha256": "b2245b2e0c4a6b96f28d151d2ddcb238e3e87f3696fad5fc68456491c144ca6b",
    "git_blob": "bb8a8e15b93eea70662403efb58ff04a8dd13388"
  },
  {
    "relative_path": "ordinary-output-01/bit-scan/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bit-scan/compile-1.stdout",
    "bytes": 3424,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "f62d42087cadc622dbd84e9613d7cd6e66ca55fb70539878c60b8f0eed8f67d1",
    "git_blob": "79ee83ea6227d2fe89ca2ab1c26d5e24bd27a055"
  },
  {
    "relative_path": "ordinary-output-01/bit-scan/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bit-scan/compile-2.stdout",
    "bytes": 3424,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "f62d42087cadc622dbd84e9613d7cd6e66ca55fb70539878c60b8f0eed8f67d1",
    "git_blob": "79ee83ea6227d2fe89ca2ab1c26d5e24bd27a055"
  },
  {
    "relative_path": "ordinary-output-01/bit-scan/source.hepta.in",
    "bytes": 2118,
    "mode": 256,
    "allocated_bytes": 4096,
    "sha256": "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
    "git_blob": "e14280f013433cae97b001e80c2accbfbb2a4f32"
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
    "relative_path": "ordinary-output-01/manifest.json",
    "bytes": 6841,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "16d2dd36b2d19f85cc877149272f643f272635faff98731dc32cf975bc77d45c",
    "git_blob": "e6983a9324ca31f01979ad0235c318c35c2ffe75"
  },
  {
    "relative_path": "ordinary-output-01/objects/bit-scan.o",
    "bytes": 3424,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "f62d42087cadc622dbd84e9613d7cd6e66ca55fb70539878c60b8f0eed8f67d1",
    "git_blob": "79ee83ea6227d2fe89ca2ab1c26d5e24bd27a055"
  },
  {
    "relative_path": "ordinary-output-01/objects/reciprocal.o",
    "bytes": 3320,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "e43bc8161b8ae8cdc05ca955a8918b61c31f4480f462824a5d4940de42b1f696",
    "git_blob": "cc141ae072cc46a4cc88fa4b33abed5ab6a738db"
  },
  {
    "relative_path": "ordinary-output-01/reciprocal/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/reciprocal/compile-1.stdout",
    "bytes": 3320,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "e43bc8161b8ae8cdc05ca955a8918b61c31f4480f462824a5d4940de42b1f696",
    "git_blob": "cc141ae072cc46a4cc88fa4b33abed5ab6a738db"
  },
  {
    "relative_path": "ordinary-output-01/reciprocal/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/reciprocal/compile-2.stdout",
    "bytes": 3320,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "e43bc8161b8ae8cdc05ca955a8918b61c31f4480f462824a5d4940de42b1f696",
    "git_blob": "cc141ae072cc46a4cc88fa4b33abed5ab6a738db"
  },
  {
    "relative_path": "ordinary-output-01/reciprocal/source.hepta.in",
    "bytes": 3094,
    "mode": 256,
    "allocated_bytes": 4096,
    "sha256": "315a6fd7aec1c5eb3f60984f8d0781c9dd133c2fddce21282016bdb4de4788ef",
    "git_blob": "43aa0429f075ca68dba7953ecfd77115db1875a3"
  },
  {
    "relative_path": "ordinary-output-01/report.json",
    "bytes": 12666,
    "mode": 384,
    "allocated_bytes": 16384,
    "sha256": "0c5baeb69e340b83a4f15b8e2b7df32626242d68b36601ee56e25d0ca255086b",
    "git_blob": "78dea6760142e702af6ef286c92eb889c5994953"
  },
  {
    "relative_path": "preflight-report.json",
    "bytes": 24139,
    "mode": 384,
    "allocated_bytes": 24576,
    "sha256": "eb370398f4967313d410c7489efee9ddd492b14ad3f169f1274b11bba452b436",
    "git_blob": "12c6634a4a77a78008e998ff0064242124961e3a"
  },
  {
    "relative_path": "preflight_inputs.py",
    "bytes": 23203,
    "mode": 384,
    "allocated_bytes": 24576,
    "sha256": "5c02fb35be0a4b72afc445ec36ec7d974d30d1a7a2a2065dbaef671fe1ca6824",
    "git_blob": "d37dde22cf56d81a5d0dc3b6a328dd8fcb8a39e3"
  },
  {
    "relative_path": "qualification-binding.json",
    "bytes": 7733,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "ce3d60568dbe31a5c828c9ba5a2f1ca4ccda1bee904cda4baf60a15538595f7e",
    "git_blob": "9d29cdf590055489723f5951a395c4f1f481308b"
  },
  {
    "relative_path": "qualification-recovery-report.json",
    "bytes": 34231,
    "mode": 384,
    "allocated_bytes": 36864,
    "sha256": "0e5a4deec7e3e3a306520f928b4ac7bfa925c2ed27eb5b7e773cea0cc141829b",
    "git_blob": "df3d58593a744f9540797ac64f995ad1ac1dd88c"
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
    "relative_path": "repo/compatibility/hia-scalar-library-components.json",
    "bytes": 6841,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "16d2dd36b2d19f85cc877149272f643f272635faff98731dc32cf975bc77d45c",
    "git_blob": "e6983a9324ca31f01979ad0235c318c35c2ffe75"
  },
  {
    "relative_path": "repo/compatibility/linux-bit-scan-abi.json",
    "bytes": 12170,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "e4ae5101ebaf195d5609948bef3b480fad05cd75ea6be1d15c10fa32ca963fc0",
    "git_blob": "e95c58b8895fcbd705ef3c0988166aebfafced66"
  },
  {
    "relative_path": "repo/compatibility/linux-generic-mul-add-div-abi.json",
    "bytes": 7964,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "304376b99bd248273311418149abff0a78ee81bb787a43e53883048241eed6d2",
    "git_blob": "5f0e2a1f368cbb8c70abbb402c6afb02c381991a"
  },
  {
    "relative_path": "repo/compatibility/linux-reciprocal-abi.json",
    "bytes": 10448,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "93d5c1361fb0f0a264ffe51023614231cbd5a113973ac817948aea9aa1c40068",
    "git_blob": "858f93c81e356a697df80fa4f6c2d85083f45a71"
  },
  {
    "relative_path": "repo/docs/build.md",
    "bytes": 67607,
    "mode": 384,
    "allocated_bytes": 69632,
    "sha256": "f8280016427ead72bf614032698e86d819c2e9ff9fd80a81912fc21594776828",
    "git_blob": "760e190a6014cc7543201f390c60c5d517aa0722"
  },
  {
    "relative_path": "repo/src/linux_bit_scan.hepta.in",
    "bytes": 2118,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
    "git_blob": "e14280f013433cae97b001e80c2accbfbb2a4f32"
  },
  {
    "relative_path": "repo/src/linux_generic_mul_u64_add_u64_div_u64.hepta.in",
    "bytes": 4303,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "e76ee12a4178c4ae71a00db8f0efb87e9ed5ed7acb2b1094bc4c8f765729e326",
    "git_blob": "40d056270374ff1eadb3d8c08ffea7101d7bfa60"
  },
  {
    "relative_path": "repo/src/linux_reciprocal.hepta.in",
    "bytes": 3094,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "315a6fd7aec1c5eb3f60984f8d0781c9dd133c2fddce21282016bdb4de4788ef",
    "git_blob": "43aa0429f075ca68dba7953ecfd77115db1875a3"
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
    "bytes": 1101,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "91753b2da3bc278b5d1dde17bc829250787127f5f59fbf86845db386f485ce23",
    "git_blob": "d5bbbb7b3619bfadfee3f40882c480539c10c913"
  },
  {
    "relative_path": "request-source-relation.json",
    "bytes": 21775,
    "mode": 384,
    "allocated_bytes": 24576,
    "sha256": "fdb9fc893dceb92756428f0369017f6523dfbca999c5e666888fa5532728b272",
    "git_blob": "0c6d5d23b0275f66c5d8e29f8a5da7a1f4ff2289"
  },
  {
    "relative_path": "saved-objects/bit-scan.o.b64",
    "bytes": 4569,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "c2cf7095ead0fa61ada8679854cc1fc2222050f224460f3ec4bac386d1a8a4a7",
    "git_blob": "37e4758df5f85130aa6261b39fd243eddc9b86e5"
  },
  {
    "relative_path": "saved-objects/reciprocal.o.b64",
    "bytes": 4429,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "75c9662245ebb2c751ada05da18fc9d9e4dfc0db7476042796dcbd20b1e6dd42",
    "git_blob": "5eed8c3e26c5f921f116720098791b064e6ecdb5"
  },
  {
    "relative_path": "source-inputs.json",
    "bytes": 7511,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "2c742c40ab83cb24185a18cc0515516ca04267d5a56099330a7d96abd3ffa9ce",
    "git_blob": "2bdb93a0a337b3bb90495156042409b892d4f200"
  },
  {
    "relative_path": "source-ready.json",
    "bytes": 6268,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "9d23a9ceebfb0e8d44a220df94feaa61cbbf7d068be82a62a24f5a85d4974219",
    "git_blob": "b41f984262be2f45ec8d6bbd502a3f8bfe1d3780"
  },
  {
    "relative_path": "source-stage-start.json",
    "bytes": 910,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "c198246b3feec6a0986b9fcea3a1bc3a286aa393e13badae5253c3d8d07629ae",
    "git_blob": "004b57990c6f2b63901941d7461ed3e243c724bf"
  }
]''')
OLD_INPUT_PATHS = json.loads(r'''[
  "baseline/generic-only-components.json",
  "current-execution-request.json",
  "fixture_once.py",
  "preflight-report.json",
  "preflight_inputs.py",
  "qualification-binding.json",
  "qualification-recovery-report.json",
  "repo/compatibility/hia-library-components.json",
  "repo/compatibility/hia-scalar-library-components.json",
  "repo/compatibility/linux-bit-scan-abi.json",
  "repo/compatibility/linux-generic-mul-add-div-abi.json",
  "repo/compatibility/linux-reciprocal-abi.json",
  "repo/docs/build.md",
  "repo/src/linux_bit_scan.hepta.in",
  "repo/src/linux_generic_mul_u64_add_u64_div_u64.hepta.in",
  "repo/src/linux_reciprocal.hepta.in",
  "repo/tools/build_hia_libraries.py",
  "repo/tools/hia_libraries.mk",
  "request-source-relation.json",
  "saved-objects/bit-scan.o.b64",
  "saved-objects/reciprocal.o.b64",
  "source-inputs.json",
  "source-ready.json",
  "source-stage-start.json"
]''')
EXPECTED_TOOLS = json.loads(r'''[
  {
    "allocated_bytes": 6836224,
    "bytes": 6832784,
    "ctime_ns": 1786363619000000000,
    "device": 27,
    "git_blob": "ee8afb83ea219b70c13b3ac69c4df11498b05fea",
    "inode": 9223372036855073000,
    "links": 1,
    "mode": 493,
    "mtime_ns": 1786363619000000000,
    "path": "/usr/bin/python3.13",
    "requested_path": "/usr/bin/python3.13",
    "role": "python",
    "sha256": "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9"
  },
  {
    "allocated_bytes": 278528,
    "bytes": 278448,
    "ctime_ns": 1743944467000000000,
    "device": 27,
    "git_blob": "01f9a02f178d5c322576bbeb14f27d1ac7e978aa",
    "inode": 9223372036855070000,
    "links": 1,
    "mode": 493,
    "mtime_ns": 1743944467000000000,
    "path": "/usr/bin/make",
    "requested_path": "/usr/bin/make",
    "role": "make",
    "sha256": "8a229baf64671988cfb5af43ba3070c6ce7214cf32bcf96155115559d1466fa7"
  },
  {
    "allocated_bytes": 1298432,
    "bytes": 1298416,
    "ctime_ns": 1783875501000000000,
    "device": 27,
    "git_blob": "f486ce392509734fbb14849290d2e397c380ff54",
    "inode": 9223372036855070000,
    "links": 1,
    "mode": 493,
    "mtime_ns": 1783875501000000000,
    "path": "/usr/bin/bash",
    "requested_path": "/usr/bin/bash",
    "role": "bash",
    "sha256": "223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f"
  },
  {
    "allocated_bytes": 131072,
    "bytes": 129736,
    "ctime_ns": 1738674882000000000,
    "device": 27,
    "git_blob": "965067be6aaf758adf88a3ff5539f41b25770579",
    "inode": 9223372036855073000,
    "links": 1,
    "mode": 493,
    "mtime_ns": 1738674882000000000,
    "path": "/usr/bin/dash",
    "requested_path": "/bin/sh",
    "role": "make_shell",
    "sha256": "a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7"
  },
  {
    "allocated_bytes": 811008,
    "bytes": 810457,
    "ctime_ns": 1797626144999753500,
    "device": 39,
    "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f",
    "inode": 106161,
    "links": 1,
    "mode": 384,
    "mtime_ns": 1797626144999753500,
    "path": "/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2",
    "requested_path": "/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2",
    "role": "original_compiler",
    "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
  }
]''')
ROOT_EXECUTION_TEXT = r'''{
  "schema": "heptakernel.scalar-three-original-execution-receipt.v1",
  "status": "TWELVE_FIXTURE_CASES_AND_SELECTED_FOUR_COMPILER_CALLS_PASS",
  "source_ready": "b41f984262be2f45ec8d6bbd502a3f8bfe1d3780",
  "live_preflight_ready": "76963fe2fa1bdb77fb11db227aa809c82bf66171",
  "independent_peer_ready": "d80c956ff75fa01e5ec67905d33b7f0ce9618a69",
  "exact_request": "9dd27060d8985e236862bf9545926d4217f65690",
  "root_fresh_check": {
    "chunk_id": "472e88",
    "wall_time_seconds": 0.054795594,
    "exit_code": 0,
    "original_token_count": 32,
    "output": "{\"status\": \"ROOT_CURRENT_SCALAR_THREE_INPUTS_PASS\", \"task_files\": 24, \"tools\": 5, \"fresh_outputs\": true, \"subject_calls\": 0}\n"
  },
  "fixture": {
    "request": {
      "cmd": "/usr/bin/python3.13 -I -S -B /tmp/heptakernel-hia-scalar-three-8180-01/fixture_once.py --repo /tmp/heptakernel-hia-scalar-three-8180-01/repo --previous-manifest /tmp/heptakernel-hia-scalar-three-8180-01/baseline/generic-only-components.json --bitscan-object-base64 /tmp/heptakernel-hia-scalar-three-8180-01/saved-objects/bit-scan.o.b64 --reciprocal-object-base64 /tmp/heptakernel-hia-scalar-three-8180-01/saved-objects/reciprocal.o.b64 --output /tmp/heptakernel-hia-scalar-three-8180-01/fixture-output-01",
      "workdir": "/tmp/heptakernel-hia-scalar-three-8180-01",
      "shell": "/usr/bin/bash",
      "login": false,
      "yield_time_ms": 1000,
      "max_output_tokens": 10000
    },
    "execution": {
      "chunk_id": "f51a8f",
      "wall_time_seconds": 0.019346493,
      "exit_code": 0,
      "original_token_count": 52,
      "output": "{\"Popen_attempts\": 0, \"actual_HIA_compiler_calls\": 0, \"actual_cases\": 12, \"actual_subprocess_calls\": 0, \"report\": \"/tmp/heptakernel-hia-scalar-three-8180-01/fixture-output-01/report.json\", \"status\": \"PASS\"}\n"
    },
    "saved_report": {
      "bytes": 9752,
      "sha256": "88439c0291ff874492704d69717884dcad88b4cf5a2c33094a4b12f5fb9c9aed",
      "git_blob": "c9eb4f111be255857cf2b19e4528a205811e6d3d"
    },
    "full_read_terminal": "0c3b80",
    "cases": 12,
    "accepted": 8,
    "rejected": 4,
    "Popen_attempts": 0
  },
  "ordinary_make": {
    "request": {
      "cmd": "/usr/bin/make -f tools/hia_libraries.mk hia-libraries PYTHON=/usr/bin/python3.13 HIA_LIBRARY_MANIFEST=/tmp/heptakernel-hia-scalar-three-8180-01/repo/compatibility/hia-scalar-library-components.json HIA_LIBRARY_COMPILER=/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2 HIA_LIBRARY_COMPILER_SHA256=58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4 HIA_LIBRARY_OUTPUT=/tmp/heptakernel-hia-scalar-three-8180-01/ordinary-output-01 HIA_LIBRARY_COMPONENTS=bit-scan,reciprocal",
      "workdir": "/tmp/heptakernel-hia-scalar-three-8180-01/repo",
      "shell": "/usr/bin/bash",
      "login": false,
      "yield_time_ms": 1000,
      "max_output_tokens": 10000
    },
    "execution": {
      "chunk_id": "b611e5",
      "wall_time_seconds": 0.083458002,
      "exit_code": 0,
      "original_token_count": 238,
      "output": "/usr/bin/python3.13 -I -S -B tools/build_hia_libraries.py \\\n\t--manifest \"$HIA_LIBRARY_MANIFEST\" \\\n\t--compiler \"$HIA_LIBRARY_COMPILER\" \\\n\t--compiler-sha256 \"$HIA_LIBRARY_COMPILER_SHA256\" \\\n\t--output \"$HIA_LIBRARY_OUTPUT\" \\\n\t--components \"$HIA_LIBRARY_COMPONENTS\"\n{\"compiler_attempts\": 4, \"compiler_calls\": 4, \"guest_entries\": 0, \"native_entries\": 0, \"objects\": [{\"bytes\": 3424, \"git_blob\": \"79ee83ea6227d2fe89ca2ab1c26d5e24bd27a055\", \"path\": \"/tmp/heptakernel-hia-scalar-three-8180-01/ordinary-output-01/objects/bit-scan.o\", \"sha256\": \"f62d42087cadc622dbd84e9613d7cd6e66ca55fb70539878c60b8f0eed8f67d1\"}, {\"bytes\": 3320, \"git_blob\": \"cc141ae072cc46a4cc88fa4b33abed5ab6a738db\", \"path\": \"/tmp/heptakernel-hia-scalar-three-8180-01/ordinary-output-01/objects/reciprocal.o\", \"sha256\": \"e43bc8161b8ae8cdc05ca955a8918b61c31f4480f462824a5d4940de42b1f696\"}], \"report\": \"/tmp/heptakernel-hia-scalar-three-8180-01/ordinary-output-01/report.json\", \"status\": \"PASS\"}\n"
    },
    "saved_report": {
      "bytes": 12666,
      "sha256": "0c5baeb69e340b83a4f15b8e2b7df32626242d68b36601ee56e25d0ca255086b",
      "git_blob": "78dea6760142e702af6ef286c92eb889c5994953"
    },
    "full_read_terminal": "e5069d",
    "compiler_calls": 4
  },
  "result": {
    "components": 2,
    "object_bytes": 6744,
    "text_bytes": 3429,
    "metadata_bytes": 1664,
    "exports": 5,
    "imports": 0,
    "relocations": 0,
    "each_whole_object_matches_original_qualification": true
  },
  "new_native_entries": 0,
  "new_guest_entries": 0,
  "previous_subject_replays": 0,
  "complete_archive_status": "PENDING_SAVED_DATA_ONLY_CUSTODY"
}
'''
MAX_FILE = 8 * 1024 * 1024
MAX_TAR = 4 * 1024 * 1024
PART_CHARS = 49152
RESERVE = 10 * 1024 * 1024
ORIGINAL_CONSERVATIVE_CAPACITY = 134217728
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
    need(len(got) == 40 and len(OLD_INPUT_PATHS) == 24, "fixed inventory counts")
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
         "f757d4da3d0b23e0fe78843d317639751d3910c0", "root original execution identity")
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
        "schema": "hia-scalar-three-actual-custody-v1",
        "status": "COMPLETE_SAVED_BYTE_ARCHIVE_AND_POST_IDENTITY_PASS",
        "task_root": str(ROOT), "capture_root": str(CAPTURE),
        "runtime": {"executable": sys.executable, "python_version": sys.version},
        "source_ready": "b41f984262be2f45ec8d6bbd502a3f8bfe1d3780",
        "restored_preflight_ready": "76963fe2fa1bdb77fb11db227aa809c82bf66171",
        "root_actual_checkpoint_commit": "cbb2b9db6124541cf2794587806232c8db519bd5",
        "root_original_execution": root_receipt,
        "original_input_count": 24, "original_input_paths": OLD_INPUT_PATHS,
        "all_original_24_inputs_and_all_16_new_files_match_frozen_light_read": True,
        "before": before, "after": after, "all_task_bytes_and_modes_unchanged": True,
        "tools_before": tools_before, "tools_after": tools_after,
        "all_five_primary_tools_match_original_preflight": True,
        "all_five_primary_tools_unchanged_during_capture": True,
        "archive": {
            "format": "USTAR, then gzip level 9 mtime 0, canonical Base64 with one LF",
            "source_root_directory_mode": next(r["mode"] for r in before["directories"] if r["relative_path"] == "."),
            "source_regular_files": 40, "archived_directories": len(archived_directories),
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
        "source_regular_files": 40, "archived_directories": len(archived_directories),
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
