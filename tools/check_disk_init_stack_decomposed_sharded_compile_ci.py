#!/usr/bin/env python3
"""Inactive artifact-only collector for exactly two original views and two VM compiles.

The original a8cf observer and 7bbe restorer remain byte-identical. Six fixed
original source receipts, 171 original shard files, the original saved-union
receipt and its two derived artifacts are data prerequisites. This collector
does not repeat source models, saved-data mathematics, authors or subjects.
The old saved-union parent CI remains a failure at its log-export layer.

Every checkout role is read and reread. Sixteen explicit duplicate data roles
share the same already-retained evidence file, with identical original bytes
and mode; no hard link or implicit content deduplication is used. Eighteen
fixed groups each retain the original 96-file cap. The complete canonical
987-file payload, including the parent, has one unchanged 128 MiB global cap.
The full archive is mandatory artifact data. Only the four small original
receipts/manifests and the outside transport descriptor share the unchanged
24 MiB log cap. A prepared archive is not remote artifact custody.

This source-only candidate and its inactive workflow must receive independent
review and explicit root activation before any child or compiler is run.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tarfile
import time
import zlib

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/check_disk_init_stack_decomposed_sharded_compile_ci.py"
WORKFLOW = ".github/workflows/native-hia-stack-decomposed-sharded-compile.yml"
ORIGINAL_OBSERVER = "tools/check_disk_init_stack_decomposed_sharded_objects.py.in"
BOUND_OBSERVER = "tools/check_disk_init_stack_decomposed_sharded_objects_bound.py.in"
RESTORER = "tools/restore_disk_init_stack_original_compilers.py.in"
COMPILE_CATALOG = "compatibility/disk-init-stack-decomposed-sharded-compile-inputs.json"
CI_INPUT_CATALOG = "compatibility/disk-init-stack-decomposed-sharded-compile-ci-inputs.json"
LAYOUT_PATH = "compatibility/disk-init-stack-decomposed-sharded-compile-ci-layout.json"
EVIDENCE_CONTRACT = "compatibility/disk-init-stack-decomposed-sharded-evidence-restoration.json"
BOUND_PEER = "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/independent-review.json"
BOUND_ROOT_REVIEW = "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/root-source-review.json"
TOOL_MANIFEST = "validation/brk-mlock-original-compile-8180/archive-manifest.json"
TOOL_REPORT = "validation/brk-mlock-original-compile-8180/original-report.json"
TRANSPORT_MODE = "artifact-only-v1"
VIEWS_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
VM_SHA = "e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b"
ACTUAL_BINDING = json.loads(r'''{
  "schema": "heptakernel.stack-decomposed-sharded-compile-ci-actual-binding.v1",
  "status": "SIX_ACTUAL_SOURCE_RECEIPTS_AND_BOUND_OBSERVER_FROZEN",
  "qualifications": {
    "path": "compatibility/disk-init-stack-decomposed-sharded-compile-prerequisites.json",
    "identity": {
      "bytes": 1974,
      "sha256": "7da0af4832e4eec0f4d97a73d4793c0038d24b35f0a55a1880ea72431b506624",
      "git_blob": "421ddc052d4e5db8c2463b1a77a1e8d961a830c7"
    }
  },
  "bound_observer": {
    "path": "tools/check_disk_init_stack_decomposed_sharded_objects_bound.py.in",
    "identity": {
      "bytes": 50496,
      "sha256": "c76f6e4d2a61abbc59ac3457b1b400ade92b9e0c78997aa7d49326173e2c2b4e",
      "git_blob": "a8cfb95a95071661e4c08357b72cdeeeee305e80"
    }
  },
  "bound_observer_review": {
    "path": "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/independent-review.json",
    "identity": {
      "bytes": 9672,
      "sha256": "c0610009529b3536bde76ba1ab4ec9ac9fb165f7b431b23c9c769de70dc30861",
      "git_blob": "778b8700cc069b36ec197118a878309a22743ab5"
    }
  },
  "restoration_contract": {
    "path": "compatibility/disk-init-stack-decomposed-sharded-evidence-restoration.json",
    "identity": {
      "bytes": 145363,
      "sha256": "c7e4b91dd88e6af71a078c9bd51573ac2f1687f261dbc35f50264ba3074ca942",
      "git_blob": "d879627aa4004a67dfe8bde4dd3d1e7ad5228231"
    }
  },
  "bound_observer_root_review": {
    "path": "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/root-source-review.json",
    "identity": {
      "bytes": 10510,
      "sha256": "81b3eed00a7ba8e1c55fc5701720e8e25ca22992d1f6dfffcace2d514604f12e",
      "git_blob": "a39d15337abeef406ad5d1d4e2d94c2cdc8034b8"
    }
  }
}''')
FIXED_INPUTS = json.loads(r'''{
  ".github/workflows/anon-map-outlined-source-model-shards.yml": {
    "bytes": 5108,
    "sha256": "4ace4697eb9e76b19c553f3f11784b8f4a26bd78da94336b0e9705cf466f779c",
    "git_blob": "3e441b929ce07ddfd15f30002c1f306ddf558bb8"
  },
  ".github/workflows/linux-vm-committed-as-batch-original-compile.yml.in": {
    "bytes": 3588,
    "sha256": "8bebfb6f5e69ef2c2d309c47829223734a2c7892f6689b40240d8a414dd829f6",
    "git_blob": "0e9d2ebd4a6db079ec1b96557efc4aa5c0e46ce0"
  },
  "compatibility/disk-init-anon-map-outlined-abi.json": {
    "bytes": 5479,
    "sha256": "082d5801273518ff1db71396e57ca167c483844f56c8ec3f7f6a6d8355488294",
    "git_blob": "239999dbd85b13e24a4335edd12068c17850f6c7"
  },
  "compatibility/disk-init-anon-map-outlined-model-plan.json": {
    "bytes": 3855,
    "sha256": "ac0a14c0a694992afc6c05faaf9189f0fa61a9d80cdcb89aed8ac33d7f8b73e8",
    "git_blob": "ba2fb7f624128505f5fc3f316ea641d781f42192"
  },
  "compatibility/disk-init-anon-map-outlined-source-proof.json": {
    "bytes": 6381,
    "sha256": "938085e8765b7c4d4ee105357c3c75cd42709dd3e368c579c64442c2410939bd",
    "git_blob": "69037c80ab91e91472850fedf6574d4a8180862b"
  },
  "compatibility/disk-init-brk-mlock-stack-inputs.json": {
    "bytes": 3057,
    "sha256": "150a0c8499d649be502757bc80f2ecb57019d0e6f3e4a4f6bdb7c1410cb1d759",
    "git_blob": "f4bae7ad9308e9912f9cf47153f13f199d918c84"
  },
  "compatibility/disk-init-brk-mlock-stack-vm-frame-abi.json": {
    "bytes": 15834,
    "sha256": "d83c211d8b64b52c61f0a176eb9300178ec39c2db6980beeded07fe6eb3ff1ed",
    "git_blob": "201327cc7cabf40b3f42b88c4598bc376fb68cde"
  },
  "compatibility/disk-init-brk-mlock-stack-vm-frame-source-proof.json": {
    "bytes": 68896,
    "sha256": "bc4725b91263aae8db94990ddf2eaaa8de667f6cb94a8f25900847b2e8975293",
    "git_blob": "3dbba854c9bb69354f2192986564814be3d3b3a0"
  },
  "compatibility/disk-init-brk-mlock-vm-frame-abi.json": {
    "bytes": 45861,
    "sha256": "28b8acf5be1b3c1be599657b64b57762667494b25cdda0499049bd3d946786ac",
    "git_blob": "95e3df228c173790c1e42152a70cbd73fe48efd3"
  },
  "compatibility/disk-init-brk-mlock-vm-frame-source-proof.json": {
    "bytes": 84134,
    "sha256": "23b664248438345e254f0a72dd68c255441492e9f1244648ea342411ce4a93c4",
    "git_blob": "e3cf5da02e844a620de612907e2fb99759e229c3"
  },
  "compatibility/disk-init-stack-decomposed-compile-inputs.json": {
    "bytes": 16083,
    "sha256": "67b215c7560c0616c05fdf7157f808c5e94098687292203da5e734141365f23f",
    "git_blob": "edcb19df9de91a029153ebcb51f19a350b6eb15f"
  },
  "compatibility/disk-init-stack-decomposed-sharded-compile-ci-inputs.json": {
    "bytes": 34835,
    "sha256": "2dd2dd189ea2e0431fb03892c8d55697019a62486359b7e41d89c88479eccc72",
    "git_blob": "58daad680158687e8017c3abda9ef0a9661fd837"
  },
  "compatibility/disk-init-stack-decomposed-sharded-compile-ci-layout.json": {
    "bytes": 203647,
    "sha256": "6febed0b55487bd0e372b6fc638d127291138fc49af160b4dbddb260830fc709",
    "git_blob": "e1f84067e5524804e865ac530a10f05182dabb2f"
  },
  "compatibility/disk-init-stack-decomposed-sharded-compile-inputs.json": {
    "bytes": 84704,
    "sha256": "2037eb2779617b1af1bb472adea9f902abd23f93c3fe01776091fc6ef247e472",
    "git_blob": "0817975671313a2377339eb71d7bb6d45230f549"
  },
  "compatibility/disk-init-stack-decomposed-sharded-compile-prerequisites.json": {
    "bytes": 1974,
    "sha256": "7da0af4832e4eec0f4d97a73d4793c0038d24b35f0a55a1880ea72431b506624",
    "git_blob": "421ddc052d4e5db8c2463b1a77a1e8d961a830c7"
  },
  "compatibility/disk-init-stack-decomposed-sharded-evidence-restoration.json": {
    "bytes": 145363,
    "sha256": "c7e4b91dd88e6af71a078c9bd51573ac2f1687f261dbc35f50264ba3074ca942",
    "git_blob": "d879627aa4004a67dfe8bde4dd3d1e7ad5228231"
  },
  "compatibility/hia-vm-views-toolchain-lock.json": {
    "bytes": 63954,
    "sha256": "485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8",
    "git_blob": "765e65820585c25c1eb308ffc884d109d7d09671"
  },
  "docs/disk-init-anon-map-outlined.md": {
    "bytes": 6328,
    "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589",
    "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053"
  },
  "docs/disk-init-brk-mlock-stack-vm-frame.md": {
    "bytes": 7558,
    "sha256": "8d1c18c47f6d9f47b7e12ae1053057d921fe4275890eca55208ca1105ec83acb",
    "git_blob": "ee9c91c8e5273a63bde98ca81a2a85947f6af388"
  },
  "src/disk_init_anon_map_outlined.hepta": {
    "bytes": 72419,
    "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4",
    "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275"
  },
  "src/disk_init_brk_mlock_stack_vm_frame.hepta": {
    "bytes": 316962,
    "sha256": "38a985e2841d73af703f12cdc847f481e25042b7494a3707688152cb7e98ab5d",
    "git_blob": "33cff122ff4590568e733d550aa99d0fd89ef41a"
  },
  "src/disk_init_brk_mlock_vm_frame.hepta": {
    "bytes": 312118,
    "sha256": "d0da3055c4dd5fe99047a441e5454d1205114ecdb919ee10a4897b00cd3639ba",
    "git_blob": "7d84d40df49ba7067f5f4db8f2bf6dc773c30376"
  },
  "tools/author_disk_init_anon_map_outlined.py": {
    "bytes": 11148,
    "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8",
    "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3"
  },
  "tools/author_disk_init_brk_mlock_stack_vm_frame.py": {
    "bytes": 42149,
    "sha256": "6b8e82803c4c58f49f8fd48053ac5d81ec23ae67c66ade747db773fa3f4d6cb4",
    "git_blob": "d9ef4d124fcb44ea71c0714dd9e4b4c90b0b9984"
  },
  "tools/author_disk_init_brk_mlock_vm_frame.py": {
    "bytes": 42265,
    "sha256": "f39c6f2977a997265812c67dccdd7ffb9ac31ae93992377a03023dd8bda96170",
    "git_blob": "b3c89b8da4515840d2603845d08db97ca0072823"
  },
  "tools/check_disk_init_anon_map_outlined_shard_ci.py": {
    "bytes": 40899,
    "sha256": "080aee66318022d49733f9df58eaebfbe9ffbe9e3daac14a98e0f2b00d58b726",
    "git_blob": "d8a8c70caf2aff390c4e46f55851196520260b15"
  },
  "tools/check_disk_init_anon_map_outlined_source.py": {
    "bytes": 56419,
    "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497",
    "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78"
  },
  "tools/check_disk_init_anon_map_outlined_source_shard.py": {
    "bytes": 63974,
    "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57",
    "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd"
  },
  "tools/check_disk_init_brk_mlock_component_objects.py": {
    "bytes": 21033,
    "sha256": "54acbd01193b350c6cf208abc1e13cdf89c04ee5e3f05cfd801fe07cc3a763ed",
    "git_blob": "e21488d7a35afc779e9650af2af10509049b03be"
  },
  "tools/check_disk_init_brk_mlock_component_stack.py": {
    "bytes": 37085,
    "sha256": "1704443ffbdef1ad73e99eedeb6f7fb74810951c11f4889c86643478ffb6ccb3",
    "git_blob": "77f8f4b7359234c94e7aad50018cbb72c123d889"
  },
  "tools/check_disk_init_shared_frame_objects.py": {
    "bytes": 24027,
    "sha256": "fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5",
    "git_blob": "9db079c9cea596c818119c425f3d9ce5ee15a585"
  },
  "tools/check_disk_init_stack_decomposed_objects.py.in": {
    "bytes": 35178,
    "sha256": "61a3f098f27a0b286002fa7eb0ab6cafbd4358c0dcc30fd1e3d13dc5c6589132",
    "git_blob": "bc274ec329e6cadf5c2a6669f37f0c953b1ed600"
  },
  "tools/check_disk_init_stack_decomposed_sharded_objects.py.in": {
    "bytes": 50434,
    "sha256": "607b5733a8acf36e4ae47e5488bd3b6aa97d8e5ed146d698e43aeddcca9bdbb0",
    "git_blob": "3f968b8f1545e4f2a69bd3a7d4d5c49e5cc450ec"
  },
  "tools/check_disk_init_stack_decomposed_sharded_objects_bound.py.in": {
    "bytes": 50496,
    "sha256": "c76f6e4d2a61abbc59ac3457b1b400ade92b9e0c78997aa7d49326173e2c2b4e",
    "git_blob": "a8cfb95a95071661e4c08357b72cdeeeee305e80"
  },
  "tools/check_linux_vm_committed_as_batch_compile_ci.py.in": {
    "bytes": 99400,
    "sha256": "278022a4f9e7a2368ec79c665a74dfebba55b61d8775419170231cd2dbdd2a3a",
    "git_blob": "d002cf8de8f6b9bf59fc36e2d8b9d11f8b396a30"
  },
  "tools/check_saved_anon_map_outlined_shards_ci.py": {
    "bytes": 120212,
    "sha256": "67da8574a3303c93260ad821752e3ee66a6c580bfefa5ff0e768aa14f7bf4f86",
    "git_blob": "73aedec4f35ac29392bf4127a150e20917bfaea2"
  },
  "tools/hia_link_disjoint_overlay.py": {
    "bytes": 9775,
    "sha256": "9d657c072b5b8181a20fe39378a21582dcca568cbd6073e1e6804307c91407a4",
    "git_blob": "53524b17d126dce551c69d81f4610210a2629d6a"
  },
  "tools/hia_vm_views_overlay.py": {
    "bytes": 9417,
    "sha256": "8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f",
    "git_blob": "2e070db2beb39ae3cb7757adc8e79e5ca92041ad"
  },
  "tools/restore_disk_init_stack_original_compilers.py.in": {
    "bytes": 12532,
    "sha256": "6bebc5de120fc531b3feefd18ee465f07019258db909a66e645c800ba65e9f33",
    "git_blob": "7bbe5fd4b43e6ccb6e84d47b322e01e3644fda0a"
  },
  "tools/review_saved_anon_map_outlined_shards.py": {
    "bytes": 158862,
    "sha256": "fecd532ded79ec0d1e675bc315060b80a94a24cfbfa23b83b0557a1e3b403b56",
    "git_blob": "5b2d98684513a67a19f18af601dad42c018a9800"
  },
  "tools/vm_views_contract.py": {
    "bytes": 7283,
    "sha256": "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509",
    "git_blob": "30323355710870075cb8793e573262cd9f5afaf1"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/complete-remote-reassembly.json": {
    "bytes": 14869,
    "sha256": "b1b3f815ae2f0af42d1373f3c3d20569fb43a5f1d439bf47c1c35545a0478123",
    "git_blob": "426035199feea332bf90178c1b14d7441dff58e0"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/derived-union-permutation.json": {
    "bytes": 508410,
    "sha256": "5aa299ad08f36b360700a00dbde8d599bc993eab15096f8680bd0887ffe4d85a",
    "git_blob": "3222f78bc13164491e057099d4a956de46e63a80"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/root-complete-transport-review.json": {
    "bytes": 28473,
    "sha256": "b23754a8c6d1f20a87054e397d65a27553359fc37c16c3489648419987e0c939",
    "git_blob": "37cb5b52d4db373a1a12d4f223d76b0af596c045"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000000.b64": {
    "bytes": 524289,
    "sha256": "b1c6ceb8c57a4708d5b9f5e7244a845c37961f8fe953c097063bcac6d9aca0d2",
    "git_blob": "4d83c1ee16371886042e31ae9631455bcbec8499"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000001.b64": {
    "bytes": 524289,
    "sha256": "c7bad47d1347b403c704dd48e2e4a33f335a0d6044f9d5ec62418f55b2d54aae",
    "git_blob": "94872faab21ed677c180036a174003db6badc6b9"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000002.b64": {
    "bytes": 524289,
    "sha256": "bcbc0d1936badceb531b73770c4a382ded4bd7921dae302dd5585f859a9e6c23",
    "git_blob": "232b9bb21e2063dd005d03305b7bad1bdfad8500"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000003.b64": {
    "bytes": 524289,
    "sha256": "cce0087db02204ede9f5ca3ea81ede27648257593c8f3d63527b0d84cb293d4c",
    "git_blob": "a76ff6cc4d19df2490c05afa2ccadbab62d918fa"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000004.b64": {
    "bytes": 524289,
    "sha256": "5a3b7b83a326f211a3dab01222ee5204c0fb836124b8f4a371db59a6416f0e87",
    "git_blob": "216986ffb5998a0632aec47b8d20ea56fdae55ce"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000005.b64": {
    "bytes": 524289,
    "sha256": "b49a30885d9b918759e27c2507e57a107113b60294abcf869d08d15159904efa",
    "git_blob": "a3e6256fe024b8b44466e4e453054599493b2270"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000006.b64": {
    "bytes": 524289,
    "sha256": "e8c731f58259622f3f78cda552a57e95cee9614e0d019b7ab2d4159a3968fa7f",
    "git_blob": "1437a12a387769389b512aec8d51fd7dfaf90cc6"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000007.b64": {
    "bytes": 524289,
    "sha256": "f0dd91f56a1aa1cffe252b612b9094127d5b47d23ab341ed143f395908748786",
    "git_blob": "199aaaa221489ffd6a857a74cb8567299fbc9266"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000008.b64": {
    "bytes": 524289,
    "sha256": "47887a81133c956021ccaf2e9c3f903e552a613609e6f530135a5f3e8e970c43",
    "git_blob": "2ceca63378977915f33dd7dc6cffe9f0497049d5"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000009.b64": {
    "bytes": 524289,
    "sha256": "4669cd4b4bbd830a7d016f91c3aa820c6246f6b33a9c529890d7fa6c4f629e49",
    "git_blob": "0aaf41bea1f155aab60e13b386806fe802d0a7eb"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000010.b64": {
    "bytes": 524289,
    "sha256": "d47194474985724d0a483d49eb2a524de171cf47b81ba131721544bdc2d32023",
    "git_blob": "6b29776760a846174a628395af229ac49e9ab701"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000011.b64": {
    "bytes": 524289,
    "sha256": "cd80ff8a952d1fe8874394b42d2ca91014f7695a0659a5cac087308785d09aff",
    "git_blob": "557e960c6ed5411060fb5e287abb448dd9e76c13"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000012.b64": {
    "bytes": 524289,
    "sha256": "0ed0e26927c3566ec767770a7d1ae51fc02dc6a0fc8ea9f26deb07a478284ec8",
    "git_blob": "0ae865e2c0f762e417d3227fe461a59696b336d4"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000013.b64": {
    "bytes": 524289,
    "sha256": "6db1fb11ba4acea6bf1aaaca8d01c225968581f49141e103ce2d117993992e3b",
    "git_blob": "2d6dc6e4158f7c756477b2d0347a67cc664fded4"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000014.b64": {
    "bytes": 524289,
    "sha256": "6965f7a0a92cd7b1f2c4b8f6e1b6d44480157fb1715fb55a64ab2189935ba332",
    "git_blob": "c3cac78b013d4bc1cec85a0d100aa721511d29b8"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000015.b64": {
    "bytes": 524289,
    "sha256": "d7e681fe9d449ee236e147b41a40fc0ab20c655161f644704480bcc1724326a0",
    "git_blob": "7d82921e3d0f3311cbdf96fee2fd1889de943f48"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000016.b64": {
    "bytes": 524289,
    "sha256": "b851a35ae7aafd9ccc1078e2c0c18859ec88517629cfe0efa4011825ae97c92d",
    "git_blob": "c0f5da744046b7d4e57d7c587a779f0e6e8f8580"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000017.b64": {
    "bytes": 524289,
    "sha256": "73c4b8c6b7bb83dc1171f27bf87d675216075f5a276e6afabda25e4a39d2946c",
    "git_blob": "c86cd0dc483b8cc241d280d1455ce93f56d6c4fb"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000018.b64": {
    "bytes": 524289,
    "sha256": "7e9c6b5e8472ea6772f40f3967a47c70da2e415649fd525f56fb4c4893fe88f2",
    "git_blob": "ae0c6d5a22f33312b395147495ec1def41bfc539"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000019.b64": {
    "bytes": 524289,
    "sha256": "f5185135317feb10425acde85754409e32eb456e4195d7a61a402f77fc03c895",
    "git_blob": "e6576d0282434f6ef2b5592216aba3c93c43d644"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000020.b64": {
    "bytes": 524289,
    "sha256": "db83b183f717e6040de1cce817685b226a1c155a0225595d83d8eb54a07bbfd9",
    "git_blob": "5a68b1ec5748a9cf2ae9e5ba533446047a4b1c90"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-000021.b64": {
    "bytes": 375609,
    "sha256": "3ff02eca5bc3a8c5a3be4e2aa664b5cfeae84b41dd655ac3cb2609f5ad5f9a16",
    "git_blob": "b00e4ffaa500015c2363ca66c68d9f79ed9e177a"
  },
  "validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-transport-manifest.json": {
    "bytes": 21320,
    "sha256": "4678984633332aaca33388b415ad4958b2f3e73fe36d0d26891f06f21233fae2",
    "git_blob": "f6c4ce7090c22f82cf6c2e322464030dbdb97e4f"
  },
  "validation/anon-map-outlined-source-8180/delivery-manifest.json": {
    "bytes": 7619,
    "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899",
    "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6"
  },
  "validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": {
    "bytes": 5667,
    "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec",
    "git_blob": "7e36f80594a843249aa91c66693684a266c5a150"
  },
  "validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md": {
    "bytes": 12791,
    "sha256": "5a16fa15408f59b306635dfaffce222e1246bcdc11850a1ced003f01bef10df5",
    "git_blob": "e0fe030d4f14e2e76b3cd7ae8660ecdb176df477"
  },
  "validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": {
    "bytes": 70222,
    "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a",
    "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"
  },
  "validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta": {
    "bytes": 70151,
    "sha256": "022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3",
    "git_blob": "d340872a8cba3643b8170e87b9f63fe5e5eb1fb4"
  },
  "validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py": {
    "bytes": 13899,
    "sha256": "35980efad6cf5ca612a18088d30d6feb96058bf4608db57af0509b6f885ea94d",
    "git_blob": "c0480e3f3bae95d5fda7b0bcc27c489774058e77"
  },
  "validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py": {
    "bytes": 27033,
    "sha256": "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a",
    "git_blob": "8fb9d238776a1fb41c13445e990dffea1c3335b6"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "validation/anon-map-outlined-source-8180/root-source-review.json": {
    "bytes": 10965,
    "sha256": "edb49a045e8428e860c28dfeb40fe817c631abd08f6581e965f899ab7a497eac",
    "git_blob": "483f42f7374856930ba9b6733150dc027d217566"
  },
  "validation/anon-map-outlined-source-8180/structural-mapping.json": {
    "bytes": 29022,
    "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9",
    "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f"
  },
  "validation/anon-map-outlined-source-8180/text-readback.json": {
    "bytes": 705,
    "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618",
    "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7"
  },
  "validation/anon-map-outlined-source-shards-8180/independent-review.json": {
    "bytes": 9759,
    "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4",
    "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/official-artifacts.json": {
    "bytes": 2299,
    "sha256": "cb361d99be03fa6a6f2bc63dc634b57b403f77ed583d3a7371b6c2d7284ad428",
    "git_blob": "d6b5da9ba4c0353219237fac6f65a128a5159fa1"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/official-jobs.json": {
    "bytes": 8894,
    "sha256": "93d8950c01dd2b7bad30099c2c39eaf1ab9b0ae7fb5377a44f927f2e62797f9c",
    "git_blob": "e53fe38363b89483e6fcc27656822908b2957b12"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/official-run.json": {
    "bytes": 13835,
    "sha256": "30657549a2621ce333edeab682376f405a6bd24459c79deb0c7d1a7657bfbbcc",
    "git_blob": "c1d9c85a8de29022248eb42e18a54ac17273c36f"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-0/archive-manifest.json": {
    "bytes": 14505,
    "sha256": "8dc962eb37886f8bfccdb81b75357526180a94ba8619ef2303e822364fffc318",
    "git_blob": "3365f6d9ef60b8a92a6f3df08ab603d2bad696e0"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-0/evidence.tar.gz.b64": {
    "bytes": 2927093,
    "sha256": "f30e635cc1aeb5cda0397aa10654ca16393b564d80160bdf7d97d9ce0ae057d6",
    "git_blob": "5c9d72d6c36b9fe46dbb85201281aa166ee81290"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-0/job.log": {
    "bytes": 3143639,
    "sha256": "7bff6ed9c94cc964c83159aeb324dad57c1b8d881586ed2128a3d35f518145b7",
    "git_blob": "8e54904f7b22ded2bfff8514cf2ecdf76c3923b2"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-1/archive-manifest.json": {
    "bytes": 14505,
    "sha256": "df3ab6e64feacf6140121a10b7a9249a3d41d08564d1cac1124e6086f8f952d2",
    "git_blob": "5fc4cac811a2b656477a29034e26226b84c0271c"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-1/evidence.tar.gz.b64": {
    "bytes": 2930461,
    "sha256": "1cbab1df597db4c167500b487041579d7c1f722248179d8c23df8fada8d16ea0",
    "git_blob": "8a2db0fe31fd31859ed0c786e3b5593bddbce8f1"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-1/job.log": {
    "bytes": 3146512,
    "sha256": "daa09a6d36d52b7901011b8172e38b3ddb838848389a0032294b7bbbfc08258d",
    "git_blob": "6d7283238770f6e88e830f16df2a4b177b58a463"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-2/archive-manifest.json": {
    "bytes": 14505,
    "sha256": "e1667b3b6ec5169aa909310a2f0948a5e413ba04d4b8aab37f063b5886278e38",
    "git_blob": "ffed60a5422fc875e552a448e7edae0cf572da2d"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-2/evidence.tar.gz.b64": {
    "bytes": 2745873,
    "sha256": "3e49c1c841e31af127c0eafbda6b5326e633dc91c34a4a4815b14a17a432b042",
    "git_blob": "5d0cf671dced193c045f4882876f00b11237e48d"
  },
  "validation/anon-map-outlined-source-shards-ci-49991223594/shard-2/job.log": {
    "bytes": 2956614,
    "sha256": "23d83f1c6ace8c75ff59cc359181338b8ef5d70032b1510d2b6fe0473d8c1f81",
    "git_blob": "e4d6a8165ff14cf63bc2dee3fc0cbc52a936b8c9"
  },
  "validation/brk-mlock-component-stack-8180/original-stack-report.json": {
    "bytes": 1827027,
    "sha256": "09cc73ecf490100e9c17a053f54128b03c2bd8dd09a8c411fbd668aa940ce546",
    "git_blob": "3910fb0d304314ce1be14ae6a7492ad0ea32de63"
  },
  "validation/brk-mlock-original-compile-8180/archive-manifest.json": {
    "bytes": 462943,
    "sha256": "c181f6a947736ee73ae2b1291db9e50f3b22a88858af55a6dc0e7cf77356a7c6",
    "git_blob": "b74a112db94b37a28debf61cea83518ac106fe20"
  },
  "validation/brk-mlock-original-compile-8180/original-report.json": {
    "bytes": 197817,
    "sha256": "48b984f104a7e90d94cee812db79401039d1c1783b226df808f229b9066cad1a",
    "git_blob": "484814fa858800e8ee7dd5393c52dfab418c4a69"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0000.b64": {
    "bytes": 524289,
    "sha256": "79f21baed5a0c2f53b8c1788f780e6d96ad45b7feec9ca0ce5464755665d2961",
    "git_blob": "dfe89a72c4f218a4e00f38f04862a60b849e26e8"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0001.b64": {
    "bytes": 524289,
    "sha256": "a4680115cf03b5986d85794bd7e1bc2cfee8443f8181807112492a3be1d3d730",
    "git_blob": "34453fd1482a126bb7c23046f50d960fd9c86198"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0002.b64": {
    "bytes": 524289,
    "sha256": "40a2a925b8c7d34da283d6106b734c33b15774cdd810b970ebe5f7828d19aec7",
    "git_blob": "cc8d9b716e8d76948b661479a74c12530d0f0165"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0003.b64": {
    "bytes": 524289,
    "sha256": "57d7ae13dfc1cefa9a3bcd13aca28719c746b16769ff4ea8c6e9d19afa52cd6d",
    "git_blob": "5a74e13e528fb927c2c58024bb0319d9844fe12a"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0004.b64": {
    "bytes": 524289,
    "sha256": "e2b80b9f5c1d30581cb29d474ade244c4b368bc14bbaa2c4026c6031862ff095",
    "git_blob": "5276caff9ae2593cca71de1454159ea10eef6f45"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0005.b64": {
    "bytes": 524289,
    "sha256": "c05cabc3a36f10f63d77c6efb8de6e6fd5e391550c48d53e5414e2fee6c0d8d4",
    "git_blob": "e417d3d6e6e48fdbf9096369ef1702faff4faaf3"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0006.b64": {
    "bytes": 524289,
    "sha256": "b3f00e8aa423da69721186def93db53cfcf01242f7b9be9ec1b6c6a150eace4a",
    "git_blob": "f3603eb1699dda64d65a77b1a51aa3c5d737b41f"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0007.b64": {
    "bytes": 524289,
    "sha256": "15d1f8d9734d7c4c858ca772ceee535a49e62d98a841dd0723c4e7055df7e882",
    "git_blob": "5685c7214f60fc09fd0bcad7c11b66b0c2b6e432"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0008.b64": {
    "bytes": 524289,
    "sha256": "a3499dfeb21f430e67da51bfd16ca6b9edd54d91cff98eb82899f2468f8abb84",
    "git_blob": "e6779e50098458965c0df08c6b0a535f5bd03076"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0009.b64": {
    "bytes": 524289,
    "sha256": "5c63ae0cfecfd49b6b7675cbe6136935f367b713abe7dfed5467ca0726d8a781",
    "git_blob": "c55e6f28e08c2697d79c879b3714d2280e8ef8f9"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0010.b64": {
    "bytes": 524289,
    "sha256": "e88c6dcaff123dd0d07d7402fdd795fb23878372adfc64d854d3d2cee4b04718",
    "git_blob": "5199527795309487d479f2b774df17c9f2a9eae7"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0011.b64": {
    "bytes": 524289,
    "sha256": "85670f62d7e0e03f7a01a0a9db09780a57509862ef788081d8024eebc7709517",
    "git_blob": "f15308d2b3c53a0339e3a55f0868835c0cf880d8"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0012.b64": {
    "bytes": 524289,
    "sha256": "7408cdd206a7c8f406c1d4dc7cb7520e347cd687c1bcce3e05627a3625484212",
    "git_blob": "e22719179a64f7288250ba312605cedefc2dd382"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0013.b64": {
    "bytes": 524289,
    "sha256": "48e43da05305b8df0546721542a9de66e152802ba4bfc976420117dc8f58173b",
    "git_blob": "b1bcdb8324bdb9db2b4c84f2068bb3da54dd0ec9"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0014.b64": {
    "bytes": 524289,
    "sha256": "29e27da39428a17dc170866a3c49b85f54a1fd9e3c3cf771b42ae198320eac01",
    "git_blob": "c3aefc4ab10d631fb9420affd2d45ff800933069"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0015.b64": {
    "bytes": 139421,
    "sha256": "a9252c61b46fda9e5dfe1f3234dc9d6aa29d113f47d1b59d68ba978cf026dc6a",
    "git_blob": "7c5e667f638fd0df9507046ab040619c85365890"
  },
  "validation/brk-mlock-stack-source-8180/delivery-manifest.json": {
    "bytes": 3781,
    "sha256": "b6f1855b4b78524209cf03b9b8e48d771cb8e07cd889193ddd9d63035ca4bdff",
    "git_blob": "c5938b1408f2edf9b9746bc0c06763eed126916d"
  },
  "validation/brk-mlock-stack-source-8180/independent-review.json": {
    "bytes": 13216,
    "sha256": "68ecfc3db1eb376fc6191c35781a567fe963ba4c2c32228d7390025a11245e65",
    "git_blob": "3e6f2bf19c28e9fe696ccd15e42a4952a6ee194a"
  },
  "validation/brk-mlock-stack-source-8180/source-construction.json": {
    "bytes": 76714,
    "sha256": "7a4e227ca5859611091d0ef9ebd3aa4e78ff45bb0f04e70dc50d39026e123d73",
    "git_blob": "9d69d75a4f012944abcec9a84cdac737a9a83874"
  },
  "validation/brk-mlock-stack-source-8180/source_relation.js": {
    "bytes": 21922,
    "sha256": "82d2838f3da2f361a7d495da373a262893074a9610d2006a79f046a546712ca9",
    "git_blob": "19cb7ea034fdc7b60a17b513c1fa732cff23f5d0"
  },
  "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/independent-review.json": {
    "bytes": 9672,
    "sha256": "c0610009529b3536bde76ba1ab4ec9ac9fb165f7b431b23c9c769de70dc30861",
    "git_blob": "778b8700cc069b36ec197118a878309a22743ab5"
  },
  "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/inputs/actual/anon_author_check.json": {
    "bytes": 477,
    "sha256": "e889bb36d7af6b97aecc6bfe2bb67a1b214e102f1c539576b123370ad7f95729",
    "git_blob": "c95276dbe8002cf8f52c1a092a61f3d48113b958"
  },
  "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/inputs/actual/anon_saved_shards_union.json": {
    "bytes": 168303,
    "sha256": "75da2ddd8508f1c9f9ef0119fc06f9827c8f20a875000f88bd23a84cf5ea5175",
    "git_blob": "823ce1a64aadb39bd65e3862da7be05b7db6ade0"
  },
  "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/inputs/actual/vm_author_check.json": {
    "bytes": 4899,
    "sha256": "d9179867373f2c0461c9f5d0adaa31d83fb0acb8eef5f6ed66d6f50edd4d7466",
    "git_blob": "693eab8150183e100c0a2fb0266850d3bc64b5d0"
  },
  "validation/disk-init-stack-decomposed-sharded-bound-compile-8180/root-source-review.json": {
    "bytes": 10510,
    "sha256": "81b3eed00a7ba8e1c55fc5701720e8e25ca22992d1f6dfffcace2d514604f12e",
    "git_blob": "a39d15337abeef406ad5d1d4e2d94c2cdc8034b8"
  },
  "validation/disk-init-stack-decomposed-sharded-compile-8180/independent-review.json": {
    "bytes": 10745,
    "sha256": "cf8f5bdc33b2ae5e57e2444a324b139cb986de4be488fb4b27ac75884c2b9ade",
    "git_blob": "a74c7603ac27125c0a9db850e254f8801065de18"
  },
  "validation/disk-init-stack-decomposed-sharded-compile-8180/inputs/original-three-shard-custody.json": {
    "bytes": 63078,
    "sha256": "53361f1586d55c01b1cf7c06980ef13bcf1c2f5987c942a75e423ae5900c8161",
    "git_blob": "1b02d77667a7f4fce99337352c56ae4883710344"
  },
  "validation/disk-init-stack-decomposed-sharded-compile-8180/inputs/original-unbound-union-reviewer.py.in": {
    "bytes": 105414,
    "sha256": "40d7a7875cd34fc4e4c909b834918a4c1172621bc9b20ad1001d359e7d62c21b",
    "git_blob": "724b199fbe086177674f746c0cb412fb6087f60a"
  },
  "validation/disk-init-stack-decomposed-sharded-compile-8180/inputs/union-source-review.json": {
    "bytes": 12580,
    "sha256": "857778964e206416f11053d80f8c8123b9fae2070304017d0588b01b2627c245",
    "git_blob": "da78c50a4a99c0186f48410e7d2d8c7cb640084a"
  },
  "validation/disk-init-stack-decomposed-sharded-compile-8180/root-source-review.json": {
    "bytes": 28101,
    "sha256": "41dba3aacf51d7fb1569ed01e68ffbf23499aa5ff992f54d01ed7ebc209a1bcb",
    "git_blob": "d72dbec9471f66fad2c384d351aa04cfed71e938"
  },
  "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  }
}''')
PHASE_TIMEOUT_SECONDS = {"restore": 300, "objects": 600}
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
CI_SCHEMA = "heptakernel.stack-decomposed-sharded-original-compile-artifact-only-ci.v1"
FILE_MARKER = "HEPTAKERNEL_STACK_SHARDED_ARTIFACT_COMPILE_FILE_V1"
PART_MARKER = "HEPTAKERNEL_STACK_SHARDED_ARTIFACT_COMPILE_PART_V1"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def serialized(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular file: " + str(path))
    need(0 <= info.st_size <= MAX_MEMBER_BYTES, "bounded regular file: " + str(path))
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "complete read: " + str(path))
    return raw

def safe_path(root, relative):
    rel = Path(relative)
    need(not rel.is_absolute() and bool(rel.parts) and all(p not in ("", ".", "..") for p in rel.parts),
         "fixed relative path")
    current = root
    for part in rel.parts:
        current = current / part
        need(not current.is_symlink(), "path symlink refused: " + str(current))
    need(current.resolve(strict=True).is_relative_to(root), "input within fixed root")
    return current

def remove_created(path, primary, label):
    try:
        path.unlink(missing_ok=True)
        return None
    except BaseException as cleanup:
        detail = {"operation": label, "type": type(cleanup).__name__, "message": str(cleanup)}
        try:
            primary.add_note(label + ": " + repr(detail))
        except BaseException:
            pass
        return detail

def save(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(read(path) == raw, "whole saved-byte readback")
    except BaseException as error:
        if created:
            remove_created(path, error, "remove partial newly created file")
        raise

def inventory(root):
    need(root.is_dir() and not root.is_symlink(), "regular output root")
    result, total = {}, 0
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "artifact symlink refused")
        if path.is_dir():
            continue
        raw = read(path)
        relative = path.relative_to(root).as_posix()
        total += len(raw)
        need(len(result) < MAX_ARCHIVE_FILES and total <= MAX_ARCHIVE_BYTES, "bounded complete archive inventory")
        result[relative] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result

def archive(run, output):
    before = inventory(run)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name, row in sorted(before.items()):
            raw = read(run / name)
            need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "member changed before archive")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "bounded compressed original evidence")
    need(inventory(run) == before, "all original run files stable through archive creation")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isfile() and member.name in before and member.name not in recovered,
                 "exact regular original archive members")
            handle = source.extractfile(member)
            need(handle is not None, "member byte stream")
            raw = handle.read(MAX_MEMBER_BYTES + 1)
            need(raw == read(run / member.name), "whole archive member bytes")
            recovered[member.name] = {**identity(raw), "mode": member.mode}
    need(recovered == before, "complete original archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.stack-decomposed-sharded-original-compile-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw

def export_plan(named_raw):
    result, total = [], 0
    for name, raw in named_raw:
        encoded = base64.b64encode(raw).decode("ascii")
        need(base64.b64decode(encoded, validate=True) == raw, "complete export base64 roundtrip")
        total += len(encoded)
        result.append((name, raw, encoded))
    need(total <= MAX_LOG_BASE64_CHARS, "whole log export would exceed fixed bound; complete artifact retained")
    return result

def publish_original_bytes(name, raw, encoded):
    count = (len(encoded) + 4095) // 4096
    print(FILE_MARKER + " " + json.dumps({
        "name": name, **identity(raw), "encoding": "base64", "part_chars": 4096,
        "parts": count}, sort_keys=True), flush=True)
    for index in range(count):
        print(PART_MARKER + " " + json.dumps({
            "name": name, "index": index, "parts": count,
            "base64": encoded[index * 4096:(index + 1) * 4096]},
            sort_keys=True), flush=True)

def exact_id(item):
    result = {key: item[key] for key in ('bytes', 'sha256', 'git_blob')}
    need(type(result['bytes']) is int and result['bytes'] >= 0
         and re.fullmatch(r'[0-9a-f]{64}', result['sha256'])
         and re.fullmatch(r'[0-9a-f]{40}', result['git_blob']), 'complete frozen identity')
    return result


def under(root, name):
    need(isinstance(name, str) and name and '\\' not in name and '\0' not in name,
         'relative path required')
    part = PurePosixPath(name)
    need(not part.is_absolute() and part.as_posix() == name
         and all(value not in ('', '.', '..') for value in part.parts), 'safe normalized relative path')
    result = root
    for value in part.parts:
        result = result / value
        need(not result.is_symlink(), 'symlink in path: ' + str(result))
    return result


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    def reject(value):
        raise ValueError('nonfinite JSON token: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)


def checked_name(value):
    need(type(value) is str and value and "\\" not in value and "\0" not in value,
         "normalized relative member name")
    item = PurePosixPath(value)
    need(not item.is_absolute() and item.as_posix() == value
         and all(p not in ("", ".", "..") for p in item.parts), "canonical member name")
    return value

def decode_packet(manifest_raw, base64_raw, expected_schema, expected_count):
    manifest = exact_json(manifest_raw)
    need(manifest["schema"] == expected_schema
         and manifest["all_regular_members_whole_byte_readback"] is True,
         "original archive schema and complete-byte observation")
    declared = manifest["members"]
    need(type(declared) is dict and len(declared) == expected_count,
         "exact original packet member count")
    need(base64_raw.endswith(b"\n") and base64_raw.count(b"\n") == 1,
         "canonical single-line base64 transport")
    packed = base64.b64decode(base64_raw[:-1], validate=True)
    need(base64.b64encode(packed) + b"\n" == base64_raw
         and identity(packed) == exact_id(manifest["archive"]), "whole original gzip identity")
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    plain = inflater.decompress(packed, MAX_ARCHIVE_BYTES + 1)
    need(len(plain) <= MAX_ARCHIVE_BYTES and inflater.eof and not inflater.unused_data
         and not inflater.unconsumed_tail, "one complete bounded gzip stream without trailing data")
    files, observed, end = {}, {}, 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as source:
        for member in source.getmembers():
            name = checked_name(member.name)
            need(member.type == tarfile.REGTYPE and member.isfile() and not member.pax_headers
                 and name in declared and name not in files and len(files) < expected_count,
                 "exact original regular USTAR member")
            need(member.mode == 0o600 and member.uid == member.gid == member.mtime == 0
                 and member.uname == member.gname == "" and member.linkname == "",
                 "original private data mode and canonical owner fields")
            need(0 <= member.size <= MAX_MEMBER_BYTES, "bounded original member")
            stream = source.extractfile(member)
            need(stream is not None, "original member bytes")
            raw = stream.read(MAX_MEMBER_BYTES + 1)
            need(len(raw) == member.size, "complete original member read")
            row = {**identity(raw), "mode": member.mode}
            need(row == declared[name], "whole original member identity and mode: " + name)
            files[name], observed[name] = raw, row
            end = member.offset_data + ((member.size + 511) // 512) * 512
    need(observed == declared and len(files) == expected_count,
         "complete original packet, without missing or extra members")
    need(len(plain) % 512 == 0 and len(plain) - end >= 1024 and not any(plain[end:]),
         "complete zero-only original tar terminator and padding")
    return files, packed, manifest

def verify_log_exports(log_raw, expected):
    file_marker = "HEPTAKERNEL_COMMITTED_AS_BATCH_SAVED_REVIEW_FILE_V1"
    part_marker = "HEPTAKERNEL_COMMITTED_AS_BATCH_SAVED_REVIEW_PART_V1"
    pattern = re.compile(r"^(?:\ufeff)?\d{4}-\d\d-\d\dT[0-9:.]+Z\s+("
                         + re.escape(file_marker) + "|" + re.escape(part_marker) + r") (.*)$")
    heads, pieces, total = {}, {}, 0
    for line in log_raw.decode("utf-8").splitlines():
        match = pattern.fullmatch(line)
        if match is None:
            continue
        row = exact_json(match[2])
        name = row["name"]
        need(name in expected, "no unexpected raw log-export name")
        if match[1] == file_marker:
            need(name not in heads and row["encoding"] == "base64"
                 and row["part_chars"] == 4096 and exact_id(row) == identity(expected[name]),
                 "single complete original FILE declaration")
            length = 4 * ((len(expected[name]) + 2) // 3)
            need(row["parts"] == (length + 4095) // 4096, "original base64 part count")
            heads[name], pieces[name] = row, []
        else:
            need(name in heads and type(row["index"]) is int
                 and row["index"] == len(pieces[name]) and row["parts"] == heads[name]["parts"],
                 "complete original ordered PART sequence")
            text = row["base64"]
            need(type(text) is str and 0 < len(text) <= 4096, "bounded original PART text")
            pieces[name].append(text)
            total += len(text)
            need(total <= MAX_LOG_BASE64_CHARS, "bounded complete original log exports")
    need(set(heads) == set(expected), "all four original saved-review exports")
    for name, raw in expected.items():
        need(len(pieces[name]) == heads[name]["parts"], "no missing original log PART")
        encoded = "".join(pieces[name])
        need(base64.b64decode(encoded, validate=True) == raw
             and base64.b64encode(raw).decode("ascii") == encoded,
             "all original logged bytes agree with the retained raw file")

def run_phase(phase, run, saved, report):
    need(phase in ("restore", "objects"), "only two fixed phase roles")
    source_name = RESTORER if phase == "restore" else BOUND_OBSERVER
    source_path = run / "inputs" / source_name
    need(read(source_path) == saved[source_name], "same exact child source bytes immediately before start")
    if phase == "restore":
        arguments = ["--repo", str(ROOT), "--output", str(run / "toolchains")]
    else:
        arguments = ["--repo", str(ROOT), "--restored", str(run / "toolchains"),
                     "--evidence-root", str(run / "evidence"), "--prerequisites",
                     str(run / "inputs" / ACTUAL_BINDING["qualifications"]["path"]),
                     "--output", str(run / "objects")]
    command = [sys.executable, "-I", "-S", "-B", str(source_path), *arguments]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": PHASE_TIMEOUT_SECONDS[phase], "start_new_session": True}
    record = {"phase": phase, "command": dict(declared), "spawn_attempts": 0,
              "process_starts": 0, "source": identity(saved[source_name])}
    report["phases"][phase] = record
    directory = run / "invocations"
    directory.mkdir(exist_ok=True, mode=0o700)
    start_path, finish_path = directory / (phase + ".start.json"), directory / (phase + ".result.json")
    start_raw = serialized({"schema": "heptakernel.stack-decomposed-sharded-compile-invocation-start.v1",
                            "phase": phase, "command": declared, "source": record["source"],
                            "process_start_not_yet_observed": True})
    save(start_path, start_raw)
    stdout_path, stderr_path = directory / (phase + ".stdout"), directory / (phase + ".stderr")
    process, problem, copied_stdout_bytes = None, None, 0
    started = time.monotonic()

    def forward_progress():
        nonlocal copied_stdout_bytes
        need(not stdout_path.is_symlink(), "phase stdout symlink refused")
        with stdout_path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= MAX_MEMBER_BYTES,
                 "bounded regular phase stdout")
            raw = stream.read(info.st_size)
            need(len(raw) == info.st_size, "complete observed stdout prefix")
        need(len(raw) >= copied_stdout_bytes, "original phase stdout truncated")
        if len(raw) > copied_stdout_bytes:
            sys.stdout.write(raw[copied_stdout_bytes:].decode("ascii"))
            sys.stdout.flush()
            copied_stdout_bytes = len(raw)

    try:
        with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            record["spawn_attempts"] = 1
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       cwd=ROOT, env=environment, close_fds=True, start_new_session=True)
            record["process_starts"] = 1
            while process.poll() is None:
                remaining = PHASE_TIMEOUT_SECONDS[phase] - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError("fixed " + phase + " phase exceeded its bounded timeout")
                try:
                    process.wait(timeout=min(5, remaining))
                except subprocess.TimeoutExpired:
                    forward_progress()
            forward_progress()
    except BaseException as error:
        problem = error
    finally:
        cleanup_errors = []
        if process is not None:
            try:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.wait(timeout=10)
            except BaseException as cleanup:
                cleanup_errors.append({"operation": "stop/wait our own isolated phase process group",
                                       "type": type(cleanup).__name__, "message": str(cleanup)})
                if problem is None:
                    problem = cleanup
        result = {"schema": "heptakernel.stack-decomposed-sharded-compile-invocation-result.v1",
                  "phase": phase, "command": declared, "spawn_attempts": record["spawn_attempts"],
                  "process_starts": record["process_starts"],
                  "exit_code": process.returncode if process is not None else None,
                  "elapsed_seconds": round(time.monotonic() - started, 6),
                  "cleanup_errors": cleanup_errors}
        record["command"]["exit_code"] = result["exit_code"]
        record["command"]["elapsed_seconds"] = result["elapsed_seconds"]
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            try:
                if path.exists():
                    result[name] = identity(read(path))
                    record[name] = result[name]
            except BaseException as stream_error:
                result[name + "_read_error"] = {"type": type(stream_error).__name__,
                                               "message": str(stream_error)}
                if problem is None:
                    problem = stream_error
        if problem is not None:
            result["error"] = {"type": type(problem).__name__, "message": str(problem)}
        try:
            result_raw = serialized(result)
            save(finish_path, result_raw)
            record["invocation_start"] = identity(start_raw)
            record["invocation_result"] = identity(result_raw)
        except BaseException as receipt_error:
            if problem is None:
                problem = receipt_error
            else:
                try:
                    problem.add_note("phase result receipt: " + repr(receipt_error))
                except BaseException:
                    pass
    if problem is not None:
        raise problem
    need(result["exit_code"] == 0 and record["stderr"]["bytes"] == 0,
         "original fixed phase must complete with exit zero and empty stderr")
    stdout_raw, stderr_raw = read(stdout_path), read(stderr_path)
    need(identity(stdout_raw) == record["stdout"] and identity(stderr_raw) == record["stderr"]
         and read(source_path) == saved[source_name], "phase source and full raw streams remain exact")
    return {phase + ".start.json": start_raw, phase + ".result.json": result_raw,
            phase + ".stdout": stdout_raw, phase + ".stderr": stderr_raw}


def decode_original_shard_packet(manifest_raw, base64_raw, expected_schema, expected_count):
    manifest = exact_json(manifest_raw)
    need(manifest["schema"] == expected_schema
         and manifest["all_regular_members_whole_byte_readback"] is True,
         "original archive schema and complete-byte observation")
    declared = manifest["members"]
    need(type(declared) is dict and len(declared) == expected_count,
         "exact original packet member count")
    need(base64_raw.endswith(b"\n") and base64_raw.count(b"\n") == 1,
         "canonical single-line base64 transport")
    packed = base64.b64decode(base64_raw[:-1], validate=True)
    need(base64.b64encode(packed) + b"\n" == base64_raw
         and identity(packed) == exact_id(manifest["archive"]), "whole original gzip identity")
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    plain = inflater.decompress(packed, MAX_ARCHIVE_BYTES + 1)
    need(len(plain) <= MAX_ARCHIVE_BYTES and inflater.eof and not inflater.unused_data
         and not inflater.unconsumed_tail, "one complete bounded gzip stream without trailing data")
    files, observed, end = {}, {}, 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as source:
        for member in source.getmembers():
            name = checked_name(member.name)
            need(member.type == tarfile.REGTYPE and member.isfile() and not member.pax_headers
                 and name in declared and name not in files and len(files) < expected_count,
                 "exact original regular USTAR member")
            need(member.mode == declared[name]["mode"] and member.mode in (0o600, 0o644)
                 and member.uid == member.gid == member.mtime == 0
                 and member.uname == member.gname == "" and member.linkname == "",
                 "exact recorded original shard mode and canonical owner fields")
            need(0 <= member.size <= MAX_MEMBER_BYTES, "bounded original member")
            stream = source.extractfile(member)
            need(stream is not None, "original member bytes")
            raw = stream.read(MAX_MEMBER_BYTES + 1)
            need(len(raw) == member.size, "complete original member read")
            row = {**identity(raw), "mode": member.mode}
            need(row == declared[name], "whole original member identity and mode: " + name)
            files[name], observed[name] = raw, row
            end = member.offset_data + ((member.size + 511) // 512) * 512
    need(observed == declared and len(files) == expected_count,
         "complete original packet, without missing or extra members")
    need(len(plain) % 512 == 0 and len(plain) - end >= 1024 and not any(plain[end:]),
         "complete zero-only original tar terminator and padding")
    return files, packed, manifest


def layout_contract(raw):
    layout = exact_json(raw)
    expected_counts = {"source-00": 96, "source-01": 17, "toolchains-ordinary": 43,
        "toolchains-vm-00": 96, "toolchains-vm-01": 96, "toolchains-vm-02": 96,
        "toolchains-vm-03": 96, "toolchains-vm-04": 96, "toolchains-vm-05": 75,
        "toolchains-metadata": 7, "evidence-common": 3, "evidence-shard-0": 56,
        "evidence-shard-1": 56, "evidence-shard-2": 56, "evidence-authors": 2,
        "evidence-union": 3, "objects": 84, "invocations": 8}
    need(layout["schema"] == "heptakernel.stack-decomposed-sharded-compile-ci-layout.v1"
         and layout["status"] == "SOURCE_ONLY_EXACT_ROLES_NO_NEW_EXECUTION"
         and set(layout["groups"]) == set(expected_counts),
         "fixed source-only role layout")
    need(layout["source_role_count"] == 129 and layout["canonical_source_copy_count"] == 113
         and layout["canonical_files_before_parent"] == 986
         and layout["canonical_files_including_parent"] == 987
         and layout["logical_role_files_including_parent"] == 1003
         and layout["logical_duplicate_role_count"] == 16
         and layout["logical_duplicate_role_bytes"] == 18600824
         and layout["nested_archive_groups"] == 18
         and layout["outer_regular_members_including_parent"] == 37,
         "exact logical and canonical counts; no flattened archive limit")
    need(layout["original_caps"] == {
        "maximum_regular_members_per_archive": 96,
        "maximum_member_bytes": MAX_MEMBER_BYTES,
        "maximum_archive_bytes": MAX_ARCHIVE_BYTES,
        "maximum_total_canonical_raw_payload_bytes": MAX_ARCHIVE_BYTES,
        "maximum_encoded_log_characters": MAX_LOG_BASE64_CHARS},
        "all original member, group, global raw-payload and log caps remain unchanged")
    roles = layout["source_role_paths"]
    need(type(roles) is list and len(roles) == 129 and roles == sorted(set(roles))
         and set(roles) == set(FIXED_INPUTS) | {OWN_PATH, WORKFLOW},
         "exact complete checkout-role names")
    paths = []
    for label, names in layout["groups"].items():
        need(type(names) is list and len(names) == expected_counts[label]
             and names == sorted(set(names)) and len(names) <= MAX_ARCHIVE_FILES,
             "fixed bounded group " + label)
        for name in names:
            checked_name(name)
        paths.extend(names)
    need(len(paths) == len(set(paths)) == 986
         and set(paths) == set(layout["canonical_modes"]),
         "every canonical original file belongs to exactly one named group")
    modes = layout["canonical_modes"]
    need(all(type(mode) is int and mode in (0o500, 0o600, 0o644) for mode in modes.values())
         and {name for name, mode in modes.items() if mode == 0o500}
             == {"objects/ordinary/inputs/original-compiler", "objects/vm/inputs/original-compiler"},
         "only the two original compiler copies have execute mode")
    aliases, mapping = layout["same_byte_role_aliases"], layout["canonical_source_role_map"]
    need(len(aliases) == 16 and set(mapping) == set(roles)
         and len(set(mapping.values())) == 129,
         "sixteen explicit cross-role aliases with no implicit same-hash merging")
    for name in roles:
        destination = mapping[name]
        if name in aliases:
            row = aliases[name]
            need(destination == row["canonical_path"] and destination.startswith("evidence/")
                 and exact_id(row["identity"]) == FIXED_INPUTS[name]
                 and row["canonical_mode"] == modes[destination] == 0o600,
                 "same complete original data bytes and mode in an explicit evidence role")
        else:
            need(destination == "inputs/" + name and modes[destination] == 0o600,
                 "separate complete source-copy role")
    need(sum(row["identity"]["bytes"] for row in aliases.values()) == 18600824,
         "fixed duplicate-role byte accounting")
    need(len([name for name in paths if name.startswith("inputs/")]) == 113
         and len([name for name in paths if name.startswith("toolchains/")]) == 605
         and len([name for name in paths if name.startswith("evidence/")]) == 176
         and len([name for name in paths if name.startswith("objects/")]) == 84
         and len([name for name in paths if name.startswith("invocations/")]) == 8,
         "complete original subtree counts")
    return layout


def listed_inventory(root, names):
    """Read an explicit <=96-file group; missing entries are allowed only as partial data."""
    need(root.is_dir() and not root.is_symlink(), "regular raw root")
    need(type(names) in (list, tuple) and len(names) <= MAX_ARCHIVE_FILES
         and list(names) == sorted(set(names)), "bounded exact group-name list")
    result, total = {}, 0
    for name in names:
        path = under(root, checked_name(name))
        if not path.exists():
            continue
        raw = read(path)
        total += len(raw)
        need(total <= MAX_ARCHIVE_BYTES, "original per-group raw byte limit")
        result[name] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def raw_run_inventory(run, layout):
    """All fixed groups plus optional parent; one global cap on canonical original bytes."""
    need(run.is_dir() and not run.is_symlink(), "regular raw run")
    entries = list(run.rglob("*"))
    need(not any(path.is_symlink() for path in entries), "raw tree symlink refused")
    need(all(path.is_file() or path.is_dir() for path in entries),
         "every raw entry must be a regular file or directory; special files refused")
    names = {path.relative_to(run).as_posix() for path in entries if path.is_file()}
    allowed = set(layout["canonical_modes"]) | {"report.json"}
    need(names <= allowed, "no unlisted raw path; complete unexpected failure files remain uploaded")
    result, total = {}, 0
    for label, group in layout["groups"].items():
        rows = listed_inventory(run, group)
        need(not set(rows) & set(result), "disjoint canonical groups")
        result.update(rows)
        total += sum(row["bytes"] for row in rows.values())
        need(total <= MAX_ARCHIVE_BYTES, "one original global canonical payload cap")
    if "report.json" in names:
        raw = read(run / "report.json")
        result["report.json"] = {**identity(raw), "mode": stat.S_IMODE((run / "report.json").stat().st_mode)}
        total += len(raw)
    need(set(result) == names and len(result) <= 987 and total <= MAX_ARCHIVE_BYTES,
         "complete raw-name closure, canonical count and unchanged global 128 MiB bound")
    return result


def save_with_original_mode(path, raw, mode):
    need(mode in (0o600, 0o644), "only fixed nonexecutable evidence modes")
    created = False
    try:
        save(path, raw)
        created = True
        path.chmod(mode)
        need(read(path) == raw and stat.S_IMODE(path.stat().st_mode) == mode,
             "whole original byte and mode preservation")
    except BaseException as error:
        if created:
            remove_created(path, error, "remove partial original-mode copy")
        raise


def verify_source_roles(run, saved, layout):
    mapping = layout["canonical_source_role_map"]
    need(set(mapping) == set(saved) and len(saved) == 129, "all original source roles")
    for name, raw in saved.items():
        canonical = under(run, mapping[name])
        need(read(safe_path(ROOT, name)) == raw == read(canonical)
             and stat.S_IMODE(canonical.stat().st_mode) == layout["canonical_modes"][mapping[name]],
             "complete checkout and canonical role finally reread: " + name)
    return {name: {"identity": identity(raw), "canonical_path": mapping[name],
                   "canonical_mode": layout["canonical_modes"][mapping[name]],
                   "shared_with_original_evidence": name in layout["same_byte_role_aliases"]}
            for name, raw in sorted(saved.items())}


def reconstruct_evidence(saved, contract, layout):
    """Restore only fixed original data. In particular, do not inflate the 262 MiB derived trace."""
    need(contract["schema"] == "heptakernel.stack-decomposed-sharded-evidence-restoration-contract.v1",
         "fixed complete evidence restoration contract")
    expected = {}
    for name, row in contract["evidence_directory"]["original_shards"]["inventory"].items():
        expected["original-shards/" + name] = {**exact_id(row), "mode": row["mode"]}
    for name, row in contract["evidence_directory"]["union"]["inventory"].items():
        expected["union/" + name] = {**exact_id(row), "mode": row["mode"]}
    for name, row in contract["evidence_directory"]["authors"]["inventory"].items():
        expected[name] = {**exact_id(row), "mode": row["mode"]}
    need(len(expected) == 176 and sum(row["bytes"] for row in expected.values()) == 49523648,
         "all 171 original, three union and two author files")
    files = {}
    for repo_name, row in layout["same_byte_role_aliases"].items():
        name = row["canonical_path"].removeprefix("evidence/")
        need(row["canonical_path"] == "evidence/" + name
             and name in expected and name not in files
             and exact_id(expected[name]) == exact_id(row["identity"]),
             "fixed canonical source/evidence alias")
        files[name] = saved[repo_name]
        need(identity(files[name]) == exact_id(expected[name]), "whole aliased original bytes")
    need(len(files) == 16, "only the sixteen exact initial data roles")
    for index, frozen in enumerate(contract["shard_archives"]):
        prefix = "original-shards/shard-" + str(index) + "/"
        need(index == frozen["shard_index"] and frozen["exact_regular_members"] == 53,
             "fixed three shard positions")
        restored, packed, manifest = decode_original_shard_packet(
            files[prefix + "archive-manifest.json"], files[prefix + "evidence.tar.gz.b64"],
            "heptakernel.anon-map-outlined-source-shard-ci-archive.v1", 53)
        need(identity(packed) == exact_id(frozen["original_raw_gzip"])
             and manifest["members"] == frozen["archive_members"],
             "complete exact original shard compressed bytes and mode inventory")
        for name, raw in restored.items():
            destination = prefix + "run/" + name
            need(destination not in files and destination in expected
                 and identity(raw) == exact_id(expected[destination]),
                 "one fixed original shard member at its original path")
            files[destination] = raw
    derived = contract["derived_gzip"]
    need(derived["whole_binary_git_blob_created"] is False
         and derived["complete_original_bytes_available_via_22_created_and_read_back_transport_blobs"] is True
         and derived["output_relative_path"] == "union/derived-union-trace.jsonl.gz"
         and derived["output_mode"] == 0o600 and len(derived["parts"]) == 22,
         "explicit original compressed trace transport; no invented monolithic Git blob")
    pieces, offset = [], 0
    for index, row in enumerate(derived["parts"]):
        raw = saved[row["transport"]["path"]]
        need(row["index"] == index and row["offset"] == offset
             and identity(raw) == exact_id(row["transport"])
             and raw.endswith(b"\n") and raw.count(b"\n") == 1 and b"\r" not in raw,
             "whole original fixed base64 slice and contiguous offset")
        part = base64.b64decode(raw[:-1], validate=True)
        need(base64.b64encode(part) + b"\n" == raw
             and identity(part) == exact_id(row["decoded_original_compressed_bytes"]),
             "complete unchanged compressed slice")
        pieces.append(part)
        offset += len(part)
        need(row["end_offset"] == offset, "fixed original compressed-slice end")
    compressed = b"".join(pieces)
    need(offset == 8539241 and identity(compressed) == exact_id(derived["original_identity"]),
         "whole original derived gzip restored without decompression or recompression")
    files[derived["output_relative_path"]] = compressed
    need(set(files) == set(expected), "complete closed 176-file evidence tree")
    for name, raw in files.items():
        need(identity(raw) == exact_id(expected[name])
             and expected[name]["mode"] == layout["canonical_modes"]["evidence/" + name],
             "every original evidence byte and saved mode: " + name)
    union = exact_json(files["union/review.json"])
    need(union["schema"] == "heptakernel.anon-map-outlined-saved-shards-data-review.v1"
         and union["status"] == "SHARDED_UNION_DATA_REVIEW_PASS"
         and union["blocking_findings"] == []
         and union["original_evidence_regular_files"] == 171
         and union["original_complete_ordinary_cases"] == 1190
         and union["original_source_model_export_entries"] == 2380
         and union["original_source_model_export_returns"] == 2380
         and union["original_pre_entry_alias_refusals"] == 6,
         "the already completed original pure-data union receipt")
    need(union["original_evidence_inventory"] == {
        name.removeprefix("original-shards/"): row for name, row in expected.items()
        if name.startswith("original-shards/")},
        "exact same complete original 171-file bytes/modes from the union")
    for name in ("derived-union-permutation.json", "derived-union-trace.jsonl.gz"):
        need(union["derived_artifacts_excluding_review"][name] == expected["union/" + name],
             "same original derived artifact identity and mode")
    need(contract["parent_failure_and_child_scope"]["original_union_parent_conclusion"] == "failure"
         and contract["parent_failure_and_child_scope"]["parent_failure_reclassified"] is False
         and contract["parent_failure_and_child_scope"]["original_union_parent_run"] == 50000915540,
         "original parent failure retained; child success is a separate original observation")
    return files, expected


def source_inputs(binding):
    need(type(binding) is dict and binding["schema"]
         == "heptakernel.stack-decomposed-sharded-compile-ci-actual-binding.v1"
         and binding["status"] == "SIX_ACTUAL_SOURCE_RECEIPTS_AND_BOUND_OBSERVER_FROZEN",
         "complete actual prerequisite binding required before output or process")
    need(Path(__file__).resolve(strict=True) == (ROOT / OWN_PATH).resolve(strict=True),
         "fixed active collector path")
    need(len(FIXED_INPUTS) == 127, "126 frozen data/source roles plus the exact catalogue itself")
    saved = {}
    for name, expected in sorted(FIXED_INPUTS.items()):
        checked_name(name)
        raw = read(safe_path(ROOT, name))
        need(identity(raw) == exact_id(expected), "whole fixed input " + name)
        saved[name] = raw
    for name in (OWN_PATH, WORKFLOW):
        need(name not in saved, "separate own and workflow HEAD-bound roles")
        saved[name] = read(safe_path(ROOT, name))
    need(len(saved) == 129, "complete 129 checkout source roles")
    ci_catalog = exact_json(saved[CI_INPUT_CATALOG])
    need(ci_catalog["schema"] == "heptakernel.stack-decomposed-sharded-compile-ci-inputs.v1"
         and ci_catalog["status"] == "SOURCE_ONLY_FROZEN_ACTUAL_EVIDENCE_NOT_NEW_COMPILE_RESULT"
         and ci_catalog["fixed_source_count"] == 126
         and ci_catalog["expected_runtime_source_count"] == 129
         and ci_catalog["fixed_sources"] == {
             name: row for name, row in FIXED_INPUTS.items() if name != CI_INPUT_CATALOG},
         "catalogue uses exact fixed identities without a self-hash cycle")
    layout = layout_contract(saved[LAYOUT_PATH])
    need(exact_id(ci_catalog["layout"]) == identity(saved[LAYOUT_PATH]),
         "same complete source-only role map")
    for role, path in (("qualifications", ACTUAL_BINDING["qualifications"]["path"]),
                       ("bound_observer", BOUND_OBSERVER), ("bound_observer_review", BOUND_PEER),
                       ("bound_observer_root_review", BOUND_ROOT_REVIEW),
                       ("restoration_contract", EVIDENCE_CONTRACT)):
        row = binding[role]
        need(row["path"] == path and exact_id(row["identity"]) == identity(saved[path]),
             "fixed reviewed binding " + role)
    qualifications_raw = saved[binding["qualifications"]["path"]]
    old = b"PREREQUISITES_SHA = None\n"
    new = ("PREREQUISITES_SHA = " + repr(identity(qualifications_raw)["sha256"]) + "\n").encode("ascii")
    original, bound = saved[ORIGINAL_OBSERVER], saved[BOUND_OBSERVER]
    need(original.count(old) == 1 and bound.count(new) == 1
         and bound.replace(new, old, 1) == original,
         "whole bound observer differs only by its immutable prerequisite SHA literal")
    peer = exact_json(saved[BOUND_PEER])
    need(peer["schema"] == "heptakernel.stack-decomposed-sharded-bound-compiler-independent-review.v1"
         and peer["status"] == "STATIC_SOURCE_REVIEW_PASS" and peer["blocking_findings"] == []
         and exact_id(peer["source"]) == identity(bound)
         and exact_id(peer["qualifications"]) == identity(qualifications_raw),
         "actual complete independent review of the exact bound observer")
    root_review = exact_json(saved[BOUND_ROOT_REVIEW])
    need(root_review["schema"] == "heptakernel.stack-decomposed-sharded-bound-compiler-root-review.v1"
         and root_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and root_review["blocking_findings"] == []
         and exact_id(root_review["source"]) == identity(bound)
         and exact_id(root_review["qualifications"]) == identity(qualifications_raw),
         "complete root review of the exact bound observer and six original receipts")
    catalog = exact_json(saved[COMPILE_CATALOG])
    need(catalog["schema"] == "heptakernel.stack-decomposed-sharded-original-compile-inputs.v1"
         and catalog["status"] == "SOURCE_ONLY_FIXED_INPUTS_NOT_EXECUTED"
         and catalog["fixed_file_count"] == len(catalog["fixed_files"]) == 57
         and all(identity(saved[row["path"]]) == exact_id(row) for row in catalog["fixed_files"]),
         "all unchanged 57 original observer inputs")
    need(catalog["intended_commands"] == {"bootstrap_processes": 0, "guest_entries": 0,
         "library_loads": 0, "linker_processes": 0, "native_subject_entries": 0,
         "original_compiler_processes": 4, "provider_entries": 0, "source_model_entries": 0,
         "views_compiler_processes": 2, "vm_compiler_processes": 2},
         "only the original two views and two VM compiler calls")
    contract = exact_json(saved[EVIDENCE_CONTRACT])
    need(exact_id(contract["bound_observer"]) == identity(bound)
         and exact_id(contract["qualifications"]) == identity(qualifications_raw)
         and exact_id(contract["unchanged_source_catalog"]) == identity(saved[COMPILE_CATALOG])
         and contract["unchanged_fixed_source_count"] == 57,
         "same six-receipt and complete restoration contract")
    need(contract["source_material_count"] == len(contract["source_materials"]) == 41
         and all(identity(saved[name]) == exact_id(row)
                 for name, row in contract["source_materials"].items()),
         "all complete original evidence transport inputs")
    evidence, evidence_ids = reconstruct_evidence(saved, contract, layout)
    qualifications = exact_json(qualifications_raw)
    need(qualifications["schema"] == "heptakernel.stack-decomposed-sharded-compile-prerequisites.v1"
         and qualifications["status"] == "FROZEN_ACTUAL_SHARDED_SOURCE_EVIDENCE"
         and qualifications["original_evidence_directory"] == "original-shards"
         and qualifications["union_artifact_directory"] == "union"
         and set(qualifications["slots"]) == set(contract["original_receipt_repository_paths"])
         and len(qualifications["slots"]) == 6,
         "exact six original prerequisite roles")
    model_roles = {"anon_model_shard_0": 0, "anon_model_shard_1": 1, "anon_model_shard_2": 2}
    receipt_sources = {}
    for role, row in qualifications["slots"].items():
        raw = evidence[row["path"]]
        need(identity(raw) == exact_id(row["identity"]),
             "same original complete prerequisite receipt: " + role)
        repository_path = contract["original_receipt_repository_paths"][role]
        if role in model_roles:
            index = model_roles[role]
            frozen = contract["shard_archives"][index]
            member = frozen["archive_members"]["model/report.json"]
            need(row["path"] == "original-shards/shard-" + str(index) + "/run/model/report.json"
                 and frozen["shard_index"] == index and frozen["exact_regular_members"] == 53
                 and member == evidence_ids[row["path"]] and member["mode"] == 0o644
                 and exact_id(member) == identity(raw)
                 and repository_path not in saved,
                 "exact original model receipt bytes/mode from its fully verified shard archive")
            receipt_sources[role] = {"source": "fully_verified_original_shard_archive_member",
                "shard_index": index, "archive_member": "model/report.json",
                "evidence_path": row["path"], "identity": identity(raw), "mode": member["mode"],
                "historical_repository_path": repository_path, "checkout_path_read": False}
        else:
            need(role in ("anon_author_check", "vm_author_check", "anon_saved_shards_union")
                 and raw == saved[repository_path],
                 "same original complete checkout and evidence receipt: " + role)
            receipt_sources[role] = {"source": "complete_checkout_and_evidence_byte_equality",
                "repository_path": repository_path, "evidence_path": row["path"],
                "identity": identity(raw), "mode": evidence_ids[row["path"]]["mode"],
                "checkout_path_read": True}
    need(sum(len(raw) for raw in saved.values()) <= MAX_ARCHIVE_BYTES,
         "complete checkout-role payload bounded before any write or process")
    return saved, catalog, layout, evidence, evidence_ids, qualifications_raw, {
        "six_actual_original_receipts": {role: identity(evidence[row["path"]])
            for role, row in qualifications["slots"].items()},
        "original_prerequisite_receipt_sources": receipt_sources,
        "original_shard_count": 3, "original_complete_differential_cases": 1190,
        "original_source_model_entries": 2380, "original_alias_refusals": 6,
        "original_union_parent_run": 50000915540, "original_union_parent_conclusion": "failure",
        "original_parent_failure_reclassified": False,
        "saved_union_original_report": identity(evidence["union/review.json"]),
        "complete_original_evidence_files": 171, "complete_original_union_files": 3,
        "complete_original_author_files": 2, "complete_original_mode_preservation": True,
        "raw_derived_trace_decompressed_or_recomputed": False,
        "bound_observer": identity(bound), "bound_observer_review": identity(saved[BOUND_PEER]),
        "bound_observer_root_review": identity(saved[BOUND_ROOT_REVIEW]),
        "qualifications": identity(qualifications_raw),
        "all_original_prerequisites_fully_bound_before_output_or_process": True,
        "new_source_model_or_saved_numeric_review_calls": 0}

def verify_restored(run, saved, layout):
    root = run / "toolchains"
    raw = read(root / "report.json")
    receipt = exact_json(raw)
    all_files = raw_run_inventory(run, layout)
    files = {name[len("toolchains/"):]: row for name, row in all_files.items()
             if name.startswith("toolchains/")}
    need(receipt["schema"] == "heptakernel.stack-decomposed-original-toolchain-restore.v1"
         and receipt["status"] == "PASS" and receipt["all_262_tar_members_byte_bound"] is True
         and receipt["all_698_logical_identities_byte_bound"] is True
         and receipt["selected_restored_file_count"] == 600
         and receipt["original_toolchain_file_counts"] == {"ordinary": 43, "vm": 555}
         and receipt["all_restored_files_mode_0600"] is True
         and receipt["all_inputs_reread"] is True and receipt["all_saved_input_copies_reread"] is True,
         "complete original bytes-only restoration; both unchanged toolchains")
    need(receipt["scope"] == {"compiler_calls": 0, "linker_calls": 0, "native_entries": 0,
         "library_loads": 0, "source_model_entries": 0, "guest_runs": 0, "restored_files_executed": 0},
         "restoration has no executable artifact phase")
    manifest, historical = exact_json(saved[TOOL_MANIFEST]), exact_json(saved[TOOL_REPORT])
    need(receipt["archive"] == manifest["archive"]
         and receipt["archive_manifest"] == FIXED_INPUTS[TOOL_MANIFEST]
         and receipt["historical_compile_report"] == FIXED_INPUTS[TOOL_REPORT],
         "unchanged b74 whole archive and historical original-compilation receipt")
    need(len(files) == 605 and receipt["artifacts"] ==
         {name: row for name, row in files.items() if name != "report.json"}
         and len(receipt["restored"]) == 600 and all(row["mode"] == 0o600 for row in files.values()),
         "all 605 original restoration files are exact nonexecutable data")
    source_logical = {row["logical_path"]: row for row in manifest["files"]}
    need(len(source_logical) == 698, "complete historical logical source mapping")
    for name, wanted in receipt["restored"].items():
        row = source_logical[wanted["source_logical_path"]]
        need(exact_id(files[name]) == exact_id(wanted) == exact_id(row),
             "selected original member remains bound to its historical archive role")
    copies = {"restore.py": saved[RESTORER], "archive-manifest.json": saved[TOOL_MANIFEST],
              "original-compile-report.json": saved[TOOL_REPORT],
              "custody.json": read(root / "inputs/custody.json")}
    need(identity(copies["custody.json"]) == exact_id(manifest["custody"])
         and receipt["saved_input_copies"] == {name: identity(data) for name, data in copies.items()},
         "four complete retained original custody copies")
    for name, data in copies.items():
        need(read(root / "inputs" / name) == data, "whole original restored custody copy")
    for profile, count, size, digest in (("ordinary", 43, 810457, VIEWS_SHA),
                                        ("vm", 555, 885855, VM_SHA)):
        prefix = profile + "/"
        expected = {prefix + name: {**exact_id(row), "mode": 0o600}
                    for name, row in historical["profiles"][profile]["original_toolchain_files"].items()}
        need(len(expected) == count
             and {name: row for name, row in files.items() if name.startswith(prefix)} == expected,
             "complete original toolchain set: " + profile)
        for name in ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
            need(files[prefix + name]["bytes"] == size and files[prefix + name]["sha256"] == digest,
                 "all four retained original compiler images; mode600")
    extras = {
        "original-views-report.json": {"bytes": 109944,
            "git_blob": "d14416ff0c043df0a1601db5f5aefe31740ab074",
            "sha256": "98b8062e34f950e832d4a70c9a0dbed9cf3afd4b88162957221f89e2a2a5c494"},
        "vm-selection.json": {"bytes": 256592,
            "git_blob": "096d2c18d32a473114c599f6b8db9aa8730189ad",
            "sha256": "b9150506d5d096eccf5ddb9f812d71669b8c17729a1ef7c74bdc71d8492dafc9"}}
    for name, expected in extras.items():
        need(exact_id(files[name]) == expected, "same original extra toolchain receipt")
    expected_inputs = {str(run / "inputs" / RESTORER): identity(saved[RESTORER]),
                       str(ROOT / TOOL_MANIFEST): FIXED_INPUTS[TOOL_MANIFEST],
                       str(ROOT / TOOL_REPORT): FIXED_INPUTS[TOOL_REPORT]}
    for row in manifest["parts"]:
        expected_inputs[str(ROOT / row["path"])] = identity(saved[row["path"]])
    need(len(expected_inputs) == 19 and receipt["inputs"] == expected_inputs,
         "all original nineteen restoration input paths")
    for path, expected in expected_inputs.items():
        need(identity(read(Path(path))) == expected, "complete original restoration input reread")
    need(exact_json(read(run / "invocations/restore.stdout")) ==
         {"status": "PASS", "restored_files": 600, "compiler_calls": 0, "restored_files_executed": 0},
         "original restorer stdout belongs to its exact positive raw receipt")
    need(read(root / "report.json") == raw, "original restoration report remains unchanged")
    return raw, files


def verify_object_metadata(raw, state, metadata, config):
    """Cross-bind original complete metadata/text observations as inert bytes only."""
    layout = state["canonical_layout"]
    names = metadata["source_export_order"] + metadata["source_import_order"]
    exports = metadata["exports"]
    need(layout["complete_canonical_layout_checked"] is True
         and layout["complete_metadata_checked"] is True
         and len(names) == config["metadata_records"]
         and len(exports) == config["exports"]
         and layout["metadata"]["bytes"] == config["metadata_bytes"],
         "original canonical object check and exact authored record inventory")
    text_n = exact_id(layout["text"])["bytes"]
    need(type(text_n) is int and 0 < text_n < len(raw) - 64
         and identity(raw[64:64 + text_n]) == layout["text"],
         "complete original text bytes without loading them")
    def words(values):
        return b"".join(value.to_bytes(8, "little") for value in values)
    packet = metadata["magic"].encode("ascii") + words((1, len(names), 320))
    for index, name in enumerate(names):
        exported = name in exports
        row = metadata["exports" if exported else "imports"][name]
        parameters = row["parameters"]
        packet += words((2 if exported else 1, len(name), len(parameters), row["result"], row["effects"]))
        packet += words(tuple(parameters) + (0,) * (16 - len(parameters)))
        packet += name.encode("ascii").ljust(128, b"\0")
        packet += words((index + 2, row["call_sites"], metadata["contract"]))
    need(len(packet) == config["metadata_bytes"] and identity(packet) == layout["metadata"]
         and len(raw) >= len(packet) + 512
         and raw[-len(packet) - 512:-512] == packet
         and int.from_bytes(raw[40:48], "little") == len(raw) - 512,
         "every original metadata byte, record order and canonical section-table tail")
    spans = layout["export_spans"]
    need(len(spans) == len(exports) and {row["name"] for row in spans} == set(exports),
         "all declared original exported wrapper spans")
    previous_end = 0
    for span in sorted(spans, key=lambda row: row["offset"]):
        need(type(span["offset"]) is int and type(span["bytes"]) is int
             and span["offset"] >= previous_end and span["bytes"] > 0
             and span["offset"] + span["bytes"] <= text_n,
             "disjoint positive complete export ranges within original text")
        previous_end = span["offset"] + span["bytes"]
    return {"object": identity(raw), "text": layout["text"], "metadata": layout["metadata"],
            "export_spans": spans}


def verify_objects(run, saved, catalog, layout, evidence, evidence_ids,
                   qualifications_raw, restored_raw, restored_files):
    root = run / "objects"
    raw = read(root / "report.json")
    result, files = exact_json(raw), inventory(root)
    need(result["schema"] == "heptakernel.stack-decomposed-sharded-original-objects.v1"
         and result["status"] == "PASS" and result["actual_original_compiler_calls"] == 4
         and result["original_toolchain_files_reread"] == 598
         and result["all_inputs_reread"] is True and result["all_saved_input_copies_reread"] is True
         and result["original_command_streams_reread_unchanged"] is True,
         "four original compiler calls with all original readbacks")
    need(result["scope"] == {"linker_calls": 0, "bootstrap_calls": 0, "native_prelink_entries": 0,
         "subject_entries": 0, "provider_entries": 0, "library_loads": 0, "guest_executions": 0,
         "source_model_entries": 0, "VM_source_interpreted": False, "runtime_activation": False,
         "candidate_stack_bounds_measured": False, "full_linux_acceptance": "HOLD"},
         "exact original four-compiler-only boundary")
    need(set(result["profiles"]) == {"ordinary", "vm"} and len(result["commands"]) == 4,
         "both original profiles and exactly four original command rows")
    qualification = exact_json(qualifications_raw)
    expected_copies = {"inputs/repo/" + row["path"]: saved[row["path"]]
                       for row in catalog["fixed_files"]}
    expected_copies.update({
        "inputs/observer.py.in": saved[BOUND_OBSERVER],
        "inputs/source-catalog.json": saved[COMPILE_CATALOG],
        "inputs/prerequisites.json": qualifications_raw,
        "inputs/restoration.json": restored_raw,
        "inputs/original-views-report.json": read(run / "toolchains/original-views-report.json"),
        "inputs/vm-selection.json": read(run / "toolchains/vm-selection.json")})
    for role, row in qualification["slots"].items():
        expected_copies["inputs/evidence/" + role + ".json"] = evidence[row["path"]]
    checked_objects, command_outputs = {}, {}
    for profile_index, profile in enumerate(("ordinary", "vm")):
        config = catalog["profiles"][profile]
        state = result["profiles"][profile]
        source, abi_raw = saved[config["source"]], saved[config["abi"]]
        abi = exact_json(abi_raw)
        if profile == "ordinary":
            metadata = {"source_export_order": ["native_disk_init_anon_map"], "source_import_order": [],
                "exports": {"native_disk_init_anon_map": {"parameters": [6, 7, 7], "result": 3,
                    "effects": 14, "call_sites": 0}}, "imports": {}, "magic": "HIALVW01", "contract": 1}
        else:
            metadata = abi["metadata"]
            need(metadata["magic"] == "HIAVMW01" and metadata["contract"] == 3
                 and len(metadata["exports"]) == 7 and len(metadata["imports"]) == 11
                 and sum(row["call_sites"] for row in metadata["imports"].values()) == 19,
                 "fixed original VM ABI without a scalar or views substitution")
        signatures = {kind: {name: [row["parameters"], row["result"], row["effects"], row["call_sites"]]
                              for name, row in metadata[kind].items()}
                      for kind in ("imports", "exports")}
        need(state["source"] == identity(source) == FIXED_INPUTS[config["source"]]
             and state["source_abi"] == identity(abi_raw) == FIXED_INPUTS[config["abi"]]
             and state["expected_signatures"] == signatures
             and state["source_argument_words"] == config["public_machine_words"]
             and state["unchanged_original_profile_and_allowlist"] is True
             and state["source_or_compiler_rewritten"] is False
             and state["complete_outputs_identical"] is True
             and state["ordinary_metadata_complete_readback"] is (profile == "ordinary"),
             "same complete source, ABI, mixed machine-word shape and original profile")
        binary = read(root / profile / "inputs/original-compiler")
        need(identity(binary) == state["original_compiler"]
             and len(binary) == config["compiler_bytes"]
             and identity(binary)["sha256"] == config["compiler_sha256"]
             and binary == read(run / "toolchains" / profile / "compiler-rebuilt-2"),
             "only the fixed original compiler copy is executable")
        expected_copies[profile + "/inputs/original-compiler"] = binary
        if profile == "vm":
            expected_copies["vm/inputs/scalar-reader.py"] = read(
                run / "toolchains/vm/inputs/tests/hia_link_scalar_support.py")
            expected_copies["vm/inputs/profile-reader.py"] = read(
                run / "toolchains/vm/inputs/tools/vm_views_contract.py")
            need(type(state["original_profile_observer"]) is dict,
                 "unchanged original VM profile observer recorded its result")
        else:
            need(state["original_profile_observer"] is None,
                 "ordinary complete canonical readback did not substitute a VM reader")
        obj = read(root / profile / "original.o")
        need(identity(obj) == state["object"], "whole saved original object")
        for repeat in (1, 2):
            command = result["commands"][profile_index * 2 + repeat - 1]
            label = profile + "-compile-" + str(repeat)
            need(command["label"] == label
                 and command["argv"] == [str(root / profile / "inputs/original-compiler")]
                 and command["cwd"] == str(root / profile)
                 and command["environment"] == {"PATH": "", "LC_ALL": "C"}
                 and command["stdin"] == identity(source) and command["timeout_seconds"] == 120
                 and command["started"] is True and command["exit_code"] == 0,
                 "one exact original empty-PATH compile per profile repeat")
            for stream in ("stdout", "stderr"):
                name = profile + "/" + label + "." + stream
                data = read(root / name)
                need(data == (obj if stream == "stdout" else b"")
                     and identity(data) == command[stream],
                     "complete original stdout/object equality and empty stderr")
                command_outputs[name] = {**identity(data), "mode": 0o600}
        checked_objects[profile] = verify_object_metadata(obj, state, metadata, config)
        prefix = profile + "/"
        need(state["original_toolchain_root"] == str(run / "toolchains" / profile)
             and state["original_toolchain_files"] == {
                 name[len(prefix):]: exact_id(row) for name, row in restored_files.items()
                 if name.startswith(prefix)}
             and len(state["original_toolchain_files"]) == config["root_files"],
             "same full original toolchain directory and file set")
    copies = {}
    for name, data in expected_copies.items():
        mode = 0o500 if name.endswith("/inputs/original-compiler") else 0o600
        need(read(root / name) == data, "complete original observer snapshot: " + name)
        copies[name] = {**identity(data), "mode": mode}
    need(len(copies) == 73 and result["saved_input_copies"] == copies,
         "all 73 original observer input copies remain complete")
    expected_files = {**copies, **command_outputs, "report.json": {**identity(raw), "mode": 0o600}}
    for profile, checked in checked_objects.items():
        expected_files[profile + "/original.o"] = {**checked["object"], "mode": 0o600}
    need(len(files) == 84 and files == expected_files
         and result["artifacts"] == {name: row for name, row in files.items() if name != "report.json"},
         "all 83 original artifacts and raw receipt; no extra or altered modes")
    allowed_inputs = {str(run / "inputs" / BOUND_OBSERVER): identity(saved[BOUND_OBSERVER]),
                      str(ROOT / COMPILE_CATALOG): FIXED_INPUTS[COMPILE_CATALOG],
                      str(run / "inputs" / ACTUAL_BINDING["qualifications"]["path"]):
                          identity(qualifications_raw)}
    for row in catalog["fixed_files"]:
        allowed_inputs[str(ROOT / row["path"])] = exact_id(row)
    for name, data in evidence.items():
        allowed_inputs[str(run / "evidence" / name)] = identity(data)
    for name, row in restored_files.items():
        allowed_inputs[str(run / "toolchains" / name)] = exact_id(row)
    need(len(allowed_inputs) == 841 and result["inputs"] == allowed_inputs,
         "all 841 original observer input paths and whole identities")
    for path, wanted in allowed_inputs.items():
        need(identity(read(Path(path))) == wanted, "all original observer input bytes finally reread")
    original_names = sorted(name[len("original-shards/"):] for name in evidence
                            if name.startswith("original-shards/"))
    union_names = sorted(name[len("union/"):] for name in evidence if name.startswith("union/"))
    original_modes = {str(run / "evidence" / name): row["mode"]
                      for name, row in evidence_ids.items()
                      if name.startswith(("original-shards/", "union/"))}
    selected = catalog["sharded_evidence"]
    prerequisite_expected = {
        "reports": {role: identity(evidence[row["path"]]) for role, row in qualification["slots"].items()},
        "actual_ordinary_model_cases": 1190, "actual_original_model_jobs": 3,
        "actual_original_model_entries": 2380, "actual_original_pre_entry_refusals": 6,
        "complete_model_artifacts_reread": 72, "complete_original_evidence_files_reread": 171,
        "complete_saved_union_derived_files_reread": 2,
        "original_input_modes": original_modes,
        "original_evidence_directory": str(run / "evidence/original-shards"),
        "original_evidence_names": original_names,
        "saved_union_directory": str(run / "evidence/union"), "saved_union_names": union_names,
        "union_saved_data_qualified": True, "original_single_run_qualified": False,
        "model_rerun": False, "VM_source_interpreted": False,
        "union_math_or_fixture_replayed_by_this_observer": False,
        "original_root_custody": identity(saved[selected["root_three_shard_custody"]]),
        "actual_union_reviewer": identity(saved[selected["bound_union_reviewer"]]),
        "actual_union_CI_source": identity(saved[selected["bound_union_CI_parent"]]),
        "original_profile_limits_unchanged": True}
    need(len(original_names) == 171 and len(union_names) == 3 and len(original_modes) == 174
         and result["source_prerequisites"] == prerequisite_expected
         and result["source_catalog"] == identity(saved[COMPILE_CATALOG])
         and result["restoration"] == identity(restored_raw),
         "complete source-prerequisite lineage without source-model or numeric replay")
    for name, wanted in evidence_ids.items():
        path = run / "evidence" / name
        need(identity(read(path)) == exact_id(wanted)
             and stat.S_IMODE(path.stat().st_mode) == wanted["mode"],
             "every original prerequisite file and original mode remain unchanged")
    need(exact_json(read(run / "invocations/objects.stdout")) ==
         {"status": "PASS", "actual_original_compiler_calls": 4,
          "objects": {name: row["object"] for name, row in checked_objects.items()},
          "linker_calls": 0, "native_subject_entries": 0, "source_model_entries": 0},
         "original four-call observer stdout matches its original raw receipt")
    need(read(root / "report.json") == raw and inventory(root) == files,
         "complete original object output and raw receipt finally unchanged")
    return raw, files, {"original_observer_report": identity(raw),
        "independently_byte_bound_original_objects": checked_objects,
        "actual_original_compiler_calls": 4, "actual_original_views_compiler_calls": 2,
        "actual_original_VM_compiler_calls": 2, "complete_original_outputs_identical_per_profile": True,
        "original_toolchain_files_reread": 598, "original_artifact_files": 84,
        "all_841_original_input_identities_reread": True}



def known_payload_budget(saved, catalog, layout, evidence_ids):
    """Fixed raw lower bound; future outputs consume the same single global allowance."""
    source_bytes = sum(len(data) for name, data in saved.items()
                       if name not in layout["same_byte_role_aliases"])
    manifest = exact_json(saved[TOOL_MANIFEST])
    historical = exact_json(saved[TOOL_REPORT])
    toolchain_bytes = sum(row["bytes"] for profile in ("ordinary", "vm")
        for row in historical["profiles"][profile]["original_toolchain_files"].values())
    extras_and_custody = (109944 + 256592 + len(saved[RESTORER]) + len(saved[TOOL_MANIFEST])
                          + len(saved[TOOL_REPORT]) + manifest["custody"]["bytes"])
    evidence_bytes = sum(row["bytes"] for row in evidence_ids.values())
    qualification = exact_json(saved[ACTUAL_BINDING["qualifications"]["path"]])
    reader_bytes = sum(historical["profiles"]["vm"]["original_toolchain_files"][name]["bytes"]
        for name in ("inputs/tests/hia_link_scalar_support.py", "inputs/tools/vm_views_contract.py"))
    observer_fixed_copies = (sum(row["bytes"] for row in catalog["fixed_files"])
        + len(saved[BOUND_OBSERVER]) + len(saved[COMPILE_CATALOG])
        + len(saved[ACTUAL_BINDING["qualifications"]["path"]]) + 109944 + 256592
        + sum(row["identity"]["bytes"] for row in qualification["slots"].values())
        + 810457 + 885855 + reader_bytes)
    minimum = source_bytes + toolchain_bytes + extras_and_custody + evidence_bytes + observer_fixed_copies
    need(minimum <= MAX_ARCHIVE_BYTES, "fixed complete raw inputs already exceed the unchanged global cap")
    return {"fixed_canonical_source_bytes": source_bytes, "original_598_toolchain_bytes": toolchain_bytes,
        "six_fixed_toolchain_metadata_and_custody_bytes": extras_and_custody,
        "original_176_evidence_bytes": evidence_bytes,
        "original_observer_fixed_copy_bytes_excluding_new_restoration_receipt": observer_fixed_copies,
        "fixed_raw_lower_bound": minimum, "global_raw_cap": MAX_ARCHIVE_BYTES,
        "remaining_for_new_raw_outputs_and_receipts": MAX_ARCHIVE_BYTES - minimum,
        "new_objects_receipts_and_streams_not_assumed_to_fit": True,
        "actual_total_must_pass_the_same_cap_after_every_stage_and_before_final_pass": True,
        "duplicate_logical_role_bytes_excluded_only_by_explicit_same_byte_same_mode_mapping":
            layout["logical_duplicate_role_bytes"]}


def archive_named(run, output, names):
    before = listed_inventory(run, names)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name, row in sorted(before.items()):
            raw = read(run / name)
            need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "member changed before archive")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "bounded compressed original evidence")
    need(listed_inventory(run, names) == before, "all original run files stable through archive creation")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isfile() and member.name in before and member.name not in recovered,
                 "exact regular original archive members")
            handle = source.extractfile(member)
            need(handle is not None, "member byte stream")
            raw = handle.read(MAX_MEMBER_BYTES + 1)
            need(raw == read(run / member.name), "whole archive member bytes")
            recovered[member.name] = {**identity(raw), "mode": member.mode}
    need(recovered == before, "complete original archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.stack-decomposed-sharded-original-compile-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(TRANSPORT_MODE == "artifact-only-v1", "fixed separately reviewed transport contract")
    need(type(ACTUAL_BINDING) is dict,
         "PENDING: all six actual source receipts and both bound-observer reviews must be frozen")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:2] == (3, 12), "fixed Python3.12 execution family")
    need(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "fixed development branch and push event")
    saved, catalog, layout, evidence, evidence_ids, qualifications_raw, qualification = source_inputs(ACTUAL_BINDING)
    budget = known_payload_budget(saved, catalog, layout, evidence_ids)
    temporary = Path(os.environ["RUNNER_TEMP"])
    need(temporary.is_absolute() and temporary.is_dir() and not temporary.is_symlink()
         and temporary.resolve(strict=True) == temporary, "original user-writable runner temporary root")
    output = args.output.absolute()
    need(output == temporary / "heptakernel-stack-decomposed-sharded-original-compile"
         and not output.exists() and not output.is_symlink()
         and not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "fresh fixed RUNNER_TEMP output separate from the checkout")
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    receipt = run / "report.json"
    report = {
        "schema": CI_SCHEMA, "status": "STARTED",
        "repository": os.environ["GITHUB_REPOSITORY"], "source_commit": os.environ["GITHUB_SHA"],
        "source_ref": os.environ["GITHUB_REF"], "python_version": sys.version, "phases": {},
        "qualification": qualification, "source_input_count": len(saved),
        "inputs": {name: identity(data) for name, data in sorted(saved.items())},
        "frozen_layout": identity(saved[LAYOUT_PATH]),
        "source_catalogue": identity(saved[CI_INPUT_CATALOG]),
        "fixed_payload_budget": budget,
        "planned_original_compiler_calls": 4, "planned_original_views_compiler_calls": 2,
        "planned_original_VM_compiler_calls": 2, "actual_original_compiler_calls": None,
        "actual_original_views_compiler_calls": None, "actual_original_VM_compiler_calls": None,
        "raw_original_observer_result_verified": False,
        "author_processes": 0, "bootstrap_processes": 0, "linker_processes": 0,
        "HIA_parser_or_model_processes": 0, "saved_numeric_reviewer_processes": 0,
        "native_subject_entries": 0, "provider_entries": 0, "library_loads": 0,
        "native_prelink_entries": 0, "guest_entries": 0, "runtime_activation": False,
        "candidate_stack_bounds_measured": False, "full_linux_acceptance": "HOLD",
        "original_source_profile_allowlist_or_compiler_modified": False,
        "runtime_source_patching_performed": False,
        "original_JSON_or_trace_bytes_reserialized": False,
        "new_numeric_review_or_HIA_interpreter_in_collector": False,
        "original_union_parent_failure_reclassified": False,
        "transport_mode": TRANSPORT_MODE,
        "status_scope": "original-compiler-checks-and-local-byte-readback-before-transport",
        "remote_artifact_custody_complete": False,
        "successful_upload_and_external_full_readback_required": True,
    }
    phase_raw, restored_raw, object_raw = {}, None, None
    restored_files, object_files, expected_artifacts = None, None, None
    transport_created = False
    try:
        for name, data in saved.items():
            if name not in layout["same_byte_role_aliases"]:
                save(under(run, layout["canonical_source_role_map"][name]), data)
        for name, data in evidence.items():
            save_with_original_mode(under(run / "evidence", name), data, evidence_ids[name]["mode"])
        report["restored_evidence_files"] = evidence_ids
        report["source_role_copies"] = verify_source_roles(run, saved, layout)
        initial = raw_run_inventory(run, layout)
        expected_initial = {"inputs/" + name: {**identity(data), "mode": 0o600}
            for name, data in saved.items() if name not in layout["same_byte_role_aliases"]}
        expected_initial.update({"evidence/" + name: row for name, row in evidence_ids.items()})
        need(len(initial) == 289 and initial == expected_initial,
             "113 canonical source copies and 176 complete original evidence files before any process")
        phase_raw.update(run_phase("restore", run, saved, report))
        restored_raw, restored_files = verify_restored(run, saved, layout)
        report["original_restoration_report"] = identity(restored_raw)
        report["original_restoration_artifacts"] = restored_files
        raw_run_inventory(run, layout)
        phase_raw.update(run_phase("objects", run, saved, report))
        object_raw, object_files, checked = verify_objects(
            run, saved, catalog, layout, evidence, evidence_ids,
            qualifications_raw, restored_raw, restored_files)
        report.update(checked)
        report["raw_original_observer_result_verified"] = True
        report["original_object_artifacts"] = object_files
        need(set(report["phases"]) == {"restore", "objects"}
             and all(row["spawn_attempts"] == row["process_starts"] == 1
                     and row["command"]["exit_code"] == 0 for row in report["phases"].values()),
             "one original restorer and one bound observer child, without retries")
        need(verify_source_roles(run, saved, layout) == report["source_role_copies"],
             "all 129 checkout roles remain exact, including all sixteen explicit aliases")
        for name, data in evidence.items():
            path = run / "evidence" / name
            need(read(path) == data and stat.S_IMODE(path.stat().st_mode) == evidence_ids[name]["mode"],
                 "complete original evidence copy and original mode finally reread")
        for name, data in phase_raw.items():
            need(read(run / "invocations" / name) == data, "whole original outer invocation observation")
        expected_artifacts = dict(expected_initial)
        expected_artifacts.update({"toolchains/" + name: row for name, row in restored_files.items()})
        expected_artifacts.update({"objects/" + name: row for name, row in object_files.items()})
        expected_artifacts.update({
            "invocations/" + name: {**identity(data), "mode": 0o600} for name, data in phase_raw.items()})
        need(len(phase_raw) == 8 and len(expected_artifacts) == 986
             and set(expected_artifacts) == set(layout["canonical_modes"])
             and all(row["mode"] == layout["canonical_modes"][name]
                     for name, row in expected_artifacts.items())
             and raw_run_inventory(run, layout) == expected_artifacts,
             "all fixed raw roles and modes, canonical closure and the single unchanged global cap")
        report.update(status="LOCAL_COMPILER_CHECKS_PASS",
            all_source_evidence_and_artifact_bytes_reread=True,
            complete_original_compiler_stdout_pairs_preserved=True,
            only_two_original_compiler_copies_mode_0500=True,
            all_restored_toolchain_files_remain_mode_0600=True,
            exactly_four_original_compiler_invocations_verified=True,
            original_reports_preserved_without_reserialization=True,
            artifacts_excluding_ci_report=expected_artifacts)
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified compiler CI PASS before secondary I/O")
        report.update(status="FAIL",
            error={"type": type(error).__name__, "message": str(error),
                   "notes": list(getattr(error, "__notes__", ()))},
            report_cleanup_error=cleanup)
        # An incomplete observer does not establish a compiler-call count.
        # Keep every original child receipt unchanged, independently of this parent's failure.
        report["retained_child_receipts"] = {}
        for name in ("toolchains", "objects"):
            try:
                path = run / name / "report.json"
                if path.exists():
                    report["retained_child_receipts"][name] = identity(read(path))
            except BaseException as secondary:
                report["retained_child_receipts"][name + "_read_error"] = {
                    "type": type(secondary).__name__, "message": str(secondary)}
        try:
            report["partial_artifact_inventory"] = raw_run_inventory(run, layout)
        except BaseException as secondary:
            report["partial_inventory_error"] = {"type": type(secondary).__name__, "message": str(secondary)}
    try:
        original_baseline = raw_run_inventory(run, layout)
        if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
            need(expected_artifacts is not None and original_baseline == expected_artifacts,
                 "all previously verified 986 canonical originals before packaging")
        packet = output / "packet"
        packet.mkdir(mode=0o700)
        packet_baseline, nested = {}, {}
        for label, names in layout["groups"].items():
            group_baseline = {name: original_baseline[name] for name in names if name in original_baseline}
            need(listed_inventory(run, names) == group_baseline and len(group_baseline) <= MAX_ARCHIVE_FILES,
                 "same original bounded group before archiving: " + label)
            if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
                need(len(group_baseline) == len(names), "complete successful original group: " + label)
            compressed, group_manifest, group_manifest_raw = archive_named(run, packet / label, names)
            need(group_manifest["members"] == group_baseline
                 and listed_inventory(run, names) == group_baseline,
                 "all original group bytes and original modes equal the initial baseline")
            packet_baseline[label + "/evidence.tar.gz"] = {**identity(compressed), "mode": 0o600}
            packet_baseline[label + "/archive-manifest.json"] = {**identity(group_manifest_raw), "mode": 0o600}
            nested[label] = {
                "member_paths_are_complete_canonical_run_relative_paths": True,
                "regular_members": len(group_baseline), "fixed_complete_member_count": len(names),
                "raw_payload_bytes": sum(row["bytes"] for row in group_baseline.values()),
                "archive": identity(compressed), "manifest": identity(group_manifest_raw),
                "all_original_payloads_full_byte_readback": True}
        need(len(nested) == 18 and len(packet_baseline) == 36
             and raw_run_inventory(run, layout) == original_baseline
             and inventory(packet) == packet_baseline,
             "all eighteen complete bounded groups and original raw bytes remain unchanged")
        # Duplicate checkout roles are fully checked and named, but their already-retained
        # evidence bytes are not stored a second time. No original distinct bytes are omitted.
        report["archive_layout"] = "eighteen-fixed-groups-outer37-explicit16-role-aliases-v1"
        report["original_archive_limits_unchanged"] = layout["original_caps"]
        report["nested_data_archives"] = nested
        report["canonical_payload_files_including_parent"] = len(original_baseline) + 1
        report["planned_complete_logical_role_files_including_parent"] = 1003
        report["complete_logical_role_files_including_parent"] = (
            1003 if report["status"] == "LOCAL_COMPILER_CHECKS_PASS" else None)
        report["same_complete_byte_and_mode_role_aliases"] = layout["same_byte_role_aliases"]
        report["all_checkout_role_names_preserved"] = layout["canonical_source_role_map"]
        report["logical_duplicate_role_bytes"] = layout["logical_duplicate_role_bytes"]
        report["outer_archive_regular_members"] = 37
        report["canonical_raw_payload_bytes_excluding_parent"] = sum(
            row["bytes"] for row in original_baseline.values())
        report["global_canonical_raw_payload_cap_including_parent"] = MAX_ARCHIVE_BYTES
        receipt_raw = serialized(report)
        need(sum(row["bytes"] for row in original_baseline.values()) + len(receipt_raw) <= MAX_ARCHIVE_BYTES,
             "same unchanged 128 MiB global cap includes the complete parent receipt")
        save(receipt, receipt_raw)
        save(packet / "report.json", receipt_raw)
        packet_baseline["report.json"] = {**identity(receipt_raw), "mode": 0o600}
        original_final_baseline = {**original_baseline,
                                   "report.json": {**identity(receipt_raw), "mode": 0o600}}
        need(raw_run_inventory(run, layout) == original_final_baseline
             and inventory(packet) == packet_baseline,
             "same complete parent receipt closes the canonical and outer inventories")
        packed, manifest, manifest_raw = archive(packet, output)
        need(manifest["members"] == packet_baseline and len(packet_baseline) == 37,
             "complete outer archive bytes and modes equal the pre-archive baseline")
        if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
            need(len(original_final_baseline) == 987 and report["complete_logical_role_files_including_parent"] == 1003,
                 "37 outer members recover all 987 canonical files and all 1003 original role names")
        named = [("archive-manifest.json", manifest_raw), ("run/report.json", receipt_raw)]
        for path_name, expected_raw in (("objects", object_raw), ("toolchains", restored_raw)):
            path = run / path_name / "report.json"
            if path.exists():
                retained = read(path)
                if expected_raw is not None:
                    need(retained == expected_raw, "whole original child receipt before bounded log export")
                named.append(("run/" + path_name + "/report.json", retained))
        if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
            need([name for name, data in named] == [
                "archive-manifest.json", "run/report.json",
                "run/objects/report.json", "run/toolchains/report.json"],
                "four complete small originals; no complete gzip log transport")
        transport = {
            "schema": "heptakernel.original-compile-artifact-transport.v1",
            "status": ("ARTIFACT_ONLY_PREPARED" if report["status"] == "LOCAL_COMPILER_CHECKS_PASS"
                       else "COMPILE_FAILED_ARTIFACT_RETAINED"),
            "transport_mode": TRANSPORT_MODE,
            "source_commit": report["source_commit"], "source_ref": report["source_ref"],
            "local_observation_status": report["status"],
            "raw_original_observer_result_verified": report["raw_original_observer_result_verified"],
            "actual_original_compiler_calls": report["actual_original_compiler_calls"],
            "archive": identity(packed), "archive_manifest": identity(manifest_raw),
            "local_observation_receipt": identity(receipt_raw),
            "logged_original_files": {name: identity(data) for name, data in named},
            "logged_descriptor_name": "transport.json", "descriptor_self_hash_included": False,
            "descriptor_is_outside_the_archive_it_binds": True,
            "full_archive_in_log": False, "full_archive_required_in_artifact": True,
            "artifact_upload_required": True, "remote_custody_complete": False,
            "artifact_id": None, "artifact_ZIP_digest": None,
            "successful_upload_and_external_full_readback_required": True,
            "observation_stage": "complete-local-archive-before-bounded-log-export",
            "successful_run_and_final_summary_required_for_local_prepared_state": True,
            "canonical_raw_payload_files": len(original_final_baseline),
            "canonical_raw_payload_bytes": sum(row["bytes"] for row in original_final_baseline.values()),
            "complete_logical_role_files": report["complete_logical_role_files_including_parent"],
            "nested_archive_groups": 18, "outer_archive_regular_members": 37,
            "unchanged_global_canonical_raw_payload_cap": MAX_ARCHIVE_BYTES,
            "original_total_log_base64_cap": MAX_LOG_BASE64_CHARS,
            "original_union_parent_failure_reclassified": False,
            "full_linux_acceptance": "HOLD"}
        transport_raw = serialized(transport)
        save(output / "transport.json", transport_raw)
        transport_created = True
        named.append(("transport.json", transport_raw))
        planned = export_plan(named)
        for name, data, encoded in planned:
            publish_original_bytes(name, data, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw and read(output / "transport.json") == transport_raw,
             "all complete original archive, small exports and external descriptor finally reread")
        need(inventory(packet) == manifest["members"]
             and raw_run_inventory(run, layout) == original_final_baseline,
             "all raw canonical originals and complete outer members stable through final export")
        verified_roles = verify_source_roles(run, saved, layout)
        if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
            need(verified_roles == report["source_role_copies"], "all 129 original source roles finally unchanged")
        print(json.dumps({
            "status": transport["status"], "local_observation_status": report["status"],
            "transport_mode": TRANSPORT_MODE, "remote_custody_complete": False,
            "artifact_upload_and_external_full_readback_required": True,
            "transport": identity(transport_raw), "report": identity(receipt_raw), "archive": identity(packed),
            "outer_archive_regular_members": 37, "canonical_raw_payload_files": len(original_final_baseline),
            "complete_logical_role_files": report["complete_logical_role_files_including_parent"],
            "actual_original_compiler_calls": report["actual_original_compiler_calls"],
            "raw_original_observer_result_verified": report["raw_original_observer_result_verified"],
            "original_observer_report": report.get("original_observer_report"),
            "original_objects": report.get("independently_byte_bound_original_objects"),
            "native_subject_entries": 0, "HIA_parser_or_model_processes": 0,
            "linker_processes": 0}, sort_keys=True), flush=True)
        return 0 if report["status"] == "LOCAL_COMPILER_CHECKS_PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified local receipt after incomplete final export")
        transport_cleanup = (remove_created(output / "transport.json", error,
            "remove our unverified transport descriptor") if transport_created else None)
        failure = {
            "schema": "heptakernel.stack-decomposed-sharded-artifact-only-compile-ci-export-failure.v1",
            "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup, "transport_cleanup_error": transport_cleanup,
            "transport_mode": TRANSPORT_MODE, "remote_custody_complete": False,
            "full_archive_required_in_artifact": True,
            "successful_upload_and_external_full_readback_required": True,
            "phases": report["phases"], "actual_original_compiler_calls": report["actual_original_compiler_calls"],
            "actual_original_VM_compiler_calls": report["actual_original_VM_compiler_calls"],
            "original_child_reports_are_historical_and_not_rewritten": True,
            "original_union_parent_failure_reclassified": False,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "successful_GitHub_run_and_complete_final_export_required": True,
            "native_subject_entries": 0, "HIA_parser_or_model_processes": 0, "linker_processes": 0}
        try:
            save(output / "export-failure.json", serialized(failure))
        except BaseException as secondary:
            try:
                error.add_note("failure receipt: " + repr(secondary))
            except BaseException:
                pass
        try:
            print(json.dumps(failure, sort_keys=True), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
